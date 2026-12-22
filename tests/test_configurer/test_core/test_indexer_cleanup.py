import os
import subprocess
from pathlib import Path

import pytest

from configurer.core.utils.indexer_cleanup import (
    BUILD_ENGINE_IOC_PATHS,
    CLEAN_BUILD_INDICES_SCRIPT,
    clean_build_engine_iocs_command,
    clean_build_indexer_node_command,
    clean_build_indices_command,
)

# Answers like the indexer: the HTTP code on stdout, the body in the -o file. Logs every request.
# FAKE_BUSY: how many requests get HTTP 429 first, as while the indexer's memory is nearly full.
FAKE_CURL = r"""#!/bin/bash
out=/dev/null
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out=$2; shift 2 ;;
        -X) method=$2; shift 2 ;;
        -w|--cert|--key) shift 2 ;;
        -*) shift ;;
        *) url=$1; shift ;;
    esac
done
path=${url#https://127.0.0.1:9200/}
echo "${method} ${path}" >> "${FAKE_LOG}"
busy=$(cat "${FAKE_LOG}.busy" 2>/dev/null || echo 0)
if [ "${busy}" -lt "${FAKE_BUSY:-0}" ]; then
    echo $((busy + 1)) > "${FAKE_LOG}.busy"
    printf '%s' '{"error":{"type":"circuit_breaking_exception"}}' > "${out}"
    printf '429'
    exit 0
fi
code=200
body=""
case "${method} ${path}" in
    "DELETE ${FAKE_REFUSED:-none}") code=403 ;;
    "GET _cat/indices/"*) code=${FAKE_LIST_CODE:-200}; body=${FAKE_LEFT:-} ;;
    "GET _data_stream"*) body=${FAKE_STREAMS:-'{"data_streams":[{"name":"security-auditlogs"}]}'} ;;
esac
printf '%s' "${body}" > "${out}"
printf '%s' "${code}"
"""


@pytest.fixture
def run_script(tmp_path: Path):
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "curl").write_text(FAKE_CURL)
    (fake_bin / "curl").chmod(0o755)
    # Logs the waits instead of waiting.
    (fake_bin / "sleep").write_text('#!/bin/bash\necho "$1" >> "${FAKE_LOG}.sleep"\n')
    (fake_bin / "sleep").chmod(0o755)
    log = tmp_path / "requests.log"

    def run(**fake_env: str) -> tuple[subprocess.CompletedProcess, list[str]]:
        env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}", "FAKE_LOG": str(log), **fake_env}
        result = subprocess.run(
            ["bash", str(CLEAN_BUILD_INDICES_SCRIPT), "--no-wait"], capture_output=True, text=True, env=env
        )
        return result, log.read_text().splitlines() if log.exists() else []

    return run


def test_clean_build_indices_command_runs_the_script_from_a_file_not_stdin():
    command = clean_build_indices_command()

    assert command.startswith('WAZUH_CLEAN_SCRIPT="$(mktemp)" || exit 1\n')
    assert "cat > \"${WAZUH_CLEAN_SCRIPT}\" <<'WAZUH_CLEAN_BUILD_INDICES'\n" in command
    assert CLEAN_BUILD_INDICES_SCRIPT.read_text() in command
    assert 'sudo bash "${WAZUH_CLEAN_SCRIPT}" < /dev/null\n' in command
    assert "bash -s" not in command
    assert command.rstrip().endswith('exit "${WAZUH_CLEAN_RC}"')


def test_clean_build_indices_command_skips_the_wait_only_when_asked():
    assert 'sudo bash "${WAZUH_CLEAN_SCRIPT}" < /dev/null\n' in clean_build_indices_command()
    assert 'sudo bash "${WAZUH_CLEAN_SCRIPT}" --no-wait < /dev/null\n' in clean_build_indices_command(
        wait_for_sync=False
    )


def test_script_waits_on_the_content_manager_sync():
    script = CLEAN_BUILD_INDICES_SCRIPT.read_text()

    assert 'SYNC_JOB_DOC=".wazuh-content-manager-jobs/_doc/wazuh-catalog-sync-job"' in script
    assert 'SYNC_LOCK_DOC=".wazuh-content-manager-resource-locks/_doc/catalog-sync"' in script
    # System indices such as .opendistro-alerting-config refuse the admin user (HTTP 403).
    assert '--cert "${ADMIN_CERT}" --key "${ADMIN_KEY}"' in script


def test_script_deletes_the_build_indices(run_script):
    result, requests = run_script()

    assert result.returncode == 0, result.stderr
    deleted = [r.removeprefix("DELETE ") for r in requests if r.startswith("DELETE ")]
    for index in [
        "_data_stream/*",
        "wazuh-*",
        ".wazuh-cti-consumers",
        ".wazuh-threatintel-vulnerabilities-*",
        ".wazuh-settings",
        ".wazuh-content-manager-jobs",
        ".opensearch-sap-detectors-config",
        ".opensearch-sap-pre-packaged-rules-config",
        ".opensearch-sap-*-detectors-queries-*",
        ".opensearch-sap-*-alerts*",
        ".opendistro-alerting-config",
        ".opensearch-alerting-config-lock",
        ".opendistro-job-scheduler-lock",
        ".opendistro-ism-managed-index-history-*",
    ]:
        assert index in deleted
    # Created when the packages are installed, so both images ship them.
    for index in [".opensearch-sap-log-types-config", ".opendistro_security", ".opendistro-ism-config", ".kibana_1"]:
        assert not any(index in d for d in deleted)
    # --no-wait: no request for the sync documents.
    assert not any("catalog-sync" in r for r in requests)


def test_script_fails_when_a_delete_is_refused(run_script):
    result, _ = run_script(FAKE_REFUSED=".opendistro-alerting-config")

    assert result.returncode == 1
    assert "deleting .opendistro-alerting-config returned HTTP 403" in result.stderr


def test_script_fails_when_an_index_is_left(run_script):
    result, _ = run_script(
        FAKE_LEFT=".opendistro-alerting-config\n",
        FAKE_STREAMS='{"data_streams":[{"name":"security-auditlogs"},{"name":"wazuh-events-v5-security"}]}',
    )

    assert result.returncode == 1
    assert ".opendistro-alerting-config" in result.stderr
    assert "wazuh-events-v5-security" in result.stderr
    assert "security-auditlogs" not in result.stderr


def test_script_retries_while_the_indexer_is_busy(run_script, tmp_path):
    result, requests = run_script(FAKE_BUSY="3")

    assert result.returncode == 0, result.stderr
    # The first request got 429 three times and was sent again after each one.
    assert requests[:4] == ["DELETE _data_stream/*"] * 4
    assert requests[4] != "DELETE _data_stream/*"
    assert (tmp_path / "requests.log.sleep").read_text().split() == ["5", "5", "5"]


def test_script_fails_when_the_indexer_stays_busy(run_script):
    result, requests = run_script(FAKE_BUSY="1000")

    assert result.returncode == 1
    assert "deleting _data_stream/* returned HTTP 429" in result.stderr
    # The first try and 24 retries, 2 minutes in all.
    assert requests == ["DELETE _data_stream/*"] * 25


def test_script_fails_with_the_code_when_the_indices_cannot_be_listed(run_script):
    result, _ = run_script(FAKE_LIST_CODE="500")

    assert result.returncode == 1
    assert "could not list the indices (HTTP 500)" in result.stderr


@pytest.fixture
def engine_data(tmp_path):
    data = tmp_path / "data"
    for rel in (
        "kvdb-ioc/ioc_hashes_md5_d7e1/3721323c/000010.log",
        "store/kvdb-ioc/status/0",
        "store/ioc/remote-status/0",
    ):
        (data / rel).parent.mkdir(parents=True, exist_ok=True)
        (data / rel).write_text("x")
    (data / "iocs.ndjson").write_text("{}\n")
    # Shipped by the package or written by other syncs: kept.
    for rel in ("store/enrichment/ioc/0", "store/geo/mmdb/0", "mmdb/GeoLite2-City.mmdb", "content/ruleset"):
        (data / rel).parent.mkdir(parents=True, exist_ok=True)
        (data / rel).write_text("x")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "systemctl").write_text('#!/bin/bash\n[ "${FAKE_INDEXER}" = active ]\n')
    (bin_dir / "sudo").write_text('#!/bin/bash\nexec "$@"\n')
    for name in ("systemctl", "sudo"):
        (bin_dir / name).chmod(0o755)

    def run(indexer="inactive"):
        env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "FAKE_INDEXER": indexer}
        return subprocess.run(
            ["bash"], input=clean_build_engine_iocs_command(data_dir=data), env=env, capture_output=True, text=True
        )

    return data, run


def test_clean_build_engine_iocs_command_removes_the_build_iocs(engine_data):
    data, run = engine_data

    result = run()

    assert result.returncode == 0, result.stderr
    for rel in BUILD_ENGINE_IOC_PATHS:
        assert not (data / rel).exists()
    for rel in ("store/enrichment/ioc/0", "store/geo/mmdb/0", "mmdb/GeoLite2-City.mmdb", "content/ruleset"):
        assert (data / rel).exists()


def test_clean_build_engine_iocs_command_runs_again_without_errors(engine_data):
    _, run = engine_data

    assert run().returncode == 0
    assert run().returncode == 0


def test_clean_build_engine_iocs_command_fails_while_the_indexer_runs(engine_data):
    data, run = engine_data

    result = run(indexer="active")

    # The Engine runs inside the indexer: nothing is removed under it.
    assert result.returncode == 1
    assert "wazuh-indexer is running" in result.stderr
    for rel in BUILD_ENGINE_IOC_PATHS:
        assert (data / rel).exists()


@pytest.fixture
def indexer_node(tmp_path):
    nodes = tmp_path / "var/lib/wazuh-indexer/nodes"
    for rel in ("0/_state/_ce.fdt", "0/_state/node-0.st", "0/indices/abc/0/index/segments_1", "0/node.lock"):
        (nodes / rel).parent.mkdir(parents=True, exist_ok=True)
        (nodes / rel).write_text("x")
    # Written by the first boot's security init, next to the node data: kept.
    marker = nodes.parent / ".initialized"
    marker.write_text("")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "systemctl").write_text('#!/bin/bash\n[ "${FAKE_INDEXER}" = active ]\n')
    (bin_dir / "sudo").write_text('#!/bin/bash\nexec "$@"\n')
    for name in ("systemctl", "sudo"):
        (bin_dir / name).chmod(0o755)

    def run(indexer="inactive"):
        env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "FAKE_INDEXER": indexer}
        return subprocess.run(
            ["bash"], input=clean_build_indexer_node_command(nodes_dir=nodes), env=env, capture_output=True, text=True
        )

    return nodes, marker, run


def test_clean_build_indexer_node_command_removes_the_node_data(indexer_node):
    nodes, marker, run = indexer_node

    result = run()

    # The cluster UUID and the node ID live in nodes/: each VM creates its own on first boot.
    assert result.returncode == 0, result.stderr
    assert not nodes.exists()
    assert marker.exists()


def test_clean_build_indexer_node_command_runs_again_without_errors(indexer_node):
    _, _, run = indexer_node

    assert run().returncode == 0
    assert run().returncode == 0


def test_clean_build_indexer_node_command_fails_while_the_indexer_runs(indexer_node):
    nodes, _, run = indexer_node

    result = run(indexer="active")

    assert result.returncode == 1
    assert "wazuh-indexer is running" in result.stderr
    assert (nodes / "0/_state/node-0.st").exists()
