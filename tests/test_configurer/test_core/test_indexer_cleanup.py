import os
import subprocess
from pathlib import Path

import pytest

from configurer.core.utils.indexer_cleanup import CLEAN_BUILD_INDICES_SCRIPT, clean_build_indices_command

# Answers like the indexer: the HTTP code on stdout, the body in the -o file. Logs every request.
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
code=200
body=""
case "${method} ${path}" in
    "DELETE ${FAKE_REFUSED:-none}") code=403 ;;
    "GET _cat/indices/"*) body=${FAKE_LEFT:-} ;;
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
