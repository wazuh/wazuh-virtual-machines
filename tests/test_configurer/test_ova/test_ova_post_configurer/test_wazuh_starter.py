"""
Runs the functions of wazuh-starter.sh that start the services, with a fake systemctl and journalctl.
"""

import subprocess
from pathlib import Path

import pytest

STARTER = Path("configurer/ova/ova_post_configurer/scripts/wazuh-starter/wazuh-starter.sh")

FAKE_SYSTEMCTL = """#!/bin/bash
echo "$*" >> "{calls}"
case "$*" in
  "start "*) exit {start_status} ;;
  *"-p Result"*) echo "{result}" ;;
  *"-p TimeoutStartUSec"*) echo 15min ;;
esac
"""


@pytest.fixture
def run_starter(tmp_path):
    def run(code, start_status=0, result="success", journal="last line of the unit"):
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        fakes = {
            "systemctl": FAKE_SYSTEMCTL.format(calls=tmp_path / "calls", start_status=start_status, result=result),
            "journalctl": f"#!/bin/bash\necho '{journal}'\n",
        }
        for name, content in fakes.items():
            (bin_dir / name).write_text(content)
            (bin_dir / name).chmod(0o755)
        functions = STARTER.read_text().split("# Main\n")[0]
        script = (
            f"{functions}\nPATH={bin_dir}:$PATH\nlogfile={tmp_path / 'log'}\n"
            f"systemd_runtime_dir={tmp_path / 'run'}\n{code}\n"
        )
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True)

    return run


def test_extend_start_timeouts(run_starter, tmp_path):
    assert run_starter("extend_start_timeouts").returncode == 0

    drop_ins = {p.parent.name: p.read_text() for p in (tmp_path / "run").glob("*/zz-first-boot.conf")}
    limit = "[Service]\nTimeoutStartSec=900\n"
    assert drop_ins == {
        "wazuh-indexer.service.d": limit,
        "wazuh-manager.service.d": limit,
        "wazuh-agent.service.d": limit,
    }
    assert (tmp_path / "calls").read_text() == "daemon-reload\n"


def test_the_timeouts_are_extended_before_the_first_service_starts():
    main = STARTER.read_text().split("# Main\n")[1]
    assert main.index("\nextend_start_timeouts\n") < main.index("\nstarter_service ")


def test_a_service_that_starts(run_starter):
    run = run_starter("starter_service wazuh-indexer")
    assert run.returncode == 0
    assert "did not start" not in run.stdout


def test_a_start_that_times_out(run_starter):
    run = run_starter("starter_service wazuh-indexer", start_status=1, result="timeout")
    assert run.returncode == 1
    assert "ERROR: wazuh-indexer did not start: the start timed out (limit: 15min)\n" in run.stdout
    assert "last line of the unit" in run.stdout


def test_a_start_that_fails_for_another_reason(run_starter):
    run = run_starter(
        "starter_service wazuh-manager", start_status=1, result="exit-code", journal="MISSING indexer-ca.pem"
    )
    assert run.returncode == 1
    assert "ERROR: wazuh-manager did not start:\nMISSING indexer-ca.pem\n" in run.stdout
