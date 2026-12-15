"""
The first-boot units (AMI customizer, OVA starter) remove their own unit files while their start job is
still running. A `daemon-reload` after that drops the unit's Type=oneshot, and systemd marks it failed on
the default start timeout (#1120). The units must still be disabled, so no dangling symlink is left.
"""

import importlib.util
import logging
import re
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[2]
CUSTOMIZER_PATH = ROOT / "configurer" / "ami" / "ami_post_configurer" / "wazuh-ami-customizer.py"
STARTER_PATH = ROOT / "configurer" / "ova" / "ova_post_configurer" / "scripts" / "wazuh-starter" / "wazuh-starter.sh"


def test_ami_customizer_clean_up_disables_the_units_without_reloading(monkeypatch):
    spec = importlib.util.spec_from_file_location("wazuh_ami_customizer_clean_up", CUSTOMIZER_PATH)
    customizer = importlib.util.module_from_spec(spec)
    with patch("logging.FileHandler", return_value=logging.NullHandler()):
        spec.loader.exec_module(customizer)
    run_command = MagicMock(return_value="")
    monkeypatch.setattr(customizer, "run_command", run_command)

    customizer.clean_up()

    command = run_command.call_args.kwargs["command"]
    assert "disable wazuh-ami-customizer.timer wazuh-ami-customizer.service" in command
    assert "daemon-reload" not in command


def test_ova_starter_clean_configuration_disables_the_units_without_reloading():
    body = re.search(r"function clean_configuration\(\)\{\n(.*?)\n\}", STARTER_PATH.read_text(), re.S)[1]
    code = "\n".join(line for line in body.splitlines() if not line.strip().startswith("#"))

    assert "disable wazuh-starter.timer wazuh-starter.service" in code
    assert "daemon-reload" not in code
