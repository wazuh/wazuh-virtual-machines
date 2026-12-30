import re
import subprocess
from pathlib import Path

import pytest

from configurer.core.utils import (
    CredentialKey,
    credentials_file_for,
    parse_credentials,
    purge_build_credentials_command,
    read_credential,
)
from configurer.core.utils.credentials import PURGE_BUILD_CREDENTIALS_SCRIPT

CREDENTIALS_ENV = """# >>> wazuh generated — do not edit <<<
# Editing a value here does not change the deployment.
WAZUH_INDEXER_ADMIN_PASSWORD="Ab1.cdefghijklmnopqrstuvwxyz:@%^"
WAZUH_INDEXER_KIBANASERVER_PASSWORD='Kb2,single-quoted_value'
WAZUH_INDEXER_MANAGER_PASSWORD=Mg3-unquoted~value
WAZUH_MANAGER_WUI_PASSWORD=
# >>> end wazuh generated <<<
WAZUH_INDEXER_MANAGER_PASSWORD="Mg4=last-assignment-wins"
"""


def test_parse_credentials_unquotes_values_and_keeps_the_last_assignment():
    credentials = parse_credentials(CREDENTIALS_ENV)

    assert credentials[CredentialKey.INDEXER_ADMIN] == "Ab1.cdefghijklmnopqrstuvwxyz:@%^"
    assert credentials[CredentialKey.INDEXER_KIBANASERVER] == "Kb2,single-quoted_value"
    assert credentials[CredentialKey.INDEXER_MANAGER] == "Mg4=last-assignment-wins"
    assert credentials[CredentialKey.MANAGER_WUI] == ""
    assert CredentialKey.MANAGER_API not in credentials


def test_read_credential(tmp_path: Path):
    credentials_file = tmp_path / "credentials.env"
    credentials_file.write_text(CREDENTIALS_ENV)

    assert read_credential(CredentialKey.INDEXER_ADMIN, credentials_file) == "Ab1.cdefghijklmnopqrstuvwxyz:@%^"


@pytest.mark.parametrize("key", [CredentialKey.MANAGER_WUI, CredentialKey.MANAGER_API])
def test_read_credential_missing_or_empty_names_the_key_only(tmp_path: Path, key):
    credentials_file = tmp_path / "credentials.env"
    credentials_file.write_text(CREDENTIALS_ENV)

    with pytest.raises(KeyError) as error:
        read_credential(key, credentials_file)

    assert str(key) in str(error.value)
    assert "Ab1." not in str(error.value)


@pytest.mark.parametrize(
    "key, path",
    [
        (CredentialKey.INDEXER_ADMIN, "/etc/wazuh-indexer/export/credentials.env"),
        (CredentialKey.INDEXER_KIBANASERVER, "/etc/wazuh-indexer/export/credentials.env"),
        (CredentialKey.INDEXER_MANAGER, "/etc/wazuh-indexer/export/credentials.env"),
        (CredentialKey.MANAGER_API, "/etc/wazuh-manager/export/credentials.env"),
        (CredentialKey.MANAGER_WUI, "/etc/wazuh-manager/export/credentials.env"),
    ],
)
def test_each_key_is_read_from_its_owner_export(key, path):
    # The indexer publishes its users' passwords, the manager the Server API ones.
    assert credentials_file_for(key) == Path(path)


def test_purge_build_credentials_command_runs_the_script_from_a_file_not_stdin():
    command = purge_build_credentials_command()

    # Written to a temporary file and run from there, with stdin from /dev/null: fed through
    # `bash -s`, a command reading stdin would swallow the rest of the script.
    assert command.startswith('WAZUH_PURGE_SCRIPT="$(mktemp)" || exit 1\n')
    assert "cat > \"${WAZUH_PURGE_SCRIPT}\" <<'WAZUH_PURGE_BUILD_CREDENTIALS'\n" in command
    assert PURGE_BUILD_CREDENTIALS_SCRIPT.read_text() in command
    assert 'sudo bash "${WAZUH_PURGE_SCRIPT}" < /dev/null\n' in command
    assert "bash -s" not in command
    assert command.rstrip().endswith('exit "${WAZUH_PURGE_RC}"')


def test_purge_build_credentials_script_clears_every_component():
    script = PURGE_BUILD_CREDENTIALS_SCRIPT.read_text()

    assert '"${INDEXER_RESOLVER}" --clear' in script
    assert '"${MANAGER_RESOLVER}" --clear -H "${MANAGER_HOME}"' in script
    assert '"${DASHBOARD_RESOLVER}" --clear' in script
    # The indexer's --clear restores the placeholders and untrusts its CA itself: no workaround.
    assert "awk" not in script
    assert "-delete -cacerts" not in script
    # /etc/wazuh belongs to the 4.x layout: checked for, never removed.
    assert "rm -rf" not in script
    assert '[ -e /etc/wazuh ] && leftovers+=("/etc/wazuh")' in script


def test_purge_build_credentials_script_checks_every_package_ca_export_and_certs():
    script = PURGE_BUILD_CREDENTIALS_SCRIPT.read_text()

    for package in ("INDEXER", "MANAGER", "DASHBOARD"):
        assert f'"${{{package}_CONF}}/ca" "${{{package}_CONF}}/export"' in script
    # The indexer's CA, imported from its export/, and the client pair an older indexer package
    # published for the manager: still checked, so a pair that survives the purge fails the build.
    assert '"${MANAGER_CONF}"/certs/indexer-connector*.pem' in script
    assert '"${MANAGER_CONF}"/certs/indexer-ca.pem' in script
    assert '"${MANAGER_CONF}"/certs/apid*.pem' in script
    for key in (CredentialKey.INDEXER_ADMIN, CredentialKey.INDEXER_KIBANASERVER, CredentialKey.INDEXER_MANAGER):
        assert str(key) in script
    assert "jdk_ca_present && leftovers+=" in script


def test_purge_build_credentials_script_removes_the_jwt_keypair():
    script = PURGE_BUILD_CREDENTIALS_SCRIPT.read_text()

    # Workaround: the manager's --clear removes apid.pem but not the JWT signing keypair.
    assert 'rm -f "${MANAGER_API_JWT_PRIVATE}" "${MANAGER_API_JWT_PUBLIC}"' in script
    assert 'MANAGER_API_JWT_PRIVATE="${MANAGER_HOME}/api/configuration/security/private_key.pem"' in script
    assert '"${MANAGER_API_JWT_PRIVATE}" "${MANAGER_API_JWT_PUBLIC}"; do' in script


def test_purge_build_credentials_script_gives_no_stdin_to_the_resolvers():
    script = PURGE_BUILD_CREDENTIALS_SCRIPT.read_text()

    assert '"${INDEXER_RESOLVER}" --clear < /dev/null' in script
    assert '"${MANAGER_RESOLVER}" --clear -H "${MANAGER_HOME}" < /dev/null' in script
    assert '"${DASHBOARD_RESOLVER}" --clear < /dev/null' in script


def test_purge_build_credentials_script_removes_only_the_engine_start_status(tmp_path: Path):
    # The real script, with its absolute paths moved under tmp_path.
    script = re.sub(r"(?<![\w}])/(etc|var|usr)/", rf"{tmp_path}/\1/", PURGE_BUILD_CREDENTIALS_SCRIPT.read_text())
    for tool, code in (
        ("usr/share/wazuh-indexer/bin/resolve-credentials.sh", 0),
        ("var/wazuh-manager/bin/wazuh-manager-resolve-credentials", 0),
        ("usr/share/wazuh-dashboard/bin/resolve-credentials", 0),
        ("usr/share/wazuh-indexer/jdk/bin/keytool", 1),  # The CA is not in the truststore.
    ):
        (tmp_path / tool).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / tool).write_text(f"#!/bin/bash\nexit {code}\n")
        (tmp_path / tool).chmod(0o755)
    users = tmp_path / "etc/wazuh-indexer/wazuh-indexer-security/internal_users.yml"
    users.parent.mkdir(parents=True)
    users.write_text(
        "${WAZUH_INDEXER_ADMIN_PASSWORD} ${WAZUH_INDEXER_KIBANASERVER_PASSWORD} ${WAZUH_INDEXER_MANAGER_PASSWORD}"
    )
    store = tmp_path / "var/wazuh-manager/data/store"
    status = store / "engine/status/0"
    # Installed by the package: the engine does not start without it.
    schema = store / "schema/wazuh-logpar-overrides/0"
    for document in (status, schema):
        document.parent.mkdir(parents=True)
        document.write_text("{}")

    result = subprocess.run(["bash"], input=script, capture_output=True, text=True)

    assert result.returncode == 0, result.stderr
    assert not status.exists()
    assert schema.exists()
