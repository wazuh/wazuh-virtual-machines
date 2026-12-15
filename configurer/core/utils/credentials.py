"""
Credentials resolved by the Wazuh 5.0 packages.

Each package publishes the passwords it owns in its own export/credentials.env, which is also the
record the user reads them from: the indexer those of its users, the manager those of the Server
API. Nothing here ever prints a password or passes one on a command line, and the file is parsed,
never sourced.
"""

import re
from enum import StrEnum
from pathlib import Path

from .enums import WAZUH_MANAGER_CONF_DIR

INDEXER_CREDENTIALS_FILE = Path("/etc/wazuh-indexer/export/credentials.env")
MANAGER_CREDENTIALS_FILE = Path(WAZUH_MANAGER_CONF_DIR) / "export" / "credentials.env"

PURGE_BUILD_CREDENTIALS_SCRIPT = Path(__file__).resolve().parent.parent / "static" / "purge-build-credentials.sh"


class CredentialKey(StrEnum):
    INDEXER_ADMIN = "WAZUH_INDEXER_ADMIN_PASSWORD"
    INDEXER_KIBANASERVER = "WAZUH_INDEXER_KIBANASERVER_PASSWORD"
    INDEXER_MANAGER = "WAZUH_INDEXER_MANAGER_PASSWORD"
    MANAGER_API = "WAZUH_MANAGER_API_PASSWORD"
    MANAGER_WUI = "WAZUH_MANAGER_WUI_PASSWORD"


def credentials_file_for(key: str) -> Path:
    """
    Returns the export/credentials.env of the package that owns a key.

    Args:
        key (str): A CredentialKey.

    Returns:
        Path: The manager's file for WAZUH_MANAGER_* keys, the indexer's for every other one.
    """

    return MANAGER_CREDENTIALS_FILE if str(key).startswith("WAZUH_MANAGER_") else INDEXER_CREDENTIALS_FILE


_LINE = re.compile(r"^([A-Z_][A-Z0-9_]*)=(.*)$")


def parse_credentials(content: str) -> dict[str, str]:
    """
    Parses the KEY=VALUE lines of a credentials file, the way the packages' shared library reads it.

    Comments and blank lines are skipped, a value wrapped in single or double quotes is unwrapped,
    and the last assignment of a key wins.

    Args:
        content (str): The content of the credentials file.

    Returns:
        dict[str, str]: Every key found, with its value.
    """

    credentials = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _LINE.match(line)
        if not match:
            continue
        key, value = match.groups()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        credentials[key] = value
    return credentials


def read_credential(key: str, credentials_file: Path | None = None) -> str:
    """
    Reads one password from the credentials file.

    Args:
        key (str): The key to read, e.g. CredentialKey.INDEXER_ADMIN.
        credentials_file (Path | None): The credentials file. Defaults to the owner's (credentials_file_for).

    Returns:
        str: The value of the key.

    Raises:
        KeyError: If the key is absent or empty. The message names the key, never a value.
    """

    credentials_file = credentials_file or credentials_file_for(key)
    value = parse_credentials(credentials_file.read_text()).get(str(key), "")
    if not value:
        raise KeyError(f"{key} is not set in {credentials_file}")
    return value


def purge_build_credentials_command(script: Path = PURGE_BUILD_CREDENTIALS_SCRIPT) -> str:
    """
    Builds the command that runs purge-build-credentials.sh as root on the host being built.

    The script is written to a temporary file on that host (through a here-document) and run from
    there, with its stdin from /dev/null. Running it with `bash -s` instead would make every command
    in it inherit the rest of the script as stdin: one that read it would swallow the remaining
    lines, and bash would exit 0 having silently skipped the workarounds and the final check. This
    runs the same way on the local OVA build and over the AMI build's SSH session.

    Args:
        script (Path): The script to run. Defaults to configurer/core/static/purge-build-credentials.sh.

    Returns:
        str: The command. Its exit status is the script's.
    """

    return (
        'WAZUH_PURGE_SCRIPT="$(mktemp)" || exit 1\n'
        "cat > \"${WAZUH_PURGE_SCRIPT}\" <<'WAZUH_PURGE_BUILD_CREDENTIALS'\n"
        f"{script.read_text()}\n"
        "WAZUH_PURGE_BUILD_CREDENTIALS\n"
        'sudo bash "${WAZUH_PURGE_SCRIPT}" < /dev/null\n'
        "WAZUH_PURGE_RC=$?\n"
        'rm -f "${WAZUH_PURGE_SCRIPT}"\n'
        'exit "${WAZUH_PURGE_RC}"\n'
    )
