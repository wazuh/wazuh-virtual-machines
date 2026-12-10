"""
Removal of the indexer data that the image build creates.
"""

from pathlib import Path

CLEAN_BUILD_INDICES_SCRIPT = Path(__file__).resolve().parent.parent / "static" / "clean-build-indices.sh"


def clean_build_indices_command(wait_for_sync: bool = True, script: Path = CLEAN_BUILD_INDICES_SCRIPT) -> str:
    """
    Builds the command that runs clean-build-indices.sh as root on the host being built.

    Runs like purge-build-credentials.sh: the script is written to a temporary file on that host and
    run from there, with its stdin from /dev/null, on the local OVA build and over the AMI build's
    SSH session.

    Args:
        wait_for_sync (bool): Wait for the first content sync of the indexer to end before deleting.
            False for a run after an earlier one already waited.
        script (Path): The script to run. Defaults to configurer/core/static/clean-build-indices.sh.

    Returns:
        str: The command. Its exit status is the script's.
    """

    option = "" if wait_for_sync else " --no-wait"
    return (
        'WAZUH_CLEAN_SCRIPT="$(mktemp)" || exit 1\n'
        "cat > \"${WAZUH_CLEAN_SCRIPT}\" <<'WAZUH_CLEAN_BUILD_INDICES'\n"
        f"{script.read_text()}\n"
        "WAZUH_CLEAN_BUILD_INDICES\n"
        f'sudo bash "${{WAZUH_CLEAN_SCRIPT}}"{option} < /dev/null\n'
        "WAZUH_CLEAN_RC=$?\n"
        'rm -f "${WAZUH_CLEAN_SCRIPT}"\n'
        'exit "${WAZUH_CLEAN_RC}"\n'
    )
