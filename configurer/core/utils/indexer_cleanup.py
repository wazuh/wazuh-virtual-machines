"""
Removal of the indexer data that the image build creates.
"""

import shlex
from pathlib import Path

CLEAN_BUILD_INDICES_SCRIPT = Path(__file__).resolve().parent.parent / "static" / "clean-build-indices.sh"
ENGINE_DATA_DIR = Path("/usr/share/wazuh-indexer/engine/data")
# The IoCs the first CTI sync loads into the indexer's Engine, and the Engine store records about them.
BUILD_ENGINE_IOC_PATHS = ("iocs.ndjson", "kvdb-ioc", "store/kvdb-ioc", "store/ioc")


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


def clean_build_engine_iocs_command(data_dir: Path = ENGINE_DATA_DIR) -> str:
    """
    Builds the command that removes, as root, the IoC data the indexer's Engine stored at build time.

    Without these files the Engine starts as it does after the package install, with empty IoC
    databases, and the first CTI sync of each VM loads the IoCs again. The Engine runs inside the
    indexer, so the command fails if the indexer is still running.

    Args:
        data_dir (Path): The Engine data directory. Defaults to /usr/share/wazuh-indexer/engine/data.

    Returns:
        str: The command. Its exit status is 0 only if every path was removed.
    """

    paths = " ".join(shlex.quote(str(data_dir / path)) for path in BUILD_ENGINE_IOC_PATHS)
    return (
        "if systemctl is-active --quiet wazuh-indexer; then\n"
        '    echo "ERROR: wazuh-indexer is running" >&2\n'
        "    exit 1\n"
        "fi\n"
        f"sudo rm -rf {paths}\n"
    )
