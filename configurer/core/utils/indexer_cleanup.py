"""
Removal of the indexer data that the image build creates.
"""

import shlex
from pathlib import Path

CLEAN_BUILD_INDICES_SCRIPT = Path(__file__).resolve().parent.parent / "static" / "clean-build-indices.sh"
ENGINE_DATA_DIR = Path("/usr/share/wazuh-indexer/engine/data")
# The IoCs the first CTI sync loads into the indexer's Engine, and the Engine store records about them.
BUILD_ENGINE_IOC_PATHS = ("iocs.ndjson", "kvdb-ioc", "store/kvdb-ioc", "store/ioc")
# The node's data: its cluster state, with the cluster UUID and the node ID, and every index.
INDEXER_NODES_DIR = Path("/var/lib/wazuh-indexer/nodes")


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


def clean_build_indexer_node_command(nodes_dir: Path = INDEXER_NODES_DIR) -> str:
    """
    Builds the command that removes, as root, the node data the indexer wrote at build time.

    The indexer creates its cluster UUID and its node ID the first time it starts, and keeps them in
    this directory. Left in the image, every VM deployed from it reports the same cluster UUID, which
    the CTI console uses as the environment ID, so only the first one can be registered. Without the
    directory, each VM's indexer starts as it does after the package install and creates its own on
    first boot, where the security index is also initialized again. The command fails if the indexer
    is still running.

    Args:
        nodes_dir (Path): The node data directory. Defaults to /var/lib/wazuh-indexer/nodes.

    Returns:
        str: The command. Its exit status is 0 only if the directory is gone.
    """

    path = shlex.quote(str(nodes_dir))
    return (
        "if systemctl is-active --quiet wazuh-indexer; then\n"
        '    echo "ERROR: wazuh-indexer is running" >&2\n'
        "    exit 1\n"
        "fi\n"
        f"sudo rm -rf {path}\n"
        f"if sudo test -e {path}; then\n"
        f'    echo "ERROR: {nodes_dir} is still there" >&2\n'
        "    exit 1\n"
        "fi\n"
    )
