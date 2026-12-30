import errno
import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, call, mock_open, patch

import pytest

from configurer.core.utils import purge_build_credentials_command
from configurer.core.utils.indexer_cleanup import (
    clean_build_engine_iocs_command,
    clean_build_indexer_node_command,
    clean_build_indices_command,
)
from configurer.ova.ova_post_configurer.ova_post_configurer import (
    SCRIPTS_PATH,
    STATIC_PATH,
    UTILS_PATH,
    WAZUH_STARTER_PATH,
    add_wazuh_starter_service,
    clean_build_engine_iocs,
    clean_build_indexer_node,
    clean_build_indices,
    clean_generated_logs,
    config_grub,
    configure_ssh,
    configure_sshd,
    enable_fips,
    generalize_image,
    grow_root_filesystem,
    main,
    post_conf_change_ssh_crypto_policies,
    post_conf_clean,
    post_conf_create_network_config,
    post_conf_deactivate_cloud_init,
    post_conf_delete_generated_network_files,
    purge_build_credentials,
    set_hostname,
    steps_clean,
    steps_system_config,
    update_jvm_heap,
    zero_fill_free_space,
)


@pytest.fixture
def mock_subprocess_run():
    with patch("configurer.ova.ova_post_configurer.ova_post_configurer.subprocess.run") as mock_run:
        yield mock_run


@pytest.fixture
def mock_run_command():
    with patch(
        "configurer.ova.ova_post_configurer.ova_post_configurer.run_command"
    ) as mock_ova_post_configurer_run_command:
        yield mock_ova_post_configurer_run_command


@pytest.fixture
def mock_os_path_exists():
    with patch("os.path.exists") as mock_exists:
        yield mock_exists


@pytest.fixture
def mock_os_remove():
    with patch("os.remove") as mock_remove:
        yield mock_remove


@pytest.fixture
def mock_shutil_copy():
    with patch("shutil.copy") as mock_copy:
        yield mock_copy


def test_grow_root_filesystem(mock_run_command):
    mock_run_command.return_value = (["/dev/sda1  50G"], [""], [0])
    grow_root_filesystem()

    growpart_cmd = mock_run_command.call_args_list[0].args[0]
    assert growpart_cmd.startswith("growpart ")
    assert "findmnt -no SOURCE /" in growpart_cmd
    mock_run_command.assert_any_call("xfs_growfs /", check=True)
    mock_run_command.assert_any_call("df -h /", output=True)


def test_set_hostname(mock_run_command):
    set_hostname()
    mock_run_command.assert_called_once_with("sudo hostnamectl set-hostname wazuh", check=True)


def test_config_grub(mock_run_command, mock_os_path_exists, mock_os_remove, mock_shutil_copy):
    mock_os_path_exists.side_effect = lambda path: (
        path
        in [
            "/boot/grub2/wazuh.png",
            "/etc/default/grub",
        ]
    )

    config_grub()

    mock_os_remove.assert_has_calls([call("/boot/grub2/wazuh.png"), call("/etc/default/grub")], any_order=True)

    mock_shutil_copy.assert_has_calls(
        [
            call(f"{STATIC_PATH}/grub/wazuh.png", "/boot/grub2/wazuh.png"),
            call(f"{STATIC_PATH}/grub/grub", "/etc/default/grub"),
        ],
        any_order=True,
    )

    mock_run_command.assert_called_once_with("grub2-mkconfig -o /boot/grub2/grub.cfg")


def test_enable_fips(mock_run_command):
    enable_fips()
    mock_run_command.assert_called_once_with(
        [
            "yum update -y",
            "yum install -y dracut-fips",
            "dracut -f",
            "/sbin/grubby --update-kernel=ALL --args='fips=1'",
        ]
    )


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.os.chmod")
def test_update_jvm_heap(mock_chmod, mock_run_command, mock_os_path_exists, mock_os_remove, mock_shutil_copy):
    mock_os_path_exists.side_effect = lambda path: (
        path
        in [
            "/etc/automatic_set_ram.sh",
            "/etc/systemd/system/updateIndexerHeap.service",
        ]
    )

    update_jvm_heap()

    mock_os_remove.assert_has_calls(
        [
            call("/etc/automatic_set_ram.sh"),
            call("/etc/systemd/system/updateIndexerHeap.service"),
        ],
        any_order=True,
    )

    mock_shutil_copy.assert_has_calls(
        [
            call(f"{UTILS_PATH}/scripts/automatic_set_ram.sh", "/etc/automatic_set_ram.sh"),
            call(f"{UTILS_PATH}/scripts/updateIndexerHeap.service", "/etc/systemd/system/updateIndexerHeap.service"),
        ],
        any_order=True,
    )

    mock_chmod.assert_called_once_with("/etc/automatic_set_ram.sh", 0o755)

    mock_run_command.assert_called_once_with(["systemctl daemon-reload", "systemctl enable updateIndexerHeap.service"])


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.os.chmod")
def test_add_wazuh_starter_service(mock_chmod, mock_run_command, mock_os_path_exists, mock_os_remove, mock_shutil_copy):
    mock_os_path_exists.side_effect = lambda path: (
        path
        in [
            "/etc/systemd/system/wazuh-starter.service",
            "/etc/systemd/system/wazuh-starter.timer",
            "/usr/libexec/wazuh-starter.sh",
        ]
    )

    add_wazuh_starter_service()

    mock_os_remove.assert_has_calls(
        [
            call("/etc/systemd/system/wazuh-starter.service"),
            call("/etc/systemd/system/wazuh-starter.timer"),
            call("/usr/libexec/wazuh-starter.sh"),
        ],
        any_order=True,
    )

    mock_shutil_copy.assert_has_calls(
        [
            call(
                f"{WAZUH_STARTER_PATH}/wazuh-starter.service",
                "/etc/systemd/system/wazuh-starter.service",
            ),
            call(
                f"{WAZUH_STARTER_PATH}/wazuh-starter.timer",
                "/etc/systemd/system/wazuh-starter.timer",
            ),
            call(f"{WAZUH_STARTER_PATH}/wazuh-starter.sh", "/usr/libexec/wazuh-starter.sh"),
        ],
        any_order=True,
    )

    mock_chmod.assert_called_once_with("/usr/libexec/wazuh-starter.sh", 0o755)

    mock_run_command.assert_called_once_with(
        [
            "systemctl daemon-reload",
            "systemctl enable wazuh-starter.timer",
            "systemctl enable wazuh-starter.service",
        ]
    )


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.modify_file")
def test_configure_sshd(mock_modify_file):
    expected_replacements = [
        (r"^[ \t]*#?[ \t]*PasswordAuthentication.*$", "PasswordAuthentication yes"),
        (r"^[ \t]*#?[ \t]*PermitRootLogin.*$", "PermitRootLogin no"),
        (r"^[ \t]*#?[ \t]*AuthorizedKeysCommand.*$", ""),
    ]

    configure_sshd()

    mock_modify_file.assert_called_once_with(Path("/etc/ssh/sshd_config"), expected_replacements)


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.modify_file")
def test_configure_sshd_custom_path(mock_modify_file):
    custom_path = Path("/custom/sshd_config")
    expected_replacements = [
        (r"^[ \t]*#?[ \t]*PasswordAuthentication.*$", "PasswordAuthentication yes"),
        (r"^[ \t]*#?[ \t]*PermitRootLogin.*$", "PermitRootLogin no"),
        (r"^[ \t]*#?[ \t]*AuthorizedKeysCommand.*$", ""),
    ]

    configure_sshd(custom_path)

    mock_modify_file.assert_called_once_with(custom_path, expected_replacements)


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.modify_file")
def test_configure_sshd_str_is_converted_to_path(mock_modify_file):
    """When a plain string is passed, it must be converted to Path before calling modify_file."""
    configure_sshd("/etc/ssh/sshd_config")

    call_path = mock_modify_file.call_args[0][0]
    assert isinstance(call_path, Path)
    assert call_path == Path("/etc/ssh/sshd_config")


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.grow_root_filesystem")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.set_hostname")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.add_wazuh_starter_service")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.update_jvm_heap")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.enable_fips")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.config_grub")
@patch("builtins.open", new_callable=mock_open)
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.json.load")
def test_steps_system_config(
    mock_json_load,
    mock_open_file,
    mock_config_grub,
    mock_enable_fips,
    mock_update_jvm_heap,
    mock_add_wazuh_starter_service,
    mock_set_hostname,
    mock_grow_root_filesystem,
    mock_run_command,
):
    mock_json_load.return_value = {"version": "5.0.4", "stage": "alpha0"}

    steps_system_config()

    mock_grow_root_filesystem.assert_called_once()

    mock_run_command.assert_any_call("yum upgrade -y")

    mock_config_grub.assert_called_once()

    mock_enable_fips.assert_called_once()

    mock_update_jvm_heap.assert_called_once()

    mock_add_wazuh_starter_service.assert_called_once()

    assert not any("chpasswd" in str(c) for c in mock_run_command.call_args_list)

    mock_set_hostname.assert_called_once()

    mock_open_file.assert_any_call("VERSION.json")
    mock_run_command.assert_any_call(f"sudo bash {SCRIPTS_PATH}/messages.sh no 5.0.4 wazuh-user")


def test_messages_script_shows_version_in_both_banners(tmp_path):
    # Run the real messages.sh, with the files it writes redirected to tmp_path
    script = tmp_path / "messages.sh"
    (tmp_path / "motd.d").mkdir()
    script.write_text(
        (Path(SCRIPTS_PATH) / "messages.sh")
        .read_text()
        .replace("/etc/issue", str(tmp_path / "issue"))
        .replace("/usr/lib/motd.d", str(tmp_path / "motd.d"))
        .replace("sudo tee -a /etc/profile", f"tee -a {tmp_path / 'profile'}")
    )

    subprocess.run(["bash", str(script), "no", "5.0.4", "wazuh-user"], capture_output=True, check=True)

    issue = (tmp_path / "issue").read_text()
    motd = (tmp_path / "motd.d" / "40-wazuh-banner").read_text()
    assert "Welcome to the Wazuh OVA version 5.0.4\n" in issue
    assert "Wazuh - 5.0.4" not in issue
    # agetty replaces \4{eth0} with the VM's address, so the shell must leave the backslash in place
    assert "Wazuh dashboard: https://\\4{eth0}   User: admin\n" in issue
    assert "If the URL shows no address, check the network adapter" in issue
    assert "    Welcome to the Wazuh OVA version 5.0.4\n" in motd


def test_grub_prints_a_kernel_panic():
    # The kernel does not print its own panic with loglevel=0
    assert " loglevel=1 " in (Path(STATIC_PATH) / "grub" / "grub").read_text()


def test_steps_clean(mock_run_command):
    steps_clean()
    mock_run_command.assert_called_once_with(
        [
            "rm -f /securityadmin_demo.sh",
            "rm -f /etc/wazuh-manager/certs/*.pem",
            "rm -rf /etc/wazuh-indexer/certs/* /etc/wazuh-dashboard/certs/*",
            "rm -rf ~/wazuh-configure",
            "yum clean all",
            "systemctl daemon-reload",
            "cat /dev/null > ~/.bash_history && history -c",
        ]
    )


@patch("builtins.open", new_callable=mock_open)
def test_post_conf_create_network_config(mock_open, mock_run_command):
    config_path = "/etc/systemd/network/20-eth0.network"
    expected_content = """[Match]
Type=ether
[Network]
DHCP=ipv4
"""

    post_conf_create_network_config(config_path=config_path)

    mock_open.assert_called_once_with(config_path, "w")

    mock_open.return_value.__enter__().write.assert_called_once_with(expected_content)

    mock_run_command.assert_called_once_with("systemctl restart systemd-networkd")


def test_post_conf_change_ssh_crypto_policies(mock_run_command):
    config_path = "/etc/crypto-policies/back-ends/opensshserver.config"
    existing_content = (
        "Ciphers old-cipher\n"
        "MACs old-mac\n"
        "GSSAPIKexAlgorithms old-gss\n"
        "KexAlgorithms old-kex\n"
        "OtherSetting some-value\n"
    )
    expected_content = (
        "Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com\n"
        "MACs hmac-sha2-256,hmac-sha2-512\n"
        "GSSAPIKexAlgorithms gss-nistp256-sha256-,gss-group14-sha256-,gss-group16-sha512-\n"
        "KexAlgorithms ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521\n"
        "OtherSetting some-value\n"
    )

    m = mock_open(read_data=existing_content)

    with patch("builtins.open", m):
        post_conf_change_ssh_crypto_policies(config_path=config_path)

    m.assert_any_call(config_path)
    m.assert_any_call(config_path, "w")

    handle = m()
    written_content = "".join(call.args[0] for call in handle.write.call_args_list)
    assert written_content == expected_content


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.Path")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.shutil.rmtree")
def test_post_conf_deactivate_cloud_init(mock_rmtree, mock_path, mock_run_command):
    mock_cloud_init_disabled = mock_path.return_value
    mock_config_file_path = mock_path.return_value

    post_conf_deactivate_cloud_init()

    mock_run_command.assert_called_once_with("sudo cloud-init clean --logs")

    mock_rmtree.assert_called_once_with("/var/lib/cloud", ignore_errors=True)

    assert mock_path.call_count == 2
    mock_path.assert_any_call("/etc/cloud/cloud-init.disabled")
    mock_path.assert_any_call("/etc/cloud/cloud.cfg.d/99-amazon-override.cfg")

    mock_cloud_init_disabled.touch.assert_called_once()

    expected_content = """
network:
  config: disabled
"""
    mock_config_file_path.write_text.assert_called_once_with(expected_content)


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.Path")
def test_post_conf_delete_generated_network_files(mock_path):
    mock_network_dir = MagicMock()
    mock_path.return_value = mock_network_dir

    mock_cloud_init_file1 = MagicMock()
    mock_cloud_init_file2 = MagicMock()
    mock_vagrant_file = MagicMock()

    mock_network_dir.glob.side_effect = [
        [mock_cloud_init_file1, mock_cloud_init_file2],
        [mock_vagrant_file],
    ]

    post_conf_delete_generated_network_files()

    mock_path.assert_called_once_with("/etc/systemd/network/")

    assert mock_network_dir.glob.call_count == 2
    mock_network_dir.glob.assert_any_call("10-cloud-init-*.network")
    mock_network_dir.glob.assert_any_call("*vagrant*.network")

    mock_cloud_init_file1.unlink.assert_called_once_with(missing_ok=True)
    mock_cloud_init_file2.unlink.assert_called_once_with(missing_ok=True)
    mock_vagrant_file.unlink.assert_called_once_with(missing_ok=True)


@patch("builtins.open", new_callable=mock_open)
def test_clean_generated_logs(mock_file_open):
    # Mock directories
    mock_log_dir = MagicMock()
    mock_log_dir.is_dir.return_value = True

    mock_indexer_dir = MagicMock()
    mock_indexer_dir.is_dir.return_value = True

    mock_manager_dir = MagicMock()
    mock_manager_dir.is_dir.return_value = False

    mock_agent_dir = MagicMock()
    mock_agent_dir.is_dir.return_value = True

    mock_dashboard_dir = MagicMock()
    mock_dashboard_dir.is_dir.return_value = False

    # Mock files in directories
    mock_file1 = MagicMock()
    mock_file1.is_file.return_value = True

    mock_file2 = MagicMock()
    mock_file2.is_file.return_value = True

    mock_subdir = MagicMock()
    mock_subdir.is_file.return_value = False

    mock_log_dir.rglob.return_value = [mock_file1, mock_subdir]
    mock_indexer_dir.rglob.return_value = [mock_file2]
    mock_agent_dir.rglob.return_value = []

    clean_generated_logs(
        log_directory_path=mock_log_dir,
        wazuh_indexer_log_path=mock_indexer_dir,
        wazuh_manager_log_path=mock_manager_dir,
        wazuh_agent_log_path=mock_agent_dir,
        wazuh_dashboard_log_path=mock_dashboard_dir,
    )

    # Verify directories were checked
    mock_log_dir.is_dir.assert_called()
    mock_indexer_dir.is_dir.assert_called()
    mock_manager_dir.is_dir.assert_called()
    mock_agent_dir.is_dir.assert_called()
    mock_dashboard_dir.is_dir.assert_called()

    # Verify rglob was called on existing directories
    mock_log_dir.rglob.assert_called_once_with("*")
    mock_indexer_dir.rglob.assert_called_once_with("*")
    mock_agent_dir.rglob.assert_called_once_with("*")

    # Verify files were opened and truncated
    assert mock_file_open.call_count == 2  # Only for files, not subdirs
    mock_file_open.assert_any_call(mock_file1, "w")
    mock_file_open.assert_any_call(mock_file2, "w")

    # Verify truncate was called
    mock_file_handle = mock_file_open.return_value.__enter__.return_value
    assert mock_file_handle.truncate.call_count == 2


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.clean_generated_logs")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.post_conf_deactivate_cloud_init")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.post_conf_delete_generated_network_files")
def test_post_conf_clean(
    mock_post_conf_delete_generated_network_files,
    mock_post_conf_deactivate_cloud_init,
    mock_clean_generated_logs,
    mock_run_command,
):
    post_conf_clean()

    mock_post_conf_deactivate_cloud_init.assert_called_once()
    mock_post_conf_delete_generated_network_files.assert_called_once()
    mock_clean_generated_logs.assert_called_once()

    mock_run_command.assert_any_call("cat /dev/null > ~/.bash_history && history -c")

    mock_run_command.assert_any_call(
        [
            "sudo yum clean all",
            "sudo rm -rf /var/cache/yum/*",
        ]
    )


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.add_content_to_file")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.configure_sshd")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.post_conf_change_ssh_crypto_policies")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.Path")
def test_configure_ssh_processes_conf_files(
    mock_path_class,
    mock_post_conf_change_ssh_crypto_policies,
    mock_configure_sshd,
    mock_add_content_to_file,
    mock_run_command,
):
    """configure_ssh must call configure_sshd + add_content_to_file on every .conf file found."""
    conf_file_1 = MagicMock(name="50-cloud-init.conf")
    conf_file_2 = MagicMock(name="60-custom.conf")

    mock_sshd_config = MagicMock()
    mock_sshd_config_d = MagicMock()
    mock_sshd_config_d.is_dir.return_value = True
    mock_sshd_config_d.glob.return_value = [conf_file_1, conf_file_2]

    def path_side_effect(arg):
        if str(arg) == "/etc/ssh/sshd_config":
            return mock_sshd_config
        elif str(arg) == "/etc/ssh/sshd_config.d":
            return mock_sshd_config_d
        return MagicMock()

    mock_path_class.side_effect = path_side_effect

    configure_ssh()

    mock_post_conf_change_ssh_crypto_policies.assert_called_once()

    # configure_sshd called for main sshd_config + each .conf file
    assert mock_configure_sshd.call_count == 3
    mock_configure_sshd.assert_any_call(mock_sshd_config)
    mock_configure_sshd.assert_any_call(conf_file_1)
    mock_configure_sshd.assert_any_call(conf_file_2)

    # add_content_to_file called once per .conf file with the correct content
    assert mock_add_content_to_file.call_count == 2
    mock_add_content_to_file.assert_any_call(conf_file_1, "\nPermitRootLogin no\nPasswordAuthentication yes\n")
    mock_add_content_to_file.assert_any_call(conf_file_2, "\nPermitRootLogin no\nPasswordAuthentication yes\n")

    mock_sshd_config_d.glob.assert_called_once_with("*.conf")


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.add_content_to_file")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.configure_sshd")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.post_conf_change_ssh_crypto_policies")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.Path")
def test_configure_ssh_skips_conf_files_when_no_sshd_config_d(
    mock_path_class,
    mock_post_conf_change_ssh_crypto_policies,
    mock_configure_sshd,
    mock_add_content_to_file,
    mock_run_command,
):
    """When sshd_config.d does not exist, only the main sshd_config must be processed."""
    mock_sshd_config = MagicMock()
    mock_sshd_config_d = MagicMock()
    mock_sshd_config_d.is_dir.return_value = False

    def path_side_effect(arg):
        if str(arg) == "/etc/ssh/sshd_config":
            return mock_sshd_config
        elif str(arg) == "/etc/ssh/sshd_config.d":
            return mock_sshd_config_d
        return MagicMock()

    mock_path_class.side_effect = path_side_effect

    configure_ssh()

    mock_configure_sshd.assert_called_once_with(mock_sshd_config)
    mock_add_content_to_file.assert_not_called()
    mock_sshd_config_d.glob.assert_not_called()


@pytest.mark.parametrize("wait_for_sync", [True, False])
def test_clean_build_indices(mock_subprocess_run, wait_for_sync):
    mock_subprocess_run.return_value = MagicMock(returncode=0)

    clean_build_indices(wait_for_sync=wait_for_sync)

    # The output is not captured, so the progress lines of the wait keep the build SSH session busy.
    mock_subprocess_run.assert_called_once_with(
        clean_build_indices_command(wait_for_sync=wait_for_sync), shell=True, check=False
    )


def test_clean_build_indices_fail(mock_subprocess_run):
    # A refused delete or an index left must not ship the build's indices silently.
    mock_subprocess_run.return_value = MagicMock(returncode=1)

    with pytest.raises(RuntimeError, match="exit 1"):
        clean_build_indices()


def test_purge_build_credentials(mock_run_command):
    mock_run_command.return_value = (["Build-time credentials, certificates and CA removed"], [""], [0])

    purge_build_credentials()

    mock_run_command.assert_called_once_with(purge_build_credentials_command(), output=True)


def test_purge_build_credentials_fail(mock_run_command):
    mock_run_command.return_value = ([""], ["ERROR: the image still holds material resolved at build time"], [1])

    with pytest.raises(RuntimeError, match="the image still holds material resolved at build time"):
        purge_build_credentials()


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.clean_build_indexer_node")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.clean_build_engine_iocs")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.zero_fill_free_space")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.generalize_image")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.steps_system_config")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.steps_clean")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.post_conf_create_network_config")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.configure_ssh")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.post_conf_clean")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.clean_build_indices")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.purge_build_credentials")
def test_main(
    mock_purge_build_credentials,
    mock_clean_build_indices,
    mock_post_conf_clean,
    mock_configure_ssh,
    mock_post_conf_create_network_config,
    mock_steps_clean,
    mock_steps_system_config,
    mock_generalize_image,
    mock_zero_fill_free_space,
    mock_clean_build_engine_iocs,
    mock_clean_build_indexer_node,
    mock_run_command,
):
    manager = MagicMock()
    manager.attach_mock(mock_clean_build_engine_iocs, "clean_build_engine_iocs")
    manager.attach_mock(mock_clean_build_indexer_node, "clean_build_indexer_node")
    manager.attach_mock(mock_purge_build_credentials, "purge_build_credentials")
    manager.attach_mock(mock_zero_fill_free_space, "zero_fill_free_space")
    manager.attach_mock(mock_post_conf_clean, "post_conf_clean")
    manager.attach_mock(mock_generalize_image, "generalize_image")
    manager.attach_mock(mock_clean_build_indices, "clean_build_indices")
    manager.attach_mock(mock_run_command, "run_command")

    main()

    # Cleaned once the first content sync ended, then checked again right before the indexer stops.
    indexer_steps = [
        c
        for c in manager.mock_calls
        if c[0] == "clean_build_indices"
        or c in (call.run_command("bash /usr/share/wazuh-indexer/bin/indexer-security-init.sh -ho 127.0.0.1"),)
        or (c[0] == "run_command" and c.args and "systemctl stop wazuh-indexer wazuh-dashboard" in c.args[0])
    ]
    assert indexer_steps[:3] == [
        call.clean_build_indices(),
        call.run_command("bash /usr/share/wazuh-indexer/bin/indexer-security-init.sh -ho 127.0.0.1"),
        call.clean_build_indices(wait_for_sync=False),
    ]
    assert indexer_steps[3][0] == "run_command"

    # The Engine runs inside the indexer, so its IoC data is removed once the indexer is stopped, and so is
    # the node data with the cluster UUID and the node ID.
    stop = manager.mock_calls.index(indexer_steps[3])
    assert manager.mock_calls[stop + 1 : stop + 4] == [
        call.clean_build_engine_iocs(),
        call.clean_build_indexer_node(),
        call.purge_build_credentials(),
    ]

    # The zeros go after every other cleanup, and generalize_image expires the build's login, so nothing runs after it.
    assert manager.mock_calls[-3:] == [call.post_conf_clean(), call.zero_fill_free_space(), call.generalize_image()]

    mock_steps_system_config.assert_called_once()

    mock_run_command.assert_any_call("systemctl stop wazuh-manager")
    mock_run_command.assert_any_call("systemctl stop wazuh-agent")

    mock_run_command.assert_any_call("bash /usr/share/wazuh-indexer/bin/indexer-security-init.sh -ho 127.0.0.1")

    mock_run_command.assert_any_call(
        [
            "systemctl stop wazuh-indexer wazuh-dashboard",
            "systemctl disable wazuh-indexer",
            "systemctl disable wazuh-manager",
            "systemctl disable wazuh-agent",
            "systemctl disable wazuh-dashboard",
        ]
    )

    mock_purge_build_credentials.assert_called_once()
    mock_steps_clean.assert_called_once()

    mock_post_conf_create_network_config.assert_called_once()
    mock_configure_ssh.assert_called_once()
    mock_post_conf_clean.assert_called_once()


def _generalized_root(tmp_path, root_hash="!$6$x", wazuh_user_last_change="0", **extra):
    for rel, content in {
        "etc/machine-id": "",
        "etc/passwd": "root:x:0:0::/root:/bin/bash\nwazuh-user:x:1000:1000::/home/wazuh-user:/bin/bash\n",
        "etc/shadow": f"root:{root_hash}:20000:0:99999:7:::\nwazuh-user:$6$y:{wazuh_user_last_change}:0:99999:7:::\n",
        "etc/sudoers.d/wazuh-user": "wazuh-user ALL=(ALL) NOPASSWD: ALL\n",
        "etc/ssh/sshd_config": "",
        **extra,
    }.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(content)
    return tmp_path


@pytest.mark.parametrize("root_hash", ["!$6$x", "*"])
def test_generalize_image(tmp_path, mock_run_command, root_hash):
    generalize_image(root=_generalized_root(tmp_path, root_hash=root_hash))

    commands = mock_run_command.call_args.args[0]
    assert commands[-1] == "chage -d 0 wazuh-user"
    assert "truncate -s 0 /etc/machine-id" in commands
    assert "passwd -l root" in commands


@pytest.mark.parametrize(
    "kwargs, error",
    [
        ({"home/wazuh-user/.ssh/authorized_keys": "ssh-rsa AAAA vagrant"}, "authorized_keys left"),
        ({"etc/ssh/ssh_host_ecdsa_key": "key"}, "SSH host keys left"),
        ({"etc/machine-id": "2871ce847a65"}, "machine-id is not empty"),
        ({"etc/sudoers.d/90-cloud-init-users": "ec2-user ALL=(ALL) NOPASSWD:ALL\n"}, "ec2-user is still in"),
        ({"root_hash": "$6$wazuh"}, "root password is not locked"),
        ({"wazuh_user_last_change": "20000"}, "wazuh-user password is not expired"),
    ],
)
def test_generalize_image_fails_on_leftovers(tmp_path, mock_run_command, kwargs, error):
    with pytest.raises(RuntimeError, match=error):
        generalize_image(root=_generalized_root(tmp_path, **kwargs))


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.run_command")
def test_clean_build_engine_iocs(mock_run_command):
    mock_run_command.return_value = ([""], [""], [0])

    clean_build_engine_iocs()

    mock_run_command.assert_called_once_with(clean_build_engine_iocs_command(), output=True)


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.run_command")
def test_clean_build_engine_iocs_fail(mock_run_command):
    mock_run_command.return_value = ([""], ["ERROR: wazuh-indexer is running"], [1])

    with pytest.raises(RuntimeError, match="wazuh-indexer is running"):
        clean_build_engine_iocs()


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.run_command")
def test_clean_build_indexer_node(mock_run_command):
    mock_run_command.return_value = ([""], [""], [0])

    clean_build_indexer_node()

    mock_run_command.assert_called_once_with(clean_build_indexer_node_command(), output=True)


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.run_command")
def test_clean_build_indexer_node_fail(mock_run_command):
    mock_run_command.return_value = ([""], ["ERROR: wazuh-indexer is running"], [1])

    with pytest.raises(RuntimeError, match="wazuh-indexer is running"):
        clean_build_indexer_node()


def _write_until_full(blocks_before_full, error=errno.ENOSPC):
    real_write = os.write
    calls = {"n": 0}

    def fake_write(fd, data):
        calls["n"] += 1
        if calls["n"] > blocks_before_full:
            raise OSError(error, os.strerror(error))
        return real_write(fd, data)

    return fake_write


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.os.sync")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.os.fsync")
def test_zero_fill_free_space(mock_fsync, mock_sync, tmp_path):
    fill_file = tmp_path / "zero-fill"

    with patch("configurer.ova.ova_post_configurer.ova_post_configurer.os.write", side_effect=_write_until_full(3)):
        zero_fill_free_space(fill_file=fill_file)

    # A full disk is the expected end: the zeros are flushed before the file is removed.
    mock_fsync.assert_called_once()
    assert not fill_file.exists()
    mock_sync.assert_called_once()


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.logger")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.os.sync")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.os.fsync")
def test_zero_fill_free_space_reports_progress(mock_fsync, mock_sync, mock_logger, tmp_path):
    with patch("configurer.ova.ova_post_configurer.ova_post_configurer.os.write", side_effect=_write_until_full(3)):
        zero_fill_free_space(fill_file=tmp_path / "zero-fill", report_seconds=0)

    # A line per block here, one a minute in the build: they keep its SSH session busy.
    progress = [c for c in mock_logger.debug.call_args_list if "GiB of zeros written" in c.args[0]]
    assert len(progress) == 3


@patch("configurer.ova.ova_post_configurer.ova_post_configurer.os.sync")
@patch("configurer.ova.ova_post_configurer.ova_post_configurer.os.fsync")
def test_zero_fill_free_space_fail(mock_fsync, mock_sync, tmp_path):
    fill_file = tmp_path / "zero-fill"

    with (
        patch(
            "configurer.ova.ova_post_configurer.ova_post_configurer.os.write",
            side_effect=_write_until_full(2, errno.EIO),
        ),
        pytest.raises(OSError, match="Input/output error"),
    ):
        zero_fill_free_space(fill_file=fill_file)

    # Any other error fails the build, and the file is removed anyway so the disk is not left full.
    mock_fsync.assert_not_called()
    assert not fill_file.exists()
