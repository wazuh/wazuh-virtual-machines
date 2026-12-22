from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

import paramiko

from configurer.ami.ami_post_configurer.create_service_directory import create_directory_structure, generate_yaml
from configurer.core.utils import purge_build_credentials_command
from configurer.core.utils.indexer_cleanup import (
    clean_build_engine_iocs_command,
    clean_build_indexer_node_command,
    clean_build_indices_command,
)
from generic import exec_command, exec_command_with_status, modify_file, remote_connection
from models import Inventory
from utils import Logger, RemoteDirectories

logger = Logger("AmiPostConfigurer")


@dataclass
class AmiPostConfigurer:
    inventory: Inventory
    environment_name: str = "customizer-env"
    enviroment_python_version: str = "3.11"
    custom_env_dependencies: ClassVar[list[str]] = [
        "pydantic",
        "pyyaml",
        "paramiko",
    ]
    custom_dir_name: str = "wazuh-ami-customizer"
    custom_dir_base_path: str = "/etc"
    cloud_instances_path: Path = Path("/var/lib/cloud/instances")
    journal_logs_path: Path = Path("/var/log/journal")
    journald__config_file_path: Path = Path("/etc/systemd/journald.conf")
    log_directory_path: Path = Path("/var/log")
    wazuh_indexer_log_path: Path = Path("/var/log/wazuh-indexer")
    wazuh_manager_log_path: Path = Path("/var/wazuh-manager/logs")
    wazuh_agent_log_path: Path = Path("/var/ossec/logs")
    wazuh_dashboard_log_path: Path = Path("/var/log/wazuh-dashboard")

    @remote_connection
    def post_customize(self, client: paramiko.SSHClient | None = None) -> None:
        """
        Perform post-customization tasks on an AMI instance using an SSH client.

        This method executes a series of operations to prepare the AMI instance
        for deployment. It requires an active SSH client connection to perform
        the tasks remotely.

        Tasks performed:
            - Creation of a custom directory to store the necessary files for the execution
              of the service that will create the custom certs for each instance.
            - Set up python environment located in the custom directory that will be used for the
              certificates creation service.
            - Stop Wazuh manager, indexer, and dashboard services.
            - Remove every credential, certificate and CA resolved at build time, so that no two
              instances launched from the AMI share any of them.
            - Change SSH port to the default value.
            - Clean up cloud instance files, journal logs, yum cache, and logout files.
            - Enable journal log storage.
            - Remove generated logs, command history, and authorized keys.
            - Clean up the Wazuh configuration directory.
            - Empty the machine-id, so each instance generates its own on first boot.

        Args:
            client (paramiko.SSHClient | None): The SSH client used to connect to
                the AMI instance.

        Returns:
            None
        """

        if client is None:
            raise Exception("SSH client is not connected")

        logger.debug_title("AMI post configuration")

        self.create_custom_dir(client=client)
        self.create_certs_env(client=client)
        self.stop_wazuh_agent(client=client)
        self.stop_wazuh_manager(client=client)
        self.stop_wazuh_indexer(client=client)
        self.stop_wazuh_dashboard(client=client)
        self.purge_build_credentials(client=client)
        self.change_ssh_port_to_default(client=client)
        self.clean_cloud_instance_files(client=client)
        self.clean_journal_logs(client=client)
        self.clean_yum_cache(client=client)
        self.clean_logout_files(client=client)
        self.enable_journal_log_storage(client=client)
        self.clean_generated_logs(client=client)
        self.clean_history(client=client)
        self.clean_authorized_keys(client=client)
        self.clean_wazuh_configure_directory(client=client)
        self.clean_machine_id(client=client)

        logger.info_success("AMI post configuration completed successfully")

    def create_custom_dir(self, client: paramiko.SSHClient) -> None:
        """
        Creates a custom directory structure on a remote machine using a predefined template.

        This method generates a directory structure based on a YAML template file and
        creates it on the remote machine using the provided SSH client.
        Here will be stored the necessary files for the execution of the service that will
        create the custom certs for each instance.

        Args:
            client (paramiko.SSHClient): An active SSH client used to connect to the remote machine.

        Returns:
            None
        """

        script_dir = Path(__file__).resolve().parent / "templates"
        context = {}
        directory_template = generate_yaml(
            context=context,
            template_dir=str(script_dir),
            template_file="ami_custom_service_directory.j2",
        )

        create_directory_structure(
            base_path=self.custom_dir_base_path,
            directory_template=directory_template,
            remote_user=self.inventory.ansible_user,
            client=client,
        )

    def create_certs_env(self, client: paramiko.SSHClient) -> None:
        """
        Creates a custom Python virtual environment on a remote machine via SSH.

        This method installs the specified Python version, creates a virtual environment,
        upgrades pip, and installs the required dependencies in the virtual environment.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Returns:
            None
        '"""

        logger.debug("Creating custom environment")

        command = f"""
        sudo dnf install -y python{self.enviroment_python_version}
        sudo python{self.enviroment_python_version} -m venv {self.custom_dir_base_path}/{self.custom_dir_name}/{self.environment_name}
        sudo {self.custom_dir_base_path}/{self.custom_dir_name}/{self.environment_name}/bin/pip install --upgrade pip
        sudo {self.custom_dir_base_path}/{self.custom_dir_name}/{self.environment_name}/bin/pip install {" ".join(self.custom_env_dependencies)}
        """

        _, error_output = exec_command(command=command, client=client)
        # Check if the command actually failed by looking at the exit code or critical error patterns
        # DNF warnings (like new version availability) should not be treated as errors
        if error_output and any(pattern in error_output.lower() for pattern in ["error:", "failed", "fatal"]):
            logger.error("Error creating the custom environment")
            raise RuntimeError(f"Error creating the custom environment: {error_output}")
        logger.info_success("Custom environment created successfully")

    def stop_service(self, service_name: str, client: paramiko.SSHClient) -> None:
        """
        Stop a systemd service.

        Args:
            service_name (str): The name of the service to stop.
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Returns:
            None
        """

        logger.debug(f"Stopping {service_name} service")

        command = f"sudo systemctl stop {service_name}"
        _, error_output = exec_command(command=command, client=client)
        if error_output:
            logger.error(f"Error stopping the {service_name} service")
            raise RuntimeError(f"Error stopping the {service_name} service: {error_output}")

        logger.info_success(f"{service_name} service stopped successfully")

    def disable_service(self, service_name: str, client: paramiko.SSHClient) -> None:
        """
        Disable a systemd service so it does not start on the first boot of the deployed instance.

        Every Wazuh service must be left disabled in the image. The AMI customizer runs from a timer
        set to OnBootSec=10s and starts by stopping the Wazuh services, so a service still enabled
        races the customizer: systemd only runs ExecStop once a unit reached the active state, and a
        stop issued while it is still activating skips it. With the KillMode=process the Wazuh units
        use, every daemon already spawned then survives the stop and keeps its sockets bound, which
        breaks the daemons the customizer starts afterwards. The customizer enables each service
        again once it has finished configuring it.

        Args:
            service_name (str): The name of the service to disable.
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Returns:
            None
        """

        logger.debug(f"Disabling {service_name} service")

        command = f"sudo systemctl --quiet disable {service_name}"
        _, error_output = exec_command(command=command, client=client)
        if error_output:
            logger.error(f"Error disabling the {service_name} service")
            raise RuntimeError(f"Error disabling the {service_name} service: {error_output}")

        logger.info_success(f"{service_name} service disabled successfully")

    def stop_wazuh_manager(self, client: paramiko.SSHClient) -> None:
        """
        Stop and disable the Wazuh manager service.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Returns:
            None
        """

        self.stop_service("wazuh-manager", client=client)
        self.disable_service("wazuh-manager", client=client)

    def clean_build_indices(self, client: paramiko.SSHClient, wait_for_sync: bool = True) -> None:
        """
        Remove the indexer data the build created, with the indexer running.

        Runs clean-build-indices.sh: it waits for the first content sync of the indexer to end, deletes
        the indices and data streams the build created (the Security Analytics detectors and their
        Alerting monitors included), and fails if any of them is left.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.
            wait_for_sync (bool): Wait for the first content sync to end before deleting. False for a run
                after an earlier one already waited.

        Raises:
            RuntimeError: If a delete fails or an index created at build time is left.
        """

        logger.debug("Deleting the indices created at build time")

        output, error_output, returncode = exec_command_with_status(
            command=clean_build_indices_command(wait_for_sync=wait_for_sync), client=client
        )
        if returncode != 0:
            logger.error("Error deleting the indices created at build time")
            raise RuntimeError(
                f"Error deleting the indices created at build time: {error_output.strip() or output.strip()}"
            )

        logger.debug(output.strip())
        logger.info_success("Indices created at build time deleted")

    def run_security_init_script(self, client: paramiko.SSHClient) -> None:
        """
        Run the indexer security init script.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Returns:
            None
        """

        logger.debug("Running indexer security init script")

        command = "sudo /usr/share/wazuh-indexer/bin/indexer-security-init.sh"
        _, error_output = exec_command(command=command, client=client)
        if error_output:
            logger.error("Error running the indexer security init script")
            raise RuntimeError(f"Error running the indexer security init script: {error_output}")

        logger.debug("Indexer security init script executed successfully")

    def stop_wazuh_indexer(self, client: paramiko.SSHClient) -> None:
        """
        Stop and disable the Wazuh indexer service. Before stopping, it deletes the indices created at build time,
        runs the security init script, and checks the indices again. After stopping, it removes the IoC data of
        the indexer's Engine and the indexer's node data, with its cluster UUID and node ID.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Returns:
            None
        """

        self.clean_build_indices(client=client)
        self.run_security_init_script(client=client)
        # Checked again right before the indexer stops, so nothing created meanwhile is left.
        self.clean_build_indices(client=client, wait_for_sync=False)
        self.stop_service("wazuh-indexer", client=client)
        self.clean_build_engine_iocs(client=client)
        self.clean_build_indexer_node(client=client)
        self.disable_service("wazuh-indexer", client=client)

    def clean_build_engine_iocs(self, client: paramiko.SSHClient) -> None:
        """
        Remove the IoC data that the indexer's Engine stored at build time, with the indexer stopped.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Raises:
            RuntimeError: If the indexer is still running or a file cannot be removed.
        """

        logger.debug("Removing the IoC data of the indexer's Engine")

        output, error_output, returncode = exec_command_with_status(
            command=clean_build_engine_iocs_command(), client=client
        )
        if returncode != 0:
            raise RuntimeError(
                f"Error removing the IoC data of the indexer's Engine: {error_output.strip() or output.strip()}"
            )

        logger.info_success("IoC data of the indexer's Engine removed")

    def clean_build_indexer_node(self, client: paramiko.SSHClient) -> None:
        """
        Remove the node data the indexer wrote at build time, with the indexer stopped, so each instance's
        indexer creates its own cluster UUID and node ID on first boot.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Raises:
            RuntimeError: If the indexer is still running or the directory cannot be removed.
        """

        logger.debug("Removing the node data of the indexer")

        output, error_output, returncode = exec_command_with_status(
            command=clean_build_indexer_node_command(), client=client
        )
        if returncode != 0:
            raise RuntimeError(f"Error removing the node data of the indexer: {error_output.strip() or output.strip()}")

        logger.info_success("Node data of the indexer removed")

    def purge_build_credentials(self, client: paramiko.SSHClient) -> None:
        """
        Remove every credential, certificate and CA the build resolved, with every service stopped.

        Runs purge-build-credentials.sh: each package's `resolve-credentials --clear` removes what it
        made at build time (CA, pairs, export/, passwords), the JWT signing keypair is removed
        (workaround), and the script fails if anything is left or /etc/wazuh exists. The first boot
        of each instance then runs every package's `--install` again.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Raises:
            RuntimeError: If any step fails or anything resolved at build time is left in the image.
        """

        logger.debug("Removing the credentials, certificates and CA resolved at build time")

        output, error_output, returncode = exec_command_with_status(
            command=purge_build_credentials_command(), client=client
        )
        if returncode != 0:
            logger.error("Error removing the build-time credentials")
            raise RuntimeError(f"Error removing the build-time credentials: {error_output.strip() or output.strip()}")

        logger.info_success("Build-time credentials, certificates and CA removed")

    def stop_wazuh_agent(self, client: paramiko.SSHClient) -> None:
        """
        Stop and disable the Wazuh agent service.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Returns:
            None
        """

        self.stop_service("wazuh-agent", client=client)
        self.disable_service("wazuh-agent", client=client)

    def stop_wazuh_dashboard(self, client: paramiko.SSHClient) -> None:
        """
        Stop and disable the Wazuh dashboard service and disable it from starting on boot.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Returns:
            None
        """

        self.stop_service("wazuh-dashboard", client=client)
        self.disable_service("wazuh-dashboard", client=client)

    def change_ssh_port_to_default(self, client: paramiko.SSHClient) -> None:
        """
        Change the SSH port to the default port (22).

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Returns:
            None
        """

        logger.debug("Changing SSH port to default (22)")

        # Comment out any Port directive in main sshd_config
        replacements = [
            (r"Port \d+", "#Port 22"),
        ]
        modify_file(
            filepath=Path("/etc/ssh/sshd_config"),
            replacements=replacements,
            client=client,
        )

        command = "sudo systemctl restart sshd.service"
        _, error_output = exec_command(command=command, client=client)
        if error_output:
            logger.error("Error restarting the SSH service")
            raise RuntimeError(f"Error restarting the SSH service: {error_output}")

        logger.info_success("SSH port changed to default successfully")

    def clean_cloud_instance_files(self, client: paramiko.SSHClient) -> None:
        """
        Clean up files and directories related to the cloud instance.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Returns:
            None
        """

        logger.debug("Cleaning up cloud instance files")
        command = f"[ -d {self.cloud_instances_path} ] && sudo rm -rf {self.cloud_instances_path}/*"
        _, error_output = exec_command(command=command, client=client)
        if error_output:
            logger.error("Error cleaning up cloud instance files")
            raise RuntimeError(f"Error cleaning up cloud instance files: {error_output}")

        logger.info_success("Cloud instance files cleaned up successfully")

    def clean_journal_logs(self, client: paramiko.SSHClient) -> None:
        """
        Clean up journal logs. This method removes all files in the journal logs directory.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Returns:
            None
        """

        logger.debug("Cleaning up journal logs")
        command = f"[ -d {self.journal_logs_path} ] && sudo rm -rf {self.journal_logs_path}/*"
        _, error_output = exec_command(command=command, client=client)
        if error_output:
            logger.error("Error cleaning up journal logs")
            raise RuntimeError(f"Error cleaning up journal logs: {error_output}")

        logger.info_success("Journal logs cleaned up successfully")

    def clean_yum_cache(self, client: paramiko.SSHClient) -> None:
        """
        Clean up the yum cache.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Returns:
            None
        """

        logger.debug("Cleaning up yum cache")
        command = "sudo dnf clean all"
        _, error_output = exec_command(command=command, client=client)
        if error_output:
            logger.error("Error cleaning up yum cache")
            raise RuntimeError(f"Error cleaning up yum cache: {error_output}")

        logger.info_success("Yum cache cleaned up successfully")

    def clean_logout_files(self, client: paramiko.SSHClient) -> None:
        """
        Clean up logout files from the root and wazuh users.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Returns:
            None
        """

        logger.debug("Cleaning up logout files")
        command = f"""
        echo '' | sudo tee /home/{self.inventory.ansible_user}/.bash_logout > /dev/null
        echo '' | sudo tee /root/.bash_logout > /dev/null
        """
        _, error_output = exec_command(command=command, client=client)
        if error_output:
            logger.error("Error cleaning up logout files")
            raise RuntimeError(f"Error cleaning up logout files: {error_output}")

        logger.info_success("Logout files cleaned up successfully")

    def enable_journal_log_storage(self, client: paramiko.SSHClient) -> None:
        """
        Enables journal log storage by modifying the journald configuration file.

        This method updates the journald configuration file to enable log storage
        by replacing specific configuration lines.

        Args:
            client (paramiko.SSHClient): An SSH client instance used to connect to
                the remote system and modify the configuration file.

        Returns:
            None
        """

        logger.debug("Enabling journal log storage")
        replacements = [
            ("Storage=none", "#Storage=auto"),
            ("ForwardToSyslog=yes", "#ForwardToSyslog=yes"),
        ]
        modify_file(
            filepath=self.journald__config_file_path,
            replacements=replacements,
            client=client,
        )

        logger.info_success("Journal log storage enabled successfully")

    def clean_generated_logs(self, client: paramiko.SSHClient) -> None:
        """
        Cleans up generated log files during the configuration in specified directories by truncating their contents.

        This method checks if the specified log directories exist and contain files. If so, it
        truncates the contents of all files within those directories to free up space while
        retaining the file structure.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on a remote server.

        Returns:
            None
        """

        logger.debug(f'Cleaning up generated logs in "{self.log_directory_path}"')

        command = f"""
            if sudo [ -d {self.log_directory_path} ] && sudo find {self.log_directory_path} -type f | read; then
                sudo find {self.log_directory_path} -type f -exec truncate -s 0 {{}} \\;
            fi
            if sudo [ -d {self.wazuh_indexer_log_path} ] && sudo find {self.wazuh_indexer_log_path} -type f | read; then
                sudo find {self.wazuh_indexer_log_path} -type f -exec truncate -s 0 {{}} \\;
            fi
            if sudo [ -d {self.wazuh_manager_log_path} ] && sudo find {self.wazuh_manager_log_path} -type f | read; then
                sudo find {self.wazuh_manager_log_path} -type f -exec truncate -s 0 {{}} \\;
            fi
            if sudo [ -d {self.wazuh_agent_log_path} ] && sudo find {self.wazuh_agent_log_path} -type f | read; then
                sudo find {self.wazuh_agent_log_path} -type f -exec truncate -s 0 {{}} \\;
            fi
            if sudo [ -d {self.wazuh_dashboard_log_path} ] && sudo find {self.wazuh_dashboard_log_path} -type f | read; then
                sudo find {self.wazuh_dashboard_log_path} -type f -exec truncate -s 0 {{}} \\;
            fi
        """

        _, error_output = exec_command(command=command, client=client)
        if error_output:
            logger.error("Error cleaning up generated logs")
            raise RuntimeError(f"Error cleaning up generated logs: {error_output}")

        logger.info_success("Generated logs cleaned up successfully")

    def clean_history(self, client: paramiko.SSHClient) -> None:
        """
        Cleans up the bash history files for both the root user and the wazuh user.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the
                                         remote machine.
        Returns:
            None
        """

        logger.debug("Cleaning up history files")

        command = f"""
            echo '' | sudo tee /home/{self.inventory.ansible_user}/.bash_history > /dev/null
            echo '' | sudo tee /root/.bash_history > /dev/null
        """
        _, error_output = exec_command(command=command, client=client)
        if error_output:
            logger.error("Error cleaning up history files")
            raise RuntimeError(f"Error cleaning up history files: {error_output}")

        logger.info_success("History files cleaned up successfully")

    def clean_authorized_keys(self, client: paramiko.SSHClient) -> None:
        """
        Cleans up the authorized_keys files for both the wazuh user and the root user.

        This method removes all existing SSH authorized keys by overwriting their
        `authorized_keys` files with empty content.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute the cleanup commands
                                         on the remote machine.

        Returns:
            None
        """

        logger.debug("Cleaning up authorized keys")

        command = f"""
            echo '' | sudo tee /home/{self.inventory.ansible_user}/.ssh/authorized_keys > /dev/null
            echo '' | sudo tee /root/.ssh/authorized_keys > /dev/null
        """
        _, error_output = exec_command(command=command, client=client)
        if error_output:
            logger.error("Error cleaning up authorized keys")
            raise RuntimeError(f"Error cleaning up authorized keys: {error_output}")

        logger.info_success("Authorized keys cleaned up successfully")

    def clean_wazuh_configure_directory(self, client: paramiko.SSHClient) -> None:
        """
        Cleans up the Wazuh configuration directory that was created during the provision process.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute the
                cleanup command on the remote machine.

        Returns:
            None
        """

        logger.debug("Cleaning up Wazuh configure directory")

        command = f"sudo rm -rf {RemoteDirectories.WAZUH_ROOT_DIR}"
        _, error_output = exec_command(command=command, client=client)
        if error_output:
            logger.error(f"Error cleaning up Wazuh configure directory {RemoteDirectories.WAZUH_ROOT_DIR}")
            raise RuntimeError(
                f"Error cleaning up Wazuh configure directory {RemoteDirectories.WAZUH_ROOT_DIR}: {error_output}"
            )

        logger.info_success("Wazuh configure directory cleaned up successfully")

    def clean_machine_id(self, client: paramiko.SSHClient) -> None:
        """
        Empty /etc/machine-id, so each instance launched from the AMI generates its own on first boot.

        It is the last step: the workflow stops the instance and creates the image without a reboot in between, so
        nothing writes the file again before the first boot of each instance.

        Args:
            client (paramiko.SSHClient): An active SSH client used to execute commands on the remote machine.

        Raises:
            RuntimeError: If the machine-id cannot be emptied.
        """

        logger.debug("Emptying the machine-id")

        # Emptied, not removed, as generalize_image() does in the OVA: an empty machine-id makes systemd generate and
        # commit a new one on first boot, while a missing (or "uninitialized", what `cloud-init clean --machine-id`
        # leaves) one triggers the first-boot semantics, `systemctl preset-all` included, which would enable the
        # services left disabled on purpose for wazuh-ami-customizer.
        command = """
            sudo truncate -s 0 /etc/machine-id
            [ -L /var/lib/dbus/machine-id ] || sudo rm -f /var/lib/dbus/machine-id
            test ! -s /etc/machine-id
        """
        output, error_output, returncode = exec_command_with_status(command=command, client=client)
        if returncode != 0:
            raise RuntimeError(f"Error emptying the machine-id: {error_output.strip() or output.strip()}")

        logger.info_success("Machine-id emptied")
