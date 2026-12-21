## [v5.0.0]

### Added


| Issue | Comment |
| - | - |
| [#1091](https://github.com/wazuh/wazuh-virtual-machines/issues/1091) | Document the Wazuh indexer setup configuration file in the AMI and OVA configuration and upgrade guides |
| [#1017](https://github.com/wazuh/wazuh-virtual-machines/pull/1017) | Check the signature of the Wazuh packages before installing them in the AMI and OVA, with `--skip-signature-check` for unsigned development packages |
| [#991](https://github.com/wazuh/wazuh-virtual-machines/issues/991) | Add AMI dashboard access instructions and link the official upgrade, configuration and password management guides |
| [#957](https://github.com/wazuh/wazuh-virtual-machines/issues/957) | Provision the agent listener certificate in the OVA and AMI, and reissue it at first boot |
| [#944](https://github.com/wazuh/wazuh-virtual-machines/issues/944) | Provision the pre-installed agent's manager CA in AMI/OVA post-configuration |
| [#929](https://github.com/wazuh/wazuh-virtual-machines/issues/929) | Fix unified agent connection URL |
| [#807](https://github.com/wazuh/wazuh-virtual-machines/issues/807) | Add bump-issue-link support for Revert Stage Bump in wazuh-virtual-machines |
| [#835](https://github.com/wazuh/wazuh-virtual-machines/pull/835) | Add integration test module docs |
| [#773](https://github.com/wazuh/wazuh-virtual-machines/pull/773) | Add purpose input to the build ami workflow |
| [#734](https://github.com/wazuh/wazuh-virtual-machines/issues/734) | Update OVA documentation to include the download URL |
| [#759](https://github.com/wazuh/wazuh-virtual-machines/pull/759) | Add open and reopened types for pull requests trigger in check_unit_tests workflow |
| [#716](https://github.com/wazuh/wazuh-virtual-machines/issues/716) | Update os.yml file with the latest stage AMIs |
| [#755](https://github.com/wazuh/wazuh-virtual-machines/issues/755) | Add a new tag attribute to the AMI builder process |
| [#691](https://github.com/wazuh/wazuh-virtual-machines/issues/691) | Change the key of the generated `.box` sha512 URI in OVA generate workflow |
| [#673](https://github.com/wazuh/wazuh-virtual-machines/issues/673) | Support Revert bump functionality in wazuh-virtual-machines |
| [#642](https://github.com/wazuh/wazuh-virtual-machines/issues/642) | Add `--set-as-main` flag support to repository bumper — `wazuh-virtual-machines` |
| [#427](https://github.com/wazuh/wazuh-virtual-machines/issues/427) | Share AMI with `wazuh-dev` and `xdrsiem-dev` AWS accounts |
| [#628](https://github.com/wazuh/wazuh-virtual-machines/issues/628) | Environment selection for local OVA builds and AL2023 box integration |
| [#571](https://github.com/wazuh/wazuh-virtual-machines/issues/571) | Development - Separate Agent/Manager - VMs - Update documentation |
| [#570](https://github.com/wazuh/wazuh-virtual-machines/issues/570) | Development - Separate Agent/Manager - VMs - Ensure the Wazuh agent is stopped in the AMI customization process |
| [#568](https://github.com/wazuh/wazuh-virtual-machines/issues/568) | Development - Separate Agent/Manager - VMs - Add Wazuh agent clean up in the AMI `post configurer` module |
| [#596](https://github.com/wazuh/wazuh-virtual-machines/issues/596) | URL presigned file -  Verify that the OVA and AMI packages comply with the development naming convention. |
| [#567](https://github.com/wazuh/wazuh-virtual-machines/issues/567) | Development - Separate Agent/Manager - VMs - Configure the Wazuh agent in the `core configurer` module |
| [#566](https://github.com/wazuh/wazuh-virtual-machines/issues/566) | Development - Separate Agent/Manager - VMs - Add the Wazuh agent installation in the provisioner module |
| [#545](https://github.com/wazuh/wazuh-virtual-machines/issues/545) | Update Ova documentation with local build |
| [#531](https://github.com/wazuh/wazuh-virtual-machines/pull/531) | Add the installation assistant tools revision in the generate presigned urls script |
| [#504](https://github.com/wazuh/wazuh-virtual-machines/issues/504) | ARM AMI - Ensure functional parity between ARM64 and AMD64 AMIs |

### Changed


| Issue | Comment |
| - | - |
| [#1109](https://github.com/wazuh/wazuh-virtual-machines/issues/1109) | Read `internal_users.yml` from the `wazuh-indexer-security` configuration directory, falling back to `opensearch-security`, when purging the build credentials of the AMI and OVA |
| [#1090](https://github.com/wazuh/wazuh-virtual-machines/issues/1090) | Move the migration from 4.x out of `upgrade.md` to its own page, `migration.md`, with the new VM and same VM paths for the AMI and the OVA, so the upgrade page covers only upgrades between 5.x releases |
| [#1085](https://github.com/wazuh/wazuh-virtual-machines/issues/1085) | Align the OVA and AMI with the removal of the manager's indexer client certificate: the manager imports only the indexer's CA and password, and the build check keeps rejecting an `indexer-connector*.pem` left by an older package |
| [#1086](https://github.com/wazuh/wazuh-virtual-machines/pull/1086) | Describe the 5.0.0 product in the docs and the builder comments without the pre-release chronology and pin the links to other Wazuh repositories to `v5.0.0` |
| [#1051](https://github.com/wazuh/wazuh-virtual-machines/issues/1051) | Align the docs with the 5.0.0 code and packages (upgrade and 4.x migration paths, dashboard certificate reissue, README), and disable the first-boot units before removing them |
| [#1039](https://github.com/wazuh/wazuh-virtual-machines/issues/1039) | Adapt the AMI and OVA to the 5.0.0 RC 2 per-package credentials: manager configuration in `/etc/wazuh-manager`, passwords read from each package's `export/credentials.env`, the pre-start reason logged when a first-boot service does not start, each package issuing its own certificates on first boot, and the certs and passwords tools no longer used or provisioned |
| [#1015](https://github.com/wazuh/wazuh-virtual-machines/issues/1015) | Name the release and its production download URL in the stage OVA metadata, mark development builds with `-dev`, remove the stage from the OVA console banner, and set the VirtualBox guest OS type to Fedora (64-bit) |
| [#1012](https://github.com/wazuh/wazuh-virtual-machines/pull/1012) | Start the OVA and AMI integration tests from PR labels |
| [#973](https://github.com/wazuh/wazuh-virtual-machines/issues/973) | Adapt AMI and OVA first boot to install-time credential generation |
| [#975](https://github.com/wazuh/wazuh-virtual-machines/issues/975) | Enroll the pre-installed agent with an enrollment token minted at first boot, instead of copying the manager's `authd.pass` |
| [#916](https://github.com/wazuh/wazuh-virtual-machines/issues/916) | Adapt the manager certificate deployment to the unified certificate layout |
| [#912](https://github.com/wazuh/wazuh-virtual-machines/pull/912) | Change Codebuild runners to Github runners |
| [#883](https://github.com/wazuh/wazuh-virtual-machines/issues/883) | Error on AMI and OVA Build |
| [#872](https://github.com/wazuh/wazuh-virtual-machines/issues/872) | Update deployment for Wazuh Indexer 5.0.0 RBAC (VMs) |
| [#859](https://github.com/wazuh/wazuh-virtual-machines/issues/859) | Modify the Wazuh indexer heap size |
| [#874](https://github.com/wazuh/wazuh-virtual-machines/pull/874) | Add new WF for changelog check |
| [#844](https://github.com/wazuh/wazuh-virtual-machines/pull/844) | Change upload and download methods |
| [#857](https://github.com/wazuh/wazuh-virtual-machines/issues/857) | Set authd password in agents installation |
| [#813](https://github.com/wazuh/wazuh-virtual-machines/pull/813) | Change file and workflow names for PR revamp. |
| [#820](https://github.com/wazuh/wazuh-virtual-machines/pull/820) | Changed runners to AWS CodeBuild for main branch |
| [#779](https://github.com/wazuh/wazuh-virtual-machines/issues/779) | Update the deleted indexes in OVA and AMI builds |
| [#679](https://github.com/wazuh/wazuh-virtual-machines/issues/679) | Change the destination path of the artifact_urls file in wazuh-virtual-machines |
| [#688](https://github.com/wazuh/wazuh-virtual-machines/issues/688) | Update the hardware required for OVA and AMI 5.0.0 |
| [#649](https://github.com/wazuh/wazuh-virtual-machines/pull/649) | Reverted PR 641. |
| [#647](https://github.com/wazuh/wazuh-virtual-machines/issues/647) | Virtual machines - Ensure correct Wazuh manager certificates ownership |
| [#640](https://github.com/wazuh/wazuh-virtual-machines/pull/640) | Change artifact suffix and prod and pre-prod urls |
| [#635](https://github.com/wazuh/wazuh-virtual-machines/issues/635) | Wazuh virtual machines - Review and update the passwords tool's naming conventions |
| [#631](https://github.com/wazuh/wazuh-virtual-machines/pull/631) | Updated wazuh-virtual-machines documentation config and tooling versions to meet new standards. |
| [#625](https://github.com/wazuh/wazuh-virtual-machines/pull/625) | Split the OVA build workflow into separate jobs and upload the Amazon Linux 2023 `.box` file to S3 next to the OVA |
| [#584](https://github.com/wazuh/wazuh-virtual-machines/issues/584) | Decouple EC2 bare metal termination from GHA workflow in OVA build and monitor termination failures via EventBridge |
| [#621](https://github.com/wazuh/wazuh-virtual-machines/pull/621) | Update artifact generation jobs to use wz-linux dedicated runner group |
| [#599](https://github.com/wazuh/wazuh-virtual-machines/issues/599) | URL presigned file - Update the Wazuh virtual machines arctifact creation workflows |
| [#569](https://github.com/wazuh/wazuh-virtual-machines/issues/569) | Development - Separate Agent/Manager - VMs - Add Wazuh agent clean up in the OVA `post configurer` module |
| [#610](https://github.com/wazuh/wazuh-virtual-machines/issues/610) | Wazuh Manager/agent Separation - Breaking changes summary |
| [#578](https://github.com/wazuh/wazuh-virtual-machines/issues/578) | Addapt Builder OVA and AMI to execute test WF |
| [#564](https://github.com/wazuh/wazuh-virtual-machines/issues/564) | Development - Separate Agent/Manager - VMs - Update the Wazuh Manager path references to `/var/wazuh-manager/` |
| [#565](https://github.com/wazuh/wazuh-virtual-machines/issues/565) | Rename the `server` references to `manager` in `config.yml`, enums, descriptions and tests |
| [#548](https://github.com/wazuh/wazuh-virtual-machines/issues/548) | Adapt the integration test module |
| [#549](https://github.com/wazuh/wazuh-virtual-machines/issues/549) | Duplicate AMI name in CreateImage in AWS EC2 |
| [#553](https://github.com/wazuh/wazuh-virtual-machines/pull/553) | Change URL sign expiration time and add debug messages |
| [#526](https://github.com/wazuh/wazuh-virtual-machines/issues/526) | Update the OVA and AMI workflow upload a latest arctifact in case of is_stage == false |
| [#516](https://github.com/wazuh/wazuh-virtual-machines/issues/516) | Adapt password change in AMI build to new restrictions |
| [#506](https://github.com/wazuh/wazuh-virtual-machines/issues/506) | ARM AMI - Update Wazuh AMI guides for ARM64 support |
| [#510](https://github.com/wazuh/wazuh-virtual-machines/pull/510) | OVA composite names update |
| [#503](https://github.com/wazuh/wazuh-virtual-machines/issues/503) | ARM AMI - Adapt Wazuh AMI generation code for ARM64 support |
| [#451](https://github.com/wazuh/wazuh-virtual-machines/issues/451) | Development - DevOps 5.0 adaptation - AMI & OVA - Update the path to the development URL file in the build workflows |
| [#450](https://github.com/wazuh/wazuh-virtual-machines/issues/450) | Development - DevOps 5.0 adaptation - AMI - Password tool development |
| [#456](https://github.com/wazuh/wazuh-virtual-machines/issues/456) | Development - DevOps 5.0 adaptation - OVA - Adapt the uploading AWS S3 path for the OVA |
| [#448](https://github.com/wazuh/wazuh-virtual-machines/issues/448) | Development - DevOps 5.0 adaptation - AMI & OVA - Update certificates in the core configurer |
| [#449](https://github.com/wazuh/wazuh-virtual-machines/issues/449) | Development - DevOps 5.0 adaptation - AMI & OVA - Update indexer indices to remove |

### Removed


| Issue | Comment |
| - | - |
| [#943](https://github.com/wazuh/wazuh-virtual-machines/issues/943) | Fix rc-local.service ova |
| [#544](https://github.com/wazuh/wazuh-virtual-machines/issues/544) | Removed obsolete OVA and AMI creation methods |

### Fixed

| Issue | Comment |
| - | - |
| [#1139](https://github.com/wazuh/wazuh-virtual-machines/issues/1139) | Empty `/etc/machine-id` at the end of the AMI build, so each instance generates its own on first boot, as the OVA build already does |
| [#1131](https://github.com/wazuh/wazuh-virtual-machines/issues/1131) | Remove the indexer node data the OVA and AMI builds leave in the image, so each VM and instance creates its own cluster UUID and node ID on first boot, and the CTI registration of one deployment no longer blocks every other |
| [#1122](https://github.com/wazuh/wazuh-virtual-machines/issues/1122) | Fill the free space of the OVA disk with zeros before the export, so the OVA does not carry the data the build deletes, and remove the IoC data that the indexer's Engine stores during the build in the OVA and AMI. The indexer cleanup of both builds also retries the requests the indexer refuses with HTTP 429 |
| [#1120](https://github.com/wazuh/wazuh-virtual-machines/issues/1120) | Stop the AMI customizer and the OVA starter from ending in a start timeout on the first boot: their cleanup no longer runs `daemon-reload` after removing their own unit files, the AMI unit files are installed with mode `0644` and the systemd directory SELinux context, and the OVA starter script moves to `/usr/libexec` so SELinux no longer confines it to `init_t` |
| [#1118](https://github.com/wazuh/wazuh-virtual-machines/issues/1118) | Wait for the first content sync of the indexer before cleaning it in the OVA and AMI builds, also delete the detection, alerting, job lock and ISM history indices it leaves, and fail the build if any of them is left |
| [#1105](https://github.com/wazuh/wazuh-virtual-machines/issues/1105) | Show the VM address in the OVA console banner, and explain in the OVA docs why the VirtualBox graphics controller is still set by hand |
| [#1076](https://github.com/wazuh/wazuh-virtual-machines/issues/1076) | Fix the OVA workflow inputs in the docs (`wazuh_package_type` values `prod`, `pre-prod` and `dev`, and `ova_revision` examples `1` and `0`), the Python version required for development and the dependencies and deleted indexes listed for the OVA configurers |
| [#1064](https://github.com/wazuh/wazuh-virtual-machines/issues/1064) | Wait for the instance's network address before the AMI first boot issues the certificates, and retry `ec2-metadata` for a bounded time, continuing with the local addresses and a warning if it keeps failing |
| [#1059](https://github.com/wazuh/wazuh-virtual-machines/pull/1059) | Fixing integration tests |
| [#1049](https://github.com/wazuh/wazuh-virtual-machines/issues/1049) | Run the indexer heap service only on the first boot of the AMI and OVA, before the Wazuh indexer starts, so a heap changed later in `jvm.options` is kept |
| [#1021](https://github.com/wazuh/wazuh-virtual-machines/issues/1021) | Show the Wazuh version in the AMI and OVA SSH login banners: the AMI reads the installed version when the MOTD is regenerated, and the OVA writes it at build time |
| [#994](https://github.com/wazuh/wazuh-virtual-machines/issues/994) | Generalize the OVA before export: expire the `wazuh-user` password, lock `root`, remove the Vagrant key, the SSH host keys, the `machine-id`, `ec2-user` and the unused `ifcfg-eth0` |
| [#1027](https://github.com/wazuh/wazuh-virtual-machines/issues/1027) | Start the pre-installed agent when the OVA or AMI first boot runs again after a failure: remove the leftover `.anchor-committed` marker and the agent the failed run registered |
| [#1007](https://github.com/wazuh/wazuh-virtual-machines/issues/1007) | Check the Server API in the OVA and AMI first boot with the renamed `wazuh-internal-client` user (formerly `wazuh-wui`) |
| [#1023](https://github.com/wazuh/wazuh-virtual-machines/issues/1023) | Issue the Server API certificate (`apid.pem`) from the instance CA at first boot in the OVA and AMI, since the manager no longer self-signs it |
| [#1022](https://github.com/wazuh/wazuh-virtual-machines/issues/1022) | Publish the manager CA bundle with `wazuh-manager-certs stamp` at first boot in the OVA and AMI |
| [#1016](https://github.com/wazuh/wazuh-virtual-machines/issues/1016) | Replace the manager CA and indexer-connector pair when the OVA first-boot starter runs again |
| [#1018](https://github.com/wazuh/wazuh-virtual-machines/pull/1018) | Restore the 50 GB OVA disk the OVF declares: grow the Amazon Linux 2023 base disk and extend the root partition and file system |
| [#1009](https://github.com/wazuh/wazuh-virtual-machines/pull/1009) | Restrict the first-boot certificates tar to root in the OVA and AMI, and remove it as soon as it is consumed |
| [#992](https://github.com/wazuh/wazuh-virtual-machines/issues/992) | Fix the GitHub Actions workflow filenames referenced in the AMI and OVA artifact generation guides |
| [#975](https://github.com/wazuh/wazuh-virtual-machines/issues/975) | Fix the OVA/AMI first-boot readiness checks, which asked the indexer and the dashboard for a `wazuh-admin` user that does not exist, and wait for the manager API on the OVA |
| [#945](https://github.com/wazuh/wazuh-virtual-machines/pull/945) | Leave the Wazuh services disabled in the AMI so they do not race the customizer on first boot |
| [#901](https://github.com/wazuh/wazuh-virtual-machines/issues/901) | Remove unnecessary debhelper install-time dependency for wazuh_dashboard |
| [#909](https://github.com/wazuh/wazuh-virtual-machines/issues/909) | Report skipped bumps in the repository bumper workflow |
| [#896](https://github.com/wazuh/wazuh-virtual-machines/pull/896) | Fixed changelog check workflow to accept Prior versions entries |
| [#856](https://github.com/wazuh/wazuh-virtual-machines/issues/856) | Unexpected failure when repository bump is executed and no changes are made |
| [#826](https://github.com/wazuh/wazuh-virtual-machines/issues/826) | Bumper script issue when the tag is set to false |
| [#787](https://github.com/wazuh/wazuh-virtual-machines/issues/787) | Error in OVA and AMI checks |
| [#744](https://github.com/wazuh/wazuh-virtual-machines/issues/744) | The AMI ARM build is failing when it fetches the manager package |
| [#670](https://github.com/wazuh/wazuh-virtual-machines/issues/670) | Bump PR not merged in either step despite workflow reporting success |
| [#634](https://github.com/wazuh/wazuh-virtual-machines/issues/634) | Unreachable AMI via SSH connection for AWS |
| [#609](https://github.com/wazuh/wazuh-virtual-machines/pull/609) | Fix check vulnerabilities |
| [#585](https://github.com/wazuh/wazuh-virtual-machines/issues/585) | Fix failing AMI `pre-configurer` tests |
| [#550](https://github.com/wazuh/wazuh-virtual-machines/issues/550) | AMI build upload GitHub workflow artifact fails due to duplicated name |
| [#539](https://github.com/wazuh/wazuh-virtual-machines/issues/539) | Failure when building AMI from the main branch |
| [#519](https://github.com/wazuh/wazuh-virtual-machines/issues/519) | Clean OVA files related to Cloud Init and Vagrant |
| [#437](https://github.com/wazuh/wazuh-virtual-machines/issues/437) | Addapt OVA generation fixes while generate vagrant resources |
| [#426](https://github.com/wazuh/wazuh-virtual-machines/issues/426) | OVA generation failed while creating the Vagrant resource |

## Prior versions

- []()
