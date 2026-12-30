# Change Log
All notable changes to this project will be documented in this file.

## [4.14.13]

### Added

- None

### Changed

- None

### Fixed

- Remove the SSH key that Vagrant leaves in the OVA `authorized_keys` during the build ([#1103](https://github.com/wazuh/wazuh-virtual-machines/issues/1103))

### Deleted

- Remove the unused Ansible Galaxy collection install from the 4.x OVA builder ([#1162](https://github.com/wazuh/wazuh-virtual-machines/issues/1162))

## [4.14.12]

### Added

- None

### Changed

- None

### Fixed

- None

### Deleted

- None

## [4.14.11]

### Added

- None

### Changed

- None

### Fixed

- None

### Deleted

- None

## [4.14.10]

### Added

- None

### Changed

- None

### Fixed

- Restore the 50 GB OVA disk ([#1024](https://github.com/wazuh/wazuh-virtual-machines/pull/1024))

### Deleted

- None

## [4.14.9]

### Added

- None

### Changed

- None

### Fixed

- None

### Deleted

- None

## [4.14.8]

### Added

- None

### Changed

- Update Virtualbox version ([#970](https://github.com/wazuh/wazuh-virtual-machines/pull/970))
- Change Codebuild runners to Github runners ([#911](https://github.com/wazuh/wazuh-virtual-machines/pull/911))

### Fixed

- None

### Deleted

- None

## [4.14.7]

### Added

- None

### Changed

- Change upload and download methods ([#843](https://github.com/wazuh/wazuh-virtual-machines/pull/843))
- Change file and workflow names for PR revamp 4.x. ([#814](https://github.com/wazuh/wazuh-virtual-machines/pull/814))

### Fixed

- Fix bumper workflow failure when bump produces no changes ([#868](https://github.com/wazuh/wazuh-virtual-machines/pull/868))

### Deleted

- None

## [4.14.6]

### Added

- None

### Changed

- Changed runners to AWS CodeBuild for 4.14.6 branch ([#821](https://github.com/wazuh/wazuh-virtual-machines/pull/821))

### Fixed

- Improve error handling in OVA build, to avoid public broken OVA ([#794](https://github.com/wazuh/wazuh-virtual-machines/pull/794))
- Testing fix for is_stage in ova build. ([#783](https://github.com/wazuh/wazuh-virtual-machines/pull/783))

### Deleted

- None

## [4.14.5]

### Added

- None

### Changed

- The versions of the actions used in the workflows are updated. ([#651](https://github.com/wazuh/wazuh-virtual-machines/pull/651))

### Fixed

- Fix bumper script early exit ([#630](https://github.com/wazuh/wazuh-virtual-machines/pull/630))

### Deleted

- None

## [4.14.4]

### Added

- None

### Changed

- None

### Fixed

- None

### Deleted

- None

## [4.14.3]

### Added

- None

### Changed

- None

### Fixed

- Fixed git clone in Vagrant VM for OVA build. ([#561](https://github.com/wazuh/wazuh-virtual-machines/pull/561))
- Fix cloud-init leftovers and network configuration in OVA build for 4.14.3 ([#532](https://github.com/wazuh/wazuh-virtual-machines/pull/532))

### Deleted

- None

## [4.14.2]

### Added

- None

### Changed

- None

### Fixed

- Fixed Wazuh template download error due to missing stage reference. ([#491](https://github.com/wazuh/wazuh-virtual-machines/pull/491))
- Fix Amazon Linux 2023 OVA download and extraction in OVA Build ([#490](https://github.com/wazuh/wazuh-virtual-machines/pull/490))

### Deleted

- None

## [4.14.1]

### Added

- None

### Changed

- None

### Fixed

- Fix deprecated Ansible YAML callback plugin in OVA build workflow ([#463](https://github.com/wazuh/wazuh-virtual-machines/pull/463))
- Fix vagrant up inconsistencies at the start. ([#434](https://github.com/wazuh/wazuh-virtual-machines/pull/434))

### Deleted

- None

## [4.14.0]

### Added

- None

### Changed

- None

### Fixed

- None

### Deleted

- None

## [4.13.1]

### Added

- None

### Changed

- None

### Fixed

- None

### Deleted

- None

## [4.13.0]

### Added

- Integrate bumper script via GitHub action. ([#331](https://github.com/wazuh/wazuh-virtual-machines/pull/331))
- Added repository_bumper.sh script. ([#271](https://github.com/wazuh/wazuh-virtual-machines/pull/271))

### Changed

- Updated the regular expression for the new indexes ([#240](https://github.com/wazuh/wazuh-virtual-machines/pull/240))

### Fixed

- Fix obtaining the tag in case the INSTALLATION_ASSISTANT_BRANCH variable contains the HEAD ([#239](https://github.com/wazuh/wazuh-virtual-machines/pull/239))

### Deleted

- Remove default virtual-machines reference version from workflow ([#237](https://github.com/wazuh/wazuh-virtual-machines/pull/237))

## [4.12.0]

### Added

- None

### Changed

- Adapt existing workflows to new allocator YAML inventory ([#220](https://github.com/wazuh/wazuh-virtual-machines/pull/220))
- Updated VERSION file to the new standard. ([#212](https://github.com/wazuh/wazuh-virtual-machines/pull/212))
- Change runners in GHA workflows to Ubuntu 22.04 ([#145](https://github.com/wazuh/wazuh-virtual-machines/pull/145))

### Fixed

- None

### Deleted

- None

## [4.11.2]

### Added

- None

### Changed

- None

### Fixed

- None

### Deleted

- None

## [4.11.1]

### Added

- None

### Changed

- None

### Fixed

- None

### Deleted

- None

## [4.11.0]

### Added

- None

### Changed

- Reworked the OVA workflow, creation process and upgraded base OS. ([#170](https://github.com/wazuh/wazuh-virtual-machines/pull/170))
- Change OS base for Wazuh AMI to Amazon Linux 2023. ([#150](https://github.com/wazuh/wazuh-virtual-machines/pull/150))
- Added venv to AMI and OVA workflows. ([#112](https://github.com/wazuh/wazuh-virtual-machines/pull/112))
- Improvements to AMI customization script. ([#98](https://github.com/wazuh/wazuh-virtual-machines/pull/98))

### Fixed

- Fix Wazuh dashboard errors in OVA. ([#209](https://github.com/wazuh/wazuh-virtual-machines/pull/209))
- Fixed local build for OVA. ([#208](https://github.com/wazuh/wazuh-virtual-machines/pull/208))
- Fixed Wazuh Dashboard issues when the AMI boots up. ([#205](https://github.com/wazuh/wazuh-virtual-machines/pull/205))
- Fix Wazuh dashboard certificate verification failure ([#198](https://github.com/wazuh/wazuh-virtual-machines/pull/198))
- Fixed Wazuh ASCII art logo display in OVA. ([#192](https://github.com/wazuh/wazuh-virtual-machines/pull/192))
- Fixed video in grub configuration for the OVA. ([#190](https://github.com/wazuh/wazuh-virtual-machines/pull/190))
- Changed ssh config file to allow ssh while FIPS is activated. ([#184](https://github.com/wazuh/wazuh-virtual-machines/pull/184))
- Fixed Vagrant synced folder error in OVA. ([#183](https://github.com/wazuh/wazuh-virtual-machines/pull/183))
- Fix the ova workflow for stages support and AWS instance deletion. ([#175](https://github.com/wazuh/wazuh-virtual-machines/pull/176))
- Fixed the OVA workflow to add support in stages. ([#173](https://github.com/wazuh/wazuh-virtual-machines/pull/173))

### Deleted

- None

## [4.10.6]

### Added

- None

### Changed

- None

### Fixed

- None

### Deleted

- None

## [4.10.5]

### Added

- None

### Changed

- Change upload artifact steps ([#861](https://github.com/wazuh/wazuh-virtual-machines/pull/861))
- Change file and workflow names for PR revamp LTS. ([815](https://github.com/wazuh/wazuh-virtual-machines/pull/815))
- Changed runners to AWS CodeBuild for 4.10.5 branch ([#827](https://github.com/wazuh/wazuh-virtual-machines/pull/827))

### Fixed

- None

### Deleted

- None

## [4.10.4]

### Added

- None

### Changed

- None

### Fixed

- Updated AMI and OVA builds for 4.10.4 version. ([757](https://github.com/wazuh/wazuh-virtual-machines/pull/757))

### Deleted

- None

## [4.10.3]

### Added

- None

### Changed

- None

### Fixed

- None

### Deleted

- None

## [4.10.2]

### Added

- None

### Changed

- None

### Fixed

- None

### Deleted

- None

## [4.10.1]

### Added

- None

### Changed

- None

### Fixed

- None

### Deleted

- None

## [4.10.0]

### Added

- Added echo of the OVA URI ([#84](https://github.com/wazuh/wazuh-virtual-machines/pull/84))
- Add security policy ([#46](https://github.com/wazuh/wazuh-virtual-machines/pull/46))
- Add packages_builder_ami workflow ([#40](https://github.com/wazuh/wazuh-virtual-machines/pull/40))
- Added builder_OVA workflow ([#32](https://github.com/wazuh/wazuh-virtual-machines/pull/32))
- Added packages_builder_ami workflow header ([#31](https://github.com/wazuh/wazuh-virtual-machines/pull/31))
- Added the OVA to the wazuh-virtual-machines repository without changes ([#30](https://github.com/wazuh/wazuh-virtual-machines/pull/30)) - (OVA)

### Changed

- Change inputs parameters in AMI and OVA workflows ([#118](https://github.com/wazuh/wazuh-virtual-machines/pull/118))
- Change ami and ova workflows input upper_case to lower_case ([#114](https://github.com/wazuh/wazuh-virtual-machines/pull/114))
- Changed the SSH port of the AMI to 22 ([#83](https://github.com/wazuh/wazuh-virtual-machines/pull/83))
- Migrated certificates and passwords changes for AMI. ([#73](https://github.com/wazuh/wazuh-virtual-machines/pull/73))
- Add a new input for wazuh-virtual-machines reference to the OVA and AMI workflows ([#70](https://github.com/wazuh/wazuh-virtual-machines/pull/70))
- Adapted repository selection in OVA generation ([#58](https://github.com/wazuh/wazuh-virtual-machines/pull/58))
- Modify the AMI GHA workflow with the new Installation Assistant logic ([#55](https://github.com/wazuh/wazuh-virtual-machines/pull/55))
- Migrated Build OVA pipeline from Jenkins to GHA Workflow ([#44](https://github.com/wazuh/wazuh-virtual-machines/pull/44))
- Migrated the OVA construction files to the wazuh-virtual-machines repository ([#29](https://github.com/wazuh/wazuh-virtual-machines/pull/29)) - (OVA)

### Fixed

- Add validation in the generate_ova.sh file when use tag instead a branch reference ([#100](https://github.com/wazuh/wazuh-virtual-machines/pull/100))
- Added ova extension to the sha file and change S3 directory from OVA to ova ([#96](https://github.com/wazuh/wazuh-virtual-machines/pull/96))
- Added # to the Port 22 configuration in the AMI instance ([#97](https://github.com/wazuh/wazuh-virtual-machines/pull/97))
- Changed GitHub Runner version to fix Python error ([#82](https://github.com/wazuh/wazuh-virtual-machines/pull/82))
- Deleted dashboard logs cleanup in OVA local build ([#57](https://github.com/wazuh/wazuh-virtual-machines/pull/57))
- Fix typos and add news inputs in the AMI workflow header ([#35](https://github.com/wazuh/wazuh-virtual-machines/pull/35))

### Deleted

- None

## [4.9.2]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.9.2

## [4.9.1]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.9.1

## [4.9.0]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.9.0

## [4.8.2]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.8.2

## [4.8.1]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.8.1

## [4.8.0]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.8.0

## [4.7.5]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.7.5

## [4.7.4]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.7.4

## [4.7.3]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.7.3

## [4.7.2]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.7.2

## [4.7.1]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.7.1

## [v4.7.0]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.7.0

## [v4.6.0]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.6.0

## [v4.5.4]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.5.4

## [v4.5.3]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.5.3

## [v4.5.2]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.5.2

## [v4.5.1]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.5.1

## [v4.5.0]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.5.0

## [v4.4.5]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.4.5

## [v4.4.4]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.4.4

## [v4.4.3]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.4.3

## [v4.4.2]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.4.2

## [v4.3.11]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.3.11

## [v4.4.1]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.4.1

## [v4.4.0]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.4.0

## [v4.3.10]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.3.10

## [v4.3.9]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.3.9

## [v4.3.8]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.3.8

## [v4.3.7]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.3.7

## [v4.3.6]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.3.6

## [v4.3.5]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.3.5

## [v4.3.4]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.3.4

## [v4.3.3]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.3.3

## [v4.3.2]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.3.2

## [v4.2.7]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.2.7

## [v4.3.1]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.3.1

## [v4.3.0]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.3.0

## [v4.2.6]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.2.6

## [v4.2.5]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.2.5

## [v4.2.4]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.2.4

## [v4.2.3]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.2.3

## [v4.2.2]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.2.2

## [v4.2.1]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.2.1

## [v4.2.0]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.2.0

## [v4.1.5]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.1.5

## [v4.1.4]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.1.4

## [v4.1.3]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.1.3

## [v4.1.2]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.1.2

## [v4.1.1]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.1.1

## [v4.0.2]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.0.2

## [v4.0.0]

- https://github.com/wazuh/wazuh-packages/releases/tag/v4.0.0
