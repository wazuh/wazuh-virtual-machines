import xml.etree.ElementTree as ET
from pathlib import Path

RASD = "{http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData}"
VSSD = "{http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData}"
IDE, CD_ROM, HARD_DISK, OTHER_STORAGE = "5", "15", "17", "20"


def test_the_disk_is_on_a_sata_controller_and_the_cd_rom_on_ide():
    root = ET.parse(Path("utils/scripts/ova_build/wazuh_ovf_template")).getroot()
    items = [{e.tag.removeprefix(RASD): e.text for e in item} for item in root.iter() if item.tag.endswith("}Item")]
    by_id = {item["InstanceID"]: item for item in items}
    assert len(by_id) == len(items)

    def controller_of(resource_type):
        [device] = [item for item in items if item["ResourceType"] == resource_type]
        return by_id[device["Parent"]]

    disk_controller = controller_of(HARD_DISK)
    assert disk_controller["ResourceType"] == OTHER_STORAGE
    assert disk_controller["ResourceSubType"] == "vmware.sata.ahci"
    assert controller_of(CD_ROM)["ResourceType"] == IDE
    # The first hardware version with SATA is 10; Amazon ships its AL2023 OVA with 13
    assert root.find(f".//{VSSD}VirtualSystemType").text == "vmx-13"
