"""
SNMP collection: walking (column failures, GETNEXT fallback) and mapping raw MIB columns to the structure the CLI
parsers produce, for Dell OS6, Dell OS10 and Cisco IOS. The raw data mirrors what real switches return (index formats,
value types, vendor quirks) with invented names, serials and addresses.
"""
import asyncio
from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase

from ..collectors import snmp
from ..collectors.base import AuthenticationFailed, CollectorError


def bitmap(positions, length):
    """An SNMP bitmap (PortList / VLAN list) with the given 1-based positions set."""
    data = bytearray(length)
    for position in positions:
        data[(position - 1) // 8] |= 0x80 >> ((position - 1) % 8)
    return bytes(data)


def interfaces(rows):
    """rows: (ifIndex, ifName, ifType, admin, oper, alias, speed Mb/s) -> the IF-MIB columns."""
    raw = {"ifDescr": {}, "ifName": {}, "ifType": {}, "ifAdminStatus": {}, "ifOperStatus": {}, "ifAlias": {},
           "ifHighSpeed": {}, "ifMtu": {}, "ifPhysAddress": {}}
    for index, name, if_type, admin, oper, alias, speed in rows:
        index = str(index)
        raw["ifDescr"][index] = name.encode()
        raw["ifName"][index] = name.encode()
        raw["ifType"][index] = if_type
        raw["ifAdminStatus"][index] = admin
        raw["ifOperStatus"][index] = oper
        raw["ifAlias"][index] = alias.encode()
        raw["ifHighSpeed"][index] = speed
        raw["ifMtu"][index] = 1500
        raw["ifPhysAddress"][index] = bytes.fromhex("e8b2650000") + bytes([int(index) % 256])
    return raw


def os6_raw():
    raw = {
        "sysDescr": b"Dell Networking N3248P-ON, 6.8.1.9, Linux 4.15.18", "sysObjectID": "1.3.6.1.4.1.674.10895.3083",
        "sysName": b"SW-ACCESS-09", "_failed": {},
        **interfaces([
            (1, "Gi1/0/1", 6, 1, 1, "PC", 1000),
            (2, "Gi1/0/2", 6, 1, 2, "", 0),
            (3, "Gi1/0/3", 6, 1, 1, "Access-Point", 1000),
            (49, "Te1/0/1", 6, 1, 1, "", 10000),
            (50, "Hu1/0/1", 6, 1, 6, "", 0),  # notPresent: unused stacking port
            (115, "Te2/0/1", 6, 1, 1, "", 10000),
            (120, "Gi2/0/5", 6, 2, 2, "", 0),
            (793, " CPU Interface for Unit: 0 Slot: 3 Port: 1", 1, 1, 1, "", 0),
            (794, "Po1", 161, 1, 1, "Uplink", 20000),
            (795, "Po2", 161, 1, 2, "", 0),  # one of the 128 unconfigured port-channels
            (923, "Vl52", 135, 1, 1, "", 10),
        ]),
        "dot3adAggActorAdminKey": {"794": 794, "795": 795},
        "dot3adAggPortActorAdminKey": {"1": 0, "49": 0, "115": 0},
        "dot3adAggPortSelectedAggID": {"1": 0, "49": 794, "115": 794},
        "dnosSwitchportMode": {"1": 1, "2": 1, "3": 2, "49": 2, "115": 2, "794": 2},
        "dnosSwitchportAccessVlan": {"1": 10, "2": 1, "3": 52, "49": 52, "115": 1, "794": 1},
        "dnosSwitchportNativeVlan": {"1": 1, "2": 1, "3": 10, "49": 1, "115": 1, "794": 1},
        "dnosSwitchportTrunkVlans": {"1": bitmap(range(1, 4094), 512), "2": bitmap(range(1, 4094), 512),
                                     "3": bitmap([10, 110, 900], 512), "49": bitmap(range(1, 4094), 512),
                                     "115": bitmap(range(1, 4094), 512), "794": bitmap([10, 52, 110], 512)},
        "dellUnitServiceTag": {"1": b"AAA1111", "2": b"BBB2222"},
        "dellUnitBoardSerial": {"1": b"TW0BOARD0000000001", "2": b"TW0BOARD0000000002"},
        "entPhysicalClass": {"1": 11, "2": 3, "60": 3},
        "entPhysicalName": {"1": b"Stack", "2": b"Unit 1", "60": b"Unit 2"},
        # Every chassis row carries the management unit's board serial (unit 2 here).
        "entPhysicalSerialNum": {"2": b"TW0BOARD0000000002", "60": b"TW0BOARD0000000002"},
        "entPhysicalModelName": {"2": b"N3248P-ON", "60": b"N3248P-ON"},
        "dot1qVlanStaticName": {"1": b"default", "10": b"Production", "52": b"Mgmt"},
        # OS6 leaves ipAdEntTable empty and gives ipAddressTable no prefix: the mask comes from DNOS.
        "ipAdEntIfIndex": {}, "ipAdEntNetMask": {},
        "ipAddressIfIndex": {"1.4.10.9.254.250": 923}, "ipAddressType": {"1.4.10.9.254.250": 1},
        "ipAddressPrefix": {"1.4.10.9.254.250": "0.0"},
        "dnosIpInterfaceAddress": {"923": "10.9.254.250"}, "dnosIpInterfaceMask": {"923": "255.255.0.0"},
        "ipNetToMediaPhysAddress": {},
        "ipNetToPhysicalPhysAddress": {"923.1.4.10.9.1.3": bytes.fromhex("000d5d1fbb86")},
        "ipNetToPhysicalType": {"923.1.4.10.9.1.3": 3},
        # lldpLocPortNum is the ifIndex on OS6
        "lldpLocPortIdSubtype": {"1": 5, "49": 5}, "lldpLocPortId": {"1": b"Gi1/0/1", "49": b"Te1/0/1"},
        "lldpRemChassisIdSubtype": {"0.1.1": 7, "0.49.2": 4},
        "lldpRemChassisId": {"0.1.1": b"PC-LAPTOP-7", "0.49.2": bytes.fromhex("e8655f000000")},
        "lldpRemPortIdSubtype": {"0.1.1": 3, "0.49.2": 5},
        "lldpRemPortId": {"0.1.1": bytes.fromhex("ac91a1b1e9f3"), "0.49.2": b"ethernet1/1/49"},
        "lldpRemSysName": {"0.49.2": b"SW-CORE-01"},
    }
    return raw


class OS6Tests(SimpleTestCase):
    def setUp(self):
        self.data = snmp.to_device_data(os6_raw())
        self.ifs = self.data["interfaces"]

    def test_names_and_selection(self):
        self.assertIn("GigabitEthernet1/0/1", self.ifs)  # named as the OS6 CLI collector names them
        self.assertIn("port-channel1", self.ifs)
        self.assertNotIn("port-channel2", self.ifs)  # unconfigured: no members, no description, down
        self.assertFalse(any("CPU" in n for n in self.ifs))
        self.assertEqual(self.ifs["Hu1/0/1"], {"present": False})
        self.assertEqual(self.ifs["GigabitEthernet2/0/5"]["enabled"], False)

    def test_fields_match_the_cli_collector(self):
        port = self.ifs["GigabitEthernet1/0/1"]
        self.assertEqual(port["description"], "PC")
        self.assertEqual(port["speed_kbps"], 1_000_000)
        self.assertNotIn("mac", port)  # all derive from the base MAC; the CLI doesn't report them
        self.assertNotIn("mtu", port)  # ifMtu is the frame size on OS6
        self.assertNotIn("description", self.ifs["GigabitEthernet1/0/2"])  # empty: not configured
        self.assertNotIn("speed_kbps", self.ifs["GigabitEthernet1/0/2"])  # down
        self.assertNotIn("speed_kbps", self.ifs["vlan 52"])  # a VLAN interface's speed is a placeholder

    def test_switchports_from_dnos(self):
        self.assertEqual((self.ifs["GigabitEthernet1/0/1"]["mode"], self.ifs["GigabitEthernet1/0/1"]["untagged_vlan"]),
                         ("access", 10))
        ap = self.ifs["GigabitEthernet1/0/3"]
        self.assertEqual((ap["mode"], ap["untagged_vlan"], ap["tagged_vlans"]), ("tagged", 10, [110, 900]))
        # A trunk allowing every VLAN, with a leftover access VLAN: the native VLAN is the trunk's (1), not 52.
        uplink = self.ifs["TenGigabitEthernet1/0/1"]
        self.assertEqual((uplink["mode"], uplink["untagged_vlan"], uplink["tagged_vlans"]), ("tagged-all", 1, []))
        self.assertEqual(self.ifs["port-channel1"]["tagged_vlans"], [10, 52, 110])
        self.assertNotIn("mode", self.ifs["Hu1/0/1"])  # not present: nothing but present=False

    def test_lag_membership(self):
        self.assertEqual(self.ifs["TenGigabitEthernet1/0/1"]["lag"], "Port-channel1")
        self.assertEqual(self.ifs["TenGigabitEthernet2/0/1"]["lag"], "Port-channel1")
        self.assertNotIn("lag", self.ifs["GigabitEthernet1/0/1"])

    def test_stack_hardware(self):
        facts = self.data["facts"]
        self.assertEqual(facts["platform"], "dell_os6")
        self.assertEqual(facts["serial"], "BBB2222")  # the management unit's service tag
        self.assertEqual(facts["unit_serials"], {1: "AAA1111", 2: "BBB2222"})
        self.assertEqual(facts["model"], "N3248P-ON")
        self.assertEqual(facts["os_version"], "6.8.1.9")
        self.assertEqual(facts["hostname"], "SW-ACCESS-09")
        self.assertEqual(self.data["inventory"], [{"name": "Unit 1", "serial": "TW0BOARD0000000002",
                                                   "part_id": "N3248P-ON", "description": "Chassis board serial"}])

    def test_vlans_ips_arp(self):
        self.assertEqual(self.data["vlans"], {10: "Production", 52: "Mgmt"})  # built-in default VLAN left out
        self.assertEqual(self.data["ips"], [{"interface": "vlan 52", "address": "10.9.254.250/16", "vrf": None}])
        self.assertEqual(self.data["arp"], [{"address": "10.9.1.3", "mac": "00:0d:5d:1f:bb:86",
                                             "interface": "vlan 52"}])

    def test_lldp(self):
        by_port = {n["local_interface"]: n for n in self.data["neighbors"]}
        self.assertEqual(by_port["GigabitEthernet1/0/1"]["remote_chassis_id"], "PC-LAPTOP-7")  # local subtype
        self.assertEqual(by_port["GigabitEthernet1/0/1"]["remote_port"], "ac:91:a1:b1:e9:f3")  # MAC subtype
        core = by_port["TenGigabitEthernet1/0/1"]
        self.assertEqual((core["remote_system"], core["remote_port"], core["remote_chassis_id"]),
                         ("SW-CORE-01", "ethernet1/1/49", "e8:65:5f:00:00:00"))


def os10_raw():
    raw = {
        "sysDescr": b"Dell SmartFabric OS10 Enterprise.\r\nCopyright (c) 1999-2025 by Dell Inc.",
        "sysObjectID": "1.3.6.1.4.1.674.11000.5000.100.2.1.7", "sysName": b"SW-CORE-01", "_failed": {},
        **interfaces([
            (10, "mgmt1/1/1", 6, 1, 1, "", 1000),
            (15, "ethernet1/1/1", 6, 1, 1, "**Server-1**", 10000),
            (16, "ethernet1/1/2", 6, 2, 2, "", 0),
            (20, "ethernet1/1/5", 6, 1, 1, "NAS_Port1", 10000),
            (62, "ethernet1/1/49", 6, 1, 1, "**Access-01**", 10000),
            (68, "port-channel1", 161, 1, 1, "**Access-01**", 10000),
            (150, "port-channel1000", 161, 1, 1, "", 200000),
            (101, "vlan10", 135, 1, 1, "**Production**", 10000),
            (180, "vlan4094", 135, 1, 1, "", 10000),
        ]),
        # OS10 reports an internal aggregator ID; members are matched by LACP key (= port-channel number).
        "dot3adAggActorAdminKey": {"68": 1, "150": 1000},
        "dot3adAggPortActorAdminKey": {"15": 0, "62": 1},
        "dot3adAggPortSelectedAggID": {"15": 0, "62": 2809},
        # Q-BRIDGE: bridge port N -> ifIndex
        "dot1dBasePortIfIndex": {"1": 150, "2": 15, "3": 16, "4": 68},
        "dot1qVlanStaticName": {"1": b"vlan1", "10": b"vlan10", "4094": b"vlan4094"},
        "dot1qVlanStaticEgressPorts": {"1": bitmap([1, 3], 8), "10": bitmap([1, 2, 4], 8),
                                       "4094": bitmap([1], 8)},
        "dot1qVlanStaticUntaggedPorts": {"1": bitmap([1, 3], 8), "10": bitmap([2], 8), "4094": b""},
        "os10ChassisServiceTag": {"1": b"SVC1234"},
        "entPhysicalClass": {"2": 3, "3": 9, "56": 9, "62": 9},
        "entPhysicalName": {"2": b"Unit 1", "3": b"Interface Module 1", "56": b"Fan Tray Module 1",
                            "62": b"Power Supply Module 2"},
        "entPhysicalDescr": {"2": b"Dell Networking S4148F-ON Chassis", "3": b"S4148F-ON Interface Module",
                             "56": b"S4148F-ON Fan Tray Module 1", "62": b"S4148F-ON Power Supply Module 2"},
        "entPhysicalSerialNum": {"2": b"CN0HF9GRDND0032R0075", "3": b"CN0HF9GRDND0032R0075",
                                 "56": b"CN0N7MH8DND0032R0653", "62": b"CN0JR94PDED00328000U"},
        "entPhysicalModelName": {"2": b"S4148F-ON", "3": b"S4148F-ON", "62": b"PWR SPLY,550W,AC  "},
        "entPhysicalSoftwareRev": {"2": b"10.6.0.6"},
        "entPhysicalAssetID": {"2": b"SVC1234"},
        "ipAdEntIfIndex": {"10.1.10.252": 101}, "ipAdEntNetMask": {"10.1.10.252": "255.255.0.0"},
        # IPv6 on the VLT VLAN (dropped with it), and a global address from ipAddressTable
        "ipAddressIfIndex": {"2.16.253.165.116.200.183.158.0.1.0.0.0.0.0.0.0.2": 180,
                             "2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1": 101,
                             "2.16.254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.1": 101},
        "ipAddressType": {"2.16.253.165.116.200.183.158.0.1.0.0.0.0.0.0.0.2": 1,
                          "2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1": 1,
                          "2.16.254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.1": 1},
        "ipAddressPrefix": {"2.16.253.165.116.200.183.158.0.1.0.0.0.0.0.0.0.2": "1.3.6.1.2.1.4.32.1.5.180.2.16.0.64",
                            "2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1": "1.3.6.1.2.1.4.32.1.5.101.2.16.0.64",
                            "2.16.254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.1": "1.3.6.1.2.1.4.32.1.5.101.2.16.0.64"},
        # lldpLocPortNum is internal on OS10; the port ID is the interface name.
        "lldpLocPortIdSubtype": {"1176": 5, "1400": 5}, "lldpLocPortId": {"1176": b"ethernet1/1/1",
                                                                       "1400": b"ethernet1/1/49"},
        "lldpRemChassisIdSubtype": {"100.1176.1": 4, "100.1176.2": 4, "100.1400.3": 4},
        "lldpRemChassisId": {"100.1176.1": bytes.fromhex("bc97e125ff11"), "100.1176.2": bytes.fromhex("bc97e125ff12"),
                             "100.1400.3": bytes.fromhex("e8b265000001")},
        "lldpRemPortIdSubtype": {"100.1176.1": 3, "100.1176.2": 5, "100.1400.3": 5},
        "lldpRemPortId": {"100.1176.1": bytes.fromhex("bc97e125ff11"), "100.1176.2": b"vmnic0",
                          "100.1400.3": b"Te1/0/1"},
        "lldpRemSysName": {"100.1176.1": b"Not Advertised", "100.1176.2": b"esx-host-01",
                           "100.1400.3": b"SW-ACCESS-01"},
    }
    return raw


class OS10Tests(SimpleTestCase):
    def setUp(self):
        self.data = snmp.to_device_data(os10_raw())
        self.ifs = self.data["interfaces"]

    def test_facts(self):
        facts = self.data["facts"]
        self.assertEqual((facts["platform"], facts["serial"], facts["model"], facts["os_version"]),
                         ("dell_os10", "SVC1234", "S4148F-ON", "10.6.0.6"))

    def test_interfaces(self):
        self.assertEqual(self.ifs["vlan4094"], {"present": False})  # VLT interconnect VLAN: not compared
        self.assertEqual(self.ifs["ethernet1/1/1"]["mac"], "e8:b2:65:00:00:0f")
        self.assertEqual(self.ifs["ethernet1/1/1"]["mtu"], 1500)
        self.assertFalse(self.ifs["ethernet1/1/2"]["enabled"])
        self.assertEqual(self.ifs["ethernet1/1/49"]["lag"], "Port-channel1")
        self.assertNotIn("lag", self.ifs["ethernet1/1/1"])

    def test_switchports_from_q_bridge(self):
        self.assertEqual((self.ifs["ethernet1/1/1"]["mode"], self.ifs["ethernet1/1/1"]["untagged_vlan"]),
                         ("access", 10))
        self.assertEqual((self.ifs["ethernet1/1/2"]["mode"], self.ifs["ethernet1/1/2"]["untagged_vlan"]),
                         ("access", 1))
        trunk = self.ifs["port-channel1"]
        self.assertEqual((trunk["mode"], trunk["untagged_vlan"], trunk["tagged_vlans"]), ("tagged", "", [10]))
        self.assertNotIn("mode", self.ifs["port-channel1000"])  # the VLT interconnect carries every VLAN implicitly

    def test_vlans_and_ips(self):
        self.assertEqual(self.data["vlans"], {1: "", 10: ""})  # "vlanN" is the interface name, not the VLAN's
        self.assertEqual(sorted(ip["address"] for ip in self.data["ips"]), ["10.1.10.252/16", "2001:db8::1/64"])

    def test_inventory_named_as_show_inventory(self):
        self.assertEqual(self.data["inventory"], [
            {"name": "S4148F-ON-FANTRAY-1", "part_id": "0N7MH8", "serial": "CN-0N7MH8-DND00-32R-0653",
             "description": "Unit 1 part"},
            {"name": "S4148F-ON-PWR-2-AC", "part_id": "0JR94P", "serial": "CN-0JR94P-DED00-328-000U",
             "description": "Unit 1 part"},
        ])  # the "Interface Module" (the chassis board, same serial) is left out

    def test_lldp_prefers_named_neighbour(self):
        by_port = {n["local_interface"]: n for n in self.data["neighbors"]}
        self.assertEqual(by_port["ethernet1/1/1"]["remote_system"], "esx-host-01")
        self.assertEqual(by_port["ethernet1/1/49"]["remote_system"], "SW-ACCESS-01")


def cisco_raw():
    raw = {
        "sysDescr": b"Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a, "
                    b"RELEASE SOFTWARE (fc3)",
        "sysObjectID": "1.3.6.1.4.1.9.1.2494", "sysName": b"sw-branch-01.corp.example", "_failed": {},
        **interfaces([
            (8, "GigabitEthernet1/0/1", 6, 1, 1, "Desk", 1000),
            (9, "GigabitEthernet1/0/2", 6, 1, 1, "AP", 1000),
            (10, "TenGigabitEthernet1/1/1", 6, 1, 1, "Uplink", 10000),
            (11, "TenGigabitEthernet2/1/1", 6, 1, 1, "Uplink", 10000),
            (60, "Port-channel1", 53, 1, 1, "Uplink", 20000),
            (61, "Null0", 1, 1, 1, "", 0),
            (62, "StackPort1", 53, 1, 1, "", 0),
            (70, "Vlan10", 53, 1, 1, "", 1000),
        ]),
        "vtpVlanName": {"1.1": b"default", "1.10": b"Users", "1.1002": b"fddi-default"},
        "vtpVlanState": {"1.1": 1, "1.10": 1, "1.1002": 1},
        "vmVlan": {"8": 10},
        "vlanTrunkPortDynamicStatus": {"8": 2, "9": 1, "60": 1},
        "vlanTrunkPortNativeVlan": {"9": 10, "60": 1},
        # VLAN list 1-1023 starts at VLAN 0
        "vlanTrunkPortVlansEnabled": {"9": bitmap([11, 21], 128), "60": bitmap(range(1, 1025), 128)},
        "vlanTrunkPortVlansEnabled2k": {"60": bitmap(range(1, 1025), 128)},
        "vlanTrunkPortVlansEnabled3k": {"60": bitmap(range(1, 1025), 128)},
        "vlanTrunkPortVlansEnabled4k": {"60": bitmap(range(1, 1024), 128)},
        "pagpGroupIfIndex": {"8": 0, "10": 60, "11": 60},
        "cdpCacheAddressType": {"10.1": 1}, "cdpCacheAddress": {"10.1": bytes([10, 0, 0, 1])},
        "cdpCacheDeviceId": {"10.1": b"core-01.corp.example"}, "cdpCacheDevicePort": {"10.1": b"TenGigabitEthernet1/0/1"},
        "cdpCachePlatform": {"10.1": b"cisco C9500-24Y4C"},
        "entPhysicalClass": {"1": 3, "500": 3, "10": 10, "20": 6},
        "entPhysicalName": {"1": b"Switch 1", "500": b"Switch 2", "10": b"TenGigabitEthernet1/1/1",
                            "20": b"Switch 1 - Power Supply A"},
        "entPhysicalDescr": {"1": b"C9300-48P", "500": b"C9300-48P", "10": b"SFP-10GBase-SR",
                             "20": b"Switch 1 - Power Supply A"},
        "entPhysicalSerialNum": {"1": b"FOC0000AAAA", "500": b"FOC0000BBBB", "10": b"AVD0000XYZ", "20": b"DTN0000P"},
        "entPhysicalModelName": {"1": b"C9300-48P", "500": b"C9300-48P", "10": b"SFP-10G-SR", "20": b"PWR-C1-715WAC"},
        "ipAdEntIfIndex": {"10.10.0.1": 70}, "ipAdEntNetMask": {"10.10.0.1": "255.255.255.0"},
    }
    return raw


class CiscoTests(SimpleTestCase):
    def setUp(self):
        self.data = snmp.to_device_data(cisco_raw())
        self.ifs = self.data["interfaces"]

    def test_facts(self):
        facts = self.data["facts"]
        self.assertEqual((facts["platform"], facts["hostname"], facts["os_version"], facts["serial"]),
                         ("cisco_ios", "sw-branch-01", "17.9.4a", "FOC0000AAAA"))
        self.assertEqual(facts["unit_serials"], {1: "FOC0000AAAA", 2: "FOC0000BBBB"})

    def test_reported_platform_follows_sysdescr(self):
        """Every Cisco device is read through the Cisco MIBs, but only IOS / IOS-XE is reported as cisco_ios."""
        for descr, platform, version in (
                (b"Cisco Internetwork Operating System Software IOS (tm) C2950 Software, Version 12.1(22)EA4, RELEASE",
                 "cisco_ios", "12.1(22)EA4"),
                (b"Cisco NX-OS(tm) n9000, Software (n9000-dk9), Version 9.3(8), RELEASE SOFTWARE", "cisco_nxos",
                 "9.3(8)"),
                (b"Cisco IOS XR Software (Cisco ASR9K Series),  Version 6.1.4[Default]", "cisco_iosxr", "6.1.4"),
                (b"Cisco IOS XR Software (NCS-5500), Version 7.3.2", "cisco_iosxr", "7.3.2"),
                (b"Cisco Adaptive Security Appliance Version 9.16(4)", "", "9.16(4)"),
                (b"Cisco Controller", "", "")):
            with self.subTest(descr=descr):
                data = snmp.to_device_data({**cisco_raw(), "sysDescr": descr})
                self.assertEqual((data["facts"]["platform"], data["facts"]["os_version"], data["facts"]["vendor"]),
                                 (platform, version, "Cisco"))
                # What is read, and how ports are named, doesn't depend on it.
                self.assertEqual(data["interfaces"], self.ifs)
                self.assertEqual(data["vlans"], self.data["vlans"])

    def test_interfaces(self):
        self.assertNotIn("Null0", self.ifs)
        self.assertNotIn("StackPort1", self.ifs)
        self.assertIn("Vlan10", self.ifs)
        self.assertEqual(self.ifs["GigabitEthernet1/0/2"]["description"], "AP")
        self.assertEqual(self.ifs["TenGigabitEthernet1/1/1"]["lag"], "Port-channel1")
        self.assertEqual(self.ifs["TenGigabitEthernet1/1/1"]["media"], "SFP-10GBase-SR")

    def test_switchports(self):
        self.assertEqual((self.ifs["GigabitEthernet1/0/1"]["mode"], self.ifs["GigabitEthernet1/0/1"]["untagged_vlan"]),
                         ("access", 10))
        ap = self.ifs["GigabitEthernet1/0/2"]
        self.assertEqual((ap["mode"], ap["untagged_vlan"], ap["tagged_vlans"]), ("tagged", 10, [20]))
        self.assertEqual(self.ifs["Port-channel1"]["mode"], "tagged-all")

    def test_vlans_neighbours_inventory(self):
        self.assertEqual(self.data["vlans"], {1: "default", 10: "Users"})
        cdp = self.data["neighbors"][0]
        self.assertEqual((cdp["local_interface"], cdp["protocol"], cdp["remote_system"], cdp["remote_mgmt_ip"]),
                         ("TenGigabitEthernet1/1/1", "cdp", "core-01", "10.0.0.1"))
        self.assertEqual({i["serial"] for i in self.data["inventory"]}, {"FOC0000BBBB", "AVD0000XYZ", "DTN0000P"})
        self.assertEqual(self.data["ips"], [{"interface": "Vlan10", "address": "10.10.0.1/24", "vrf": None}])


class ValueTests(SimpleTestCase):
    def test_plain_ip_address_is_dotted(self):
        from pysnmp.proto import rfc1902

        # str() of an IpAddress is its four raw octets, which once made every IPv4 address unparseable.
        self.assertEqual(snmp.plain(rfc1902.IpAddress("255.255.0.0")), "255.255.0.0")
        self.assertEqual(snmp.plain(rfc1902.OctetString(b"\x00\x01")), b"\x00\x01")
        self.assertEqual(snmp.plain(rfc1902.Integer32(5)), 5)

    def test_platform_detection(self):
        self.assertEqual(snmp.detect_platform("Dell EMC Networking OS10 Enterprise."), "dell_os10")
        self.assertEqual(snmp.detect_platform("Dell Networking N3248P-ON, 6.8.1.9"), "dell_os6")
        self.assertEqual(snmp.detect_platform("anything", "1.3.6.1.4.1.9.1.1"), "cisco_ios")
        self.assertEqual(snmp.detect_platform("Linux box"), "")
        self.assertIn("vlanTrunkPortDynamicStatus", snmp.columns_for("cisco_ios"))
        self.assertNotIn("dot1qVlanStaticName", snmp.columns_for("cisco_ios"))
        self.assertIn("dnosSwitchportMode", snmp.columns_for("dell_os6"))

    def test_failed_columns_are_noted(self):
        raw = os6_raw()
        raw["_failed"] = {"lldpRemSysName": "No SNMP response received before timeout"}
        notes = snmp.to_device_data(raw)["notes"]
        self.assertTrue(any("lldpRemSysName could not be read" in n for n in notes))


class FakeHlapi:
    """Stands in for pysnmp's asyncio hlapi: answers from `tables`, failing walks listed in `fail`."""

    SWITCH_SCALARS = {"1.3.6.1.2.1.1.1.0": "Dell Networking N3248P-ON, 6.8.1.9", "1.3.6.1.2.1.1.2.0": "1.3.6.1.4.1.674",
                      "1.3.6.1.2.1.1.5.0": "sw"}

    def __init__(self, tables, fail_bulk=(), fail_all=(), get_error=None, columns=None, scalars=None):
        self.tables, self.fail_bulk, self.fail_all, self.get_error = tables, set(fail_bulk), set(fail_all), get_error
        self.columns = columns or snmp.COLUMNS  # {name: oid} the walked OIDs are looked up in
        self.scalars = self.SWITCH_SCALARS if scalars is None else scalars  # {oid: value}
        self.walks = []

    SnmpEngine = staticmethod(lambda: SimpleNamespace(close_dispatcher=lambda: None))
    ContextData = staticmethod(lambda: None)
    CommunityData = staticmethod(lambda community, mpModel=1: community)
    ObjectIdentity = staticmethod(lambda oid: oid)
    ObjectType = staticmethod(lambda identity: identity)

    class UdpTransportTarget:
        @staticmethod
        async def create(address, timeout, retries):
            return address

    async def get_cmd(self, engine, auth, target, context, *oids):
        if self.get_error:
            return self.get_error, None, None, []
        return None, None, None, [(oid, self.scalars.get(oid)) for oid in oids]

    def _rows(self, oid, bulk):
        self.walks.append((oid, "bulk" if bulk else "next"))
        name = next(n for n, o in self.columns.items() if o == oid)
        if name in self.fail_all or bulk and name in self.fail_bulk:
            return [(None, None, ["partial"]), ("No SNMP response received before timeout", None, [])]
        return [(None, None, [(f"{oid}.{index}", value)]) for index, value in self.tables.get(name, {}).items()]

    async def _iterate(self, rows):
        for error, status, binds in rows:
            yield error, status, None, [] if binds == ["partial"] else binds

    def walk_cmd(self, engine, auth, target, context, oid, lexicographicMode=False):
        return self._iterate(self._rows(oid, False))

    def bulk_walk_cmd(self, engine, auth, target, context, non_repeaters, repetitions, oid, lexicographicMode=False):
        return self._iterate(self._rows(oid, True))


def run_collect(fake):
    credential = SimpleNamespace(type="snmp_v2c", options={}, username="")
    with mock.patch.object(snmp, "_hlapi", return_value=fake), mock.patch.object(snmp, "plain", side_effect=lambda v: v):
        return asyncio.run(snmp._collect("192.0.2.1", credential, {"community": "x"}, 30))


class CollectTests(SimpleTestCase):
    TABLES = {"ifDescr": {"1": b"Gi1/0/1"}, "ifName": {"1": b"Gi1/0/1"}, "ifType": {"1": 6},
              "ifAdminStatus": {"1": 1}, "ifOperStatus": {"1": 1}}

    def test_lldp_columns_use_getnext(self):
        fake = FakeHlapi(self.TABLES)
        raw = run_collect(fake)
        self.assertEqual(raw["ifName"], {"1": b"Gi1/0/1"})
        modes = dict(fake.walks)
        self.assertEqual(modes[snmp.COLUMNS["lldpRemSysName"]], "next")  # bulk reads run into objects OS10 can't serve
        self.assertEqual(modes[snmp.COLUMNS["ifName"]], "bulk")
        self.assertIn(snmp.COLUMNS["dnosSwitchportMode"], modes)  # OS6 detected: DNOS columns walked
        self.assertNotIn(snmp.COLUMNS["vmVlan"], modes)

    def test_bulk_timeout_retried_with_getnext(self):
        fake = FakeHlapi({**self.TABLES, "ifAlias": {"1": b"desk"}}, fail_bulk=["ifAlias"])
        raw = run_collect(fake)
        self.assertEqual(raw["ifAlias"], {"1": b"desk"})
        self.assertEqual(raw["_failed"], {})

    def test_optional_column_failure_dropped_whole(self):
        raw = run_collect(FakeHlapi(self.TABLES, fail_all=["ipNetToMediaPhysAddress"]))
        self.assertNotIn("ipNetToMediaPhysAddress", raw)  # never partial
        self.assertIn("ipNetToMediaPhysAddress", raw["_failed"])

    def test_required_column_failure_fails_collection(self):
        with self.assertRaises(CollectorError):
            run_collect(FakeHlapi(self.TABLES, fail_all=["ifOperStatus"]))

    def test_no_response_is_reported_as_authentication(self):
        with self.assertRaises(AuthenticationFailed) as caught:
            run_collect(FakeHlapi(self.TABLES, get_error="No SNMP response received before timeout"))
        self.assertIn("no response from 192.0.2.1", str(caught.exception))
