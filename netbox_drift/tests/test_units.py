"""Unit tests: normalisers, comparators, parsers, schema validation, config diff, cable types (these read Drift
settings, so they use the database)."""
from types import SimpleNamespace

from django.test import SimpleTestCase, TestCase as DbTestCase

from ..collectors.parsers import common, dell, ios
from ..engine import comparators, normalise
from ..engine.configdiff import annotated_lines, config_diff, remediation_snippet
from ..ingestion.schema import unknown_field_warnings, validate_batch, validate_envelope
from .utils import drift_settings


class NormaliseTests(SimpleTestCase):
    def test_interface_names(self):
        for a, b in (("Gi0/1", "GigabitEthernet0/1"), ("gi 1/0/1", "GigabitEthernet1/0/1"),
                     ("Te1/1/1", "TenGigabitEthernet1/1/1"), ("Po1", "Port-channel1"), ("Eth 1/1/1", "ethernet1/1/1"),
                     ("Vl10", "Vlan10"), ("vlan 10", "vlan10"), ("Hu1/0/1", "HundredGigE1/0/1"),
                     ("port-channel5", "Po5"), ("Tengigabitethernet1/0/2", "Te1/0/2")):
            self.assertEqual(normalise.interface_name(a), normalise.interface_name(b), (a, b))
        self.assertNotEqual(normalise.interface_name("Gi0/1"), normalise.interface_name("Gi0/2"))
        self.assertEqual(normalise.interface_name("out-of-band"), "out-of-band")
        self.assertEqual(normalise.interface_name("12"), "12")  # Meraki port IDs

    def test_hostname(self):
        self.assertEqual(normalise.hostname("SW1.corp.example.com"), "sw1")
        self.assertEqual(normalise.hostname("sw1"), "sw1")
        self.assertEqual(normalise.hostname("10.1.2.3"), "10.1.2.3")
        self.assertEqual(normalise.hostname(""), "")

    def test_mac_and_ip(self):
        for value in ("00:1B:54:C2:10:00", "001b.54c2.1000", "00-1b-54-c2-10-00", "001B54C21000"):
            self.assertEqual(normalise.mac(value), "00:1b:54:c2:10:00")
        self.assertEqual(normalise.mac("not a mac"), "")
        self.assertEqual(normalise.ip_interface("10.0.0.1/24"), "10.0.0.1/24")
        self.assertEqual(normalise.ip_host("10.0.0.1/24"), "10.0.0.1")
        self.assertEqual(normalise.ip_interface("bogus"), "")

    def test_versions_and_speeds(self):
        self.assertEqual(normalise.version_tuple("17.9.4a"), ((17, ""), (9, ""), (4, "a")))
        self.assertEqual(normalise.version_tuple("15.2(7)E4")[:3], ((15, ""), (2, ""), (7, "")))
        self.assertEqual(normalise.version_string("Dell OS10 10.5.4.3"), "10.5.4.3")
        self.assertEqual(normalise.speed_kbps("1G"), 1_000_000)
        self.assertEqual(normalise.speed_kbps("100M"), 100_000)
        self.assertEqual(normalise.speed_kbps(1000), 1000)
        self.assertIsNone(normalise.speed_kbps("auto"))


class ComparatorTests(SimpleTestCase):
    def test_basic(self):
        self.assertTrue(comparators.compare("exact", "a", "a"))
        self.assertFalse(comparators.compare("exact", "a", "A"))
        self.assertTrue(comparators.compare("iexact", "a", "A "))
        self.assertTrue(comparators.compare("exact", None, ""))  # both blank
        self.assertTrue(comparators.compare("interface_name", "Gi0/1", "GigabitEthernet0/1"))
        self.assertTrue(comparators.compare("hostname", "SW1.example.com", "sw1"))
        self.assertTrue(comparators.compare("mac", "001b.54c2.1000", "00:1B:54:C2:10:00"))
        self.assertTrue(comparators.compare("ip", "10.0.0.1/24", "10.0.0.1/24"))

    def test_numeric_tolerance(self):
        self.assertTrue(comparators.compare("numeric", 1500, "1500"))
        self.assertFalse(comparators.compare("numeric", 1500, 9000))
        self.assertTrue(comparators.compare("numeric", 81000, 80000, {"tolerance": 1000}))
        self.assertTrue(comparators.compare("numeric", 80500, 80000, {"tolerance_percent": 1}))
        self.assertFalse(comparators.compare("numeric", 82000, 80000, {"tolerance_percent": 1}))
        self.assertFalse(comparators.compare("numeric", "abc", 1))

    def test_set_and_versions(self):
        self.assertTrue(comparators.compare("set", [20, 10], [10, 20]))
        self.assertFalse(comparators.compare("set", [10], [10, 20]))
        self.assertTrue(comparators.compare("set", [], None))
        self.assertTrue(comparators.compare("version", "17.09.04a", "17.9.4a"))
        self.assertFalse(comparators.compare("version", "17.9.4", "17.9.5"))
        self.assertTrue(comparators.compare("version_in", "10.5.4.3", "DELLOS10 10.5.4.3"))
        self.assertFalse(comparators.compare("version_in", "10.6.0.6", "DELLOS10 10.5.4.3"))

    def test_object_comparators(self):
        device_type = SimpleNamespace(model="S4148F-ON", part_number="09H9MN", slug="s4148f-on")
        self.assertTrue(comparators.compare("device_type", "S4148F-ON", device_type))
        self.assertTrue(comparators.compare("device_type", "s4148fon", device_type))
        self.assertFalse(comparators.compare("device_type", "N3048", device_type))
        self.assertFalse(comparators.compare("device_type", "N3048", None))
        platform = SimpleNamespace(slug="dellos10-10543", name="DELLOS10 10.5.4.3")
        self.assertTrue(comparators.compare("platform", "dellos10", platform))
        self.assertTrue(comparators.compare("platform", "DELLOS10 10.5.4.3", platform))
        self.assertFalse(comparators.compare("platform", "ios", platform))
        # NetBox platforms are often named without the vendor.
        for observed, slug in (("cisco_nxos", "nx-os"), ("cisco_iosxr", "ios-xr"), ("cisco_iosxr", "cisco-xr"),
                               ("arista_eos", "eos"), ("juniper_junos", "junos-21-4"), ("cisco_ios", "ios"),
                               ("cisco_ios", "ios-xe"), ("cisco_ios", "IOS 15.2")):
            self.assertTrue(comparators.compare("platform", observed, SimpleNamespace(slug=slug, name=slug)), slug)
        ios = SimpleNamespace(slug="cisco-ios", name="Cisco IOS")
        for observed in ("cisco_nxos", "cisco_iosxr", "arista_eos", "juniper_junos"):
            self.assertFalse(comparators.compare("platform", observed, ios), observed)
        for slug, name in (("ios-xr", "IOS XR"), ("cisco-ios-xr", "Cisco IOS-XR"), ("cisco_iosxr", "Cisco IOS XR 7.3")):
            self.assertFalse(comparators.compare("platform", "cisco_ios", SimpleNamespace(slug=slug, name=name)), slug)
        for slug in ("cisco-ios", "cisco-ios-xe", "cisco-ios-17-9"):
            self.assertTrue(comparators.compare("platform", "cisco_ios", SimpleNamespace(slug=slug, name=slug)), slug)
        self.assertTrue(comparators.compare("power_state", "poweredOn", "active"))
        self.assertFalse(comparators.compare("power_state", "poweredOff", "active"))
        self.assertTrue(comparators.compare("power_state", "poweredOff", "offline"))
        self.assertTrue(comparators.compare("power_state", "weird", "active"))  # unknown state: no opinion


OS6_VERSION = """
Switch: 1

System Description............................. Dell EMC Networking N3048EP-ON, 6.6.3.10, Linux 4.14.174
System Model ID................................ N3048EP-ON
Machine Type................................... Dell EMC Networking N3048EP-ON
Serial Number.................................. CN0ABCDEF12345
Burned In MAC Address.......................... F8B1.5689.B17C

unit active      backup      current-active next-active
---- ----------- ----------- -------------- --------------
1    6.6.3.10    6.6.3.6     6.6.3.10       6.6.3.10
"""

OS6_SYSTEM = """
System Description: Dell EMC Networking Switch
Service Tag:  ABC1234
"""

OS6_CONFIG = """!Current Configuration:
hostname "edge-sw-01"
vlan 10,20
exit
vlan 10
name "USERS"
exit
interface vlan 10
ip address 10.10.0.21 255.255.255.0
exit
interface out-of-band
ip address 192.0.2.10 255.255.255.0 192.0.2.1
exit
interface Gi1/0/1
description "AP-L2-01"
switchport access vlan 10
exit
interface Gi1/0/2
shutdown
switchport mode trunk
switchport trunk allowed vlan 10,20
switchport trunk native vlan 10
exit
interface Gi1/0/3
channel-group 1 mode active
exit
interface range Gi1/0/10-20
switchport access vlan 20
exit
"""

OS6_STATUS = """
Port       Description               Vlan  Duplex Speed   Neg  Link   Flow Ctrl
                                                               State  Status
---------  ------------------------- ----- ------ ------- ---- ------ ---------
Gi1/0/1    AP-L2-01                  10    Full   1000    Auto Up     Active
Gi1/0/2                              Trnk  N/A    Unknown Auto Down   Inactive
Te1/0/1                                    Full   10000   Off  Up     Active
"""

OS6_LLDP = """
LLDP Remote Device Summary

Local
Interface RemID   Chassis ID          Port ID           System Name
--------- ------- ------------------- ----------------- -----------------
Gi1/0/48  3       F8:B1:56:89:B1:7C   Te1/0/1           core-sw-01
"""

OS6_ARP = """
Age: 0h 0m 0s
IP Address      MAC Address       Interface                 Type      Age
--------------- ----------------- ------------------------- --------  -----------
10.10.0.1       0011.2233.4455    Vl10                      Dynamic   0h 1m 0s
"""

OS10_VERSION = """Dell EMC Networking OS10 Enterprise
Copyright (c) 1999-2020 by Dell Inc. All Rights Reserved.
OS Version: 10.5.4.3
Build Version: 10.5.4.3.217
System Type: S4148F-ON
Architecture: x86_64
Up Time: 1 week 4 days 23:20:51
"""

OS10_INVENTORY = """Product               : S4148F-ON
Description           : S4148F-ON 48x10GbE, 2x40GbE QSFP+, 4x100GbE QSFP28 Interface Module
Software version      : 10.5.4.3
Product Base          :
Product Serial Number :
Product Part Number   :

Unit Type                    Part Number Rev  Piece Part ID        Svc Tag  Exprs Svc Code
-------------------------------------------------------------------------------------------
* 1  S4148F-ON               09H9MN      X01  TW-09H9MN-12345-6AB-0001 5CXYZ12  123 456 789 01
  1  S4148F-ON-PWR-1-AC      06FKHH      A00  CN-06FKHH-12345-6AB-0002
"""

OS10_CONFIG = """! Version 10.5.4.3
hostname core-sw-01
!
interface vlan10
 no shutdown
 ip address 10.10.0.1/24
!
interface port-channel1
 no shutdown
 switchport mode trunk
 switchport access vlan 1
 switchport trunk allowed vlan 10,20
!
interface ethernet1/1/1
 description "server-01"
 no shutdown
 switchport access vlan 10
 mtu 9216
!
interface ethernet1/1/2
 no shutdown
 channel-group 1 mode active
 no switchport
!
interface ethernet1/1/3
 shutdown
!
"""

OS10_STATUS = """
---------------------------------------------------------------------------------------------------
Port            Description     Status   Speed    Duplex   Mode Vlan Tagged-Vlans
---------------------------------------------------------------------------------------------------
Eth 1/1/1       server-01       up       10G      full     A    10   -
Eth 1/1/2                       up       10G      full     -    -    -
Eth 1/1/3                       down     0        auto     A    1    -
Po 1                            up       20G      full     T    1    10,20
"""

# Real OS10 layout: values start one character left of the last two titles; a port can list two neighbours.
OS10_LLDP = """
Loc PortID          Rem Host Name        Rem Port Id                    Rem Chassis Id
--------------------------------------------------------------------------------------
ethernet1/1/1       Not Advertised       00:60:16:a1:ed:50             00:60:16:a1:ed:50
ethernet1/1/1       Dell EMC PowerStore  00:60:16:a1:ed:40             CRK00231007307-A
ethernet1/1/49      edge-sw-01           Gi1/0/48                      f8:b1:56:89:b1:7c
mgmt1/1/1           DC1-CORE-02          ethernet1/1/46                e8:65:5f:00:50:00
"""

OS10_ARP = """
Address        Hardware address    Interface                     Egress Interface
------------------------------------------------------------------------------------
10.10.0.20     00:11:22:33:44:66   vlan10                        ethernet1/1/1
"""


class DellParserTests(SimpleTestCase):
    def test_os6(self):
        data = dell.parse_os6({"version": OS6_VERSION, "system": OS6_SYSTEM, "config": OS6_CONFIG,
                               "status": OS6_STATUS, "lldp": OS6_LLDP, "arp": OS6_ARP})
        self.assertEqual(data["facts"]["hostname"], "edge-sw-01")
        self.assertEqual(data["facts"]["serial"], "ABC1234")  # service tag preferred
        self.assertEqual(data["facts"]["model"], "N3048EP-ON")
        self.assertEqual(data["facts"]["os_version"], "6.6.3.10")
        self.assertIn({"name": "Unit 1", "serial": "CN0ABCDEF12345", "part_id": "N3048EP-ON",
                       "description": "Chassis board serial"}, data["inventory"])
        gi1 = data["interfaces"]["GigabitEthernet1/0/1"]
        self.assertEqual((gi1["mode"], gi1["untagged_vlan"], gi1["description"]), ("access", 10, "AP-L2-01"))
        self.assertEqual(gi1["oper_status"], "up")
        self.assertEqual(gi1["speed_kbps"], 1_000_000)
        gi2 = data["interfaces"]["GigabitEthernet1/0/2"]
        self.assertFalse(gi2["enabled"])
        self.assertEqual((gi2["mode"], gi2["untagged_vlan"], gi2["tagged_vlans"]), ("tagged", 10, [20]))
        self.assertNotIn("speed_kbps", gi2)  # down: speed not reported
        self.assertEqual(data["interfaces"]["GigabitEthernet1/0/3"]["lag"], "Port-channel1")
        self.assertNotIn("range", " ".join(data["interfaces"]))  # interface range blocks are not expanded
        self.assertIn({"interface": "vlan 10", "address": "10.10.0.21/24", "vrf": None}, data["ips"])
        self.assertIn({"interface": "out-of-band", "address": "192.0.2.10/24", "vrf": None}, data["ips"])
        self.assertEqual(data["vlans"][10], "USERS")
        self.assertIn(20, data["vlans"])
        self.assertEqual(data["neighbors"][0]["local_interface"], "GigabitEthernet1/0/48")
        self.assertEqual(data["neighbors"][0]["remote_system"], "core-sw-01")
        self.assertEqual(data["neighbors"][0]["remote_chassis_id"], "f8:b1:56:89:b1:7c")
        self.assertEqual(data["arp"][0], {"address": "10.10.0.1", "mac": "00:11:22:33:44:55",
                                          "interface": "vlan 10"})

    def test_trunk_untagged_vlan(self):
        os6 = "interface Te1/0/1\nswitchport mode trunk\nswitchport access vlan 52\nexit\n"
        _, interfaces, _, _ = common.parse_ios_style_config(os6)
        # A leftover access VLAN doesn't apply to an OS6/IOS trunk: its native VLAN (default 1) does.
        self.assertEqual((interfaces["Te1/0/1"]["mode"], interfaces["Te1/0/1"]["untagged_vlan"]), ("tagged-all", 1))
        native = "interface Gi1/0/1\nswitchport mode trunk\nswitchport access vlan 52\n" \
                 "switchport trunk native vlan 10\nexit\n"
        self.assertEqual(common.parse_ios_style_config(native)[1]["Gi1/0/1"]["untagged_vlan"], 10)
        os10 = ("interface ethernet1/1/41\n switchport mode trunk\n switchport trunk allowed vlan 52,251\n!\n"
                "interface port-channel1\n switchport mode trunk\n switchport access vlan 5\n"
                " switchport trunk allowed vlan 10\n!\n")
        _, interfaces, _, _ = common.parse_ios_style_config(os10, trunk_untagged_from_access=True)
        # OS10: the untagged VLAN is "switchport access vlan"; a trunk without one has none (not VLAN 1).
        self.assertEqual((interfaces["ethernet1/1/41"]["untagged_vlan"], interfaces["ethernet1/1/41"]["tagged_vlans"]),
                         ("", [52, 251]))
        self.assertEqual(interfaces["port-channel1"]["untagged_vlan"], 5)

    def test_os10(self):
        data = dell.parse_os10({"version": OS10_VERSION, "inventory": OS10_INVENTORY, "config": OS10_CONFIG,
                                "status": OS10_STATUS, "lldp": OS10_LLDP, "arp": OS10_ARP})
        facts = data["facts"]
        self.assertEqual((facts["hostname"], facts["serial"], facts["model"], facts["os_version"]),
                         ("core-sw-01", "5CXYZ12", "S4148F-ON", "10.5.4.3"))
        e1 = data["interfaces"]["ethernet1/1/1"]
        self.assertEqual((e1["mode"], e1["untagged_vlan"], e1["mtu"], e1["description"]), ("access", 10, 9216,
                                                                                            "server-01"))
        self.assertEqual(e1["speed_kbps"], 10_000_000)
        self.assertEqual(data["interfaces"]["ethernet1/1/2"]["lag"], "Port-channel1")
        self.assertFalse(data["interfaces"]["ethernet1/1/3"]["enabled"])
        po = data["interfaces"]["port-channel1"]
        self.assertEqual((po["mode"], po["untagged_vlan"], po["tagged_vlans"]), ("tagged", 1, [10, 20]))
        self.assertIn({"interface": "vlan10", "address": "10.10.0.1/24", "vrf": None}, data["ips"])
        self.assertEqual([n["local_interface"] for n in data["neighbors"]],
                         ["ethernet1/1/1", "ethernet1/1/49", "mgmt1/1/1"])
        neighbours = {n["local_interface"]: n for n in data["neighbors"]}
        self.assertEqual(neighbours["mgmt1/1/1"]["remote_port"], "ethernet1/1/46")
        self.assertEqual(neighbours["mgmt1/1/1"]["remote_chassis_id"], "e8:65:5f:00:50:00")
        self.assertEqual(neighbours["ethernet1/1/1"]["remote_system"], "Dell EMC PowerStore")  # named one kept
        self.assertEqual(neighbours["ethernet1/1/49"]["remote_port"], "Gi1/0/48")
        self.assertEqual(data["arp"][0]["mac"], "00:11:22:33:44:66")
        self.assertTrue(any(i["name"] == "S4148F-ON-PWR-1-AC" for i in data["inventory"]))

    def test_os10_unreadable_part(self):
        inventory = OS10_INVENTORY + ("  1  S4148F-ON-FANTRAY-2      NA             NA     NA----"
                                      "                      NA         NA              \n")
        data = dell.parse_os10({"version": OS10_VERSION, "inventory": inventory, "config": OS10_CONFIG})
        fan = next(i for i in data["inventory"] if i["name"] == "S4148F-ON-FANTRAY-2")
        # Installed but unreadable: kept, with the part and serial blank rather than "NA" / "NA----".
        self.assertEqual((fan["part_id"], fan["serial"]), ("", ""))
        psu = next(i for i in data["inventory"] if i["name"] == "S4148F-ON-PWR-1-AC")
        self.assertEqual((psu["part_id"], psu["serial"]), ("06FKHH", "CN-06FKHH-12345-6AB-0002"))

    def test_names(self):
        self.assertEqual(dell.normalise_os6_name("Gi1/0/1"), "GigabitEthernet1/0/1")
        self.assertEqual(dell.normalise_os6_name("Te1/0/1"), "TenGigabitEthernet1/0/1")
        self.assertEqual(dell.normalise_os6_name("Po1"), "port-channel1")
        self.assertEqual(dell.normalise_os6_name("Vl10"), "vlan 10")
        self.assertEqual(dell.normalise_os10_name("Eth 1/1/1"), "ethernet1/1/1")
        self.assertEqual(dell.normalise_os10_name("Po 12"), "port-channel12")

    def test_columns_and_vlans(self):
        self.assertEqual(common.expand_vlan_list("10,20-22, 30"), [10, 20, 21, 22, 30])
        self.assertEqual(common.expand_vlan_list("none"), [])
        self.assertEqual(common.parse_speed("10G"), 10_000_000)
        self.assertEqual(common.parse_speed("1000"), 1_000_000)
        self.assertIsNone(common.parse_speed("Unknown"))
        self.assertEqual(common.parse_columns("nothing here", ["Port"]), [])


class IOSParserTests(SimpleTestCase):
    def test_from_napalm(self):
        data = ios.from_napalm(
            facts={"hostname": "lon-acc-01", "serial_number": "FOC2231X0AB", "model": "C9300-48P",
                   "vendor": "Cisco", "os_version": "Cisco IOS XE Software, Version 17.09.04a"},
            interfaces={"GigabitEthernet1/0/1": {"is_enabled": True, "is_up": True, "description": "AP",
                                                 "mac_address": "70:1F:53:AA:01:01", "mtu": 1500, "speed": 1000.0},
                        "GigabitEthernet1/0/2": {"is_enabled": False, "is_up": False, "description": "",
                                                 "mac_address": "", "mtu": 1500, "speed": -1}},
            interfaces_ip={"Vlan10": {"ipv4": {"10.10.0.21": {"prefix_length": 24}},
                                      "ipv6": {"fe80::1": {"prefix_length": 64}}}},
            vlans={"10": {"name": "USERS", "interfaces": []}},
            lldp={"GigabitEthernet1/0/48": [{"remote_system_name": "core-01", "remote_port": "Te1/1/3",
                                             "remote_chassis_id": "00:1b:54:c2:10:00"}]},
            arp=[{"ip": "10.10.0.1", "mac": "00:11:22:33:44:55", "interface": "Vlan10"}],
            config="hostname lon-acc-01\n",
            cdp=[{"local_port": "GigabitEthernet1/0/47", "destination_host": "ap-01.example.com",
                  "remote_port": "GigabitEthernet0", "management_ip": "10.10.0.50"}],
            inventory=[{"name": "Switch 1", "sn": "FOC2231X0AB", "pid": "C9300-48P", "descr": "chassis"},
                       {"name": "PSU 1", "sn": "LIT1234", "pid": "PWR-C1-715WAC", "descr": "psu"}],
            switchport=[{"interface": "Gi1/0/1", "admin_mode": "static access", "access_vlan": "10"},
                        {"interface": "Gi1/0/2", "admin_mode": "trunk", "native_vlan": "1",
                         "trunking_vlans": ["10,20"]}],
        )
        self.assertEqual(data["facts"]["os_version"], "17.09.04a")
        g1 = data["interfaces"]["GigabitEthernet1/0/1"]
        self.assertEqual((g1["speed_kbps"], g1["mode"], g1["untagged_vlan"], g1["mac"]),
                         (1_000_000, "access", 10, "70:1f:53:aa:01:01"))
        self.assertEqual(data["interfaces"]["GigabitEthernet1/0/2"]["tagged_vlans"], [10, 20])
        self.assertEqual(data["ips"], [{"interface": "Vlan10", "address": "10.10.0.21/24", "vrf": None}])
        self.assertEqual([n["protocol"] for n in data["neighbors"]], ["lldp", "cdp"])
        self.assertEqual(data["neighbors"][1]["remote_system"], "ap-01")
        self.assertEqual(data["inventory"], [{"name": "PSU 1", "serial": "LIT1234", "part_id": "PWR-C1-715WAC",
                                              "description": "psu"}])


class DeviceObservationTests(SimpleTestCase):
    def test_structure_to_observations(self):
        from ..collectors.devices import device_observations

        data = dell.parse_os10({"version": OS10_VERSION, "inventory": OS10_INVENTORY, "config": OS10_CONFIG,
                                "status": OS10_STATUS, "lldp": OS10_LLDP, "arp": OS10_ARP})
        data["facts"]["management_ip"] = "192.0.2.1"
        observations = device_observations("d0", data)
        types = {o["type"] for o in observations}
        self.assertTrue({"device", "interface", "ip_address", "vlan", "neighbor", "inventory_item", "arp_entry",
                         "config"} <= types)
        device = observations[0]
        self.assertEqual(device["key"], {"serial": "5CXYZ12"})
        self.assertEqual(device["data"]["manufacturer"], "Dell")
        self.assertEqual(validate_envelope({"schema_version": "1.0", "collected_at": "2026-11-23T00:00:00Z",
                                            "scope": {"complete": True}, "observations": observations}), [])


class SchemaTests(SimpleTestCase):
    def envelope(self, **kw):
        base = {"schema_version": "1.0", "collected_at": "2026-11-23T02:00:14Z", "scope": {"complete": False},
                "observations": [{"type": "device", "key": {"serial": "X"}, "data": {"hostname": "a"}}]}
        base.update(kw)
        return base

    def test_valid(self):
        self.assertEqual(validate_envelope(self.envelope()), [])

    def test_pointers(self):
        errors = validate_envelope(self.envelope(observations=[
            {"type": "device", "key": {"serial": "X"}},
            {"type": "interface", "key": {"description": "no name"}},
        ]))
        self.assertTrue(any(e["pointer"].startswith("/observations/1/key") for e in errors), errors)

    def test_unknown_type_and_version(self):
        self.assertTrue(validate_envelope(self.envelope(observations=[{"type": "toaster", "key": {"a": 1}}])))
        self.assertTrue(validate_envelope(self.envelope(schema_version="2.0")))
        self.assertTrue(validate_envelope(self.envelope(collected_at="yesterday")))
        self.assertTrue(validate_envelope([]))
        self.assertTrue(validate_envelope(self.envelope(extra_top_level=1)))

    def test_unknown_data_fields_warn(self):
        warnings = unknown_field_warnings([{"type": "device", "key": {}, "data": {"hostname": "a", "colour": "x"}}])
        self.assertEqual(warnings[0]["pointer"], "/observations/0/data/colour")

    def test_batch(self):
        self.assertEqual(validate_batch({"observations": [{"type": "vlan", "key": {"vid": 1}}]}), [])
        self.assertTrue(validate_batch({"observations": []}))


class ConfigDiffTests(SimpleTestCase):
    def test_diff_and_ignore(self):
        intended = "hostname a\n!\ninterface Gi1\n description x\nntp server 1.1.1.1\n"
        running = "Building configuration...\nhostname a\n!\ninterface Gi1\n description y\nntp clock-period 123\n"
        result = config_diff(intended, running, [r"^Building configuration", r"^ntp clock-period", r"^!"])
        self.assertTrue(result["changed"])
        self.assertEqual((result["added"], result["removed"]), (1, 2))
        same = config_diff("a\nb\n", "a\nb\n! comment\n", [r"^!"])
        self.assertFalse(same["changed"])
        kinds = {k for k, _ in annotated_lines(intended, running, [r"^ntp clock-period"])}
        self.assertTrue({"same", "added", "removed", "ignored"} <= kinds)
        snippet = remediation_snippet(intended, running, [r"^Building", r"^ntp clock-period", r"^!"])
        self.assertIn(" description x", snippet)
        self.assertIn("never pushes config", snippet)


OS10_SHOW_VLAN = """Codes: * - Default VLAN, M - Management VLAN, R - Remote Port Mirroring VLANs,
       @ - Attached to Virtual Network, P - Primary, C - Community, I - Isolated,
       S - VLAN-Stack VLAN
Q: A - Access (Untagged), T - Tagged
    NUM    Status    Description                     Q Ports
*   1      Active    **Default_VLAN**                A Eth1/1/16-1/1/17,1/1/24-1/1/30
    52     Active    Management                      T Eth1/1/23-1/1/24
    200    Active    Servers                         T Eth1/1/16-1/1/17
                                                     A Eth1/1/9-1/1/10,1/1/13
    252    Active    FW<->Switch A                   A Eth1/1/22
    253    Inactive  **Test_VLAN**
"""

OS10_SHOW_INTERFACE = """Ethernet 1/1/1 is up, line protocol is down
Hardware is Eth, address is 00:11:22:33:44:01
    Current address is 00:11:22:33:44:01
Interface index is 16
Internet address is not set
MTU 9216 bytes, IP MTU 9184 bytes
LineSpeed 0, Auto-Negotiation on, Link-Training off
Time since last interface status change: 1 weeks


Ethernet 1/1/9 is up, line protocol is up
Description: server-01
Hardware is Eth, address is 00:11:22:33:44:09
MTU 1532 bytes, IP MTU 1500 bytes
LineSpeed 10G, Auto-Negotiation on

Ethernet 1/1/30 is down, line protocol is down
MTU 1532 bytes, IP MTU 1500 bytes

Vlan 52 is up, line protocol is up
Description: Management
Address is 00:11:22:33:44:ff, Current address is 00:11:22:33:44:ff
Internet address is 192.0.2.5/24
MTU 1532 bytes, IP MTU 1500 bytes
LineSpeed 10G

Management 1/1/1 is up, line protocol is down
Hardware is Eth, address is 00:11:22:33:44:aa
MTU 1532 bytes, IP MTU 1500 bytes
LineSpeed 0
"""


class OS10PrivilegeOneTests(SimpleTestCase):
    def test_port_lists(self):
        self.assertEqual(dell.expand_port_list("Eth1/1/16-1/1/17,1/1/24"), ["Eth1/1/16", "Eth1/1/17", "Eth1/1/24"])
        self.assertEqual(dell.expand_port_list("Eth1/1/25:1-1/1/25:2"), ["Eth1/1/25:1", "Eth1/1/25:2"])
        self.assertEqual(dell.expand_port_list("Po1-2"), ["Po1", "Po2"])

    def test_show_vlan(self):
        names, ports = dell.parse_os10_show_vlan(OS10_SHOW_VLAN)
        self.assertEqual(names[200], "Servers")
        self.assertEqual(names[252], "FW<->Switch A")  # trailing "A" in a name is not membership
        self.assertIn(253, names)
        self.assertEqual(ports["ethernet1/1/16"], {"untagged": 1, "tagged": [200]})
        self.assertEqual(ports["ethernet1/1/9"], {"untagged": 200, "tagged": []})
        self.assertEqual(ports["ethernet1/1/22"], {"untagged": 252, "tagged": []})
        self.assertEqual(ports["ethernet1/1/23"]["tagged"], [52])

    def test_without_running_config(self):
        data = dell.parse_os10({"version": OS10_VERSION, "inventory": OS10_INVENTORY,
                                "config": dell.cli_output("% Error: Unrecognized command."), "status": OS10_STATUS,
                                "interfaces": OS10_SHOW_INTERFACE, "vlan": OS10_SHOW_VLAN, "_prompt": "core-sw-01"})
        self.assertEqual(data["facts"]["hostname"], "core-sw-01")  # from the prompt
        self.assertTrue(data["facts"]["interfaces_complete"])
        self.assertEqual(data["config"], "")
        self.assertTrue(data["notes"])
        e9 = data["interfaces"]["ethernet1/1/9"]
        self.assertEqual((e9["description"], e9["mtu"], e9["mode"], e9["untagged_vlan"], e9["speed_kbps"]),
                         ("server-01", 1532, "access", 200, 10_000_000))
        self.assertFalse(data["interfaces"]["ethernet1/1/30"]["enabled"])
        self.assertNotIn("speed_kbps", data["interfaces"]["ethernet1/1/1"])  # link down
        self.assertEqual(data["interfaces"]["ethernet1/1/16"]["tagged_vlans"], [200])
        self.assertIn("mgmt1/1/1", data["interfaces"])
        self.assertIn({"interface": "vlan52", "address": "192.0.2.5/24", "vrf": None}, data["ips"])
        self.assertEqual(dell.cli_output("% Error: Unrecognized command."), "")

    def test_admin_down_port_listed_in_status_without_running_config(self):
        status = OS10_STATUS.rstrip("\n") + "\nEth 1/1/30                      down     0        auto     A    1    -\n"
        data = dell.parse_os10({"version": OS10_VERSION, "inventory": OS10_INVENTORY, "config": "",
                                "status": status, "interfaces": OS10_SHOW_INTERFACE, "vlan": OS10_SHOW_VLAN})
        # 'show interface' says "is down" (administratively down); the status table's "down" is only the link.
        self.assertFalse(data["interfaces"]["ethernet1/1/30"]["enabled"])
        self.assertTrue(data["interfaces"]["ethernet1/1/1"]["enabled"])  # "is up, line protocol is down"

    def test_os6_without_service_tag_and_version_rules(self):
        data = dell.parse_os6({"version": OS6_VERSION, "config": "", "status": OS6_STATUS})
        self.assertEqual(data["facts"]["serial"], "")  # board serial is not a NetBox serial
        self.assertEqual(data["inventory"][0]["serial"], "CN0ABCDEF12345")
        self.assertTrue(comparators.compare("version_in", "6.8.1.9", "dellos6"))  # no version documented
        self.assertFalse(comparators.compare("version_in", "6.8.1.9", "DELLOS6 6.7.1.2"))
        self.assertEqual(dell.normalise_os10_name("Null"), "null0")
        names, _ = dell.parse_os10_show_vlan(OS10_SHOW_VLAN)
        data10 = dell.parse_os10({"version": OS10_VERSION, "vlan": OS10_SHOW_VLAN, "interfaces": OS10_SHOW_INTERFACE})
        self.assertEqual(data10["vlans"][200], "")  # descriptions are not VLAN names

    def test_os6_68_status_layout_and_detached_ports(self):
        status = """
Port      Description     Duplex Speed   Neg  Link    Flow  M  VLAN
                                              State   Ctrl
--------- --------------- ------ ------- ---- ------- ----- -- -------------------
Gi1/0/1   Access-Point    Full   1000    Auto Up      On    T  (10),110,900
Gi1/0/2   PC              N/A    Unknown Auto Down    On    A  10
Te1/0/2                   10000   Off  Down    On    A  1
Hu1/0/1                   N/A     N/A  Detach  N/A
Te4/0/1                   N/A     N/A  Detach  N/A
"""
        data = dell.parse_os6({"version": OS6_VERSION, "status": status,
                               "system": "Unit Service tag       Serial number           Asset tag\n"
                                         "---- ------------      --------------          ------------\n"
                                         "1    AAAAAA1           TW0GP1PTDNT0034J0078    none\n"
                                         "2    AAAAAA2           TW0GP1PTDNT0034I0143    none\n"})
        self.assertEqual(data["interfaces"]["GigabitEthernet1/0/1"]["oper_status"], "up")
        self.assertEqual(data["interfaces"]["GigabitEthernet1/0/1"]["speed_kbps"], 1_000_000)
        self.assertEqual(data["interfaces"]["TenGigabitEthernet1/0/2"]["oper_status"], "down")
        self.assertEqual(data["interfaces"]["Hu1/0/1"], {"present": False})
        self.assertEqual(data["facts"]["unit_serials"], {1: "AAAAAA1", 2: "AAAAAA2"})

    def test_os10_breakout_settings_and_reserved_vlan(self):
        """'interface breakout 1/1/25 map 100g-1x' isn't an interface; VLAN 4094 is OS10's VLT interconnect VLAN."""
        config = OS10_CONFIG + "\ninterface breakout 1/1/25 map 100g-1x\n!\ninterface vlan4094\n no shutdown\n ip address 192.0.2.1/30\n!\n"
        data = dell.parse_os10({"version": OS10_VERSION, "inventory": OS10_INVENTORY, "config": config,
                                "status": OS10_STATUS, "lldp": OS10_LLDP, "arp": OS10_ARP})
        self.assertFalse([n for n in data["interfaces"] if "breakout" in n.lower()])
        self.assertNotIn(4094, data["vlans"])
        self.assertNotIn("vlan4094", [ip["interface"] for ip in data["ips"]])
        # Listed as there but not compared, so that one documented in NetBox isn't reported as not seen.
        self.assertEqual(data["interfaces"]["vlan4094"], {"present": False})
        self.assertTrue(data["interfaces"])  # the real interfaces are still there

    def test_stack_unit_one_name(self):
        self.assertEqual(normalise.unit_one("Hu2/0/1"), "Hu1/0/1")
        self.assertEqual(normalise.unit_one("ethernet3/1/12"), "ethernet1/1/12")
        self.assertEqual(normalise.unit_one("GigabitEthernet1/0/5"), "GigabitEthernet1/0/5")

    def test_os6_port_channel_table(self):
        """Regression: port channels are a second table with their own columns; slicing them at the port table's
        positions turned "Po2     Po-Ch_to_Core" into interface "port-channel2Po" with description "-Ch_to_Core"."""
        status = """
Port      Description     Duplex Speed   Neg  Link    Flow  M  VLAN
                                              State   Ctrl
--------- --------------- ------ ------- ---- ------- ----- -- -------------------
Gi1/0/1   Access-Point    Full   1000    Auto Up      On    T  (10),110,900
Gi1/0/2   PC              N/A    Unknown Auto Down    On    A  10
oob  Out-Of-Band                     Down


Port    Description                    Link    M  VLAN
Channel                                State
------- ------------------------------ ------- -- -------------------
Po1     Po-Ch_to_Core                  Down    T  (1),10
Po2     Po-Ch_to_Core                  Up      T  (1),10,52,110,230,
                                                 900
"""
        data = dell.parse_os6({"version": OS6_VERSION, "status": status})
        interfaces = data["interfaces"]
        self.assertNotIn("port-channel2Po", interfaces)
        self.assertEqual(interfaces["port-channel2"]["description"], "Po-Ch_to_Core")
        self.assertEqual(interfaces["port-channel2"]["oper_status"], "up")
        self.assertEqual(interfaces["port-channel1"]["oper_status"], "down")
        self.assertEqual(interfaces["GigabitEthernet1/0/1"]["description"], "Access-Point")
        self.assertEqual(interfaces["GigabitEthernet1/0/1"]["speed_kbps"], 1_000_000)
        self.assertEqual(interfaces["GigabitEthernet1/0/2"]["oper_status"], "down")


class FoldContainedFixesTests(SimpleTestCase):
    """The same change is never raised twice: a fix contained in a larger fix on the same object is folded."""

    @staticmethod
    def detection(field, fields, pk=1, m2m=None, informational=False, **extra):
        from ..engine.checks import Detection

        proposal = {"action": "update", "model": "dcim.interface", "pk": pk, "fields": fields, **extra}
        if m2m:
            proposal["m2m"] = m2m
        return Detection(kind="mismatch", object_type="interface", key_str=f"nb|dcim.interface|{pk}", name="e1",
                         field=field, proposed_change=proposal, informational=informational,
                         field_diffs={field: {"label": field.replace("_", " ").title()}})

    def fold(self, detections):
        from ..engine.checks import Evaluator

        state = SimpleNamespace(detections=list(detections), covered={})
        Evaluator.fold_contained_fixes(state)
        return state

    def test_contained_fix_is_folded_into_the_larger_one(self):
        mode = self.detection("mode", {"mode": "tagged"})
        tagged = self.detection("tagged_vlans", {"mode": "tagged"}, m2m={"tagged_vlans": [3, 2]})
        untagged = self.detection("untagged_vlan", {"mode": "tagged", "untagged_vlan": 1})
        state = self.fold([mode, tagged, untagged])
        self.assertEqual([d.field for d in state.detections], ["tagged_vlans", "untagged_vlan"])
        self.assertIn("Included in the Tagged Vlans fix", state.covered[mode.fingerprint])

    def test_what_is_not_folded(self):
        cases = [
            # a different value, a different object, identical changes, informational, or a post-action
            [self.detection("mode", {"mode": "access"}), self.detection("untagged_vlan", {"mode": "tagged",
                                                                                          "untagged_vlan": 1})],
            [self.detection("mode", {"mode": "tagged"}, pk=2), self.detection("untagged_vlan", {
                "mode": "tagged", "untagged_vlan": 1})],
            [self.detection("a", {"x": 1}), self.detection("b", {"x": 1})],
            [self.detection("mode", {"mode": "tagged"}, informational=True),
             self.detection("untagged_vlan", {"mode": "tagged", "untagged_vlan": 1})],
            [self.detection("mac", {"mode": "tagged"}, post={"set_primary_mac": 1}),
             self.detection("untagged_vlan", {"mode": "tagged", "untagged_vlan": 1})],
        ]
        for detections in cases:
            state = self.fold(detections)
            self.assertEqual(len(state.detections), 2, [d.field for d in detections])
            self.assertEqual(state.covered, {})


class NeighbourNameTests(SimpleTestCase):
    def test_meraki_system_name_and_stack_unit(self):
        from ..collectors.meraki import meraki_system_name
        from ..engine.normalise import stack_unit

        self.assertEqual(meraki_system_name("Meraki MS250-48FP - BR-SW-02"), "BR-SW-02")
        self.assertEqual(meraki_system_name("Meraki MR44 - BR-AP-01"), "BR-AP-01")
        self.assertEqual(meraki_system_name("core-01"), "core-01")
        self.assertEqual(stack_unit("Gi2/0/31"), 2)
        self.assertEqual(stack_unit("ethernet1/1/5"), 1)
        self.assertIsNone(stack_unit("0"))


class _Port:
    def __init__(self, kind, name):
        self.type, self.device, self.name = kind, "sw", name

    def __str__(self):
        return self.name


@drift_settings()
class CableTypeTests(DbTestCase):
    """Which cable a 'cable missing' fix creates, from the modules in the two ports."""

    def setUp(self):
        super().setUp()
        from ..constants import clear_settings_cache

        clear_settings_cache()
        self.addCleanup(clear_settings_cache)

    def end(self, kind="10gbase-x-sfpp", name="ethernet1/1/1"):
        return _Port(kind, name)

    def test_modules(self):
        from ..engine.cabling import from_module

        cases = {
            "SFP28 25GBASE-CR-5.0M": ("dac-passive", 5.0),
            "QSFP28 100GBASE-CR4-0.5M": ("dac-passive", 0.5),
            "SFP-H10GB-CU3M": ("dac-passive", 3.0),
            "SFP-H10GB-ACU7M": ("dac-active", 7.0),
            "QSFP-100G-AOC5M": ("aoc", None),
            "SFP+ 10GBASE-SR": ("mmf-om4", None),
            "SFP28 25GBASE-SR": ("mmf-om4", None),
            "SFP-10GBase-LR": ("smf-os2", None),
            "GLC-LH-SMD": ("smf-os2", None),
            "SFP 1000BASE-T": ("cat6", None),
            "SFP+ 10GBASE-T": ("cat6a", None),
            "GLC-TE": ("cat6", None),
            "": None,
            "Some unknown module": None,
        }
        for media, expected in cases.items():
            self.assertEqual(from_module(media), expected, media)

    def test_settings_apply(self):
        from ..engine.cabling import from_module

        with drift_settings(cable_copper_type="cat5e", cable_multimode_type="mmf-om3", cable_singlemode_type="smf"):
            self.assertEqual(from_module("SFP 1000BASE-T"), ("cat5e", None))
            self.assertEqual(from_module("SFP+ 10GBASE-T"), ("cat6a", None))  # 10G copper needs at least Cat6a
            self.assertEqual(from_module("10GBASE-SR"), ("mmf-om3", None))
            self.assertEqual(from_module("10GBASE-LR"), ("smf", None))
        with drift_settings(cable_copper_type="cat7"):
            self.assertEqual(from_module("SFP+ 10GBASE-T"), ("cat7", None))  # already better than Cat6a

    def test_guess_combines_both_ends(self):
        from ..engine.cabling import guess_cable

        a, b = self.end(), self.end(name="ethernet1/1/2")
        one = guess_cable(a, b, "SFP28 25GBASE-CR-5.0M", None)  # one end is enough (e.g. OS6 to OS10)
        self.assertEqual((one["type"], one["length"], one["certain"]), ("dac-passive", 5.0, True))
        self.assertIn("SFP28 25GBASE-CR-5.0M", one["reason"])
        both = guess_cable(a, b, "SFP+ 10GBASE-SR", "SFP-10G-SR")
        self.assertEqual((both["type"], both["certain"]), ("mmf-om4", True))
        clash = guess_cable(a, b, "SFP+ 10GBASE-SR", "SFP+ 10GBASE-LR")
        self.assertEqual((clash["type"], clash["certain"]), ("mmf-om4", False))
        self.assertIn("disagree", clash["reason"])

        rj45 = guess_cable(self.end("1000base-t"), self.end("1000base-t"))
        self.assertEqual((rj45["type"], rj45["certain"]), ("cat6", False))
        self.assertEqual(guess_cable(self.end("10gbase-t"), self.end("10gbase-x-sfpp"))["type"], "cat6a")
        nothing = guess_cable(self.end(), self.end())  # SFP ports, no modules: DAC or fibre?
        self.assertEqual((nothing["type"], nothing["certain"]), (None, False))

    def test_os10_parser_reads_module(self):
        from ..collectors.parsers.dell import parse_os10_show_interface

        text = """ethernet1/1/49 is up, line protocol is up
Hardware is Eth, address is 00:11:22:33:44:55
Pluggable media present, SFP28 type is SFP28 25GBASE-CR-5.0M
ethernet1/1/50 is down, line protocol is down
Pluggable media not present
"""
        parsed = parse_os10_show_interface(text)
        self.assertEqual(parsed["ethernet1/1/49"]["media"], "SFP28 25GBASE-CR-5.0M")
        self.assertNotIn("media", parsed["ethernet1/1/50"])

    def test_ios_inventory_sets_media(self):
        from ..collectors.parsers import ios

        data = ios.from_napalm({"hostname": "r1", "serial_number": "FOC1"}, {"TenGigabitEthernet1/1/1": {}}, {}, {},
                               {}, [], "", inventory=[{"name": "TenGigabitEthernet1/1/1", "descr": "SFP-10GBase-SR",
                                                       "pid": "SFP-10G-SR", "sn": "AVD1"}])
        self.assertEqual(data["interfaces"]["TenGigabitEthernet1/1/1"]["media"], "SFP-10GBase-SR")

