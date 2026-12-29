"""
Dell iDRAC 9 collector: Redfish and SNMP parsing (from scrubbed captures of a real R650), the collector's address and
credential handling, hardware-port matching and checks, the ESXi-name option, sources of truth, and the form.

The fixtures in fixtures/idrac/ were captured from an iDRAC 9 on firmware 7.30 and scrubbed: the service tag is TESTTAG,
other serials SNnnnnnn, MACs 02:00:00:00:xx:xx and the iDRAC's address 192.0.2.10.
"""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from dcim.models import Cable, Device, DeviceRole, Interface
from django.test import SimpleTestCase
from django.urls import reverse
from ipam.models import IPAddress
from utilities.testing import TestCase

from ..collectors import snmp
from ..collectors.base import AuthenticationFailed, CollectorError
from ..collectors.idrac import mib, redfish
from ..collectors.idrac.collector import NO_ADDRESS, NO_CREDENTIAL, OBJECT_TYPES, IdracCollector, addresses_for
from ..collectors.idrac.model import (BMC_NAME, alternative_names, card_fqdd, empty_server, module_kind, partition,
                                      port_fqdd, port_names, server_observations)
from ..engine import normalise
from ..models import CredentialAssignment, DataSource, Deviation, SourceOfTruth
from ..remediation.apply import ApplyError
from .test_collectors import credential
from .test_hosts import add_mac, host_envelope
from .test_snmp import FakeHlapi
from .utils import Fixtures, drift_settings, ingest_and_process, make_source

FIXTURES = Path(__file__).parent / "fixtures" / "idrac"
HOST = "192.0.2.10"


def redfish_fixture():
    return json.loads((FIXTURES / "redfish.json").read_text())


def redfish_psu_serial(data):
    return next(i["serial"] for i in data["inventory"] if i["name"] == "PSU.Slot.1")


def snmp_fixture():
    def decode(value):
        if isinstance(value, dict) and "hex" in value:
            return bytes.fromhex(value["hex"])
        if isinstance(value, dict):
            return {k: decode(v) for k, v in value.items()}
        return value

    return {k: decode(v) for k, v in json.loads((FIXTURES / "snmp.json").read_text()).items()}


class FakeResponse:
    encoding = None

    def __init__(self, status, body):
        self.status_code, self._body = status, body
        self.text = body if isinstance(body, str) else json.dumps(body)

    def close(self):
        pass

    def iter_content(self, size):
        yield self.text.encode()

    def json(self):
        if isinstance(self._body, str):
            raise ValueError("not JSON")
        return self._body


def fake_client(responses=None, host=HOST, options=None):
    """A RedfishClient whose HTTP session answers from `responses` ({path: {status, body}}), recording each path."""
    responses = redfish_fixture() if responses is None else responses
    client = redfish.RedfishClient(host, SimpleNamespace(login_username="reader", options=options or {}, name="c"),
                                   {"password": "pw"})
    client.calls = []

    def request(method, url, **kwargs):
        path = url[len(client.base):] if url.startswith(client.base) else url
        client.calls.append(path)
        entry = responses.get(path) or responses.get(path.split("?")[0])
        if entry is None:
            return FakeResponse(404, {"error": {"@Message.ExtendedInfo": [{"Message": "not found"}]}})
        return FakeResponse(entry["status"], entry["body"])

    client.session.request = request
    return client


def read_fixture(**kwargs):
    client = fake_client()
    client.login()
    return redfish.read_server(client, HOST, **kwargs)


def walk(node, key=""):
    """Every (key, value) pair in a JSON structure."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield k, v
            yield from walk(v, k)
    elif isinstance(node, list):
        for v in node:
            yield from walk(v, key)


# Naming --------------------------------------------------------------------------------------------------------------

class NamingTests(SimpleTestCase):
    def test_module_kind(self):
        kinds = {fqdd: module_kind(fqdd) for fqdd in (
            "PSU.Slot.1", "PSU.Slot.2", "NIC.Slot.3", "NIC.Integrated.1", "RAID.SL.3-1", "RAID.Integrated.1-1",
            "RAID.Slot.6-1", "RAID.Front.1-1", "BOSS.SL.12-1", "NIC.Embedded.1", "NIC.Slot.1-1", "CPU.Socket.1",
            "DIMM.Socket.A1", "Disk.Bay.0:Enclosure.Internal.0-1:RAID.SL.3-1", "RAID.Embedded.1-1", "AHCI.Slot.1-1")}
        self.assertEqual(kinds, {
            "PSU.Slot.1": ("psu", 1), "PSU.Slot.2": ("psu", 2), "NIC.Slot.3": ("pcie", 3),
            "NIC.Integrated.1": ("integrated", 1), "RAID.SL.3-1": ("raid", None), "RAID.Integrated.1-1": ("raid", None),
            "RAID.Slot.6-1": ("pcie", 6), "RAID.Front.1-1": ("raid", None), "BOSS.SL.12-1": ("boss", None),
            "NIC.Embedded.1": None, "NIC.Slot.1-1": None, "CPU.Socket.1": None, "DIMM.Socket.A1": None,
            "Disk.Bay.0:Enclosure.Internal.0-1:RAID.SL.3-1": None, "RAID.Embedded.1-1": None, "AHCI.Slot.1-1": None})
        self.assertEqual((card_fqdd("NIC.Slot.2-1-1"), card_fqdd("NIC.Integrated.1-2"), card_fqdd("PSU.Slot.1")),
                         ("NIC.Slot.2", "NIC.Integrated.1", ""))

    def test_dell_part_numbers(self):
        from ..engine.hardware import normalise_part

        self.assertEqual([normalise_part(p) for p in ("CN-0JGWVY", "MY-0KCT7J", "0MGPPCA03", "04TRD3",
                                                      "MCX512A-ACAT", "")],
                         ["0JGWVY", "0KCT7J", "0MGPPC", "04TRD3", "MCX512A-ACAT", ""])

    def test_port_fqdd_and_partition(self):
        self.assertEqual(port_fqdd("NIC.Slot.1-1-1"), "NIC.Slot.1-1")
        self.assertEqual(port_fqdd("NIC.Slot.1-2"), "NIC.Slot.1-2")
        self.assertEqual(port_fqdd("NIC.Embedded.2-1-1"), "NIC.Embedded.2-1")
        self.assertEqual(port_fqdd("FC.Slot.3-1"), "")
        self.assertEqual(port_fqdd("iDRAC.Embedded.1"), "")
        self.assertEqual((partition("NIC.Slot.1-1-3"), partition("NIC.Slot.1-1")), (3, 1))

    def test_port_names_for_every_kind(self):
        self.assertEqual(port_names("NIC.Slot.1-2-1"), {"fqdd": "NIC.Slot.1-2", "description": "NIC in Slot 1 Port 2",
                                                        "device_type": "Ethernet Slot1/2"})
        self.assertEqual(port_names("NIC.Integrated.1-2")["device_type"], "Ethernet Int/2")
        self.assertEqual(port_names("NIC.Integrated.2-1")["device_type"], "Ethernet Int2/1")
        # Dell numbers embedded ports as one-port NICs: NIC.Embedded.2-1 is the second port of embedded NIC 1.
        self.assertEqual(port_names("NIC.Embedded.2-1"), {"fqdd": "NIC.Embedded.2-1",
                                                          "description": "Embedded NIC 1 Port 2",
                                                          "device_type": "Gig-E 2"})
        self.assertEqual(port_names("NIC.Mezzanine.1-1")["device_type"], "Ethernet Mezz1/1")
        # Redfish's description and SNMP's lack of one give the same names.
        self.assertEqual(port_names("NIC.Slot.1-1", "NIC in Slot 1 Port 1 Partition 1"), port_names("NIC.Slot.1-1"))

    def test_alternative_names(self):
        names = alternative_names("NIC.Slot.1-1", "NIC in Slot 1 Port 1 Partition 1", "device_type")
        self.assertEqual(names[:4], ["Ethernet Slot1/1", "NIC in Slot 1 Port 1", "NIC.Slot.1-1", "NIC Slot 1 Port 1"])
        self.assertIn("NIC.Slot.1-1-1", names)
        self.assertEqual(len(names), len(set(names)))
        self.assertIn("Integrated NIC 1 Port 1-1", alternative_names("NIC.Integrated.1-1"))
        self.assertIn("Embedded NIC 2", alternative_names("NIC.Embedded.2-1"))


# Redfish -------------------------------------------------------------------------------------------------------------

class RedfishParsingTests(SimpleTestCase):
    def test_identity_ports_and_bmc(self):
        data = read_fixture()
        self.assertEqual(data["facts"], {"serial": "TESTTAG", "model": "PowerEdge R650", "manufacturer": "Dell Inc.",
                                         "management_ip": HOST, "interfaces_complete": True})
        self.assertEqual(sorted(data["ports"]), ["NIC.Embedded.1-1", "NIC.Embedded.2-1", "NIC.Integrated.1-1",
                                                 "NIC.Integrated.1-2", "NIC.Slot.1-1", "NIC.Slot.1-2", "NIC.Slot.2-1",
                                                 "NIC.Slot.2-2"])
        slot = data["ports"]["NIC.Slot.1-2"]
        self.assertEqual((slot["mac"], slot["oper_status"], slot["speed_kbps"]), ("02:00:00:00:00:08", "up", 25_000_000))
        self.assertEqual(slot["nic"], "Mellanox ConnectX-5 Dual Port 25GbE SFP Network Adapter")
        down = data["ports"]["NIC.Embedded.2-1"]
        self.assertEqual((down["oper_status"], down["speed_kbps"]), ("down", None))
        self.assertEqual(data["bmc"], {"mac": "02:00:00:00:00:0d", "oper_status": "up", "speed_kbps": 1_000_000,
                                       "address": f"{HOST}/16"})
        self.assertEqual(data["notes"], [])

    def test_neighbors(self):
        neighbors = {n["local_interface"]: n for n in read_fixture()["neighbors"]}
        # LLDPReceive's hex port IDs are decoded; the iDRAC's own port comes from the switch connection view;
        # the unplugged port ("No Link") has none.
        self.assertEqual(neighbors["NIC.Slot.1-1"], {"local_interface": "NIC.Slot.1-1", "protocol": "lldp",
                                                     "remote_port": "ethernet1/1/53",
                                                     "remote_chassis_id": "02:00:00:00:00:04"})
        self.assertEqual(neighbors[BMC_NAME]["remote_port"], "ethernet1/1/15")
        self.assertNotIn("NIC.Embedded.2-1", neighbors)
        self.assertEqual(len(neighbors), 7)

    def test_switch_connection_view_fills_in_without_lldp(self):
        responses = redfish_fixture()
        for path, entry in responses.items():
            for member in entry["body"].get("Members") or []:
                if isinstance(member.get("Ethernet"), dict):
                    member["Ethernet"].pop("LLDPReceive", None)
        client = fake_client(responses)
        client.login()
        neighbors = {n["local_interface"]: n for n in redfish.read_server(client, HOST)["neighbors"]}
        self.assertEqual(neighbors["NIC.Slot.1-1"]["remote_port"], "ethernet1/1/53")
        self.assertEqual(neighbors["NIC.Slot.1-1"]["remote_chassis_id"], "02:00:00:00:00:04")
        self.assertNotIn("NIC.Embedded.2-1", neighbors)  # "No Link" / "Not Supported" placeholders are skipped

    def test_inventory(self):
        inventory = read_fixture()["inventory"]
        names = [i["name"] for i in inventory]
        self.assertEqual(len(inventory), 22)
        self.assertEqual(sum(n.startswith("DIMM.") for n in names), 12)
        self.assertEqual(sum(n.startswith("CPU.") for n in names), 2)
        self.assertEqual(sum(n.startswith("PSU.") for n in names), 2)
        self.assertEqual(sum(n.startswith("NIC.") for n in names), 3)  # the cards with a serial number
        self.assertFalse(any(n.startswith("AHCI.") for n in names))  # chipset controllers with no drives
        disk = next(i for i in inventory if i["name"].startswith("Disk.Bay.0"))
        self.assertEqual((disk["parent_name"], disk["manufacturer"], disk["description"]),
                         ("RAID.SL.3-1", "MICRON", "MTFDDAK480TDS 480 GB SSD"))
        dimm = next(i for i in inventory if i["name"] == "DIMM.Socket.A1")
        self.assertEqual(dimm["description"], "32 GB DDR4 3200 MT/s")

    def test_firmware_versions_are_never_reported(self):
        versions = {v for k, v in walk(redfish_fixture()) if k == "FirmwareVersion" and v}
        self.assertTrue(versions)  # the capture has them, so this test means something
        output = json.dumps(read_fixture())
        self.assertNotIn("irmware", output)
        for version in versions:
            self.assertNotIn(f'"{version}"', output)

    def test_light_mode_reads_identity_and_ports_only(self):
        data = read_fixture(light=True)
        self.assertEqual(len(data["ports"]), 8)
        self.assertEqual((data["inventory"], data["neighbors"]), ([], []))

    def test_decode_port_id(self):
        self.assertEqual(redfish.decode_port_id("65:74:68:65:72:6E:65:74:31:2F:31:2F:32:31"), "ethernet1/1/21")
        self.assertEqual(redfish.decode_port_id("e8:65:5f:00:00:00"), "e8:65:5f:00:00:00")  # a MAC stays a MAC
        self.assertEqual(redfish.decode_port_id("01:02:03:04:05:06:07"), "01:02:03:04:05:06:07")  # not printable
        self.assertEqual(redfish.decode_port_id("ethernet1/1/5"), "ethernet1/1/5")


class RedfishClientTests(SimpleTestCase):
    def test_session_settings(self):
        client = fake_client(options={"port": 8443})
        self.assertFalse(client.session.trust_env)  # never the environment's web proxy
        self.assertFalse(client.session.verify)
        self.assertEqual(client.session.auth, ("reader", "pw"))
        self.assertEqual(client.base, f"https://{HOST}:8443")
        self.assertEqual(fake_client().base, f"https://{HOST}")

    def test_login_uses_expand_when_offered(self):
        client = fake_client()
        client.login()
        self.assertTrue(client.expand)
        self.assertEqual(client.calls, ["/redfish/v1/", "/redfish/v1/Systems"])  # no session is created
        client.members(f"{redfish.SYSTEM}/Memory")
        self.assertEqual(client.calls[-1], f"{redfish.SYSTEM}/Memory?{redfish.EXPAND}")

    def test_members_without_expand_and_paging(self):
        responses = {
            "/redfish/v1/c": {"status": 200, "body": {"Members": [{"@odata.id": "/redfish/v1/c/1"}],
                                           "Members@odata.nextLink": "/redfish/v1/c?$skip=1"}},
            "/redfish/v1/c?$skip=1": {"status": 200, "body": {"Members": [{"@odata.id": "/redfish/v1/c/2"}]}},
            "/redfish/v1/c/1": {"status": 200, "body": {"Id": "1"}},
            "/redfish/v1/c/2": {"status": 200, "body": {"Id": "2"}},
        }
        client = fake_client(responses)
        self.assertEqual([m["Id"] for m in client.members("/redfish/v1/c")], ["1", "2"])
        self.assertEqual(client.calls, ["/redfish/v1/c", "/redfish/v1/c?$skip=1", "/redfish/v1/c/1", "/redfish/v1/c/2"])
        self.assertIsNone(client.members("/redfish/v1/missing", optional=True))

    def test_errors(self):
        def failing(status, body):
            return fake_client({"/redfish/v1/": {"status": status, "body": body}})

        with self.assertRaises(AuthenticationFailed):
            failing(401, "").login()
        with self.assertRaisesMessage(CollectorError, "Redfish is disabled on this iDRAC"):
            failing(404, {"error": {"@Message.ExtendedInfo": [{"MessageId": "IDRAC.2.10.SYS419",
                                                               "Message": "Redfish attribute is disabled."}]}}).login()
        with self.assertRaisesMessage(CollectorError, "Login privilege"):
            failing(403, {}).login()
        with self.assertRaisesMessage(CollectorError, "returned HTTP 500: Internal error"):
            failing(500, {"error": {"@Message.ExtendedInfo": [{"Message": "Internal error"}]}}).login()

    def test_transport_errors(self):
        import requests

        client = fake_client()
        for exc, expected in ((requests.exceptions.SSLError("bad cert"), "Untick 'Verify TLS certificate'"),
                              (requests.exceptions.ConnectTimeout("t"), "no answer"),
                              (requests.exceptions.ReadTimeout("t"), "didn't answer")):
            client.session.request = mock.Mock(side_effect=exc)
            with self.assertRaisesMessage(CollectorError, expected):
                client.get("/redfish/v1/")
        client.session.request = mock.Mock(side_effect=requests.exceptions.ConnectionError("refused"))
        with self.assertRaises(redfish.AddressUnreachable):
            client.get("/redfish/v1/")


# SNMP ----------------------------------------------------------------------------------------------------------------

class SnmpParsingTests(SimpleTestCase):
    def test_server_data(self):
        data = mib.to_server_data(snmp_fixture(), HOST)
        self.assertEqual(data["facts"]["serial"], "TESTTAG")
        self.assertEqual(data["facts"]["model"], "PowerEdge R650")
        redfish_ports = read_fixture()["ports"]
        self.assertEqual(sorted(data["ports"]), sorted(redfish_ports))
        for fqdd, port in data["ports"].items():
            self.assertEqual(port["mac"], redfish_ports[fqdd]["mac"], fqdd)
            self.assertEqual(port["oper_status"], redfish_ports[fqdd]["oper_status"], fqdd)
            self.assertNotIn(" - ", port["nic"])  # the MAC Dell appends to the product name is dropped
            # Both transports give a port the same names.
            self.assertEqual(alternative_names(fqdd, port["description"]),
                             alternative_names(fqdd, redfish_ports[fqdd]["description"]))
        self.assertEqual(data["bmc"], {"mac": "02:00:00:00:00:0d", "oper_status": "up", "speed_kbps": 1_000_000,
                                       "address": f"{HOST}/16"})
        names = [i["name"] for i in data["inventory"]]
        self.assertEqual(len(names), 22)  # NIC cards from their ports: model only (no serial or part over SNMP)
        self.assertEqual({i["name"]: i["model"] for i in data["inventory"] if i["name"].startswith("NIC.")},
                         {n: data["ports"][f"{n}-1"]["nic"] for n in ("NIC.Integrated.1", "NIC.Slot.1", "NIC.Slot.2")})
        disk = next(i for i in data["inventory"] if i["name"].startswith("Disk.Bay.1"))
        self.assertEqual((disk["parent_name"], disk["description"]), ("RAID.SL.3-1", "MTFDDAK480TDS 480 GB"))
        self.assertEqual(next(i for i in data["inventory"] if i["name"] == "PSU.Slot.1")["description"],
                         "800 W power supply")

    def test_collect_through_the_snmp_reader(self):
        raw = snmp_fixture()
        tables = {k: v for k, v in raw.items() if k in mib.COLUMNS}
        scalars = {mib.SCALARS[k]: raw[k] for k in mib.SCALARS}
        fake = FakeHlapi(tables, columns=mib.COLUMNS, scalars=scalars)
        credential = SimpleNamespace(type="snmp_v2c", options={}, username="")
        with mock.patch.object(snmp, "_hlapi", return_value=fake), \
                mock.patch.object(snmp, "plain", side_effect=lambda v: v):
            data = mib.collect_idrac_snmp(HOST, credential, {"community": "x"})
            walked = {oid for oid, _ in fake.walks}
            self.assertEqual(len(data["ports"]), 8)
            self.assertEqual(len(data["inventory"]), 22)
            fake.walks.clear()
            light = mib.collect_idrac_snmp(HOST, credential, {"community": "x"}, light=True)
        self.assertEqual((len(light["ports"]), light["inventory"]), (8, []))
        self.assertFalse({oid for oid, _ in fake.walks} & set(mib.INVENTORY_COLUMNS.values()))
        # Firmware columns (controller and disk .8) are never walked.
        self.assertFalse(walked & {f"{mib._CONTROLLER}.8", f"{mib._DISK}.8"})

    def test_failed_nic_table_marks_ports_incomplete(self):
        raw = {**snmp_fixture(), "_failed": {"networkDeviceFQDD": "timeout"}}
        data = mib.to_server_data(raw, HOST)
        self.assertFalse(data["facts"]["interfaces_complete"])
        self.assertIn("networkDeviceFQDD could not be read", data["notes"][0])


# Observations --------------------------------------------------------------------------------------------------------

class ObservationTests(SimpleTestCase):
    def test_observations(self):
        observations = server_observations("d0", read_fixture(), SimpleNamespace(name="srv1"))
        by_type = {}
        for obs in observations:
            by_type.setdefault(obs["type"], []).append(obs)
        self.assertEqual({k: len(v) for k, v in by_type.items()},
                         {"device": 1, "interface": 9, "ip_address": 1, "neighbor": 7, "module": 6,
                          "inventory_item": 16})
        # Parts that sit in a bay are modules, placed by kind of bay and slot; the rest stay inventory items.
        modules = {o["key"]["name"]: o["data"] for o in by_type["module"]}
        self.assertEqual({n: (d["bay_kind"], d.get("slot")) for n, d in modules.items()},
                         {"PSU.Slot.1": ("psu", 1), "PSU.Slot.2": ("psu", 2), "NIC.Slot.1": ("pcie", 1),
                          "NIC.Slot.2": ("pcie", 2), "NIC.Integrated.1": ("integrated", 1), "RAID.SL.3-1": ("raid", None)})
        self.assertEqual(modules["PSU.Slot.1"]["model"], "PWR SPLY,800W,RDNT,DELTA")
        self.assertFalse(any("fallback" in d for d in modules.values()))
        self.assertEqual(modules["PSU.Slot.1"]["serial"], redfish_psu_serial(read_fixture()))
        items = {o["key"]["name"] for o in by_type["inventory_item"]}
        self.assertFalse({"NIC.Embedded.1", "NIC.Embedded.2"} & set(modules))  # onboard: not in a bay
        self.assertIn("CPU.Socket.1", items)
        self.assertFalse({o["data"].get("parent_name") for o in by_type["module"]} - {None})
        device = by_type["device"][0]
        self.assertEqual(device["key"], {"serial": "TESTTAG"})
        self.assertEqual(device["data"]["name"], "srv1")
        bmc = next(o for o in by_type["interface"] if o["key"] == {"name": BMC_NAME})
        self.assertTrue(bmc["data"]["mgmt_only"])
        self.assertEqual(by_type["ip_address"][0], {"type": "ip_address", "parent": bmc["ref"],
                                                    "key": {"address": f"{HOST}/16"}, "data": {"status": "active"}})
        slot = next(o for o in by_type["interface"] if o["key"] == {"name": "NIC.Slot.1-1"})
        self.assertEqual(slot["data"]["names"][0], "NIC in Slot 1 Port 1")
        self.assertNotIn("preferred_name", slot["data"])
        self.assertEqual(slot["data"]["speed_kbps"], 10_000_000)
        self.assertNotIn("speed_kbps", next(o for o in by_type["interface"]
                                            if o["key"] == {"name": "NIC.Embedded.2-1"})["data"])  # link down
        for obs in observations:
            self.assertNotIn("label", obs.get("data") or {})

    def test_options(self):
        data = read_fixture()
        observations = server_observations("d0", data, None, {"esxi_names": "rename", "name_style": "device_type",
                                                              "collect_neighbors": False,
                                                              "collect_inventory": False})
        types = {o["type"] for o in observations}
        self.assertEqual(types, {"device", "interface", "ip_address"})
        slot = next(o for o in observations if o["key"] == {"name": "NIC.Slot.1-1"})
        self.assertEqual((slot["data"]["preferred_name"], slot["data"]["names"][0]),
                         ("Ethernet Slot1/1", "Ethernet Slot1/1"))
        data["facts"]["serial_conflict"] = True
        self.assertEqual(server_observations("d0", data)[0]["key"], {"management_ip": HOST})


# Collector -----------------------------------------------------------------------------------------------------------

def fixture_data():
    return read_fixture()


@drift_settings()
class IdracCollectorTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()
        cls.server_role = DeviceRole.objects.create(name="Server", slug="server")

    def setUp(self):
        super().setUp()
        fx = self.fx
        self.server = Device.objects.create(name="srv1", site=fx.site, device_type=fx.device_type,
                                            role=self.server_role, serial="TESTTAG", status="active")
        os_port = Interface.objects.create(device=self.server, name="Gig-E 1", type="1000base-t")
        self.server.primary_ip4 = IPAddress.objects.create(address="10.20.0.5/24", assigned_object=os_port)
        self.server.save()
        self.bmc = Interface.objects.create(device=self.server, name="iDRAC9", type="1000base-t", mgmt_only=True)
        self.bmc_ip = IPAddress.objects.create(address=f"{HOST}/16", assigned_object=self.bmc)
        self.source = DataSource.objects.create(name="idrac", type="idrac", authoritative=True, timeout=10,
                                                targets_filter={"role": ["server"]})

    def assign(self, *credentials):
        for index, cred in enumerate(credentials):
            CredentialAssignment.objects.create(credential=cred, scope=self.fx.site, priority=index + 1)

    def collect_with(self, **patches):
        """IdracCollector.run() with collect_redfish / collect_idrac_snmp replaced."""
        from ..collectors import run_collector

        targets = {name: mock.patch(f"netbox_drift.collectors.idrac.collector.{name}", **kwargs)
                   for name, kwargs in patches.items()}
        mocks = {name: patcher.start() for name, patcher in targets.items()}
        try:
            with mock.patch("netbox_drift.ingestion.loader.queue_processing"):
                snapshot = run_collector(self.source)
        finally:
            for patcher in targets.values():
                patcher.stop()
        return snapshot, mocks

    def test_addresses(self):
        self.assertEqual(addresses_for(self.server), [HOST])  # never the primary IP
        self.server.oob_ip = IPAddress.objects.create(address="192.0.2.20/24", assigned_object=self.bmc)
        self.server.save()
        self.server.refresh_from_db()
        self.assertEqual(addresses_for(self.server), ["192.0.2.20", HOST])

    def test_targets_and_scope(self):
        collector = IdracCollector(self.source)
        collector.connect()
        self.assertEqual(collector.targets, [self.server])  # the switches aren't servers
        self.assertEqual(collector.scope()["object_types"], OBJECT_TYPES)
        self.source.parameters = {"collect_neighbors": False, "collect_inventory": False}
        collector = IdracCollector(self.source)
        collector.connect()
        self.assertEqual(collector.scope()["object_types"], ["device", "interface", "ip_address"])

    def test_redfish_collection(self):
        self.assign(credential("redfish", kind="http_basic"), credential("snmp", kind="snmp_v2c"))
        snapshot, mocks = self.collect_with(collect_redfish={"return_value": fixture_data()}, collect_idrac_snmp={})
        self.assertEqual(snapshot.status, "queued", snapshot.warnings)  # collected; processing is mocked
        mocks["collect_idrac_snmp"].assert_not_called()
        self.assertEqual(mocks["collect_redfish"].call_args.args[0], HOST)
        self.assertFalse(mocks["collect_redfish"].call_args.kwargs["verify"])
        counts = {t: snapshot.observations.filter(obs_type=t).count() for t in OBJECT_TYPES}
        self.assertEqual(counts, {"device": 1, "interface": 9, "ip_address": 1, "module": 6, "inventory_item": 16,
                                  "neighbor": 7})
        self.assertEqual(snapshot.observations.get(obs_type="device").natural_key, {"serial": "TESTTAG"})

    def test_snmp_fallback_with_note(self):
        self.assign(credential("redfish", kind="http_basic"), credential("old-community", kind="snmp_v2c"),
                    credential("snmp", kind="snmp_v2c"))
        snmp_data = mib.to_server_data(snmp_fixture(), HOST)
        snapshot, mocks = self.collect_with(
            collect_redfish={"side_effect": CollectorError("Redfish is disabled on this iDRAC")},
            collect_idrac_snmp={"side_effect": [AuthenticationFailed("SNMP: no response"), snmp_data]})
        self.assertEqual(mocks["collect_redfish"].call_count, 1)
        self.assertEqual(mocks["collect_idrac_snmp"].call_count, 2)
        # The note gives Redfish's reason only, not the SNMP credential that failed first.
        self.assertFalse(any("old-community" in w["message"] for w in snapshot.warnings), snapshot.warnings)
        self.assertFalse(snapshot.scope.get("failed_targets"))
        self.assertTrue(any("Collected over SNMP because Redfish couldn't be used (Redfish (redfish): Redfish is "
                            "disabled" in w["message"] for w in snapshot.warnings), snapshot.warnings)
        self.assertEqual(snapshot.observations.filter(obs_type="neighbor").count(), 0)

    def test_next_credential_after_login_failure(self):
        bad, good = credential("bad", kind="http_basic"), credential("good", kind="http_basic")
        self.assign(bad, good)
        snapshot, mocks = self.collect_with(collect_redfish={"side_effect": [AuthenticationFailed("Redfish login failed"),
                                                                    fixture_data()]})
        self.assertEqual([c.args[1].name for c in mocks["collect_redfish"].call_args_list], ["bad", "good"])
        self.assertEqual(snapshot.status, "queued")
        good.refresh_from_db()
        self.assertIsNotNone(good.last_used)

    def test_unreachable_address_tries_the_next(self):
        self.server.oob_ip = IPAddress.objects.create(address="192.0.2.20/24", assigned_object=self.bmc)
        self.server.save()
        self.assign(credential("redfish", kind="http_basic"))
        _, mocks = self.collect_with(collect_redfish={"side_effect": [redfish.AddressUnreachable("no answer"),
                                                             fixture_data()]})
        self.assertEqual([c.args[0] for c in mocks["collect_redfish"].call_args_list], ["192.0.2.20", HOST])

    def test_no_address_or_credential(self):
        snapshot, _ = self.collect_with(collect_redfish={})
        self.assertIn("srv1", snapshot.scope.get("failed_targets") or [])
        self.assertTrue(any(NO_CREDENTIAL in w["message"] for w in snapshot.warnings), snapshot.warnings)
        self.assign(credential("redfish", kind="http_basic"))
        IPAddress.objects.get(pk=self.bmc_ip.pk).delete()
        snapshot, mocks = self.collect_with(collect_redfish={})
        mocks["collect_redfish"].assert_not_called()
        self.assertTrue(any(NO_ADDRESS in w["message"] for w in snapshot.warnings), snapshot.warnings)

    def test_service_tag_on_another_device(self):
        Device.objects.create(name="other", site=self.fx.site, device_type=self.fx.device_type, role=self.fx.role,
                              serial="TESTTAG2", status="active")
        data = fixture_data()
        data["facts"]["serial"] = "TESTTAG2"
        collector = IdracCollector(self.source)
        observations = collector.to_observations({self.server.pk: (self.server, data)})
        self.assertEqual(observations[0]["key"], {"management_ip": HOST})
        self.assertIn("NetBox records on other", collector.warnings[0]["message"])

    def test_test_connection(self):
        ok, message = IdracCollector(self.source).test_connection()
        self.assertFalse(ok)
        self.assertIn("has both an iDRAC address and a credential", message)
        self.assign(credential("redfish", kind="http_basic"))
        with mock.patch("netbox_drift.collectors.idrac.collector.collect_redfish",
                        return_value=read_fixture(light=True)) as read:
            ok, message = IdracCollector(self.source).test_connection()
        self.assertTrue(ok, message)
        self.assertTrue(read.call_args.kwargs["light"])
        self.assertIn("over Redfish: service tag TESTTAG, 8 NIC ports", message)
        self.assertNotIn("pw", message)

    def test_collect_job_time_limit(self):
        from ..collectors.idrac.collector import REQUESTS_PER_SERVER
        from ..jobs import CollectJob

        self.source.login_timeout, self.source.timeout, self.source.concurrency = 30, 60, 1
        expected = 30 + REQUESTS_PER_SERVER * 60 + 60 + 300  # one server
        self.assertEqual(IdracCollector.time_limit(self.source), expected)
        with mock.patch.object(CollectJob, "enqueue") as enqueue:
            CollectJob.enqueue_for(self.source)
        self.assertEqual(enqueue.call_args.kwargs["job_timeout"], expected)


# Matching and checks ------------------------------------------------------------------------------------------------

MS11, MLOM, MINT, MS21, MBMC = ("B4:45:06:00:01:01", "B4:45:06:00:01:03", "B4:45:06:00:01:04", "B4:45:06:00:01:05",
                                "B4:45:06:00:01:0D")
CH1, CH2 = "E8:65:5F:00:00:01", "E8:65:5F:00:00:02"


def idrac_envelope(fx, key, ports, bmc=None, neighbors=(), options=None, serial="SRV1", inventory=()):
    data = empty_server()
    data["inventory"] = list(inventory)
    data["facts"] = {"serial": serial, "management_ip": HOST, "interfaces_complete": True}
    data["ports"] = {fqdd: {"oper_status": "up", "description": "", "nic": "Test NIC", **port}
                     for fqdd, port in ports.items()}
    data["bmc"] = bmc
    data["neighbors"] = [{"protocol": "lldp", **n} for n in neighbors]
    return {"schema_version": "1.0", "idempotency_key": key, "collected_at": "2026-12-09T09:00:00Z",
            "scope": {"sites": [fx.site.slug], "object_types": OBJECT_TYPES, "complete": True},
            "observations": server_observations("d0", data, None, options)}


def open_deviations(slug, **filters):
    return Deviation.objects.filter(check_definition__slug=slug, status="open", **filters)


@drift_settings()
class IdracPortTests(TestCase):
    """A server documented like ESX-03: device-type ports, a cabled Gig-E 1, and a vmnic record holding a MAC."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        fx = self.fx
        self.host = Device.objects.create(name="srv1", site=fx.site, device_type=fx.device_type, role=fx.role,
                                          serial="SRV1", status="active")

        def iface(name, kind, **kw):
            return Interface.objects.create(device=self.host, name=name, type=kind, **kw)

        self.slot11 = iface("Ethernet Slot1/1", "25gbase-x-sfp28")
        self.slot12 = iface("Ethernet Slot1/2", "25gbase-x-sfp28")
        self.gige1 = iface("Gig-E 1", "1000base-t")
        self.gige2 = iface("Gig-E 2", "1000base-t")
        self.lom = iface("LOM 3", "1000base-t")
        self.idrac = iface("iDRAC9", "1000base-t", mgmt_only=True)
        self.vmk0 = iface("vmk0", "virtual")
        self.vmnic4 = iface("vmnic4", "25gbase-x-sfp28")  # ESXi's record of Slot1/1, holding its MAC
        self.vmnic_mac = add_mac(self.vmnic4, MS11)
        add_mac(self.lom, MLOM)
        Cable.objects.create(a_terminations=[fx.iface(fx.sw1, "ethernet1/1/1")], b_terminations=[self.gige1])
        # The switches' chassis MACs, which LLDP reports.
        for switch, mac in ((fx.sw1, CH1), (fx.sw2, CH2)):
            add_mac(Interface.objects.create(device=switch, name="mgmt1/1/1", type="1000base-t", mgmt_only=True), mac)
        self.source = DataSource.objects.create(name="idrac", type="idrac", authoritative=True)
        self.labels = dict(Interface.objects.filter(device=self.host).values_list("pk", "label"))

    def collect(self, key="i1", **kwargs):
        ports = {
            "NIC.Slot.1-1": {"mac": MS11, "speed_kbps": 25_000_000},      # by name; its MAC is on vmnic4
            "NIC.Integrated.1-1": {"mac": MINT, "speed_kbps": 1_000_000},  # by the cable LLDP points at (Gig-E 1)
            "NIC.Embedded.2-1": {"mac": MLOM, "speed_kbps": 1_000_000},    # by MAC (LOM 3), not by name (Gig-E 2)
            "NIC.Slot.2-1": {"mac": MS21, "speed_kbps": 25_000_000},       # nothing ties it
        }
        neighbors = [{"local_interface": "NIC.Integrated.1-1", "remote_port": "ethernet1/1/1",
                      "remote_chassis_id": CH1.lower()},
                     {"local_interface": "NIC.Slot.1-1", "remote_port": "ethernet1/1/2",
                      "remote_chassis_id": CH2.lower()}]
        bmc = {"mac": MBMC, "oper_status": "up", "speed_kbps": 1_000_000, "address": f"{HOST}/16"}
        return ingest_and_process(self.source, idrac_envelope(self.fx, key, ports, bmc, neighbors, **kwargs))

    def test_matching(self):
        snapshot = self.collect()
        matched = {o.natural_key["name"]: (o.matched_id, o.match_method)
                   for o in snapshot.observations.filter(obs_type="interface")}
        self.assertEqual(matched, {"NIC.Slot.1-1": (self.slot11.pk, "name"),
                                   "NIC.Integrated.1-1": (self.gige1.pk, "cable"),
                                   "NIC.Embedded.2-1": (self.lom.pk, "mac"),
                                   "NIC.Slot.2-1": (None, ""),
                                   BMC_NAME: (self.idrac.pk, "name")})

    def test_checks(self):
        self.collect()
        # Slot1/1's MAC is recorded only on ESXi's vmnic4: the port gets its own record, vmnic4 is left alone.
        mac = open_deviations("mac-undocumented", netbox_object_id=self.slot11.pk).get()
        self.assertEqual((mac.proposed_change["action"], mac.proposed_change["model"]), ("create", "dcim.macaddress"))
        self.assertIn("also recorded on", mac.proposed_change["summary"])
        self.vmnic_mac.refresh_from_db()
        self.assertEqual(self.vmnic_mac.assigned_object_id, self.vmnic4.pk)

        # The unmatched port: which one is it? No label is set and no vmnic duplicate is deleted.
        identity = open_deviations("host-nic-identity").get()
        self.assertTrue(identity.key_str.endswith(normalise.interface_name("NIC.Slot.2-1")))
        self.assertIs(identity.proposed_change["set_label"], False)
        self.assertIsNone(identity.proposed_change.get("duplicate"))
        spec = identity.proposed_change["required_inputs"][0]
        self.assertEqual(spec["suggested"], self.slot12.pk)  # the only free 25G port
        self.assertEqual(identity.proposed_change["required_inputs"][1]["default"], "NIC in Slot 2 Port 1")
        self.assertIn("NIC in Slot 2 Port 1 (NIC.Slot.2-1)", identity.message)

        # The LLDP neighbour reported against the FQDD lands on the physical port.
        cable = open_deviations("cable-missing").get()
        self.assertEqual({cable.proposed_change["a"]["pk"], cable.proposed_change["b"]["pk"]},
                         {self.slot11.pk, self.fx.iface(self.fx.sw2, "ethernet1/1/2").pk})

        # The iDRAC port: its MAC and IP; the IP isn't in NetBox yet, so the OOB fix waits for it.
        self.assertTrue(open_deviations("mac-undocumented", netbox_object_id=self.idrac.pk).exists())
        self.assertTrue(open_deviations("ip-undocumented", name__contains=HOST).exists())
        oob = open_deviations("device-oob-ip").get()
        self.assertIsNone(oob.proposed_change)

        # Nothing reported missing that only ESXi knows about; nothing undocumented; no labels proposed or set.
        missing = set(open_deviations("interface-missing").values_list("name", flat=True))
        self.assertFalse(missing & {"vmk0", "vmnic4", "iDRAC9"}, missing)
        self.assertFalse(open_deviations("interface-undocumented").exists())
        for deviation in Deviation.objects.filter(status="open"):
            self.assertNotIn("label", (deviation.proposed_change or {}).get("fields") or {}, deviation)
        self.assertEqual(dict(Interface.objects.filter(device=self.host).values_list("pk", "label")), self.labels)

    def test_oob_ip(self):
        ip = IPAddress.objects.create(address=f"{HOST}/16", assigned_object=self.idrac)
        self.collect()
        oob = open_deviations("device-oob-ip").get()
        self.assertEqual(oob.proposed_change["fields"], {"oob_ip": ip.pk})
        self.host.oob_ip = ip
        self.host.save()
        self.collect("i2")
        oob.refresh_from_db()
        self.assertEqual(oob.status, "resolved")

    def test_identify_without_label(self):
        from ..remediation.apply import apply_proposal

        self.collect()
        self.user.is_superuser = True
        self.user.save()
        identity = open_deviations("host-nic-identity").get()
        apply_proposal(identity.proposed_change, self.user, inputs={"port": self.slot12.pk})
        self.slot12.refresh_from_db()
        self.assertEqual((self.slot12.label, str(self.slot12.primary_mac_address)), ("", MS21))
        snapshot = self.collect("i2")
        port = snapshot.observations.get(obs_type="interface", natural_key__name="NIC.Slot.2-1")
        self.assertEqual((port.matched_id, port.match_method), (self.slot12.pk, "mac"))
        identity.refresh_from_db()
        self.assertEqual(identity.status, "resolved")

    def test_unmatched_iDRAC_port_is_created(self):
        self.idrac.delete()
        self.collect()
        created = open_deviations("interface-undocumented", name="iDRAC").get()
        self.assertEqual(created.proposed_change["fields"]["mgmt_only"], True)
        self.assertEqual(created.proposed_change["post"], {"create_mac": MBMC.lower()})


@drift_settings()
class EsxiNameTests(TestCase):
    """A server documented only with ESXi names: keep them, or rename them to the iDRAC's names."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.host = Device.objects.create(name="esx1", site=self.fx.site, device_type=self.fx.device_type,
                                          role=self.fx.role, serial="SRV1", status="active")
        self.vmnic0 = Interface.objects.create(device=self.host, name="vmnic0", type="25gbase-x-sfp28")
        self.vmnic1 = Interface.objects.create(device=self.host, name="vmnic1", type="25gbase-x-sfp28")
        add_mac(self.vmnic0, MS11)
        add_mac(self.vmnic1, MS21)

    def collect(self, key, esxi_names="keep", name_style="description"):
        source = DataSource.objects.get_or_create(name="idrac", type="idrac", authoritative=True)[0]
        ports = {"NIC.Slot.1-1": {"mac": MS11}, "NIC.Slot.1-2": {"mac": MS21}}
        return ingest_and_process(source, idrac_envelope(self.fx, key, ports, options={
            "esxi_names": esxi_names, "name_style": name_style}))

    def renames(self):
        return {d.netbox_object_id: d for d in open_deviations("interface-name-idrac")}

    def test_keep(self):
        snapshot = self.collect("k1")
        port = snapshot.observations.get(obs_type="interface", natural_key__name="NIC.Slot.1-1")
        self.assertEqual((port.matched_id, port.match_method), (self.vmnic0.pk, "mac"))
        self.assertEqual(self.renames(), {})
        self.assertFalse(open_deviations("interface-undocumented").exists())
        self.assertFalse(open_deviations("host-nic-identity").exists())

    def test_rename_styles(self):
        for style, name in (("description", "NIC in Slot 1 Port 1"), ("device_type", "Ethernet Slot1/1"),
                            ("fqdd", "NIC.Slot.1-1")):
            self.collect(f"r-{style}", "rename", style)
            rename = self.renames()[self.vmnic0.pk]
            self.assertEqual(rename.proposed_change["fields"], {"name": name, "label": "vmnic0"}, style)

    def test_existing_label_is_kept(self):
        self.vmnic0.label = "uplink"
        self.vmnic0.save()
        self.collect("l1", "rename")
        self.assertEqual(self.renames()[self.vmnic0.pk].proposed_change["fields"], {"name": "NIC in Slot 1 Port 1"})

    def test_name_clash_has_no_fix(self):
        Interface.objects.create(device=self.host, name="NIC in Slot 1 Port 1", type="virtual")
        self.collect("c1", "rename")
        rename = self.renames()[self.vmnic0.pk]
        self.assertIsNone(rename.proposed_change)
        self.assertIn("rename", rename.message)

    def test_rename_then_vcenter_still_matches(self):
        from ..remediation.apply import apply_proposal

        self.collect("a1", "rename")
        self.user.is_superuser = True
        self.user.save()
        apply_proposal(self.renames()[self.vmnic0.pk].proposed_change, self.user)
        self.vmnic0.refresh_from_db()
        self.assertEqual((self.vmnic0.name, self.vmnic0.label, str(self.vmnic0.primary_mac_address)),
                         ("NIC in Slot 1 Port 1", "vmnic0", MS11))

        # The iDRAC's next run is satisfied.
        self.collect("a2", "rename")
        self.assertNotIn(self.vmnic0.pk, self.renames())

        # vCenter still finds vmnic0, by MAC (and label), with nothing new to fix.
        snapshot = ingest_and_process(make_source("vc-like"), host_envelope(self.fx, "v1", [
            ("vmnic0", {"mac": MS11}), ("vmnic1", {"mac": MS21})]))
        vmnic0 = snapshot.observations.get(obs_type="interface", natural_key__name="vmnic0")
        self.assertEqual(vmnic0.matched_id, self.vmnic0.pk)
        self.assertFalse(open_deviations("host-nic-identity", key_str__endswith="|vmnic0").exists())


# Sources of truth ---------------------------------------------------------------------------------------------------

@drift_settings()
class IdracSourceOfTruthTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.host = Device.objects.create(name="esx1", site=self.fx.site, device_type=self.fx.device_type,
                                          role=self.fx.role, serial="SRV1", status="active")
        self.slot11 = Interface.objects.create(device=self.host, name="Ethernet Slot1/1", type="25gbase-x-sfp28",
                                               speed=10_000_000)
        Interface.objects.create(device=self.host, name="Ethernet Slot1/2", type="25gbase-x-sfp28")
        add_mac(self.slot11, MS11)
        self.idrac = DataSource.objects.create(name="idrac", type="idrac", authoritative=True)
        self.vcenter = DataSource.objects.create(name="vc", type="vcenter", authoritative=True,
                                                 parameters={"host": "vc"})

    def vcenter_run(self, key):
        return ingest_and_process(self.vcenter, host_envelope(self.fx, key, [
            ("vmnic0", {"mac": MS11, "speed_kbps": 25_000_000}), ("vmnic1", {"mac": MS21})]))

    def speed(self, source):
        return Deviation.objects.filter(field="speed_kbps", status="open", data_sources=source)

    def test_areas(self):
        from ..domains import area_for, source_types_for

        self.assertIn("idrac", source_types_for("server_ports"))
        self.assertIn("idrac", source_types_for("server_cabling"))
        self.assertEqual(area_for(self.idrac, "neighbor"), "server_cabling")
        self.assertEqual(area_for(self.idrac, "inventory_item"), "server_hardware")

    def test_idrac_primary_for_ports(self):
        self.vcenter_run("v0")
        self.assertTrue(self.speed(self.vcenter).exists())
        Deviation.objects.all().delete()

        SourceOfTruth.objects.create(area="server_ports", primary=self.idrac, fallback=self.vcenter)
        ingest_and_process(self.idrac, idrac_envelope(self.fx, "i1", {"NIC.Slot.1-1": {"mac": MS11}}))
        self.vcenter_run("v1")
        # vCenter's field checks now defer to the iDRAC, but only vCenter can tie vmnic1 to a port.
        self.assertFalse(self.speed(self.vcenter).exists())
        self.assertTrue(open_deviations("host-nic-identity", key_str__endswith="|vmnic1").exists())


# Form and page ------------------------------------------------------------------------------------------------------

@drift_settings()
class IdracFormTests(TestCase):
    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()
        self.client.force_login(self.user)

    def test_create_and_view(self):
        from .test_views import form_data

        add = reverse("plugins:netbox_drift:datasource_add")
        page = self.client.get(add + "?type=idrac")
        self.assertContains(page, 'data-show-when="idrac_esxi_names=rename"')
        self.assertContains(page, 'data-show-when="type=devices|idrac"')
        data = form_data(page.context["form"], name="servers", type="idrac", idrac_esxi_names="rename",
                         idrac_name_style="fqdd")
        data.pop("idrac_collect_neighbors", None)
        response = self.client.post(add, data)
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        source = DataSource.objects.get(name="servers")
        self.assertEqual(source.parameters, {"verify_ssl": False, "collect_inventory": True,
                                             "collect_neighbors": False, "esxi_names": "rename",
                                             "name_style": "fqdd"})
        self.assertTrue(source.uses_assignments)
        detail = self.client.get(source.get_absolute_url())
        self.assertContains(detail, "Renamed to the iDRAC&#x27;s names")
        self.assertContains(detail, "Name style")
        self.assertContains(detail, "FQDD")
        self.assertContains(detail, "Not verified (still encrypted)")


@drift_settings(missing_grace_snapshots=1)
class IdracModuleTests(TestCase):
    """Power supplies, NIC cards and controllers in module bays, named the many ways the dev servers name them."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        from dcim.models import Manufacturer, ModuleBay, ModuleType

        fx = self.fx
        self.user.is_superuser = True
        self.user.save()
        self.dell = Manufacturer.objects.create(name="Dell", slug="dell")
        self.host = Device.objects.create(name="srv1", site=fx.site, device_type=fx.device_type, role=fx.role,
                                          serial="SRV1", status="active")
        self.source = DataSource.objects.create(name="idrac", type="idrac", authoritative=True)
        self.mellanox = ModuleType.objects.create(manufacturer=self.dell, model="ConnectX-5 EN 25GbE Dual-port SFP28",
                                                  part_number="MCX512A-ACAT")

        def bays(device, *specs):
            return {name: ModuleBay.objects.create(device=device, name=name, position=position)
                    for name, position in specs}

        self.bays = bays(self.host, ("PSU1", "1"), ("PSU2", "2"), ("PCIe-Gen4 1", "Slot1"), ("PCIe-Gen4 2", "Slot2"),
                         ("Integrated NIC", "Int"), ("BOSS-2", "boss"))

    PARTS = [
        {"name": "PSU.Slot.1", "model": "PWR SPLY,800W,RDNT,DELTA", "part_id": "04TRD3", "serial": "PS1",
         "manufacturer": "DELL"},
        {"name": "PSU.Slot.2", "model": "PWR SPLY,800W,RDNT,DELTA", "part_id": "04TRD3", "serial": "PS2",
         "manufacturer": "DELL"},
        {"name": "NIC.Slot.1", "model": "Mellanox ConnectX-5 Dual Port 25GbE SFP Network Adapter",
         "part_id": "MCX512A-ACAT", "serial": "NIC1"},
        {"name": "RAID.SL.3-1", "model": "PERC H755 Front", "part_id": "0MGPPCA03", "serial": "RAID1"},
        {"name": "DIMM.Socket.A1", "serial": "D1", "part_id": "HMAA4GR7CJR8N-XN", "description": "32 GB"},
    ]

    def collect(self, key, parts=None, serial="SRV1"):
        return ingest_and_process(self.source, idrac_envelope(self.fx, key, {}, serial=serial,
                                                              inventory=self.PARTS if parts is None else parts))

    def apply(self, deviation, **inputs):
        from ..remediation.apply import apply_proposal

        return apply_proposal(deviation.proposed_change, self.user, inputs)

    def test_resolve_bay_for_every_naming_style(self):
        from dcim.models import ModuleBay

        from ..engine.hardware import resolve_bay

        styles = [("PSU-1", "PSU-1"), ("PSU-2", "PSU-2"), ("PCIe Slot 1", "PCIe-1"), ("PCIe Slot 2", "PCIe-2"),
                  ("NUMA 0 - PCIe slot 3 - LP", "PCIe-3"), ("PCIe-Gen3 4", "PCIE4"), ("Expansion Slot 5", "5"),
                  ("OCP 3.0 Slot", "OCP"), ("PERC Slot", "PERC"), ("BOSS Slot", "BOSS"),
                  ("Front Drive Bay 1", "DRIVE1"), ("M.2 SSD 1", "M2-1")]
        other = Device.objects.create(name="srv2", site=self.fx.site, device_type=self.fx.device_type,
                                      role=self.fx.role)
        for name, position in styles:
            ModuleBay.objects.create(device=other, name=name, position=position)

        def bay(device, kind, slot=None):
            found, _ = resolve_bay(device, kind, slot)
            return found.name if found else None

        self.assertEqual([bay(other, "psu", 1), bay(other, "psu", 2), bay(other, "pcie", 1), bay(other, "pcie", 3),
                          bay(other, "pcie", 4), bay(other, "pcie", 5), bay(other, "integrated", 1),
                          bay(other, "raid"), bay(other, "boss"), bay(other, "pcie", 9)],
                         ["PSU-1", "PSU-2", "PCIe Slot 1", "NUMA 0 - PCIe slot 3 - LP", "PCIe-Gen3 4",
                          "Expansion Slot 5", "OCP 3.0 Slot", "PERC Slot", "BOSS Slot", None])
        self.assertEqual([bay(self.host, "psu", 2), bay(self.host, "pcie", 2), bay(self.host, "integrated", 1),
                          bay(self.host, "boss"), bay(self.host, "raid")],
                         ["PSU2", "PCIe-Gen4 2", "Integrated NIC", "BOSS-2", None])
        ModuleBay.objects.create(device=other, name="PERC Slot 2", position="PERC2")
        self.assertIsNone(bay(other, "raid"))  # two candidates: never a guess

    def test_install_creates_and_remembers_the_module_type(self):
        from dcim.models import InventoryItem, Module, ModuleType, PowerPort

        PowerPort.objects.create(device=self.host, name="PSU1")
        InventoryItem.objects.create(device=self.host, name="PSU.Slot.1")  # made by an earlier fix
        self.collect("m1")
        installs = {d.name: d for d in open_deviations("module-undocumented")}
        # The controller has no PERC bay on this server: the fix adds one.
        self.assertEqual(set(installs), {"PSU.Slot.1", "PSU.Slot.2", "NIC.Slot.1", "RAID.SL.3-1"})
        self.assertEqual(set(open_deviations("inventoryitem-undocumented").values_list("name", flat=True)),
                         {"DIMM.Socket.A1"})
        psu = installs["PSU.Slot.1"]
        specs = {s["name"]: s for s in psu.proposed_change["required_inputs"]}
        self.assertNotIn("suggested", specs["module_type"])  # no PSU module type yet
        self.assertEqual((specs["new_type_model"]["default"], specs["new_type_part"]["default"],
                          specs["new_type_manufacturer"]["default"]), ("PWR SPLY,800W,RDNT,DELTA", "04TRD3", self.dell.pk))
        self.assertIn("remove inventory item PSU.Slot.1", psu.proposed_change["summary"])
        self.apply(psu, module_type="new", new_type_manufacturer=self.dell.pk, new_type_model="PSU 800W",
                   new_type_part="04TRD3")
        module = Module.objects.get(module_bay=self.bays["PSU1"])
        self.assertEqual((module.module_type.model, module.serial), ("PSU 800W", "PS1"))
        self.assertFalse(InventoryItem.objects.filter(device=self.host, name="PSU.Slot.1").exists())
        self.assertEqual(PowerPort.objects.filter(device=self.host).count(), 1)
        # The second PSU, and the NIC card by its part number, are suggested from now on.
        self.collect("m2")
        installs = {d.name: d for d in open_deviations("module-undocumented")}
        self.assertEqual(set(installs), {"PSU.Slot.2", "NIC.Slot.1", "RAID.SL.3-1"})
        specs = {s["name"]: s for s in installs["PSU.Slot.2"].proposed_change["required_inputs"]}
        self.assertEqual(specs["module_type"]["suggested"], module.module_type.pk)
        nic = {s["name"]: s for s in installs["NIC.Slot.1"].proposed_change["required_inputs"]}
        self.assertEqual(nic["module_type"]["suggested"], self.mellanox.pk)
        self.apply(installs["PSU.Slot.2"], module_type=module.module_type.pk)
        self.collect("m3")
        self.assertEqual(set(open_deviations("module-undocumented").values_list("name", flat=True)),
                         {"NIC.Slot.1", "RAID.SL.3-1"})
        self.assertEqual(ModuleType.objects.filter(model="PSU 800W").count(), 1)

    def test_installed_module_named_differently_is_remembered(self):
        from dcim.models import Module

        Module.objects.create(device=self.host, module_bay=self.bays["PCIe-Gen4 1"], module_type=self.mellanox)
        other = Device.objects.create(name="srv2", site=self.fx.site, device_type=self.fx.device_type,
                                      role=self.fx.role, serial="SRV2")
        from dcim.models import ModuleBay

        Module.objects.create(device=other, module_type=self.mellanox,
                              module_bay=ModuleBay.objects.create(device=other, name="PCIe Slot 1", position="PCIe-1"))
        card = {"name": "NIC.Slot.1", "model": "MLNX 25GbE 2P ConnectX5 Adapter", "part_id": "CN-0JGWVY",
                "serial": "NIC1"}
        self.collect("r1", [card])
        self.collect("r1b", [{**card, "serial": "NIC2"}], serial="SRV2")
        model = open_deviations("module-fields", field="model")
        self.assertEqual(model.count(), 2)
        first = model.first()
        self.assertEqual(first.proposed_change["action"], "remember_type")
        self.assertEqual(set(first.proposed_change["keys"]),
                         {"part:0jgwvy", "model:mlnx 25gbe 2p connectx5 adapter"})
        serial = open_deviations("module-fields", field="serial")
        self.assertEqual(serial.count(), 2)  # NetBox has no serial yet: the fix fills it in
        self.apply(first)
        self.collect("r2", [card])
        self.collect("r2b", [{**card, "serial": "NIC2"}], serial="SRV2")
        self.assertFalse(open_deviations("module-fields", field="model").exists())  # both servers: same part

    def test_standard_bay_names(self):
        from dcim.models import DeviceType, ModuleBay

        from ..engine.hardware import DEFAULT_BAYS, resolve_bay, standard_bay

        # Another server of the same model: its names are copied.
        twin = Device.objects.create(name="srv2", site=self.fx.site, device_type=self.fx.device_type,
                                     role=self.fx.role)
        self.assertEqual([standard_bay(twin, "psu", 2), standard_bay(twin, "pcie", 1)],
                         [("PSU2", "2"), ("PCIe-Gen4 1", "Slot1")])
        # No other server of that model: Drift's defaults, which it then finds by itself.
        r760 = DeviceType.objects.create(manufacturer=self.dell, model="R760", slug="r760")
        lone = Device.objects.create(name="srv3", site=self.fx.site, device_type=r760, role=self.fx.role)
        wanted = [("psu", 1), ("psu", 2), ("pcie", 1), ("pcie", 2), ("integrated", 1), ("raid", None),
                  ("boss", None)]
        names = {}
        for kind, slot in wanted:
            names[(kind, slot)] = standard_bay(lone, kind, slot)
            ModuleBay.objects.create(device=lone, name=names[(kind, slot)][0], position=names[(kind, slot)][1])
        self.assertEqual(names[("psu", 1)], ("PSU1", "1"))
        self.assertEqual(names[("pcie", 2)], ("PCIe Slot 2", "2"))
        self.assertEqual(names[("raid", None)], ("PERC Slot", "PERC"))
        self.assertEqual(set(DEFAULT_BAYS), {kind for kind, _ in wanted})
        for (kind, slot), (name, _) in names.items():
            found, _ = resolve_bay(lone, kind, slot)
            self.assertEqual(getattr(found, "name", None), name, (kind, slot))

    def test_no_bay_the_fix_adds_it(self):
        import re

        from dcim.models import InventoryItem, Module, ModuleBay

        ModuleBay.objects.filter(device=self.host).delete()
        InventoryItem.objects.create(device=self.host, name="PSU.Slot.1", serial="PS1")  # made by an earlier fix
        InventoryItem.objects.create(device=self.host, name="Power supply 2", serial="PS2")  # by hand
        self.collect("n1")
        installs = {d.name: d for d in open_deviations("module-undocumented")}
        self.assertEqual(set(installs), {"PSU.Slot.1", "PSU.Slot.2", "NIC.Slot.1", "RAID.SL.3-1"})
        self.assertEqual(set(open_deviations("inventoryitem-undocumented").values_list("name", flat=True)),
                         {"DIMM.Socket.A1"})
        psu = installs["PSU.Slot.1"]
        specs = {s["name"]: s for s in psu.proposed_change["required_inputs"]}
        self.assertEqual((specs["module_bay"]["default"], specs["new_bay_name"]["default"],
                          specs["new_bay_position"]["default"]), ("new", "PSU1", "1"))
        self.assertIn("the fix adds PSU1", psu.message)
        self.assertNotIn("no fix", psu.message)  # there is a fix: it adds the bay
        self.assertEqual(psu.message_parts["note"]["kind"], "info")
        self.assertIn("remove inventory item Power supply 2", installs["PSU.Slot.2"].proposed_change["summary"])

        # The fix dialog: "Create new bay" pre-selected, with the bay's name and position.
        page = self.client.get(reverse("plugins:netbox_drift:deviation_review") + f"?pk={psu.pk}")
        content = page.content.decode()
        self.assertIn(f'data-create-for="{psu.pk}__module_bay"', content)
        self.assertTrue(re.search(rf'name="{psu.pk}__module_bay"[^>]*>\s*<option value="null"\s+selected\s*>Create new bay',
                                  content), "Create new bay is pre-selected")
        self.assertIn(f'name="{psu.pk}__new_bay_name"', content)
        self.assertIn("Create new bay adds PSU1 (position 1)", content)

        self.apply(psu, module_type="new", new_type_manufacturer=self.dell.pk, new_type_model="PSU 800W")
        bay = ModuleBay.objects.get(device=self.host, name="PSU1")
        self.assertEqual((bay.position, Module.objects.get(module_bay=bay).serial), ("1", "PS1"))
        self.assertFalse(InventoryItem.objects.filter(name="PSU.Slot.1").exists())
        self.apply(installs["NIC.Slot.1"], module_type=self.mellanox.pk, new_bay_name="PCIe Slot 1")
        self.collect("n2")
        installs = {d.name: d for d in open_deviations("module-undocumented")}
        self.assertEqual(set(installs), {"PSU.Slot.2", "RAID.SL.3-1"})  # the others are found in their new bays
        specs = {s["name"]: s for s in installs["PSU.Slot.2"].proposed_change["required_inputs"]}
        self.assertEqual((specs["module_bay"]["default"], specs["new_bay_name"]["default"]), ("new", "PSU2"))
        # A bay that already exists can't be added again.
        with self.assertRaisesMessage(ApplyError, "PSU1 already exists"):
            self.apply(installs["PSU.Slot.2"], module_type=self.mellanox.pk, new_bay_name="psu1")

    def test_pick_the_module_already_in_a_bay_drift_does_not_recognise(self):
        from dcim.models import Module, ModuleBay, ModuleType

        from ..engine.identity import external_ids

        ModuleBay.objects.filter(device=self.host).delete()
        broadcom = ModuleType.objects.create(manufacturer=self.dell, model="57416 Dual Port 10GbE BASE-T Adapter")
        ocp = ModuleBay.objects.create(device=self.host, name="OCP 3.0 Slot", position="OCP")
        card = Module.objects.create(device=self.host, module_bay=ocp, module_type=broadcom)
        parts = [{"name": "NIC.Slot.1", "model": "Broadcom Adv. Dual 10GBASE-T Ethernet", "part_id": "0R8CCX",
                  "serial": "BRCM1"}, self.PARTS[0]]
        self.collect("p1", parts)
        installs = {d.name: d for d in open_deviations("module-undocumented")}
        nic = {s["name"]: s for s in installs["NIC.Slot.1"].proposed_change["required_inputs"]}
        self.assertNotIn("default", nic["module_bay"])  # to be chosen
        self.assertEqual(nic["module_bay"]["suggested"], ocp.pk)
        self.assertIn("OCP 3.0 Slot holds 57416", nic["module_bay"]["help_text"])
        self.assertFalse(nic["module_type"]["required"])
        # A power supply is never in the NIC's bay: its own is added.
        psu = {s["name"]: s for s in installs["PSU.Slot.1"].proposed_change["required_inputs"]}
        self.assertEqual(psu["module_bay"]["default"], "new")

        with self.assertRaisesMessage(ApplyError, "'Module bay' is required"):
            self.apply(installs["NIC.Slot.1"])
        result = self.apply(installs["NIC.Slot.1"], module_bay=ocp.pk)
        ocp.refresh_from_db()
        card.refresh_from_db()
        self.assertEqual((ocp.name, ocp.position, card.serial), ("PCIe Slot 1", "1", "BRCM1"))
        self.assertEqual((result["action"], result["after"]["renamed_from"]), ("update", "OCP 3.0 Slot"))
        self.assertEqual(Module.objects.filter(device=self.host).count(), 1)  # nothing new installed
        self.assertIn("part:0r8ccx", external_ids(ModuleType, None).get(broadcom.pk, set()))
        self.collect("p2", parts)
        self.assertEqual(set(open_deviations("module-undocumented").values_list("name", flat=True)), {"PSU.Slot.1"})
        self.assertFalse(open_deviations("module-fields").exists())  # same serial; the model name is remembered

    def test_choose_between_bays(self):
        from dcim.models import Module, ModuleBay

        perc = ModuleBay.objects.create(device=self.host, name="PERC Slot", position="")
        ModuleBay.objects.create(device=self.host, name="PERC Slot 2", position="PERC2")
        self.collect("c1", [self.PARTS[3]])
        raid = open_deviations("module-undocumented").get()
        specs = {s["name"]: s for s in raid.proposed_change["required_inputs"]}
        self.assertNotIn("default", specs["module_bay"])
        self.assertIn("can't tell which bay", raid.message)
        self.assertEqual(raid.message_parts["note"]["kind"], "next")  # chosen in the fix, not "no fix"
        # Renaming the second to Drift's name would clash with the first.
        with self.assertRaisesMessage(ApplyError, "PERC Slot already exists"):
            self.apply(raid, module_bay=ModuleBay.objects.get(name="PERC Slot 2").pk, module_type=self.mellanox.pk)
        with self.assertRaisesMessage(ApplyError, "'Module type' is required"):
            self.apply(raid, module_bay=perc.pk)  # an empty bay: something must be installed
        self.apply(raid, module_bay=perc.pk, module_type=self.mellanox.pk)
        perc.refresh_from_db()
        self.assertEqual((perc.name, perc.position), ("PERC Slot", "PERC"))
        self.assertEqual(Module.objects.get(module_bay=perc).serial, "RAID1")

    def test_snmp_parts_without_serials_raise_no_serial_deviation(self):
        from dcim.models import Module

        Module.objects.create(device=self.host, module_bay=self.bays["PCIe-Gen4 1"], module_type=self.mellanox,
                              serial="NIC1")
        self.collect("s1", [{"name": "NIC.Slot.1", "model": "MCX512A-ACAT"}, {"name": "PSU.Slot.1"}])
        self.assertFalse(open_deviations("module-fields").exists())
        psu = open_deviations("module-undocumented").get()
        self.assertEqual(psu.name, "PSU.Slot.1")

    def test_fix_dialog(self):
        from dcim.models import Module

        Module.objects.create(device=self.host, module_bay=self.bays["PCIe-Gen4 1"], module_type=self.mellanox)
        self.collect("v1", [self.PARTS[0], {"name": "NIC.Slot.1", "model": "MLNX 25GbE 2P", "part_id": "0JGWVY"}])
        install = open_deviations("module-undocumented").get()
        page = self.client.get(reverse("plugins:netbox_drift:deviation_review") + f"?pk={install.pk}")
        self.assertEqual(page.status_code, 200)
        content = page.content.decode()
        self.assertIn("Create new module type", content)
        for name in ("module_type", "new_type_manufacturer", "new_type_model", "new_type_part"):
            self.assertIn(f'name="{install.pk}__{name}"', content)
        self.assertIn(f'data-create-for="{install.pk}__module_type"', content)
        # Shown inputs are required by the page script, except the part number (often unknown) and the profile.
        import re

        optional = set(re.findall(rf'name="{install.pk}__(\w+)"[^>]*data-create-optional="true"', content))
        self.assertEqual(optional, {"new_type_part"} | ({"new_type_profile"} if f"{install.pk}__new_type_profile"
                                                        in content else set()))
        self.assertIn("PWR SPLY,800W,RDNT,DELTA", content)
        remember = open_deviations("module-fields", field="model").get()
        page = self.client.get(reverse("plugins:netbox_drift:deviation_review") + f"?pk={remember.pk}")
        self.assertContains(page, "Drift remembers it as")
