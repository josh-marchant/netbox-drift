"""
What collectors do with answers they can't trust or didn't get in full: links to other hosts, endless or oversized
replies, failed SNMP columns, unusual switchport lines, failed pings, zone transfers with delegations, and secrets in
logs, session logs and error messages.
"""
import asyncio
import logging
from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase
from utilities.testing import TestCase

from ..collectors import snmp
from ..collectors.addresses import IpAddressCollector
from ..collectors.base import AuthenticationFailed, CollectorError
from ..collectors.dns_lookup import Resolver, lookup_records, reverse_zone_network
from ..collectors.idrac import redfish
from ..collectors.parsers import common, dell
from ..collectors.session_log import mask
from ..models import CredentialAssignment, DataSource
from ..secrets import secret_scope
from ..secrets.masking import forget_secrets
from .test_collectors import credential
from .test_idrac import HOST, FakeResponse, fake_client
from .test_snmp import CollectTests, FakeHlapi, cisco_raw, os6_raw, os10_raw, run_collect
from .utils import Fixtures, drift_settings


# Redfish --------------------------------------------------------------------------------------------------------------

class RedfishLinkTests(SimpleTestCase):
    COLLECTION = "/redfish/v1/c"

    def collection(self, link=None, member=None):
        body = {"Members": [{"@odata.id": member}] if member else []}
        if link:
            body["Members@odata.nextLink"] = link
        return fake_client({self.COLLECTION: {"status": 200, "body": body},
                            "/redfish/v1/x": {"status": 200, "body": {"Id": "x", "Members": [{"Id": "x", "a": 1}]}}})

    def test_links_elsewhere_are_refused(self):
        for link in ("https://192.0.2.99/redfish/v1/x", "http://192.0.2.10/redfish/v1/x", "//192.0.2.99/redfish/v1/x",
                     f"https://{HOST}:8443/redfish/v1/x", f"https://{HOST}@192.0.2.99/redfish/v1/x",
                     f"https://{HOST}.example.com/redfish/v1/x", "@192.0.2.99/redfish/v1/x", "/cgi-bin/x",
                     "/redfish/../cgi-bin/x", "/redfish/%2e%2e/x", "ftp://192.0.2.10/redfish/", 5, ["x"]):
            for kind in ("link", "member"):
                with self.subTest(link=link, kind=kind):
                    client = self.collection(**{kind: link})
                    with self.assertRaisesMessage(CollectorError, "isn't one of its own Redfish paths"):
                        client.members(self.COLLECTION)
                    self.assertEqual(client.calls, [self.COLLECTION])  # nothing was sent

    def test_links_to_itself_are_followed(self):
        for link in ("/redfish/v1/x", f"https://{HOST}/redfish/v1/x", f"https://{HOST}:443/redfish/v1/x"):
            with self.subTest(link=link):
                self.assertEqual([m["Id"] for m in self.collection(link=link).members(self.COLLECTION)], ["x"])
                self.assertEqual([m["Id"] for m in self.collection(member=link).members(self.COLLECTION)], ["x"])
        client = fake_client({}, host="2001:db8::10")
        self.assertEqual(client._url("/redfish/v1/"), "https://[2001:db8::10]/redfish/v1/")

    def test_redirects_are_not_followed(self):
        client = fake_client()
        client.session.request = mock.Mock(return_value=FakeResponse(302, ""))
        with self.assertRaisesMessage(CollectorError, "HTTP 302"):
            client.get("/redfish/v1/")
        self.assertIs(client.session.request.call_args.kwargs["allow_redirects"], False)

    def test_endless_pages(self):
        with self.assertRaisesMessage(CollectorError, "never stops listing"):
            self.collection(link=self.COLLECTION + "?p=1").members(self.COLLECTION)  # a page that links to itself
        client = fake_client({})
        pages = iter(range(10_000))
        client.session.request = lambda *a, **k: FakeResponse(
            200, {"Members": [], "Members@odata.nextLink": f"/redfish/v1/c?p={next(pages)}"})
        with self.assertRaisesMessage(CollectorError, "never stops listing"):
            client.members(self.COLLECTION)

    def test_request_and_size_limits(self):
        client = fake_client()
        with mock.patch.object(redfish, "MAX_REQUESTS", 1), self.assertRaisesMessage(CollectorError, "stopped after 1"):
            client.login()
        with mock.patch.object(redfish, "MAX_BODY", 10), self.assertRaisesMessage(CollectorError, "larger than"):
            fake_client().login()

    def test_real_response_is_read_through_the_limit(self):
        import io

        import requests

        response = requests.Response()
        response.status_code, response.raw = 200, io.BytesIO(b'{"Id": "x"}')
        client = fake_client()
        client.session.request = mock.Mock(return_value=response)
        self.assertEqual(client.get("/redfish/v1/"), {"Id": "x"})


# DNS ------------------------------------------------------------------------------------------------------------------

def xfr_of(zones):
    """dns.query.xfr answering from zone texts with real messages, named as the caller's relativize asks."""
    import dns.message
    import dns.name
    import dns.zone

    def xfr(server, zone, relativize=True, **kwargs):
        origin = dns.name.from_text(zone)
        response = dns.message.make_response(dns.message.make_query(origin, "AXFR"))
        held = dns.zone.from_text(zones[zone], origin=origin, relativize=False)
        for name, rdataset in held.iterate_rdatasets():
            response.answer.append(dns.rrset.from_rdata_list(name, rdataset.ttl, list(rdataset)))
        yield dns.message.from_wire(response.to_wire(max_size=65535), origin=origin if relativize else None,
                                    xfr=True, one_rr_per_rrset=False)

    return xfr


SOA = "@ 300 IN SOA ns1.example.com. admin.example.com. 1 2 3 4 5\n@ 300 IN NS ns1.example.com.\n"


class ZoneTransferTests(SimpleTestCase):
    ZONES = {
        "example.com": SOA + "app01 300 IN A 10.20.1.5\n",
        "20.10.in-addr.arpa": SOA + ("5.1 300 IN PTR app01.example.com.\n"
                                     "2 300 IN NS ns.child.example.com.\n"  # 10.20.2.0/24 is delegated
                                     "7.2 300 IN PTR stale.example.com.\n"
                                     "9.1 300 IN CNAME 9.0/26.1.20.10.in-addr.arpa.\n"
                                     "*.3 300 IN PTR pool.example.com.\n"),
        "2.20.10.in-addr.arpa": SOA + "8 300 IN PTR db01.example.com.\n",
    }

    def index(self, *zones, warnings=None):
        with mock.patch("dns.query.xfr", xfr_of(self.ZONES)):
            return Resolver(["192.0.2.53"]).build_index(zones, [] if warnings is None else warnings)

    def test_transfer(self):
        warnings = []
        index = self.index("example.com", "20.10.in-addr.arpa", warnings=warnings)
        self.assertEqual(warnings, [])
        self.assertEqual(index.a_names, {"10.20.1.5": {"app01.example.com"}})
        self.assertEqual(index.ptr["10.20.1.5"], {"app01.example.com"})

    def test_records_held_elsewhere_are_looked_up(self):
        index = self.index("20.10.in-addr.arpa")
        for address, covered in (("10.20.1.5", True), ("10.20.1.6", True), ("10.20.2.8", False), ("10.20.1.9", False),
                                 ("10.20.3.4", False), ("10.21.0.1", False)):
            self.assertEqual(index.covers_reverse(address), covered, address)
        resolver = mock.Mock()
        resolver.ptr.return_value, resolver.forward.return_value = ["db01.example.com"], ["10.20.2.8"]
        records = lookup_records(resolver, ["10.20.2.8", "10.20.1.6"], index=index)
        self.assertEqual((records["10.20.2.8"]["ptr"], records["10.20.1.6"]["ptr"]), (["db01.example.com"], []))

    def test_child_zone_transferred_too(self):
        index = self.index("20.10.in-addr.arpa", "2.20.10.in-addr.arpa")
        self.assertTrue(index.covers_reverse("10.20.2.8"))
        self.assertEqual(index.ptr["10.20.2.8"], {"db01.example.com"})
        self.assertNotIn("10.20.2.7", index.ptr)  # the parent's leftover record

    def test_a_bad_zone_only_costs_a_warning(self):
        import dns.exception

        for error in (ValueError("empty"), KeyError("origin"), dns.exception.FormError("bad")):
            warnings = []
            good = xfr_of(self.ZONES)

            def xfr(server, zone, **kwargs):
                if zone == "bad.example.com":
                    raise error
                return good(server, zone, **kwargs)

            with self.subTest(error=error), mock.patch("dns.query.xfr", xfr):
                index = Resolver(["192.0.2.53"]).build_index(["bad.example.com", "example.com"], warnings)
                self.assertEqual(index.forward_zones, ["example.com"])
                self.assertIn("bad.example.com refused or failed", warnings[0])
        self.assertIsNone(reverse_zone_network("300.10.in-addr.arpa"))


# Secrets in logs and errors -------------------------------------------------------------------------------------------

class LogMaskingTests(SimpleTestCase):
    def emit(self, name, message, *args, **kwargs):
        """What a handler on the logger's parent receives, formatted."""
        lines = []

        class Handler(logging.Handler):
            def emit(self, record):
                lines.append(self.format(record))

        parent, handler = logging.getLogger(name.split(".")[0]), Handler()
        parent.addHandler(handler)
        try:
            logging.getLogger(name).error(message, *args, **kwargs)
        finally:
            parent.removeHandler(handler)
        return lines[0]

    def test_child_loggers_and_tracebacks(self):
        with secret_scope(["s3cret-value"]):
            for name in ("netbox_drift", "netbox_drift.collectors.x", "netmiko.channel"):
                with self.subTest(name=name):
                    self.assertEqual(self.emit(name, "sent %s", "s3cret-value"), "sent [redacted]")
                    try:
                        raise ValueError("bad s3cret-value")
                    except ValueError:
                        text = self.emit(name, "failed", exc_info=True)
                    self.assertNotIn("s3cret-value", text)
                    self.assertIn("ValueError: bad [redacted]", text)

    def test_other_loggers_are_left_alone(self):
        with secret_scope(["s3cret-value"]):
            self.assertEqual(self.emit("otherapp.x", "token abcdefgh s3cret-value"), "token abcdefgh s3cret-value")
            self.assertEqual(self.emit("netbox_drifting", "s3cret-value"), "s3cret-value")
        forget_secrets()  # whatever other tests left registered in this thread
        self.assertEqual(self.emit("urllib3.pool", "token abcdefgh"), "token abcdefgh")  # no secrets in use


class SessionMaskTests(SimpleTestCase):
    def test_secret_values_are_masked(self):
        for line in (
                "snmp-server user mon GRP v3 auth sha AuthPass1 priv aes 128 PrivPass1",
                "snmp-server user mon GRP v3 encrypted auth md5 AuthPass1 priv des PrivPass1 access 10",
                "snmp-server user mon GRP v3 localized 80001f88 auth sha256 AuthPass1 priv aes256 PrivPass1",
                "snmp-server user mon network-admin auth sha-256 AuthPass1 priv aes-128 PrivPass1 localizedkey",
                "snmp-server user mon network-admin auth md5 AuthPass1 priv PrivPass1 localizedkey",
                "snmp-server user mon GRP auth-sha AuthPass1 priv-aes128 PrivPass1",
                "snmp-server user mon GRP auth-md5-key AuthPass1 priv-des-key PrivPass1",
                'snmp-server user mon GRP 3 auth sha "AuthPass1 x" priv 3des "PrivPass1 y"',
                " ip ospf message-digest-key 1 md5 7 AuthPass1",
                " ip ospf message-digest-key 100 md5 AuthPass1",
                "ntp authentication-key 1 md5 AuthPass1 7",
                " authentication md5 7 AuthPass1",
                "username x privilege 15 secret sha512 AuthPass1",
                "enable secret level 15 5 AuthPass1",
                'tacacs-server key encrypted "AuthPass1 x"',
                "pre-shared-key local 0 AuthPass1",
                "snmp-server host 192.0.2.1 traps version 2c AuthPass1 udp-port 162",
                "snmp-server host 192.0.2.1 AuthPass1",
                "enable password 7 AuthPass1", "snmp-server community AuthPass1 ro", "username x password AuthPass1"):
            with self.subTest(line=line):
                text = mask(f"hostname DC1-CORE-01\n{line}\ninterface vlan1\n")
                self.assertNotRegex(text, r"AuthPass1|PrivPass1| [xy]\"")
                self.assertIn("[redacted]", text)
                self.assertTrue(text.startswith("hostname DC1-CORE-01\n") and text.endswith("\ninterface vlan1\n"))

    def test_ordinary_lines_are_kept(self):
        for line in ("snmp-server group GRP v3 priv", "aaa authentication login default local", "vlan 10",
                     "snmp-server enable traps", "spanning-tree priority 4096"):
            self.assertEqual(mask(line), line)


@drift_settings()
class ErrorTextTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def test_errors_never_hold_the_secret(self):
        from ..collectors.devices import DeviceCollector
        from ..collectors.idrac.collector import IdracCollector

        source = DataSource.objects.create(name="s", type="devices", timeout=10)
        login = credential("c", secret={"password": "hunter2-value"})
        CredentialAssignment.objects.create(credential=login, scope=self.fx.site)

        def fail(*args, **kwargs):
            raise RuntimeError("rejected hunter2-value")

        devices, idrac = DeviceCollector(source), IdracCollector(source)
        devices.addresses[self.fx.sw1.pk] = idrac.addresses[self.fx.sw1.pk] = ["192.0.2.10"]
        errors = []
        with mock.patch.object(devices, "_cli_any_address", fail), \
                mock.patch.object(devices, "_snmp_any_address", fail), \
                mock.patch.object(idrac, "_redfish_any_address", fail), \
                mock.patch.object(idrac, "_snmp_any_address", fail):
            for cli, by_snmp in (([login], []), ([], [login])):
                errors.append(devices._collect_one(self.fx.sw1, "napalm:ios", cli, by_snmp)[1])
                errors.append(idrac._collect_one(self.fx.sw1, cli, by_snmp)[1])
        for error in errors:
            self.assertIn("rejected [redacted]", error)


# SNMP -----------------------------------------------------------------------------------------------------------------

SWITCHPORT = {"mode", "untagged_vlan", "tagged_vlans"}


def without(raw, *columns):
    """The raw data as read_snmp() returns it when these columns fail."""
    return {**{k: v for k, v in raw.items() if k not in columns}, "_failed": {c: "timeout" for c in columns}}


class FailedColumnTests(SimpleTestCase):
    def ports(self, raw):
        data = snmp.to_device_data(raw)
        return data, {name for name, entry in data["interfaces"].items() if SWITCHPORT & set(entry)}

    def test_ports_that_need_a_failed_column_report_no_vlans(self):
        for make, columns in ((os6_raw, ["dnosSwitchportMode"]), (os10_raw, ["dot1qVlanStaticUntaggedPorts"]),
                              (os10_raw, ["dot1qVlanStaticEgressPorts"]), (os10_raw, ["dot1dBasePortIfIndex"])):
            with self.subTest(columns=columns):
                self.assertTrue(self.ports(make())[1])
                data, ports = self.ports(without(make(), *columns))
                self.assertEqual(ports, set())
                self.assertTrue(any("802.1Q mode and VLANs" in note for note in data["notes"]))

    def test_other_ports_keep_theirs(self):
        _, ports = self.ports(without(os6_raw(), "dnosSwitchportAccessVlan"))
        self.assertNotIn("GigabitEthernet1/0/1", ports)  # access
        self.assertIn("GigabitEthernet1/0/3", ports)  # trunk
        for column in ("dnosSwitchportNativeVlan", "dnosSwitchportTrunkVlans"):
            _, ports = self.ports(without(os6_raw(), column))
            self.assertIn("GigabitEthernet1/0/1", ports)
            self.assertNotIn("GigabitEthernet1/0/3", ports)

    def test_cisco(self):
        access, trunk = "GigabitEthernet1/0/1", "GigabitEthernet1/0/2"
        for column, expected in (("vlanTrunkPortDynamicStatus", (False, False)),
                                 ("vlanTrunkPortNativeVlan", (True, False)),
                                 ("vlanTrunkPortVlansEnabled3k", (True, False)), ("vmVlan", (False, True))):
            with self.subTest(column=column):
                _, ports = self.ports(without(cisco_raw(), column))
                self.assertEqual((access in ports, trunk in ports), expected)

    def test_os6_port_channel_that_may_be_configured(self):
        self.assertNotIn("port-channel2", snmp.to_device_data(os6_raw())["interfaces"])
        data = snmp.to_device_data(without(os6_raw(), "dot3adAggPortSelectedAggID"))
        self.assertEqual(data["interfaces"]["port-channel2"], {"present": False})

    def test_lldp_ids_need_their_subtype(self):
        data = snmp.to_device_data(without(os6_raw(), "lldpRemChassisIdSubtype"))
        self.assertTrue(data["neighbors"])
        self.assertFalse(any(n["remote_chassis_id"] for n in data["neighbors"]))

    def test_serial_is_not_guessed(self):
        self.assertTrue(snmp.to_device_data(os6_raw())["facts"]["serial"])
        self.assertEqual(snmp.to_device_data(without(os6_raw(), "dellUnitBoardSerial"))["facts"]["serial"], "")


class CiscoTrunkTests(SimpleTestCase):
    def port(self, state, status, vlan=1):
        raw = cisco_raw()
        raw["vlanTrunkPortDynamicState"], raw["vlanTrunkPortDynamicStatus"] = {"9": state}, {"9": status}
        raw["ifOperStatus"]["9"] = 1 if status == 1 else 2
        raw["vmVlan"] = {"9": vlan} if vlan else {}
        return snmp.to_device_data(raw)["interfaces"]["GigabitEthernet1/0/2"]

    def test_trunk_whose_link_is_down(self):
        for state in (1, 5):
            port = self.port(state, 2)
            self.assertEqual((port["mode"], port["untagged_vlan"], port["tagged_vlans"]), ("tagged", 10, [20]))
        for state in (2, 3, 4):  # off, or negotiated and not trunking
            self.assertEqual(self.port(state, 2)["mode"], "access")
        self.assertNotIn("mode", self.port(1, 2, vlan=None))  # routed port with a leftover trunk mode


class SnmpReadTests(SimpleTestCase):
    def test_row_limit_fails_the_column(self):
        rows = {str(i): b"x" for i in range(5)}
        with mock.patch.object(snmp, "MAX_ROWS", 3):
            fake = FakeHlapi({**CollectTests.TABLES, "ifAlias": rows})
            raw = run_collect(fake)
            self.assertNotIn("ifAlias", raw)
            self.assertIn("more than 3 rows", raw["_failed"]["ifAlias"])
            self.assertEqual([oid for oid, _ in fake.walks].count(snmp.COLUMNS["ifAlias"]), 1)  # not read again
            with self.assertRaises(CollectorError):
                run_collect(FakeHlapi({**CollectTests.TABLES, "ifName": rows}))

    def test_refused_snmpv3_logins(self):
        from pysnmp.proto import errind

        for error in (errind.unknownUserName, errind.wrongDigest, errind.decryptionError,
                      errind.unsupportedSecurityLevel, errind.authenticationFailure):
            with self.subTest(error=str(error)), self.assertRaises(AuthenticationFailed):
                run_collect(FakeHlapi(CollectTests.TABLES, get_error=error))
        for error in (errind.tooBig, errind.encryptionError):  # not the credential's fault
            with self.subTest(error=str(error)), self.assertRaises(CollectorError) as caught:
                run_collect(FakeHlapi(CollectTests.TABLES, get_error=error))
            self.assertNotIsInstance(caught.exception, AuthenticationFailed)


# CLI parsers ----------------------------------------------------------------------------------------------------------

class SwitchportTests(SimpleTestCase):
    def port(self, *lines, **kwargs):
        text = "\n".join(["interface Gi1/0/1", *(f" {line}" for line in lines), "!"])
        port = common.parse_ios_style_config(text, **kwargs)[1]["Gi1/0/1"]
        return port["mode"], port["untagged_vlan"], port["tagged_vlans"]

    def test_trunks(self):
        trunk, allowed = "switchport mode trunk", "switchport trunk allowed vlan"
        self.assertEqual(self.port(trunk), ("tagged-all", 1, []))
        self.assertEqual(self.port(trunk, f"{allowed} all"), ("tagged-all", 1, []))
        self.assertEqual(self.port(trunk, f"{allowed} none"), ("tagged", 1, []))
        self.assertEqual(self.port(trunk, f"{allowed} none", f"{allowed} add 10"), ("tagged", 1, [10]))
        self.assertEqual(self.port(trunk, f"{allowed} 10-12", f"{allowed} remove 11"), ("tagged", 1, [10, 12]))
        mode, _, tagged = self.port(trunk, f"{allowed} except 5-4094")
        self.assertEqual((mode, tagged), ("tagged", [2, 3, 4]))
        self.assertEqual(self.port(trunk, "switchport access vlan 5", trunk_untagged_from_access=True),
                         ("tagged", 5, []))  # OS10 allows none by default

    def test_general_mode(self):
        general, add = "switchport mode general", "switchport general allowed vlan add"
        self.assertEqual(self.port(general, "switchport general pvid 20", f"{add} 20"), ("access", 20, []))
        self.assertEqual(self.port(general, f"{add} 20 untagged"), ("access", 20, []))
        self.assertEqual(self.port(general), ("access", 1, []))
        self.assertEqual(self.port(general, f"{add} 20", f"{add} 30 tagged"), ("tagged", 20, [30]))

    def test_ranges_are_bounded(self):
        self.assertEqual(len(common.expand_vlan_list("1-9999999999")), 4094)
        self.assertEqual(common.expand_vlan_list("0,5,4094-5000,70000"), [5, 4094])
        self.assertEqual(dell.expand_port_list("Eth1/1/1-1/1/9999999999,1/1/3"), ["Eth1/1/3"])

    def test_os6_interfaces_are_complete_only_when_all_were_listed(self):
        config = "interface Gi1/0/1\ndescription x\nexit\n"
        status = ("Port       Description               Vlan  Duplex Speed   Neg  Link\n"
                  "---------  ------------------------- ----- ------ ------- ---- -----\n"
                  "Gi1/0/1    x                         1     Full   1000    Auto Up\n")
        for outputs, complete in (({"config": config, "status": status}, True), ({"config": config}, False),
                                  ({"status": status}, False)):
            self.assertIs(dell.parse_os6(outputs)["facts"]["interfaces_complete"], complete)


# Sweep ----------------------------------------------------------------------------------------------------------------

class SweepTests(SimpleTestCase):
    def ping(self, answer):
        collector = IpAddressCollector(DataSource(name="s", type="addresses", parameters={"sweep": True}))
        with mock.patch("icmplib.async_multiping", side_effect=answer):
            found = asyncio.run(collector._ping_all([f"10.90.0.{i}" for i in range(1, 4)]))
        return collector, found

    @staticmethod
    def host(address, sent=2, alive=False):
        return SimpleNamespace(address=address, packets_sent=sent, is_alive=alive, avg_rtt=1.0)

    def test_failed_pings_leave_the_sweep_incomplete(self):
        import icmplib

        collector, found = self.ping(icmplib.ICMPSocketError("no sockets"))
        self.assertEqual((found, collector.scope()["complete"]), ({}, False))
        collector, _ = self.ping(lambda chunk, **k: [self.host(a, sent=0) for a in chunk])
        self.assertFalse(collector.scope()["complete"])

    def test_silent_hosts_do_not(self):
        collector, found = self.ping(lambda chunk, **k: [self.host(a, alive=a.endswith(".1")) for a in chunk])
        self.assertEqual((list(found), collector.scope()["complete"]), (["10.90.0.1"], True))

    def test_running_out_of_sockets(self):
        import errno

        collector = IpAddressCollector(DataSource(name="s", type="addresses", parameters={"sweep": True}))
        for error, complete in ((ConnectionRefusedError(), True), (OSError(errno.EMFILE, "too many"), False)):
            with mock.patch("asyncio.open_connection", side_effect=error):
                self.assertEqual(asyncio.run(collector._open_ports("10.90.0.1", [22])), ([], None))
            self.assertIs(collector.scope()["complete"], complete)
