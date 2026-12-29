"""Trunks known to have no untagged VLAN: "" from the parsers, compared with NetBox; None or absent means not read."""
from django.test import SimpleTestCase
from utilities.testing import TestCase

from ..choices import DeviationStatusChoices as S
from ..collectors import snmp
from ..collectors.devices import device_observations
from ..collectors.parsers import dell, ios
from ..models import Deviation
from .test_snmp import os10_raw
from .utils import Fixtures, drift_settings, find, ingest_and_process, make_source

CONFIG = "interface ethernet1/1/3\n no shutdown\n switchport mode trunk\n switchport trunk allowed vlan 20\n!\n"
STATUS = ("Port            Description     Status   Speed    Duplex   Mode Vlan Tagged-Vlans\n"
          "Eth 1/1/3                       up       1G       full     T    {}    20\n")
SHOW_VLAN = "    NUM    Status    Description                     Q Ports\n    20     Active    VOICE      T Eth1/1/3\n"


def observed(data, name):
    """What a port's observation says about VLANs."""
    port = find(device_observations("d0", data), "interface", name=name)["data"]
    return {k: port[k] for k in ("mode", "untagged_vlan", "tagged_vlans") if k in port}


class TrunkObservationTests(SimpleTestCase):
    NONE = {"mode": "tagged", "untagged_vlan": "", "tagged_vlans": [20]}

    def test_dell_os10(self):
        for outputs in ({"config": CONFIG}, {"status": STATUS.format("-")}, {"vlan": SHOW_VLAN}):
            with self.subTest(outputs=list(outputs)):
                self.assertEqual(observed(dell.parse_os10(outputs), "ethernet1/1/3"), self.NONE)
        unread = observed(dell.parse_os10({"status": STATUS.format(" ")}), "ethernet1/1/3")
        self.assertNotIn("untagged_vlan", unread)

    def test_snmp(self):
        port = observed(snmp.to_device_data(os10_raw()), "port-channel1")
        self.assertEqual(port, {"mode": "tagged", "untagged_vlan": "", "tagged_vlans": [10]})

    def test_show_interfaces_switchport(self):
        def port(**row):
            data = ios.from_napalm({}, {"Gi1/0/1": {}}, {}, {}, {}, [], "", switchport=[
                {"interface": "Gi1/0/1", "admin_mode": "trunk", **row}])
            return observed(data, "Gi1/0/1")

        self.assertEqual(port(native_vlan="none", trunking_vlans=["20"]), self.NONE)
        self.assertEqual(port(native_vlan="1", trunking_vlans=["NONE"]),
                         {"mode": "tagged", "untagged_vlan": 1, "tagged_vlans": []})
        self.assertEqual(port(native_vlan="", trunking_vlans=[]), {"mode": "tagged"})  # not in the output


@drift_settings()
class StaleUntaggedVlanTests(TestCase):
    """From a switch's output through to the deviation and its fix."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()
        cls.port = cls.fx.iface(cls.fx.sw1, "ethernet1/1/3")
        cls.port.mode, cls.port.untagged_vlan = "tagged", cls.fx.vlan10
        cls.port.save()
        cls.port.tagged_vlans.set([cls.fx.vlan20])

    def process(self, key, outputs):
        data = dell.parse_os10(outputs)
        data["facts"]["serial"] = self.fx.sw1.serial
        ingest_and_process(self.source, {
            "schema_version": "1.0", "idempotency_key": key, "collected_at": "2026-11-23T02:00:14Z",
            "scope": {"object_types": ["device", "interface"], "complete": False},
            "observations": device_observations("d0", data)})
        return Deviation.objects.filter(status__in=S.ACTIVE, check_definition__slug="interface-vlans",
                                        netbox_object_id=self.port.pk)

    def test_flagged_only_when_known(self):
        self.source = make_source()
        self.assertFalse(self.process("unread", {"status": STATUS.format(" ")}).exists())
        deviation = self.process("none", {"config": CONFIG}).get()
        self.assertEqual(deviation.field, "untagged_vlan")
        self.assertEqual(deviation.proposed_change["fields"], {"untagged_vlan": None})
        type(self.port).objects.filter(pk=self.port.pk).update(untagged_vlan=None)
        self.assertFalse(self.process("fixed", {"config": CONFIG}).exists())
