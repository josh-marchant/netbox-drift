"""Fixes that refer to objects other fixes in the same run create (engine/proposals.Pending), applied in one run."""
from dcim.models import Cable, Device, DeviceType, Interface, InterfaceTemplate
from ipam.models import IPAddress
from utilities.testing import TestCase

from ..engine import proposals as p
from ..models import Deviation
from ..remediation.apply import _precheck, apply_order, create_run, execute_run
from .utils import Fixtures, drift_settings


def fix(object_type, proposal, name, depends_on=None):
    count = Deviation.objects.count()
    return Deviation.objects.create(
        kind="undocumented", object_type=object_type, key_str=f"k|{name}|{count}", name=name,
        fingerprint=f"pending-{name}-{count}".ljust(64, "0")[:64], proposed_change=proposal, depends_on=depends_on)


@drift_settings()
class PendingReferenceTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()
        fx = self.fx
        self.device = p.Pending("dcim.device", {"name__iexact": "new-sw"}, "new-sw")
        self.lag = p.Pending("dcim.interface", {"device": self.device, "name": "port-channel1"}, "port-channel1",
                             device=self.device)
        self.port = p.Pending("dcim.interface", {"device": self.device, "name": "ethernet1/1/5"}, "ethernet1/1/5",
                              device=self.device)
        self.far = Interface.objects.create(device=fx.sw2, name="ethernet1/1/40", type="1000base-t")

    def tree(self, device_type=None):
        """The fixes for a new switch, created children first so the run has to order them."""
        fx = self.fx
        cable = fix("neighbor", p.connect(self.port, self.far, "Cable"), "cable")
        ip = fix("ip_address", p.create(
            "ipam.ipaddress", {"address": "10.10.0.50/24", "status": "active",
                               "assigned_object": p.gfk(self.port)},
            "Create IP", unique={"model": "ipam.ipaddress", "filter": {"address__net_host": "10.10.0.50"}},
            post={"primary_of": p.gfk(self.device)}), "ip")
        member = fix("interface", p.create(
            "dcim.interface", {"device": p.ref(self.device), "name": "ethernet1/1/5", "type": "1000base-t",
                               "mode": "access", "untagged_vlan": fx.vlan10.pk, "lag": p.ref(self.lag),
                               "description": "uplink"},
            "Create ethernet1/1/5", unique={"model": "dcim.interface", "filter": dict(self.port.ref()["pending"]["filter"])},
            post={"create_mac": "AA:BB:CC:00:00:05"}), "member")
        lag = fix("interface", p.create(
            "dcim.interface", {"device": p.ref(self.device), "name": "port-channel1", "type": "lag"},
            "Create port-channel1", unique={"model": "dcim.interface", "filter": dict(self.lag.ref()["pending"]["filter"])}),
            "lag")
        device = fix("device", p.create(
            "dcim.device", {"name": "new-sw", "device_type": (device_type or fx.device_type).pk, "role": fx.role.pk,
                            "site": fx.site.pk, "status": "active"},
            "Create new-sw", unique={"model": "dcim.device", "filter": {"name__iexact": "new-sw"}}), "device")
        for child in (lag, member):
            child.depends_on = device
            child.save()
        for child in (ip, cable):
            child.depends_on = member
            child.save()
        return [cable, ip, member, lag, device]

    def test_one_run_creates_the_tree_in_order(self):
        cable, ip, member, lag, device = self.tree()
        ordered = sorted([cable, ip, member, lag, device], key=apply_order)
        self.assertEqual(ordered[0], device)
        self.assertLess(ordered.index(lag), ordered.index(member))  # the LAG before its member
        run = create_run(self.user, [cable, ip, member, lag, device])
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        new = Device.objects.get(name="new-sw")
        port = Interface.objects.get(device=new, name="ethernet1/1/5")
        self.assertEqual(port.lag.name, "port-channel1")
        self.assertEqual(port.untagged_vlan, self.fx.vlan10)
        self.assertEqual(str(port.primary_mac_address.mac_address).upper(), "AA:BB:CC:00:00:05")
        address = IPAddress.objects.get(address="10.10.0.50/24")
        self.assertEqual(address.assigned_object, port)
        new.refresh_from_db()
        self.assertEqual(new.primary_ip4, address)
        self.assertTrue(Cable.objects.filter(pk=port.cable_id).exists())
        self.far.refresh_from_db()
        self.assertEqual(self.far.cable_id, port.cable_id)

    def test_dependent_without_its_parent_fails_with_the_reason(self):
        cable, ip, member, lag, device = self.tree()
        run = create_run(self.user, [member, lag])
        execute_run(run)
        self.assertEqual(run.status, "failed")
        self.assertIn("new-sw isn't in NetBox", str(run.results))
        self.assertFalse(Interface.objects.filter(name="port-channel1").exists())

    def test_failed_parent_rolls_back_its_dependents(self):
        cable, ip, member, lag, device = self.tree()
        device.proposed_change["fields"]["site"] = None  # NetBox refuses a device without a site
        device.save()
        run = create_run(self.user, [device, lag, member])
        execute_run(run)
        self.assertEqual(run.status, "failed")
        self.assertFalse(Device.objects.filter(name="new-sw").exists())
        self.assertFalse(Interface.objects.filter(name="port-channel1").exists())

    def test_precheck_skips_pending_unique_filters(self):
        Interface.objects.create(device=self.fx.sw1, name="ethernet1/1/5", type="1000base-t")
        _, _, member, _, _ = self.tree()
        self.assertEqual(_precheck(member.proposed_change), "apply")  # not "already exists": its device is new
        cable = fix("neighbor", p.connect(self.port, self.far, "Cable"), "cable2")
        self.assertEqual(_precheck(cable.proposed_change), "apply")

    def test_port_from_device_type_still_gets_its_mac_and_ip(self):
        device_type = DeviceType.objects.create(manufacturer=self.fx.manufacturer, model="SW-T", slug="sw-t")
        InterfaceTemplate.objects.create(device_type=device_type, name="ethernet1/1/5", type="1000base-t")
        InterfaceTemplate.objects.create(device_type=device_type, name="port-channel1", type="lag")
        deviations = self.tree(device_type=device_type)
        run = create_run(self.user, deviations)
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        port = Interface.objects.get(device__name="new-sw", name="ethernet1/1/5")
        self.assertEqual(port.description, "uplink")
        self.assertEqual(port.lag.name, "port-channel1")
        self.assertEqual(port.untagged_vlan, self.fx.vlan10)
        self.assertEqual(str(port.primary_mac_address.mac_address).upper(), "AA:BB:CC:00:00:05")
        self.assertEqual(IPAddress.objects.get(address="10.10.0.50/24").assigned_object, port)
        member = deviations[2]
        self.assertIn("filled in", run.results[str(member.pk)]["note"])
