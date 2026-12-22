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

    def test_shared_mac_goes_on_every_interface_that_reports_it(self):
        # A switch's VLAN interfaces share one MAC. A new VLAN interface created with it earlier in the run doesn't
        # stand in for the MAC fix on an existing one: both get the MAC.
        from types import SimpleNamespace

        from ..engine.checks import Evaluator

        fx = self.fx
        mac = "AA:BB:CC:00:00:81"
        mgmt = Interface.objects.create(device=fx.sw1, name="vlan52", type="virtual")
        new_vlan = fix("interface", p.create(
            "dcim.interface", {"device": fx.sw1.pk, "name": "vlan1", "type": "virtual"}, "Create vlan1",
            unique={"model": "dcim.interface", "filter": {"device": fx.sw1.pk, "name": "vlan1"}},
            post={"create_mac": mac}), "vlan1")
        proposal = Evaluator.mac_proposal(SimpleNamespace(where=str), mgmt, mac, set_primary=True)
        mac_fix = fix("mac_address", proposal, "vlan52 MAC")
        run = create_run(self.user, [mac_fix, new_vlan])
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        for name in ("vlan1", "vlan52"):
            port = Interface.objects.get(device=fx.sw1, name=name)
            self.assertEqual(str(port.primary_mac_address.mac_address).upper(), mac, name)

    def test_shared_mac_matches_the_one_on_the_reporting_interface(self):
        from types import SimpleNamespace

        from dcim.models import MACAddress

        from ..engine.matching import Matcher
        from .utils import make_source

        fx = self.fx
        a, b, c = (Interface.objects.create(device=fx.sw1, name=f"vlan{n}", type="virtual") for n in (1, 52, 200))
        on_a = MACAddress.objects.create(mac_address="AA:BB:CC:00:00:81", assigned_object=a)
        MACAddress.objects.create(mac_address="AA:BB:CC:00:00:81", assigned_object=b)
        matcher = Matcher(make_source())
        obs = SimpleNamespace(obs_type="mac_address", natural_key={"mac": "aa:bb:cc:00:00:81"}, data={})
        self.assertEqual(matcher.match_child(obs, a).obj, on_a)
        missing = matcher.match_child(obs, c)  # on two other interfaces, not this one: missing here
        self.assertIsNone(missing.obj)
        self.assertFalse(missing.ambiguous)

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


@drift_settings()
class NewDeviceInOneCollectionTests(TestCase):
    """A switch NetBox doesn't have: one snapshot lists every fix, one run applies them all."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        from dcim.models import ModuleBayTemplate, ModuleType

        from .utils import make_source

        self.user.is_superuser = True
        self.user.save()
        fx = self.fx
        ModuleBayTemplate.objects.create(device_type=fx.device_type, name="PSU1")
        self.psu = ModuleType.objects.create(manufacturer=fx.manufacturer, model="PWR-500")
        self.far = Interface.objects.create(device=fx.sw2, name="ethernet1/1/30", type="1000base-t")
        self.source = make_source()

    def mutate(self, obs):
        obs.append({"type": "device", "ref": "new", "key": {"serial": "NEW123"},
                    "data": {"hostname": "new-sw", "model": self.fx.device_type.model}})
        # The member is listed before its LAG.
        obs.append({"type": "interface", "ref": "new-e5", "parent": "new", "key": {"name": "ethernet1/1/5"},
                    "data": {"enabled": True, "speed_kbps": 1000000, "mode": "access", "untagged_vlan": 10,
                             "lag": "port-channel1", "mac": "aa:bb:cc:00:00:05", "description": "uplink"}})
        obs.append({"type": "interface", "ref": "new-po1", "parent": "new", "key": {"name": "port-channel1"},
                    "data": {"enabled": True, "mode": "tagged", "tagged_vlans": [10, 20]}})
        obs.append({"type": "interface", "ref": "new-mgmt", "parent": "new", "key": {"name": "mgmt1/1/1"},
                    "data": {"enabled": True, "mgmt_only": True, "mac": "aa:bb:cc:00:00:01"}})
        obs.append({"type": "ip_address", "parent": "new-mgmt", "key": {"address": "10.10.0.60/24"},
                    "data": {"primary": True}})
        obs.append({"type": "neighbor", "parent": "new", "key": {"local_interface": "ethernet1/1/5"},
                    "data": {"remote_system": str(self.fx.sw2), "remote_port": "ethernet1/1/30"}})
        obs.append({"type": "module", "parent": "new", "key": {"bay": "PSU1"},
                    "data": {"model": "PWR-500", "serial": "psu-1"}})
        obs.append({"type": "inventory_item", "parent": "new", "key": {"name": "Fan 1"},
                    "data": {"serial": "FAN1"}})

    def collect(self, key):
        from .utils import device_envelope, ingest_and_process

        types = ["device", "interface", "ip_address", "vlan", "neighbor", "module", "inventory_item"]
        ingest_and_process(self.source, device_envelope(self.fx, key=key, mutate=self.mutate, object_types=types))

    def test_everything_listed_once_and_applied_in_one_run(self):
        from ..choices import DeviationStatusChoices as S

        self.collect("first")
        device = Deviation.objects.get(check_definition__slug="device-undocumented")
        interfaces = {d.name: d for d in Deviation.objects.filter(check_definition__slug="interface-undocumented")}
        self.assertEqual(set(interfaces), {"ethernet1/1/5", "port-channel1", "mgmt1/1/1"})
        member, lag, mgmt = interfaces["ethernet1/1/5"], interfaces["port-channel1"], interfaces["mgmt1/1/1"]
        self.assertEqual(lag.depends_on, device)
        self.assertEqual(mgmt.depends_on, device)
        self.assertEqual(member.depends_on, lag)  # through its LAG, which needs the device
        self.assertEqual(member.proposed_change["fields"]["untagged_vlan"], self.fx.vlan10.pk)
        self.assertEqual(lag.proposed_change["m2m"], {"tagged_vlans": [self.fx.vlan10.pk, self.fx.vlan20.pk]})
        self.assertEqual(member.proposed_change["post"], {"create_mac": "aa:bb:cc:00:00:05"})
        ip = Deviation.objects.get(check_definition__slug="ip-undocumented")
        self.assertEqual(ip.depends_on, mgmt)
        cable = Deviation.objects.get(check_definition__slug="cable-missing")
        self.assertEqual(cable.depends_on, member)
        module = Deviation.objects.get(check_definition__slug="module-undocumented")
        item = Deviation.objects.get(check_definition__slug="inventoryitem-undocumented")
        self.assertEqual((module.depends_on, item.depends_on), (device, device))
        fixes = [device, member, lag, mgmt, ip, cable, module, item]
        self.assertTrue(all(d.proposed_change for d in fixes))

        inputs = {str(device.pk): {"role": self.fx.role.pk},
                  str(cable.pk): {"type": "cat6"}}
        run = create_run(self.user, fixes, inputs=inputs)
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        new = Device.objects.get(serial="NEW123")
        port = new.interfaces.get(name="ethernet1/1/5")
        self.assertEqual((port.lag.name, port.untagged_vlan, port.description),
                         ("port-channel1", self.fx.vlan10, "uplink"))
        self.assertEqual(set(new.interfaces.get(name="port-channel1").tagged_vlans.all()),
                         {self.fx.vlan10, self.fx.vlan20})
        self.assertEqual(str(new.primary_ip4.address), "10.10.0.60/24")
        self.assertEqual(new.primary_ip4.assigned_object.name, "mgmt1/1/1")
        self.far.refresh_from_db()
        self.assertEqual(self.far.cable_id, port.cable_id)
        self.assertEqual(new.modules.get().module_type, self.psu)
        self.assertTrue(new.inventoryitems.filter(name="Fan 1").exists())

        # The confirming collection finds nothing left to fix for it.
        self.collect("second")
        left = Deviation.objects.filter(status__in=S.ACTIVE, device=new).exclude(proposed_change=None)
        self.assertFalse(left.exists(), [(d.check_definition.slug, d.message) for d in left])
        dependent = Deviation.objects.filter(status__in=S.ACTIVE, depends_on__isnull=False)
        self.assertFalse(dependent.exists(), [(d.check_definition.slug, d.name, d.status, d.message, d.depends_on.status)
                                              for d in dependent])


class NewDeviceReviewTests(NewDeviceInOneCollectionTests):
    """The review page and the list, for a new device's fixes."""

    def setUp(self):
        super().setUp()
        self.client.force_login(self.user)
        self.collect("first")
        self.device = Deviation.objects.get(check_definition__slug="device-undocumented")
        self.ip = Deviation.objects.get(check_definition__slug="ip-undocumented")

    def test_everything_listed_once_and_applied_in_one_run(self):
        pass  # covered by the parent class

    def review(self, *deviations):
        from django.urls import reverse

        return self.client.post(reverse("plugins:netbox_drift:deviation_review"), {"pk": [d.pk for d in deviations]})

    def test_review_of_the_device_includes_every_dependent_fix_nested(self):
        response = self.review(self.device)
        self.assertEqual(response.status_code, 200)
        reviewed = {d.pk for d in response.context["deviations"]}
        self.assertEqual(reviewed, set(Deviation.objects.exclude(proposed_change=None)
                                       .filter(device=None).values_list("pk", flat=True)) & reviewed)
        self.assertEqual(len(reviewed), 8)  # device, 3 interfaces, IP, cable, module, inventory item
        groups = response.context["groups"]
        self.assertEqual(groups[0]["fixes"][0]["deviation"], self.device)
        self.assertTrue(all(g["parent"] == "new-sw (new)" for g in groups))
        ip_group = next(g for g in groups if g["fixes"][0]["deviation"] == self.ip)
        self.assertEqual((ip_group["depth"], ip_group["after"]), (2, "mgmt1/1/1"))
        self.assertContains(response, "after mgmt1/1/1 is created")
        self.assertContains(response, "new-sw (new)")

    def test_review_of_a_dependent_brings_the_fixes_it_needs(self):
        response = self.review(self.ip)
        reviewed = {d.pk for d in response.context["deviations"]}
        self.assertIn(self.device.pk, reviewed)
        self.assertIn(self.ip.depends_on_id, reviewed)

    def test_related_deviations_without_a_fix_arent_pulled_in(self):
        # E.g. a cable LLDP reports to a port NetBox lacks: it depends on the new interface but has nothing to apply.
        no_fix = Deviation.objects.get(pk=self.ip.pk)
        no_fix.pk = None
        no_fix.fingerprint = "no-fix-dependent"
        no_fix.proposed_change = None
        no_fix.save()
        response = self.review(self.device)
        self.assertNotIn(no_fix.pk, {d.pk for d in response.context["deviations"]})
        self.assertNotIn(no_fix, [d for d, _ in response.context["skipped"]])

    def test_dependent_of_a_dismissed_fix_is_left_out(self):
        from ..choices import DeviationStatusChoices as S

        self.device.set_status(S.DISMISSED)
        response = self.review(self.ip)
        self.assertEqual(response.context["deviations"], [])
        self.assertContains(response, "needs new-sw created first")

    def test_list_hides_dependent_fixes_by_default(self):
        from django.urls import reverse

        url = reverse("plugins:netbox_drift:deviation_list")
        rows = self.client.get(url + "?view=rows")
        shown = {d.pk for d in rows.context["table"].data}
        self.assertIn(self.device.pk, shown)
        self.assertNotIn(self.ip.pk, shown)
        self.assertContains(rows, "+4 dependent")  # LAG, management port, module, inventory item (not the member)
        everything = self.client.get(url + "?view=rows&dependents=include")
        self.assertIn(self.ip.pk, {d.pk for d in everything.context["table"].data})
        under = self.client.get(url + f"?view=rows&depends_on_id={self.ip.depends_on_id}")
        self.assertEqual({d.pk for d in under.context["table"].data}, {self.ip.pk})

    def test_apply_from_the_review_page_lands_on_the_new_device(self):
        from unittest import mock

        from django.urls import reverse

        cable = Deviation.objects.get(check_definition__slug="cable-missing")
        fixes = list(Deviation.objects.exclude(proposed_change=None).filter(status="open"))
        form = {"_apply": "1", "pk": [d.pk for d in fixes], f"{self.device.pk}__role": self.fx.role.pk,
                f"{self.device.pk}__device_type": self.fx.device_type.pk, f"{self.device.pk}__site": self.fx.site.pk,
                f"{cable.pk}__type": "cat6", "check_after": "on", "target": "live"}
        with mock.patch("netbox_drift.engine.collect_now.collect") as collect:
            response = self.client.post(reverse("plugins:netbox_drift:deviation_review"), form)
        self.assertEqual(response.status_code, 302, response.context and (
            response.context["form"].errors, response.context.get("error"),
            [str(m) for m in response.context["messages"]]))
        new = Device.objects.get(serial="NEW123")
        self.assertRedirects(response, new.get_absolute_url(), fetch_redirect_response=False)
        self.assertIn(new, [c.args[0] for c in collect.call_args_list])  # checking the result
