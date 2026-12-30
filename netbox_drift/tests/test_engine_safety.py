"""
What the engine must not get wrong: proposing a fix from something a source couldn't read, matching the wrong object, or
closing or raising a deviation on a run that couldn't judge it.
"""
from types import SimpleNamespace
from unittest import mock

from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ValidationError
from django.db import connection
from django.test.utils import CaptureQueriesContext

from core.models import ObjectType
from dcim.models import Device, Interface, Manufacturer, ModuleBay, ModuleType, Site
from ipam.models import VRF, FHRPGroup, IPAddress
from utilities.testing import TestCase
from virtualization.models import Cluster, ClusterGroup, ClusterType, VirtualMachine, VMInterface

from ..choices import DeviationStatusChoices as S
from ..engine import coverage
from ..engine.catalogue import sync_builtin_checks
from ..engine.checks import Evaluator, InvalidFilter, strict_filter
from ..engine.compliance import evaluate_all, evaluate_rule, render_message
from ..engine.matching import Matcher
from ..models import CheckDefinition, ComplianceRule, Deviation, Observation
from .utils import Fixtures, device_envelope, drift_settings, find, ingest_and_process, make_source


def active(slug=None, **filters):
    if slug:
        filters["check_definition__slug"] = slug
    return Deviation.objects.filter(status__in=S.ACTIVE, **filters)


def envelope(key, observations, complete=True, **scope):
    return {"schema_version": "1.0", "idempotency_key": key, "collected_at": "2026-12-28T02:00:00Z",
            "scope": {"complete": complete, **scope}, "observations": observations}


@drift_settings()
class ComplianceSafetyTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()
        cls.device_type = ContentType.objects.get_for_model(Device)

    def rule(self, name="Rule", **kwargs):
        return ComplianceRule.objects.create(**{
            "name": name, "object_type": self.device_type, "condition_type": "filter",
            "filter": {"name": [self.fx.sw1.name]}, **kwargs})

    def test_only_the_three_words_are_replaced(self):
        self.assertEqual(render_message("{object}: {detail} ({rule})", object="{detail}", detail="{x}", rule="R"),
                         "{detail}: {x} (R)")
        rule = self.rule(message_template="{object.site.name} {object} {0} {nope}")  # stored by an older version
        evaluate_all([rule.pk])
        self.assertEqual(active(compliance_rule=rule).get().message, "{object.site.name} sw1 {0} {nope}")

    def test_unknown_placeholders_and_private_types_are_refused(self):
        for template in ("{object.name}", "{object!r}", "{object:>9}", "{}", "{name}"):
            with self.assertRaises(ValidationError, msg=template) as caught:
                self.rule(name=template, message_template=template).full_clean()
            self.assertIn("message_template", caught.exception.message_dict)
        self.rule(name="fine", message_template="{object} breaks {rule}: {detail}").full_clean()
        private = next(ct for ct in ContentType.objects.filter(pk__in=ObjectType.objects.filter(public=False))
                       if ct.model_class() is not None)
        with self.assertRaises(ValidationError) as caught:
            self.rule(name="private", object_type=private).full_clean()
        self.assertIn("object_type", caught.exception.message_dict)

    def test_a_filter_naming_something_deleted_matches_nothing_and_resolves_nothing(self):
        rule = self.rule(filter={"site_id": [str(self.fx.site_b.pk)]})
        Device.objects.filter(pk=self.fx.sw2.pk).update(site=self.fx.site_b)
        later = self.rule(name="Rule Z")
        evaluate_all([rule.pk, later.pk])
        self.assertEqual(active(compliance_rule=rule).get().netbox_object, self.fx.sw2)
        Device.objects.filter(pk=self.fx.sw2.pk).update(site=self.fx.site)
        Site.objects.filter(pk=self.fx.site_b.pk).delete()
        active(compliance_rule=later).delete()
        log = mock.Mock()
        evaluate_all([rule.pk, later.pk], logger=log)
        self.assertEqual(active(compliance_rule=rule).get().netbox_object, self.fx.sw2)  # kept, and no others
        self.assertTrue(active(compliance_rule=later).exists())  # the next rule still ran
        self.assertIn("filter is invalid", log.warning.call_args.args[0])

    def test_one_failing_rule_does_not_stop_the_others(self):
        bad, good = self.rule(name="A bad"), self.rule(name="B good")
        evaluate_all([bad.pk])
        ComplianceRule.objects.filter(pk=bad.pk).update(condition_type="library", rule="name_regex",
                                                        parameters={"regex": "("})
        evaluate_all([bad.pk, good.pk])
        self.assertTrue(active(compliance_rule=bad).exists())
        self.assertTrue(active(compliance_rule=good).exists())

    def test_strict_filter(self):
        from dcim.filtersets import DeviceFilterSet

        def run(params):
            return set(strict_filter(DeviceFilterSet, params, Device.objects.all()))

        self.assertEqual(run({"name": "sw1", "per_page": ["50"]}), {self.fx.sw1})
        for params in ({"cf_removed": ["x"]}, {"filter_id": ["999999"]}, {"site": ["gone"]}):
            with self.assertRaises(InvalidFilter, msg=params):
                run(params)


@drift_settings()
class DuplicateRecordTests(TestCase):
    """The rule for an address that NetBox holds more than once."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()  # sw1's primary IP is 10.10.0.1/24, on vlan10
        cls.port = cls.fx.iface(cls.fx.sw1, "vlan10")
        sync_builtin_checks()
        cls.rule = ComplianceRule.objects.get(rule="duplicate_ip")

    def add(self, address, **kwargs):
        return IPAddress.objects.create(address=address, status="active", **kwargs)

    def found(self):
        evaluate_all([self.rule.pk])
        return list(active(compliance_rule=self.rule))

    def test_same_address_with_another_mask(self):
        self.assertEqual(self.found(), [])
        spare = self.add("10.10.0.1/32", assigned_object=self.port)
        deviation, = self.found()
        self.assertEqual(deviation.netbox_object, spare)
        self.assertEqual(deviation.device, self.fx.sw1)
        self.assertIsNone(deviation.proposed_change)  # which one goes is a person's decision
        detail = "10.10.0.1/24 (sw1 vlan10, primary IP), 10.10.0.1/32 (sw1 vlan10)"
        self.assertEqual(deviation.message, f"10.10.0.1/32 is recorded more than once: {detail}.")
        self.assertEqual(deviation.message_parts["headline"], f"Recorded more than once: {detail}")
        IPAddress.objects.get(pk=spare.pk).delete()
        self.assertEqual(self.found(), [])

    def test_one_deviation_per_address_on_the_copy_least_used(self):
        self.fx.sw2.oob_ip = self.add("10.10.0.1/32", assigned_object=self.fx.iface(self.fx.sw2, "vlan10"))
        self.fx.sw2.save()
        self.add("10.10.0.1/25", assigned_object=self.port)
        unassigned = self.add("10.10.0.1/26")
        deviation, = self.found()
        self.assertEqual(deviation.netbox_object, unassigned)
        self.assertIn("10.10.0.1/26 (not assigned)", deviation.message)
        self.assertIn("10.10.0.1/32 (sw2 vlan10, out-of-band IP)", deviation.message)

    def test_each_vrf_is_separate(self):
        vrf, other = VRF.objects.create(name="Lab"), VRF.objects.create(name="Guest")
        self.add("10.10.0.1/24", vrf=vrf)
        self.add("10.10.0.1/24", vrf=other)
        self.assertEqual(self.found(), [])
        again = self.add("10.10.0.1/32", vrf=vrf)
        self.assertEqual([d.netbox_object for d in self.found()], [again])

    def test_shared_roles(self):
        self.add("10.10.0.9/24", role="vip")
        self.add("10.10.0.9/32", role="vrrp")
        self.assertEqual(self.found(), [])
        self.add("10.10.0.9/25")
        self.assertEqual(len(self.found()), 1)

    def test_owners_without_a_device(self):
        cluster = Cluster.objects.create(name="Lab", type=ClusterType.objects.create(name="Lab", slug="lab"))
        vm = VirtualMachine.objects.create(name="app-01", cluster=cluster)
        self.add("10.10.0.7/24", assigned_object=VMInterface.objects.create(virtual_machine=vm, name="eth0"))
        self.add("10.10.0.7/32", assigned_object=FHRPGroup.objects.create(protocol="vrrp2", group_id=7))
        deviation, = self.found()
        self.assertIn("10.10.0.7/24 (app-01 eth0)", deviation.message)
        self.assertIn("10.10.0.7/32 (VRRPv2: 7", deviation.message)

    def test_the_rules_filter_applies(self):
        self.add("10.10.0.1/32", dns_name="spare.example.com")
        self.rule.filter = {"mask_length": ["24"]}
        self.rule.save()
        self.assertEqual(self.found(), [])

    def test_queries_do_not_grow_with_the_duplicates(self):
        def queries():
            with CaptureQueriesContext(connection) as captured:
                found = len(list(evaluate_rule(self.rule)))
            return found, len(captured)

        self.add("10.10.0.1/32", assigned_object=self.port)
        one = queries()
        for n in range(20, 30):
            self.add(f"10.10.0.{n}/24", assigned_object=self.port)
            self.add(f"10.10.0.{n}/32", assigned_object=self.fx.iface(self.fx.sw2, "vlan10"))
        many = queries()
        self.assertEqual((one[0], many[0]), (1, 11))
        self.assertLessEqual(many[1], one[1] + 2)


@drift_settings()
class JudgementTests(TestCase):
    """Runs that couldn't judge an object leave its deviations alone, and never call it missing."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        self.source = make_source()

    def run_envelope(self, key, mutate=None, scope=None, **kwargs):
        data = device_envelope(self.fx, key=key, mutate=mutate, **kwargs)
        data["scope"].update(scope or {})
        return ingest_and_process(self.source, data)

    def mtu(self, obs):
        find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000

    def test_a_failed_check_does_not_resolve_deviations(self):
        def renamed(obs):
            self.mtu(obs)
            obs[0]["data"]["hostname"] = "sw1-new"

        self.run_envelope("a", mutate=renamed)
        mtu, name = active(field="mtu").get(), active(field="hostname").get()
        with mock.patch.object(Evaluator, "run_fields", side_effect=RuntimeError("boom")), \
                self.assertLogs("netbox_drift.engine", "ERROR"):
            snapshot = self.run_envelope("b")
        self.assertIn("Evaluation error: RuntimeError", [w["message"] for w in snapshot.warnings])
        for deviation in (mtu, name):
            deviation.refresh_from_db()
            self.assertEqual(deviation.status, S.OPEN)
        self.assertFalse(active(kind="missing").exists())
        self.run_envelope("c")
        mtu.refresh_from_db()
        self.assertEqual(mtu.status, S.RESOLVED)

    def test_ambiguous_candidates_are_not_missing(self):
        clone = Device.objects.create(name="sw1-clone", site=self.fx.site, device_type=self.fx.device_type,
                                      role=self.fx.role, serial=self.fx.sw1.serial, status="active")
        self.run_envelope("amb")
        self.assertTrue(active(field="ambiguous_identity").exists())
        self.assertFalse(active("device-missing", netbox_object_id__in=[clone.pk, self.fx.sw1.pk]).exists())

    def test_ambiguity_keeps_open_deviations(self):
        self.run_envelope("a", mutate=self.mtu)
        name = Deviation.objects.create(kind="mismatch", object_type="device", netbox_object=self.fx.sw1, field="serial",
                                        key_str=f"nb|dcim.device|{self.fx.sw1.pk}", fingerprint="f" * 64, name="sw1",
                                        device=self.fx.sw1)
        name.data_sources.add(self.source)
        source_history = Observation.objects.filter(matched_id=self.fx.sw1.pk)
        source_history.update(matched_id=None, match_method="ambiguous")
        Device.objects.create(name="sw1-clone", site=self.fx.site, device_type=self.fx.device_type,
                              role=self.fx.role, serial=self.fx.sw1.serial, status="active")
        self.run_envelope("b")
        name.refresh_from_db()
        self.assertEqual(name.status, S.OPEN)
        self.assertTrue(active(field="mtu").exists())

    def test_an_unreachable_device_keeps_its_deviations(self):
        def changes(obs):
            obs[0]["data"]["hostname"] = "sw1-new"
            obs.append({"type": "interface", "parent": "d0", "key": {"name": "ethernet1/1/9"}, "data": {}})

        self.run_envelope("a", mutate=changes)
        before = set(active(device=self.fx.sw1).values_list("pk", flat=True))
        self.assertEqual(len(before), 2)

        def without_sw1(obs):
            obs[:] = [o for o in obs if o.get("ref") != "d0" and not str(o.get("parent")).startswith("d0")]

        self.run_envelope("b", mutate=without_sw1, scope={"failed_targets": ["sw1"]})
        self.assertEqual(set(active(device=self.fx.sw1).values_list("pk", flat=True)), before)
        self.run_envelope("c")
        self.assertFalse(active(device=self.fx.sw1).exists())

    def test_a_check_with_a_broken_scope_is_skipped_and_keeps_its_deviations(self):
        self.run_envelope("a", mutate=self.mtu)
        CheckDefinition.objects.filter(slug="interface-fields").update(scope_filter={"site_id": ["999999"]})

        def other(obs):
            find(obs, "interface", name="ethernet1/1/3")["data"]["mtu"] = 9000

        snapshot = self.run_envelope("b", mutate=other)
        self.assertEqual(active("interface-fields", field="mtu").get().netbox_object,
                         self.fx.iface(self.fx.sw1, "ethernet1/1/2"))
        self.assertEqual(len([w for w in snapshot.warnings if "scope filter is invalid" in w["message"]]), 1)

    def test_values_a_source_could_not_read(self):
        def unread(obs):
            obs[0]["data"].update(hostname=None, serial=None, model=None)
            obs[0]["key"] = {"hostname": "sw1", "serial": None}
            for value, name in ((None, "ethernet1/1/2"), ("", "ethernet1/1/3")):
                find(obs, "interface", name=name)["data"].update(enabled=value, mtu=value)
            find(obs, "interface", name="ethernet1/1/1")["data"].update(untagged_vlan=None, mode=None)
            obs.append({"type": "interface", "parent": "d0", "key": {"name": "ethernet1/1/9"},
                        "data": {"enabled": None}})

        self.run_envelope("nulls", mutate=unread)
        new = active().get()  # only the new interface
        self.assertTrue(new.proposed_change["fields"]["enabled"])

        def emptied(obs):
            obs[1]["data"]["mode"] = ""

        self.run_envelope("empty", mutate=emptied)
        self.assertTrue(active(field="mode").exists())  # an empty mode is a report: a routed port

    def test_transforms_never_invent_a_value(self):
        evaluator = Evaluator.__new__(Evaluator)
        for name in ("upper", "int", "bool", "gb_to_mb"):
            for value in (None, ""):
                self.assertEqual(evaluator.transform(name, value), (None, False), (name, value))


@drift_settings()
class MatchingSafetyTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()
        cls.kind = ClusterType.objects.create(name="vSphere", slug="vsphere")
        cls.cluster = Cluster.objects.create(name="Prod", type=cls.kind)

    def setUp(self):
        self.source = make_source()

    def device(self, name, **kwargs):
        return Device.objects.create(name=name, site=self.fx.site, device_type=self.fx.device_type, role=self.fx.role,
                                     **kwargs)

    def matched(self, key, observations, obs_type=None, **scope):
        snapshot = ingest_and_process(self.source, envelope(key, observations, complete=False, **scope))
        rows = snapshot.observations.all() if obs_type is None else snapshot.observations.filter(obs_type=obs_type)
        return {o.ref or o.obs_type: (o.matched_id, o.match_method) for o in rows}

    def test_a_reused_vm_name_does_not_take_over_the_old_vm(self):
        old = VirtualMachine.objects.create(name="app-01", cluster=self.cluster, serial="uuid-old")

        def vm(ref, name, uuid):
            return {"type": "virtual_machine", "ref": ref, "key": {"instance_uuid": uuid},
                    "data": {"name": name, "instance_uuid": uuid}}

        # app-01 was renamed and a new VM took its name.
        result = self.matched("1", [vm("new", "app-01", "uuid-new"), vm("old", "app-01-old", "uuid-old")])
        self.assertEqual(result, {"new": (None, ""), "old": (old.pk, "serial")})
        # The new one is documented: each to its own, whichever is named what.
        new = VirtualMachine.objects.create(name="app-02", cluster=self.cluster, serial="uuid-new")
        result = self.matched("2", [vm("new", "app-01", "uuid-new")])
        self.assertEqual(result["new"], (new.pk, "serial"))

    def test_copied_vms_sharing_a_bios_uuid_match_by_name(self):
        a = VirtualMachine.objects.create(name="web-01", cluster=self.cluster, serial="bios-1")
        b = VirtualMachine.objects.create(name="web-02", cluster=self.cluster)
        result = self.matched("1", [
            {"type": "virtual_machine", "ref": name, "key": {"instance_uuid": f"i-{name}"},
             "data": {"name": name, "bios_uuid": "bios-1"}} for name in ("web-01", "web-02")])
        self.assertEqual({k: v[0] for k, v in result.items()}, {"web-01": a.pk, "web-02": b.pk})

    def test_a_serial_beats_the_previous_match(self):
        obs = [{"type": "device", "ref": "d", "key": {"hostname": "sw1"}, "data": {}}]
        self.assertEqual(self.matched("1", obs)["d"][0], self.fx.sw1.pk)
        spare = self.device("spare", serial="NEW-1")
        obs[0]["data"] = {"serial": "new-1"}
        self.assertEqual(self.matched("2", obs)["d"], (spare.pk, "serial"))

    def test_names_with_different_domains(self):
        london, paris = self.device("edge1.london"), self.device("edge1.paris")

        def seen(key, *names):
            return self.matched(key, [{"type": "device", "ref": n, "key": {"hostname": n}, "data": {}} for n in names])

        self.assertEqual(seen("1", "edge1.london", "EDGE1.paris"),
                         {"edge1.london": (london.pk, "hostname"), "EDGE1.paris": (paris.pk, "hostname")})
        london.delete()
        # edge1.paris reports itself, so edge1.london isn't it.
        source, self.source = self.source, make_source("second")
        self.assertEqual(seen("2", "edge1.london", "edge1.paris"),
                         {"edge1.london": (None, ""), "edge1.paris": (paris.pk, "hostname")})
        self.source = source
        # A scope naming one doesn't answer for the other.
        self.assertEqual(coverage.devices_named(Device.objects.all(), ["edge1.london"]), [])
        self.assertEqual(coverage.devices_named(Device.objects.all(), ["sw1.example.com"]), [self.fx.sw1])

    def test_the_same_address_in_another_vrf_is_another_address(self):
        red, blue = VRF.objects.create(name="RED"), VRF.objects.create(name="BLUE")
        theirs = IPAddress.objects.create(address="192.0.2.1/24", vrf=blue,
                                          assigned_object=self.fx.iface(self.fx.sw2, "ethernet1/1/3"))
        obs = [{"type": "device", "ref": "d", "key": {"serial": self.fx.sw1.serial}, "data": {}},
               {"type": "interface", "ref": "i", "parent": "d", "key": {"name": "ethernet1/1/3"}, "data": {}},
               {"type": "ip_address", "ref": "ip", "parent": "i", "key": {"address": "192.0.2.1/24", "vrf": "red"}}]
        self.assertEqual(self.matched("1", obs)["ip"], (None, ""))
        self.assertFalse(active("ip-assignment").exists())
        new = active("ip-undocumented").get()
        self.assertEqual(new.proposed_change["unique"]["filter"], {"address__net_host": "192.0.2.1", "vrf": red.pk})
        self.assertIn("in VRF BLUE (on sw2)", new.message)
        # A VRF NetBox doesn't have, or has twice: no fix that would put the address in the wrong place.
        obs[2]["key"]["vrf"] = "GREEN"
        self.matched("2", obs)
        self.assertIn("VRF GREEN isn't in NetBox", active("ip-undocumented", observed_key__vrf="GREEN").get().message)
        VRF.objects.create(name="RED", rd="65000:2")
        obs[2]["key"]["vrf"] = "RED"
        self.matched("3", obs)
        self.assertIsNone(active("ip-undocumented", observed_key__vrf="RED").get().proposed_change)
        # Recorded without a VRF, or on the same device: still the same address.
        IPAddress.objects.filter(pk=theirs.pk).update(vrf=None)
        self.assertEqual(self.matched("4", obs)["ip"][0], theirs.pk)
        theirs.refresh_from_db()
        theirs.vrf, theirs.assigned_object = blue, self.fx.iface(self.fx.sw1, "ethernet1/1/2")
        theirs.save()
        self.assertEqual(self.matched("5", obs)["ip"][0], theirs.pk)

    def test_interface_names_that_normalise_alike(self):
        long = Interface.objects.create(device=self.fx.sw1, name="GigabitEthernet0/1", type="1000base-t")
        short = Interface.objects.create(device=self.fx.sw1, name="Gi0/1", type="1000base-t")
        index = Matcher(self.source).device_interfaces(self.fx.sw1)
        self.assertEqual((index.get("Gi0/1"), index.get("gigabitethernet0/1")), (short, long))
        self.assertIsNone(index.get("gi 0/1"))
        self.assertTrue({long, short} <= set(index.values()))
        obs = [{"type": "device", "ref": "d", "key": {"serial": self.fx.sw1.serial}, "data": {}},
               {"type": "interface", "ref": "i", "parent": "d", "key": {"name": "gi 0/1"}, "data": {}}]
        self.assertEqual(self.matched("1", obs)["i"], (None, "ambiguous"))
        self.assertEqual(set(active(field="ambiguous_identity").get().field_diffs["_identity"]["documented"]),
                         {"Gi0/1", "GigabitEthernet0/1"})

    def test_several_objects_of_one_name_are_not_guessed_between(self):
        group = ClusterGroup.objects.create(name="Other", slug="other")
        Cluster.objects.create(name="Prod", type=self.kind, group=group)
        self.matched("1", [{"type": "virtual_machine", "key": {"name": "app-09"}, "data": {"cluster": "Prod"}}])
        inputs = {i["name"]: i for i in active("vm-undocumented").get().proposed_change["required_inputs"]}
        self.assertIsNone(inputs["cluster"].get("default"))
        for name in ("Acme A", "Acme B"):
            maker = Manufacturer.objects.create(name=name, slug=name.lower().replace(" ", "-"))
            ModuleType.objects.create(manufacturer=maker, model="LC-1")
        ModuleBay.objects.create(device=self.fx.sw1, name="Slot 1")
        self.matched("2", [{"type": "device", "ref": "d", "key": {"serial": self.fx.sw1.serial}, "data": {}},
                           {"type": "module", "parent": "d", "key": {"bay": "Slot 1"}, "data": {"model": "LC-1"}}])
        self.assertIsNone(active("module-undocumented").get().proposed_change)


@drift_settings()
class DuplicateAddressTests(TestCase):
    def test_duplicates_are_per_vrf_and_never_loopback_or_link_local(self):
        fx = Fixtures()
        observations = []
        for index, device in enumerate((fx.sw1, fx.sw2)):
            observations += [
                {"type": "device", "ref": f"d{index}", "key": {"serial": device.serial}, "data": {}},
                {"type": "interface", "ref": f"i{index}", "parent": f"d{index}", "key": {"name": "vlan10"}, "data": {}}]
            for address, vrf in (("127.0.0.1/8", None), ("fe80::1/64", None), ("169.254.1.1/16", None),
                                 ("192.0.2.9/24", None), ("192.0.2.10/24", ("RED", "BLUE")[index]),
                                 ("192.0.2.11/24", ("RED", "red")[index])):
                key = {"address": address, **({"vrf": vrf} if vrf else {})}
                observations.append({"type": "ip_address", "parent": f"i{index}", "key": key})
        ingest_and_process(make_source(), envelope("1", observations, complete=False))
        self.assertEqual(set(active("ip-duplicate").values_list("name", flat=True)), {"192.0.2.9", "192.0.2.11"})


@drift_settings()
class ClusterCoverageTests(TestCase):
    """Two vCenters with a cluster of the same name don't report each other's hosts and VMs."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()
        cls.kind = ClusterType.objects.create(name="vSphere", slug="vsphere")

    def vcenter(self, name):
        return make_source(name, type="vcenter", parameters={"host": f"{name}.example.com"})

    def send(self, source, key, vms=(), cluster="c-1"):
        observations = [{"type": "cluster", "ref": "c", "key": {"name": "Prod"},
                         "data": {"external_id": f"{source.name}/{cluster}"}}]
        observations += [{"type": "virtual_machine", "parent": "c", "key": {"instance_uuid": f"id-{n}"},
                          "data": {"name": n}} for n in vms]
        return ingest_and_process(source, envelope(key, observations, clusters=["Prod"],
                                                   object_types=["cluster", "device", "virtual_machine"]))

    def missing(self):
        return set(active("vm-missing").values_list("name", flat=True))

    def test_each_answers_for_the_cluster_it_matched(self):
        from ..engine import identity

        one, two = self.vcenter("vc1"), self.vcenter("vc2")
        clusters = [Cluster.objects.create(name="Prod", type=self.kind,
                                           group=ClusterGroup.objects.create(name=n, slug=n)) for n in ("g1", "g2")]
        for source, cluster, vm in zip((one, two), clusters, ("a", "b")):
            VirtualMachine.objects.create(name=vm, cluster=cluster, status="active")
        # Not told apart: nothing can be called missing.
        self.send(one, "1")
        self.assertEqual(self.missing(), set())
        for source, cluster in zip((one, two), clusters):
            identity.record(cluster, source.pk, f"{source.name}/c-1")
        self.send(one, "2")
        self.assertEqual(self.missing(), {"a"})
        self.assertEqual([v.name for v in coverage.preview(one)["vms"]], ["a"])

    def test_sharing_one_netbox_cluster(self):
        one, two = self.vcenter("vc1"), self.vcenter("vc2")
        cluster = Cluster.objects.create(name="Prod", type=self.kind)
        for name in ("a", "b", "gone"):
            VirtualMachine.objects.create(name=name, cluster=cluster, status="active")
        self.send(two, "2", vms=["b"])
        active().delete()
        self.send(one, "1", vms=["a"])
        self.assertEqual(self.missing(), {"gone"})

    def test_an_external_source_is_held_to_its_coverage(self):
        cluster = Cluster.objects.create(name="Prod", type=self.kind)
        inside = VirtualMachine.objects.create(name="in", cluster=cluster, site=self.fx.site)
        VirtualMachine.objects.create(name="out", cluster=cluster, site=self.fx.site_b)
        source = make_source()
        scope = {"clusters": ["Prod"]}
        self.assertIsNone(coverage.vm_candidates(source, scope))
        source.scope_sites.add(self.fx.site)
        self.assertEqual(coverage.vm_candidates(source, scope), [inside])
        source.scope_prefixes = ["192.0.2.0/24"]
        self.assertEqual(coverage.vm_candidates(source, scope), [])
        nic = VMInterface.objects.create(virtual_machine=inside, name="eth0")
        inside.primary_ip4 = IPAddress.objects.create(address="192.0.2.8/24", assigned_object=nic)
        inside.save()
        self.assertEqual(coverage.vm_candidates(source, scope), [inside])


class KeepsTests(TestCase):
    def test_a_missing_object_that_was_seen_is_not_kept(self):
        fx = Fixtures()
        snapshot = SimpleNamespace(data_source=make_source(), scope={}, warnings=[])
        evaluator = Evaluator(snapshot, {}, None, None)
        evaluator.possible = {"dcim.device": {fx.sw1.pk}}
        missing = Deviation(kind="missing", netbox_object=fx.sw1, device=fx.sw1)
        self.assertFalse(evaluator.keeps(missing))
        self.assertTrue(evaluator.keeps(Deviation(kind="mismatch", netbox_object=fx.sw1, device=fx.sw1)))
        self.assertFalse(evaluator.keeps(Deviation(kind="mismatch", netbox_object=fx.sw2, device=fx.sw2)))


@drift_settings()
class DataAreaTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def collect(self, area, key):
        def mutate(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"].update(mtu=9000, area=area)

        return ingest_and_process(self.source, device_envelope(self.fx, key=key, mutate=mutate))

    def test_an_area_that_does_not_fit_the_type_is_ignored(self):
        from ..models import SourceOfTruth

        self.source = make_source("Pushed")
        SourceOfTruth.objects.create(area="network_ports", primary=make_source("In charge"))
        for n, area in enumerate(("clusters", "nonsense", ["server_ports"])):
            snapshot = self.collect(area, f"a{n}")
            self.assertEqual(snapshot.status, "completed", area)
            self.assertFalse(active(field="mtu").exists(), area)
            found = [w["message"] for w in snapshot.warnings if "data area" in w["message"]]
            self.assertEqual(len(found), 1, snapshot.warnings)
        snapshot = self.collect("server_ports", "ok")  # an interface can be a server's
        self.assertFalse([w for w in snapshot.warnings if "data area" in w["message"]])
        self.assertTrue(active(field="mtu").exists())

    def test_areas_by_type(self):
        from ..domains import areas_for_type

        self.assertEqual(areas_for_type("interface"), {"network_ports", "server_ports"})
        self.assertEqual(areas_for_type("neighbor"), {"network_cabling", "server_cabling"})
        self.assertEqual(areas_for_type("virtual_machine"), {"virtual_machines"})
        self.assertEqual(areas_for_type("config"), set())


@drift_settings()
class RunPermissionTests(TestCase):
    """Collect now and Add by address only use the sources the person may view and run."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.allowed, self.view_only, self.hidden = (
            make_source(name, type="devices") for name in ("Allowed", "View only", "Hidden"))
        self.sources = [self.allowed, self.view_only, self.hidden]
        self.add_permissions("dcim.view_device")
        self.allow("view", name__in=["Allowed", "View only"])

    def allow(self, *actions, **constraints):
        from users.models import ObjectPermission

        from ..models import DataSource

        permission = ObjectPermission.objects.create(name=f"sources {actions} {constraints}", actions=list(actions),
                                                     constraints=constraints)
        permission.object_types.add(ObjectType.objects.get_for_model(DataSource))
        permission.users.add(self.user)
        self.user = type(self.user).objects.get(pk=self.user.pk)  # without cached permissions

    def run_now(self, user, sources=None, extra=()):
        """(names of the sources run, job data)"""
        from ..engine import collect_now

        found = [coverage.SourceCoverage(source=s, covers=True) for s in (sources or self.sources)]
        with mock.patch("netbox_drift.engine.coverage.sources_for", return_value=found), \
                mock.patch("netbox_drift.collectors.run_collector",
                           return_value=SimpleNamespace(status="failed", scope={}, errors=[], warnings=[], pk=1,
                                                        counts={})) as run:
            data = collect_now.run_collection(self.fx.sw1, extra, user=user)
        return [c.args[0].name for c in run.call_args_list], data

    def test_job_runs_only_permitted_sources(self):
        self.allow("run", name__in=["Allowed", "Hidden"])  # run without view isn't enough
        names, data = self.run_now(self.user, extra=[self.view_only.pk, self.hidden.pk])
        self.assertEqual(names, ["Allowed"])
        self.assertIn("View only", data["skipped"])
        self.assertNotIn("Hidden", str(data))

    def test_job_with_nothing_permitted_says_why(self):
        names, data = self.run_now(self.user, [self.view_only, self.hidden])
        self.assertEqual(names, [])
        self.assertIn("View only", data["error"])
        self.assertIn("1 ", data["error"])
        self.assertNotIn("Hidden", str(data))

    def test_job_without_an_active_user_runs_nothing(self):
        self.assertEqual(self.run_now(None)[0], [])
        self.user.is_superuser = True
        self.assertEqual(self.run_now(self.user)[0], ["Allowed", "View only", "Hidden"])
        self.user.is_active = False
        self.assertEqual(self.run_now(self.user)[0], [])

    def test_no_source_reason_names_only_visible_ones(self):
        from ..engine import collect_now

        found = [coverage.SourceCoverage(source=s, covers=False, reason="outside its sites") for s in self.sources]
        with mock.patch("netbox_drift.engine.coverage.sources_for", return_value=found):
            data = collect_now.run_collection(self.fx.sw1, user=self.user)
        self.assertIn("View only: outside its sites", data["error"])
        self.assertNotIn("Hidden", data["error"])

    def test_job_uses_the_person_who_started_it(self):
        from ..jobs import CollectObjectJob

        job = mock.Mock(user=self.user, data=None)
        with mock.patch("netbox_drift.engine.collect_now.run_collection", return_value={}) as run:
            CollectObjectJob(job).run(object_type="dcim.device", object_id=self.fx.sw1.pk)
        self.assertEqual(run.call_args.kwargs["user"], self.user)

    def test_applying_fixes_does_not_collect_without_permission(self):
        from ..engine import collect_now

        run = mock.Mock(status="completed", dry_run=False, target="live", pk=7, results={})
        run.deviations.select_related.return_value = [SimpleNamespace(device=self.fx.sw1, virtual_machine=None)]
        with mock.patch("netbox_drift.jobs.CollectObjectJob.enqueue") as enqueue:
            self.assertEqual(collect_now.after_apply(run, self.user), [])
            self.assertEqual(collect_now.after_apply(run, None), [])
        enqueue.assert_not_called()

    def test_card_says_what_is_left_out(self):
        self.allow("run", name="Allowed")
        self.client.force_login(self.user)
        found = [coverage.SourceCoverage(source=s, covers=True) for s in self.sources]
        with mock.patch("netbox_drift.engine.coverage.sources_for", return_value=found):
            page = self.client.get(self.fx.sw1.get_absolute_url())
            self.assertContains(page, "no permission to run them: View only, and 1 more not shown")
            self.assertNotContains(page, "<button type=\"submit\" class=\"btn btn-sm btn-primary\" disabled")
        with mock.patch("netbox_drift.engine.coverage.sources_for", return_value=found[1:]):
            page = self.client.get(self.fx.sw1.get_absolute_url())
            self.assertContains(page, "<button type=\"submit\" class=\"btn btn-sm btn-primary\" disabled")

    def test_add_by_address_needs_a_source_the_person_may_run(self):
        from ..forms.by_address import AddressProbeForm
        from ..jobs import ProbeJob

        self.allow("run", name="Allowed")
        self.assertEqual([s.name for s in AddressProbeForm(user=self.user).fields["source"].queryset], ["Allowed"])
        credential = SimpleNamespace(pk=1)
        for source, probed in ((self.allowed, 1), (self.view_only, 0), (self.hidden, 0)):
            job = mock.Mock(user=self.user, data=None)
            with mock.patch("netbox_drift.engine.by_address.probe",
                            return_value={"vendor": "", "model": "", "serial": ""}) as probe, \
                    mock.patch("netbox_drift.models.Credential.objects.filter") as credentials:
                credentials.return_value.first.return_value = credential
                ProbeJob(job).run(source_id=source.pk, credential_id=1, address="192.0.2.9")
            self.assertEqual(probe.call_count, probed, source.name)
