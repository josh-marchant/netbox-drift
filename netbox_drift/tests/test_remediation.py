"""Remediation: pre-flight checks, permissions, stale protection, transactions, dry run, change log attribution."""
import uuid

from django.contrib.contenttypes.models import ContentType
from django.urls import reverse

from core.models import ObjectChange, ObjectType
from dcim.models import Cable, Device, Interface
from ipam.models import IPAddress
from users.models import ObjectPermission
from utilities.testing import TestCase

from ..choices import DeviationStatusChoices as S
from ..models import Deviation, RemediationRun
from ..remediation.apply import ApplyError, create_run, execute_run
from .utils import Fixtures, device_envelope, drift_settings, find, ingest_and_process, make_source


def grant(user, actions, model, constraints=None):
    permission = ObjectPermission.objects.create(name=f"{model.__name__}-{'-'.join(actions)}-{uuid.uuid4().hex[:6]}",
                                                 actions=actions, constraints=constraints)
    permission.object_types.add(ObjectType.objects.get_for_model(model))
    permission.users.add(user)
    if hasattr(user, "_object_perm_cache"):
        del user._object_perm_cache  # NetBox caches object permissions on the user instance
    return permission


@drift_settings()
class RemediationTests(TestCase):
    user_permissions = ()

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.source = make_source()

        def mutate(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000
            obs[1]["data"]["untagged_vlan"] = 20
            obs.append({"type": "interface", "parent": "d0", "key": {"name": "ethernet1/1/9"},
                        "data": {"enabled": True, "mtu": 1500}})
            obs.append({"type": "device", "ref": "rogue", "key": {"serial": "ZZZ999"},
                        "data": {"hostname": "rogue-sw", "model": self.fx.device_type.model}})
            obs.append({"type": "neighbor", "parent": "d0", "key": {"local_interface": "ethernet1/1/3"},
                        "data": {"remote_system": "sw2", "remote_port": "ethernet1/1/3"}})

        ingest_and_process(self.source, device_envelope(self.fx, key="r1", mutate=mutate))
        self.mtu = Deviation.objects.get(field="mtu")
        self.vlan = Deviation.objects.get(field="untagged_vlan")
        self.new_if = Deviation.objects.get(check_definition__slug="interface-undocumented")
        self.rogue = Deviation.objects.get(check_definition__slug="device-undocumented")
        self.cable = Deviation.objects.get(check_definition__slug="cable-missing")

    def allow_apply(self):
        grant(self.user, ["view", "change", "apply"], Deviation)

    def test_requires_apply_permission(self):
        with self.assertRaises(Exception):
            create_run(self.user, [self.mtu])
        self.allow_apply()
        run = create_run(self.user, [self.mtu])
        execute_run(run)
        self.assertEqual(run.status, "failed")  # no change_interface permission
        self.assertIn("permission", run.error)
        self.assertEqual(Interface.objects.get(pk=self.mtu.netbox_object_id).mtu, 1500)

    def test_apply_update_logged_to_user(self):
        self.allow_apply()
        grant(self.user, ["view", "change"], Interface)
        run = create_run(self.user, [self.mtu, self.vlan])
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        iface = Interface.objects.get(pk=self.mtu.netbox_object_id)
        self.assertEqual(iface.mtu, 9000)
        self.assertEqual(Interface.objects.get(pk=self.vlan.netbox_object_id).untagged_vlan, self.fx.vlan20)
        self.mtu.refresh_from_db()
        self.assertEqual(self.mtu.status, S.APPLIED)
        change = ObjectChange.objects.filter(changed_object_type=ContentType.objects.get_for_model(Interface),
                                             changed_object_id=iface.pk).latest("time")
        self.assertEqual(change.user, self.user)
        self.assertEqual(change.request_id, run.request_id)
        self.assertEqual(change.prechange_data["mtu"], 1500)
        self.assertEqual(change.postchange_data["mtu"], 9000)
        # The deviations' status changes are logged in the same request, by the same user, with a before state.
        for deviation in (self.mtu, self.vlan):
            logged = ObjectChange.objects.get(request_id=run.request_id, changed_object_id=deviation.pk,
                                              changed_object_type=ContentType.objects.get_for_model(Deviation))
            self.assertEqual(logged.user, self.user)
            self.assertEqual((logged.prechange_data["status"], logged.postchange_data["status"]), (S.OPEN, S.APPLIED))
        run_change = ObjectChange.objects.get(request_id=run.request_id, changed_object_id=run.pk,
                                              changed_object_type=ContentType.objects.get_for_model(RemediationRun))
        self.assertEqual(run_change.user, self.user)
        # Next snapshot agrees: Applied -> Resolved.
        ingest_and_process(self.source, device_envelope(self.fx, key="r2", mutate=lambda o: find(
            o, "interface", name="ethernet1/1/2")["data"].update(mtu=9000)))
        self.mtu.refresh_from_db()
        self.assertEqual(self.mtu.status, S.RESOLVED)

    def test_object_permission_constraints(self):
        self.allow_apply()
        grant(self.user, ["view", "change"], Interface, constraints={"name": "ethernet1/1/1"})
        run = create_run(self.user, [self.mtu])
        execute_run(run)
        self.assertEqual(run.status, "failed")
        self.assertIn("constraints", run.error)

    def test_parents_apply_first_and_same_run_creates_count_as_done(self):
        # A module install creating the same port as an "undocumented interface" fix (detected first): the module
        # is applied first (parents before children), and the interface fix then finds its port already made.
        self.allow_apply()
        grant(self.user, ["view", "add", "change"], Interface)
        module = Deviation.objects.get(pk=self.new_if.pk)
        module.pk, module.fingerprint, module.object_type = None, f"module-{uuid.uuid4().hex}", "module"
        module.save()
        self.assertGreater(module.pk, self.new_if.pk)
        run = create_run(self.user, [self.new_if, module])
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        self.assertEqual(run.results[str(module.pk)]["action"], "create")
        self.assertIn("earlier in this run", run.results[str(self.new_if.pk)]["note"])
        self.assertEqual(Interface.objects.filter(device=self.fx.sw1, name="ethernet1/1/9").count(), 1)

    def test_stale_item_is_skipped_and_the_rest_applied(self):
        self.allow_apply()
        grant(self.user, ["view", "change"], Interface)
        Interface.objects.filter(pk=self.mtu.netbox_object_id).update(mtu=1600)  # someone edited NetBox
        run = create_run(self.user, [self.vlan, self.mtu])
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        self.assertIn("1 skipped", run.error)
        self.assertEqual(Interface.objects.get(pk=self.vlan.netbox_object_id).untagged_vlan, self.fx.vlan20)
        self.assertEqual(Interface.objects.get(pk=self.mtu.netbox_object_id).mtu, 1600)  # left alone
        self.mtu.refresh_from_db()
        self.vlan.refresh_from_db()
        self.assertEqual((self.mtu.status, self.vlan.status), (S.STALE, S.APPLIED))
        self.assertTrue(run.results[str(self.mtu.pk)]["skipped"])
        # Only stale items: nothing applied, the run says why.
        Interface.objects.filter(pk=self.mtu.netbox_object_id).update(mtu=1700)
        Deviation.objects.filter(pk=self.mtu.pk).update(status=S.OPEN)
        self.mtu.refresh_from_db()
        run = create_run(self.user, [self.mtu])
        execute_run(run)
        self.assertEqual(run.status, "failed")
        self.assertIn("MTU changed in NetBox", run.error)  # the field as NetBox names it

    def test_value_already_in_netbox_closes_without_a_write(self):
        self.allow_apply()
        grant(self.user, ["view", "change"], Interface)
        Interface.objects.filter(pk=self.mtu.netbox_object_id).update(mtu=9000)  # fixed separately
        run = create_run(self.user, [self.mtu])
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        self.assertEqual(run.results[str(self.mtu.pk)]["action"], "none")
        self.mtu.refresh_from_db()
        self.assertEqual(self.mtu.status, S.APPLIED)

    def test_related_fixes_on_one_port_after_applying_one(self):
        """The reported case: mode, untagged VLAN and tagged VLANs on one port; apply only the untagged VLAN fix."""
        e3 = self.fx.iface(self.fx.sw1, "ethernet1/1/3")

        def mutate(obs):
            find(obs, "interface", name="ethernet1/1/3")["data"].update(mode="tagged", untagged_vlan=10,
                                                                        tagged_vlans=[20])

        ingest_and_process(self.source, device_envelope(self.fx, key="trunk", mutate=mutate))
        # The VLAN fixes set the missing mode, so the mode isn't a deviation of its own.
        self.assertFalse(Deviation.objects.filter(field="mode", netbox_object_id=e3.pk).exists())
        untagged = Deviation.objects.get(field="untagged_vlan", netbox_object_id=e3.pk)
        tagged = Deviation.objects.get(field="tagged_vlans", netbox_object_id=e3.pk)
        self.assertEqual(untagged.proposed_change["fields"]["mode"], "tagged")
        self.allow_apply()
        grant(self.user, ["view", "change"], Interface)
        run = create_run(self.user, [untagged])
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        e3.refresh_from_db()
        self.assertEqual(e3.mode, "tagged")
        tagged.refresh_from_db()
        self.assertEqual(tagged.status, S.OPEN)
        run = create_run(self.user, [tagged])  # still applicable, not stale
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        e3.refresh_from_db()
        self.assertEqual((e3.mode, e3.untagged_vlan, list(e3.tagged_vlans.all())),
                         ("tagged", self.fx.vlan10, [self.fx.vlan20]))

    def test_legacy_proposal_without_originals(self):
        """Deviations detected before per-field originals: a field already at its target is not a conflict."""
        self.allow_apply()
        grant(self.user, ["view", "change"], Interface)
        legacy = dict(self.vlan.proposed_change)
        legacy.pop("original", None)
        legacy["fields"] = {**legacy["fields"], "mode": "access"}
        legacy["hash_fields"] = sorted(set(legacy["hash_fields"]) | {"mode"})
        Deviation.objects.filter(pk=self.vlan.pk).update(proposed_change=legacy)
        Interface.objects.filter(pk=self.vlan.netbox_object_id).update(untagged_vlan=self.fx.vlan20)
        self.vlan.refresh_from_db()
        run = create_run(self.user, [self.vlan])
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)

    def test_dry_run_writes_nothing(self):
        self.allow_apply()
        grant(self.user, ["view", "change"], Interface)
        before = ObjectChange.objects.count()
        run = create_run(self.user, [self.mtu], dry_run=True)
        execute_run(run)
        self.assertEqual(run.status, "dry_run")
        self.assertEqual(run.results[str(self.mtu.pk)]["after"]["mtu"], 9000)
        self.assertEqual(Interface.objects.get(pk=self.mtu.netbox_object_id).mtu, 1500)
        # Only the run record's own status is logged; nothing in NetBox.
        self.assertEqual(list(ObjectChange.objects.order_by("pk")[before:].values_list(
            "changed_object_type__model", flat=True)), ["remediationrun"])
        self.mtu.refresh_from_db()
        self.assertEqual(self.mtu.status, S.OPEN)

    def test_create_with_required_inputs_and_identity(self):
        self.allow_apply()
        grant(self.user, ["view", "add"], Device)
        inputs = {str(self.rogue.pk): {"site": self.fx.site.pk, "role": self.fx.role.pk,
                                       "device_type": self.fx.device_type.pk}}
        run = create_run(self.user, [self.rogue], inputs=inputs)
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        device = Device.objects.get(serial="ZZZ999")
        self.assertEqual((device.name, device.site, device.role), ("rogue-sw", self.fx.site, self.fx.role))
        # A second apply of the same proposal is stale (the device now exists).
        self.rogue.status = S.OPEN
        self.rogue.save()
        run2 = create_run(self.user, [self.rogue], inputs=inputs)
        execute_run(run2)
        self.assertEqual(run2.status, "failed")

    def test_missing_required_input(self):
        self.allow_apply()
        grant(self.user, ["view", "add"], Device)
        run = create_run(self.user, [self.rogue], inputs={str(self.rogue.pk): {"site": self.fx.site.pk}})
        execute_run(run)
        self.assertEqual(run.status, "failed")
        self.assertIn("required", run.error)

    def test_create_interface_and_connect_cable(self):
        self.allow_apply()
        grant(self.user, ["view", "add", "change"], Interface)
        grant(self.user, ["view", "add"], Cable)
        # Both ends are plain 1000base-t ports and no module was reported: Cat6 is only a suggestion, so a run
        # without a confirmed type stops and says so.
        spec = self.cable.proposed_change["required_inputs"][0]
        self.assertEqual((spec["name"], spec.get("default"), spec["suggested"]), ("type", None, "cat6"))
        run = create_run(self.user, [self.cable])
        execute_run(run)
        self.assertEqual(run.status, "failed")
        self.assertIn("confirm or change the suggested CAT6", run.error)
        self.assertFalse(Cable.objects.exists())
        # Confirming (or changing) the type in the review form creates the cable with it.
        run = create_run(self.user, [self.new_if, self.cable], inputs={str(self.cable.pk): {"type": "cat6a"}})
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        self.assertTrue(Interface.objects.filter(device=self.fx.sw1, name="ethernet1/1/9").exists())
        local = self.fx.iface(self.fx.sw1, "ethernet1/1/3")
        local.refresh_from_db()
        self.assertIsNotNone(local.cable)
        self.assertEqual(local.cable.type, "cat6a")

    def test_cable_type_from_module_applies_automatically(self):
        """A module that identifies the cable sets the type (and DAC length) without asking."""
        from ..engine.cabling import guess_cable

        self.allow_apply()
        grant(self.user, ["view", "change"], Interface)
        grant(self.user, ["view", "add"], Cable)
        a, b = self.fx.iface(self.fx.sw1, "ethernet1/1/3"), self.fx.iface(self.fx.sw2, "ethernet1/1/3")
        self.assertTrue(guess_cable(a, b, "SFP28 25GBASE-CR-5.0M")["certain"])
        proposal = dict(self.cable.proposed_change)
        proposal["fields"] = {"type": "dac-passive", "length": 5.0, "length_unit": "m"}
        proposal["required_inputs"] = [{**proposal["required_inputs"][0], "default": "dac-passive"}]
        proposal["required_inputs"][0].pop("suggested", None)
        Deviation.objects.filter(pk=self.cable.pk).update(proposed_change=proposal)
        self.cable.refresh_from_db()
        run = create_run(self.user, [self.cable])  # bulk-style: no inputs
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        cable = Cable.objects.get()
        self.assertEqual((cable.type, float(cable.length), cable.length_unit), ("dac-passive", 5.0, "m"))

    def test_config_and_informational_cannot_apply(self):
        self.allow_apply()
        self.mtu.informational = True
        self.mtu.save()
        with self.assertRaises(ApplyError):
            create_run(self.user, [self.mtu])
        with drift_settings(bulk_apply_limit=1):
            self.mtu.informational = False
            self.mtu.save()
            with self.assertRaises(ApplyError):
                create_run(self.user, [self.mtu, self.vlan])

    def test_status_change_for_missing_device(self):
        with drift_settings(missing_grace_snapshots=1):
            ingest_and_process(self.source, device_envelope(self.fx, key="nosw2", include_sw2=False))
        missing = Deviation.objects.get(check_definition__slug="device-missing")
        self.allow_apply()
        grant(self.user, ["view", "change"], Device)
        run = create_run(self.user, [missing], inputs={str(missing.pk): {"status": "decommissioning"}})
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        self.assertEqual(Device.objects.get(pk=self.fx.sw2.pk).status, "decommissioning")

    def test_review_view_and_api(self):
        self.allow_apply()
        grant(self.user, ["view", "change"], Interface)
        response = self.client.get(reverse("plugins:netbox_drift:deviation_review") + f"?pk={self.mtu.pk}")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "9000")
        payload = {"pk": [self.mtu.pk], "_apply": "1", "dry_run": "on"}
        from .. import branching

        if branching.enabled():
            payload["target"] = "live"
        response = self.client.post(reverse("plugins:netbox_drift:deviation_review"), payload)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(RemediationRun.objects.latest("pk").status, "dry_run")
        payload.pop("dry_run")
        response = self.client.post(reverse("plugins:netbox_drift:deviation_review"), payload)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(Interface.objects.get(pk=self.mtu.netbox_object_id).mtu, 9000)
        self.assertEqual(IPAddress.objects.count(), 2)

    def test_vlan_fix_sets_mode_when_netbox_has_none(self):
        e3 = self.fx.iface(self.fx.sw1, "ethernet1/1/3")

        def mutate(obs):
            find(obs, "interface", name="ethernet1/1/3")["data"].update(mode="access", untagged_vlan=20,
                                                                        tagged_vlans=[])

        ingest_and_process(self.source, device_envelope(self.fx, key="vlan-mode", mutate=mutate))
        deviation = Deviation.objects.get(field="untagged_vlan", netbox_object_id=e3.pk)
        self.assertEqual(deviation.proposed_change["fields"], {"mode": "access", "untagged_vlan": self.fx.vlan20.pk})
        self.allow_apply()
        grant(self.user, ["view", "change"], Interface)
        run = create_run(self.user, [deviation])
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        e3.refresh_from_db()
        self.assertEqual((e3.mode, e3.untagged_vlan), ("access", self.fx.vlan20))

    def test_fixes_to_same_object_are_merged(self):
        e3 = self.fx.iface(self.fx.sw1, "ethernet1/1/3")

        def mutate(obs):
            find(obs, "interface", name="ethernet1/1/3")["data"].update(mode="access", untagged_vlan=20,
                                                                        tagged_vlans=[], mtu=9000)

        ingest_and_process(self.source, device_envelope(self.fx, key="merge", mutate=mutate))
        vlan = Deviation.objects.get(field="untagged_vlan", netbox_object_id=e3.pk)
        mtu = Deviation.objects.get(field="mtu", netbox_object_id=e3.pk)
        self.allow_apply()
        grant(self.user, ["view", "change"], Interface)
        run = create_run(self.user, [vlan, mtu])
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        e3.refresh_from_db()
        self.assertEqual((e3.mode, e3.untagged_vlan, e3.mtu), ("access", self.fx.vlan20, 9000))
        self.assertEqual(run.results[str(vlan.pk)]["merged_with"], [mtu.pk])
        # One save: one change-log entry for the interface in this run.
        self.assertEqual(ObjectChange.objects.filter(
            request_id=run.request_id, changed_object_type=ContentType.objects.get_for_model(Interface),
            changed_object_id=e3.pk).count(), 1)
        for deviation in (vlan, mtu):
            deviation.refresh_from_db()
            self.assertEqual(deviation.status, S.APPLIED)

    def test_conflicting_fixes_to_same_object_fail_cleanly(self):
        self.allow_apply()
        grant(self.user, ["view", "change"], Interface)
        other = Deviation.objects.get(pk=self.mtu.pk)
        other.pk = None
        other.field, other.key_str, other.fingerprint = "mtu2", other.key_str + "|x", "f" * 64
        other.proposed_change = {**self.mtu.proposed_change, "fields": {"mtu": 1234}}
        other.save()
        run = create_run(self.user, [self.mtu, other])
        execute_run(run)
        self.assertEqual(run.status, "failed")
        self.assertIn("Conflicts with deviation", run.results[str(other.pk)]["error"])
        self.assertEqual(Interface.objects.get(pk=self.mtu.netbox_object_id).mtu, 1500)

    def test_review_select_all_matching(self):
        from ..views.deviations import review_summary

        self.allow_apply()
        url = reverse("plugins:netbox_drift:deviation_review")
        # "Select all matching" with the list's filter in the query string: only matching deviations are taken.
        response = self.client.post(url + "?field=mtu", {"_all": "on", "pk": [self.vlan.pk]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual([d.pk for d in response.context["deviations"]], [self.mtu.pk])
        self.assertContains(response, "Applying 1 fix to 1 object on 1 device (1 × MTU)")
        # Not-applicable selections are listed with a reason.
        Deviation.objects.filter(pk=self.vlan.pk).update(informational=True)
        response = self.client.post(url, {"pk": [self.mtu.pk, self.vlan.pk]})
        self.assertContains(response, "Not included: 1 selected deviation")
        self.assertContains(response, "information only")
        self.assertEqual(review_summary([self.mtu, self.rogue]),
                         "2 fixes to 2 objects on 1 device (1 × MTU, 1 × add device)")
        # Over the bulk limit: refused with the count, nothing offered for apply.
        with drift_settings(bulk_apply_limit=1):
            response = self.client.post(url, {"_all": "on"})
        self.assertContains(response, "at most 1 can be applied at once")
        self.assertNotContains(response, 'name="_apply"')
        self.assertEqual(response.context["deviations"], [])

    def test_same_link_from_both_ends_makes_one_cable(self):
        self.allow_apply()
        grant(self.user, ["view", "change"], Interface)
        grant(self.user, ["view", "add"], Cable)
        other = Deviation.objects.get(pk=self.cable.pk)
        other.pk = None
        other.key_str, other.fingerprint = other.key_str + "|other-end", "e" * 64
        proposal = dict(self.cable.proposed_change)
        proposal["a"], proposal["b"] = proposal["b"], proposal["a"]  # reported from the far end
        other.proposed_change = proposal
        other.save()
        run = create_run(self.user, [self.cable, other], inputs={str(self.cable.pk): {"type": "cat6"}})
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        self.assertEqual(Cable.objects.count(), 1)
        self.assertEqual(run.results[str(other.pk)]["merged_with"], [self.cable.pk])
