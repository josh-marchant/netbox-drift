"""Snapshot processing: matching, every check family, missing grace, lifecycle, suppressions and multi-source."""
import datetime

from django.utils import timezone

from dcim.models import Cable, Device, Interface, Site
from extras.models import ConfigTemplate
from utilities.testing import TestCase
from virtualization.models import Cluster, ClusterType, VirtualMachine, VMInterface

from ..choices import DeviationStatusChoices as S
from ..engine.compliance import evaluate_all
from ..engine.lifecycle import refresh_suppressions
from ..models import CheckDefinition, ComplianceRule, Deviation, DriftSettings, Suppression
from .utils import Fixtures, device_envelope, drift_settings, find, ingest_and_process, make_source


def active(**filters):
    return Deviation.objects.filter(status__in=S.ACTIVE, **filters)


def by_check(slug, **filters):
    return active(check_definition__slug=slug, **filters)


@drift_settings()
class ProcessingTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        self.source = make_source()

    def run_envelope(self, key, mutate=None, source=None, **kwargs):
        return ingest_and_process(source or self.source, device_envelope(self.fx, key=key, mutate=mutate, **kwargs))

    # No false positives ---------------------------------------------------------------------------------------------
    def test_matching_snapshot_raises_nothing(self):
        snapshot = self.run_envelope("clean")
        self.assertEqual(snapshot.status, "completed")
        self.assertEqual(snapshot.counts["unmatched"], 0, snapshot.counts)
        self.assertFalse(active().exists(), list(active().values_list("name", "field", "message")))
        methods = set(snapshot.observations.filter(obs_type="device").values_list("match_method", flat=True))
        self.assertEqual(methods, {"serial"})

    # Every check family ---------------------------------------------------------------------------------------------
    def mutate_everything(self, obs):
        fx = self.fx
        find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000
        e1 = obs[1]  # sw1 ethernet1/1/1
        e1["data"]["description"] = "changed on the switch"
        e1["data"]["untagged_vlan"] = 20
        e3 = find(obs, "interface", name="ethernet1/1/3")
        e3["data"]["mac"] = "00:11:22:33:44:01"
        obs.append({"type": "interface", "ref": "new-if", "parent": "d0", "key": {"name": "ethernet1/1/9"},
                    "data": {"enabled": True, "mtu": 1500, "speed_kbps": 1000000}})
        obs.append({"type": "ip_address", "parent": "d0-ethernet1/1/2", "key": {"address": "10.10.0.50/24"}})
        obs.append({"type": "ip_address", "parent": "d0-ethernet1/1/3", "key": {"address": "172.16.5.5/24"}})
        sw2_ip = next(o for o in obs if o["type"] == "ip_address" and o["key"]["address"] == str(fx.ip2.address))
        sw2_ip["parent"] = "d1-ethernet1/1/3"
        obs.append({"type": "vlan", "parent": "d0", "key": {"vid": 30}, "data": {"name": "GUEST"}})
        obs.append({"type": "device", "ref": "rogue", "key": {"serial": "ZZZ999"},
                    "data": {"hostname": "rogue-sw", "model": fx.device_type.model}})
        obs.append({"type": "interface", "parent": "rogue", "key": {"name": "ethernet1/1/1"}, "data": {}})
        obs[0]["data"]["model"] = fx.device_type_2.model

    def test_all_check_families(self):
        fx = self.fx
        self.run_envelope("everything", mutate=self.mutate_everything)
        e1, e2, e3 = (fx.iface(fx.sw1, n) for n in ("ethernet1/1/1", "ethernet1/1/2", "ethernet1/1/3"))

        mtu = by_check("interface-fields", field="mtu").get()
        self.assertEqual(mtu.netbox_object, e2)
        self.assertEqual(mtu.proposed_change["fields"], {"mtu": 9000})
        self.assertEqual(mtu.field_diffs["mtu"]["observed"], 9000)
        self.assertEqual(mtu.site, fx.site)
        self.assertEqual(mtu.device, fx.sw1)
        # Brief wording, NetBox → network; the name is the object only (device is its own column).
        self.assertEqual(mtu.name, "ethernet1/1/2")
        self.assertEqual(mtu.message, "MTU: 1500 → 9000")
        self.assertEqual(mtu.proposed_change["summary"], f"{fx.sw1} ethernet1/1/2: MTU: 1500 → 9000")

        description = by_check("interface-fields", field="description").get()
        self.assertTrue(description.informational)  # NetBox-owned by default
        self.assertIsNone(description.proposed_change)

        vlan = by_check("interface-vlans", field="untagged_vlan").get()
        self.assertEqual(vlan.proposed_change["fields"], {"untagged_vlan": fx.vlan20.pk})

        model = by_check("device-fields", field="model").get()
        self.assertEqual(model.proposed_change["fields"], {"device_type": fx.device_type_2.pk})

        new_if = by_check("interface-undocumented", device=fx.sw1).get()
        self.assertEqual(new_if.proposed_change["fields"]["name"], "ethernet1/1/9")
        self.assertEqual(new_if.proposed_change["fields"]["type"], "1000base-t")
        self.assertTrue(new_if.message.startswith("Not in NetBox: interface ethernet1/1/9"), new_if.message)
        self.assertEqual(new_if.name, "ethernet1/1/9")

        new_ips = by_check("ip-undocumented")
        self.assertEqual(new_ips.count(), 2)
        ip50 = next(d for d in new_ips if "10.10.0.50" in d.name)
        self.assertEqual(ip50.proposed_change["fields"]["assigned_object"], {"type": "dcim.interface", "id": e2.pk})

        moved = by_check("ip-assignment").get()
        self.assertEqual(moved.netbox_object, fx.ip2)
        self.assertEqual(moved.proposed_change["fields"]["assigned_object"]["id"], fx.iface(fx.sw2,
                                                                                            "ethernet1/1/3").pk)

        no_prefix = by_check("ip-no-prefix").get()
        self.assertEqual(no_prefix.proposed_change["fields"]["prefix"], "172.16.5.0/24")

        self.assertEqual(by_check("vlan-undocumented").get().proposed_change["fields"]["vid"], 30)
        mac = by_check("mac-undocumented").get()
        self.assertEqual(mac.netbox_object, e3)
        self.assertEqual(mac.proposed_change["post"]["set_primary_mac"]["id"], e3.pk)

        rogue = by_check("device-undocumented").get()
        inputs = {i["name"]: i for i in rogue.proposed_change["required_inputs"]}
        self.assertEqual(inputs["site"]["default"], fx.site.pk)  # single-site scope
        self.assertEqual(inputs["device_type"]["default"], fx.device_type.pk)
        # Children of a device Drift creates are checked too: their fixes refer to it and depend on its fix.
        rogue_if = by_check("interface-undocumented", depends_on=rogue).get()
        self.assertEqual(rogue_if.proposed_change["fields"]["device"],
                         {"pending": {"model": "dcim.device", "filter": {"serial__iexact": "ZZZ999"},
                                      "name": "rogue-sw"}})
        self.assertFalse(active(name__startswith="rogue-sw /").exists())
        self.assertFalse(active(kind="missing").exists())
        _ = e1

    def test_idempotent_rerun_then_resolve(self):
        self.run_envelope("a", mutate=self.mutate_everything)
        first = set(active().values_list("fingerprint", flat=True))
        self.run_envelope("b", mutate=self.mutate_everything)
        self.assertEqual(set(active().values_list("fingerprint", flat=True)), first)
        self.assertTrue(all(d.occurrences == 2 for d in active()))
        self.assertEqual(Deviation.objects.count(), len(first))
        self.run_envelope("c")
        self.assertFalse(active().exists(), list(active().values_list("name", "field", "kind")))
        resolved = Deviation.objects.get(check_definition__slug="device-undocumented")
        self.assertEqual(resolved.status, S.RESOLVED)
        self.assertTrue(resolved.events.filter(event="resolved").exists())

    def test_reopen_and_flapping(self):
        def mtu(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000

        with drift_settings(flap_threshold=3, flap_window_hours=24):
            for index in range(4):
                self.run_envelope(f"bad{index}", mutate=mtu)
                self.run_envelope(f"good{index}")
            deviation = Deviation.objects.get(check_definition__slug="interface-fields", field="mtu")
        self.assertEqual(deviation.reopen_count, 3)
        self.assertTrue(deviation.flapping)
        self.assertTrue(deviation.events.filter(event="flapping").exists())

    def test_idempotency_key_reuses_snapshot(self):
        from ..ingestion.loader import create_snapshot

        first, created = create_snapshot(self.source, device_envelope(self.fx, key="same"))
        again, created_again = create_snapshot(self.source, device_envelope(self.fx, key="same"))
        self.assertTrue(created)
        self.assertFalse(created_again)
        self.assertEqual(first.pk, again.pk)

    # Missing ----------------------------------------------------------------------------------------------------------
    def test_missing_device_needs_consecutive_snapshots(self):
        with drift_settings(missing_grace_snapshots=2):
            self.run_envelope("m1", include_sw2=False)
            self.assertFalse(by_check("device-missing").exists())
            self.run_envelope("m2", include_sw2=False)
            missing = by_check("device-missing").get()
        self.assertEqual(missing.netbox_object, self.fx.sw2)
        self.assertEqual(missing.proposed_change["action"], "status")
        self.assertEqual(missing.proposed_change["choices"]["status"], ["offline", "decommissioning"])
        self.run_envelope("m3")
        missing.refresh_from_db()
        self.assertEqual(missing.status, S.RESOLVED)

    def test_missing_requires_authoritative_complete_scope(self):
        self.run_envelope("inc", include_sw2=False, complete=False)
        self.assertFalse(by_check("device-missing").exists())
        other = make_source("not-authoritative", authoritative=False)
        self.run_envelope("na", include_sw2=False, source=other)
        self.assertFalse(by_check("device-missing").exists())
        Device.objects.filter(pk=self.fx.sw2.pk).update(status="offline")
        self.run_envelope("off", include_sw2=False)
        self.assertFalse(by_check("device-missing").exists())

    def test_missing_interface(self):
        def drop(obs):
            obs.remove(find(obs, "interface", name="ethernet1/1/3"))

        self.run_envelope("drop", mutate=drop)
        missing = by_check("interface-missing")
        self.assertEqual({d.netbox_object for d in missing}, {self.fx.iface(self.fx.sw1, "ethernet1/1/3")})
        self.assertEqual(missing.get().proposed_change["fields"], {"enabled": False})

    def test_documented_vlt_vlan_is_not_missing(self):
        """OS10's VLAN 4094 interface isn't compared, but it is there: the fix would have disabled it in NetBox."""
        from ..collectors.parsers import dell

        Interface.objects.create(device=self.fx.sw1, name="vlan4094", type="virtual")
        data = dell.parse_os10({"interfaces": "Vlan 4094 is up, line protocol is up\nMTU 9216 bytes\n"})

        def vlt(obs):
            name, info = next(iter(data["interfaces"].items()), (None, None))
            if name:
                device = find(obs, "device", serial=self.fx.sw1.serial)
                obs.append({"type": "interface", "parent": device["ref"], "key": {"name": name}, "data": info})

        self.run_envelope("vlt", mutate=vlt)
        self.assertFalse(by_check("interface-missing").exists())
        self.assertFalse(by_check("interface-undocumented").exists())

    # Identity -------------------------------------------------------------------------------------------------------
    def test_ambiguous_identity(self):
        Device.objects.create(name="sw1-clone", site=self.fx.site, device_type=self.fx.device_type,
                              role=self.fx.role, serial=self.fx.sw1.serial)
        self.run_envelope("amb")
        ambiguous = active(field="ambiguous_identity").get()
        self.assertEqual(ambiguous.kind, "compliance")
        self.assertIn("serial", ambiguous.message)

    def test_duplicate_ip_hosts_with_different_masks(self):
        from ipam.models import IPAddress

        # Live data pattern: the same host recorded twice with different masks on one interface.
        IPAddress.objects.create(address="10.10.0.1/16", status="active",
                                 assigned_object=self.fx.iface(self.fx.sw1, "vlan10"))

        def both(obs):
            obs.append({"type": "ip_address", "parent": "d0-vlan10", "key": {"address": "10.10.0.1/16"}})

        snapshot = self.run_envelope("dup-ip", mutate=both)
        self.assertFalse(active(field="ambiguous_identity").exists())
        matched = set(snapshot.observations.filter(obs_type="ip_address").values_list("matched_id", flat=True))
        self.assertEqual(len(matched), 3)  # sw1 /24, sw1 /16 and sw2, each matched to its own object

    def test_hostname_and_management_ip_matching(self):
        def rekey(obs):
            obs[0]["key"] = {"hostname": "SW1.corp.example.com"}
            obs[0]["data"].pop("hostname")
            dev2 = next(o for o in obs if o["type"] == "device" and o["ref"] == "d1")
            dev2["key"] = {"management_ip": "10.10.0.1"}  # sw1's primary IP, but that is sw1 -> conflict check
            dev2["key"] = {"serial": self.fx.sw2.serial}

        snapshot = self.run_envelope("rekey", mutate=rekey)
        methods = dict(snapshot.observations.filter(obs_type="device").values_list("ref", "match_method"))
        self.assertEqual(methods["d0"], "hostname")

        def by_ip(obs):
            obs[0]["key"] = {"management_ip": "10.10.0.1"}

        snapshot = ingest_and_process(make_source("ip-source"), device_envelope(self.fx, key="ip", mutate=by_ip))
        self.assertEqual(snapshot.observations.get(ref="d0").match_method, "management_ip")

    def test_a_different_serial_is_never_matched_by_weaker_identity(self):
        """
        Live: a Meraki AP reported a management IP NetBox had on a switch, and was matched to the switch. A device
        whose NetBox serial differs from the reported one is a different box, whatever its IP, name or MAC.
        """
        fx = self.fx

        def ap(obs):
            obs.append({"type": "device", "ref": "ap", "key": {"serial": "AP-NEW-1"},
                        "data": {"hostname": fx.sw1.name, "management_ip": "10.10.0.1", "model": "MR44"}})

        snapshot = self.run_envelope("ap1", mutate=ap)
        new = snapshot.observations.get(ref="ap")
        self.assertIsNone(new.matched_id, new.match_method)
        self.assertEqual(snapshot.observations.get(ref="d0").matched_id, fx.sw1.pk)

        # A wrong match recorded by an earlier version isn't carried forward as "previous".
        new.matched_id, new.match_method = fx.sw1.pk, "management_ip"
        new.save()
        snapshot = self.run_envelope("ap2", mutate=ap)
        self.assertIsNone(snapshot.observations.get(ref="ap").matched_id)

    # Lifecycle controls -----------------------------------------------------------------------------------------
    def test_suppression_and_expiry(self):
        def mtu(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000

        suppression = Suppression.objects.create(name="lab", reason="known", site=self.fx.site,
                                                 check_definition=CheckDefinition.objects.get(slug="interface-fields"))
        self.run_envelope("s1", mutate=mtu)
        deviation = Deviation.objects.get(field="mtu")
        self.assertEqual(deviation.status, S.SUPPRESSED)
        self.assertEqual(deviation.suppression, suppression)
        suppression.expires_at = timezone.now() - datetime.timedelta(minutes=1)
        suppression.save()
        refresh_suppressions()
        deviation.refresh_from_db()
        self.assertEqual(deviation.status, S.OPEN)
        self.assertTrue(deviation.events.filter(event="unsuppressed").exists())

    def test_suppression_changes_apply_on_commit(self):
        """Adding, turning off or deleting a suppression applies when it commits, not at the next refresh job."""
        from contextlib import contextmanager

        from django.db import connection

        @contextmanager
        def commit():
            # TestCase never commits: run the callbacks, then drop them as a real commit would.
            with self.captureOnCommitCallbacks(execute=True) as callbacks:
                yield callbacks
            connection.run_on_commit.clear()

        def mtu(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000

        self.run_envelope("s1", mutate=mtu)
        deviation = Deviation.objects.get(field="mtu")
        with commit() as callbacks:
            suppression = Suppression.objects.create(name="lab", reason="known", field="mtu")
            suppression.save()
        self.assertEqual(len(callbacks), 1)  # one refresh however many saves
        deviation.refresh_from_db()
        self.assertEqual((deviation.status, deviation.suppression), (S.SUPPRESSED, suppression))

        with commit():
            suppression.enabled = False
            suppression.save()
        deviation.refresh_from_db()
        self.assertEqual(deviation.status, S.OPEN)

        with commit():
            suppression.enabled = True
            suppression.save()
        deviation.refresh_from_db()
        self.assertEqual(deviation.status, S.SUPPRESSED)
        with commit():
            suppression.delete()
        deviation.refresh_from_db()
        self.assertEqual((deviation.status, deviation.suppression), (S.OPEN, None))

    def test_dismiss_is_instance_only(self):
        from ..views.deviations import apply_action

        def mtu(value):
            def inner(obs):
                find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = value
            return inner

        self.run_envelope("d1", mutate=mtu(9000))
        deviation = Deviation.objects.get(field="mtu")
        apply_action(deviation, "dismiss", None, "lab switch")
        self.run_envelope("d2", mutate=mtu(9000))
        deviation.refresh_from_db()
        self.assertEqual(deviation.status, S.DISMISSED)
        self.run_envelope("d3", mutate=mtu(9100))
        deviation.refresh_from_db()
        self.assertEqual(deviation.status, S.OPEN)

    def test_disabled_check_and_scope_filter(self):
        def mtu(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000

        check = CheckDefinition.objects.get(slug="interface-fields")
        check.scope_filter = {"site": [self.fx.site_b.slug]}
        check.save()
        self.run_envelope("scoped", mutate=mtu)
        self.assertFalse(Deviation.objects.filter(field="mtu").exists())
        check.scope_filter = {}
        check.fields = [dict(f, enabled=False) if f["field"] == "mtu" else f for f in check.fields]
        check.save()
        self.run_envelope("field-off", mutate=mtu)
        self.assertFalse(Deviation.objects.filter(field="mtu").exists())

    def test_old_resolved_deviations_are_pruned(self):
        from ..engine.lifecycle import prune_resolved

        def mtu(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000
            find(obs, "interface", name="ethernet1/1/3")["data"]["mtu"] = 9100

        self.run_envelope("prune", mutate=mtu)
        deviations = list(Deviation.objects.filter(field="mtu").order_by("pk"))
        self.assertGreaterEqual(len(deviations), 2)
        now = timezone.now()
        old, recent = now - datetime.timedelta(days=100), now - datetime.timedelta(days=10)
        Deviation.objects.filter(pk=deviations[0].pk).update(status=S.RESOLVED, resolved_at=old)
        Deviation.objects.filter(pk=deviations[1].pk).update(status=S.RESOLVED, resolved_at=recent)
        dismissed = Deviation.objects.create(kind="mismatch", status=S.DISMISSED, name="x", key_str="x",
                                             fingerprint="f" * 64, status_changed=old, resolved_at=old)
        self.assertEqual(prune_resolved(now), 1)  # default 90 days; dismissed and recent kept
        self.assertFalse(Deviation.objects.filter(pk=deviations[0].pk).exists())
        self.assertTrue(Deviation.objects.filter(pk__in=[deviations[1].pk, dismissed.pk]).count() == 2)
        with drift_settings(deviation_retention_days=5):
            self.assertEqual(prune_resolved(now), 1)

    def test_mode_included_in_vlan_fix(self):
        e3 = self.fx.iface(self.fx.sw1, "ethernet1/1/3")  # no 802.1Q mode in NetBox

        def trunk_without_vlans(obs):
            find(obs, "interface", name="ethernet1/1/3")["data"].update(mode="tagged", untagged_vlan=None,
                                                                        tagged_vlans=[])

        # Only the mode differs: it stays a deviation of its own.
        self.run_envelope("mode-only", mutate=trunk_without_vlans)
        self.assertEqual(set(active(netbox_object_id=e3.pk).values_list("field", flat=True)), {"mode"})

        def access_vlan(obs):
            find(obs, "interface", name="ethernet1/1/3")["data"].update(mode="access", untagged_vlan=20,
                                                                        tagged_vlans=[])

        # With the VLAN comparison off, the mode deviation is all there is.
        check = CheckDefinition.objects.get(slug="interface-vlans")
        check.enabled = False
        check.save()
        self.run_envelope("mode-alone", mutate=access_vlan)
        mode = active(netbox_object_id=e3.pk, field="mode").get()
        # Back on: the VLAN fix sets the mode, so the mode deviation closes as included in it.
        check.enabled = True
        check.save()
        self.run_envelope("mode-folded", mutate=access_vlan)
        self.assertEqual(set(active(netbox_object_id=e3.pk).values_list("field", flat=True)), {"untagged_vlan"})
        mode.refresh_from_db()
        self.assertEqual(mode.status, S.RESOLVED)
        self.assertIn("Included in the Untagged VLAN fix", mode.events.latest("created").note)

    def test_ip_missing_honours_scope(self):
        from ipam.models import IPAddress

        # NetBox documents a second IP on sw1 vlan10; the network only reports 10.10.0.1 there.
        extra = IPAddress.objects.create(address="10.10.0.9/24", status="active",
                                         assigned_object=self.fx.iface(self.fx.sw1, "vlan10"))
        check = CheckDefinition.objects.get(slug="ip-missing")
        check.scope_filter = {"site_id": [self.fx.site_b.pk]}
        check.save()
        self.run_envelope("ip-missing-scoped")
        self.assertFalse(by_check("ip-missing").exists())
        check.scope_filter = {}
        check.save()
        self.run_envelope("ip-missing-all")
        self.assertEqual({d.netbox_object for d in by_check("ip-missing")}, {extra})

    def test_ip_no_prefix_honours_scope(self):
        check = CheckDefinition.objects.get(slug="ip-no-prefix")
        check.scope_filter = {"site_id": [self.fx.site_b.pk]}
        check.save()
        self.run_envelope("scoped-ip", mutate=self.mutate_everything)
        self.assertFalse(by_check("ip-no-prefix").exists())
        self.assertTrue(by_check("ip-undocumented").exists())

    def test_config_ignore_lines_add_to_builtin_list(self):
        fx = self.fx
        template = ConfigTemplate.objects.create(name="sw-ignore", template_code="hostname {{ device.name }}\n!\n")
        Device.objects.filter(pk=fx.sw1.pk).update(config_template=template)
        check = CheckDefinition.objects.get(slug="config-compliance")
        check.parameters = {"ignore_regex": [r"^snmp-server engineID"]}
        check.save()
        self.assertIn(r"^!", check.ignore_patterns())

        def config(obs):
            obs.append({"type": "config", "parent": "d0", "key": {"kind": "running"},
                        "data": {"text": f"hostname {fx.sw1.name}\n!\nsnmp-server engineID 8000\n",
                                 "format": "dell_os10"}})

        self.run_envelope("cfg-ignore", mutate=config,
                          object_types=["device", "interface", "ip_address", "vlan", "config"])
        self.assertFalse(by_check("config-compliance").exists())

    def test_device_without_a_contact(self):
        from tenancy.models import Contact, ContactAssignment, ContactRole

        rule = ComplianceRule.objects.get(rule="no_contact")
        self.assertTrue(rule.enabled)
        contact = Contact.objects.create(name="Network team")
        role = ContactRole.objects.create(name="Owner", slug="owner")
        ContactAssignment.objects.create(object=self.fx.sw1, contact=contact, role=role)
        # A contact on the site doesn't count for its devices, even when the two share a primary key.
        ContactAssignment.objects.create(object=self.fx.site, contact=contact, role=role)
        ContactAssignment.objects.create(object=Site.objects.create(pk=self.fx.sw2.pk + 5000, name="S2", slug="s2"),
                                         contact=contact, role=role)
        same_pk = Device.objects.create(pk=self.fx.sw2.pk + 5000, name="sw8", site=self.fx.site, role=self.fx.role,
                                        device_type=self.fx.device_type)

        evaluate_all([rule.pk])
        found = active(compliance_rule=rule)
        self.assertEqual(set(found.values_list("netbox_object_id", flat=True)),
                         set(Device.objects.exclude(pk=self.fx.sw1.pk).values_list("pk", flat=True)))
        violation = found.get(netbox_object_id=self.fx.sw2.pk)
        self.assertEqual(violation.message, f"{self.fx.sw2} has no contact assigned.")
        self.assertEqual(violation.message_parts["headline"], "No contact assigned.")

        # Assigning one, whatever its role, clears it.
        ContactAssignment.objects.create(object=self.fx.sw2, contact=contact, role=role)
        evaluate_all([rule.pk])
        violation.refresh_from_db()
        self.assertEqual(violation.status, S.RESOLVED)
        self.assertTrue(active(compliance_rule=rule, netbox_object_id=same_pk.pk).exists())

        # Turned off, it closes what it raised, and an upgrade doesn't turn it back on.
        from ..engine.catalogue import sync_builtin_checks

        ComplianceRule.objects.filter(pk=rule.pk).update(enabled=False)
        sync_builtin_checks()
        evaluate_all()
        self.assertFalse(active(compliance_rule=rule).exists())

    def test_sync_refreshes_wording_and_keeps_choices(self):
        from ..engine.catalogue import sync_builtin_checks

        CheckDefinition.objects.filter(slug="interface-fields").update(name="Interface fields", enabled=False,
                                                                       default_severity="high")
        CheckDefinition.objects.filter(slug="config-compliance").update(
            parameters={"ignore_regex": [r"^!", r"^ntp clock-period", r"^mine"]})
        sync_builtin_checks()
        check = CheckDefinition.objects.get(slug="interface-fields")
        self.assertEqual((check.name, check.enabled, check.default_severity),
                         ("Interface settings differ", False, "high"))
        config = CheckDefinition.objects.get(slug="config-compliance")
        self.assertEqual(config.parameters["ignore_regex"], [r"^mine"])
        with self.assertRaises(Exception):
            check.delete()  # built-ins can't be deleted
        self.assertTrue(CheckDefinition.objects.filter(slug="interface-fields").exists())

    def test_owned_fields_can_be_hidden(self):
        settings = DriftSettings.load()
        settings.show_owned_as_info = False
        settings.save()

        def desc(obs):
            obs[1]["data"]["description"] = "different"

        self.run_envelope("owned", mutate=desc)
        self.assertFalse(Deviation.objects.filter(field="description").exists())

    def test_multi_source_priority(self):
        low = self.source
        high = make_source("high", priority=500)

        def mtu(value):
            def inner(obs):
                find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = value
            return inner

        ingest_and_process(high, device_envelope(self.fx, key="h1", mutate=mtu(9100)))
        ingest_and_process(low, device_envelope(self.fx, key="l1", mutate=mtu(9000)))
        deviation = Deviation.objects.get(field="mtu")
        self.assertEqual(deviation.field_diffs["mtu"]["observed"], 9100)  # higher priority wins
        self.assertEqual(deviation.conflicts, {"high": 9100, "Test feed": 9000})
        # The higher-priority source now agrees with NetBox: the lower one's disagreement no longer raises it.
        ingest_and_process(high, device_envelope(self.fx, key="h2"))
        ingest_and_process(low, device_envelope(self.fx, key="l2", mutate=mtu(9000)))
        deviation.refresh_from_db()
        self.assertEqual(deviation.status, S.RESOLVED)

    # Other families -------------------------------------------------------------------------------------------------
    def test_cabling(self):
        fx = self.fx

        def neighbor(obs):
            obs.append({"type": "neighbor", "parent": "d0", "key": {"local_interface": "ethernet1/1/3"},
                        "data": {"protocol": "lldp", "remote_system": "sw2.example.com",
                                 "remote_port": "Eth 1/1/3"}})

        self.run_envelope("cab1", mutate=neighbor)
        cable = by_check("cable-missing").get()
        self.assertEqual(cable.proposed_change["action"], "connect")
        type_input = cable.proposed_change["required_inputs"][0]
        self.assertEqual(type_input["name"], "type")
        self.assertIn(type_input.get("default") or type_input.get("suggested"), ("cat6", None))
        self.assertEqual(cable.proposed_change["b"]["pk"], fx.iface(fx.sw2, "ethernet1/1/3").pk)
        Cable.objects.create(a_terminations=[fx.iface(fx.sw1, "ethernet1/1/3")],
                             b_terminations=[fx.iface(fx.sw2, "ethernet1/1/2")])
        self.run_envelope("cab2", mutate=neighbor)
        cable.refresh_from_db()
        self.assertEqual(cable.status, S.RESOLVED)
        mismatch = by_check("cable-mismatch").get()
        self.assertIsNone(mismatch.proposed_change)  # never deletes or rewires automatically

    def test_loop_seen_from_both_ends_is_one_deviation(self):
        fx = self.fx

        def loop(obs):
            for local, remote in (("ethernet1/1/1", "ethernet1/1/2"), ("ethernet1/1/2", "ethernet1/1/1")):
                obs.append({"type": "neighbor", "parent": "d0", "key": {"local_interface": local},
                            "data": {"protocol": "lldp", "remote_system": fx.sw1.name, "remote_port": remote}})

        self.run_envelope("loop", mutate=loop)
        loops = by_check("cable-missing")
        self.assertEqual(loops.count(), 1, [d.message for d in loops])
        deviation = loops.get()
        self.assertEqual(deviation.netbox_object, fx.iface(fx.sw1, "ethernet1/1/1"))
        self.assertIn("ethernet1/1/1 ↔ ethernet1/1/2", deviation.message)
        self.assertIsNone(deviation.proposed_change)

    def test_neighbour_resolution(self):
        from dcim.models import VirtualChassis

        fx = self.fx
        ap = Device.objects.create(name="ap-01", site=fx.site, device_type=fx.device_type_2, role=fx.role)
        Interface.objects.create(device=ap, name="Management", type="virtual", mgmt_only=True)
        ap_main = Interface.objects.create(device=ap, name="main", type="2.5gbase-t")
        Interface.objects.create(device=ap, name="wlan0", type="ieee802.11ax")
        chassis = VirtualChassis.objects.create(name="stack-a")
        members = []
        for position in (1, 2):
            member = Device.objects.create(name=f"stack-a_{position}", site=fx.site, device_type=fx.device_type,
                                           role=fx.role, virtual_chassis=chassis, vc_position=position)
            members.append(member)
        stack_port = Interface.objects.create(device=members[1], name="GigabitEthernet2/0/5", type="1000base-t")
        e1, e2, e3 = (fx.iface(fx.sw1, n) for n in ("ethernet1/1/1", "ethernet1/1/2", "ethernet1/1/3"))
        sw2_e3 = fx.iface(fx.sw2, "ethernet1/1/3")

        def mutate(obs):
            def nbr(parent, local, **data):
                obs.append({"type": "neighbor", "parent": parent, "key": {"local_interface": local},
                            "data": {"protocol": "lldp", **data}})

            # The same link seen from both ends: one deviation, one cable.
            nbr("d0", "ethernet1/1/3", remote_system="sw2", remote_port="ethernet1/1/3")
            nbr("d1", "ethernet1/1/3", remote_system="sw1", remote_port="ethernet1/1/3")
            # AP reports port '0' and a management IP that NetBox has on sw2: the name wins, the only wired port is used.
            nbr("d0", "ethernet1/1/2", remote_system="ap-01", remote_port="0", remote_mgmt_ip="10.10.0.2")
            # A stack advertises its virtual chassis name; the unit number picks the member.
            nbr("d0", "ethernet1/1/1", remote_system="stack-a", remote_port="Gi2/0/5")
            # Loop back to the same device, unknown name, MAC only, and a port that does not exist.
            nbr("d1", "ethernet1/1/1", remote_system="sw2", remote_port="ethernet1/1/2")
            nbr("d1", "ethernet1/1/2", remote_system="nowhere-sw", remote_port="1", remote_mgmt_ip="10.10.0.1")
            nbr("d1", "vlan10", remote_system="", remote_port="aa:bb:cc:00:11:22",
                remote_chassis_id="aa:bb:cc:00:11:22")

        self.run_envelope("nbr", mutate=mutate)
        cables = by_check("cable-missing")

        def one(**kw):
            return cables.get(**kw)

        link = [d for d in cables if d.proposed_change and {d.proposed_change["a"]["pk"],
                                                           d.proposed_change["b"]["pk"]} == {e3.pk, sw2_e3.pk}]
        self.assertEqual(len(link), 1, [d.message for d in cables])
        self.assertTrue(link[0].key_str.startswith("cable|"))
        self.assertEqual(one(netbox_object_id=e2.pk).proposed_change["b"]["pk"], ap_main.pk)
        self.assertIn("ap-01 main", one(netbox_object_id=e2.pk).message)
        self.assertEqual(one(netbox_object_id=e1.pk).proposed_change["b"]["pk"], stack_port.pk)
        loop = one(netbox_object_id=fx.iface(fx.sw2, "ethernet1/1/1").pk)
        self.assertIsNone(loop.proposed_change)
        self.assertEqual(loop.message, f"Loop on {fx.sw2}; LLDP links: ethernet1/1/1 ↔ ethernet1/1/2")
        self.assertTrue(loop.key_str.startswith("loop|"))
        unknown = one(netbox_object_id=fx.iface(fx.sw2, "ethernet1/1/2").pk)
        self.assertIsNone(unknown.proposed_change)  # the advertised name wins over sw1's management IP
        self.assertIn("LLDP sees: nowhere-sw", unknown.message)
        self.assertIn(" · no fix: there's no nowhere-sw in NetBox: add it first", unknown.message)
        self.assertEqual(unknown.message_parts["headline"], "No cable in NetBox")
        mac_only = one(netbox_object_id=fx.iface(fx.sw2, "vlan10").pk).message
        self.assertIn("LLDP sees: only a MAC address (", mac_only)
        self.assertIn("no fix: it matches nothing in NetBox", mac_only)

        # A port that does not exist on a known device.
        def bad_port(obs):
            obs.append({"type": "neighbor", "parent": "d0", "key": {"local_interface": "ethernet1/1/3"},
                        "data": {"protocol": "lldp", "remote_system": "sw2", "remote_port": "ethernet9/9/9"}})

        self.run_envelope("nbr2", mutate=bad_port)
        self.assertIn(f"LLDP sees: {fx.sw2} ethernet9/9/9 · no fix: there's no port called "
                      f"ethernet9/9/9 on {fx.sw2} in NetBox",
                      by_check("cable-missing").get(netbox_object_id=e3.pk, status__in=S.ACTIVE).message)

    def test_config_compliance(self):
        fx = self.fx
        template = ConfigTemplate.objects.create(name="sw", template_code="hostname {{ device.name }}\n!\nntp server 1.1.1.1\n")
        Device.objects.filter(pk=fx.sw1.pk).update(config_template=template)

        def config(text):
            def inner(obs):
                obs.append({"type": "config", "parent": "d0", "key": {"kind": "running"},
                            "data": {"text": text, "format": "dell_os10"}})
            return inner

        self.run_envelope("cfg1", mutate=config(f"hostname {fx.sw1.name}\n!\nntp server 1.1.1.1\n"),
                          object_types=["device", "interface", "ip_address", "vlan", "config"])
        self.assertFalse(by_check("config-compliance").exists())
        self.run_envelope("cfg2", mutate=config(f"hostname {fx.sw1.name}\n!\nntp server 9.9.9.9\n"),
                          object_types=["device", "interface", "ip_address", "vlan", "config"])
        deviation = by_check("config-compliance").get()
        self.assertEqual(deviation.kind, "config")
        self.assertFalse(deviation.can_apply)  # config deviations are never applied to NetBox

    def test_virtualisation(self):
        cluster_type = ClusterType.objects.create(name="VMware vSphere", slug="vmware-vsphere")
        cluster = Cluster.objects.create(name="dc1", type=cluster_type)
        vm = VirtualMachine.objects.create(name="app-01", cluster=cluster, vcpus=2, memory=4096, status="active")
        nic = VMInterface.objects.create(virtual_machine=vm, name="Network adapter 1")
        # Live naming convention: matched by MAC when the names differ.
        from dcim.models import MACAddress

        named = VMInterface.objects.create(virtual_machine=vm, name="vNIC 2 (Production_Network)")
        mac2 = MACAddress.objects.create(mac_address="00:50:56:aa:bb:02", assigned_object=named)
        VMInterface.objects.filter(pk=named.pk).update(primary_mac_address=mac2)
        envelope = {
            "schema_version": "1.0", "idempotency_key": "vc1", "collected_at": "2026-11-23T02:00:00Z",
            "scope": {"clusters": ["dc1"], "object_types": ["cluster", "virtual_machine", "vm_interface"],
                      "complete": True},
            "observations": [
                {"type": "cluster", "ref": "c", "key": {"name": "dc1"}, "data": {"cluster_type": "VMware vSphere"}},
                {"type": "virtual_machine", "ref": "v1", "parent": "c", "key": {"instance_uuid": "uuid-1"},
                 "data": {"name": "app-01", "vcpus": 4, "memory_mb": 4096, "power_state": "poweredOff",
                          "cluster": "dc1"}},
                {"type": "vm_interface", "parent": "v1", "key": {"name": "Network adapter 1"},
                 "data": {"mac": "00:50:56:aa:bb:cc", "enabled": True}},
                {"type": "vm_interface", "parent": "v1", "key": {"name": "Network adapter 2"},
                 "data": {"mac": "00:50:56:aa:bb:02", "enabled": True}},
                {"type": "virtual_machine", "ref": "v2", "parent": "c", "key": {"instance_uuid": "uuid-2"},
                 "data": {"name": "new-vm", "vcpus": 1, "memory_mb": 2048, "disk_gb": 40, "power_state": "poweredOn"}},
            ],
        }
        ingest_and_process(self.source, envelope)
        vcpus = by_check("vm-fields", field="vcpus").get()
        self.assertEqual(vcpus.proposed_change["fields"], {"vcpus": 4})
        power = by_check("vm-fields", field="power_state").get()
        self.assertEqual(power.proposed_change["fields"], {"status": "offline"})  # status exception applies
        self.assertFalse(power.informational)
        mac = by_check("vminterface-fields", field="mac").get()
        self.assertEqual(mac.netbox_object, nic)
        self.assertEqual(mac.proposed_change["action"], "create")
        self.assertFalse(by_check("vminterface-undocumented").exists())  # adapter 2 matched by MAC
        new_vm = by_check("vm-undocumented").get()
        self.assertEqual(new_vm.proposed_change["fields"]["disk"], 40000)
        self.assertNotIn("custom_fields", new_vm.proposed_change["fields"])  # Drift's own table, after creation
        self.assertEqual(new_vm.proposed_change["post"]["identity"], {"source": self.source.pk,
                                                                      "external_id": "uuid-2"})
        inputs = {i["name"]: i for i in new_vm.proposed_change["required_inputs"]}
        self.assertEqual(inputs["cluster"]["default"], cluster.pk)

    def test_compliance_rules(self):
        rule = ComplianceRule.objects.get(rule="device_no_primary_ip")
        # A patch panel has no interfaces, so it can never have a primary IP: not a violation.
        panel = Device.objects.create(name="sw9", site=self.fx.site, device_type=self.fx.device_type_2,
                                      role=self.fx.role, status="active")
        evaluate_all([rule.pk])
        violation = active(compliance_rule=rule, netbox_object_id=self.fx.sw2.pk).get()
        self.assertEqual(violation.kind, "compliance")
        # The page drops the object's name (it has its own column); the plain message keeps it.
        self.assertEqual(violation.message, f"{self.fx.sw2} is active but has no primary IP.")
        self.assertEqual(violation.message_parts, {"headline": "Active but has no primary IP.", "lines": []})
        self.assertFalse(active(compliance_rule=rule, netbox_object_id=self.fx.sw1.pk).exists())
        self.assertFalse(active(compliance_rule=rule, netbox_object_id=panel.pk).exists())
        Device.objects.filter(pk=self.fx.sw2.pk).update(primary_ip4=self.fx.ip2)
        evaluate_all([rule.pk])
        violation.refresh_from_db()
        self.assertEqual(violation.status, S.RESOLVED)

        regex = ComplianceRule.objects.get(rule="name_regex")
        regex.enabled, regex.parameters = True, {"regex": r"^sw\d$"}
        regex.save()
        Device.objects.create(name="BadName", site=self.fx.site, device_type=self.fx.device_type, role=self.fx.role)
        evaluate_all([regex.pk])
        self.assertEqual(list(active(compliance_rule=regex).values_list("name", flat=True)), ["BadName"])

        # A template written by hand is shown as written.
        regex.message_template = "{object}: rename it, please"
        regex.save()
        evaluate_all([regex.pk])
        self.assertEqual(active(compliance_rule=regex).get().message_parts["headline"], "BadName: rename it, please")

        # The utilisation figure is bold, with the threshold beside it.
        from ipam.models import IPAddress, Prefix

        from ..engine.compliance import evaluate_rule

        usage = ComplianceRule.objects.get(rule="prefix_utilisation")
        Prefix.objects.create(prefix="10.98.0.0/29")
        for ip in range(1, 7):
            IPAddress.objects.create(address=f"10.98.0.{ip}/29")
        hit = next(d for d in evaluate_rule(usage) if d.name == "10.98.0.0/29")
        self.assertEqual(hit.parts["headline"], "100% utilised (threshold 90%).")
        self.assertEqual(hit.parts["emphasis"], "100%")

    def test_suppressing_a_compliance_rule_leaves_other_rules(self):
        """Suppress → 'everything from this rule' names the rule; it used to save kind=compliance alone."""
        from ..views.deviations import create_suppression

        primary = ComplianceRule.objects.get(rule="device_no_primary_ip")
        regex = ComplianceRule.objects.get(rule="name_regex")
        regex.enabled, regex.parameters = True, {"regex": r"^sw\d$"}
        regex.save()
        Device.objects.create(name="BadName", site=self.fx.site, device_type=self.fx.device_type, role=self.fx.role)
        evaluate_all([primary.pk, regex.pk])
        no_ip = active(compliance_rule=primary, netbox_object_id=self.fx.sw2.pk).get()
        bad_name = active(compliance_rule=regex).get()

        for match in ("check", "check_site", "problem"):
            suppression = create_suppression(no_ip, None, name=match, match=match, reason="known")
            self.assertEqual((suppression.compliance_rule, suppression.check_definition, suppression.field),
                             (primary, None, ""))
            no_ip.refresh_from_db()
            bad_name.refresh_from_db()
            self.assertEqual(no_ip.status, S.SUPPRESSED)
            self.assertNotEqual(bad_name.status, S.SUPPRESSED, match)
            suppression.delete()
            refresh_suppressions()
            no_ip.refresh_from_db()

    # Real-equipment false positives (found on the first live Dell run) -------------------------------------------
    def test_live_run_false_positive_guards(self):
        from dcim.models import DeviceType

        fx = self.fx
        DeviceType.objects.filter(pk=fx.device_type.pk).update(model=f"PowerSwitch {fx.device_type.model}")

        def mutate(obs):
            e2 = find(obs, "interface", name="ethernet1/1/2")
            e2["data"].update(mode="access", untagged_vlan=1, tagged_vlans=[], speed_kbps=1000000)  # defaults
            e3 = find(obs, "interface", name="ethernet1/1/3")
            e3["data"].update(mode="access", untagged_vlan=20, tagged_vlans=[])  # a real assignment
            obs.append({"type": "neighbor", "parent": "d1", "key": {"local_interface": "ethernet1/1/2"},
                        "data": {"remote_system": "server-not-in-netbox", "remote_port": "aa:bb:cc:dd:ee:ff"}})

        from dcim.models import Cable

        Cable.objects.create(a_terminations=[fx.iface(fx.sw2, "ethernet1/1/2")],
                             b_terminations=[fx.iface(fx.sw1, "ethernet1/1/1")])
        self.run_envelope("guards", mutate=mutate)
        e2, e3 = fx.iface(fx.sw1, "ethernet1/1/2"), fx.iface(fx.sw1, "ethernet1/1/3")
        self.assertFalse(active(netbox_object_id=e2.pk).exists())  # default switchport, undocumented speed
        # The VLAN fix sets the missing 802.1Q mode too, so there's no separate mode deviation.
        self.assertEqual(set(active(netbox_object_id=e3.pk).values_list("field", flat=True)), {"untagged_vlan"})
        vlan = active(netbox_object_id=e3.pk).get()
        self.assertEqual(vlan.proposed_change["fields"]["mode"], "access")
        # The mode is its own line, not tacked onto the VLAN value.
        self.assertIn("; 802.1Q mode: not set → access", vlan.message)
        self.assertEqual([ln["label"] for ln in vlan.message_parts["lines"]], ["Untagged VLAN", "802.1Q mode"])
        self.assertFalse(by_check("device-fields", field="model").exists())  # "PowerSwitch" prefix
        self.assertFalse(by_check("cable-mismatch").exists())  # unidentifiable neighbour: no opinion

    def test_deviations_audit_false_positive_guards(self):
        """False positives found auditing the dev copy's open deviations (2026-11-27)."""
        from dcim.models import Cable, MACAddress, VirtualChassis
        from ipam.models import IPAddress, Prefix

        fx = self.fx
        e1, e2, e3 = (fx.iface(fx.sw1, n) for n in ("ethernet1/1/1", "ethernet1/1/2", "ethernet1/1/3"))
        # A stack whose member 2 kept the device type's unit-1 port names (the switch calls them ethernet2/1/x).
        stack = VirtualChassis.objects.create(name="stk")
        Device.objects.create(name="stk-1", site=fx.site, device_type=fx.device_type, role=fx.role,
                              virtual_chassis=stack, vc_position=1)
        Device.objects.filter(pk=fx.sw2.pk).update(virtual_chassis=stack, vc_position=2)
        # Provider NTEs, which no source monitors, at both ends of a circuit.
        nte_a, nte_b = (Device.objects.create(name=n, site=fx.site, device_type=fx.device_type_2, role=fx.role)
                        for n in ("nte-a", "nte-b"))
        nte_a1, nte_a2 = (Interface.objects.create(device=nte_a, name=n, type="1000base-t") for n in ("p1", "p2"))
        nte_b1 = Interface.objects.create(device=nte_b, name="p1", type="1000base-t")
        sw2_e3 = fx.iface(fx.sw2, "ethernet1/1/3")
        Cable.objects.create(a_terminations=[e3], b_terminations=[nte_a1])
        Cable.objects.create(a_terminations=[sw2_e3], b_terminations=[nte_b1])
        Cable.objects.create(a_terminations=[e2], b_terminations=[nte_a2])  # control: far end not on an NTE
        # The switch MAC, already recorded on sw1's VLAN interface.
        MACAddress.objects.create(mac_address="aa:bb:cc:00:00:01", assigned_object=fx.iface(fx.sw1, "vlan10"))

        def mutate(obs):
            for o in obs:
                if o["type"] == "interface" and o.get("parent") == "d1":
                    o["key"]["name"] = o["key"]["name"].replace("ethernet1/", "ethernet2/")
            find(obs, "interface", name="ethernet1/1/3")["data"]["mac"] = "aa:bb:cc:00:00:01"
            find(obs, "interface", name="ethernet1/1/1")["data"]["untagged_vlan"] = 99
            obs.append({"type": "vlan", "parent": "d0", "key": {"vid": 31}, "data": {"name": "VLAN0031"}})
            for local, port in (("ethernet1/1/3", "ethernet1/1/3"), ("ethernet1/1/2", "ethernet1/1/2")):
                obs.append({"type": "neighbor", "parent": "d0", "key": {"local_interface": local},
                            "data": {"protocol": "lldp", "remote_system": fx.sw2.name, "remote_port": port}})

        self.run_envelope("audit", mutate=mutate)
        # Unit-1 names on stack member 2 still match: nothing undocumented or missing there.
        self.assertFalse(active(device=fx.sw2, check_definition__slug__in=("interface-undocumented",
                                                                          "interface-missing")).exists())
        # Both ends on unmonitored NTEs: a circuit, not a wrong cable. Only the control port is reported.
        self.assertEqual(set(by_check("cable-mismatch").values_list("netbox_object_id", flat=True)), {e2.pk})
        # A MAC already on another interface of the same switch isn't "undocumented".
        self.assertFalse(by_check("mac-undocumented", observed_key__mac="aa:bb:cc:00:00:01").exists())
        # A switch's default VLAN name isn't shown as a name.
        vlan = by_check("vlan-undocumented", name="VLAN 31").get()
        self.assertEqual(vlan.message, "Not in NetBox: VLAN 31. No VLAN 31 is available to this device.")
        # No fix: the reason says what's missing.
        untagged = by_check("interface-vlans", netbox_object_id=e1.pk, field="untagged_vlan").get()
        self.assertIn(f"no fix: VLAN 99 isn't available to {fx.sw1} in NetBox", untagged.message)

        # Point-to-point prefixes are always full: not over the utilisation threshold.
        p2p = Prefix.objects.create(prefix="10.99.0.0/30")
        full = Prefix.objects.create(prefix="10.98.0.0/29")
        for host in ("10.99.0.1/30", "10.99.0.2/30", *(f"10.98.0.{i}/29" for i in range(1, 7))):
            IPAddress.objects.create(address=host)
        rule = ComplianceRule.objects.get(rule="prefix_utilisation")
        evaluate_all([rule.pk])
        flagged = set(active(compliance_rule=rule).values_list("netbox_object_id", flat=True))
        self.assertIn(full.pk, flagged)
        self.assertNotIn(p2p.pk, flagged)

    def test_decided_exceptions(self):
        """Decisions of 2026-11-30: trunk native VLAN 1, lower negotiated speed, powered-off [DECOM] VMs."""
        from dcim.models import Interface

        fx = self.fx
        e2, e3 = fx.iface(fx.sw1, "ethernet1/1/2"), fx.iface(fx.sw1, "ethernet1/1/3")
        Interface.objects.filter(pk__in=(e2.pk, e3.pk)).update(speed=1_000_000)

        def mutate(obs):
            # A trunk on the default native VLAN 1, and one with a real native VLAN.
            find(obs, "interface", name="ethernet1/1/2")["data"].update(
                mode="trunk", untagged_vlan=1, tagged_vlans=[10, 20], speed_kbps=100_000)  # negotiated down
            find(obs, "interface", name="ethernet1/1/3")["data"].update(
                mode="trunk", untagged_vlan=20, tagged_vlans=[10], speed_kbps=10_000_000)  # faster than NetBox

        self.run_envelope("decided", mutate=mutate)
        self.assertFalse(by_check("interface-vlans", netbox_object_id=e2.pk, field="untagged_vlan").exists())
        tagged = active(netbox_object_id=e2.pk, field="tagged_vlans").get()
        self.assertEqual(tagged.proposed_change["fields"]["mode"], "tagged")  # the trunk still gets its mode
        self.assertTrue(active(netbox_object_id=e3.pk, field="untagged_vlan").exists())  # native VLAN 20
        self.assertFalse(active(netbox_object_id=e2.pk, field="speed_kbps").exists())  # lower: off by default
        self.assertTrue(active(netbox_object_id=e3.pk, field="speed_kbps").exists())  # higher: reported
        with drift_settings(report_lower_speed=True):
            self.run_envelope("decided-2", mutate=mutate)
        slower = active(netbox_object_id=e2.pk, field="speed_kbps").get()
        self.assertEqual(slower.proposed_change["fields"], {"speed": 100_000})

        # VMs: powered-off [DECOM] VMs aren't reported; powered on, or another name, they are.
        def vm(ref, name, power):
            return {"type": "virtual_machine", "ref": ref, "key": {"instance_uuid": ref},
                    "data": {"name": name, "vcpus": 1, "memory_mb": 1024, "power_state": power}}

        envelope = {
            "schema_version": "1.0", "idempotency_key": "decom", "collected_at": "2026-11-30T02:00:00Z",
            "scope": {"object_types": ["virtual_machine"], "complete": True},
            "observations": [vm("a", "[DECOM] old-app", "poweredOff"), vm("b", "[decom] old-db", "poweredOff"),
                             vm("c", "[DECOM] still-on", "poweredOn"), vm("d", "parked", "poweredOff"),
                             vm("e", "[DECOM] unknown", ""), vm("f", "app-old", "poweredOff"),
                             vm("g", "app-older", "poweredOff"), vm("h", "x [DECOM]", "poweredOff")],
        }
        ingest_and_process(self.source, envelope)
        self.assertEqual(set(by_check("vm-undocumented").values_list("name", flat=True)),
                         {"[DECOM] still-on", "parked", "[DECOM] unknown", "app-old", "app-older",
                          "x [DECOM]"})  # the default pattern is anchored: ^\[DECOM\]
        # Regular expressions, matched anywhere and ignoring case; a bad one from configuration.py matches nothing.
        with drift_settings(ignored_vm_name_patterns=[r"^\[DECOM\]", r"-OLD$", "("]):
            ingest_and_process(self.source, {**envelope, "idempotency_key": "decom-2"})
        self.assertEqual(set(by_check("vm-undocumented").values_list("name", flat=True)),
                         {"[DECOM] still-on", "parked", "[DECOM] unknown", "app-older", "x [DECOM]"})

    def test_missing_scope_limits(self):
        from dcim.models import Manufacturer

        from ..models import DataSource

        # A Meraki-style source is authoritative only for its own manufacturer at the mapped sites.
        meraki = Manufacturer.objects.create(name="Cisco Meraki", slug="cisco-meraki")
        source = DataSource.objects.create(name="meraki-like", type="external", authoritative=True)

        def envelope(key, scope):
            return {"schema_version": "1.0", "idempotency_key": key, "collected_at": "2026-11-23T02:00:00Z",
                    "scope": scope, "observations": []}

        scoped = {"sites": [self.fx.site.slug], "manufacturers": ["meraki"], "object_types": ["device"],
                  "complete": True}
        with drift_settings(missing_grace_snapshots=2):
            # A previous snapshot with a different scope does not count towards the grace period.
            ingest_and_process(source, envelope("other-scope", {"object_types": ["device"], "complete": True}))
            ingest_and_process(source, envelope("s1", scoped))
            self.assertFalse(by_check("device-missing").exists())
            ingest_and_process(source, envelope("s2", scoped))
            self.assertFalse(by_check("device-missing").exists())  # sw1/sw2 are not Meraki hardware
            from dcim.models import DeviceType

            DeviceType.objects.filter(pk=self.fx.device_type.pk).update(manufacturer=meraki)
            ingest_and_process(source, envelope("s3", scoped))
            self.assertEqual(by_check("device-missing").count(), 2)
            DeviceType.objects.filter(pk=self.fx.device_type.pk).update(manufacturer=self.fx.manufacturer)
            ingest_and_process(source, envelope("s4", scoped))
            self.assertFalse(by_check("device-missing").exists())  # out of scope now: resolved
