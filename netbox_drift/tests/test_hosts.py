"""Server ports reported under OS names (ESXi vmnics), sources of truth per data area, vCenter host NICs."""
from types import SimpleNamespace

from dcim.models import Cable, Device, Interface, MACAddress
from utilities.testing import TestCase

from ..models import DataSource, Deviation, SourceOfTruth
from .utils import Fixtures, device_envelope, drift_settings, find, ingest_and_process, make_source

M0, M2, M3 = "B4:45:06:00:00:00", "B4:45:06:00:00:02", "B4:45:06:00:00:03"


def host_envelope(fx, key, interfaces, neighbors=(), complete=True):
    observations = [{"type": "device", "ref": "h", "key": {"serial": "SRV1"}, "data": {"hostname": "esx1"}}]
    for name, data in interfaces:
        observations.append({"type": "interface", "ref": f"h-{name}", "parent": "h", "key": {"name": name},
                             "data": {"enabled": True, "oper_status": "up", "alias": True, **data}})
    for local, data in neighbors:
        observations.append({"type": "neighbor", "parent": "h", "key": {"local_interface": local}, "data": data})
    return {"schema_version": "1.0", "idempotency_key": key, "collected_at": "2026-11-26T09:00:00Z",
            "scope": {"sites": [fx.site.slug], "object_types": ["device", "interface", "neighbor"],
                      "complete": complete},
            "observations": observations}


def add_mac(iface, mac):
    obj = MACAddress.objects.create(mac_address=mac, assigned_object=iface)
    iface.primary_mac_address = obj
    iface.save()
    return obj


@drift_settings()
class HostPortTests(TestCase):
    """A host documented like ESX-01: device-type ports with the cables, plus vmnic/vmk duplicates with MACs."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        fx = self.fx
        self.host = Device.objects.create(name="esx1", site=fx.site, device_type=fx.device_type, role=fx.role,
                                          serial="SRV1", status="active")

        def iface(name, kind, **kw):
            return Interface.objects.create(device=self.host, name=name, type=kind, **kw)

        self.slot11 = iface("Ethernet Slot1/1", "25gbase-x-sfp28")
        self.slot12 = iface("Ethernet Slot1/2", "25gbase-x-sfp28")
        self.gige1 = iface("Gig-E 1", "1000base-t")
        self.gige2 = iface("Gig-E 2", "1000base-t")
        self.idrac = iface("iDRAC9", "1000base-t", mgmt_only=True)
        self.vmk0 = iface("vmk0", "virtual")
        self.vusb0 = iface("vusb0", "other")
        self.dup = iface("vmnic0", "1000base-t")  # the duplicate, holding the adapter's MAC
        self.dup_mac = add_mac(self.dup, M0)
        add_mac(self.slot11, M2)
        Cable.objects.create(a_terminations=[fx.iface(fx.sw1, "ethernet1/1/1")], b_terminations=[self.gige1])
        self.source = make_source("vc-like")

    def identity(self, alias):
        return Deviation.objects.get(check_definition__slug="host-nic-identity", key_str__endswith=f"|{alias}",
                                     status="open")

    def first_run(self):
        return ingest_and_process(self.source, host_envelope(self.fx, "h1", [
            ("vmnic0", {"mac": M0, "speed_kbps": 1_000_000}),        # tied by the cable to sw1 ethernet1/1/1
            ("vmnic2", {"mac": M2, "speed_kbps": 25_000_000}),       # tied by the MAC already on Slot1/1
            ("vmnic3", {"mac": M3, "speed_kbps": 25_000_000}),       # nothing ties it yet
        ], neighbors=[("vmnic0", {"remote_system": "sw1", "remote_port": "ethernet1/1/1", "protocol": "lldp"}),
                      ("vmnic2", {"remote_system": "sw2", "remote_port": "ethernet1/1/2", "protocol": "lldp"})]))

    def test_matching_and_identity(self):
        snapshot = self.first_run()
        matched = {o.natural_key["name"]: (o.matched_id, o.match_method)
                   for o in snapshot.observations.filter(obs_type="interface")}
        self.assertEqual(matched["vmnic0"], (self.gige1.pk, "cable"))
        self.assertEqual(matched["vmnic2"], (self.slot11.pk, "mac"))
        self.assertEqual(matched["vmnic3"], (None, ""))

        vmnic0 = self.identity("vmnic0")
        self.assertEqual(vmnic0.netbox_object_id, self.gige1.pk)
        self.assertEqual((vmnic0.proposed_change["port"], vmnic0.proposed_change["duplicate"]),
                         (self.gige1.pk, self.dup.pk))
        vmnic2 = self.identity("vmnic2")
        self.assertIn("record label vmnic2", vmnic2.proposed_change["summary"])
        self.assertIsNone(vmnic2.proposed_change["duplicate"])
        vmnic3 = self.identity("vmnic3")
        spec = vmnic3.proposed_change["required_inputs"][0]
        self.assertEqual((spec["name"], spec.get("suggested"), spec["query"]["device_id"]),
                         ("port", self.slot12.pk, self.host.pk))  # the only free 25G port

        # No noise from the generic checks for OS-named ports.
        for slug in ("interface-undocumented", "mac-undocumented", "interface-missing"):
            self.assertFalse(Deviation.objects.filter(check_definition__slug=slug,
                                                      netbox_object_id__in=[i.pk for i in
                                                                            Interface.objects.filter(device=self.host)])
                             .exists() or Deviation.objects.filter(check_definition__slug=slug,
                                                                   name__startswith="vmnic").exists(), slug)

        # The LLDP neighbour on vmnic2 lands on the physical port: a cable is proposed from Slot1/1.
        cable = Deviation.objects.get(check_definition__slug="cable-missing", status="open")
        ends = {cable.proposed_change["a"]["pk"], cable.proposed_change["b"]["pk"]}
        self.assertEqual(ends, {self.slot11.pk, self.fx.iface(self.fx.sw2, "ethernet1/1/2").pk})

    def test_missing_only_physical_ports_once_all_identified(self):
        self.slot12.label = "vmnic3"
        self.slot12.save()
        ingest_and_process(self.source, host_envelope(self.fx, "h2", [
            ("vmnic0", {"mac": M0}), ("vmnic2", {"mac": M2}), ("vmnic3", {"mac": M3})],
            neighbors=[("vmnic0", {"remote_system": "sw1", "remote_port": "ethernet1/1/1"})]))
        missing = set(Deviation.objects.filter(check_definition__slug="interface-missing", status="open",
                                               netbox_object_id__in=Interface.objects.filter(device=self.host)
                                               .values_list("pk", flat=True)).values_list("name", flat=True))
        self.assertEqual(missing, {"Gig-E 2"})  # not iDRAC9, vmk0, vusb0 or the vmnic0 duplicate

    def test_no_missing_ports_when_adapters_are_kept_as_vmnic_interfaces(self):
        """Like ESX-01: an adapter kept as its own vmnicN interface, so which physical port it is isn't known."""
        self.dup.label = "vmnic0"  # "Use existing vmnic0"
        self.dup.save()
        self.slot12.label = "vmnic3"
        self.slot12.save()
        ingest_and_process(self.source, host_envelope(self.fx, "h-kept", [
            ("vmnic0", {"mac": M0}), ("vmnic2", {"mac": M2}), ("vmnic3", {"mac": M3})]))
        missing = Deviation.objects.filter(check_definition__slug="interface-missing", status="open",
                                           netbox_object_id__in=Interface.objects.filter(device=self.host)
                                           .values_list("pk", flat=True))
        self.assertFalse(missing.exists(), list(missing.values_list("name", flat=True)))

    def test_host_documented_only_with_vmnics_matches_by_name(self):
        other = Device.objects.create(name="esx2", site=self.fx.site, device_type=self.fx.device_type,
                                      role=self.fx.role, serial="SRV2", status="active")
        vmnic = Interface.objects.create(device=other, name="vmnic0", type="1000base-t")
        envelope = host_envelope(self.fx, "h3", [("vmnic0", {"mac": M3}), ("vmnic1", {"mac": M0})])
        envelope["observations"][0]["key"] = {"serial": "SRV2"}
        envelope["observations"][0]["data"]["hostname"] = "esx2"
        snapshot = ingest_and_process(self.source, envelope)
        self.assertEqual(snapshot.observations.get(natural_key__name="vmnic0").matched_id, vmnic.pk)
        self.assertTrue(Deviation.objects.filter(check_definition__slug="interface-undocumented",
                                                 name="vmnic1").exists())

    def test_switch_side_lldp_resolves_label(self):
        self.slot12.label = "vmnic5"
        self.slot12.save()

        def mutate(obs):
            obs.append({"type": "neighbor", "parent": "d1", "key": {"local_interface": "ethernet1/1/3"},
                        "data": {"remote_system": "esx1", "remote_port": "vmnic5"}})

        ingest_and_process(make_source("switches"), device_envelope(self.fx, key="s1", mutate=mutate))
        cable = Deviation.objects.get(check_definition__slug="cable-missing", status="open")
        self.assertIn(self.slot12.pk, {cable.proposed_change["a"]["pk"], cable.proposed_change["b"]["pk"]})

    def test_apply_identify_port(self):
        from django.contrib.auth.models import Permission

        from ..remediation.apply import create_run, execute_run

        self.first_run()
        self.user.is_superuser = False
        self.user.save()
        for codename in ("view_deviation", "change_deviation", "apply_deviation", "view_interface",
                         "change_interface", "delete_interface", "view_macaddress", "add_macaddress",
                         "change_macaddress"):
            self.add_permissions(f"{'netbox_drift' if 'deviation' in codename else 'dcim'}.{codename}")
        self.assertTrue(Permission.objects.exists())

        run = create_run(self.user, [self.identity("vmnic0")])
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        self.gige1.refresh_from_db()
        self.assertEqual((self.gige1.label, str(self.gige1.primary_mac_address)), ("vmnic0", M0))
        self.dup_mac.refresh_from_db()
        self.assertEqual(self.dup_mac.assigned_object_id, self.gige1.pk)  # the existing MAC object moved
        self.assertFalse(Interface.objects.filter(pk=self.dup.pk).exists())

        # Change log: one entry per object, each with its before and after, by the applying user.
        from core.models import ObjectChange

        logged = ObjectChange.objects.filter(request_id=run.request_id).order_by("-pk")
        changes = {(c.changed_object_type.model, c.changed_object_id): c for c in logged}  # each object's first entry
        for key in (("interface", self.gige1.pk), ("macaddress", self.dup_mac.pk), ("interface", self.dup.pk)):
            self.assertIn(key, changes)
            self.assertEqual(changes[key].user, self.user)
            self.assertIsNotNone(changes[key].prechange_data, key)
        self.assertEqual(changes[("interface", self.gige1.pk)].prechange_data["label"], "")
        self.assertEqual(changes[("interface", self.gige1.pk)].postchange_data["label"], "vmnic0")
        self.assertEqual(changes[("macaddress", self.dup_mac.pk)].prechange_data["assigned_object_id"], self.dup.pk)
        self.assertEqual([c.action for c in logged.reverse() if c.changed_object_id == self.dup.pk
                          and c.changed_object_type.model == "interface"], ["update", "delete"])
        self.assertEqual(changes[("deviation", run.deviations.get().pk)].user, self.user)

        vmnic3 = self.identity("vmnic3")
        run = create_run(self.user, [vmnic3])
        execute_run(run)
        self.assertEqual(run.status, "failed")
        self.assertIn("confirm or change the suggested Ethernet Slot1/2", run.error)
        run = create_run(self.user, [vmnic3], inputs={str(vmnic3.pk): {"port": self.slot12.pk}})
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        self.slot12.refresh_from_db()
        self.assertEqual((self.slot12.label, str(self.slot12.primary_mac_address)), ("vmnic3", M3))

    def test_fix_popup_layout_and_unticked_fixes(self):
        """Each fix's port picker sits in that fix's rows; unticked fixes don't block; no port chosen twice."""
        from django.test import override_settings
        from django.urls import reverse

        ingest_and_process(self.source, host_envelope(self.fx, "h4", [
            ("vmnic3", {"mac": M3, "speed_kbps": 25_000_000}), ("vmnic4", {"mac": "B4:45:06:00:00:04"})]))
        first, second = self.identity("vmnic3"), self.identity("vmnic4")
        self.user.is_superuser = True
        self.user.save()
        self.client.force_login(self.user)
        url = reverse("plugins:netbox_drift:deviation_quick_apply", args=[first.pk])
        with override_settings(EXEMPT_VIEW_PERMISSIONS=["*"]):
            html = self.client.get(url, HTTP_HX_REQUEST="true").content.decode()
            for deviation in (first, second):
                start = html.index(f'data-fix="{deviation.pk}"')
                block = html[start:html.index("</tbody>", start)]
                self.assertIn(f'name="{deviation.pk}__port"', block)
                self.assertIn(deviation.name, block)
            self.assertNotIn('class="form-label small mb-0 required" for="id_' , html.split("</table>")[1])

            # Both ticked with the same port: refused, nothing written.
            same = {f"{first.pk}__port": self.slot12.pk, f"{second.pk}__port": self.slot12.pk, "include": [second.pk],
                    "target": "live"}
            response = self.client.post(url, same, HTTP_HX_REQUEST="true")
            self.assertEqual(response.status_code, 200)
            self.assertContains(response, "Already chosen for vmnic3")
            self.slot12.refresh_from_db()
            self.assertEqual(self.slot12.label, "")

            # The other fix unticked with its required picker empty: the chosen fix still applies.
            response = self.client.post(url, {f"{first.pk}__port": self.slot12.pk, "target": "live"},
                                        HTTP_HX_REQUEST="true")
            self.assertEqual(response.status_code, 204, response.context and dict(response.context["form"].errors))
        self.slot12.refresh_from_db()
        self.assertEqual(self.slot12.label, "vmnic3")
        second.refresh_from_db()
        self.assertEqual(second.status, "open")  # left alone

    def test_vmk_sharing_the_adapter_mac_is_never_the_duplicate(self):
        """ESXi gives vmk0 the MAC of its uplink: it must not be deleted as that adapter's duplicate."""
        from ..remediation.apply import ApplyError, _identify_duplicate, apply_proposal

        vmk_mac = add_mac(self.vmk0, M3)
        self.first_run()
        proposal = self.identity("vmnic3").proposed_change
        self.assertIsNone(proposal["duplicate"])
        with self.assertRaisesMessage(ApplyError, "isn't a record of vmnic3"):
            _identify_duplicate({**proposal, "duplicate": self.vmk0.pk})
        # The MAC stays on vmk0 too: the port gets its own record of it.
        self.user.is_superuser = True
        self.user.save()
        apply_proposal(proposal, self.user, inputs={"port": self.slot12.pk})
        self.slot12.refresh_from_db()
        vmk_mac.refresh_from_db()
        self.assertEqual(str(self.slot12.primary_mac_address), M3)
        self.assertEqual(vmk_mac.assigned_object_id, self.vmk0.pk)
        self.assertTrue(Interface.objects.filter(pk=self.vmk0.pk).exists())

    def test_create_missing_port_from_the_fix(self):
        """The adapter's port isn't in NetBox: the fix creates it (type from the link speed) with MAC and label."""
        from types import SimpleNamespace as NS

        from ..forms.actions import ApplyForm
        from ..remediation.apply import ApplyError, apply_proposal

        Interface.objects.create(device=self.host, name="vmnic3", type="25gbase-x-sfp28")  # its duplicate
        self.first_run()
        deviation = self.identity("vmnic3")
        proposal = deviation.proposed_change
        self.assertEqual([s["name"] for s in proposal["required_inputs"]], ["port", "new_port"])
        self.assertEqual(proposal["new_port_type"], "25gbase-x-sfp28")

        def form(**inputs):
            data = {f"{deviation.pk}__{k}": v for k, v in inputs.items()}
            return ApplyForm(data, deviations=[NS(pk=deviation.pk, name="vmnic3", proposed_change=proposal)])

        def errors(form_):
            return {k: v for k, v in form_.errors.items() if k != "target"}  # target: the live/branch choice

        self.assertIn("Choose the port, or Create new interface", str(errors(form())))
        self.assertIn("Name the new interface", str(errors(form(port="null"))))  # "Create new interface" chosen
        self.assertIn("already exists", str(errors(form(port="null", new_port="Gig-E 2"))))
        self.assertEqual(errors(form(port="null", new_port="NIC Slot3/1")), {})
        self.assertEqual(errors(form(port=self.slot12.pk, new_port="ignored")), {})  # name only used when creating
        self.assertEqual(proposal["required_inputs"][0]["create_option"], "Create new interface")
        self.assertEqual(proposal["required_inputs"][1]["create_for"], "port")
        self.assertIn('data-create-for="', str(form()[f"{deviation.pk}__new_port"]))

        self.user.is_superuser = True
        self.user.save()
        # The adapter's own interface is the default choice (applying with no input keeps it).
        record = Interface.objects.get(device=self.host, name="vmnic3")
        self.assertEqual(proposal["required_inputs"][0]["default"], record.pk)
        self.assertIn("only recorded as its own vmnic3 interface", deviation.message)
        with self.assertRaisesMessage(ApplyError, "choose the port, or Create new interface"):
            apply_proposal(proposal, self.user, inputs={"port": None})
        with self.assertRaisesMessage(ApplyError, "Name the new interface"):
            apply_proposal(proposal, self.user, inputs={"port": "new"})
        result = apply_proposal(proposal, self.user, inputs={"port": "new", "new_port": "NIC Slot3/1"})
        port = Interface.objects.get(device=self.host, name="NIC Slot3/1")
        self.assertEqual((port.type, port.label, str(port.primary_mac_address)), ("25gbase-x-sfp28", "vmnic3", M3))
        self.assertEqual(result["after"]["created"], "NIC Slot3/1")
        self.assertFalse(Interface.objects.filter(device=self.host, name="vmnic3").exists())  # duplicate deleted

    def test_keep_existing_vmnic_interface_as_the_port(self):
        """'Use existing vmnic3': the adapter's own interface stays as its port and is remembered on later runs."""
        from types import SimpleNamespace as NS

        from ..forms.actions import ApplyForm
        from ..remediation.apply import apply_proposal

        record = Interface.objects.create(device=self.host, name="vmnic3", type="25gbase-x-sfp28")
        add_mac(record, M3)
        self.first_run()
        deviation = self.identity("vmnic3")
        proposal = deviation.proposed_change
        self.assertEqual(proposal["duplicate"], record.pk)
        widget = str(ApplyForm(deviations=[NS(pk=deviation.pk, name="vmnic3", proposed_change=proposal)])
                     [f"{deviation.pk}__port"])
        self.assertIn(f'data-existing-value="{record.pk}"', widget)
        self.assertIn('data-existing-label="Use existing vmnic3"', widget)

        self.user.is_superuser = True
        self.user.save()
        apply_proposal(proposal, self.user, inputs={"port": record.pk})
        record.refresh_from_db()
        self.assertEqual((record.label, str(record.primary_mac_address)), ("vmnic3", M3))  # kept, not deleted
        self.slot12.refresh_from_db()
        self.assertEqual(self.slot12.label, "")  # the device-type port is left alone

        snapshot = self.first_run_again("h9")
        vmnic3 = snapshot.observations.get(obs_type="interface", natural_key__name="vmnic3")
        self.assertEqual((vmnic3.matched_id, vmnic3.match_method), (record.pk, "label"))
        self.assertFalse(Deviation.objects.filter(check_definition__slug="host-nic-identity", status="open",
                                                  key_str__endswith="|vmnic3").exists())
        # The switch hearing vmnic3's MAC is linked to the kept interface.
        self.switch_hears("s9", "ethernet1/1/3", M3)
        ends = [{d.proposed_change["a"]["pk"], d.proposed_change["b"]["pk"]}
                for d in Deviation.objects.filter(check_definition__slug="cable-missing", status="open")
                if d.proposed_change]
        self.assertIn({record.pk, self.fx.iface(self.fx.sw2, "ethernet1/1/3").pk}, ends)

    def first_run_again(self, key):
        return ingest_and_process(self.source, host_envelope(self.fx, key, [
            ("vmnic0", {"mac": M0, "speed_kbps": 1_000_000}), ("vmnic2", {"mac": M2, "speed_kbps": 25_000_000}),
            ("vmnic3", {"mac": M3, "speed_kbps": 25_000_000})],
            neighbors=[("vmnic0", {"remote_system": "sw1", "remote_port": "ethernet1/1/1", "protocol": "lldp"})]))

    def switch_hears(self, key, port, mac):
        def mutate(obs):
            obs.append({"type": "neighbor", "parent": "d1", "key": {"local_interface": port},
                        "data": {"remote_port": mac.lower(), "remote_chassis_id": "e8:eb:d3:00:00:99"}})

        return ingest_and_process(make_source("switches"), device_envelope(self.fx, key=key, mutate=mutate))

    def test_switch_hearing_an_identified_port_mac_gets_a_cable_fix(self):
        """NICs that send LLDP themselves advertise only their MAC: it resolves to the host port that has it."""
        self.switch_hears("s1", "ethernet1/1/3", M2)  # Slot1/1 holds M2
        cable = Deviation.objects.get(check_definition__slug="cable-missing", status="open")
        self.assertEqual({cable.proposed_change["a"]["pk"], cable.proposed_change["b"]["pk"]},
                         {self.fx.iface(self.fx.sw2, "ethernet1/1/3").pk, self.slot11.pk})

    def test_switch_hearing_an_unidentified_adapter_says_so(self):
        self.switch_hears("s2", "ethernet1/1/3", M0)  # only the vmnic0 record holds M0; no port labelled vmnic0
        cable = Deviation.objects.get(check_definition__slug="cable-missing", status="open")
        self.assertIsNone(cable.proposed_change)
        # Names the server and adapter (not just MACs) and says what to do first, by the check's current name.
        self.assertIn("LLDP sees: ", cable.message)
        self.assertIn(" adapter vmnic0 (MAC ", cable.message)
        self.assertIn("no fix: that adapter isn't tied to a NetBox port yet. First record which port on", cable.message)
        self.assertIn("'Server NIC not tied to a NetBox port'", cable.message)
        self.assertEqual(cable.message_parts["note"]["kind"], "no_fix")
        self.assertEqual(cable.field_diffs["cable"]["observed"].split(" (MAC")[0].split(" adapter ")[1], "vmnic0")

    def test_adapter_matched_by_switch_lldp_and_documented_cable(self):
        """A switch port hearing vmnic3's MAC is cabled in NetBox to Slot1/2: vmnic3 is Slot1/2."""
        Cable.objects.create(a_terminations=[self.fx.iface(self.fx.sw2, "ethernet1/1/3")],
                             b_terminations=[self.slot12])
        self.switch_hears("s3", "ethernet1/1/3", M3)
        snapshot = self.first_run()
        vmnic3 = snapshot.observations.get(obs_type="interface", natural_key__name="vmnic3")
        self.assertEqual((vmnic3.matched_id, vmnic3.match_method), (self.slot12.pk, "cable"))

    def test_port_already_identified_for_another_adapter(self):
        from ..remediation.apply import ApplyError, _identify_target

        self.first_run()
        self.slot12.label = "vmnic9"
        self.slot12.save()
        proposal = self.identity("vmnic3").proposed_change
        with self.assertRaisesMessage(ApplyError, "already recorded as vmnic9"):
            _identify_target(proposal, {"port": self.slot12.pk})

    def test_duplicate_with_cable_is_stale(self):
        from ..remediation.apply import ApplyError, _precheck

        self.first_run()
        proposal = self.identity("vmnic0").proposed_change
        Cable.objects.create(a_terminations=[self.fx.iface(self.fx.sw2, "ethernet1/1/1")], b_terminations=[self.dup])
        with self.assertRaisesMessage(ApplyError, "has a cable"):
            _precheck(proposal)


@drift_settings()
class SourceOfTruthTests(TestCase):
    """Only the source of truth for a data area raises deviations for it."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.a = make_source("Source A", priority=100)
        self.b = make_source("Source B", priority=200)

    def collect(self, source, key, mtu=9000, extra=None):
        def mutate(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = mtu
            if extra:
                extra(obs)

        return ingest_and_process(source, device_envelope(self.fx, key=key, mutate=mutate))

    def mtu(self):
        return Deviation.objects.filter(field="mtu", status="open")

    def test_no_choice_keeps_current_behaviour(self):
        self.collect(self.b, "b1")
        self.assertTrue(self.mtu().exists())

    def test_primary_only(self):
        SourceOfTruth.objects.create(area="network_ports", primary=self.a)

        def undocumented(obs):  # an interface the source places in another (unchosen) area is still reported
            obs.append({"type": "interface", "parent": "d0", "key": {"name": "ethernet1/1/9"},
                        "data": {"enabled": True, "area": "server_ports"}})

        self.collect(self.b, "b1", extra=undocumented)
        self.assertFalse(self.mtu().exists())
        self.assertTrue(Deviation.objects.filter(check_definition__slug="interface-undocumented",
                                                 name="ethernet1/1/9").exists())
        self.assertFalse(Deviation.objects.filter(check_definition__slug="interface-missing").exists())
        self.collect(self.a, "a1")
        self.assertEqual(list(self.mtu().values_list("data_sources__name", flat=True)), ["Source A"])
        # Field conflicts only count sources in charge: B's higher priority no longer wins.
        self.assertEqual(self.mtu().get().conflicts, {})

    def test_fallback_until_primary_reports(self):
        SourceOfTruth.objects.create(area="network_ports", primary=self.a, fallback=self.b)
        self.collect(self.b, "b1")  # A has never collected: the fallback is in charge
        deviation = self.mtu().get()
        self.collect(self.a, "a1", mtu=1500)  # A reports the switches (and agrees with NetBox)
        self.collect(self.b, "b2")  # now A has recent data: B's report no longer counts
        deviation.refresh_from_db()
        self.assertEqual(deviation.status, "resolved")
        self.assertIn("Source A is the source of truth for network device ports",
                      deviation.events.get(event="resolved").note)


@drift_settings()
class SourceOfTruthSettingsTests(TestCase):
    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()
        self.client.force_login(self.user)

    def test_settings_card(self):
        from django.urls import reverse

        vc = DataSource.objects.create(name="vCenter", type="vcenter", parameters={"host": "vc"})
        switches = DataSource.objects.create(name="Switches", type="devices")
        url = reverse("plugins:netbox_drift:settings")
        form = self.client.get(url).context["form"]
        server_choices = {str(c[1]) for c in form.fields["truth_primary_server_ports"].choices}
        self.assertIn("vCenter", server_choices)
        self.assertNotIn("Switches", server_choices)  # the device collector doesn't provide server ports
        from .test_views import form_data

        data = form_data(form, truth_primary_server_ports=vc.pk, truth_fallback_server_ports=vc.pk)
        response = self.client.post(url, data)
        self.assertIn("truth_fallback_server_ports", response.context["form"].errors)
        data = form_data(form, truth_primary_server_ports=vc.pk, truth_primary_network_ports=switches.pk)
        self.assertEqual(self.client.post(url, data).status_code, 302)
        self.assertEqual({r.area: r.primary_id for r in SourceOfTruth.objects.all()},
                         {"server_ports": vc.pk, "network_ports": switches.pk})
        data = form_data(self.client.get(url).context["form"], truth_primary_network_ports="")
        self.client.post(url, data)
        self.assertEqual(list(SourceOfTruth.objects.values_list("area", flat=True)), ["server_ports"])


class VCenterHostNicTests(TestCase):
    def collector(self, **params):
        from ..collectors.vcenter import VCenterCollector

        source = DataSource.objects.create(name=f"vc-h{DataSource.objects.count()}", type="vcenter",
                                           parameters={"host": "vc", **params})
        return VCenterCollector(source)

    def host_props(self):
        pnics = [SimpleNamespace(device="vmnic0", mac="b4:45:06:00:00:00", linkSpeed=SimpleNamespace(speedMb=25000),
                                 driver="bnxtnet", pci="0000:31:00.0"),
                 SimpleNamespace(device="vmnic1", mac="b4:45:06:00:00:01", linkSpeed=SimpleNamespace(speedMb=25000),
                                 driver="bnxtnet", pci="0000:31:00.1"),
                 SimpleNamespace(device="vmnic2", mac="b4:45:06:00:00:02", linkSpeed=None, driver="ntg3", pci=""),
                 SimpleNamespace(device="vusb0", mac="b4:45:06:00:00:09", linkSpeed=None, driver="cdce", pci="")]
        return {"name": "esx1", "hardware.systemInfo.serialNumber": "SRV1", "config.network.pnic": pnics,
                "hardware.pciDevice": [SimpleNamespace(id="0000:31:00.0", vendorName="Broadcom",
                                                       deviceName="BCM57414")]}

    def test_hint_data(self):
        from ..collectors.vcenter import hint_data

        lldp = SimpleNamespace(lldpInfo=SimpleNamespace(
            chassisId="e4:55:a8:04:8f:40", portId="ethernet1/1/5",
            parameter=[SimpleNamespace(key="System Name", value="DC1-CORE-01"),
                       SimpleNamespace(key="Port Description", value="ESXi uplink")]), connectedSwitchPort=None)
        self.assertEqual(hint_data(lldp), {"protocol": "lldp", "remote_system": "DC1-CORE-01",
                                           "remote_port": "ethernet1/1/5", "remote_chassis_id": "e4:55:a8:04:8f:40",
                                           "remote_port_description": "ESXi uplink"})
        cdp = SimpleNamespace(lldpInfo=None, connectedSwitchPort=SimpleNamespace(
            devId="core1", portId="Te1/0/1", address="10.0.0.1", hardwarePlatform="cisco WS-C3850"))
        self.assertEqual(hint_data(cdp)["remote_port"], "Te1/0/1")
        self.assertEqual(hint_data(SimpleNamespace(lldpInfo=None, connectedSwitchPort=None)), {})

    def test_host_nic_observations(self):
        collector = self.collector()
        props = self.host_props()
        observations = collector._host_nic_observations("h0", "esx1", props, {
            "vmnic0": {"protocol": "lldp", "remote_system": "core1", "remote_port": "ethernet1/1/5"}})
        interfaces = {o["key"]["name"]: o["data"] for o in observations if o["type"] == "interface"}
        self.assertEqual(set(interfaces), {"vmnic0", "vmnic1", "vmnic2"})  # vusb0 (iDRAC USB NIC) skipped
        self.assertEqual(interfaces["vmnic0"], {"mac": "b4:45:06:00:00:00", "enabled": True, "oper_status": "up",
                                                "alias": True, "speed_kbps": 25_000_000,
                                                "nic": "Broadcom BCM57414 (bnxtnet)"})
        self.assertEqual(interfaces["vmnic2"]["oper_status"], "down")
        neighbors = [o for o in observations if o["type"] == "neighbor"]
        self.assertEqual([(n["key"]["local_interface"], n["data"]["remote_port"]) for n in neighbors],
                         [("vmnic0", "ethernet1/1/5")])
        # vmnic1 is up but heard nothing: one warning naming it, with what to change.
        self.assertEqual(len(collector.warnings), 1)
        self.assertIn("vmnic1", collector.warnings[0]["message"])
        self.assertIn("LLDP with operation Listen or Both", collector.warnings[0]["message"])
        # When the hints couldn't be read at all, no "no LLDP" warning on top.
        collector.warnings = []
        collector._host_nic_observations("h0", "esx1", props, None)
        self.assertEqual(collector.warnings, [])

    def test_network_hints_errors(self):
        collector = self.collector()

        class NoPermission(Exception):
            privilegeId = "Host.Config.Network"

        def host(effect):
            query = SimpleNamespace(QueryNetworkHint=effect)
            return SimpleNamespace(_moId="host-1", configManager=SimpleNamespace(networkSystem=query))

        def refuse(device):
            raise NoPermission()

        self.assertIsNone(collector._network_hints(host(refuse), self.host_props()))
        self.assertIn("missing privilege Host.Config.Network", collector.warnings[0]["message"])
        hint = SimpleNamespace(device="vmnic0", lldpInfo=SimpleNamespace(chassisId="aa", portId="e1", parameter=[]),
                               connectedSwitchPort=None)
        self.assertEqual(collector._network_hints(host(lambda device: [hint]), self.host_props()),
                         {"vmnic0": {"protocol": "lldp", "remote_port": "e1", "remote_chassis_id": "aa"}})

    def test_scope_and_option(self):
        self.assertIn("interface", self.collector().scope()["object_types"])
        off = self.collector(host_nics=False)
        self.assertNotIn("interface", off.scope()["object_types"])
        self.assertFalse(off.host_nics)

    def test_areas(self):
        from ..domains import area_for, source_types_for

        source = DataSource.objects.create(name="vc-a", type="vcenter", parameters={"host": "vc"})
        self.assertEqual(area_for(source, "interface"), "server_ports")
        self.assertEqual(area_for(source, "neighbor"), "server_cabling")
        external = make_source("ext")
        self.assertEqual(area_for(external, "interface"), "network_ports")
        self.assertEqual(area_for(external, "interface", {"area": "server_ports"}), "server_ports")
        self.assertIn("vcenter", source_types_for("server_ports"))
        self.assertNotIn("devices", source_types_for("server_ports"))
