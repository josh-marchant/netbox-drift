"""Onboarding: collecting one device or VM now, without disturbing the source's full runs."""
from types import SimpleNamespace
from unittest import mock

from dcim.models import Device, Interface, VirtualChassis
from django.contrib.contenttypes.models import ContentType
from django.urls import reverse
from utilities.testing import TestCase
from virtualization.models import Cluster, ClusterType, VirtualMachine

from ..choices import DeviationStatusChoices as S
from ..collectors import run_collector
from ..collectors.base import CollectorError
from ..collectors.devices import DeviceCollector
from ..collectors.onboarding import restrict
from ..engine.coverage import sources_for
from ..engine.matching import Matcher
from ..models import CredentialAssignment, DataSource, Deviation
from .test_collectors import FakeConnection, credential, os10_outputs
from .utils import Fixtures, device_envelope, drift_settings, ingest_and_process, make_source


def onboarding_envelope(fx, device, key="onboard-1"):
    """A full-looking envelope for one device, marked as an onboarding run."""
    envelope = device_envelope(fx, key=key, include_sw2=device == fx.sw2)
    if device == fx.sw2:
        envelope["observations"] = [o for o in envelope["observations"] if not _of_sw1(o)]
    envelope["scope"]["onboarding"] = {"type": "device", "id": device.pk}
    return envelope


def _of_sw1(obs):
    return obs.get("ref", "").startswith("d0") or str(obs.get("parent", "")).startswith("d0")


@drift_settings()
class OnboardingSnapshotTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def test_onboarding_run_never_resolves_other_devices_deviations(self):
        source = make_source()

        def drift_on_sw2(observations):
            # sw2 gains an undocumented port and stops reporting ethernet1/1/3.
            observations[:] = [o for o in observations if not (o.get("ref") == "d1-ethernet1/1/3")]
            observations.append({"type": "interface", "ref": "d1-new", "parent": "d1",
                                 "key": {"name": "ethernet1/1/9"}, "data": {"enabled": True, "oper_status": "up"}})

        full = ingest_and_process(source, device_envelope(self.fx, key="full-1", mutate=drift_on_sw2))
        self.assertTrue(full.complete)
        sw2_open = Deviation.objects.filter(device=self.fx.sw2, status__in=S.ACTIVE)
        open_before = set(sw2_open.values_list("pk", flat=True))
        self.assertEqual(len(open_before), 2)

        envelope = onboarding_envelope(self.fx, self.fx.sw1)
        self.assertTrue(envelope["scope"]["complete"])  # what the collector said: the loader overrides it
        snapshot = ingest_and_process(source, envelope)
        self.assertEqual(snapshot.purpose, "onboarding")
        self.assertFalse(snapshot.complete)
        still_open = set(sw2_open.values_list("pk", flat=True))
        self.assertEqual(still_open, open_before)

    def test_previous_matches_come_from_the_last_full_run(self):
        source = make_source()
        full = ingest_and_process(source, device_envelope(self.fx, key="full-1"))
        ingest_and_process(source, onboarding_envelope(self.fx, self.fx.sw1))
        matcher = Matcher(source)
        matcher._load_previous()
        device_ct = ContentType.objects.get_for_model(Device).pk
        devices = {obj_id for (_, ct), obj_id in matcher._previous.items() if ct == device_ct}
        self.assertEqual(devices, {self.fx.sw1.pk, self.fx.sw2.pk})  # only the full run saw sw2
        self.assertEqual(full.purpose, "full")


@drift_settings()
class OnboardingCollectionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        # The targets filter leaves sw1 out: onboarding still collects it when asked to.
        self.source = DataSource.objects.create(name="switches", type="devices", authoritative=True,
                                                targets_filter={"name": [self.fx.sw2.name]}, timeout=10)
        CredentialAssignment.objects.create(credential=credential("site"), scope=self.fx.site)

    def test_one_device_run(self):
        with mock.patch("netmiko.ConnectHandler", return_value=FakeConnection(os10_outputs())), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing") as queue:
            snapshot = run_collector(self.source, only=self.fx.sw1)
        queue.assert_not_called()  # the onboarding job processes it at once
        self.assertEqual(snapshot.purpose, "onboarding")
        self.assertFalse(snapshot.complete)
        self.assertEqual(snapshot.scope["devices"], [self.fx.sw1.name])
        self.assertEqual(snapshot.scope["onboarding"], {"type": "device", "id": self.fx.sw1.pk})
        self.source.refresh_from_db()
        self.assertIsNone(self.source.last_run)  # the source's run history describes full runs only

    def test_failed_onboarding_run_leaves_source_health_alone(self):
        with mock.patch("netmiko.ConnectHandler", side_effect=OSError("unreachable")), \
                mock.patch("netbox_drift.collectors.devices.collect_snmp", side_effect=OSError("unreachable")):
            snapshot = run_collector(self.source, only=self.fx.sw1)
        self.assertEqual(snapshot.purpose, "onboarding")
        self.source.refresh_from_db()
        self.assertEqual(self.source.consecutive_failures, 0)
        self.assertEqual(self.source.last_error, "")

    def test_a_stack_member_onboards_the_whole_stack(self):
        stack = VirtualChassis.objects.create(name="stack")
        for position, device in enumerate((self.fx.sw1, self.fx.sw2), start=1):
            device.virtual_chassis, device.vc_position = stack, position
            device.save()
        collector = DeviceCollector(self.source)
        collector.only = self.fx.sw2
        self.assertEqual(sorted(d.name for d in collector.target_queryset()), [self.fx.sw1.name, self.fx.sw2.name])
        collector.targets = list(collector.target_queryset())
        self.assertEqual(len(collector.collection_targets()), 1)  # one session for the stack


class RestrictTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()
        cluster_type = ClusterType.objects.create(name="VMware vSphere", slug="vmware-vsphere")
        cls.cluster = Cluster.objects.create(name="prod", type=cluster_type)
        cls.vm = VirtualMachine.objects.create(name="app-01", cluster=cls.cluster, status="active")

    def test_device_subtree_only(self):
        observations = device_envelope(self.fx)["observations"]
        kept = restrict(observations, self.fx.sw2)
        devices = [o for o in kept if o["type"] == "device"]
        self.assertEqual([d["key"]["serial"] for d in devices], [self.fx.sw2.serial])
        self.assertTrue(all(o.get("ref", "").startswith("d1") or o.get("parent", "").startswith("d1") for o in kept))
        self.assertEqual(len([o for o in kept if o["type"] == "interface"]), 4)

    def test_vm_keeps_its_cluster_and_children(self):
        observations = [
            {"type": "cluster", "ref": "c0", "key": {"name": "prod"}},
            {"type": "virtual_machine", "ref": "v0", "parent": "c0", "key": {"instance_uuid": "u-1"},
             "data": {"name": "app-01"}},
            {"type": "virtual_machine", "ref": "v1", "parent": "c0", "key": {"instance_uuid": "u-2"},
             "data": {"name": "app-02"}},
            {"type": "vm_interface", "ref": "v0n0", "parent": "v0", "key": {"name": "Network adapter 1"}},
            {"type": "ip_address", "parent": "v0n0", "key": {"address": "10.0.0.5/24"}},
            {"type": "virtual_disk", "parent": "v1", "key": {"name": "Hard disk 1"}},
        ]
        kept = restrict(observations, self.vm)
        self.assertEqual([o.get("ref") for o in kept], ["c0", "v0", "v0n0", None])

    def test_serial_beats_name(self):
        observations = device_envelope(self.fx)["observations"]
        observations[0]["data"]["hostname"] = self.fx.sw2.name  # sw1's serial, sw2's name
        kept = restrict(observations, self.fx.sw2)
        self.assertEqual([o["key"]["serial"] for o in kept if o["type"] == "device"], [self.fx.sw2.serial])

    def test_not_reported(self):
        observations = device_envelope(self.fx, include_sw2=False)["observations"]
        with self.assertRaisesRegex(CollectorError, "doesn't report"):
            restrict(observations, self.fx.sw2)


@drift_settings()
class SourcesForTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def test_targeted_sources(self):
        covering = DataSource.objects.create(name="a-switches", type="devices",
                                             targets_filter={"site": [self.fx.site.slug]})
        filtered = DataSource.objects.create(name="b-filtered", type="devices",
                                             targets_filter={"name": [self.fx.sw2.name]})
        elsewhere = DataSource.objects.create(name="c-elsewhere", type="devices")
        elsewhere.scope_sites.set([self.fx.site_b])
        DataSource.objects.create(name="d-sweep", type="addresses")  # can't collect a device: not listed
        sw1 = Device.objects.get(pk=self.fx.sw1.pk)
        results = {r.source.name: r for r in sources_for(sw1)}
        self.assertEqual(set(results), {"a-switches", "b-filtered", "c-elsewhere"})

        self.assertTrue(results["a-switches"].covers)
        self.assertFalse(results["a-switches"].usable)
        self.assertIn("No credential", results["a-switches"].problems[0])
        self.assertIn("targets filter", results["b-filtered"].reason)
        self.assertIn("scope", results["c-elsewhere"].reason)
        self.assertFalse(results["c-elsewhere"].covers)

        CredentialAssignment.objects.create(credential=credential("sw1"), scope=self.fx.sw1)
        first = sources_for(sw1)[0]
        self.assertEqual(first.source, covering)
        self.assertTrue(first.usable)
        self.assertEqual(first.credentials, ["sw1"])
        self.assertEqual(first.addresses[0], "10.10.0.1")

    def test_meraki_and_vcenter(self):
        DataSource.objects.create(name="meraki", type="meraki", parameters={"organization_id": "1"})
        DataSource.objects.create(name="vcenter", type="vcenter")
        results = {r.source.name: r for r in sources_for(self.fx.sw1)}
        self.assertIn("Not a Meraki device", results["meraki"].reason)
        self.assertIn("ESXi host", results["vcenter"].reason)


@drift_settings()
class ControllerOnboardingTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        from .test_meraki import MerakiSite

        cls.fx = MerakiSite()

    def setUp(self):
        from ..models import Credential, SiteMapping
        from ..secrets import store_secrets

        credential = Credential(name="mk", type="meraki_api_key")
        store_secrets(credential, {"api_key": "mk-key"})
        credential.save()
        self.source = DataSource.objects.create(name="meraki", type="meraki", authoritative=True,
                                                parameters={"organization_id": "1"}, credential=credential)
        SiteMapping.objects.create(data_source=self.source, external_id="N_1", external_name="London",
                                   site=self.fx.site)

    def test_meraki_keeps_one_device(self):
        from .test_meraki import dashboard

        with mock.patch("meraki.DashboardAPI", return_value=dashboard()), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            snapshot = run_collector(self.source, only=self.fx.mx)
        self.assertEqual(snapshot.status, "queued", snapshot.errors)
        self.assertEqual(snapshot.purpose, "onboarding")
        serials = set(snapshot.observations.filter(obs_type="device").values_list("natural_key__serial", flat=True))
        self.assertEqual(serials, {"Q2AA-0002"})
        self.assertFalse(snapshot.observations.filter(obs_type="wireless_lan").exists())

    def test_meraki_device_not_in_the_org(self):
        from .test_meraki import dashboard

        api = dashboard()
        api.organizations.getOrganizationDevices.return_value = [
            d for d in api.organizations.getOrganizationDevices.return_value if d["serial"] != "Q2AA-0002"]
        with mock.patch("meraki.DashboardAPI", return_value=api):
            snapshot = run_collector(self.source, only=self.fx.mx)
        self.assertEqual(snapshot.status, "failed")
        self.assertIn("doesn't report", snapshot.errors[0]["message"])


@drift_settings()
class OnboardingRoundTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.source = DataSource.objects.create(name="switches", type="devices", authoritative=True,
                                                targets_filter={"site": [self.fx.site.slug]}, timeout=10)
        CredentialAssignment.objects.create(credential=credential("site"), scope=self.fx.site)
        self.sw1 = Device.objects.get(pk=self.fx.sw1.pk)

    def start(self, obj=None, **kwargs):
        from types import SimpleNamespace

        from ..engine import onboarding

        with mock.patch("netbox_drift.jobs.OnboardJob.enqueue", return_value=SimpleNamespace(pk=42)) as enqueue:
            session = onboarding.start(obj or self.sw1, self.user, **kwargs)
        return session, enqueue

    def run_round(self, session):
        from ..engine.onboarding import run_round

        with mock.patch("netmiko.ConnectHandler", return_value=FakeConnection(os10_outputs())), \
                mock.patch("netbox_drift.alerts.dispatch.schedule_immediate"):
            return run_round(session)

    def test_start_queues_one_round_and_holds_alerts(self):
        session, enqueue = self.start()
        enqueue.assert_called_once()
        self.assertEqual(enqueue.call_args.kwargs["queue_name"], "netbox_drift.collect")
        self.assertEqual((session.status, session.job_id), ("queued", 42))
        self.assertTrue(session.holds_alerts)
        again, enqueue = self.start()  # still queued: the same session, no second job
        self.assertEqual(again.pk, session.pk)
        enqueue.assert_not_called()

    def test_round_collects_and_waits_for_review(self):
        session, _ = self.start()
        self.run_round(session)
        session.refresh_from_db()
        self.assertEqual(session.status, "review", session.error)
        self.assertEqual(session.round, 1)
        self.assertEqual([r["name"] for r in session.results if r["ok"]], ["switches"])
        snapshot = session.snapshots.get()
        self.assertEqual((snapshot.purpose, snapshot.status), ("onboarding", "completed"))
        self.assertTrue(session.open_deviations().exists())
        self.assertEqual(session.history[0]["fixes"], len([d for d in session.open_deviations() if d.can_apply]))

    def test_no_covering_source_fails_with_reasons(self):
        self.source.targets_filter = {"name": [self.fx.sw2.name]}
        self.source.save()
        session, _ = self.start()
        self.run_round(session)
        session.refresh_from_db()
        self.assertEqual(session.status, "failed")
        self.assertIn("targets filter", session.error)
        self.assertTrue(session.is_active)  # can be retried

    def test_chosen_source_is_used_outside_its_targets(self):
        self.source.targets_filter = {"name": [self.fx.sw2.name]}
        self.source.save()
        session, _ = self.start(extra_sources=[self.source])
        self.run_round(session)
        session.refresh_from_db()
        self.assertEqual(session.status, "review", session.error)

    def test_nothing_to_fix_finishes(self):
        from ..engine import onboarding

        session, _ = self.start()
        with mock.patch.object(onboarding, "applicable", return_value=[]):
            self.run_round(session)
        session.refresh_from_db()
        self.assertEqual(session.status, "done")
        self.assertIsNotNone(session.finished)
        self.assertFalse(session.holds_alerts)

    def test_alerts_held_while_onboarding(self):
        from ..alerts.dispatch import rule_queryset
        from ..engine import onboarding
        from ..models import AlertRule

        session, _ = self.start()
        self.run_round(session)
        rule = AlertRule.objects.create(name="all")
        held = Deviation.objects.filter(device=self.sw1, informational=False)  # rules never send informational
        self.assertTrue(held.exists())
        self.assertFalse(rule_queryset(rule).filter(device=self.sw1).exists())
        onboarding.close(session)
        self.assertEqual(rule_queryset(rule).filter(device=self.sw1).count(), held.count())

    def test_hold_off(self):
        from ..models import Onboarding

        with drift_settings(onboarding_alert_hold_hours=0):
            session, _ = self.start()
        self.assertFalse(session.holds_alerts)
        self.assertFalse(Onboarding.holding().exists())

    def test_live_apply_starts_the_next_round_branch_apply_waits(self):
        from types import SimpleNamespace

        from ..engine import onboarding

        session, _ = self.start()
        self.run_round(session)
        session.refresh_from_db()
        branch_run = SimpleNamespace(status="completed", dry_run=False, target="branch")
        self.assertIsNone(onboarding.after_apply(session, branch_run))
        dry = SimpleNamespace(status="dry_run", dry_run=True, target="live")
        self.assertIsNone(onboarding.after_apply(session, dry))
        live = SimpleNamespace(status="completed", dry_run=False, target="live")
        with mock.patch("netbox_drift.jobs.OnboardJob.enqueue", return_value=SimpleNamespace(pk=43)) as enqueue:
            onboarding.after_apply(session, live)
        enqueue.assert_called_once()
        self.assertEqual(session.status, "queued")


@drift_settings()
class OnboardingViewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()
        self.client.force_login(self.user)
        self.source = make_source()

        def mutate(observations):
            observations.append({"type": "interface", "parent": "d0", "key": {"name": "ethernet1/1/9"},
                                 "data": {"enabled": True, "mtu": 1500}})
            observations.append({"type": "device", "ref": "rogue", "key": {"serial": "ZZZ999"},
                                 "data": {"hostname": "rogue-sw", "model": self.fx.device_type.model}})

        ingest_and_process(self.source, device_envelope(self.fx, key="v1", mutate=mutate))
        self.new_if = Deviation.objects.get(check_definition__slug="interface-undocumented")
        self.rogue = Deviation.objects.get(check_definition__slug="device-undocumented")

    def session(self, **kwargs):
        from django.utils import timezone

        from ..models import Onboarding

        defaults = {"status": "review", "round": 1, "hold_until": timezone.now() + timezone.timedelta(hours=1),
                    "history": [{"round": 1, "at": timezone.now().isoformat(), "status": "review", "fixes": 1,
                                 "sources": ["Test feed"]}],
                    "results": [{"source": self.source.pk, "name": "Test feed", "snapshot": None, "ok": True,
                                 "error": "", "observations": 3}]}
        return Onboarding.objects.create(device=self.fx.sw1, **{**defaults, **kwargs})

    def enqueue(self, pk=7):
        from types import SimpleNamespace

        return mock.patch("netbox_drift.jobs.OnboardJob.enqueue", return_value=SimpleNamespace(pk=pk))

    def test_list_shows_discovered_devices(self):
        response = self.client.get(reverse("plugins:netbox_drift:onboarding_list"))
        self.assertEqual(response.status_code, 200)
        html = response.content.decode()
        self.assertIn("Discovered, not in NetBox", html)
        self.assertIn("rogue-sw", html)
        self.assertIn(f"?pk={self.rogue.pk}&amp;onboard=1", html)

    def test_session_page(self):
        import re

        session = self.session()
        html = self.client.get(session.get_absolute_url()).content.decode()
        self.assertIn("Review and apply", html)
        self.assertIn(f'name="pk" value="{self.new_if.pk}"', html)
        self.assertIn("Interfaces", html)  # grouped by area
        boxes = re.findall(r'<input[^>]*type="checkbox"[^>]*>', html)
        self.assertTrue(boxes)
        self.assertEqual([b for b in boxes if "form-control" in b], [])

    def test_device_page_button(self):
        from ..models import Onboarding

        def start_url(device):
            return reverse("plugins:netbox_drift:onboarding_start", kwargs={"kind": "device", "pk": device.pk})

        new = Device.objects.create(name="new-sw", site=self.fx.site, device_type=self.fx.device_type,
                                    role=self.fx.role)
        self.assertIn(start_url(new), self.client.get(new.get_absolute_url()).content.decode())
        # sw1 is matched by the source's full run: scheduled runs collect it, so no button.
        sw1_page = self.client.get(self.fx.sw1.get_absolute_url()).content.decode()
        self.assertNotIn(start_url(self.fx.sw1), sw1_page)
        session = self.session()  # an active session: its status link, whatever else
        self.assertIn(session.get_absolute_url(), self.client.get(self.fx.sw1.get_absolute_url()).content.decode())
        closed = Onboarding.objects.create(device=new, status="closed")
        self.assertIn(start_url(new), self.client.get(new.get_absolute_url()).content.decode())  # closed early
        closed.status = "done"
        closed.save()
        self.assertNotIn(start_url(new), self.client.get(new.get_absolute_url()).content.decode())

    def test_start(self):
        from ..models import Onboarding

        with self.enqueue() as enqueue:
            response = self.client.post(reverse("plugins:netbox_drift:onboarding_start",
                                                kwargs={"kind": "device", "pk": self.fx.sw1.pk}))
        session = Onboarding.objects.get(device=self.fx.sw1)
        self.assertRedirects(response, session.get_absolute_url(), fetch_redirect_response=False)
        enqueue.assert_called_once()

    def test_apply_goes_to_review_and_back(self):
        session = self.session()
        response = self.client.post(reverse("plugins:netbox_drift:onboarding_apply", args=[session.pk]),
                                    {"pk": [self.new_if.pk]})
        self.assertEqual(response.status_code, 302)
        self.assertIn(f"onboarding={session.pk}", response.url)
        self.assertIn(f"pk={self.new_if.pk}", response.url)

        with self.enqueue(9) as enqueue:
            response = self.client.post(reverse("plugins:netbox_drift:deviation_review"), {
                "pk": [self.new_if.pk], "_apply": "1", "target": "live", "onboarding": session.pk,
                "return_url": session.get_absolute_url()})
        self.assertRedirects(response, session.get_absolute_url(), fetch_redirect_response=False)
        self.assertTrue(Interface.objects.filter(device=self.fx.sw1, name="ethernet1/1/9").exists())
        enqueue.assert_called_once()  # a live apply collects again
        session.refresh_from_db()
        self.assertEqual(session.status, "queued")

    def test_background_apply_returns_to_the_session(self):
        session = self.session()
        with mock.patch("netbox_drift.remediation.apply.should_background", return_value=True), \
                mock.patch("netbox_drift.jobs.RemediationJob.enqueue", return_value=SimpleNamespace(pk=31)) as job:
            response = self.client.post(reverse("plugins:netbox_drift:deviation_review"), {
                "pk": [self.new_if.pk], "_apply": "1", "target": "live", "onboarding": session.pk,
                "return_url": session.get_absolute_url()})
        self.assertRedirects(response, session.get_absolute_url(), fetch_redirect_response=False)
        self.assertEqual(job.call_args.kwargs["onboarding_id"], session.pk)
        page = self.client.get(session.get_absolute_url()).content.decode()
        self.assertIn("Applying fixes in", page)  # waits for the run, then the next round

    def test_onboard_a_discovered_device(self):
        from ..models import Onboarding

        prefix = f"{self.rogue.pk}__"
        with self.enqueue() as enqueue:
            response = self.client.post(reverse("plugins:netbox_drift:deviation_review"), {
                "pk": [self.rogue.pk], "_apply": "1", "target": "live", "onboard": "1",
                prefix + "device_type": self.fx.device_type.pk, prefix + "site": self.fx.site.pk,
                prefix + "role": self.fx.role.pk})
        created = Device.objects.get(name="rogue-sw")
        session = Onboarding.objects.get(device=created)
        self.assertRedirects(response, session.get_absolute_url(), fetch_redirect_response=False)
        enqueue.assert_called_once()


@drift_settings()
class OnboardingAPITests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        from rest_framework.test import APIClient

        super().setUp()
        self.user.is_superuser = True
        self.user.save()
        self.api = APIClient()
        self.api.force_authenticate(self.user)

    def url(self, name, *args):
        return reverse(f"plugins-api:netbox_drift-api:onboarding-{name}", args=args)

    def test_start_collect_close(self):
        from types import SimpleNamespace

        from ..models import Onboarding

        with mock.patch("netbox_drift.jobs.OnboardJob.enqueue", return_value=SimpleNamespace(pk=11)) as enqueue:
            response = self.api.post(self.url("start"), {"device": self.fx.sw1.pk}, format="json")
        self.assertEqual(response.status_code, 202, response.content)
        self.assertEqual(response.json()["device"]["id"], self.fx.sw1.pk)
        self.assertEqual(response.json()["status"], "queued")
        enqueue.assert_called_once()
        session = Onboarding.objects.get(device=self.fx.sw1)

        self.assertEqual(self.api.post(self.url("collect", session.pk)).status_code, 400)  # still queued
        Onboarding.objects.filter(pk=session.pk).update(status="review")
        with mock.patch("netbox_drift.jobs.OnboardJob.enqueue", return_value=SimpleNamespace(pk=12)):
            self.assertEqual(self.api.post(self.url("collect", session.pk)).status_code, 202)
        Onboarding.objects.filter(pk=session.pk).update(status="review")
        response = self.api.post(self.url("close", session.pk))
        self.assertEqual(response.json()["status"], "closed")
        self.assertFalse(response.json()["holds_alerts"])

        listed = self.api.get(self.url("list") + f"?device_id={self.fx.sw1.pk}")
        self.assertEqual(listed.json()["count"], 1)
        self.assertEqual(self.api.post(self.url("start"), {}, format="json").status_code, 400)

    def test_graphql(self):
        import json

        from ..models import Onboarding

        Onboarding.objects.create(device=self.fx.sw1, status="review", round=1)
        self.client.force_login(self.user)
        query = '{ drift_onboarding_list { id status round device { name } } }'
        data = self.client.post("/graphql/", data=json.dumps({"query": query}),
                                content_type="application/json").json()
        self.assertNotIn("errors", data, data)
        self.assertEqual(data["data"]["drift_onboarding_list"][0]["device"]["name"], self.fx.sw1.name)
