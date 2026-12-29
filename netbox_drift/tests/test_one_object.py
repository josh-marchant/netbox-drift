"""Collecting one device or VM now (Collect now), without disturbing the source's full runs."""
from unittest import mock

from dcim.models import Device, VirtualChassis
from django.contrib.contenttypes.models import ContentType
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
        DataSource.objects.create(name="b-filtered", type="devices",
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
class CollectionTests(TestCase):
    """engine/collect_now.run_collection: what CollectObjectJob does."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.source = DataSource.objects.create(name="switches", type="devices", authoritative=True,
                                                targets_filter={"site": [self.fx.site.slug]}, timeout=10)
        CredentialAssignment.objects.create(credential=credential("site"), scope=self.fx.site)
        self.sw1 = Device.objects.get(pk=self.fx.sw1.pk)
        self.user.is_superuser = True  # collections only use sources their user may run
        self.user.save()

    def collect(self, extra_source_ids=()):
        from ..engine.collect_now import run_collection

        with mock.patch("netmiko.ConnectHandler", return_value=FakeConnection(os10_outputs())), \
                mock.patch("netbox_drift.alerts.dispatch.schedule_immediate"):
            return run_collection(self.sw1, extra_source_ids, user=self.user)

    def test_collects_from_each_covering_source(self):
        from ..models import Snapshot

        data = self.collect()
        self.assertNotIn("error", data)
        self.assertEqual([r["name"] for r in data["results"] if r["ok"]], ["switches"])
        snapshot = Snapshot.objects.get(pk=data["results"][0]["snapshot"])
        self.assertEqual((snapshot.purpose, snapshot.status, snapshot.complete), ("onboarding", "completed", False))
        self.assertEqual(snapshot.get_purpose_display(), "One object")
        self.assertEqual(data["fixes"], len([d for d in Deviation.objects.filter(device=self.sw1, status="open")
                                             if d.can_apply]))

    def test_no_covering_source_says_why(self):
        self.source.targets_filter = {"name": [self.fx.sw2.name]}
        self.source.save()
        data = self.collect()
        self.assertIn("targets filter", data["error"])
        self.assertEqual(data["results"], [])

    def test_chosen_source_is_used_outside_its_targets(self):
        self.source.targets_filter = {"name": [self.fx.sw2.name]}
        self.source.save()
        data = self.collect(extra_source_ids=[self.source.pk])
        self.assertNotIn("error", data)
        self.assertTrue(data["results"][0]["ok"])
