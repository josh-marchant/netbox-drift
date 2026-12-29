"""How long a source's data counts, what an external source may call missing, and the time limits of long jobs."""
import datetime
from unittest import mock

from django.core.exceptions import ValidationError
from django.utils import timezone

from dcim.models import Region
from utilities.testing import TestCase
from virtualization.models import Cluster, ClusterType, VirtualMachine

from ..constants import LONG_JOB_SECONDS, clear_settings_cache, source_stale_after
from ..choices import DeviationStatusChoices as S
from ..engine import coverage
from ..forms.settings import DriftSettingsForm
from ..ingestion.loader import create_snapshot, queue_processing
from ..jobs import CollectJob
from ..models import DataSource, Deviation, DriftSettings, Snapshot
from .utils import Fixtures, device_envelope, drift_settings, ingest_and_process, make_source


def save_days(days):
    row = DriftSettings.load()
    row.source_stale_days = days
    row.save()
    clear_settings_cache()


class SourceTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        clear_settings_cache()
        self.addCleanup(clear_settings_cache)


@drift_settings()
class StaleSourceTests(SourceTestCase):
    def observed_mtu(self, days_old):
        """What Drift goes by when a preferred source said 9100 `days_old` days ago and another now says 1400."""
        Snapshot.objects.all().delete()
        Deviation.objects.all().delete()
        DataSource.objects.all().delete()
        for name, priority, mtu, age in (("high", 500, 9100, days_old), ("low", 100, 1400, 0)):
            envelope = device_envelope(self.fx)
            for obs in envelope["observations"]:
                if obs["type"] == "interface":
                    obs["data"]["mtu"] = mtu
            snapshot = ingest_and_process(make_source(name, priority=priority), envelope)
            Snapshot.objects.filter(pk=snapshot.pk).update(started=timezone.now() - datetime.timedelta(days=age))
        self.assertTrue(Deviation.objects.filter(data_sources__name="low").exists())
        return {d.field_diffs["mtu"]["observed"] for d in Deviation.objects.filter(data_sources__name="low")
                if "mtu" in d.field_diffs}

    def test_priority_stops_counting(self):
        self.assertEqual(self.observed_mtu(6), {9100})
        self.assertEqual(self.observed_mtu(8), {1400})

    def test_configurable(self):
        save_days(30)
        self.assertEqual(self.observed_mtu(8), {9100})
        save_days(2)
        self.assertEqual(self.observed_mtu(3), {1400})

    def test_setting(self):
        self.assertEqual(source_stale_after(), datetime.timedelta(days=7))
        with drift_settings(source_stale_days=21):
            self.assertEqual(source_stale_after(), datetime.timedelta(days=21))
        save_days(3)
        self.assertEqual(source_stale_after(), datetime.timedelta(days=3))
        with self.assertRaises(ValidationError):
            DriftSettings(source_stale_days=0).full_clean()
        self.assertEqual(DriftSettingsForm(instance=DriftSettings.load()).initial["source_stale_days"], 3)


@drift_settings(missing_grace_snapshots=1)
class ExternalVMsTests(SourceTestCase):
    def setUp(self):
        super().setUp()
        self.source = make_source()
        cluster = Cluster.objects.create(name="Prod", type=ClusterType.objects.create(name="k", slug="k"))
        self.vm = VirtualMachine.objects.create(name="app-1", cluster=cluster, site=self.fx.site, status="active")

    def send(self):
        return ingest_and_process(self.source, {
            "schema_version": "1.0", "collector": {"name": "t", "version": "1"},
            "collected_at": timezone.now().isoformat(),
            "scope": {"clusters": ["Prod"], "object_types": ["cluster", "virtual_machine"], "complete": True},
            "observations": [{"type": "cluster", "key": {"name": "Prod"}, "data": {}}]})

    def missing(self):
        return Deviation.objects.filter(kind="missing", object_type="virtual_machine", status=S.OPEN)

    def test_needs_a_coverage(self):
        snapshot = self.send()
        self.assertFalse(self.missing().exists())
        self.assertIn("set a Coverage", str(snapshot.warnings))
        self.source.scope_sites.add(self.fx.site)
        snapshot = self.send()
        self.assertEqual([d.netbox_object for d in self.missing()], [self.vm])
        self.assertNotIn("set a Coverage", str(snapshot.warnings))
        self.source.scope_sites.clear()  # one raised before is closed, not left open for ever
        self.send()
        self.assertFalse(self.missing().exists())

    def test_a_region_without_sites_covers_nothing(self):
        self.source.scope_regions.add(Region.objects.create(name="Empty", slug="empty"))
        self.assertIsNone(coverage.vm_candidates(self.source, {"clusters": ["Prod"]}))


@drift_settings()
class JobLimitTests(SourceTestCase):
    def test_long_jobs(self):
        source = DataSource.objects.create(name="vc", type="vcenter", parameters={"host": "vc.example.com"})
        with mock.patch.object(CollectJob, "enqueue") as enqueue:
            CollectJob.enqueue_for(source)
        self.assertEqual(enqueue.call_args.kwargs["job_timeout"], LONG_JOB_SECONDS)
        snapshot, _ = create_snapshot(make_source(), device_envelope(self.fx))
        with mock.patch("netbox_drift.jobs.ProcessSnapshotJob.enqueue") as enqueue:
            enqueue.return_value.pk = None
            queue_processing(snapshot)
        self.assertEqual(enqueue.call_args.kwargs["job_timeout"], LONG_JOB_SECONDS)
