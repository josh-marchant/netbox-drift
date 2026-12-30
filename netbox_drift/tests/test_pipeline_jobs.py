"""Scheduler: lost jobs and snapshots are recovered, and one failing part doesn't stop the others."""
import datetime
import uuid
from types import SimpleNamespace
from unittest import mock

from django.db import connection
from django.utils import timezone

from core.models import Job, ObjectType
from utilities.testing import TestCase

from .. import jobs
from ..ingestion.loader import create_snapshot
from ..models import DataSource, Snapshot
from .utils import Fixtures, device_envelope, drift_settings, make_source


def rq(status, timeout=600):
    return SimpleNamespace(get_status=lambda: SimpleNamespace(value=status), timeout=timeout)


def ago(**kwargs):
    return timezone.now() - datetime.timedelta(**kwargs)


def make_job(name, obj, status="running", started=None, created=None):
    job = Job.objects.create(name=name, object_type=ObjectType.objects.get_for_model(obj), object_id=obj.pk,
                             status=status, started=started, job_id=uuid.uuid4())
    Job.objects.filter(pk=job.pk).update(created=created or started or timezone.now())
    return job


def run_scheduler():
    job = Job.objects.create(name=jobs.SchedulerJob.name, status="running", job_id=uuid.uuid4())
    runner = jobs.SchedulerJob(job)
    with mock.patch("netbox_drift.alerts.dispatch.dispatch_due", return_value={}) as due, \
            mock.patch("netbox_drift.alerts.system.dispatch_system", return_value={}) as system:
        try:
            runner.run()
        finally:
            runner.sent = due.called and system.called
    return runner


@drift_settings()
class LostCollectionTests(TestCase):
    def setUp(self):
        super().setUp()
        self.source = DataSource.objects.create(name="vCenter", type="vcenter", schedule_type="interval",
                                                schedule_interval=60, parameters={"host": "vc.example.com"})
        patcher = mock.patch.object(jobs.CollectJob, "enqueue_for")
        self.enqueue = patcher.start()
        self.addCleanup(patcher.stop)

    def schedule(self, rq_job):
        with mock.patch.object(jobs, "_rq_job", return_value=rq_job):
            run_scheduler()
        self.source.refresh_from_db()

    def test_live_jobs_still_block(self):
        for status, started, rq_job in (("running", ago(minutes=5), rq("started")),
                                        ("running", ago(minutes=5), None),
                                        ("pending", None, rq("queued")),
                                        ("running", ago(hours=5), rq("started", timeout=6 * 3600))):
            with self.subTest(status=status, rq_job=rq_job):
                DataSource.objects.update(next_run=None)
                job = make_job("Drift: collect", self.source, status, started, created=started or ago(days=2))
                self.schedule(rq_job)
                self.enqueue.assert_not_called()
                job.refresh_from_db()
                self.assertEqual(job.status, status)
                self.assertEqual(self.source.last_error, "")
                job.delete()

    def test_lost_jobs_are_closed_and_the_source_is_collected_again(self):
        for status, started, rq_job, reason in (
                ("running", ago(hours=1), rq("started"), "time limit of 10 minutes"),
                ("running", ago(minutes=1), rq("failed"), "worker stopped"),
                ("running", ago(hours=1), None, "no longer in the job queue"),
                ("pending", None, None, "no longer in the job queue")):
            with self.subTest(reason):
                DataSource.objects.update(next_run=None, last_error="", consecutive_failures=0)
                self.enqueue.reset_mock()
                job = make_job("Drift: collect", self.source, status, started, created=started or ago(hours=1))
                self.schedule(rq_job)
                self.enqueue.assert_called_once()
                job.refresh_from_db()
                self.assertEqual(job.status, "errored")
                self.assertIn(reason, job.error)
                self.assertIn(reason, self.source.last_error)
                self.assertEqual(self.source.consecutive_failures, 1)


@drift_settings()
class LostSnapshotTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.source = make_source()

    def snapshot(self, status, job=None, **age):
        snapshot, _ = create_snapshot(self.source, device_envelope(self.fx, key=uuid.uuid4().hex))
        Snapshot.objects.filter(pk=snapshot.pk).update(status=status, last_updated=ago(**age),
                                                       job_id=job.pk if job else None)
        return snapshot

    def recover(self, rq_job=None):
        with mock.patch.object(jobs, "_rq_job", return_value=rq_job), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing") as queue:
            summary = jobs.recover_snapshots(timezone.now())
        return summary, queue

    def test_abandoned_upload(self):
        old, recent = self.snapshot("open", hours=30), self.snapshot("open", hours=2)
        self.assertEqual(self.recover()[0], {"aborted": 1, "requeued": 0, "failed": 0})
        old.refresh_from_db()
        recent.refresh_from_db()
        self.assertEqual((old.status, recent.status), ("aborted", "open"))
        self.assertIn("nothing was uploaded", old.warnings[0]["message"])

    def test_processing_without_a_worker(self):
        from ..engine import processing

        snapshot = self.snapshot("processing", minutes=1)
        worker = connection.copy()  # its worker is still at it, on a connection of its own
        try:
            with worker.cursor() as cursor:
                cursor.execute("SELECT pg_advisory_lock(%s, %s)", [processing.PROCESSING_LOCK, self.source.pk])
            with processing.source_lock(self.source.pk, wait=False) as held:
                self.assertFalse(held)
            self.assertEqual(self.recover()[0]["failed"], 0)
        finally:
            with worker.cursor() as cursor:  # closing isn't enough: a pooled connection stays open, with its lock
                cursor.execute("SELECT pg_advisory_unlock_all()")
        with processing.source_lock(self.source.pk) as held, worker.cursor() as cursor:
            self.assertTrue(held)
            cursor.execute("SELECT pg_try_advisory_lock(%s, %s)", [processing.PROCESSING_LOCK, self.source.pk])
            self.assertFalse(cursor.fetchone()[0])
        worker.close()
        self.assertEqual(self.recover()[0]["failed"], 1)
        snapshot.refresh_from_db()
        self.assertEqual(snapshot.status, "failed")
        self.assertIn("Reprocess", snapshot.errors[-1]["message"])

    def test_queued(self):
        live = make_job("Drift: process snapshot", self.source, "pending")
        self.snapshot("queued", job=live, hours=30)
        summary, queue = self.recover(rq("queued"))  # waiting its turn, however long
        self.assertEqual(summary, {"aborted": 0, "requeued": 0, "failed": 0})
        self.snapshot("queued", minutes=1)  # may not have its job yet
        never = self.snapshot("queued", hours=1)  # its job was never queued
        summary, queue = self.recover(rq("queued"))
        self.assertEqual(summary["requeued"], 1)
        self.assertEqual(queue.call_args.args[0], never)
        Snapshot.objects.exclude(job_id=live.pk).delete()
        Job.objects.filter(pk=live.pk).update(created=ago(hours=30))
        self.assertEqual(self.recover(None)[0]["failed"], 1)  # lost, and too old to be worth processing
        live.refresh_from_db()
        self.assertEqual(live.status, "errored")

    def test_finished_snapshot_is_not_processed_again(self):
        snapshot = self.snapshot("queued", minutes=0)
        waiting = jobs.ProcessSnapshotJob(make_job("Drift: process snapshot", snapshot))

        def finished_by_another_worker(source_id, wait=True):
            Snapshot.objects.filter(pk=snapshot.pk).update(status="completed")
            return mock.MagicMock()

        with mock.patch("netbox_drift.engine.processing.source_lock", side_effect=finished_by_another_worker), \
                mock.patch("netbox_drift.engine.processing.process_snapshot") as process:
            waiting.run(snapshot_id=snapshot.pk)
        process.assert_not_called()


@drift_settings()
class SchedulerPartsTests(TestCase):
    def test_a_failing_part_does_not_stop_the_others(self):
        for name in ("Bad", "Good"):
            DataSource.objects.create(name=name, type="vcenter", schedule_type="interval", schedule_interval=60)
        started = []

        def enqueue(source, **kwargs):
            if source.name == "Bad":
                raise ValueError("broken")
            started.append(source.name)

        runner = {}
        real = jobs.SchedulerJob.__init__

        def keep(instance, job):
            real(instance, job)
            runner["it"] = instance

        with mock.patch.object(jobs.CollectJob, "enqueue_for", side_effect=enqueue), \
                mock.patch.object(jobs.SchedulerJob, "__init__", keep), \
                mock.patch("netbox_drift.engine.lifecycle.refresh_suppressions", side_effect=ValueError("broken")), \
                self.assertRaisesRegex(RuntimeError, "2 part.*Scheduling Bad.*Refreshing suppressions"):
            run_scheduler()
        self.assertEqual(started, ["Good"])
        self.assertTrue(runner["it"].sent)
        self.assertIsNotNone(runner["it"].job.data)
