"""Deviation lifecycle: several sources, concurrent writers and snapshots handled out of order."""
import datetime
from unittest import mock

from django.db import connection
from django.test import TransactionTestCase
from django.utils import timezone

from utilities.testing import TestCase

from ..choices import DeviationStatusChoices as S
from ..engine import lifecycle
from ..engine.checks import Detection
from ..engine.processing import process_snapshot, source_lock
from ..ingestion.loader import create_snapshot
from ..models import Deviation, Snapshot, Suppression
from .utils import Fixtures, device_envelope, drift_settings, find, ingest_and_process, make_source, no_alert_jobs


def mtu(value):
    def mutate(obs):
        find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = value
    return mutate


@drift_settings()
class SeveralSourcesTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.a, self.b = make_source("Feed A"), make_source("Feed B")
        # Both report the wrong MTU.
        ingest_and_process(self.a, device_envelope(self.fx, key="a1", mutate=mtu(9000)))
        ingest_and_process(self.b, device_envelope(self.fx, key="b1", mutate=mtu(9000)))
        self.deviation = Deviation.objects.get(field="mtu")
        self.assertEqual(set(self.deviation.data_sources.all()), {self.a, self.b})
        self.iface = self.fx.iface(self.fx.sw1, "ethernet1/1/2")

    def agree(self, source, key):
        ingest_and_process(source, device_envelope(self.fx, key=key))
        self.deviation.refresh_from_db()

    def test_stays_open_until_no_source_reports_it(self):
        self.agree(self.a, "a2")
        self.assertEqual(self.deviation.status, S.OPEN)
        self.assertEqual(list(self.deviation.data_sources.all()), [self.b])
        self.agree(self.b, "b2")
        self.assertEqual(self.deviation.status, S.RESOLVED)

    def test_a_disabled_source_does_not_hold_it_open(self):
        type(self.b).objects.filter(pk=self.b.pk).update(enabled=False)
        self.agree(self.a, "a2")
        self.assertEqual(self.deviation.status, S.RESOLVED)

    def test_a_source_that_stopped_running_does_not_hold_it_open(self):
        Snapshot.objects.filter(data_source=self.b).update(started=timezone.now() - datetime.timedelta(days=30))
        self.agree(self.a, "a2")
        self.assertEqual(self.deviation.status, S.RESOLVED)

    def test_one_source_confirms_an_applied_fix(self):
        Deviation.objects.filter(pk=self.deviation.pk).update(status=S.APPLIED)
        self.agree(self.a, "a2")
        self.assertEqual(self.deviation.status, S.RESOLVED)


@drift_settings()
class ConcurrencyTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.source = make_source()

    def test_deviation_created_by_another_worker_meanwhile(self):
        from django.db.models import QuerySet

        detection = Detection(kind="mismatch", object_type="interface", key_str="race", name="Port", field="mtu")
        other = lifecycle.record(detection, source=make_source("Other worker"))
        real, calls = QuerySet.first, []

        def first(queryset):
            if queryset.model is Deviation:
                calls.append(1)
                if len(calls) == 1:
                    return None  # not there yet when this worker looks; there by the time it inserts
            return real(queryset)

        with mock.patch.object(QuerySet, "first", first):
            deviation = lifecycle.record(detection, source=self.source)
        self.assertEqual(deviation.pk, other.pk)
        self.assertEqual(deviation.occurrences, other.occurrences + 1)
        self.assertEqual(deviation.data_sources.count(), 2)

    def queue(self, key, mutate=None, **kwargs):
        return create_snapshot(self.source, device_envelope(self.fx, key=key, mutate=mutate, **kwargs))[0]

    def process(self, snapshot):
        with no_alert_jobs():
            process_snapshot(snapshot)
        snapshot.refresh_from_db()

    def test_older_snapshot_processed_last_changes_nothing(self):
        def old_state(obs):
            mtu(9000)(obs)
            obs.append({"type": "vlan", "parent": "d0", "key": {"vid": 999}, "data": {"name": "GONE"}})

        for complete in (True, False):
            with self.subTest(complete=complete):
                old = self.queue(f"old-{complete}", old_state if complete else mtu(9000), complete=complete)
                new = self.queue(f"new-{complete}", complete=complete)
                self.process(new)
                self.process(old)
                self.assertEqual(old.status, "completed")
                self.assertIn(f"Snapshot #{new.pk}", old.warnings[0]["message"])
                self.assertFalse(Deviation.objects.filter(status__in=S.ACTIVE).exists())
                self.assertTrue(old.observations.filter(matched_id__isnull=False).exists())

    def test_older_snapshot_does_not_resolve_newer_findings(self):
        old, new = self.queue("old"), self.queue("new", mtu(9000))
        self.process(new)
        self.process(old)
        self.assertEqual(Deviation.objects.get(field="mtu").status, S.OPEN)

    def test_older_snapshot_of_other_objects_is_still_compared(self):
        def only(ref):
            def mutate(obs):
                mtu_of = [o for o in obs if o["key"].get("name") == "ethernet1/1/2" and o["parent"] == ref]
                mtu_of[0]["data"]["mtu"] = 9000
                obs[:] = [o for o in obs if o.get("ref", "").startswith(ref) or o.get("parent", "").startswith(ref)]
            return mutate

        old = self.queue("sw1", only("d0"), complete=False)
        new = self.queue("sw2", only("d1"), complete=False)
        self.process(new)
        self.process(old)
        self.assertEqual(Deviation.objects.filter(field="mtu", status=S.OPEN).count(), 2)

    def test_refresh_suppressions_keeps_a_status_changed_meanwhile(self):
        ingest_and_process(self.source, device_envelope(self.fx, key="a", mutate=mtu(9000)))
        deviation = Deviation.objects.get(field="mtu")
        suppression = Suppression.objects.create(name="MTU", field="mtu", reason="Expected")
        Deviation.objects.filter(pk=deviation.pk).update(status=S.OPEN, suppression=None)
        real = lifecycle.SuppressionIndex.match

        def applied_meanwhile(index, candidate):
            Deviation.objects.filter(pk=deviation.pk).update(status=S.APPLIED)
            return real(index, candidate)

        with mock.patch.object(lifecycle.SuppressionIndex, "match", applied_meanwhile):
            lifecycle.refresh_suppressions()
        deviation.refresh_from_db()
        self.assertEqual(deviation.status, S.APPLIED)
        Deviation.objects.filter(pk=deviation.pk).update(status=S.OPEN)
        lifecycle.refresh_suppressions()
        deviation.refresh_from_db()
        self.assertEqual((deviation.status, deviation.suppression), (S.SUPPRESSED, suppression))


@drift_settings()
class SourceLockTests(TransactionTestCase):
    def test_one_snapshot_of_a_source_at_a_time(self):
        import threading

        seen = []

        def try_both():
            try:
                for source_id in (1, 2):
                    with source_lock(source_id, wait=False) as held:
                        seen.append(held)
            finally:
                connection.close()

        with source_lock(1):
            thread = threading.Thread(target=try_both)
            thread.start()
            thread.join()
        self.assertEqual(seen, [False, True])
