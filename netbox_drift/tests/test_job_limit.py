"""RQ raises its time limit once, inside whatever is running: a handler that swallowed it would let a job run on for ever."""
from unittest import mock

from rq.timeouts import JobTimeoutException

from core.models import ObjectType
from dcim.models import Device
from utilities.testing import TestCase

from ..alerts import dispatch, system
from ..choices import AlertModeChoices, AlertTriggerChoices, SnapshotStatusChoices
from ..engine import collect_now, compliance
from ..engine.checks import Evaluator
from ..ingestion.loader import create_snapshot
from ..models import AlertRule, ComplianceRule
from .utils import Fixtures, device_envelope, drift_settings, ingest_and_process, make_source

LIMIT = JobTimeoutException("too long")


@drift_settings()
class JobLimitTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def test_processing(self):
        with mock.patch.object(Evaluator, "eval_device", side_effect=LIMIT), self.assertRaises(JobTimeoutException):
            ingest_and_process(make_source(), device_envelope(self.fx))

    def test_collect_now_closes_the_snapshot_and_stops(self):
        source = make_source()
        snapshot, _ = create_snapshot(source, device_envelope(self.fx))
        with mock.patch.object(collect_now, "collecting_sources", return_value=[source]), \
                mock.patch("netbox_drift.collectors.run_collector", return_value=snapshot), \
                mock.patch("netbox_drift.engine.processing.process_snapshot", side_effect=LIMIT), \
                self.assertRaises(JobTimeoutException):
            self.user.is_superuser = True
            self.user.save()
            collect_now.run_collection(Device.objects.first(), user=self.user)
        snapshot.refresh_from_db()
        self.assertEqual(snapshot.status, SnapshotStatusChoices.FAILED)

    def test_alerts(self):
        AlertRule.objects.create(name="Now", mode=AlertModeChoices.IMMEDIATE, triggers=[AlertTriggerChoices.ESCALATION])
        AlertRule.objects.create(name="Daily", mode=AlertModeChoices.DIGEST)
        for name, run in (("_locked", dispatch.dispatch_immediate), ("_escalate_rule", dispatch.escalate)):
            with self.subTest(name), mock.patch.object(dispatch, name, side_effect=LIMIT), \
                    self.assertRaises(JobTimeoutException):
                run()
        with self.subTest("digest"), mock.patch.object(dispatch, "escalate", return_value=0), \
                mock.patch.object(dispatch, "_locked", side_effect=LIMIT), \
                mock.patch.object(dispatch, "dispatch_immediate", return_value={}), \
                self.assertRaises(JobTimeoutException):
            dispatch.dispatch_due()
        with self.subTest("system"), mock.patch.object(system, "check_sources", side_effect=LIMIT), \
                self.assertRaises(JobTimeoutException):
            system.dispatch_system()

    def test_compliance_rules(self):
        ComplianceRule.objects.create(name="Any", object_type=ObjectType.objects.get_for_model(Device), enabled=True)
        with mock.patch.object(compliance, "evaluate_rule", side_effect=LIMIT), \
                self.assertRaises(JobTimeoutException):
            compliance.evaluate_all()
