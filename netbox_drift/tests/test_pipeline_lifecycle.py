"""Deviation lifecycle: several sources, concurrent writers and snapshots handled out of order."""
import datetime

from django.utils import timezone

from utilities.testing import TestCase

from ..choices import DeviationStatusChoices as S
from ..models import Deviation, Snapshot
from .utils import Fixtures, device_envelope, drift_settings, find, ingest_and_process, make_source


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
