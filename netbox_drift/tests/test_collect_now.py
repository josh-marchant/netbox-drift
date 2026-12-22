"""Collect now: the Drift card, the collection job, the check after applying and the quiet period for new objects."""
import uuid
from datetime import timedelta
from types import SimpleNamespace
from unittest import mock

from django.utils import timezone

from core.models import Job
from utilities.testing import TestCase

from ..engine import collect_now
from ..models import Deviation, Snapshot
from .utils import Fixtures, device_envelope, drift_settings, find, ingest_and_process, make_source


def fake_enqueue(**kwargs):
    assert "instance" not in kwargs  # NetBox refuses jobs on devices and VMs: collect() links the job itself
    return Job.objects.create(name="Drift: collect one object", status="pending", job_id=uuid.uuid4())


@drift_settings()
class CollectNowTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()
        self.client.force_login(self.user)

    def test_one_collection_at_a_time(self):
        with mock.patch("netbox_drift.jobs.CollectObjectJob.enqueue", side_effect=fake_enqueue) as enqueue:
            first = collect_now.collect(self.fx.sw1, self.user)
            again = collect_now.collect(self.fx.sw1, self.user)
        self.assertEqual(first.pk, again.pk)
        enqueue.assert_called_once()
        self.assertEqual(collect_now.running_job(self.fx.sw1).pk, first.pk)

    def test_queues_a_real_job_linked_to_the_device(self):
        # NetBox's Job.enqueue refuses a device as the job's object; collect() must still link it.
        with mock.patch("django_rq.get_queue"):
            job = collect_now.collect(self.fx.sw1, self.user)
        job.refresh_from_db()
        self.assertEqual((job.object_type.model, job.object_id), ("device", self.fx.sw1.pk))
        self.assertEqual(job.name, "Drift: collect one object")
        self.assertEqual(collect_now.running_job(self.fx.sw1).pk, job.pk)

    def test_only_devices_and_vms(self):
        with self.assertRaises(collect_now.CollectError):
            collect_now.collect(self.fx.site, self.user)

    def test_no_source_says_why(self):
        data = collect_now.run_collection(self.fx.sw1)
        self.assertIn("No data source can collect it", data["error"])
        self.assertEqual(data["results"], [])

    def test_collect_now_button_queues_and_card_shows_it(self):
        from django.urls import reverse

        page = self.client.get(self.fx.sw1.get_absolute_url())
        self.assertContains(page, 'id="drift-collection"')
        self.assertContains(page, "Collect now")
        with mock.patch("netbox_drift.jobs.CollectObjectJob.enqueue", side_effect=fake_enqueue):
            response = self.client.post(reverse("plugins:netbox_drift:collect_now", args=["device", self.fx.sw1.pk]))
        self.assertRedirects(response, self.fx.sw1.get_absolute_url(), fetch_redirect_response=False)
        page = self.client.get(self.fx.sw1.get_absolute_url())
        self.assertContains(page, "Collecting now")

    def test_check_after_applying_collects_what_the_run_touched(self):
        branch = SimpleNamespace(status="completed", dry_run=False, target="branch", results={})
        dry = SimpleNamespace(status="dry_run", dry_run=True, target="live", results={})
        self.assertEqual(collect_now.after_apply(branch), [])
        self.assertEqual(collect_now.after_apply(dry), [])
        run = mock.Mock(status="completed", dry_run=False, target="live", pk=7,
                        results={"1": {"ok": True, "action": "create", "model": "dcim.device", "pk": self.fx.sw2.pk}})
        run.deviations.select_related.return_value = [SimpleNamespace(device=self.fx.sw1, virtual_machine=None),
                                                      SimpleNamespace(device=self.fx.sw1, virtual_machine=None)]
        with mock.patch.object(collect_now, "collect", return_value="job") as collect:
            self.assertEqual(collect_now.after_apply(run, self.user), ["job", "job"])
        self.assertEqual({c.args[0] for c in collect.call_args_list}, {self.fx.sw1, self.fx.sw2})
        self.assertTrue(all(c.kwargs["after_run"] == 7 for c in collect.call_args_list))


@drift_settings()
class QuietPeriodTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        from ..models import AlertRule

        def mutate(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000

        self.snapshot = ingest_and_process(make_source(), device_envelope(self.fx, key="q", mutate=mutate))
        self.rule = AlertRule.objects.create(name="all")
        self.deviations = Deviation.objects.filter(device=self.fx.sw1, informational=False)
        self.assertTrue(self.deviations.exists())

    def alerted(self):
        from ..alerts.dispatch import rule_queryset

        return rule_queryset(self.rule).filter(device=self.fx.sw1).count()

    def test_quiet_until_hours_after_first_collection(self):
        self.assertEqual(self.alerted(), 0)
        Snapshot.objects.filter(pk=self.snapshot.pk).update(started=timezone.now() - timedelta(hours=25))
        self.assertEqual(self.alerted(), self.deviations.count())

    def test_no_quiet_period(self):
        with drift_settings(new_object_quiet_hours=0):
            self.assertEqual(self.alerted(), self.deviations.count())


@drift_settings()
class DiscoveredPageTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()
        self.client.force_login(self.user)

        def mutate(obs):
            obs.append({"type": "device", "ref": "new", "key": {"serial": "NEW123"},
                        "data": {"hostname": "new-sw", "model": self.fx.device_type.model}})
            obs.append({"type": "interface", "parent": "new", "key": {"name": "ethernet1/1/1"}, "data": {}})

        ingest_and_process(make_source(type="meraki"), device_envelope(self.fx, key="d", mutate=mutate))

    def test_add_to_netbox_reviews_the_device_and_what_it_carries(self):
        from django.urls import reverse

        page = self.client.get(reverse("plugins:netbox_drift:discovered"))
        self.assertContains(page, "Add to NetBox")
        self.assertContains(page, "with 1 more fix")
        self.assertContains(page, "Add by address")
        device = Deviation.objects.get(check_definition__slug="device-undocumented")
        review = self.client.get(reverse("plugins:netbox_drift:deviation_review") + f"?pk={device.pk}")
        self.assertEqual(len(review.context["deviations"]), 2)
