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
        self.assertContains(page, "with 1 interface")
        self.assertContains(page, "Add by address")
        device = Deviation.objects.get(check_definition__slug="device-undocumented")
        review = self.client.get(reverse("plugins:netbox_drift:deviation_review") + f"?pk={device.pk}")
        self.assertEqual(len(review.context["deviations"]), 2)

    def page(self, **params):
        from django.urls import reverse

        return self.client.get(reverse("plugins:netbox_drift:discovered"), params)

    @staticmethod
    def names(page):
        return sorted(row.record.name for row in page.context["table"].page.object_list)

    def found(self, name, slug="device-undocumented", sources=(), **kwargs):
        from ..models import CheckDefinition

        deviation = Deviation.objects.create(
            name=name, key_str=name, fingerprint=uuid.uuid4().hex, kind="undocumented", object_type="device",
            check_definition=CheckDefinition.objects.get(slug=slug), **kwargs)
        deviation.data_sources.set(sources)
        return deviation

    def test_tabs_split_what_was_found(self):
        switches = make_source("switches", type="devices")
        meraki = make_source("dashboard", type="meraki")
        self.found("wrong-serial", sources=[switches])
        self.found("both", sources=[switches, meraki])
        self.found("no-source")
        self.found("vm-1", slug="vm-undocumented")
        page = self.page()
        self.assertEqual(page.context["tab"].key, "devices")
        self.assertEqual(self.names(page), ["both", "new-sw", "no-source"])
        self.assertContains(page, "Source removed")
        self.assertEqual({t["tab"].key: t["count"] for t in page.context["tabs"]},
                         {"devices": 3, "vms": 1, "hosts": 0, "mismatched": 1})  # no empty Clusters tab
        page = self.page(discovered="mismatched")
        self.assertEqual(self.names(page), ["wrong-serial"])
        for text in ("Add to NetBox</a>", "Add selected to NetBox", "Review fixes"):
            self.assertNotContains(page, text)
        self.assertEqual(self.names(self.page(discovered="vms")), ["vm-1"])

    def test_opens_on_the_first_tab_with_something_to_do(self):
        Deviation.objects.filter(check_definition__slug="device-undocumented").update(status="acknowledged")
        self.found("vm-1", slug="vm-undocumented")
        self.assertEqual(self.page().context["tab"].key, "vms")
        Deviation.objects.filter(name="vm-1").update(status="dismissed")
        self.assertEqual(self.page().context["tab"].key, "devices")

    def test_show_and_filters(self):
        source = make_source("dashboard", type="meraki")
        self.found("acked", status="acknowledged", assigned_to=self.user)
        self.found("here", site=self.fx.site, sources=[source])
        self.found("gone", status="dismissed")
        self.assertEqual(self.names(self.page()), ["here", "new-sw"])
        self.assertEqual(self.names(self.page(state="all")), ["here", "new-sw"])
        acked = self.page(discovered="devices", state="acknowledged")
        self.assertEqual(self.names(acked), ["acked"])
        self.assertContains(acked, self.user.username)
        self.assertEqual(self.names(self.page(site_id=self.fx.site.pk)), ["here"])
        self.assertEqual(self.names(self.page(data_source_id=source.pk)), ["here"])
        self.assertEqual(self.names(self.page(q="new-")), ["new-sw"])
        self.assertContains(self.page(q="nothing-like-it"), "matches these filters")

    def test_every_row_can_be_reached_and_selected(self):
        for n in range(30):
            self.found(f"extra-{n:02}")
        self.found("other-tab", slug="vm-undocumented")
        first, second = self.page(per_page=25), self.page(per_page=25, page=2)
        self.assertEqual((len(self.names(first)), len(self.names(second))), (25, 6))
        self.assertContains(first, 'id="select-all"')
        # "Select all matching" posts _all to the bulk button's URL: this tab and its filters only.
        url = next(part for part in first.content.decode().replace("&amp;", "&").split('formaction="')
                   if "/acknowledge/" in part.split('"')[0]).split('"')[0]
        self.assertIn("discovered=devices", url)
        confirm = self.client.post(url, {"_all": "1"})
        self.assertEqual(confirm.context["count"], 31)

    def test_breakdown_matches_the_review(self):
        from ..engine.discovered import breakdown_text, fix_breakdown
        from ..views.deviations import with_related_fixes

        def fix(name, parent=None, model="dcim.interface", action="create", **kwargs):
            return self.found(name, proposed_change={"action": action, "model": model}, depends_on=parent, **kwargs)

        cluster = fix("cluster", model="virtualization.cluster")
        one, two = fix("one", cluster, "dcim.device"), fix("two", cluster, "dcim.device")
        port = fix("port", one)
        fix("address", port, "ipam.ipaddress")
        fix("cable", port, "dcim.cable", "connect")
        fix("tied", port, "dcim.interface", "identify_port")
        closed = fix("closed", one, status="dismissed")
        fix("behind-closed", closed)
        self.found("no-fix", depends_on=one)
        alone = fix("alone", model="dcim.device")
        pks = [one.pk, two.pk, alone.pk, port.pk]
        with self.assertNumQueries(4):  # two for the rows, then one per level: not per row
            found = fix_breakdown(pks, Deviation.objects.all())
        for pk in pks:
            self.assertEqual(sum(found[pk].values()), len(with_related_fixes([pk], Deviation.objects.all())) - 1)
        self.assertEqual(breakdown_text(found[alone.pk]), "")
        text = breakdown_text(found[one.pk])
        for part in ("1 interface", "1 IP address", "1 cable", "1 device", "1 cluster", "1 other change"):
            self.assertIn(part, text)

    def test_not_reported_lately(self):
        from ..engine.discovered import not_reported

        now = timezone.now()
        hourly = make_source("hourly", type="meraki", schedule_type="interval", schedule_interval=60)
        manual = make_source("manual", type="external", schedule_type="manual")
        self.assertEqual(not_reported(now, [], now), "Source removed")
        self.assertEqual(not_reported(now - timedelta(hours=2), [hourly], now), "")
        self.assertEqual(not_reported(now - timedelta(hours=3), [hourly], now), "Not reported lately")
        self.assertEqual(not_reported(now - timedelta(hours=3), [hourly, manual], now), "")
        self.assertEqual(not_reported(now - timedelta(days=8), [hourly, manual], now), "Not reported lately")
        self.found("quiet", sources=[hourly], last_seen=now - timedelta(days=1))
        self.assertContains(self.page(q="quiet"), "Not reported lately")

    def test_view_only_user_gets_no_actions(self):
        self.user.is_superuser = False
        self.user.save()
        self.add_permissions("netbox_drift.view_deviation")
        page = self.page()
        self.assertContains(page, "new-sw")
        for text in ("deviations/review/", "/acknowledge/", "/dismiss/", "/suppress/", "Add by address</a>"):
            self.assertNotContains(page, text)

    def test_empty_tab_offers_a_data_source(self):
        from ..models import DataSource

        page = self.page(discovered="hosts")
        self.assertContains(page, "No answering hosts waiting")
        self.assertContains(page, "?type=addresses")
        DataSource.objects.create(name="sweep", type="addresses")
        self.assertNotContains(self.page(discovered="hosts"), "?type=addresses")

    def test_export_has_no_buttons(self):
        body = self.client.get(self.page().request["PATH_INFO"], {"export": "table"}).content.decode()
        self.assertIn("new-sw", body)
        self.assertNotIn("<", body)
