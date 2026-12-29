"""Object permissions on actions and related records, redirects and request input, seen by a limited user."""
from types import SimpleNamespace
from unittest import mock

from django.core import mail
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from core.models import ObjectType
from dcim.models import Device
from users.models import ObjectPermission
from utilities.testing import TestCase

from .. import models
from ..models import (
    AlertRecipient, AlertRule, ComplianceRule, Credential, CredentialAssignment, DataSource, Deviation,
    NotificationLog, Observation, RemediationRun, SiteMapping, Snapshot, Suppression,
)
from .utils import Fixtures, device_envelope, drift_settings, find, ingest_and_process, make_source

UI = "plugins:netbox_drift"
API = "plugins-api:netbox_drift-api"
NOTHING = {"pk": 0}


class LimitedUserCase(TestCase):
    """The test user starts with no permissions; allow() gives it some, optionally on some objects only."""

    def allow(self, model, *actions, **constraints):
        permission = ObjectPermission.objects.create(
            name=f"{model._meta.model_name} {'/'.join(actions)} {ObjectPermission.objects.count()}",
            actions=list(actions), constraints=constraints or None)
        permission.object_types.add(ObjectType.objects.get_for_model(model))
        permission.users.add(self.user)
        for cached in ("_object_perm_cache", "_perm_cache", "_user_perm_cache"):
            self.user.__dict__.pop(cached, None)

    def api(self, write=True):
        client = APIClient()
        client.force_authenticate(self.user, token=SimpleNamespace(write_enabled=write))
        return client

    def page(self, url, status=200):
        response = self.client.get(url)
        self.assertEqual(response.status_code, status, response.content[:500])
        return response


def rows(table):
    return [record.pk for record in table.data]


@drift_settings()
@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend", EXEMPT_VIEW_PERMISSIONS=[])
class ActionPermissionTests(LimitedUserCase):
    def setUp(self):
        super().setUp()
        self.mine = make_source("Mine", type="vcenter")
        self.other = make_source("Other", type="vcenter")

    def test_run_and_test_connection_follow_the_run_permission(self):
        self.allow(DataSource, "view")
        self.allow(DataSource, "run", name="Mine")
        job = SimpleNamespace(pk=1, get_absolute_url=lambda: "/jobs/1/")
        with mock.patch("netbox_drift.jobs.CollectJob.enqueue_for", return_value=job) as run, \
                mock.patch("netbox_drift.collectors.test_connection", return_value=(True, "ok")) as test:
            for source, code in ((self.mine, 202), (self.other, 404)):
                self.assertEqual(self.api().post(reverse(f"{API}:datasource-run", args=[source.pk])).status_code, code)
            for source, code in ((self.mine, 200), (self.other, 404)):
                self.assertEqual(self.api().post(reverse(f"{API}:datasource-test-connection", args=[source.pk]))
                                 .status_code, code)
            for name in ("datasource_run", "datasource_test"):
                for source, code in ((self.mine, 302), (self.other, 404)):
                    self.assertEqual(self.client.post(reverse(f"{UI}:{name}", args=[source.pk])).status_code, code)
        self.assertEqual({call.args[0] for call in run.call_args_list}, {self.mine})
        self.assertEqual({call.args[0] for call in test.call_args_list}, {self.mine})

    def test_a_run_permission_does_not_reach_sources_the_user_cannot_view(self):
        self.allow(DataSource, "view", name="Mine")
        self.allow(DataSource, "run")
        with mock.patch("netbox_drift.collectors.test_connection", return_value=(True, "ok")):
            url = reverse(f"{API}:datasource-test-connection", args=[self.other.pk])
            self.assertEqual(self.api().post(url).status_code, 404)

    def test_send_test_follows_the_test_permission(self):
        self.user.email = "me@example.com"
        self.user.save()
        mine, other = AlertRule.objects.create(name="Mine"), AlertRule.objects.create(name="Other")
        self.allow(AlertRule, "view")
        self.allow(AlertRule, "test", name="Mine")
        self.assertEqual(self.api().post(reverse(f"{API}:alertrule-send-test", args=[other.pk])).status_code, 404)
        self.assertEqual(self.client.post(reverse(f"{UI}:alertrule_test", args=[other.pk])).status_code, 404)
        self.assertEqual(len(mail.outbox), 0)
        self.assertEqual(self.api().post(reverse(f"{API}:alertrule-send-test", args=[mine.pk])).status_code, 200)
        self.assertEqual(self.client.post(reverse(f"{UI}:alertrule_test", args=[mine.pk])).status_code, 302)
        self.assertEqual(len(mail.outbox), 2)

    def test_every_action_needs_a_write_enabled_token(self):
        self.user.is_superuser = True
        self.user.email = "me@example.com"
        self.user.save()
        rule = AlertRule.objects.create(name="Rule")
        credential = Credential.objects.create(name="cred", type="http_basic", backend="local")
        external = make_source("Feed")
        for name, pk in (("alertrule-send-test", rule.pk), ("credential-test-access", credential.pk),
                         ("datasource-run", self.mine.pk), ("datasource-test-connection", self.mine.pk),
                         ("datasource-rotate-token", external.pk)):
            with self.subTest(name):
                response = self.api(write=False).post(reverse(f"{API}:{name}", args=[pk]))
                self.assertEqual(response.status_code, 403, response.content)
        self.assertEqual(len(mail.outbox), 0)

    def test_retry_only_sends_what_was_not_delivered(self):
        self.allow(NotificationLog, "view", "change")
        for status, sent in (("sent", 0), ("skipped", 0), ("failed", 1), ("retrying", 1)):
            with self.subTest(status):
                mail.outbox.clear()
                log = NotificationLog.objects.create(recipient="noc@example.com", mode="immediate", subject="s",
                                                     text_body="t", status=status)
                self.assertEqual(self.client.post(reverse(f"{UI}:notificationlog_retry", args=[log.pk])).status_code,
                                 302)
                self.assertEqual(len(mail.outbox), sent)

    def test_compliance_run_checks_its_input(self):
        self.allow(ComplianceRule, "view")
        self.allow(ComplianceRule, "change", name="Mine")
        mine = ComplianceRule.objects.create(name="Mine", object_type=ObjectType.objects.get_for_model(Device),
                                             condition_type="builtin", rule="x")
        other = ComplianceRule.objects.create(name="Other", object_type=ObjectType.objects.get_for_model(Device),
                                              condition_type="builtin", rule="x")
        url, listing = reverse(f"{UI}:compliancerule_run"), reverse(f"{UI}:compliancerule_list")
        with mock.patch("netbox_drift.jobs.ComplianceJob.enqueue", return_value=SimpleNamespace(pk=1)) as enqueue:
            for rule in ("abc", "²", "999999", other.pk):
                self.assertEqual(self.client.post(url, {"rule": rule}).status_code, 404, rule)
            enqueue.assert_not_called()
            self.assertRedirects(self.client.post(url, {"rule": mine.pk}), listing, fetch_redirect_response=False)
            self.assertEqual(enqueue.call_args.kwargs["rule_ids"], [mine.pk])
            self.client.post(url)
            self.assertIsNone(enqueue.call_args.kwargs["rule_ids"])
            for target, expected in (("https://example.com/", listing), ("//example.com/", listing),
                                     (mine.get_absolute_url(), mine.get_absolute_url())):
                self.assertRedirects(self.client.post(url, {"return_url": target}), expected,
                                     fetch_redirect_response=False)


@drift_settings()
@override_settings(EXEMPT_VIEW_PERMISSIONS=[])
class RelatedRecordTests(LimitedUserCase):
    """A page the user may open lists only the related records they may view, and counts only those."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()
        cls.source = make_source()

        def mutate(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000

        cls.s1 = ingest_and_process(cls.source, device_envelope(cls.fx, key="v1", mutate=mutate))
        cls.s2 = ingest_and_process(cls.source, device_envelope(cls.fx, key="v2", mutate=mutate))
        cls.mtu = Deviation.objects.get(field="mtu")
        cls.fixes = {"status": "open", "proposed_change": cls.mtu.proposed_change}

    def test_datasource(self):
        self.allow(DataSource, "view")
        SiteMapping.objects.create(data_source=self.source, external_id="1", external_name="Unmapped")
        DataSource.objects.filter(pk=self.source.pk).update(targets_filter={"id": [self.fx.sw1.pk, self.fx.sw2.pk]})
        context = self.page(self.source.get_absolute_url()).context
        self.assertEqual((rows(context["snapshots_table"]), context["unmapped"], context["open_count"],
                          list(context["target_devices"])), ([], 0, 0, []))
        self.allow(Snapshot, "view", pk=self.s1.pk)
        self.allow(SiteMapping, "view")
        self.allow(Deviation, "view", pk=self.mtu.pk)
        self.allow(Device, "view", pk=self.fx.sw1.pk)
        context = self.page(self.source.get_absolute_url()).context
        self.assertEqual((rows(context["snapshots_table"]), context["unmapped"], context["open_count"],
                          list(context["target_devices"])), ([self.s1.pk], 1, 1, [self.fx.sw1]))

    def test_credential(self):
        self.allow(Credential, "view")
        credential = Credential.objects.create(name="cred", type="ssh_password", backend="local")
        DataSource.objects.filter(pk=self.source.pk).update(credential=credential)
        assignment = CredentialAssignment.objects.create(
            credential=credential, scope_type=ObjectType.objects.get_for_model(Device), scope_id=self.fx.sw1.pk)
        context = self.page(credential.get_absolute_url()).context
        self.assertEqual((rows(context["assignments_table"]), list(context["data_sources"])), ([], []))
        self.allow(CredentialAssignment, "view")
        self.allow(DataSource, "view")
        context = self.page(credential.get_absolute_url()).context
        self.assertEqual((rows(context["assignments_table"]), list(context["data_sources"])),
                         ([assignment.pk], [self.source]))

    def test_snapshot(self):
        self.allow(Snapshot, "view", pk=self.s1.pk)
        context = self.page(self.s1.get_absolute_url()).context
        self.assertEqual((rows(context["observations_table"]), context["type_counts"],
                          list(context["other_snapshots"])), ([], [], []))
        self.allow(Observation, "view", obs_type="vlan")
        self.allow(Snapshot, "view")
        context = self.page(self.s1.get_absolute_url()).context
        self.assertEqual([row["obs_type"] for row in context["type_counts"]], ["vlan"])
        self.assertEqual(list(context["other_snapshots"]), [self.s2])

    def test_observation(self):
        observation = self.s1.observations.get(obs_type="device", matched_id=self.fx.sw1.pk)
        self.allow(Observation, "view", pk=observation.pk)
        page = self.page(observation.get_absolute_url())
        self.assertEqual(list(page.context["children"]), [])
        self.assertNotContains(page, self.fx.sw1.get_absolute_url())
        self.allow(Observation, "view", obs_type="interface")
        self.allow(Device, "view")
        page = self.page(observation.get_absolute_url())
        self.assertEqual({child.obs_type for child in page.context["children"]}, {"interface"})
        self.assertContains(page, self.fx.sw1.get_absolute_url())

    def test_snapshot_diff(self):
        self.allow(Snapshot, "view")

        def change(obs):
            for index, name in ((0, "ethernet1/1/1"), (1, "ethernet1/1/3")):
                [o for o in obs if o["type"] == "interface" and o["key"]["name"] == name][index]["data"]["mtu"] = 1600

        s3 = ingest_and_process(self.source, device_envelope(self.fx, key="v3", mutate=change))
        url = reverse(f"{UI}:snapshot_diff") + f"?a={self.s2.pk}&b={s3.pk}"
        context = self.page(url).context
        self.assertEqual((context["result"]["summary"], context["devices"]),
                         ({"added": 0, "removed": 0, "changed": 0}, []))
        self.allow(Observation, "view")
        self.allow(Device, "view", pk=self.fx.sw1.pk)
        context = self.page(url).context
        self.assertGreater(context["result"]["summary"]["changed"], 0)
        self.assertEqual(context["devices"], [(self.fx.sw1.pk, "sw1")])

    def test_snapshot_diff_input(self):
        self.allow(Snapshot, "view")
        url = reverse(f"{UI}:snapshot_diff")
        a, b = self.s1.pk, self.s2.pk
        for query in ("", f"?a={a}", f"?a={a}&b=", f"?a=x&b={b}", f"?a={a}&b=y", f"?a=²&b={b}",
                      f"?a={a}&b={b}&device=z", "?a=0&b=0"):
            with self.subTest(query):
                self.page(url + query, status=404)
        self.page(f"{url}?a={a}&b={b}&device=")

    def test_deviations_behind_rules_suppressions_and_notifications(self):
        rule = ComplianceRule.objects.create(name="Rule", object_type=ObjectType.objects.get_for_model(Device),
                                             condition_type="builtin", rule="x")
        suppression = Suppression.objects.create(name="Known", field="mtu", reason="r")
        log = NotificationLog.objects.create(recipient="noc@example.com", mode="immediate", subject="s",
                                             text_body="t", status="sent")
        log.deviations.add(self.mtu)
        for model in (ComplianceRule, Suppression, NotificationLog, models.CheckDefinition):
            self.allow(model, "view")
        check = self.mtu.check_definition
        Deviation.objects.filter(pk=self.mtu.pk).update(status="suppressed", suppression=suppression,
                                                        compliance_rule=rule)

        def seen():
            pages = [self.page(obj.get_absolute_url()).context for obj in (rule, suppression, log, check)]
            return ([rows(c["deviations_table"]) for c in pages], pages[0]["open_total"], pages[1]["silenced_total"],
                    pages[3]["open_total"])

        self.assertEqual(seen(), ([[], [], [], []], 0, 0, 0))
        self.allow(Deviation, "view", pk=self.mtu.pk)
        self.assertEqual(seen(), ([[self.mtu.pk]] * 4, 1, 1, 1))

    def test_check_list_counts(self):
        self.allow(models.CheckDefinition, "view")
        url = reverse(f"{UI}:checkdefinition_list")
        self.assertEqual(self.page(url).context["open_total"], 0)
        self.allow(Deviation, "view", pk=self.mtu.pk)
        self.assertEqual(self.page(url).context["open_total"], 1)

    @drift_settings(new_object_quiet_hours=0)
    def test_alert_rule(self):
        self.allow(AlertRule, "view")
        rule = AlertRule.objects.create(name="Rule", min_severity="info")
        recipient = AlertRecipient.objects.create(rule=rule, type="email", email="not-an-address")
        log = NotificationLog.objects.create(rule=rule, recipient="noc@example.com", mode="immediate", subject="s",
                                             text_body="t", status="sent")
        context = self.page(rule.get_absolute_url()).context
        self.assertEqual((rows(context["recipients_table"]), rows(context["log_table"]), context["matching"],
                          context["recipient_problems"]), ([], [], 0, []))
        self.allow(AlertRecipient, "view")
        self.allow(NotificationLog, "view")
        self.allow(Deviation, "view", pk=self.mtu.pk)
        context = self.page(rule.get_absolute_url()).context
        self.assertEqual((rows(context["recipients_table"]), rows(context["log_table"]), context["matching"],
                          len(context["recipient_problems"])), ([recipient.pk], [log.pk], 1, 1))

    def test_system_alert_issue(self):
        self.allow(models.SystemAlertIssue, "view")
        issue = models.SystemAlertIssue.objects.create(category="source_failed", target="x", data_source=self.source,
                                                       first_seen=self.s1.started, last_seen=self.s1.started)
        log = NotificationLog.objects.create(recipient="noc@example.com", mode="source_health", subject="s",
                                             text_body="t", status="sent")
        issue.notifications.add(log)
        self.assertEqual(rows(self.page(issue.get_absolute_url()).context["notifications_table"]), [])
        self.allow(NotificationLog, "view")
        self.assertEqual(rows(self.page(issue.get_absolute_url()).context["notifications_table"]), [log.pk])

    def test_remediation_run(self):
        self.allow(RemediationRun, "view")
        other = Deviation.objects.exclude(pk=self.mtu.pk).first() or Deviation.objects.create(
            kind="mismatch", object_type="device", key_str="k", fingerprint="f" * 64, name="other")
        run = RemediationRun.objects.create(status="completed", target="live", results={
            str(self.mtu.pk): {"ok": True, "action": "update", "object": "secret-port", "before": {"mtu": 1500}}})
        run.deviations.add(self.mtu, other)
        page = self.page(run.get_absolute_url())
        self.assertNotContains(page, "secret-port")
        self.assertNotContains(page, self.mtu.get_absolute_url())
        self.assertEqual(page.context["pending"], [])
        self.assertContains(page, "2 deviations you can't view")
        self.allow(Deviation, "view")
        page = self.page(run.get_absolute_url())
        self.assertContains(page, "secret-port")
        self.assertEqual(page.context["pending"], [other])
        self.assertNotContains(page, "you can't view")

    def test_device_tab_and_card(self):
        self.allow(Device, "view")
        self.allow(Deviation, "view", pk=0)
        tab = self.page(reverse("dcim:device_drift", args=[self.fx.sw1.pk]))
        self.assertEqual((tab.context["active_count"], rows(tab.context["deviations_table"])), (0, []))
        page = self.page(self.fx.sw1.get_absolute_url())
        self.assertContains(page, "No fixes left")
        self.assertNotContains(page, f"/snapshots/{self.s2.pk}/")
        self.assertNotContains(page, self.source.name)
        self.allow(Deviation, "view")
        self.allow(DataSource, "view")
        self.allow(Snapshot, "view")
        tab = self.page(reverse("dcim:device_drift", args=[self.fx.sw1.pk]))
        self.assertGreater(tab.context["active_count"], 0)
        self.assertNotContains(self.page(self.fx.sw1.get_absolute_url()), "No fixes left")

    def test_device_credentials_card(self):
        self.allow(Device, "view")
        ct = ObjectType.objects.get_for_model(Device)
        for name in ("shown-login", "hidden-login"):
            credential = Credential.objects.create(name=name, type="ssh_password", backend="local")
            CredentialAssignment.objects.create(credential=credential, scope_type=ct, scope_id=self.fx.sw1.pk)
        self.allow(CredentialAssignment, "view", credential__name="shown-login")
        page = self.page(self.fx.sw1.get_absolute_url())
        self.assertContains(page, "shown-login")
        self.assertNotContains(page, "hidden-login")

    def test_overview_counts(self):
        self.allow(Deviation, "view", pk=0)
        self.allow(DataSource, "view")
        ComplianceRule.objects.create(name="Rule", object_type=ObjectType.objects.get_for_model(Device),
                                      condition_type="builtin", rule="x")
        context = self.page(reverse(f"{UI}:overview")).context
        self.assertEqual(([s.open for s in context["sources"]], context["rules"]), ([0], 0))

    def test_metrics(self):
        self.allow(Deviation, "view")
        make_source("Hidden feed")
        NotificationLog.objects.create(recipient="noc@example.com", mode="immediate", subject="s", text_body="t",
                                       status="sent")
        url = reverse(f"{API}:metrics")
        text = self.api().get(url).content.decode()
        self.assertIn('netbox_drift_deviations{status="open"', text)
        for hidden in ('source="', 'netbox_drift_notifications{'):
            self.assertNotIn(hidden, text)
        self.allow(DataSource, "view", name=self.source.name)
        self.allow(Snapshot, "view")
        self.allow(NotificationLog, "view")
        text = self.api().get(url).content.decode()
        self.assertIn(f'netbox_drift_snapshots{{source="{self.source.name}"', text)
        self.assertIn("netbox_drift_source_consecutive_failures{", text)
        self.assertIn('netbox_drift_notifications{status="sent"} 1', text)
        self.assertNotIn("Hidden feed", text)


@drift_settings()
@override_settings(EXEMPT_VIEW_PERMISSIONS=[])
class SuppressionPreviewTests(LimitedUserCase):
    @classmethod
    def setUpTestData(cls):
        for index in range(3):
            Deviation.objects.create(kind="mismatch", object_type="interface", key_str=f"key-{index}",
                                     fingerprint=str(index) * 64, name=f"DC1-CORE-01 port {index} {'a' * 40}")

    def setUp(self):
        super().setUp()
        self.url = reverse(f"{UI}:suppression_preview")

    def preview(self, regex, status=200):
        return self.client.get(self.url, {"enabled": "on", "key_regex": regex})

    def test_needs_the_suppression_form_permission(self):
        self.allow(Deviation, "view")
        self.allow(Suppression, "view")
        self.assertEqual(self.preview("port").status_code, 403)
        self.allow(Suppression, "add")
        self.assertContains(self.preview(r"port \d\b"), "Would silence <strong>3</strong>")

    def test_change_permission_is_enough(self):
        self.allow(Deviation, "view")
        self.allow(Suppression, "change")
        self.assertContains(self.preview("^DC1-CORE-01 port 1"), "Would silence <strong>1</strong>")

    def test_a_slow_pattern_is_stopped(self):
        import time

        self.allow(Deviation, "view")
        self.allow(Suppression, "add")
        started = time.monotonic()
        response = self.preview("(a+)+$x")
        self.assertLess(time.monotonic() - started, 15)
        self.assertContains(response, "took too long")

    def test_long_patterns_and_many_rows_are_refused(self):
        self.allow(Deviation, "view")
        self.allow(Suppression, "add")
        self.assertContains(self.preview("a" * 301), "at most 300 characters")
        with mock.patch("netbox_drift.views.suppressions.SuppressionPreviewView.MAX_ROWS", 2):
            self.assertContains(self.preview("port"), "Too many deviations")


@drift_settings()
@override_settings(EXEMPT_VIEW_PERMISSIONS=["*"])
class ListQueryTests(LimitedUserCase):
    """The lists' count columns don't cost a query per row."""

    def queries(self, url):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        self.page(url)  # warm the caches
        with CaptureQueriesContext(connection) as captured:
            self.page(url)
        return len(captured)

    def test_queries_do_not_grow_with_rows(self):
        def fill(start, count):
            for i in range(start, start + count):
                source = make_source(f"Feed {i}")
                Snapshot.objects.create(data_source=source, status="completed")
                rule = AlertRule.objects.create(name=f"Rule {i}")
                AlertRecipient.objects.create(rule=rule, type="email", email="noc@example.com")
                NotificationLog.objects.create(recipient="noc@example.com", mode="test", subject="s", text_body="t")
                RemediationRun.objects.create(status="completed", target="live")
                Suppression.objects.create(name=f"S {i}", kind="mismatch", reason="r")

        names = ("datasource", "alertrule", "notificationlog", "remediationrun", "suppression")
        fill(0, 2)
        before = {name: self.queries(reverse(f"{UI}:{name}_list")) for name in names}
        fill(2, 6)
        after = {name: self.queries(reverse(f"{UI}:{name}_list")) for name in names}
        self.assertEqual(before, after)
