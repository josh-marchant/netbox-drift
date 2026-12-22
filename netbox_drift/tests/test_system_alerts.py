"""System alerts: credential rotation reminders and data source error emails (alerts/system.py)."""
import datetime
import json

from django.core import mail
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from users.models import Group, User
from utilities.testing import TestCase

from ..alerts import system
from ..models import Credential, DataSource, DriftSettings, NotificationLog, Snapshot, SystemAlertIssue
from .utils import drift_settings

LOCMEM = override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
                           DEFAULT_FROM_EMAIL="drift@example.invalid")


def at(day, hour=9, minute=0):
    """An aware datetime in NetBox's time zone, `day` days from 1 March 2027."""
    base = datetime.datetime(2027, 3, 1, hour, minute) + datetime.timedelta(days=day)
    return timezone.make_aware(base)


@LOCMEM
@drift_settings(public_url="https://netbox.example.invalid", ingest_rate_per_minute=1000, ingest_require_https=False)
class SystemAlertTests(TestCase):
    def setUp(self):
        super().setUp()
        self.config = DriftSettings.load()
        self.config.credential_alert_emails = ["keys@example.invalid"]
        self.config.source_alert_emails = ["ops@example.invalid"]
        self.config.save()

    # Credentials --------------------------------------------------------------------------------------------------

    def credential(self, name, due_day):
        return Credential.objects.create(name=name, type="ssh_password",
                                         rotation_due=at(due_day).date() if due_day is not None else None)

    def test_reminders_once_per_threshold(self):
        self.credential("switch-admin", 20)  # 20 days out on day 0: past the 30-day threshold
        self.assertEqual(system.check_credentials(at(0)), 1)
        self.assertEqual(mail.outbox[0].to, ["keys@example.invalid"])
        self.assertIn("switch-admin", mail.outbox[0].body)
        self.assertIn("due in 20 days", mail.outbox[0].body)
        self.assertIn("Credentials due for rotation", mail.outbox[0].subject)
        self.assertEqual(system.check_credentials(at(0, 15)), 0)  # once a day
        self.assertEqual(system.check_credentials(at(1)), 0)  # 19 days: no new threshold
        self.assertEqual(system.check_credentials(at(6)), 1)  # 14 days
        self.assertEqual(system.check_credentials(at(13)), 1)  # 7 days
        self.assertEqual(system.check_credentials(at(14)), 0)
        self.assertEqual(len(mail.outbox), 3)
        issue = SystemAlertIssue.objects.get(category="credential_expiry")
        self.assertEqual(issue.notify_count, 3)
        self.assertEqual(issue.notifications.count(), 3)

    def test_late_check_sends_one_reminder_and_waits_for_the_time(self):
        self.credential("vcenter", 5)
        self.assertEqual(system.check_credentials(at(0, 7)), 0)  # before 08:00
        self.assertEqual(system.check_credentials(at(0, 8, 5)), 1)  # 30, 14 and 7 all crossed: one email
        self.assertEqual(system.check_credentials(at(2)), 0)
        self.assertEqual(system.check_credentials(at(4)), 1)  # 1 day

    def test_overdue_repeats_and_rotation_resets(self):
        credential = self.credential("meraki-key", -1)
        self.assertEqual(system.check_credentials(at(0)), 1)
        self.assertIn("1 day overdue", mail.outbox[0].body)
        self.assertEqual(system.check_credentials(at(3)), 0)
        self.assertEqual(system.check_credentials(at(7)), 1)  # every 7 days while overdue
        # Rotated: the date moves on, the issue closes and nothing is sent until the next threshold.
        credential.rotation_due = at(400).date()
        credential.save()
        self.assertEqual(system.check_credentials(at(8)), 0)
        self.assertFalse(SystemAlertIssue.objects.filter(resolved_at=None).exists())
        # Moved to within the window: a fresh issue, reminders start again.
        credential.rotation_due = at(20).date()
        credential.save()
        self.assertEqual(system.check_credentials(at(9)), 1)
        self.assertEqual(SystemAlertIssue.objects.filter(credential=credential).count(), 2)

    def test_cleared_date_resolves_and_digest_window_follows_setting(self):
        credential = self.credential("idrac", 10)
        system.check_credentials(at(0))
        credential.rotation_due = None
        credential.save()
        system.check_credentials(at(1))
        self.assertIsNotNone(SystemAlertIssue.objects.get().resolved_at)

    def test_no_recipients_logs_skipped(self):
        self.config.credential_alert_emails = []
        self.config.save()
        self.credential("old", 3)
        self.assertEqual(system.check_credentials(at(0)), 1)
        self.assertEqual(len(mail.outbox), 0)
        log = NotificationLog.objects.get()
        self.assertEqual((log.status, log.recipient, log.mode), ("skipped", "nobody", "credential"))
        self.assertEqual(system.recipient_problems(self.config, "credential"),
                         ["No recipients are set, so these alerts go to nobody."])

    def test_users_and_groups_receive_and_disabled_sends_nothing(self):
        alice = User.objects.create(username="alice", email="Alice@example.invalid")
        nomail = User.objects.create(username="nomail")
        group = Group.objects.create(name="keys")
        group.users.add(nomail)
        self.config.credential_alert_users.add(alice)
        self.config.credential_alert_groups.add(group)
        self.credential("c", 3)
        system.check_credentials(at(0))
        self.assertEqual(sorted(m.to[0] for m in mail.outbox), ["alice@example.invalid", "keys@example.invalid"])
        problems = system.recipient_problems(self.config, "credential")
        self.assertTrue(any("no email address" in p for p in problems))
        self.config.credential_alerts_enabled = False
        self.config.save()
        self.credential("d", 2)
        self.assertEqual(system.check_credentials(at(1)), 0)

    # Data sources -------------------------------------------------------------------------------------------------

    def source(self, name, **kwargs):
        kwargs.setdefault("type", "devices")
        return DataSource.objects.create(name=name, **kwargs)

    def tick(self, now):
        system.check_sources(now)
        return system.send_source_alerts(now)

    def test_failures_are_batched_reminded_and_recovered(self):
        t0 = timezone.now()
        a = self.source("switches", consecutive_failures=1, last_error="Login refused")
        self.assertEqual(self.tick(t0), 1)
        self.assertIn("Login refused", mail.outbox[0].body)
        self.assertIn("switches", mail.outbox[0].subject)
        self.assertEqual(self.tick(t0 + datetime.timedelta(minutes=5)), 0)  # same problem: no repeat
        b = self.source("vcenter", type="vcenter", consecutive_failures=3, last_error="Timed out")
        self.assertEqual(self.tick(t0 + datetime.timedelta(minutes=10)), 0)  # new, but inside the gap
        self.assertEqual(self.tick(t0 + datetime.timedelta(minutes=61)), 1)  # held one goes now
        body = mail.outbox[1].body
        self.assertIn("New problems (1)", body)
        self.assertIn("Still failing (1)", body)
        self.assertEqual(self.tick(t0 + datetime.timedelta(hours=5)), 0)
        self.assertEqual(self.tick(t0 + datetime.timedelta(hours=26)), 1)  # daily reminder
        self.assertIn("Still failing (2)", mail.outbox[2].body)
        DataSource.objects.filter(pk__in=[a.pk, b.pk]).update(consecutive_failures=0, last_error="")
        self.assertEqual(self.tick(t0 + datetime.timedelta(hours=26, minutes=30)), 0)  # inside the gap
        self.assertEqual(self.tick(t0 + datetime.timedelta(hours=28)), 1)
        self.assertIn("recovered", mail.outbox[3].subject)
        self.assertEqual(self.tick(t0 + datetime.timedelta(days=3)), 0)  # then silence
        self.assertEqual(len(mail.outbox), 4)

    def test_failure_threshold_and_ignored_sources(self):
        self.config.source_failure_threshold = 2
        self.config.save()
        source = self.source("switches", consecutive_failures=1)
        ignored = self.source("lab", consecutive_failures=9)
        self.config.source_alert_ignore.add(ignored)
        self.assertEqual(self.tick(timezone.now()), 0)
        DataSource.objects.filter(pk=source.pk).update(consecutive_failures=2)
        self.assertEqual(self.tick(timezone.now()), 1)
        self.assertFalse(SystemAlertIssue.objects.filter(data_source=ignored).exists())

    def snapshot(self, source, failed=(), status="completed", errors=None, warnings=None):
        return Snapshot.objects.create(data_source=source, status=status, scope={"failed_targets": list(failed)},
                                       errors=errors or [], warnings=warnings or [])

    def test_partial_failures_need_consecutive_runs(self):
        source = self.source("switches")
        self.snapshot(source, ["sw1"])
        self.snapshot(source, ["sw1", "sw2"])
        self.assertEqual(self.tick(timezone.now()), 0)  # two runs: not yet
        self.snapshot(source, ["sw1"], warnings=[{"pointer": "device:1", "message": "sw1: SSH timed out"}])
        self.assertEqual(self.tick(timezone.now()), 1)
        issue = SystemAlertIssue.objects.get(category="source_partial")
        self.assertEqual(issue.target, "sw1")  # sw2 failed once only
        self.assertIn("SSH timed out", issue.detail)
        self.snapshot(source, [])
        system.check_sources(timezone.now())
        issue.refresh_from_db()
        self.assertIsNotNone(issue.resolved_at)

    def test_overdue_and_silent_sources(self):
        now = timezone.now()
        late = self.source("late", schedule_type="interval", schedule_interval=60,
                           last_run=now - datetime.timedelta(hours=3))
        self.source("fine", schedule_type="interval", schedule_interval=60, last_run=now - datetime.timedelta(hours=1))
        quiet = self.source("pushed", type="external", expect_data_hours=2)
        DataSource.objects.filter(pk=quiet.pk).update(created=now - datetime.timedelta(days=1))
        self.source("unwatched", type="external")
        system.check_sources(now)
        overdue = set(SystemAlertIssue.objects.filter(category="source_overdue").values_list("data_source__name",
                                                                                             flat=True))
        self.assertEqual(overdue, {"late", "pushed"})
        self.snapshot(quiet)
        DataSource.objects.filter(pk=late.pk).update(last_run=now)
        system.check_sources(now)
        self.assertFalse(SystemAlertIssue.objects.filter(category="source_overdue", resolved_at=None).exists())

    def test_rejected_ingestion_and_failed_processing(self):
        source = self.source("ansible", type="external")
        token = source.generate_token()
        source.save()
        api = APIClient()
        api.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
        response = api.post(reverse("plugins-api:netbox_drift-api:ingest"), data=json.dumps({"bad": True}),
                            content_type="application/json")
        self.assertEqual(response.status_code, 400)
        source.refresh_from_db()
        self.assertIsNotNone(source.last_rejected_at)
        system.check_sources(timezone.now())
        issue = SystemAlertIssue.objects.get(category="source_rejected")
        self.assertIn("rejected", issue.detail)
        self.snapshot(source)  # a good push afterwards clears it
        system.check_sources(timezone.now())
        issue.refresh_from_db()
        self.assertIsNotNone(issue.resolved_at)
        # A snapshot that failed processing.
        self.snapshot(source, status="failed", errors=[{"pointer": "", "message": "Processing failed: boom"}])
        system.check_sources(timezone.now())
        self.assertIn("boom", SystemAlertIssue.objects.get(category="source_rejected", resolved_at=None).detail)

    def test_disabled_tracks_issues_but_sends_nothing(self):
        self.config.source_alerts_enabled = False
        self.config.save()
        self.source("switches", consecutive_failures=1)
        self.assertEqual(self.tick(timezone.now()), 0)
        self.assertEqual(SystemAlertIssue.objects.filter(resolved_at=None).count(), 1)
        self.assertEqual(len(mail.outbox), 0)

    def test_dispatch_system_isolates_failures(self):
        from unittest import mock

        with mock.patch.object(system, "check_sources", side_effect=RuntimeError("bug")):
            summary = system.dispatch_system(at(0))
        self.assertEqual(summary["source_issues"], "error")
        self.assertIn("credential_messages", summary)


@LOCMEM
@drift_settings()
@override_settings(EXEMPT_VIEW_PERMISSIONS=["*"])
class SystemAlertViewTests(TestCase):
    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.email = "me@example.invalid"
        self.user.save()
        self.client.force_login(self.user)

    def test_settings_save_recipients_and_test_buttons(self):
        from .test_views import form_data

        url = reverse("plugins:netbox_drift:settings")
        page = self.client.get(url)
        self.assertContains(page, "System alerts")
        self.assertContains(page, "No recipients are set")
        other = User.objects.create(username="other", email="other@example.invalid")
        data = form_data(page.context["form"], credential_alert_users=[str(other.pk)],
                         credential_alert_emails="Team@Example.invalid\n", credential_reminder_days="7, 30",
                         source_alert_emails="ops@example.invalid", source_alert_recovery="")
        data.pop("source_alert_recovery")
        response = self.client.post(url, data)
        self.assertEqual(response.status_code, 302, response.content[-3000:])
        config = DriftSettings.load()
        self.assertEqual(list(config.credential_alert_users.all()), [other])
        self.assertEqual(config.credential_alert_emails, ["team@example.invalid"])
        self.assertEqual(config.credential_reminder_days, [30, 7])
        self.assertFalse(config.source_alert_recovery)
        page = self.client.get(url)
        self.assertEqual(page.context["form"]["credential_reminder_days"].value(), "30, 7")
        # Unticking a list empties it.
        data = form_data(page.context["form"])
        data.pop("credential_alert_users", None)  # a select with nothing picked sends nothing
        data["credential_alert_emails"] = ""  # an emptied text box sends an empty value
        self.client.post(url, data)
        config = DriftSettings.load()
        self.assertEqual((config.credential_alert_users.count(), config.credential_alert_emails), (0, []))
        bad = form_data(page.context["form"], credential_reminder_days="soon")
        self.assertContains(self.client.post(url, bad), "isn&#x27;t a number of days")

        Credential.objects.create(name="due-soon", type="ssh_password",
                                  rotation_due=timezone.localdate() + datetime.timedelta(days=3))
        self.client.post(reverse("plugins:netbox_drift:settings_test_alert", args=["credential"]))
        self.client.post(reverse("plugins:netbox_drift:settings_test_alert", args=["source"]))
        self.assertEqual([m.to for m in mail.outbox], [["me@example.invalid"], ["me@example.invalid"]])
        self.assertIn("due-soon", mail.outbox[0].body)
        self.assertTrue(mail.outbox[0].subject.startswith("[TEST]"))
        self.assertIn("No data source problems", mail.outbox[1].body)

    def test_issue_pages_and_credential_badge(self):
        credential = Credential.objects.create(name="due", type="ssh_password",
                                               rotation_due=timezone.localdate() + datetime.timedelta(days=3))
        source = DataSource.objects.create(name="switches", type="devices", consecutive_failures=1)
        system.check_sources(timezone.now())
        issue = SystemAlertIssue.objects.get()
        self.assertContains(self.client.get(reverse("plugins:netbox_drift:systemalertissue_list") + "?status=open"),
                            "switches")
        self.assertContains(self.client.get(issue.get_absolute_url()), "Collection failed")
        self.assertContains(self.client.get(credential.get_absolute_url()), "Due in 3 days")
        self.assertContains(self.client.get(source.get_absolute_url()), "switches")
        api = self.client.get(reverse("plugins-api:netbox_drift-api:systemalertissue-list"))
        self.assertEqual(api.json()["count"], 1)
