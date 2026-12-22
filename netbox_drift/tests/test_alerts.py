"""Alerting: rule filters, recipient routing and de-duplication, immediate throttling, quiet hours, digests, retry."""
import datetime
import zoneinfo
from unittest import mock

from django.contrib.contenttypes.models import ContentType
from django.core import mail
from django.test import override_settings
from django.utils import timezone

from tenancy.models import Contact, ContactAssignment, ContactRole
from users.models import Group, User
from utilities.testing import TestCase

from ..alerts import delivery, dispatch, recipients
from ..choices import DeviationEventChoices as E
from ..models import AlertRecipient, AlertRule, Credential, Deviation, EmailSettings, NotificationLog
from ..secrets import store_secrets
from .utils import Fixtures, drift_settings

LOCMEM = override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
                           DEFAULT_FROM_EMAIL="drift@example.invalid")


def deviation(fx, name, severity="high", kind="mismatch", site=None, device=None, created=None, status="open",
              flapping=False):
    now = created or timezone.now()
    dev = Deviation.objects.create(kind=kind, status=status, severity=severity, object_type="interface",
                                   key_str=f"k|{name}", fingerprint=f"fp-{name}".ljust(64, "0")[:64], name=name,
                                   message=f"{name} differs", site=site or fx.site, device=device, first_seen=now,
                                   last_seen=now, flapping=flapping)
    dev.log_event(E.DETECTED)
    return dev


@LOCMEM
@drift_settings(public_url="https://netbox.example.invalid")
class AlertTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()
        cls.alice = User.objects.create(username="alice", email="alice@example.invalid")
        cls.bob = User.objects.create(username="bob", email="bob@example.invalid")
        cls.group = Group.objects.create(name="netops")
        cls.group.users.add(cls.alice, cls.bob)
        cls.owner_role = ContactRole.objects.create(name="Site owner", slug="site-owner")
        cls.site_owner = Contact.objects.create(name="Owner", email="owner@example.invalid")
        ContactAssignment.objects.create(object=cls.fx.site, contact=cls.site_owner, role=cls.owner_role)
        other_owner = Contact.objects.create(name="Other", email="other@example.invalid")
        ContactAssignment.objects.create(object=cls.fx.site_b, contact=other_owner, role=cls.owner_role)

    def rule(self, **kwargs):
        rule = AlertRule.objects.create(name=kwargs.pop("name", "rule"), **kwargs)
        AlertRule.objects.filter(pk=rule.pk).update(created=timezone.now() - datetime.timedelta(days=1))
        rule.refresh_from_db()
        return rule

    def test_new_rules_start_from_drift_settings(self):
        from ..constants import clear_settings_cache
        from ..forms import AlertRuleForm
        from ..models import DriftSettings

        clear_settings_cache()
        self.addCleanup(clear_settings_cache)
        self.assertEqual((AlertRule(name="x").throttle_minutes, AlertRule(name="x").item_cap), (5, 50))
        settings_row = DriftSettings.load()
        settings_row.immediate_throttle_minutes, settings_row.immediate_item_cap = 7, 20
        settings_row.save()
        clear_settings_cache()
        rule = AlertRule.objects.create(name="from-settings")
        self.assertEqual((rule.throttle_minutes, rule.item_cap), (7, 20))
        form = AlertRuleForm()
        self.assertEqual(form["throttle_minutes"].value(), 7)
        self.assertEqual(form["item_cap"].value(), 20)
        # Existing rules keep their own values.
        settings_row.immediate_throttle_minutes = 9
        settings_row.save()
        clear_settings_cache()
        rule.refresh_from_db()
        self.assertEqual(rule.throttle_minutes, 7)

    def test_rule_filters(self):
        rule = self.rule(min_severity="high", kinds=["mismatch"])
        rule.sites.add(self.fx.site)
        high = deviation(self.fx, "high")
        deviation(self.fx, "low", severity="low")
        deviation(self.fx, "other-site", site=self.fx.site_b)
        deviation(self.fx, "missing", kind="missing")
        info = deviation(self.fx, "info")
        info.informational = True
        info.save()
        self.assertEqual(list(dispatch.rule_queryset(rule)), [high])

    def test_recipient_types_and_dedupe(self):
        rule = self.rule()
        AlertRecipient.objects.create(rule=rule, type="user", user=self.alice)
        AlertRecipient.objects.create(rule=rule, type="group", group=self.group)  # alice again + bob
        AlertRecipient.objects.create(rule=rule, type="email", email="NOC@example.invalid")
        AlertRecipient.objects.create(rule=rule, type="contact_role", contact_role=self.owner_role)
        here = deviation(self.fx, "here")
        there = deviation(self.fx, "there", site=self.fx.site_b)
        routed = recipients.resolve(rule, [here, there])
        self.assertEqual(set(routed), {"alice@example.invalid", "bob@example.invalid", "noc@example.invalid",
                                       "owner@example.invalid", "other@example.invalid"})
        self.assertEqual(routed["owner@example.invalid"], [here])  # each site's owners get only their drift
        self.assertEqual(routed["other@example.invalid"], [there])
        self.assertEqual(len(routed["alice@example.invalid"]), 2)

    def test_unreachable_recipients_are_reported(self):
        from django.core.exceptions import ValidationError

        rule = self.rule(mode="immediate", throttle_minutes=1)
        self.assertEqual(recipients.check(rule), ["This rule has no recipients, so its alerts go to nobody."])
        # Users and contacts without an address are refused when saved.
        nomail_user = User.objects.create(username="nomail")
        nomail_contact = Contact.objects.create(name="No mail")
        for kwargs in ({"type": "user", "user": nomail_user}, {"type": "contact", "contact": nomail_contact}):
            with self.assertRaisesMessage(ValidationError, "has no email address"):
                AlertRecipient(rule=rule, **kwargs).full_clean()
        # A contact role whose only contact on this site has no email reaches nobody.
        role = ContactRole.objects.create(name="Duty", slug="duty")
        ContactAssignment.objects.create(object=self.fx.site, contact=nomail_contact, role=role)
        AlertRecipient.objects.create(rule=rule, type="contact_role", contact_role=role)
        empty_role = ContactRole.objects.create(name="Unused", slug="unused")
        AlertRecipient.objects.create(rule=rule, type="contact_role", contact_role=empty_role)
        problems = recipients.check(rule)
        self.assertEqual(len(problems), 2)
        self.assertIn("1 assigned contact with no email address (No mail)", problems[0] + problems[1])
        self.assertIn("no contacts are assigned", problems[0] + problems[1])

        stranded = deviation(self.fx, "stranded")
        stranded.events.update(time=timezone.now() - datetime.timedelta(minutes=5))
        with mock.patch("netbox_drift.jobs.ImmediateAlertJob.enqueue"), self.assertLogs("netbox_drift.alerts",
                                                                                          "WARNING"):
            dispatch.dispatch_immediate()
        self.assertEqual(len(mail.outbox), 0)
        entry = NotificationLog.objects.get(rule=rule, recipient="nobody")
        self.assertEqual((entry.status, entry.mode), ("skipped", "immediate"))
        self.assertIn("Contact role Duty", entry.error)
        self.assertEqual(list(entry.deviations.all()), [stranded])
        # Once the contact has an address, the next event for the same deviation is still alerted.
        nomail_contact.email = "duty@example.invalid"
        nomail_contact.save()
        stranded.log_event(E.REOPENED)
        with mock.patch("netbox_drift.jobs.ImmediateAlertJob.enqueue"),                 self.assertLogs("netbox_drift.alerts", "WARNING"):  # the unused role is still reported
            dispatch.dispatch_immediate(now=timezone.now() + datetime.timedelta(minutes=2))
        self.assertEqual([m.to for m in mail.outbox], [["duty@example.invalid"]])

    def test_immediate_throttle_ack_and_flapping(self):
        rule = self.rule(mode="immediate", throttle_minutes=5)
        AlertRecipient.objects.create(rule=rule, type="email", email="noc@example.invalid")
        old = timezone.now() - datetime.timedelta(minutes=10)
        ready = deviation(self.fx, "ready")
        acked = deviation(self.fx, "acked", status="acknowledged")
        flappy = deviation(self.fx, "flappy", flapping=True)
        for d in (ready, acked, flappy):
            d.events.update(time=old)
        deviation(self.fx, "young")
        with mock.patch("netbox_drift.jobs.ImmediateAlertJob.enqueue") as enqueue:
            result = dispatch.dispatch_immediate()
            self.assertTrue(enqueue.called)  # rescheduled for the young event
        self.assertEqual(result["sent"], 1)
        self.assertEqual(len(mail.outbox), 1)
        body = mail.outbox[0].body
        self.assertIn("ready", body)
        self.assertNotIn("acked", body)
        self.assertNotIn("flappy", body)
        self.assertNotIn("young", body)
        self.assertIn("https://netbox.example.invalid/plugins/drift/deviations/", body)
        log = NotificationLog.objects.get()
        self.assertEqual(list(log.deviations.all()), [ready])
        # Later run picks up the young one, never repeats "ready".
        with mock.patch("netbox_drift.jobs.ImmediateAlertJob.enqueue"):
            dispatch.dispatch_immediate(now=timezone.now() + datetime.timedelta(minutes=6))
        self.assertEqual(len(mail.outbox), 2)
        self.assertIn("young", mail.outbox[1].body)
        self.assertNotIn("ready", mail.outbox[1].body)

    def test_item_cap_summary(self):
        rule = self.rule(mode="immediate", throttle_minutes=1, item_cap=2)
        AlertRecipient.objects.create(rule=rule, type="email", email="noc@example.invalid")
        old = timezone.now() - datetime.timedelta(minutes=10)
        for index in range(3):
            deviation(self.fx, f"d{index}").events.update(time=old)
        with mock.patch("netbox_drift.jobs.ImmediateAlertJob.enqueue"):
            dispatch.dispatch_immediate()
        self.assertIn("too many to list", mail.outbox[0].body)

    def test_quiet_hours_hold_non_critical(self):
        now = datetime.datetime(2026, 11, 23, 23, 30, tzinfo=zoneinfo.ZoneInfo("Europe/London"))
        rule = self.rule(mode="immediate", throttle_minutes=1, timezone="Europe/London",
                         quiet_hours_start=datetime.time(22, 0), quiet_hours_end=datetime.time(7, 0))
        AlertRecipient.objects.create(rule=rule, type="email", email="noc@example.invalid")
        # The test runs at fixed times: the rule must predate them whatever today's date is.
        AlertRule.objects.filter(pk=rule.pk).update(created=now - datetime.timedelta(days=1))
        rule.refresh_from_db()
        self.assertTrue(rule.in_quiet_hours(now))
        critical = deviation(self.fx, "crit", severity="critical")
        normal = deviation(self.fx, "normal", severity="medium")
        for d in (critical, normal):
            d.events.update(time=now - datetime.timedelta(minutes=10))
        with mock.patch("netbox_drift.jobs.ImmediateAlertJob.enqueue") as enqueue:
            dispatch.dispatch_immediate(now=now)
            scheduled = enqueue.call_args.kwargs["schedule_at"]
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("crit", mail.outbox[0].body)
        self.assertNotIn("normal", mail.outbox[0].body)
        self.assertEqual(scheduled.astimezone(rule.tz).hour, 7)
        morning = datetime.datetime(2026, 11, 24, 7, 5, tzinfo=zoneinfo.ZoneInfo("Europe/London"))
        with mock.patch("netbox_drift.jobs.ImmediateAlertJob.enqueue"):
            dispatch.dispatch_immediate(now=morning)
        self.assertEqual(len(mail.outbox), 2)
        self.assertIn("normal", mail.outbox[1].body)

    def test_digest_schedule_defaults(self):
        rule = self.rule(timezone="Europe/London")
        self.assertEqual((rule.mode, rule.schedule, rule.schedule_time), ("digest", "weekdays", datetime.time(8, 0)))
        friday_evening = datetime.datetime(2026, 11, 27, 18, 0, tzinfo=zoneinfo.ZoneInfo("Europe/London"))
        nxt = dispatch.next_digest_time(rule, friday_evening).astimezone(rule.tz)
        self.assertEqual((nxt.weekday(), nxt.hour, nxt.minute), (0, 8, 0))  # Monday 08:00
        rule.schedule, rule.schedule_weekday = "weekly", 2
        self.assertEqual(dispatch.next_digest_time(rule, friday_evening).astimezone(rule.tz).weekday(), 2)
        rule.schedule = "hourly"
        self.assertEqual(dispatch.next_digest_time(rule, friday_evening).astimezone(rule.tz).hour, 19)
        rule.schedule, rule.schedule_cron = "cron", "30 6 * * 1"
        self.assertEqual(dispatch.next_digest_time(rule, friday_evening).astimezone(rule.tz).minute, 30)

    def test_digest_content_and_skip(self):
        rule = self.rule()
        AlertRecipient.objects.create(rule=rule, type="email", email="noc@example.invalid")
        rule.last_digest_at = timezone.now() - datetime.timedelta(hours=12)
        rule.save()
        old = deviation(self.fx, "old-one", created=timezone.now() - datetime.timedelta(days=3),
                        device=self.fx.sw1)
        new = deviation(self.fx, "new-one", severity="critical", device=self.fx.sw1)
        Deviation.objects.filter(pk=new.pk).update(field="speed_kbps")  # shown by its label, not the data key
        closed = deviation(self.fx, "closed-one")
        closed.set_status("resolved", event=E.RESOLVED)
        Credential.objects.create(name="due", type="ssh_password",
                                  rotation_due=(timezone.now() + datetime.timedelta(days=3)).date())
        logs = dispatch.send_digest(rule)
        self.assertEqual(len(logs), 1)
        body = mail.outbox[0].body
        self.assertIn("New and reopened (1)", body)
        self.assertIn("new-one", body)
        html = mail.outbox[0].alternatives[0][0]
        self.assertIn("Speed kbps", html)
        self.assertNotIn("speed_kbps", html)
        self.assertIn("Outstanding (1)", body)
        self.assertIn("old-one", body)
        self.assertIn("Resolved (1)", body)
        self.assertIn(str(self.fx.sw1), body)  # top devices
        self.assertIn("due", body)  # rotation-due credentials
        self.assertTrue(mail.outbox[0].alternatives)
        rule.refresh_from_db()
        self.assertIsNotNone(rule.next_digest_at)
        self.assertEqual(rule.last_counts["severity"].get("critical"), 1)
        # Nothing new since: skipped, with one log row for the run and the schedule still advanced.
        before = rule.next_digest_at
        self.assertEqual(dispatch.send_digest(rule, now=timezone.now() + datetime.timedelta(days=1)), [])
        self.assertEqual(len(mail.outbox), 1)
        skipped = NotificationLog.objects.get(rule=rule, status="skipped")
        self.assertEqual((skipped.mode, skipped.recipient), ("digest", "1 recipient(s)"))
        self.assertIn("Nothing new or closed since", skipped.error)
        self.assertFalse(skipped.deviations.exists())
        rule.refresh_from_db()
        self.assertGreater(rule.next_digest_at, before)
        # "Send digest now" still sends, and leaves the scheduled window alone.
        rule.refresh_from_db()
        window = (rule.last_digest_at, rule.next_digest_at, rule.last_counts)
        self.assertEqual(len(dispatch.send_digest(rule, force=True)), 1)
        self.assertEqual(len(mail.outbox), 2)
        rule.refresh_from_db()
        self.assertEqual((rule.last_digest_at, rule.next_digest_at, rule.last_counts), window)
        _ = (old, new)

    def test_digest_groups_markers_and_order(self):
        from ..models import DeviationEvent

        rule = self.rule(item_cap=2, timezone="America/New_York")
        rule.last_digest_at = timezone.now() - datetime.timedelta(hours=6)
        rule.save()
        week_ago = timezone.now() - datetime.timedelta(days=7)
        fresh = deviation(self.fx, "fresh", severity="low")
        back = deviation(self.fx, "came-back", severity="medium", created=week_ago, device=self.fx.sw1)
        back.log_event(E.REOPENED)
        worse = deviation(self.fx, "got-worse", severity="high", created=week_ago)
        worse.log_event(E.SEVERITY_RAISED, data={"from": "low", "to": "high"})
        for i, severity in enumerate(("critical", "low", "medium")):
            deviation(self.fx, f"steady-{i}", severity=severity, created=week_ago - datetime.timedelta(hours=i))
        # An old severity change (before the window) is not marked.
        DeviationEvent.objects.filter(deviation__name="steady-2").delete()
        deviations = list(dispatch.rule_queryset(rule))
        ctx = dispatch.digest_context(rule, deviations, rule.last_digest_at, timezone.now())
        new, outstanding, resolved = ctx["groups"]
        self.assertEqual([r["name"] for r in new["rows"]], [f"{self.fx.sw1} › came-back", "fresh"])  # most severe first
        self.assertEqual(new["rows"][0]["marker"], "Reopened")
        self.assertEqual(new["rows"][1]["marker"], "")
        self.assertEqual((ctx["new_count"], ctx["reopened_count"]), (2, 1))
        # Severity increases first, then most severe, then oldest; cut to the item cap.
        self.assertEqual(outstanding["total"], 4)
        self.assertEqual([r["name"] for r in outstanding["rows"]], ["got-worse", "steady-0"])
        self.assertEqual(outstanding["rows"][0]["marker"], "Severity raised Low → High")
        self.assertIn("alert_rule=%d" % rule.pk, outstanding["url"])
        self.assertEqual(resolved["total"], 0)
        self.assertFalse(ctx["has_previous"])
        self.assertEqual(ctx["tz_name"], "America/New_York")
        subject, text, html = dispatch.render("digest", ctx, rule)
        self.assertIn("Showing 2 of 4", text)
        self.assertIn("Showing 2 of 4 &middot; <a href=", html)
        self.assertIn("America/New_York", html)
        self.assertIn("first digest for this rule", text)
        self.assertNotIn("CHANGE", html)
        # Device/VM name is not repeated before the object name.
        self.assertIn(f"{self.fx.sw1} › came-back", text)
        self.assertNotIn(f"{self.fx.sw1} / {self.fx.sw1}", text)
        # With an earlier digest's counts, the change columns appear.
        rule.last_counts = {"severity": {"high": 3}, "kind": {}}
        ctx = dispatch.digest_context(rule, deviations, rule.last_digest_at, timezone.now())
        _, text, html = dispatch.render("digest", ctx, rule)
        self.assertIn("CHANGE", html)
        self.assertIn("High      1 (-2)", text)

    def test_immediate_rows_say_what_changed(self):
        rule = self.rule(mode="immediate", throttle_minutes=1)
        AlertRecipient.objects.create(rule=rule, type="email", email="noc@example.invalid")
        old = timezone.now() - datetime.timedelta(minutes=5)
        new = deviation(self.fx, "brand-new")
        back = deviation(self.fx, "reopened-one", created=old - datetime.timedelta(days=2))
        back.events.update(time=old - datetime.timedelta(days=2))
        back.log_event(E.REOPENED)
        new.events.update(time=old)
        back.events.filter(event=E.REOPENED).update(time=old)
        with mock.patch("netbox_drift.jobs.ImmediateAlertJob.enqueue"):
            dispatch.dispatch_immediate()
        body = mail.outbox[0].body
        self.assertIn("Severity: High - New", body)
        self.assertIn("Severity: High - Reopened", body)
        self.assertIn("Network drift alert: rule", body)

    def test_emails_use_the_graphite_style(self):
        """Same look as netbox-nable-ncentral's patch announcements: inline styles only, no adaptive CSS."""
        rule = self.rule(mode="immediate")
        dev = deviation(self.fx, "styled")
        rendered = [
            dispatch.render("immediate", dispatch.immediate_context(rule, [dev]), rule)[2],
            dispatch.render("digest", dispatch.digest_context(rule, [dev], timezone.now() - datetime.timedelta(
                days=1), timezone.now()), rule)[2],
            dispatch.render("test", {"mode": "Custom SMTP"})[2],
        ]
        for html in rendered:
            self.assertIn('>IT OPERATIONS</p>', html)
            self.assertIn('bgcolor="#f0f3f5"', html)
            self.assertIn('bgcolor="#e4eaee"', html)
            for adaptive in ("<style", "color-scheme", "prefers-color-scheme", "data-ogsc", "data-ogsb",
                             "linear-gradient", "background-image"):
                self.assertNotIn(adaptive, html)
        self.assertIn('class="email-group"', rendered[1])

    def test_deviation_list_filters_used_by_email_links(self):
        from ..filtersets import DeviationFilterSet

        rule = self.rule(min_severity="high")
        high = deviation(self.fx, "high-one")
        low = deviation(self.fx, "low-one", severity="low")
        Deviation.objects.filter(pk=low.pk).update(first_seen=timezone.now() - datetime.timedelta(days=5))
        resolved = deviation(self.fx, "fixed-one")
        resolved.set_status("resolved", event=E.RESOLVED)

        def ids(**params):
            return set(DeviationFilterSet(params, Deviation.objects.all()).qs.values_list("name", flat=True))

        self.assertEqual(ids(alert_rule=rule.pk), {"high-one", "fixed-one"})
        self.assertEqual(ids(alert_rule=999999), set())
        since = (timezone.now() - datetime.timedelta(days=1)).isoformat()
        self.assertNotIn("low-one", ids(first_seen_after=since))
        self.assertEqual(ids(status_changed_after=since, status=["resolved"]), {"fixed-one"})
        _ = high

    def test_dispatch_due_initialises_and_sends_digest(self):
        rule = self.rule()
        AlertRecipient.objects.create(rule=rule, type="email", email="noc@example.invalid")
        deviation(self.fx, "x")
        dispatch.dispatch_due()
        rule.refresh_from_db()
        self.assertIsNotNone(rule.next_digest_at)
        AlertRule.objects.filter(pk=rule.pk).update(next_digest_at=timezone.now() - datetime.timedelta(minutes=1))
        dispatch.dispatch_due()
        self.assertEqual(len(mail.outbox), 1)

    def test_escalation(self):
        # A digest rule with the escalation trigger stored writes nothing: digests ignore trigger events.
        self.rule(name="digest", mode="digest", triggers=["escalation"], escalation_hours=4)
        rule = self.rule(mode="immediate", throttle_minutes=1, triggers=["escalation"], escalation_hours=4)
        AlertRecipient.objects.create(rule=rule, type="email", email="noc@example.invalid")
        stale = deviation(self.fx, "ageing", created=timezone.now() - datetime.timedelta(hours=5))
        deviation(self.fx, "fresh")
        self.assertEqual(dispatch.escalate(), 1)
        self.assertEqual(stale.events.filter(event=E.ESCALATED).get().data, {"rule": rule.pk})
        self.assertEqual(dispatch.escalate(), 0)  # once per rule
        stale.events.filter(event=E.ESCALATED).update(time=timezone.now() - datetime.timedelta(minutes=5))
        with mock.patch("netbox_drift.jobs.ImmediateAlertJob.enqueue"):
            dispatch.dispatch_immediate()
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("ageing", mail.outbox[0].body)

    def test_failed_send_retries_with_backoff(self):
        rule = self.rule()
        with mock.patch("django.core.mail.EmailMultiAlternatives.send", side_effect=OSError("connection refused")):
            log = delivery.queue_and_send(rule, "digest", "noc@example.invalid", "s", "t", "<p>h</p>", [])
        self.assertEqual((log.status, log.attempts), ("retrying", 1))
        self.assertIsNotNone(log.next_attempt)
        NotificationLog.objects.filter(pk=log.pk).update(next_attempt=timezone.now())
        with mock.patch("django.core.mail.EmailMultiAlternatives.send", side_effect=OSError("still down")):
            delivery.retry_failed()
            NotificationLog.objects.filter(pk=log.pk).update(next_attempt=timezone.now())
            delivery.retry_failed()
        log.refresh_from_db()
        self.assertEqual((log.status, log.attempts), ("failed", 3))
        NotificationLog.objects.filter(pk=log.pk).update(status="retrying", attempts=0,
                                                         next_attempt=timezone.now())
        delivery.retry_failed()
        log.refresh_from_db()
        self.assertEqual(log.status, "sent")

    def test_custom_smtp_uses_credential_and_masks_errors(self):
        credential = Credential(name="smtp", type="http_basic", username="relay")
        store_secrets(credential, {"password": "smtp-secret-pw"})
        credential.save()
        config = EmailSettings.load()
        config.mode, config.host, config.port, config.security = "custom", "smtp.example.invalid", 2525, "starttls"
        config.username, config.password_credential = "relay", credential
        config.save()
        backend = delivery.transport_backend(config)
        self.assertEqual((backend.host, backend.port, backend.use_tls, backend.password),
                         ("smtp.example.invalid", 2525, True, "smtp-secret-pw"))
        with mock.patch("django.core.mail.backends.smtp.EmailBackend.send_messages",
                        side_effect=OSError("auth failed for smtp-secret-pw")):
            log = delivery.queue_and_send(None, "test", "noc@example.invalid", "s", "t", "", [])
        self.assertNotIn("smtp-secret-pw", log.error)
        with self.assertRaises(RuntimeError) as ctx, mock.patch(
                "django.core.mail.backends.smtp.EmailBackend.send_messages", side_effect=OSError("boom")):
            delivery.send_test(config, "noc@example.invalid")
        self.assertIn("boom", str(ctx.exception))

    def test_rule_test_send_and_template_override(self):
        rule = self.rule(subject_template="Custom {{ count }} for {{ rule.name }}",
                         text_template="{% for d in deviations %}{{ d.name }};{% endfor %}")
        rule.full_clean()
        deviation(self.fx, "templated")
        self.user.email = "me@example.invalid"
        self.user.save()
        rule.mode = "immediate"
        rule.save()
        log = dispatch.send_rule_test(rule, self.user)
        self.assertEqual(log.status, "sent")
        self.assertTrue(mail.outbox[0].subject.startswith("[TEST] Custom 1 for rule"))
        self.assertEqual(mail.outbox[0].body, "templated;")
        bad = AlertRule(name="bad", subject_template="{{ ''.__class__.__mro__ }}")
        from jinja2.exceptions import SecurityError

        with self.assertRaises(SecurityError):
            from ..alerts.rendering import render

            render("immediate", {"count": 0, "deviations": [], "by_severity": {}, "rule": bad}, bad)
        _ = ContentType
