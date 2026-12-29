"""Alerting when something goes wrong: broken templates, crashed workers, two workers at once, odd schedules."""
import datetime
from unittest import mock

from django.core import mail
from django.core.exceptions import ValidationError
from django.urls import reverse
from django.utils import timezone

from utilities.testing import TestCase

from ..alerts import delivery, dispatch, rendering, system
from ..models import (
    AlertRecipient, AlertRule, Credential, DataSource, DriftSettings, EmailSettings, NotificationLog,
    SystemAlertIssue,
)
from ..secrets import store_secrets
from ..secrets.masking import forget_secrets
from .test_alerts import LOCMEM, deviation
from .test_system_alerts import at
from .utils import Fixtures, drift_settings

ENQUEUE = "netbox_drift.jobs.ImmediateAlertJob.enqueue"
SEND = "django.core.mail.EmailMultiAlternatives.send"


def minutes(n):
    return datetime.timedelta(minutes=n)


class AlertCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def rule(self, name="rule", recipient="noc@example.invalid", **kwargs):
        kwargs.setdefault("mode", "immediate")
        kwargs.setdefault("throttle_minutes", 1)
        rule = AlertRule.objects.create(name=name, **kwargs)
        AlertRule.objects.filter(pk=rule.pk).update(created=timezone.now() - datetime.timedelta(days=1))
        rule.refresh_from_db()
        if recipient:
            AlertRecipient.objects.create(rule=rule, type="email", email=recipient)
        return rule

    def ready(self, name, ago=10, **kwargs):
        dev = deviation(self.fx, name, **kwargs)
        dev.events.update(time=timezone.now() - minutes(ago))
        return dev

    def dispatch(self, **kwargs):
        with mock.patch(ENQUEUE) as enqueue:
            result = dispatch.dispatch_immediate(**kwargs)
        self.enqueued = [call.kwargs["schedule_at"] for call in enqueue.call_args_list]
        return result

    def recipients(self):
        return sorted(m.to[0] for m in mail.outbox)


@LOCMEM
@drift_settings(public_url="https://netbox.example.invalid")
class BrokenRuleTests(AlertCase):
    def test_broken_template_falls_back_and_other_rules_still_send(self):
        broken = self.rule("a-broken", "a@example.invalid", subject_template="{{ typo }}",
                           text_template="{{ rule.name }} custom")
        self.rule("b-fine", "b@example.invalid")
        self.ready("d1")
        with self.assertLogs("netbox_drift.alerts", "ERROR"):
            self.dispatch()
        self.assertEqual(self.recipients(), ["a@example.invalid", "b@example.invalid"])
        message = next(m for m in mail.outbox if m.to == ["a@example.invalid"])
        self.assertIn("[NetBox Drift] 1 new deviation", message.subject)  # the standard subject
        self.assertEqual(message.body, "a-broken custom")  # the good template is still used
        entry = NotificationLog.objects.get(rule=broken, status="failed")
        self.assertEqual(entry.recipient, "nobody")
        self.assertIn("subject_template: 'typo' is undefined", entry.error)
        # The same error isn't logged again for every email.
        deviation(self.fx, "d2")
        with self.assertLogs("netbox_drift.alerts", "ERROR"):
            self.dispatch(now=timezone.now() + minutes(2))
        self.assertEqual(NotificationLog.objects.filter(rule=broken, status="failed").count(), 1)
        # Retrying that row can't send anything.
        self.assertFalse(delivery.send_message(entry))
        entry.refresh_from_db()
        self.assertEqual(entry.status, "failed")

    def test_broken_digest_template_falls_back(self):
        past = timezone.now() - minutes(1)
        for name, template in (("a-broken", "{{ typo }}"), ("b-fine", "")):
            rule = self.rule(name, f"{name}@example.invalid", mode="digest", html_template=template)
            AlertRule.objects.filter(pk=rule.pk).update(next_digest_at=past)
        deviation(self.fx, "d1")
        with self.assertLogs("netbox_drift.alerts", "ERROR"):
            dispatch.dispatch_due()
        self.assertEqual(self.recipients(), ["a-broken@example.invalid", "b-fine@example.invalid"])

    def test_one_rule_failing_leaves_the_others_running(self):
        """An unexpected error in one rule, at each stage, is recorded and doesn't stop the next rule."""
        past = timezone.now() - minutes(1)
        for name in ("a-bad", "b-good"):
            rule = self.rule(f"{name}-digest", f"{name}-d@example.invalid", mode="digest")
            AlertRule.objects.filter(pk=rule.pk).update(next_digest_at=past)
            self.rule(f"{name}-now", f"{name}-i@example.invalid", triggers=["new", "escalation"], escalation_hours=1)
        self.ready("d1", created=timezone.now() - datetime.timedelta(hours=3))
        real = dispatch.rule_queryset

        def broken(rule, *args):
            if rule.name.startswith("a-bad"):
                raise RuntimeError("bug")
            return real(rule, *args)

        with mock.patch.object(dispatch, "rule_queryset", side_effect=broken), mock.patch(ENQUEUE), \
                self.assertLogs("netbox_drift.alerts", "ERROR"):
            summary = dispatch.dispatch_due()
        self.assertEqual(summary["escalated"], 1)
        self.assertEqual(self.recipients(), ["b-good-d@example.invalid", "b-good-i@example.invalid"])
        errors = NotificationLog.objects.filter(status="failed")
        self.assertEqual({e.rule.name for e in errors}, {"a-bad-digest", "a-bad-now"})
        self.assertIn("RuntimeError: bug", errors[0].error)
        # Nothing was used up: once fixed, both send.
        mail.outbox.clear()
        with mock.patch(ENQUEUE):
            dispatch.dispatch_due()
        self.assertEqual(self.recipients(), ["a-bad-d@example.invalid", "a-bad-i@example.invalid"])

    def test_preview_of_a_broken_template_says_why(self):
        rule = self.rule(subject_template="{{ typo }}")
        self.user.email = "me@example.invalid"
        self.user.save()
        with self.assertRaisesMessage(ValueError, "'typo' is undefined"):
            dispatch.send_rule_test(rule, self.user)
        self.assertEqual(len(mail.outbox), 0)


@LOCMEM
@drift_settings(public_url="https://netbox.example.invalid")
class TemplateTests(AlertCase):
    def test_typos_are_refused_when_saved(self):
        for field in ("subject_template", "text_template", "html_template"):
            for source in ("{{ typo }}", "{{ rule.typo }}", "{% for d in deviations %}{{ d.typo }}{% endfor %}",
                           "{% if %}", "{{ ''.__class__.__mro__ }}"):
                with self.subTest(field=field, source=source), self.assertRaises(ValidationError) as ctx:
                    AlertRule(name="x", mode="immediate", **{field: source}).full_clean()
                self.assertIn(field, ctx.exception.message_dict)
        # Names that only the other mode has.
        with self.assertRaises(ValidationError):
            AlertRule(name="x", mode="immediate", subject_template="{{ new_count }}").full_clean()
        AlertRule(name="x", mode="digest", subject_template="{{ new_count }} new").full_clean()

    def test_valid_templates_are_accepted(self):
        folder = rendering.TEMPLATE_DIR
        for mode in ("immediate", "digest"):
            subject = (folder / f"{mode}_subject.txt").read_text(encoding="utf-8").strip()
            text = (folder / f"{mode}.txt").read_text(encoding="utf-8")
            AlertRule(name="x", mode=mode, subject_template=subject, text_template=text).full_clean()
        AlertRule(name="x", mode="immediate", subject_template="{{ by_severity['High'] }} {{ by_kind['Missing'] }}",
                  text_template="{{ deviations[0].name }} {{ deviations[0].first_seen.strftime('%d %b') }} "
                                "{{ rule }} {{ rule.description }} {{ base_url }} {{ rule_url }}").full_clean()
        AlertRule(name="x", mode="digest", text_template="{{ groups[0].rows[0].url }} {{ top_devices[0][0] }} "
                                                         "{{ rotation_due[0].rotation_due.year }}").full_clean()

    def test_sample_has_the_same_names_as_real_emails(self):
        rule = self.rule()
        dev = self.ready("d1", device=self.fx.sw1)
        Credential.objects.create(name="due", type="ssh_password", rotation_due=timezone.localdate())
        real = {"immediate": dispatch.immediate_context(rule, [dev]),
                "digest": dispatch.digest_context(rule, [dev], timezone.now() - datetime.timedelta(days=1),
                                                  timezone.now())}
        real["digest"].pop("_counts")
        row = set(real["immediate"]["deviations"][0])
        for kind, context in real.items():
            sample = rendering.sample_context(kind, rule)
            self.assertEqual(set(sample), set(context), kind)
            rows = sample["deviations"] if kind == "immediate" else sample["groups"][0]["rows"]
            self.assertEqual(set(rows[0]), row)
        for name in ("groups", "severity_rows", "kind_rows", "rotation_due"):
            self.assertEqual(set(rendering.sample_context("digest", rule)[name][0]), set(real["digest"][name][0]))

    def test_changing_mode_checks_the_stored_template(self):
        rule = self.rule(mode="digest", subject_template="{{ new_count }} new")
        rule.full_clean()
        rule.mode = "immediate"
        with self.assertRaises(ValidationError) as ctx:
            rule.full_clean()
        # The form has no template fields, so the error can't be tied to one.
        self.assertEqual(list(ctx.exception.message_dict), ["__all__"])

    def test_stored_broken_template_does_not_block_other_edits(self):
        rule = self.rule(subject_template="{{ typo }}")
        rule = AlertRule.objects.get(pk=rule.pk)
        rule.enabled = False
        rule.full_clean()

    def test_templates_get_plain_values_only(self):
        rule = self.rule()
        dev = self.ready("d1")
        since = timezone.now() - datetime.timedelta(days=1)
        contexts = {"immediate": dispatch.immediate_context(rule, [dev]),
                    "digest": dispatch.digest_context(rule, [dev], since, timezone.now())}
        source = DataSource.objects.create(name="switches", type="devices", consecutive_failures=1)
        system.check_sources(timezone.now())
        contexts["source"] = system.source_context(list(SystemAlertIssue.objects.all()), [], [], timezone.now())
        credential = Credential.objects.create(name="c", type="ssh_password", rotation_due=timezone.localdate())
        contexts["credential"] = system.credential_context([credential], [], timezone.localdate())
        _ = source

        def check(value, path):
            self.assertFalse(hasattr(value, "_meta") or hasattr(value, "model"), path)
            if isinstance(value, dict):
                for key, item in value.items():
                    check(item, f"{path}.{key}")
            elif isinstance(value, (list, tuple)):
                for item in value:
                    check(item, f"{path}[]")
            elif isinstance(value, rendering.RuleValues):
                check(vars(value), path)
            else:
                self.assertIsInstance(value, (str, int, bool, type(None), datetime.date, datetime.time), path)

        for name, context in contexts.items():
            check(context, name)
        for expression in ("rule.recipients.all()", "rule.data_sources.first()", "rule.delete()", "rule.save()",
                           "rule.log.count()", "rule._meta", "rule.tags.all()"):
            for kind in ("immediate", "digest"):
                rule.subject_template = "{{ " + expression + " }}"
                with self.subTest(expression=expression, kind=kind), self.assertRaises(Exception):
                    rendering.render(kind, contexts[kind], rule)
        rule.subject_template = "{{ rule }} {{ rule.name }} {{ rule.id }} {{ rule.min_severity }}"
        self.assertEqual(rendering.render("immediate", contexts["immediate"], rule)[0],
                         f"rule rule {rule.pk} info")


@LOCMEM
@drift_settings()
class ImmediateTests(AlertCase):
    def test_test_email_or_digest_does_not_hide_the_alert(self):
        rule = self.rule()
        self.ready("d1")
        self.user.email = "me@example.invalid"
        self.user.save()
        self.assertEqual(dispatch.send_rule_test(rule, self.user).status, "sent")
        dispatch.send_digest(rule, force=True)
        mail.outbox.clear()
        self.dispatch()
        self.assertEqual(self.recipients(), ["noc@example.invalid"])

    def test_quiet_hours_queue_one_job(self):
        from core.models import Job

        from ..jobs import ImmediateAlertJob

        now = timezone.now()
        local = timezone.localtime(now)
        rule = self.rule(timezone=str(timezone.get_current_timezone()),
                         quiet_hours_start=(local - datetime.timedelta(hours=1)).time(),
                         quiet_hours_end=(local + datetime.timedelta(hours=2)).time())
        self.ready("d1", severity="medium")
        self.dispatch(now=now)
        self.assertEqual(self.enqueued, [rule.quiet_hours_end_after(now)])

        def waiting(when):
            Job.objects.all().delete()
            Job.objects.create(name=ImmediateAlertJob.name, status="scheduled", scheduled=when,
                               job_id="00000000-0000-0000-0000-000000000001")

        waiting(self.enqueued[0])
        self.dispatch(now=now + minutes(5))
        self.assertEqual(self.enqueued, [])
        # A job that only runs later doesn't cover something due sooner.
        waiting(now + datetime.timedelta(hours=8))
        self.dispatch(now=now + minutes(5))
        self.assertEqual(len(self.enqueued), 1)
        with mock.patch(ENQUEUE) as enqueue:
            dispatch.schedule_immediate()
            self.assertTrue(enqueue.called)
            waiting(now)
            enqueue.reset_mock()
            dispatch.schedule_immediate()
            self.assertFalse(enqueue.called)

    def test_rules_are_locked_while_their_mail_is_prepared_but_not_while_it_is_sent(self):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        self.rule()
        self.ready("d1")
        depth = len(connection.savepoint_ids)
        during = []

        def send(message, **kwargs):
            during.append(len(connection.savepoint_ids))
            return 1

        with CaptureQueriesContext(connection) as queries, mock.patch(SEND, autospec=True, side_effect=send):
            self.dispatch()
        self.assertTrue(any("SKIP LOCKED" in q["sql"] for q in queries))
        self.assertEqual(during, [depth])


@LOCMEM
@drift_settings()
class ScheduleTests(AlertCase):
    def test_enabling_or_switching_a_rule_starts_from_now(self):
        self.ready("backlog")
        off = self.rule("off", "off@example.invalid", enabled=False)
        digest = self.rule("digest", "digest@example.invalid", mode="digest")
        for rule in (off, digest):
            rule.enabled, rule.mode = True, "immediate"
            rule.save()
        self.dispatch()
        self.assertEqual(self.recipients(), [])
        deviation(self.fx, "new")
        self.dispatch(now=timezone.now() + minutes(2))
        self.assertEqual(self.recipients(), ["digest@example.invalid", "off@example.invalid"])

    def test_other_saves_keep_the_cursor(self):
        rule = self.rule()
        cursor = timezone.now() - minutes(30)
        rule.last_immediate_at = cursor
        rule.save(update_fields=["last_immediate_at"])
        rule.description = "edited"
        rule.save()
        rule.refresh_from_db()
        self.assertEqual(rule.last_immediate_at, cursor)
        # Only the named fields count with update_fields, and the reset is saved with them.
        rule.enabled = False
        rule.save()
        rule.enabled = True
        rule.save(update_fields=["description"])
        rule.refresh_from_db()
        self.assertEqual((rule.enabled, rule.last_immediate_at), (False, cursor))
        rule.enabled = True
        rule.save(update_fields=["enabled"])
        rule.refresh_from_db()
        self.assertGreater(rule.last_immediate_at, cursor)

    def test_api_schedule_change_recalculates_the_next_digest(self):
        rule = self.rule(mode="digest")
        far = timezone.now() + datetime.timedelta(days=5)
        AlertRule.objects.filter(pk=rule.pk).update(next_digest_at=far)
        self.user.is_superuser = True
        self.user.save()
        self.client.force_login(self.user)
        url = reverse("plugins-api:netbox_drift-api:alertrule-detail", args=[rule.pk])

        def patch(**data):
            response = self.client.patch(url, data, content_type="application/json")
            self.assertEqual(response.status_code, 200, response.content)
            rule.refresh_from_db()

        patch(description="unrelated")
        self.assertEqual(rule.next_digest_at, far)
        patch(schedule="hourly")
        self.assertIsNone(rule.next_digest_at)
        dispatch.dispatch_due()
        rule.refresh_from_db()
        self.assertLess(rule.next_digest_at, timezone.now() + minutes(61))

    def test_sending_a_digest_keeps_its_new_time(self):
        rule = self.rule(mode="digest")
        dispatch.send_digest(rule)
        rule.refresh_from_db()
        self.assertGreater(rule.next_digest_at, timezone.now())


@LOCMEM
@drift_settings()
class DeliveryTests(AlertCase):
    def test_mail_interrupted_by_a_dead_worker_is_retried(self):
        class Killed(BaseException):
            pass

        rule = self.rule()
        dev = self.ready("d1")
        with mock.patch(SEND, side_effect=Killed), self.assertRaises(Killed):
            self.dispatch()
        log = NotificationLog.objects.get()
        self.assertEqual((log.status, list(log.deviations.all())), ("retrying", [dev]))
        self.assertGreater(log.next_attempt, timezone.now())
        self.assertEqual(delivery.retry_failed(), 0)  # it could still be sending
        self.assertEqual(delivery.retry_failed(timezone.now() + datetime.timedelta(hours=1)), 1)
        self.assertEqual(self.recipients(), ["noc@example.invalid"])
        _ = rule

    def test_a_message_is_only_sent_by_the_worker_that_claims_it(self):
        log = delivery.queue(None, "digest", "noc@example.invalid", "s", "t", "", [])
        other = NotificationLog.objects.get(pk=log.pk)
        delivery.send_queued([other])
        delivery.send_queued([log])
        self.assertEqual(len(mail.outbox), 1)

    def test_one_recipient_failing_leaves_the_others(self):
        rule = self.rule(recipient="a@example.invalid")
        AlertRecipient.objects.create(rule=rule, type="email", email="b@example.invalid")
        self.ready("d1")
        real = delivery.send_message

        def send(log, *args):
            if log.recipient.startswith("a@"):
                raise RuntimeError("bug")
            return real(log, *args)

        with mock.patch.object(delivery, "send_message", side_effect=send), \
                self.assertLogs("netbox_drift.alerts", "ERROR"):
            self.dispatch()
        self.assertEqual(self.recipients(), ["b@example.invalid"])
        # A later retry run is isolated the same way.
        delivery.queue(rule, "immediate", "c@example.invalid", "s", "t", "", [])
        NotificationLog.objects.filter(status="retrying").update(next_attempt=timezone.now())
        with mock.patch.object(delivery, "send_message", side_effect=send), \
                self.assertLogs("netbox_drift.alerts", "ERROR"):
            self.assertEqual(delivery.retry_failed(), 1)

    def test_smtp_password_is_masked_in_errors(self):
        credential = Credential(name="smtp", type="http_basic", username="relay")
        store_secrets(credential, {"password": "smtp-pw-example"})
        credential.save()
        config = EmailSettings.load()
        config.mode, config.host, config.username = "custom", "smtp.example.invalid", "relay"
        config.password_credential = credential
        config.save()
        backend = "django.core.mail.backends.smtp.EmailBackend"
        forget_secrets()  # nothing left over from storing it
        with mock.patch(f"{backend}.send_messages", side_effect=OSError("refused smtp-pw-example")):
            log = delivery.queue_and_send(None, "test", "noc@example.invalid", "s", "t", "", [])
            self.assertIn("[redacted]", log.error)
            self.assertNotIn("smtp-pw-example", log.error)
            with self.assertRaises(RuntimeError) as ctx:
                delivery.send_test(config, "noc@example.invalid")
            self.assertNotIn("smtp-pw-example", str(ctx.exception))
        with mock.patch(f"{backend}.__init__", side_effect=ValueError("bad option smtp-pw-example")), \
                self.assertRaises(RuntimeError) as ctx:
            delivery.send_test(config, "noc@example.invalid")
        self.assertNotIn("smtp-pw-example", str(ctx.exception))


@LOCMEM
@drift_settings()
class SystemTests(TestCase):
    def setUp(self):
        super().setUp()
        self.config = DriftSettings.load()
        self.config.credential_alert_emails = ["keys@example.invalid"]
        self.config.source_alert_emails = ["ops@example.invalid"]
        self.config.save()

    def tick(self, now):
        system.check_sources(now)
        return system.send_source_alerts(now)

    def test_unwatched_source_is_closed_without_a_recovered_email(self):
        t0 = timezone.now()
        off = DataSource.objects.create(name="off", type="devices", consecutive_failures=1)
        ignored = DataSource.objects.create(name="ignored", type="devices", consecutive_failures=1)
        fixed = DataSource.objects.create(name="fixed", type="devices", consecutive_failures=1)
        self.assertEqual(self.tick(t0), 1)
        DataSource.objects.filter(pk=off.pk).update(enabled=False)
        self.config.source_alert_ignore.add(ignored)
        later = t0 + datetime.timedelta(hours=2)
        self.assertEqual(self.tick(later), 0)
        self.assertEqual(SystemAlertIssue.objects.filter(resolved_at=None).get().data_source, fixed)
        DataSource.objects.filter(pk=fixed.pk).update(consecutive_failures=0)
        self.assertEqual(self.tick(later + minutes(5)), 1)
        body = mail.outbox[-1].body
        self.assertIn("fixed", body)
        self.assertNotIn("ignored", body)

    def test_reminders_with_a_send_time_after_the_last_run_of_the_day(self):
        self.config.credential_alert_time = datetime.time(23, 59)
        self.config.save()
        Credential.objects.create(name="switch-admin", type="ssh_password", rotation_due=at(5).date())
        self.assertEqual(system.check_credentials(at(0, 10)), 0)
        self.assertEqual(system.check_credentials(at(0, 23, 57)), 0)
        self.assertEqual(system.check_credentials(at(1, 0, 2)), 1)
        self.assertEqual(system.check_credentials(at(1, 0, 7)), 0)
        self.assertEqual(system.check_credentials(at(1, 23, 57)), 0)
        self.assertEqual(len(mail.outbox), 1)
