"""Alerting when something goes wrong: broken templates, crashed workers, two workers at once, odd schedules."""
import datetime
from unittest import mock

from django.core import mail
from django.core.exceptions import ValidationError
from django.urls import reverse
from django.utils import timezone

from utilities.testing import TestCase

from ..alerts import delivery, dispatch, rendering, system
from ..choices import DeviationEventChoices as E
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
