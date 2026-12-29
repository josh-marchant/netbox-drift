"""
Mail delivery. Two modes, following the netbox-nable-ncentral plugin: NetBox's own EMAIL settings, or a custom SMTP
server whose password is a Credential (so it can live in a key vault). Every send is logged to NotificationLog and
failures retry with backoff (3 attempts).
"""
import datetime
import logging
from email.utils import formataddr

from django.conf import settings
from django.core.mail import EmailMultiAlternatives, get_connection
from django.core.mail.backends.smtp import EmailBackend
from django.utils import timezone

from ..choices import EmailModeChoices, EmailSecurityChoices, NotificationStatusChoices
from ..models import EmailSettings, NotificationLog
from ..secrets import resolve_secrets, sanitise, secret_scope

logger = logging.getLogger("netbox_drift.alerts")

MAX_ATTEMPTS = 3
BACKOFF_MINUTES = (1, 5, 15)
# How long a worker has to finish one message before another may assume it died and send it instead.
SEND_WINDOW = datetime.timedelta(minutes=15)
NOBODY = "nobody"  # the recipient of log rows that record a problem, not a message


def transport_backend(config):
    if config.mode == EmailModeChoices.NETBOX:
        return get_connection(fail_silently=False)
    password = ""
    if config.password_credential_id:
        values = resolve_secrets(config.password_credential)
        password = values.get("password") or values.get("api_key") or ""
    # Every argument is given (empty, not None): Django 6.1 reads the EMAIL_* setting for any that is None, and those
    # settings raise once NetBox defines MAILERS (NetBox 4.7).
    return EmailBackend(host=config.host, port=config.port, username=config.username or "",
                        password=password or "", use_tls=config.security == EmailSecurityChoices.STARTTLS,
                        use_ssl=config.security == EmailSecurityChoices.TLS, timeout=config.timeout,
                        ssl_keyfile="", ssl_certfile="", fail_silently=False)


def from_header(config):
    address = config.from_address or getattr(settings, "DEFAULT_FROM_EMAIL", "") or getattr(settings, "SERVER_EMAIL",
                                                                                              "")
    name = " ".join((config.from_name or "").split())
    return formataddr((name, address)) if name else address


def _transmit(config, recipient, subject, text, html):
    """Send one message through the active mode. Raises RuntimeError, with any secret in the message masked."""
    with secret_scope():
        # Masked in here: leaving the scope forgets the SMTP password, so it could no longer be found in the error.
        try:
            backend = transport_backend(config)
            try:
                email = EmailMultiAlternatives(subject, text, from_header(config), [recipient], connection=backend)
                if html:
                    email.attach_alternative(html, "text/html")
                if email.send(fail_silently=False) != 1:
                    raise RuntimeError("The mail server did not accept the message.")
            finally:
                try:
                    backend.close()
                except Exception:
                    pass
        except Exception as exc:
            raise RuntimeError(sanitise(f"{type(exc).__name__}: {exc}")) from None


def send_message(log, config=None):
    """Attempt delivery of a NotificationLog entry. Updates its status. Returns True when sent."""
    if log.recipient == NOBODY:
        return False
    config = config or EmailSettings.load()
    log.attempts += 1
    try:
        _transmit(config, log.recipient, log.subject, log.text_body, log.html_body)
    except Exception as exc:
        log.error = str(exc)[:500]
        if log.attempts >= MAX_ATTEMPTS:
            log.status, log.next_attempt = NotificationStatusChoices.FAILED, None
        else:
            log.status = NotificationStatusChoices.RETRYING
            log.next_attempt = timezone.now() + datetime.timedelta(minutes=BACKOFF_MINUTES[log.attempts - 1])
        log.save()
        if config.password_credential_id and "auth" in log.error.lower():
            config.password_credential.record_use(False, log.error)
        return False
    log.status, log.sent_at, log.error, log.next_attempt = NotificationStatusChoices.SENT, timezone.now(), "", None
    log.save()
    if config.password_credential_id:
        config.password_credential.record_use(True)
    return True


def queue(rule, mode, recipient, subject, text, html, deviations):
    """
    Record a message for send_queued. If the worker dies before sending it, the scheduler's retry_failed picks it up
    once the send window has passed.
    """
    log = NotificationLog.objects.create(rule=rule, recipient=recipient, mode=mode, subject=subject, text_body=text,
                                         html_body=html, status=NotificationStatusChoices.RETRYING,
                                         next_attempt=timezone.now() + SEND_WINDOW)
    if deviations:
        log.deviations.set(deviations)
    return log


def _claim(log):
    """Take a message for this worker. False when another one has already taken or sent it."""
    until = timezone.now() + SEND_WINDOW
    taken = NotificationLog.objects.filter(pk=log.pk, status=NotificationStatusChoices.RETRYING,
                                           next_attempt=log.next_attempt).update(next_attempt=until)
    if taken:
        log.next_attempt = until
    return bool(taken)


def send_queued(logs):
    """Send messages from `queue`, outside any transaction. One failing doesn't stop the rest. Returns how many went."""
    sent = 0
    config = EmailSettings.load() if logs else None
    for log in logs:
        try:
            if _claim(log):
                sent += int(send_message(log, config))
        except Exception:
            logger.exception("Notification %s could not be sent", log.pk)
    return sent


def queue_and_send(rule, mode, recipient, subject, text, html, deviations):
    log = queue(rule, mode, recipient, subject, text, html, deviations)
    send_queued([log])
    return log


def retry_failed(now=None):
    now = now or timezone.now()
    return send_queued(list(NotificationLog.objects.filter(status=NotificationStatusChoices.RETRYING,
                                                           next_attempt__lte=now)))


def send_test(config, recipient):
    """Send a plain test message through the active mode. Raises on failure (message sanitised)."""
    from .rendering import render

    subject, text, html = render("test", {"mode": config.get_mode_display()})
    _transmit(config, recipient, subject, text, html)
