"""
System alerts, configured in Drift settings: credential rotation reminders and data source errors.

Each problem is a SystemAlertIssue row, open until it clears. The row records when it was last emailed, so:
- credentials get one reminder as each "days before" threshold is crossed, then one every N days once overdue;
- data source errors go out at most once per minimum gap (new problems found meanwhile wait and go together), with a
  reminder of everything still failing every N hours and one "recovered" email when it all clears.
"""
import datetime
import logging

from django.utils import timezone
from rq.timeouts import JobTimeoutException

from ..choices import (
    DataSourceTypeChoices, NotificationModeChoices as M, NotificationStatusChoices, ScheduleTypeChoices,
    SnapshotPurposeChoices, SnapshotStatusChoices, SystemAlertCategoryChoices as C,
)
from ..engine.schedule import overdue_after, schedule_period
from . import delivery, recipients
from .rendering import absolute, age_text, render

logger = logging.getLogger("netbox_drift.alerts")

# Snapshots that stand for a collection run (not one still being pushed, or abandoned).
RUN_STATES = (SnapshotStatusChoices.QUEUED, SnapshotStatusChoices.PROCESSING, SnapshotStatusChoices.COMPLETED)


def _settings():
    from ..models import DriftSettings

    return DriftSettings.load()


def _issues():
    from ..models import SystemAlertIssue

    return SystemAlertIssue.objects


def recipient_addresses(config, prefix, problems=None):
    """Addresses for the credential_* or source_* recipients in Drift settings."""
    problems = problems if problems is not None else []
    return recipients.addresses_for(
        getattr(config, f"{prefix}_alert_users").all(), getattr(config, f"{prefix}_alert_groups").all(),
        getattr(config, f"{prefix}_alert_emails") or [], problems)


def recipient_problems(config, prefix):
    """Plain-language reasons the recipients can't all be emailed, for the settings page."""
    problems = []
    if not recipient_addresses(config, prefix, problems) and not problems:
        problems.append("No recipients are set, so these alerts go to nobody.")
    return problems


def _send(config, prefix, mode, kind, context, issues):
    """One email per recipient; a Skipped log row when nobody can be emailed. Returns the logs."""
    from ..models import NotificationLog

    problems = []
    addresses = sorted(recipient_addresses(config, prefix, problems))
    subject, text, html = render(kind, context)
    if not addresses:
        entry = NotificationLog.objects.create(
            mode=mode, status=NotificationStatusChoices.SKIPPED, recipient="nobody", subject=subject,
            text_body=text, error=("No recipient with an email address. " + (" ".join(problems) or
                                                                           "No recipients are set."))[:500])
        entry.issues.set(issues)
        return [entry]
    if problems:
        logger.warning("System alerts (%s): %s", prefix, " ".join(problems))
    logs = []
    for address in addresses:
        log = delivery.queue_and_send(None, mode, address, subject, text, html, [])
        log.issues.set(issues)
        logs.append(log)
    return logs


def _open(category, now, detail="", credential=None, data_source=None, target="", data=None):
    """The open issue for this key, refreshed; created if there is none."""
    issue = _issues().filter(category=category, credential=credential, data_source=data_source, target=target,
                             resolved_at=None).first()
    if issue is None:
        return _issues().create(category=category, credential=credential, data_source=data_source, target=target,
                                detail=detail, data=data or {}, first_seen=now, last_seen=now)
    issue.last_seen, issue.detail = now, detail or issue.detail
    issue.save(update_fields=["last_seen", "detail"])
    return issue


# Data sources -----------------------------------------------------------------------------------------------------

def _target_detail(snapshot, target):
    for warning in snapshot.warnings or []:
        message = warning.get("message", "") if isinstance(warning, dict) else str(warning)
        if message.startswith(f"{target}: "):
            return message[len(target) + 2:][:500]
    return ""


def source_problems(source, config, now):
    """[(category, target, detail)] for one data source, from its current state."""
    found = []
    builtin = source.type in DataSourceTypeChoices.BUILT_IN
    # Whole runs failing.
    if builtin and source.consecutive_failures >= config.source_failure_threshold:
        runs = source.consecutive_failures
        found.append((C.SOURCE_FAILED, "", f"{runs} failed run{'' if runs == 1 else 's'} in a row. "
                                            f"{source.last_error or ''}".strip()))
    # The same targets failing in each of the last N runs (one-off blips never alert).
    runs = config.source_partial_runs
    full_runs = source.snapshots.filter(purpose=SnapshotPurposeChoices.FULL)  # onboarding runs aren't the source's
    snapshots = list(full_runs.filter(status__in=RUN_STATES).order_by("-started")[:runs])
    if len(snapshots) == runs:
        failing = None
        for snapshot in snapshots:
            targets = set((snapshot.scope or {}).get("failed_targets") or [])
            failing = targets if failing is None else failing & targets
        for target in sorted(failing or []):
            detail = _target_detail(snapshots[0], target)
            found.append((C.SOURCE_PARTIAL, target,
                          f"Failed in each of the last {runs} runs." + (f" {detail}" if detail else "")))
    # Scheduled sources that stopped running; external sources that went quiet.
    started = source.last_run or source.created
    if builtin and source.schedule_type != ScheduleTypeChoices.MANUAL:
        period = schedule_period(source, now)
        if period and started and now - started > overdue_after(period):
            found.append((C.SOURCE_OVERDUE, "", f"Hasn't run for {age_text(now - started)}; it is scheduled every "
                                                f"{age_text(period)}. Check that the Drift collect worker is "
                                                f"running."))
    if source.type == DataSourceTypeChoices.EXTERNAL and source.expect_data_hours:
        latest = source.snapshots.order_by("-started").values_list("started", flat=True).first() or source.created
        if latest and now - latest > datetime.timedelta(hours=source.expect_data_hours):
            found.append((C.SOURCE_OVERDUE, "", f"No data pushed for {age_text(now - latest)} (expected at least "
                                                f"every {source.expect_data_hours} h)."))
    # Data rejected by the ingestion API, or a snapshot that failed processing.
    completed = full_runs.filter(status=SnapshotStatusChoices.COMPLETED).order_by("-started") \
        .values_list("started", flat=True).first()
    if source.last_rejected_at and (completed is None or completed < source.last_rejected_at):
        found.append((C.SOURCE_REJECTED, "", f"The ingestion API rejected data: {source.last_rejected_message}"))
    else:
        latest = full_runs.exclude(status__in=(SnapshotStatusChoices.OPEN, SnapshotStatusChoices.ABORTED)) \
            .order_by("-started").first()
        collect_failed = builtin and source.consecutive_failures > 0  # already reported as a failed run
        if latest is not None and latest.status == SnapshotStatusChoices.FAILED and not collect_failed:
            errors = latest.errors or []
            message = errors[-1].get("message", "") if errors and isinstance(errors[-1], dict) else ""
            found.append((C.SOURCE_REJECTED, "", f"Snapshot #{latest.pk} failed: {message}".strip()))
    return found


def check_sources(now, config=None):
    """Open, refresh and resolve data source issues. Returns (opened, resolved) counts."""
    from ..models import DataSource

    config = config or _settings()
    ignored = set(config.source_alert_ignore.values_list("pk", flat=True))
    current = {}
    watched = set()
    for source in DataSource.objects.filter(enabled=True).exclude(pk__in=ignored):
        watched.add(source.pk)
        for category, target, detail in source_problems(source, config, now):
            current[(category, source.pk, target)] = (source, detail)
    opened = 0
    still_open = set()
    for (category, _, target), (source, detail) in current.items():
        issue = _open(category, now, detail=detail[:2000], data_source=source, target=target)
        opened += int(issue.first_seen == now)
        still_open.add(issue.pk)
    stale = _issues().filter(category__in=C.SOURCE, resolved_at=None).exclude(pk__in=still_open)
    # Disabling or ignoring a source closes its issues, but it hasn't recovered: no email says so.
    unwatched = list(stale.exclude(data_source__in=watched))
    resolved = stale.update(resolved_at=now)
    _mark_recovery_sent(unwatched)
    return opened, resolved


def _source_row(issue, now):
    source = issue.data_source
    return {
        "source": str(source) if source else "(deleted source)",
        "url": absolute(source.get_absolute_url()) if source else "",
        "category": issue.get_category_display(),
        "target": issue.target,
        "detail": issue.detail,
        "since": age_text(now - issue.first_seen),
        "resolved": age_text(now - issue.resolved_at) if issue.resolved_at else "",
    }


def source_context(new, still, recovered, now):
    from django.urls import reverse

    failing = sorted({str(i.data_source) for i in [*new, *still] if i.data_source})
    return {
        "new": [_source_row(i, now) for i in new],
        "still": [_source_row(i, now) for i in still],
        "recovered": [_source_row(i, now) for i in recovered],
        "failing_sources": failing,
        "failing_count": len(failing),
        "list_url": absolute(reverse("plugins:netbox_drift:systemalertissue_list") + "?status=open"),
        "settings_url": absolute(reverse("plugins:netbox_drift:settings")),
    }


def send_source_alerts(now, config=None):
    """Email data source problems when due. Returns the number of messages sent (or logged as skipped)."""
    from ..models import DriftSettings

    config = config or _settings()
    if not config.source_alerts_enabled:
        return 0
    open_issues = list(_issues().filter(category__in=C.SOURCE, resolved_at=None).select_related("data_source")
                       .order_by("first_seen"))
    recovered = [i for i in _issues().filter(category__in=C.SOURCE, resolved_at__isnull=False,
                                             last_notified__isnull=False).select_related("data_source")
                 if not (i.data or {}).get("recovery_sent")]
    new = [i for i in open_issues if i.last_notified is None]
    still = [i for i in open_issues if i.last_notified is not None]
    last = config.last_source_alert
    gap_passed = last is None or now - last >= datetime.timedelta(minutes=config.source_alert_min_gap_minutes)
    repeat_due = last is not None and now - last >= datetime.timedelta(hours=config.source_alert_repeat_hours)
    if not config.source_alert_recovery and recovered and not open_issues:
        _mark_recovery_sent(recovered)  # nothing to say about them
        recovered = []
    due = (new and gap_passed) or (open_issues and repeat_due) or (recovered and not open_issues and gap_passed)
    if not due:
        return 0
    logs = _send(config, "source", M.SOURCE_HEALTH, "source_health", source_context(new, still, recovered, now),
                 [*open_issues, *recovered])
    for issue in open_issues:
        issue.last_notified, issue.notify_count = now, issue.notify_count + 1
        issue.save(update_fields=["last_notified", "notify_count"])
    _mark_recovery_sent(recovered)
    DriftSettings.objects.filter(pk=config.pk).update(last_source_alert=now)
    config.last_source_alert = now
    return len(logs)


def _mark_recovery_sent(issues):
    for issue in issues:
        issue.data = {**(issue.data or {}), "recovery_sent": True}
        issue.save(update_fields=["data"])


# Credentials ------------------------------------------------------------------------------------------------------

def reminder_days(config):
    days = sorted({int(d) for d in (config.credential_reminder_days or []) if int(d) > 0}, reverse=True)
    return days or [30, 14, 7, 1]


def _credential_row(credential, today):
    left = (credential.rotation_due - today).days
    if left < 0:
        when = f"{-left} day{'' if left == -1 else 's'} overdue"
    elif left == 0:
        when = "due today"
    else:
        when = f"due in {left} day{'' if left == 1 else 's'}"
    return {"name": credential.name, "url": absolute(credential.get_absolute_url()),
            "type": credential.get_type_display(), "due": credential.rotation_due, "when": when,
            "overdue": left <= 0, "days_left": left}


def credential_context(remind, coming_up, today):
    from django.urls import reverse

    return {
        "remind": [_credential_row(c, today) for c in remind],
        "coming_up": [_credential_row(c, today) for c in coming_up],
        "overdue_count": sum(1 for c in remind if c.rotation_due <= today),
        "list_url": absolute(reverse("plugins:netbox_drift:credential_list")),
        "settings_url": absolute(reverse("plugins:netbox_drift:settings")),
    }


def _last_due(at, now):
    """The latest moment, up to now, that the daily time `at` came round."""
    today = timezone.localdate(now)
    due = timezone.make_aware(datetime.datetime.combine(today, at))
    return due if due <= now else timezone.make_aware(
        datetime.datetime.combine(today - datetime.timedelta(days=1), at))


def check_credentials(now, config=None):
    """
    Once a day after the configured time: update credential issues and email the reminders due today. Returns the
    number of messages sent (or logged as skipped).
    """
    from ..models import Credential, DriftSettings

    config = config or _settings()
    today = timezone.localdate(now)
    if not config.credential_alerts_enabled:
        return 0
    # Compared with the last time it was due, not today's date: a time after the day's last run (23:59) is picked up
    # by the first run of the next day.
    last, due = config.last_credential_check, _last_due(config.credential_alert_time, now)
    if last is not None and last >= due:
        return 0
    DriftSettings.objects.filter(pk=config.pk).update(last_credential_check=now)
    config.last_credential_check = now
    if last is None and timezone.localdate(due) != today:
        return 0  # never run before: start at the next send time

    days = reminder_days(config)
    window = today + datetime.timedelta(days=days[0])
    in_window = {c.pk: c for c in Credential.objects.filter(rotation_due__isnull=False, rotation_due__lte=window)}
    # Issues for credentials whose date was cleared, moved out of the window or changed (rotated) are closed.
    for issue in _issues().filter(category=C.CREDENTIAL_EXPIRY, resolved_at=None).select_related("credential"):
        credential = in_window.get(issue.credential_id)
        if credential is None or (issue.data or {}).get("due") != credential.rotation_due.isoformat():
            issue.resolved_at = now
            issue.save(update_fields=["resolved_at"])

    remind, coming_up, issues = [], [], []
    for credential in sorted(in_window.values(), key=lambda c: (c.rotation_due, c.name)):
        due = credential.rotation_due
        left = (due - today).days
        issue = _open(C.CREDENTIAL_EXPIRY, now, credential=credential, detail=f"Rotation due {due:%d %b %Y}",
                      data={"due": due.isoformat(), "sent": []})
        data = dict(issue.data or {})
        if left <= 0:
            last_sent = data.get("overdue_sent")
            needed = last_sent is None or \
                (today - datetime.date.fromisoformat(last_sent)).days >= config.credential_overdue_repeat_days
            if needed:
                data["overdue_sent"] = today.isoformat()
        else:
            crossed = [d for d in days if left <= d]
            needed = bool(crossed) and min(crossed) not in (data.get("sent") or [])
            if needed:  # everything crossed counts as sent, so a late check doesn't send several
                data["sent"] = sorted(set(data.get("sent") or []) | set(crossed), reverse=True)
        if needed:
            issue.data = data
            remind.append(credential)
            issues.append(issue)
        else:
            coming_up.append(credential)
    if not remind:
        return 0
    logs = _send(config, "credential", M.CREDENTIAL, "credential_expiry",
                 credential_context(remind, coming_up, today), issues)
    for issue in issues:
        issue.last_notified, issue.notify_count = now, issue.notify_count + 1
        issue.save(update_fields=["data", "last_notified", "notify_count"])
    return len(logs)


# Entry points -----------------------------------------------------------------------------------------------------

def dispatch_system(now=None, log=None):
    """Called by the 5-minute scheduler job. Each part is isolated, so one failing doesn't stop the others."""
    now = now or timezone.now()
    log = log or logger
    summary = {}
    config = _settings()
    for name, step in (("source_issues", lambda: check_sources(now, config)),
                       ("source_messages", lambda: send_source_alerts(now, config)),
                       ("credential_messages", lambda: check_credentials(now, config))):
        try:
            summary[name] = step()
        except JobTimeoutException:
            raise
        except Exception:
            log.exception("System alerts: %s failed", name)
            summary[name] = "error"
    return summary


def send_test(kind, user):
    """Render a system alert from current data and send it to the requesting user. Changes no alert state."""
    from ..models import Credential

    if not recipients.valid_email(user.email):
        raise ValueError("Your NetBox user has no valid email address.")
    config = _settings()
    now = timezone.now()
    if kind == "credential":
        today = timezone.localdate(now)
        window = today + datetime.timedelta(days=reminder_days(config)[0])
        due = list(Credential.objects.filter(rotation_due__isnull=False, rotation_due__lte=window)
                   .order_by("rotation_due", "name"))
        subject, text, html = render("credential_expiry", credential_context(due, [], today))
    else:
        open_issues = list(_issues().filter(category__in=C.SOURCE, resolved_at=None).select_related("data_source")
                           .order_by("first_seen"))
        subject, text, html = render("source_health", source_context([], open_issues, [], now))
    return delivery.queue_and_send(None, M.TEST, user.email, f"[TEST] {subject}", text, html, [])
