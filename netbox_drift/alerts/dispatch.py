"""Which deviations reach which people, and when: immediate (throttled) alerts, escalation and digests."""
import datetime
import logging
from collections import Counter

from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from rq.timeouts import JobTimeoutException

from ..choices import (
    AlertModeChoices, AlertTriggerChoices, DeviationEventChoices as E, DeviationStatusChoices as S,
    DigestScheduleChoices, NotificationStatusChoices, SeverityChoices,
)
from ..models import AlertRule, Credential, Deviation, DeviationEvent, NotificationLog
from ..secrets import sanitise
from . import delivery, recipients
from .rendering import deviation_row, list_url, render, rule_values

logger = logging.getLogger("netbox_drift.alerts")

OPEN_STATES = (S.OPEN, S.ACKNOWLEDGED, S.STALE, S.APPLIED_PENDING)


def _record_error(rule, mode, subject, error, log):
    """
    Show a rule's problem in the notification log, as a Failed row that was addressed to nobody. The same problem is
    recorded once a day, not on every run.
    """
    error = sanitise(error)[:500]
    since = timezone.now() - datetime.timedelta(days=1)
    try:
        with transaction.atomic():
            if not NotificationLog.objects.filter(rule=rule, status=NotificationStatusChoices.FAILED,
                                                  recipient=delivery.NOBODY, error=error, created__gte=since).exists():
                NotificationLog.objects.create(rule=rule, mode=mode, status=NotificationStatusChoices.FAILED,
                                               recipient=delivery.NOBODY, subject=subject, error=error)
    except Exception:
        log.exception("Alert rule %s: its error could not be recorded", rule)


def _rule_failed(rule, exc, log):
    """One rule hit an unexpected error: log it and let the caller carry on with the next rule."""
    log.exception("Alert rule %s failed", rule)
    _record_error(rule, rule.mode, "Alert rule failed", f"{type(exc).__name__}: {exc}", log)


def _record_template_errors(rule, mode, errors, log):
    for error in dict.fromkeys(errors):
        log.error("Alert rule %s: %s. The standard wording was used.", rule, error)
        _record_error(rule, mode, "Template error: the standard wording was used", error, log)


def _locked(rule):
    """
    The rule, locked until the transaction ends. None when another worker has it, or it no longer applies. Mail is
    queued under the lock and sent after it: nothing sent is ever rolled back, and two workers can't both queue it.
    """
    return AlertRule.objects.select_for_update(skip_locked=True).filter(
        pk=rule.pk, enabled=True, mode=rule.mode).first()


# Rule filters -----------------------------------------------------------------------------------------------------

def rule_queryset(rule, queryset=None):
    qs = (queryset if queryset is not None else Deviation.objects.all()).filter(informational=False)
    floor = SeverityChoices.RANK.get(rule.min_severity, 0)
    qs = qs.filter(severity__in=[s for s, rank in SeverityChoices.RANK.items() if rank >= floor])
    if rule.kinds:
        qs = qs.filter(kind__in=rule.kinds)
    checks = list(rule.checks.values_list("pk", flat=True))
    if checks:
        qs = qs.filter(check_definition__in=checks)
    sources = list(rule.data_sources.values_list("pk", flat=True))
    if sources:
        qs = qs.filter(data_sources__in=sources)
    sites = set(rule.sites.values_list("pk", flat=True))
    regions = list(rule.regions.all())
    if regions:
        from dcim.models import Site

        region_ids = set()
        for region in regions:
            region_ids.update(region.get_descendants(include_self=True).values_list("pk", flat=True))
        sites |= set(Site.objects.filter(region__in=region_ids).values_list("pk", flat=True))
    if sites:
        qs = qs.filter(site__in=sites)
    tenants = list(rule.tenants.values_list("pk", flat=True))
    if tenants:
        qs = qs.filter(tenant__in=tenants)
    roles = list(rule.roles.values_list("pk", flat=True))
    if roles:
        qs = qs.filter(role__in=roles)
    tags = list(rule.match_tags.values_list("pk", flat=True))
    if tags:
        qs = qs.filter(Q(device__tags__in=tags) | Q(virtual_machine__tags__in=tags))
    # Devices and VMs Drift first collected recently are quiet while they're brought into NetBox
    # (new_object_quiet_hours). Their "Undocumented device/VM" deviation has neither set, so new objects are still
    # reported.
    from ..engine.collect_now import quiet_objects

    devices, vms = quiet_objects(set(qs.exclude(device=None).values_list("device_id", flat=True)),
                                 set(qs.exclude(virtual_machine=None).values_list("virtual_machine_id", flat=True)))
    if devices:
        qs = qs.exclude(device__in=devices)
    if vms:
        qs = qs.exclude(virtual_machine__in=vms)
    # A fix that builds on another (a new device's interfaces, IPs, cables) is reported with that one, not on its own.
    qs = qs.filter(depends_on__isnull=True)
    return qs.distinct()


# Immediate --------------------------------------------------------------------------------------------------------

def _queue_run(when):
    """Queue an immediate-alert run, unless one is already waiting to run by then."""
    from core.models import Job

    from ..jobs import ImmediateAlertJob

    waiting = Job.objects.filter(name=ImmediateAlertJob.name, status__in=("pending", "scheduled"))
    if waiting.filter(Q(scheduled__isnull=True) | Q(scheduled__lte=when)).exists():
        return None
    return ImmediateAlertJob.enqueue(schedule_at=when)


def schedule_immediate():
    """Queue an immediate-alert run after the shortest throttle window, unless one is already waiting."""
    rules = AlertRule.objects.filter(enabled=True, mode=AlertModeChoices.IMMEDIATE)
    if not rules.exists():
        return None
    window = min(rules.values_list("throttle_minutes", flat=True))
    return _queue_run(timezone.now() + datetime.timedelta(minutes=window))


def _trigger_events(rule):
    return [AlertTriggerChoices.EVENT_MAP[t] for t in rule.triggers or [] if t in AlertTriggerChoices.EVENT_MAP]


def pending_events(rule, now):
    cursor = rule.last_immediate_at or rule.created
    events = (DeviationEvent.objects.filter(event__in=_trigger_events(rule), time__gt=cursor, time__lte=now,
                                            deviation__in=rule_queryset(rule))
              .select_related("deviation").order_by("time"))
    result = []
    for event in events:
        deviation = event.deviation
        if event.event == E.ESCALATED and (event.data or {}).get("rule") != rule.pk:
            continue
        if event.event != E.RESOLVED and deviation.status not in (S.OPEN, S.STALE):
            continue  # acknowledged, suppressed, dismissed or already handled: no repeat immediate alerts
        if deviation.flapping:
            continue  # flapping deviations are held to the digest
        # Only this rule's own immediate emails count, not a test or a digest sent by hand.
        already = NotificationLog.objects.filter(rule=rule, mode=AlertModeChoices.IMMEDIATE, deviations=deviation,
                                                 created__gte=event.time).exclude(
            status__in=(NotificationStatusChoices.FAILED, NotificationStatusChoices.SKIPPED)).exists()
        if not already:
            result.append(event)
    return result


def _record_unreached(rule, mode, deviations, routed, problems, log):
    """Warn about recipients that could not be emailed; log deviations that reached nobody as a Skipped row."""
    if problems:
        log.warning("Alert rule %s: %s", rule, " ".join(problems))
    reached = {d.pk for items in routed.values() for d in items}
    unreached = [d for d in deviations if d.pk not in reached]
    if not unreached:
        return None
    reason = " ".join(problems) or "The rule has no recipients."
    entry = NotificationLog.objects.create(
        rule=rule, mode=mode, status=NotificationStatusChoices.SKIPPED, recipient=delivery.NOBODY,
        subject=f"Not delivered: {len(unreached)} deviation(s)",
        error=f"No recipient with an email address. {reason}"[:500])
    entry.deviations.set(unreached[:200])
    return entry


def _severity_summary(deviations):
    """[("Critical", 1), ("High", 3)]: most severe first, only severities present."""
    counts = Counter(d.severity for d in deviations)
    return [(label, counts[value]) for value, label, _ in SeverityChoices.CHOICES[::-1] if counts.get(value)]


def immediate_context(rule, deviations, markers=None):
    from .rendering import absolute, event_marker

    markers = markers or {}
    deviations = sorted(deviations, key=lambda d: -d.severity_rank)
    cap = rule.item_cap
    return {
        "rule": rule_values(rule),
        "rule_url": absolute(rule.get_absolute_url()) if rule.pk else "",
        "count": len(deviations),
        "summary_only": len(deviations) > cap,
        "deviations": [deviation_row(d, event_marker(markers.get(d.pk), detected="New"))
                       for d in deviations[:cap]],
        "severity_summary": _severity_summary(deviations),
        "by_severity": dict(Counter(d.get_severity_display() for d in deviations)),
        "by_kind": dict(Counter(d.get_kind_display() for d in deviations)),
        "list_url": list_url(id=[d.pk for d in deviations][:200]),
    }


def _queue_messages(rule, events, log):
    deviations = list(dict.fromkeys(e.deviation for e in events))
    markers = {e.deviation_id: e for e in events}  # the latest event per deviation (events are in time order)
    problems, errors = [], []
    routed = recipients.resolve(rule, deviations, problems)
    _record_unreached(rule, AlertModeChoices.IMMEDIATE, deviations, routed, problems, log)
    logs = []
    for address, items in routed.items():
        subject, text, html = render("immediate", immediate_context(rule, items, markers), rule, errors)
        logs.append(delivery.queue(rule, AlertModeChoices.IMMEDIATE, address, subject, text, html, items))
    _record_template_errors(rule, AlertModeChoices.IMMEDIATE, errors, log)
    return logs


def _queue_immediate(rule, now, log):
    """Queue one rule's due emails and move its cursor on. Returns (logs, events held, when to run again or None)."""
    events = pending_events(rule, now)
    if not events:
        rule.last_immediate_at = now
        rule.save(update_fields=["last_immediate_at"])
        return [], 0, None
    again = []
    throttle = datetime.timedelta(minutes=rule.throttle_minutes)
    ready = [e for e in events if e.time <= now - throttle]
    young = [e for e in events if e.time > now - throttle]
    if young:
        again.append(min(e.time for e in young) + throttle)
    if rule.in_quiet_hours(now):
        to_send = [e for e in ready if e.deviation.severity == SeverityChoices.CRITICAL]
        waiting = [e for e in ready if e.deviation.severity != SeverityChoices.CRITICAL]
        if waiting:
            again.append(rule.quiet_hours_end_after(now))
    else:
        to_send, waiting = ready, []
    logs = _queue_messages(rule, to_send, log) if to_send else []
    # Advance the cursor only past what is fully handled; held/young events stay pending.
    remaining = waiting + young
    rule.last_immediate_at = (min(e.time for e in remaining) - datetime.timedelta(microseconds=1)) if remaining \
        else now
    rule.save(update_fields=["last_immediate_at"])
    return logs, len(waiting), min(again, default=None)


def dispatch_immediate(now=None, log=None):
    now = now or timezone.now()
    log = log or logger
    sent = held = 0
    again = []
    for listed in list(AlertRule.objects.filter(enabled=True, mode=AlertModeChoices.IMMEDIATE)):
        try:
            with transaction.atomic():
                rule = _locked(listed)
                if rule is None:
                    continue
                logs, waiting, when = _queue_immediate(rule, now, log)
        except JobTimeoutException:
            raise
        except Exception as exc:
            _rule_failed(listed, exc, log)
            continue
        delivery.send_queued(logs)
        sent += len(logs)
        held += waiting
        if when:
            again.append(when)
    if again:
        _queue_run(max(min(again), now + datetime.timedelta(minutes=1)))
    log.info("Immediate alerts: %d message(s) sent, %d held", sent, held)
    return {"sent": sent, "held": held}


# Escalation -------------------------------------------------------------------------------------------------------

def escalate(now=None, log=None):
    now = now or timezone.now()
    created = 0
    # Digests ignore trigger events, so only immediate rules escalate.
    for rule in AlertRule.objects.filter(enabled=True, mode=AlertModeChoices.IMMEDIATE):
        if AlertTriggerChoices.ESCALATION not in (rule.triggers or []):
            continue
        try:
            with transaction.atomic():
                count = _escalate_rule(rule, now)
        except JobTimeoutException:
            raise
        except Exception as exc:
            _rule_failed(rule, exc, log or logger)
        else:
            created += count
    return created


def _escalate_rule(rule, now):
    created = 0
    cutoff = now - datetime.timedelta(hours=rule.escalation_hours)
    for deviation in rule_queryset(rule).filter(status__in=(S.OPEN, S.STALE), first_seen__lte=cutoff):
        if not deviation.events.filter(event=E.ESCALATED, data__rule=rule.pk).exists():
            deviation.log_event(E.ESCALATED, note=f"Open for more than {rule.escalation_hours} hours "
                                                  f"(rule '{rule}').", data={"rule": rule.pk})
            created += 1
    return created


# Digests ----------------------------------------------------------------------------------------------------------

def next_digest_time(rule, after):
    tz = rule.tz
    local = after.astimezone(tz)
    if rule.schedule == DigestScheduleChoices.CRON:
        from croniter import croniter

        return croniter(rule.schedule_cron, local).get_next(datetime.datetime).astimezone(datetime.timezone.utc)
    if rule.schedule == DigestScheduleChoices.HOURLY:
        nxt = local.replace(minute=0, second=0, microsecond=0) + datetime.timedelta(hours=1)
        return nxt.astimezone(datetime.timezone.utc)
    at = rule.schedule_time or datetime.time(8, 0)
    candidate = local.replace(hour=at.hour, minute=at.minute, second=0, microsecond=0)
    if candidate <= local:
        candidate += datetime.timedelta(days=1)
    for _ in range(8):
        if rule.schedule == DigestScheduleChoices.WEEKDAYS and candidate.weekday() >= 5:
            candidate += datetime.timedelta(days=1)
            continue
        if rule.schedule == DigestScheduleChoices.WEEKLY and candidate.weekday() != rule.schedule_weekday:
            candidate += datetime.timedelta(days=1)
            continue
        break
    # Re-localise to handle DST transitions between days.
    candidate = candidate.replace(tzinfo=None).replace(tzinfo=tz)
    return candidate.astimezone(datetime.timezone.utc)


def _window_changes(ids, since, now):
    """({pk: reopened/unsuppressed event}, {pk: severity_raised event}) within the digest window (latest wins)."""
    reopened, raised = {}, {}
    events = DeviationEvent.objects.filter(
        deviation_id__in=ids, event__in=(E.REOPENED, E.UNSUPPRESSED, E.SEVERITY_RAISED), time__gt=since,
        time__lte=now).select_related("deviation").order_by("time")
    for event in events:
        (raised if event.event == E.SEVERITY_RAISED else reopened)[event.deviation_id] = event
    return reopened, raised


def _iso(when):
    return when.astimezone(datetime.timezone.utc).isoformat(timespec="seconds")


def digest_context(rule, deviations, since, now):
    """
    Three groups: new or reopened since the last digest, outstanding (severity increases first, then most severe and
    oldest), and resolved since the last digest. Each is cut to the rule's item cap with a link to the full list.
    """
    from ..choices import DeviationKindChoices
    from .rendering import event_marker

    ids = [d.pk for d in deviations]
    qs = Deviation.objects.filter(pk__in=ids).select_related(
        "device", "virtual_machine", "site", "check_definition", "compliance_rule")
    active = list(qs.filter(status__in=OPEN_STATES))
    counts_severity = Counter(d.severity for d in active)
    counts_kind = Counter(d.kind for d in active)
    previous = rule.last_counts or {}
    has_previous = bool(previous)
    severity_rows = [{"label": label, "count": counts_severity.get(value, 0),
                      "change": counts_severity.get(value, 0) - previous.get("severity", {}).get(value, 0)}
                     for value, label, _ in SeverityChoices.CHOICES[::-1]]
    kind_rows = [{"label": label, "count": counts_kind.get(value, 0),
                  "change": counts_kind.get(value, 0) - previous.get("kind", {}).get(value, 0)}
                 for value, label, _ in DeviationKindChoices.CHOICES]

    reopened, raised = _window_changes(ids, since, now)
    new = sorted((d for d in active if d.first_seen > since or d.pk in reopened),
                 key=lambda d: (-d.severity_rank, d.first_seen))
    new_ids = {d.pk for d in new}
    outstanding = sorted((d for d in active if d.pk not in new_ids),
                         key=lambda d: (d.pk not in raised, -d.severity_rank, d.first_seen))
    closed = list(qs.filter(status__in=(S.RESOLVED, S.APPLIED), status_changed__gt=since).order_by("-status_changed"))

    cap = rule.item_cap
    open_params = {"alert_rule": rule.pk, "status": list(OPEN_STATES)}
    if len(new_ids) <= 200:
        new_url = list_url(id=sorted(new_ids))  # includes reopened ones, whose first_seen is older
    else:
        new_url = list_url(**open_params, first_seen_after=_iso(since))

    def group(title, items, markers, url, resolved=False):
        return {"title": title, "total": len(items), "url": url, "resolved": resolved,
                "rows": [deviation_row(d, event_marker(markers.get(d.pk))) for d in items[:cap]]}

    groups = [
        group("New and reopened", new, reopened, new_url),
        group("Outstanding", outstanding, raised, list_url(**open_params, first_seen_before=_iso(since))),
        group("Resolved", closed, {}, list_url(alert_rule=rule.pk, status=[S.RESOLVED, S.APPLIED],
                                                status_changed_after=_iso(since)), resolved=True),
    ]
    top_devices = Counter(str(d.device or d.virtual_machine) for d in active
                          if d.device_id or d.virtual_machine_id).most_common(5)
    top_sites = Counter(str(d.site) for d in active if d.site_id).most_common(5)
    from ..models import DriftSettings
    from .system import reminder_days

    window = reminder_days(DriftSettings.load())[0]
    rotation_due = list(Credential.objects.filter(rotation_due__lte=(now + datetime.timedelta(days=window)).date())
                        .order_by("rotation_due").values("name", "rotation_due"))
    from .rendering import absolute

    return {
        "rule": rule_values(rule),
        "rule_url": absolute(rule.get_absolute_url()) if rule.pk else "",
        "since": since.astimezone(rule.tz),
        "now": now.astimezone(rule.tz),
        "tz_name": rule.timezone or "UTC",
        "has_previous": has_previous,
        "severity_rows": severity_rows,
        "kind_rows": kind_rows,
        "total_open": len(active),
        "groups": groups,
        "reopened_count": len(reopened.keys() & new_ids),
        "raised_count": len(raised),
        # Flat lists and counts, kept for subject lines and rule template overrides.
        "new": groups[0]["rows"],
        "new_count": len(new),
        "still_open": groups[1]["rows"],
        "still_open_count": len(outstanding),
        "closed": groups[2]["rows"],
        "closed_count": len(closed),
        "top_devices": top_devices,
        "top_sites": top_sites,
        "rotation_due": rotation_due,
        "list_url": list_url(**open_params),
        "new_url": new_url,
        "_counts": {"severity": dict(counts_severity), "kind": dict(counts_kind)},
    }


def send_digest(rule, now=None, force=False, log=None):
    with transaction.atomic():
        logs = _queue_digest(rule, now or timezone.now(), force, log or logger)
    delivery.send_queued(logs)
    return logs


def _queue_digest(rule, now, force, log):
    since = rule.last_digest_at or (now - datetime.timedelta(days=1))
    base = rule_queryset(rule).filter(
        Q(status__in=OPEN_STATES) | Q(status__in=(S.RESOLVED, S.APPLIED), status_changed__gt=since))
    deviations = list(base)
    problems, errors = [], []
    routed = recipients.resolve(rule, deviations, problems)
    logs = []
    overall = digest_context(rule, deviations, since, now) if deviations else None
    if rule.skip_if_empty and not force and not (overall and (overall["new_count"] or overall["closed_count"])):
        # One log row per skipped run (not per recipient), so a quiet hourly digest stays readable.
        NotificationLog.objects.create(
            rule=rule, mode=AlertModeChoices.DIGEST, status=NotificationStatusChoices.SKIPPED,
            recipient=f"{len(routed)} recipient(s)", subject="Digest skipped",
            error=f"Nothing new or closed since {since.astimezone(rule.tz):%Y-%m-%d %H:%M %Z}.")
        routed = {}
    else:
        _record_unreached(rule, AlertModeChoices.DIGEST, deviations, routed, problems, log)
    for address, items in routed.items():
        context = digest_context(rule, items, since, now)
        context.pop("_counts")
        subject, text, html = render("digest", context, rule, errors)
        logs.append(delivery.queue(rule, AlertModeChoices.DIGEST, address, subject, text, html, items))
    _record_template_errors(rule, AlertModeChoices.DIGEST, errors, log)
    if force:
        # "Send digest now" is extra: the scheduled digest still covers the same window and compares with the same
        # counts, so nothing new is used up.
        return logs
    # Compare the next digest with the whole rule's counts (not one recipient's share of them).
    last_counts = overall["_counts"] if overall else None
    rule.last_digest_at = now
    rule.next_digest_at = next_digest_time(rule, now)
    if last_counts is not None:
        rule.last_counts = last_counts
    rule.save(update_fields=["last_digest_at", "next_digest_at", "last_counts"])
    return logs


def dispatch_due(now=None, log=None):
    """Called by the 5-minute scheduler job."""
    now = now or timezone.now()
    log = log or logger
    escalated = escalate(now, log)
    digests = 0
    for listed in list(AlertRule.objects.filter(enabled=True, mode=AlertModeChoices.DIGEST)):
        try:
            with transaction.atomic():
                rule = _locked(listed)
                if rule is None:
                    continue
                logs = []
                if rule.next_digest_at is None:
                    rule.next_digest_at = next_digest_time(rule, now)
                    rule.save(update_fields=["next_digest_at"])
                elif rule.next_digest_at <= now:
                    logs = _queue_digest(rule, now, False, log)
        except JobTimeoutException:
            raise
        except Exception as exc:
            _rule_failed(listed, exc, log)
            continue
        delivery.send_queued(logs)
        digests += len(logs)
    immediate = dispatch_immediate(now, log)
    retried = delivery.retry_failed(now)
    summary = {"escalated": escalated, "digest_messages": digests, "retried": retried, **immediate}
    log.info("Alert dispatch: %s", summary)
    return summary


def send_rule_test(rule, user):
    """Preview a rule's email with current matching deviations and send it to the requesting user."""
    if not recipients.valid_email(user.email):
        raise ValueError("Your NetBox user has no valid email address.")
    now = timezone.now()
    if rule.mode == AlertModeChoices.DIGEST:
        deviations = list(rule_queryset(rule).filter(status__in=OPEN_STATES)[:500])
        context = digest_context(rule, deviations, rule.last_digest_at or now - datetime.timedelta(days=1), now)
        context.pop("_counts")
        kind = "digest"
    else:
        deviations = list(rule_queryset(rule).filter(status__in=(S.OPEN, S.STALE)).order_by("-last_seen")[:10])
        context = immediate_context(rule, deviations)
        kind = "immediate"
    errors = []
    subject, text, html = render(kind, context, rule, errors)
    if errors:
        raise ValueError(f"This rule's wording has an error. {' '.join(errors)}")
    return delivery.queue_and_send(rule, "test", user.email, f"[TEST] {subject}", text, html, deviations[:200])
