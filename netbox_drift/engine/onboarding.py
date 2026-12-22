"""
Onboarding: bring one device or VM into NetBox now.

A session runs in rounds. Each round collects the object from every source that covers it (plus any source chosen
for it, e.g. by onboard by address), as incomplete onboarding snapshots processed at once. The user then reviews and
applies its fixes. Children of new objects (the IPs on a new interface, the members of a new LAG) only show up when
the object is collected again, so a live apply starts the next round. A round that leaves nothing to apply finishes
the session.
"""
import logging

from django.db import transaction
from django.utils import timezone

from ..choices import OnboardingStatusChoices as O
from ..choices import SnapshotStatusChoices
from ..constants import plugin_setting

logger = logging.getLogger("netbox_drift.onboarding")

ROUND_TIMEOUT = 30 * 60  # seconds: a few sources, one device each


class OnboardingError(Exception):
    pass


def hold_hours():
    value = plugin_setting("onboarding_alert_hold_hours")
    return int(value) if value not in (None, "") else 24


def start(obj, user=None, extra_sources=()):
    """
    Start (or continue) onboarding a device or VM and queue a collection round. Returns the session. An object has at
    most one active session: starting again while one is collecting returns it unchanged.
    """
    from ..models import Onboarding

    with transaction.atomic():
        session = Onboarding.active_for(obj)
        if session is not None and session.is_running:
            return session
        if session is None:
            field = "device" if obj._meta.model_name == "device" else "virtual_machine"
            if field == "virtual_machine" and obj._meta.model_name != "virtualmachine":
                raise OnboardingError(f"Only devices and virtual machines can be onboarded, not "
                                      f"{obj._meta.verbose_name}.")
            session = Onboarding.objects.create(**{field: obj}, created_by=user)
        if extra_sources:
            session.extra_sources.add(*extra_sources)
    queue_round(session, user)
    return session


def queue_round(session, user=None):
    """Queue the next collection round on the collect queue."""
    from ..constants import COLLECT_QUEUE
    from ..jobs import OnboardJob

    session.status, session.error = O.QUEUED, ""
    session.extend_hold(hold_hours())
    session.save()
    job = OnboardJob.enqueue(user=user, queue_name=COLLECT_QUEUE, job_timeout=ROUND_TIMEOUT,
                             onboarding_id=session.pk)
    type(session).objects.filter(pk=session.pk).update(job_id=job.pk)
    session.job_id = job.pk
    return job


def collecting_sources(session, coverage=None):
    """The sources a round collects from: every usable covering source, then any chosen for the session."""
    from .coverage import sources_for

    coverage = sources_for(session.object) if coverage is None else coverage
    sources = [c.source for c in coverage if c.usable]
    for source in session.extra_sources.filter(enabled=True).order_by("name"):
        if source not in sources:
            sources.append(source)
    return sources


def why_no_source(coverage):
    if not coverage:
        return ("No data source can collect it: add a network devices or Dell iDRAC source (for a device), or a "
                "vCenter or Meraki source.")
    lines = []
    for c in coverage:
        reason = "; ".join(c.problems) if c.covers else c.reason
        lines.append(f"{c.source.name}: {reason}")
    return "No data source can collect it. " + " ".join(lines)


def _round_result(source, snapshot):
    failed = (snapshot.scope or {}).get("failed_targets") or []
    messages = [e.get("message", "") for e in (snapshot.errors or [])]
    if failed:
        messages += [w.get("message", "") for w in (snapshot.warnings or []) if w.get("message")]
    ok = snapshot.status == SnapshotStatusChoices.COMPLETED and not failed
    return {"source": source.pk, "name": source.name, "snapshot": snapshot.pk, "ok": ok,
            "error": " ".join(m for m in messages if m)[:1000],
            "observations": (snapshot.counts or {}).get("observations", 0)}


def applicable(session):
    """The session's open deviations that have a fix that can be applied."""
    return [d for d in session.open_deviations().select_related("check_definition") if d.can_apply]


def run_round(session, log=None):
    """Collect the object from each source now and process the snapshots. Runs in OnboardJob."""
    from ..collectors import CollectorError, run_collector
    from .coverage import sources_for
    from .processing import process_snapshot

    log = log or logger
    obj = session.object
    session.status, session.error = O.COLLECTING, ""
    session.save(update_fields=["status", "error"])
    coverage = sources_for(obj)
    sources = collecting_sources(session, coverage)
    if not sources:
        _finish_round(session, O.FAILED, [], why_no_source(coverage))
        return session

    results = []
    for source in sources:
        log.info("Collecting %s from %s", obj, source)
        try:
            snapshot = run_collector(source, log, only=obj)
        except CollectorError as exc:
            results.append({"source": source.pk, "name": source.name, "snapshot": None, "ok": False,
                            "error": str(exc)[:1000], "observations": 0})
            continue
        session.snapshots.add(snapshot)
        if snapshot.status == SnapshotStatusChoices.QUEUED:
            try:
                process_snapshot(snapshot, log)
            except Exception as exc:  # recorded on the snapshot by fail_snapshot; carry on with the other sources
                from .processing import fail_snapshot

                fail_snapshot(snapshot, f"Processing failed: {type(exc).__name__}: {exc}")
            snapshot.refresh_from_db()
        results.append(_round_result(source, snapshot))

    if not any(r["ok"] for r in results):
        _finish_round(session, O.FAILED, results, "No source could collect it this round: see each source below.")
        return session
    fixes = len(applicable(session))
    if fixes == 0:
        _finish_round(session, O.DONE, results)
    else:
        _finish_round(session, O.REVIEW, results)
    return session


def _finish_round(session, status, results, error=""):
    now = timezone.now()
    session.round += 1
    session.status, session.results, session.error = status, results, error
    session.history = (session.history or []) + [{
        "round": session.round, "at": now.isoformat(), "status": status,
        "fixes": len(applicable(session)) if status != O.FAILED else None,
        "sources": [r["name"] for r in results if r.get("ok")]}]
    if status == O.DONE:
        session.finished = now
    else:
        session.extend_hold(hold_hours())
    session.save()


def close(session, user=None):
    """Stop onboarding: the object's alerts are no longer held."""
    session.status, session.finished = O.CLOSED, timezone.now()
    session.save()
    return session


def after_apply(session, run, user=None):
    """
    A run applied some of the session's fixes. Applied live, collect again: what hangs off new objects only shows up
    now. Applied to a branch, the next round would still compare with main, so the session waits for the merge.
    """
    from ..choices import RemediationStatusChoices, RemediationTargetChoices

    if run.status != RemediationStatusChoices.COMPLETED or run.dry_run:
        return None
    if run.target == RemediationTargetChoices.BRANCH:
        return None
    return queue_round(session, user)


def is_established(obj):
    """
    Already onboarded: a session for it finished, or a source's latest full run matched it (so scheduled runs collect
    it). A session closed early doesn't count.
    """
    from django.contrib.contenttypes.models import ContentType

    from ..choices import SnapshotPurposeChoices
    from ..models import Observation, Onboarding

    if Onboarding.for_object(obj).filter(status=O.DONE).exists():
        return True
    return Observation.objects.filter(
        matched_type=ContentType.objects.get_for_model(obj), matched_id=obj.pk, in_snapshot__complete=True,
        in_snapshot__purpose=SnapshotPurposeChoices.FULL).exists()


def held_objects():
    """(device pks, VM pks) whose alerts are held by an active onboarding session. Stack members count."""
    from dcim.models import Device

    from ..models import Onboarding

    rows = list(Onboarding.holding().values_list("device_id", "device__virtual_chassis_id", "virtual_machine_id"))
    devices = {d for d, _, _ in rows if d}
    stacks = {vc for _, vc, _ in rows if vc}
    if stacks:
        devices |= set(Device.objects.filter(virtual_chassis_id__in=stacks).values_list("pk", flat=True))
    return devices, {v for _, _, v in rows if v}


# Discovered, not in NetBox ------------------------------------------------------------------------------------------

DISCOVERED_CHECKS = {
    "device-undocumented": "devices",
    "vm-undocumented": "vms",
    "cluster-undocumented": "clusters",
    "scan-undocumented": "hosts",
}
DISCOVERED_SHOWN = 100


def discovered(user):
    """
    What sources found that isn't in NetBox: open "undocumented" deviations of devices, VMs, clusters and answering
    hosts. A read-only view: nothing is stored. A device reported by a source that logs in to NetBox devices
    (network devices, iDRAC) is a device Drift logged in to but couldn't match: its own section, as it most likely
    needs its serial or name corrected, not a new device.
    """
    from ..choices import DataSourceTypeChoices
    from ..choices import DeviationStatusChoices as S
    from ..models import Deviation

    qs = (Deviation.objects.restrict(user, "view")
          .filter(status__in=S.OUTSTANDING, check_definition__slug__in=list(DISCOVERED_CHECKS))
          .select_related("check_definition", "site").prefetch_related("data_sources").order_by("-last_seen"))
    sections = {key: {"rows": [], "count": 0} for key in ("devices", "logged_in", "vms", "clusters", "hosts")}
    for deviation in qs:
        key = DISCOVERED_CHECKS[deviation.check_definition.slug]
        sources = list(deviation.data_sources.all())
        if key == "devices" and sources and all(s.type in DataSourceTypeChoices.TARGETED for s in sources):
            key = "logged_in"
        section = sections[key]
        section["count"] += 1
        if len(section["rows"]) < DISCOVERED_SHOWN:
            lines = (deviation.message_parts or {}).get("lines") or []
            section["rows"].append({"deviation": deviation, "sources": sources,
                                    "lines": [ln for ln in lines if ln.get("label") and ln.get("value")]})
    return sections
