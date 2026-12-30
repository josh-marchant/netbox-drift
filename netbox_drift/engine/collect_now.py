"""
Collect now: collect one device or VM from every source that covers it, at once, and process the snapshots.

Used by the Drift card's "Collect now" button, by Add by address once it has created a device, and after an apply
("Check the result after applying"), so the person sees straight away what's left. Fixes for everything a new device
reports come from one collection (children of objects a fix creates refer to them: engine/proposals.Pending), so
there's never a round to repeat: the check after applying only confirms.
"""
import logging

from django.contrib.contenttypes.models import ContentType
from rq.timeouts import JobTimeoutException

from ..choices import SnapshotStatusChoices
from ..constants import plugin_setting

logger = logging.getLogger("netbox_drift.collect_now")

TIMEOUT = 30 * 60  # seconds: a few sources, one object each
CHECK_AFTER_LIMIT = 10  # devices/VMs collected again after one apply
ACTIVE = ("pending", "scheduled", "running")


class CollectError(Exception):
    pass


def runnable_sources(user):
    """Data sources this person may both see and run. None for a job whose user is gone or inactive."""
    from ..models import DataSource

    if user is None or not user.is_active:
        return DataSource.objects.none()
    return DataSource.objects.restrict(user, "view").restrict(user, "run")


def split_by_permission(user, sources):
    """(the sources this person may run, why the others are left out or ""). Sources they can't see aren't named."""
    from ..models import DataSource

    allowed = set(runnable_sources(user).filter(pk__in=[s.pk for s in sources]).values_list("pk", flat=True))
    left_out = [s for s in sources if s.pk not in allowed]
    if not left_out:
        return list(sources), ""
    visible = set(DataSource.objects.restrict(user, "view").values_list("pk", flat=True))
    names = [s.name for s in left_out if s.pk in visible]
    hidden = len(left_out) - len(names)
    if hidden:
        names.append(f"{'and ' if names else ''}{hidden} {'more ' if names else ''}not shown")
    return [s for s in sources if s.pk in allowed], f"Left out, no permission to run them: {', '.join(names)}."


def quiet_hours():
    value = plugin_setting("new_object_quiet_hours")
    return int(value) if value not in (None, "") else 24


def _jobs(obj):
    from core.models import Job

    from ..jobs import CollectObjectJob

    return Job.objects.filter(name=CollectObjectJob.name, object_type=ContentType.objects.get_for_model(obj),
                              object_id=obj.pk)


def running_job(obj):
    """The queued or running collection of this object, if any."""
    return _jobs(obj).filter(status__in=ACTIVE).order_by("-created").first()


def last_job(obj):
    """The latest finished collection of this object, if any."""
    return _jobs(obj).exclude(status__in=ACTIVE).order_by("-created").first()


def _extra_source_ids(obj):
    """Sources chosen for this object before (Add by address's), so later collections log in the same way."""
    ids = set()
    for job in _jobs(obj).order_by("-created")[:5]:
        ids.update((job.data or {}).get("extra_source_ids") or [])
    return sorted(ids)


def collect(obj, user=None, extra_sources=(), after_run=None):
    """
    Queue one collection of the object (on the collect queue). Returns the job; one already queued or running is
    returned unchanged. `after_run`: the remediation run this checks the result of.
    """
    from ..constants import COLLECT_QUEUE
    from ..jobs import CollectObjectJob

    if obj._meta.label_lower not in ("dcim.device", "virtualization.virtualmachine"):
        raise CollectError(f"Only devices and virtual machines can be collected on their own, not "
                           f"{obj._meta.verbose_name}.")
    if user is None or not user.has_perm("netbox_drift.run_datasource"):
        raise CollectError("You do not have permission to run data sources.")
    job = running_job(obj)
    if job is not None:
        return job
    from django.db import transaction

    from core.models import ObjectType

    extra = sorted({*(s.pk for s in extra_sources), *_extra_source_ids(obj)})
    # NetBox refuses a job whose object is a device or VM (they have no jobs feature), so the job is queued without
    # one and linked to the object here, for running_job() and the card. Job.enqueue hands the job to the queue on
    # commit: inside this block, the queued copy carries the link and data, and the worker's saves keep them.
    with transaction.atomic():
        job = CollectObjectJob.enqueue(user=user, queue_name=COLLECT_QUEUE, job_timeout=TIMEOUT,
                                       object_type=obj._meta.label_lower, object_id=obj.pk, extra_source_ids=extra,
                                       after_run=after_run)
        job.object_type = ObjectType.objects.get_for_model(obj)
        job.object_id = obj.pk
        job.data = {"extra_source_ids": extra, "after_run": after_run}  # what the card says while it waits
        job.save(update_fields=["object_type", "object_id", "data"])
    return job


def collecting_sources(obj, coverage, extra_source_ids=()):
    """Every usable covering source, then any chosen for the object (Add by address's)."""
    from ..models import DataSource

    sources = [c.source for c in coverage if c.usable]
    for source in DataSource.objects.filter(pk__in=extra_source_ids, enabled=True).order_by("name"):
        if source not in sources:
            sources.append(source)
    return sources


def why_no_source(coverage):
    if not coverage:
        return ("No data source can collect it: add a network devices or Dell iDRAC source (for a device), or a "
                "vCenter, Azure or Meraki source.")
    lines = []
    for c in coverage:
        reason = "; ".join(c.problems) if c.covers else c.reason
        lines.append(f"{c.source.name}: {reason}")
    return "No data source can collect it. " + " ".join(lines)


def source_result(source, snapshot):
    failed = (snapshot.scope or {}).get("failed_targets") or []
    messages = [e.get("message", "") for e in (snapshot.errors or [])]
    if failed:
        messages += [w.get("message", "") for w in (snapshot.warnings or []) if w.get("message")]
    ok = snapshot.status == SnapshotStatusChoices.COMPLETED and not failed
    return {"source": source.pk, "name": source.name, "snapshot": snapshot.pk, "ok": ok,
            "error": " ".join(m for m in messages if m)[:1000],
            "observations": (snapshot.counts or {}).get("observations", 0)}


def object_deviations(obj):
    """The object's open deviations, and the open fixes that build on them (its new interfaces' IPs and cables)."""
    from ..choices import DeviationStatusChoices as S
    from ..models import Deviation

    field = "device" if obj._meta.model_name == "device" else "virtual_machine"
    return Deviation.objects.filter(**{field: obj}, status__in=S.OUTSTANDING)


def fixes_for(obj):
    """(applicable fixes, open deviations without one) for the object."""
    deviations = list(object_deviations(obj).select_related("check_definition", "compliance_rule"))
    fixes = [d for d in deviations if d.can_apply]
    return fixes, [d for d in deviations if not d.can_apply]


def run_collection(obj, extra_source_ids=(), log=None, after_run=None, user=None):
    """
    Collect the object from each source `user` may run, now, and process the snapshots. Runs in CollectObjectJob, for
    the person who started it: permissions are read again here, as they may have changed since.
    """
    from ..collectors import CollectorError, run_collector
    from .coverage import sources_for
    from .processing import fail_snapshot, process_snapshot

    log = log or logger
    from ..models import DataSource

    chosen = list(DataSource.objects.filter(pk__in=extra_source_ids))
    coverage = sources_for(obj, chosen=chosen)
    sources = collecting_sources(obj, coverage, extra_source_ids)
    data = {"extra_source_ids": list(extra_source_ids), "after_run": after_run, "results": []}
    if not sources:
        visible = set(DataSource.objects.restrict(user, "view").values_list("pk", flat=True))
        shown = [c for c in coverage if c.source.pk in visible]
        data["error"] = why_no_source(shown) if shown or not coverage else "No data source can collect it."
        return data
    sources, left_out = split_by_permission(user, sources)
    if left_out:
        log.warning(left_out)
        data["skipped"] = left_out
        if not sources:
            data["error"] = left_out
            return data
    for source in sources:
        log.info("Collecting %s from %s", obj, source)
        try:
            snapshot = run_collector(source, log, only=obj)
        except CollectorError as exc:
            data["results"].append({"source": source.pk, "name": source.name, "snapshot": None, "ok": False,
                                    "error": str(exc)[:1000], "observations": 0})
            continue
        if snapshot.status == SnapshotStatusChoices.QUEUED:
            try:
                process_snapshot(snapshot, log)
            except Exception as exc:  # recorded on the snapshot; carry on with the other sources
                fail_snapshot(snapshot, f"Processing failed: {type(exc).__name__}: {exc}")
                if isinstance(exc, JobTimeoutException):  # the job is out of time: no other source gets a turn
                    raise
            snapshot.refresh_from_db()
        data["results"].append(source_result(source, snapshot))
    if not any(r["ok"] for r in data["results"]):
        data["error"] = "No source could collect it: see each source below."
    fixes, other = fixes_for(obj)
    data["fixes"], data["other"] = len(fixes), len(other)
    return data


def after_apply(run, user=None):
    """
    "Check the result after applying": collect again each device or VM a live run changed or created (up to
    CHECK_AFTER_LIMIT), so their cards show what's left. Returns the queued jobs.
    """
    from dcim.models import Device
    from virtualization.models import VirtualMachine

    from ..choices import RemediationStatusChoices, RemediationTargetChoices

    if run.status != RemediationStatusChoices.COMPLETED or run.dry_run or \
            run.target == RemediationTargetChoices.BRANCH:
        return []
    objects = []
    for result in (run.results or {}).values():
        if result.get("ok") and result.get("model") in ("dcim.device", "virtualization.virtualmachine") \
                and result.get("action") == "create" and result.get("pk"):
            model = Device if result["model"] == "dcim.device" else VirtualMachine
            objects.append(model.objects.filter(pk=result["pk"]).first())
    for deviation in run.deviations.select_related("device", "virtual_machine"):
        objects.append(deviation.device or deviation.virtual_machine)
    seen, jobs = set(), []
    for obj in objects:
        if obj is None or (type(obj), obj.pk) in seen:
            continue
        seen.add((type(obj), obj.pk))
        if len(jobs) >= CHECK_AFTER_LIMIT:
            break
        try:
            jobs.append(collect(obj, user, after_run=run.pk))
        except CollectError:
            continue
    return jobs


def quiet_objects(device_ids=None, vm_ids=None):
    """
    (device pks, VM pks) Drift first collected less than new_object_quiet_hours ago: no alert emails about them yet,
    while they're being brought into NetBox. Only the given candidates are checked.
    """
    from datetime import timedelta

    from django.db.models import Min
    from django.utils import timezone

    from dcim.models import Device
    from virtualization.models import VirtualMachine

    from ..models import Observation

    hours = quiet_hours()
    if hours <= 0:
        return set(), set()
    cutoff = timezone.now() - timedelta(hours=hours)
    out = []
    for model, ids in ((Device, device_ids), (VirtualMachine, vm_ids)):
        if ids is None:
            out.append(set())
            continue
        ct = ContentType.objects.get_for_model(model)
        out.append(set(Observation.objects.filter(matched_type=ct, matched_id__in=ids)
                       .values("matched_id").annotate(first=Min("in_snapshot__started"))
                       .filter(first__gte=cutoff).values_list("matched_id", flat=True)))
    return out[0], out[1]
