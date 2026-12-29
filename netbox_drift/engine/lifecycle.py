"""Deviation lifecycle: idempotent upsert by fingerprint, reopen, suppression, flap detection and auto-resolve."""
import datetime
from dataclasses import dataclass, field

from django.contrib.contenttypes.models import ContentType
from django.db import IntegrityError, transaction
from django.utils import timezone

from ..choices import DeviationEventChoices as E
from ..choices import DeviationKindChoices, DeviationStatusChoices as S, SeverityChoices, SnapshotStatusChoices
from ..constants import OWNERSHIP_STALE_DAYS, plugin_setting
from .. import events as drift_events
from ..models import Deviation, DeviationEvent, Suppression

UPDATABLE = ("kind", "check_definition", "compliance_rule", "object_type", "netbox_object_type", "netbox_object_id",
             "observed_key", "key_str", "field", "name", "message", "message_parts", "field_diffs", "proposed_change",
             "conflicts", "informational", "observation", "site", "tenant", "role", "device", "virtual_machine",
             "severity")


@dataclass
class LifecycleResult:
    created: list = field(default_factory=list)
    reopened: list = field(default_factory=list)
    resolved: list = field(default_factory=list)
    severity_raised: list = field(default_factory=list)
    updated: list = field(default_factory=list)
    suppressed: list = field(default_factory=list)

    @property
    def alertable(self):
        return bool(self.created or self.reopened or self.severity_raised or self.resolved)

    def merge(self, other):
        for name in ("created", "reopened", "resolved", "severity_raised", "updated", "suppressed"):
            getattr(self, name).extend(getattr(other, name))
        return self

    def summary(self):
        return {name: len(getattr(self, name)) for name in
                ("created", "reopened", "resolved", "severity_raised", "updated", "suppressed")}


class SuppressionIndex:
    def __init__(self):
        self.items = [s for s in Suppression.objects.filter(enabled=True) if s.is_active]
        self._tags = {}

    def tags_for(self, deviation):
        key = (deviation.netbox_object_type_id, deviation.netbox_object_id)
        if key not in self._tags:
            obj = deviation.netbox_object if deviation.netbox_object_id else None
            self._tags[key] = set(obj.tags.values_list("pk", flat=True)) if obj is not None and hasattr(obj, "tags") \
                else set()
        return self._tags[key]

    def match(self, deviation):
        for suppression in self.items:
            if suppression.matches(deviation, tag_ids=self.tags_for(deviation) if suppression.tag_id else None):
                return suppression
        return None


def _values(detection):
    obj = detection.netbox_object
    ctx = detection.context or {}
    return {
        "kind": detection.kind,
        "severity": detection.severity or SeverityChoices.MEDIUM,
        "check_definition": detection.check,
        "compliance_rule": detection.compliance_rule,
        "object_type": detection.object_type,
        "netbox_object_type": ContentType.objects.get_for_model(obj) if obj is not None else None,
        "netbox_object_id": obj.pk if obj is not None else None,
        "observed_key": detection.observed_key or {},
        "key_str": detection.key_str[:1000],
        "field": detection.field,
        "name": str(detection.name or "")[:300],
        "message": str(detection.message or "")[:500],
        "message_parts": detection.parts or {},
        "field_diffs": detection.field_diffs,
        "proposed_change": detection.proposed_change,
        "conflicts": detection.conflicts or {},
        "informational": detection.informational,
        "observation": detection.observation if getattr(detection.observation, "pk", None) else None,
        "site": ctx.get("site"),
        "tenant": ctx.get("tenant"),
        "role": ctx.get("role"),
        "device": ctx.get("device"),
        "virtual_machine": ctx.get("virtual_machine"),
    }


def _reopen(deviation, result, now, note=""):
    deviation.status = S.OPEN
    deviation.status_changed = now
    deviation.resolved_at = None
    deviation.reopen_count += 1
    deviation.log_event(E.REOPENED, note=note)
    result.reopened.append(deviation.pk)
    window = now - datetime.timedelta(hours=int(plugin_setting("flap_window_hours") or 24))
    reopens = deviation.events.filter(event=E.REOPENED, time__gte=window).count()
    if reopens >= int(plugin_setting("flap_threshold") or 3) and not deviation.flapping:
        deviation.flapping = True
        deviation.log_event(E.FLAPPING, note=f"Reopened {reopens} times in the flap window.")


def _create(detection, values, source, suppressions, result, now):
    deviation = Deviation(fingerprint=detection.fingerprint, first_seen=now, last_seen=now, status_changed=now,
                          status=S.OPEN, **values)
    suppression = suppressions.match(deviation)
    if suppression is not None:
        deviation.status, deviation.suppression = S.SUPPRESSED, suppression
    deviation.save()
    if source is not None:
        deviation.data_sources.add(source)
    deviation.log_event(E.DETECTED, data={"diffs": detection.field_diffs})
    result.created.append(deviation.pk)
    if suppression is not None:
        deviation.log_event(E.SUPPRESSED, note=f"Matched suppression '{suppression}'.")
        result.suppressed.append(deviation.pk)
    drift_events.queue(deviation, drift_events.DETECTED)
    return deviation


def record(detection, source=None, suppressions=None, result=None, now=None):
    """Create or update the deviation for one detection."""
    now = now or timezone.now()
    result = result if result is not None else LifecycleResult()
    suppressions = suppressions or SuppressionIndex()
    values = _values(detection)
    with transaction.atomic():
        existing = Deviation.objects.select_for_update().filter(fingerprint=detection.fingerprint)
        deviation = existing.first()
        if deviation is None:
            try:
                with transaction.atomic():
                    return _create(detection, values, source, suppressions, result, now)
            except IntegrityError:
                deviation = existing.first()  # another worker has just created it: update that one
                if deviation is None:
                    raise

        old_hash, old_rank, old_status = deviation.diff_hash(), deviation.severity_rank, deviation.status
        old_severity = deviation.severity
        for name, value in values.items():
            setattr(deviation, name, value)
        deviation.last_seen = now
        deviation.occurrences += 1
        changed_values = deviation.diff_hash() != old_hash

        if old_status in (S.RESOLVED, S.APPLIED):
            _reopen(deviation, result, now, note="Detected again after it was "
                                                 f"{'resolved' if old_status == S.RESOLVED else 'applied'}.")
        elif old_status == S.DISMISSED and deviation.dismissed_hash and changed_values \
                and deviation.diff_hash() != deviation.dismissed_hash:
            _reopen(deviation, result, now, note="Values changed since this deviation was dismissed.")
        elif old_status == S.STALE:
            deviation.status, deviation.status_changed = S.OPEN, now
            deviation.log_event(E.RESEEN, note="Proposal recalculated from the latest snapshot.")
        elif old_status == S.SUPPRESSED and (deviation.suppression is None or not deviation.suppression.is_active):
            deviation.status, deviation.status_changed, deviation.suppression = S.OPEN, now, None
            deviation.log_event(E.UNSUPPRESSED, note="Suppression expired or was removed.")
            result.reopened.append(deviation.pk)
        elif changed_values and old_status in S.ACTIVE:
            deviation.log_event(E.RESEEN, data={"diffs": detection.field_diffs})
            result.updated.append(deviation.pk)

        if deviation.status in (S.OPEN, S.ACKNOWLEDGED):
            suppression = suppressions.match(deviation)
            if suppression is not None:
                deviation.status, deviation.status_changed, deviation.suppression = S.SUPPRESSED, now, suppression
                deviation.log_event(E.SUPPRESSED, note=f"Matched suppression '{suppression}'.")
                result.suppressed.append(deviation.pk)

        if deviation.severity_rank > old_rank and deviation.status in S.ACTIVE:
            deviation.log_event(E.SEVERITY_RAISED, note=f"Severity raised to {deviation.get_severity_display()}.",
                                data={"from": old_severity, "to": deviation.severity})
            result.severity_raised.append(deviation.pk)
        deviation.save()
        if source is not None:
            deviation.data_sources.add(source)
        if deviation.pk in result.reopened:
            drift_events.queue(deviation, drift_events.REOPENED)
    return deviation


def resolve(deviation, result=None, note=""):
    deviation.set_status(S.RESOLVED, event=E.RESOLVED, note=note)
    if result is not None:
        result.resolved.append(deviation.pk)
    drift_events.queue(deviation, drift_events.RESOLVED)


def _still_reported(deviation, source):
    """
    Whether another source still reports this deviation: an enabled one listed on it that has completed a run in the
    last OWNERSHIP_STALE_DAYS (one that stopped running can't hold a deviation open for ever). A fix already applied
    only needs one source to confirm it.
    """
    if deviation.status == S.APPLIED:
        return False
    cutoff = timezone.now() - datetime.timedelta(days=OWNERSHIP_STALE_DAYS)
    return deviation.data_sources.exclude(pk=source.pk).filter(
        enabled=True, snapshots__status=SnapshotStatusChoices.COMPLETED, snapshots__started__gte=cutoff).exists()


def _let_go(pk, source, result, note, whatever_others_say=False):
    """This source no longer reports the deviation: drop the source from it, or resolve it when no other one does."""
    with transaction.atomic():
        locked = Deviation.objects.select_for_update().get(pk=pk)
        if locked.status not in S.ACTIVE or locked.status == S.APPLIED_PENDING:
            return
        if not whatever_others_say and _still_reported(locked, source):
            locked.data_sources.remove(source)
        else:
            resolve(locked, result, note=note)


def resolve_unseen(snapshot, evaluated_keys, produced, observed_keys, deferred=None, covered=None, keep=None):
    """
    Deviations from this source that the snapshot evaluated and no longer detects: the source is dropped from each,
    and one no other source still reports is resolved. `deferred` maps fingerprints this source no longer reports
    because another source is the source of truth. `covered` maps fingerprints whose change another deviation's fix
    now includes; the value is the note for the history. `keep(deviation)` is true for one this run couldn't check.
    """
    deferred = deferred or {}
    covered = covered or {}
    result = LifecycleResult()
    source = snapshot.data_source
    site_ids = set()
    partial = set((snapshot.scope or {}).get("partial_types") or [])  # types the source couldn't read in full
    if snapshot.complete:
        from dcim.models import Site

        site_ids = set(Site.objects.filter(slug__in=(snapshot.scope or {}).get("sites") or [])
                       .values_list("pk", flat=True))
    candidates = (Deviation.objects.filter(data_sources=source, status__in=S.ACTIVE)
                  .exclude(fingerprint__in=produced).exclude(compliance_rule__isnull=False)
                  .exclude(status=S.APPLIED_PENDING))
    for deviation in candidates.iterator():
        if not snapshot.covers_type(deviation.object_type) or (keep is not None and keep(deviation)):
            continue
        if deviation.object_type in partial and (deviation.object_type == "neighbor"  # keyed by its port, seen anyway
                                                 or deviation.key_str not in evaluated_keys):
            continue  # unread, not gone
        if deviation.fingerprint in covered:
            _let_go(deviation.pk, source, result, covered[deviation.fingerprint])
            continue
        if deviation.fingerprint in deferred:
            _let_go(deviation.pk, source, result,
                    f"Not reported by {source} any more: {deferred[deviation.fingerprint]}")
            continue
        if keep is not None and keep(deviation):
            continue
        reason, gone = None, False
        ct = deviation.netbox_object_type
        object_key = f"nb|{ct.app_label}.{ct.model}|{deviation.netbox_object_id}" \
            if ct is not None and deviation.netbox_object_id else None
        if deviation.key_str in evaluated_keys or (object_key and object_key in evaluated_keys):
            # The snapshot looked at this object (or the object this deviation hangs off) and no longer sees it.
            reason = f"Snapshot #{snapshot.pk} from {source} agrees with NetBox."
        elif (deviation.kind == DeviationKindChoices.MISSING and snapshot.complete and not snapshot.errors
              and source.authoritative and object_key and object_key not in evaluated_keys):
            # Missing evaluation ran and this object was not a candidate: it is outside the source's scope now.
            reason = f"No longer in the scope of {source}."
        elif object_key and ct.model_class() is not None and \
                not ct.model_class().objects.filter(pk=deviation.netbox_object_id).exists():
            reason, gone = "The NetBox object no longer exists.", True
        elif (object_key is None and snapshot.complete and not snapshot.errors
              and deviation.key_str not in observed_keys
              and (not site_ids or deviation.site_id is None or deviation.site_id in site_ids)):
            # Object-less deviations (undocumented objects, missing prefixes, duplicate IPs) close when a complete
            # snapshot covering them no longer reports the condition.
            reason = f"No longer observed by complete snapshot #{snapshot.pk}."
        if reason:
            _let_go(deviation.pk, source, result, reason, whatever_others_say=gone)
    return result


def _unchanged(row, detection):
    """True when an open/acknowledged deviation is re-seen with identical values (the steady-state case)."""
    from ..models import canonical_json

    return (row["status"] in (S.OPEN, S.ACKNOWLEDGED)
            and row["severity"] == (detection.severity or SeverityChoices.MEDIUM)
            and row["informational"] == detection.informational
            and row["message"] == str(detection.message or "")[:500]
            and canonical_json(row["message_parts"] or {}) == canonical_json(detection.parts or {})
            and canonical_json(row["field_diffs"]) == canonical_json(detection.field_diffs)
            and canonical_json(row["proposed_change"]) == canonical_json(detection.proposed_change)
            and canonical_json(row["conflicts"] or {}) == canonical_json(detection.conflicts or {}))


def record_all(detections, source=None):
    """
    Record a batch of detections. Re-seen deviations with unchanged values take a bulk fast path (last seen,
    occurrences, evidence); anything new or changed goes through record() with row locking and the event trail.
    New suppressions are applied to existing deviations by refresh_suppressions() (on creation and every 5 minutes).
    """
    result = LifecycleResult()
    suppressions = SuppressionIndex()
    now = timezone.now()
    unique = {}
    for detection in detections:
        unique.setdefault(detection.fingerprint, detection)  # first detection wins within one run
    existing = {}
    fingerprints = list(unique)
    for start in range(0, len(fingerprints), 5000):
        for row in Deviation.objects.filter(fingerprint__in=fingerprints[start:start + 5000]).values(
                "pk", "fingerprint", "status", "severity", "informational", "message", "message_parts",
                "field_diffs", "proposed_change", "conflicts", "occurrences"):
            existing[row["fingerprint"]] = row
    fast = []
    for fingerprint, detection in unique.items():
        row = existing.get(fingerprint)
        if row is not None and _unchanged(row, detection):
            fast.append(Deviation(pk=row["pk"], last_seen=now, occurrences=row["occurrences"] + 1,
                                  observation_id=getattr(detection.observation, "pk", None)))
        else:
            record(detection, source=source, suppressions=suppressions, result=result, now=now)
    if fast:
        with transaction.atomic():
            Deviation.objects.bulk_update(fast, ["last_seen", "occurrences", "observation"], batch_size=1000)
            if source is not None:
                through = Deviation.data_sources.through
                through.objects.bulk_create([through(deviation_id=d.pk, datasource_id=source.pk) for d in fast],
                                            ignore_conflicts=True, batch_size=1000)
    return result, set(unique)


def link_dependents(detections):
    """
    Point each deviation whose fix builds on an object another fix creates (a new device's interface, a new interface's
    IP) at that fix's deviation, and unlink those whose parent is in NetBox now.
    """
    wanted = {}
    for detection in detections:
        wanted.setdefault(detection.fingerprint, detection.depends_on or "")
    fingerprints = set(wanted) | {fp for fp in wanted.values() if fp}
    pks = {}
    for chunk in _chunks(sorted(fingerprints), 5000):
        pks.update(Deviation.objects.filter(fingerprint__in=chunk).values_list("fingerprint", "pk"))
    current = {}
    for chunk in _chunks(sorted(wanted), 5000):
        current.update(Deviation.objects.filter(fingerprint__in=chunk).values_list("fingerprint", "depends_on_id"))
    changes = []
    for fingerprint, parent in wanted.items():
        pk = pks.get(fingerprint)
        if pk is None:
            continue
        parent_pk = pks.get(parent) if parent else None
        if parent_pk == pk:
            parent_pk = None
        if current.get(fingerprint) != parent_pk:
            changes.append(Deviation(pk=pk, depends_on_id=parent_pk))
    if changes:
        Deviation.objects.bulk_update(changes, ["depends_on"], batch_size=1000)


def _chunks(items, size):
    for start in range(0, len(items), size):
        yield items[start:start + size]


def _locked(pk, *statuses):
    """The deviation, locked, if it still has one of these statuses (someone may have applied or closed it since)."""
    return Deviation.objects.select_for_update().filter(pk=pk, status__in=statuses).first()


def refresh_suppressions():
    """Apply new suppressions to existing deviations and release deviations whose suppression ended."""
    result = LifecycleResult()
    now = timezone.now()
    index = SuppressionIndex()
    for pk in list(Deviation.objects.filter(status=S.SUPPRESSED).values_list("pk", flat=True)):
        with transaction.atomic():
            deviation = _locked(pk, S.SUPPRESSED)
            if deviation is None or (deviation.suppression is not None and deviation.suppression.is_active):
                continue
            replacement = index.match(deviation)
            if replacement is not None:
                deviation.suppression = replacement
                deviation.save(update_fields=["suppression"])
                continue
            deviation.status, deviation.status_changed, deviation.suppression = S.OPEN, now, None
            deviation.save(update_fields=["status", "status_changed", "suppression"])
            deviation.log_event(E.UNSUPPRESSED, note="Suppression expired or was removed; returned to open.")
            result.reopened.append(deviation.pk)
    if index.items:
        for candidate in Deviation.objects.filter(status__in=(S.OPEN, S.ACKNOWLEDGED)):
            if index.match(candidate) is None:
                continue
            with transaction.atomic():
                deviation = _locked(candidate.pk, S.OPEN, S.ACKNOWLEDGED)
                suppression = index.match(deviation) if deviation is not None else None
                if suppression is None:
                    continue
                deviation.status, deviation.status_changed, deviation.suppression = S.SUPPRESSED, now, suppression
                deviation.save(update_fields=["status", "status_changed", "suppression"])
                deviation.log_event(E.SUPPRESSED, note=f"Matched suppression '{suppression}'.")
                result.suppressed.append(deviation.pk)
    return result


def prune_resolved(now=None):
    """
    Delete resolved deviations (with their history) resolved more than deviation_retention_days ago. Only resolved:
    a dismissed one remembers the dismissal (deleted, it would reopen at the next snapshot), and every other status
    is still in play. A resolved problem that comes back later is a new deviation. Returns how many were deleted.
    """
    days = int(plugin_setting("deviation_retention_days") or 90)
    cutoff = (now or timezone.now()) - datetime.timedelta(days=days)
    old = Deviation.objects.filter(status=S.RESOLVED, resolved_at__lt=cutoff)
    count = old.count()
    old.delete()
    return count


def refresh_flapping():
    window = timezone.now() - datetime.timedelta(hours=int(plugin_setting("flap_window_hours") or 24))
    threshold = int(plugin_setting("flap_threshold") or 3)
    cleared = 0
    for deviation in Deviation.objects.filter(flapping=True):
        if DeviationEvent.objects.filter(deviation=deviation, event=E.REOPENED, time__gte=window).count() < threshold:
            deviation.flapping = False
            deviation.save(update_fields=["flapping"])
            cleared += 1
    return cleared
