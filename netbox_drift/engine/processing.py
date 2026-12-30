"""Snapshot processing: match observations, run checks, update deviations and trigger alerts."""
import itertools
import logging
import time
from contextlib import contextmanager

from django.contrib.contenttypes.models import ContentType
from django.db import connection, transaction
from django.utils import timezone

from rq.timeouts import JobTimeoutException

from ..choices import DeviationKindChoices, ObservationTypeChoices, SnapshotStatusChoices
from ..constants import OBSERVATION_MODELS, plugin_setting
from ..models import CheckDefinition, DriftSettings, Observation, Snapshot, canonical_json
from . import lifecycle, normalise
from .checks import Evaluator, root_of
from .matching import MatchResult, Matcher
from .proposals import get_model

logger = logging.getLogger("netbox_drift.processing")

PROCESSING_LOCK = 0x44524654  # first half of the advisory lock key ("DRFT"); the second is the data source's ID

TOP_LEVEL = {"device", "cluster", "virtual_machine"}
# Child types still evaluated when they have no parent (matched globally).
PARENTLESS = {"ip_address", "arp_entry", "dns_record", "scan_host", "mac_address", "prefix", "vlan",
              "wireless_lan"}
ORDER = {t: i for i, t in enumerate(ObservationTypeChoices.ORDER)}
# Children checked even though their parent isn't in NetBox, when a fix in the same snapshot creates the parent: their
# fixes refer to it (engine/proposals.Pending) and are applied after it, so one collection lists everything.
PENDING_CHILDREN = {"interface", "ip_address", "neighbor", "module", "inventory_item"}
# Checks that look at the whole snapshot, in order, with the object types whose deviations they raise. Not seen
# (evaluate_missing) and the last two are handled apart.
SNAPSHOT_CHECKS = (("evaluate_unidentified", "interface"), ("evaluate_oob", "device"),
                   ("evaluate_primary_ip", "device"), ("evaluate_duplicates", "ip_address"))


class Unchecked:
    """
    What this run couldn't look at: observations and checks that failed. Nothing is reported missing for those object
    types, and the deviations they might have confirmed are kept rather than resolved.
    """

    def __init__(self):
        self.types = set()  # object types with at least one observation not checked
        self.unplaced = set()  # ... on a device or VM that isn't known: every deviation of the type is kept
        self.keys = set()
        self.devices, self.vms = set(), set()
        self.no_missing = False  # the 'not seen' checks failed as a whole

    def add(self, obs, obj=None):
        self.types.add(obs.obs_type)
        self.keys.add(obs.key_str)
        root = root_of(obj)
        if root is None:
            self.unplaced.add(obs.obs_type)
        else:
            (self.devices if root._meta.model_name == "device" else self.vms).add(root.pk)

    def add_type(self, obs_type):
        self.types.add(obs_type)
        self.unplaced.add(obs_type)

    def model_labels(self):
        return {OBSERVATION_MODELS[t] for t in self.types if t in OBSERVATION_MODELS}

    def keeps(self, deviation):
        """Whether this run says too little about the deviation to resolve it."""
        placed = deviation.device_id or deviation.virtual_machine_id
        missing = deviation.kind == DeviationKindChoices.MISSING
        return (deviation.key_str in self.keys or deviation.object_type in self.unplaced
                or deviation.device_id in self.devices or deviation.virtual_machine_id in self.vms
                or (deviation.object_type in self.types and (missing or not placed))
                or (missing and self.no_missing))


@contextmanager
def source_lock(source_id, wait=True):
    """
    Held while a snapshot of this source is processed, so two are never processed at once. A PostgreSQL advisory lock:
    it goes with the worker's connection, so a worker that dies never leaves it behind. Yields whether it is held.
    """
    key = [PROCESSING_LOCK, source_id]
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT {'pg_advisory_lock' if wait else 'pg_try_advisory_lock'}(%s, %s)", key)
        held = True if wait else cursor.fetchone()[0]
        try:
            yield held
        finally:
            if held:
                cursor.execute("SELECT pg_advisory_unlock(%s, %s)", key)


def _scope_key(snapshot):
    return canonical_json({k: v for k, v in (snapshot.scope or {}).items()
                           if k not in ("failed_targets", "excluded_vms", "excluded_prefixes", "excluded_ips",
                                        "partial_types")})


def _reported_since(snapshot):
    """
    (newest, keys): this source's newest completed snapshot that is newer than this one (None: this is the latest),
    and the observations here that newer ones already spoke for, or None for all of them (a newer complete run of the
    same scope). Workers can take two queued snapshots in either order, and an old one can be reprocessed.
    """
    newer = list(Snapshot.objects.filter(data_source=snapshot.data_source, status=SnapshotStatusChoices.COMPLETED,
                                         started__gt=snapshot.started)
                 .exclude(pk=snapshot.pk).order_by("-started").only("scope", "complete", "errors", "started"))
    if not newer:
        return None, set()
    if any(s.complete and not s.errors and _scope_key(s) == _scope_key(snapshot) for s in newer):
        return newer[0], None
    return newer[0], set(Observation.objects.filter(
        in_snapshot__in=[s.pk for s in newer], key_str__in=snapshot.observations.values("key_str"))
        .values_list("key_str", flat=True))


# What an object's match hangs on: an ambiguous device leaves its interfaces and their addresses unmatched too.
MATCHED_THROUGH = {"dcim.interface": {"device"}, "virtualization.vminterface": {"virtual_machine"},
                   "ipam.ipaddress": {"device", "interface", "virtual_machine", "vm_interface"}}


def _proves_absence(snapshot, label):
    """Whether an object of this model without a match in the snapshot was absent, rather than unread or ambiguous."""
    types = {t for t, model in OBSERVATION_MODELS.items() if model == label}
    unread = {*((snapshot.counts or {}).get("unchecked_types") or []),
              *((snapshot.scope or {}).get("partial_types") or [])}
    return not types & unread and not Observation.objects.filter(
        in_snapshot=snapshot, obs_type__in=types | MATCHED_THROUGH.get(label, set()),
        match_method="ambiguous").exists()


def _not_reached(snapshot, label):
    """Primary keys of the devices the snapshot's run failed to reach, or of their interfaces or IP addresses."""
    from dcim.models import Device, Interface
    from ipam.models import IPAddress

    names = (snapshot.scope or {}).get("failed_targets")
    if not names or label not in ("dcim.device", "dcim.interface", "ipam.ipaddress"):
        return set()
    from .coverage import devices_named

    devices = [d.pk for d in devices_named(Device.objects.all(), names)]
    if label == "dcim.device":
        return set(devices)
    rows = Interface.objects.filter(device__in=devices) if label == "dcim.interface" else \
        IPAddress.objects.filter(interface__device__in=devices)
    return set(rows.values_list("pk", flat=True))


def _previous_matches_factory(snapshot):
    # An IP addresses source that sweeps can set its own number of sweeps in a row (missed_scans).
    own = (snapshot.data_source.parameters or {}).get("missed_scans")
    grace = max(int(own or plugin_setting("missing_grace_snapshots") or 1), 1)
    previous = list(
        Snapshot.objects.filter(data_source=snapshot.data_source, status=SnapshotStatusChoices.COMPLETED,
                                complete=True, started__lt=snapshot.started)
        .exclude(pk=snapshot.pk).order_by("-started")[:50]
    )
    # Only snapshots that covered the same scope count towards the grace period.
    previous = [s for s in previous if not s.errors and _scope_key(s) == _scope_key(snapshot)]
    cache = {}

    def previous_matches(label):
        if label not in cache:
            usable = list(itertools.islice((s for s in previous if _proves_absence(s, label)), grace - 1))
            if len(usable) < grace - 1:
                cache[label] = None
                return None
            model = get_model(label)
            ct = ContentType.objects.get_for_model(model)
            cache[label] = [
                set(Observation.objects.filter(in_snapshot=s, matched_type=ct).values_list("matched_id", flat=True))
                | _not_reached(s, label) for s in usable
            ]
        return cache[label]

    return previous_matches


def _match(obs, by_pk, matcher, parent_keys):
    """(match, the parent's NetBox object, whether it has a parent that isn't in NetBox) for one observation."""
    from virtualization.models import Cluster

    parent_obj, parent_unmatched = None, False
    if obs.parent_id:
        parent_match = getattr(by_pk.get(obs.parent_id), "_match", None)
        parent_obj = parent_match.obj if parent_match else None
        parent_unmatched = parent_obj is None
    elif obs.parent_key:
        cache_key = repr(sorted(obs.parent_key.items(), key=str))
        if cache_key not in parent_keys:
            parent_keys[cache_key] = matcher.match_parent_key(obs.parent_key).obj
        parent_obj = parent_keys[cache_key]
        parent_unmatched = parent_obj is None

    if obs.obs_type in TOP_LEVEL:
        match = matcher.match_top_level(obs, cluster=parent_obj if isinstance(parent_obj, Cluster) else None)
        parent_unmatched = False
    elif parent_obj is not None:
        match = matcher.match_child(obs, parent_obj)
    elif not parent_unmatched and obs.obs_type in PARENTLESS:
        match = matcher.match_top_level(obs)
    else:
        match = MatchResult()
    return match, parent_obj, parent_unmatched


def process_snapshot(snapshot, logger_=None):
    """Process one snapshot, once no other of the same source is being processed. Returns a summary dict."""
    with source_lock(snapshot.data_source_id):
        return _process(snapshot, logger_)


def _process(snapshot, logger_=None):
    from .. import events as drift_events

    log = logger_ or logger
    started = time.monotonic()
    source = snapshot.data_source
    Snapshot.objects.filter(pk=snapshot.pk).update(status=SnapshotStatusChoices.PROCESSING)
    snapshot.status = SnapshotStatusChoices.PROCESSING

    checks = {c.slug: c for c in CheckDefinition.objects.filter(enabled=True)}
    newest, reported_since = _reported_since(snapshot)
    if newest is not None:
        snapshot.complete = False  # not saved: what is absent here says nothing about now
    drift_settings = DriftSettings.load()
    matcher = Matcher(source, exclude_snapshot=snapshot.pk)
    evaluator = Evaluator(snapshot, checks, drift_settings, matcher)

    observations = list(snapshot.observations.all())
    observations.sort(key=lambda o: (ORDER.get(o.obs_type, 99), o.pk))
    by_pk = {o.pk: o for o in observations}
    neighbors = {(o.parent_id, normalise.interface_name((o.natural_key or {}).get("local_interface"))): o.data or {}
                 for o in observations if o.obs_type == "neighbor"}
    for o in observations:
        if o.parent_id in by_pk:
            # Children: a new VM is created with its adapters, disks and addresses, and a renamed VM is matched by
            # its adapters' MACs.
            parent = by_pk[o.parent_id]
            parent._children = [*getattr(parent, "_children", []), o]
            o._parent_obs = parent
            mac = normalise.mac((o.data or {}).get("mac")) if o.obs_type == "vm_interface" else None
            if mac:
                parent._child_macs = {*getattr(parent, "_child_macs", set()), mac}
        if o.obs_type == "interface" and ((o.data or {}).get("alias") or (o.data or {}).get("names")):
            o._neighbor = neighbors.get((o.parent_id, normalise.interface_name((o.natural_key or {}).get("name"))))
    parent_keys = {}
    observed_keys = set()
    match_updates = []
    unchecked, notes = Unchecked(), []
    outdated, outdated_count = Unchecked(), 0  # observations a newer snapshot already spoke for: matched, not compared

    def guarded(what, pointer, func):
        """Run one step in a savepoint. A failure becomes a warning, so it doesn't fail the whole snapshot."""
        try:
            with transaction.atomic():
                return True, func()
        except JobTimeoutException:
            raise
        except Exception as exc:
            logger.exception("Snapshot %s: %s failed (%s)", snapshot.pk, what, pointer or "whole snapshot")
            notes.append({"pointer": pointer, "message": f"{what} failed: {type(exc).__name__}. Existing "
                                                            f"deviations it would have checked are kept."})
            return False, None

    for obs in observations:
        observed_keys.add(obs.key_str)
        obs.matched_type, obs.matched_id, obs.match_method = None, None, ""
        parent_obs = by_pk.get(obs.parent_id) if obs.parent_id else None
        ok = not getattr(parent_obs, "_lost", False)  # what it belongs to couldn't be identified
        if ok:
            ok, found = guarded("Matching", f"observation:{obs.pk}",
                                lambda: _match(obs, by_pk, matcher, parent_keys))
        if not ok:
            parent_match = getattr(parent_obs, "_match", None)
            obs._lost, obs._belongs_to = True, parent_match.obj if parent_match else \
                getattr(parent_obs, "_belongs_to", None)
            unchecked.add(obs, obs._belongs_to)
            match_updates.append(obs)
            continue
        match, parent_obj, parent_unmatched = found
        obs._match = match

        if match.obj is not None:
            obs.matched_type = ContentType.objects.get_for_model(match.obj)
            obs.matched_id = match.obj.pk
            obs.match_method = match.method
        elif match.ambiguous:
            obs.match_method = "ambiguous"
        if reported_since is None or obs.key_str in reported_since or getattr(parent_obs, "_outdated", False):
            obs._outdated = True
            outdated_count += 1
            outdated.add(obs, match.obj or parent_obj)
            match_updates.append(obs)
            continue
        if parent_unmatched:
            pending = getattr(parent_obs, "_pending", None)
            if pending is None or obs.obs_type not in PENDING_CHILDREN:
                evaluator.evaluated_keys.add(obs.key_str)
                continue  # children of an undocumented parent Drift won't create are covered by the parent's deviation
            parent_obj = pending  # e.g. a new device's interfaces, a new interface's IPs
        match_updates.append(obs)
        evaluator.evaluate(obs, match, parent_obj)
        if getattr(obs, "_failed", False):
            obs._lost = match.obj is None  # its children may build on the fix it didn't get
            unchecked.add(obs, match.obj or parent_obj)

    Observation.objects.bulk_update(match_updates, ["matched_type", "matched_id", "match_method"], batch_size=1000)

    def snapshot_check(func):
        """A check over the whole snapshot: all of its results, or none when it fails."""
        before = list(evaluator.detections), set(evaluator.evaluated_keys), dict(evaluator.covered)
        ok, _ = guarded(func.__name__.replace("_", " ").capitalize(), "", func)
        if not ok:
            evaluator.detections, evaluator.evaluated_keys, evaluator.covered = before
        return ok

    def evaluate_missing():
        previous = _previous_matches_factory(snapshot)
        unread = unchecked.model_labels()
        evaluator.evaluate_missing(lambda label: None if label in unread else previous(label))

    for name, obs_type in SNAPSHOT_CHECKS:
        if not snapshot_check(getattr(evaluator, name)):
            unchecked.add_type(obs_type)
    unchecked.no_missing = not snapshot_check(evaluate_missing)
    snapshot_check(evaluator.fold_contained_fixes)  # the same change is never raised twice
    snapshot_check(evaluator.link_late_dependents)
    with drift_events.collecting():
        result, produced = lifecycle.record_all(evaluator.detections, source=source)
        lifecycle.link_dependents(evaluator.detections)
        resolved = lifecycle.resolve_unseen(snapshot, evaluator.evaluated_keys, produced, observed_keys,
                                            deferred=evaluator.deferred, covered=evaluator.covered,
                                            keep=lambda d: evaluator.keeps(d) or unchecked.keeps(d) or outdated.keeps(d))
        result.merge(resolved)

    matched = sum(1 for o in match_updates if o.matched_id)
    counts = {
        **(snapshot.counts or {}),
        "observations": len(observations),
        "matched": matched,
        "unmatched": len(match_updates) - matched,
        "detections": len(evaluator.detections),
        **{f"deviations_{k}": v for k, v in result.summary().items()},
        "duration_seconds": round(time.monotonic() - started, 2),
    }
    if outdated_count:
        notes.append({"pointer": "", "message": f"Snapshot #{newest.pk} of this source is newer and was processed "
                                                f"first. {outdated_count} of the {len(observations)} observations "
                                                f"here were not compared, because newer ones replace them."})
    counts.pop("unchecked_types", None)
    if unchecked.types:
        counts["unchecked_types"] = sorted(unchecked.types)
    now = timezone.now()
    with transaction.atomic():
        Snapshot.objects.filter(pk=snapshot.pk).update(
            status=SnapshotStatusChoices.COMPLETED, finished=now, counts=counts,
            warnings=[*notes, *(snapshot.warnings or [])][:1000])
        type(source).objects.filter(pk=source.pk).update(
            last_success=now if not snapshot.errors else source.last_success, last_run=now)
    log.info("Snapshot %s processed: %s", snapshot.pk, counts)

    if result.alertable:
        from ..alerts.dispatch import schedule_immediate

        schedule_immediate()
    return counts


def fail_snapshot(snapshot, message):
    from ..secrets.masking import sanitise

    errors = list(snapshot.errors or []) + [{"pointer": "", "message": sanitise(message)[:500]}]
    Snapshot.objects.filter(pk=snapshot.pk).update(status=SnapshotStatusChoices.FAILED, finished=timezone.now(),
                                                    errors=errors)
