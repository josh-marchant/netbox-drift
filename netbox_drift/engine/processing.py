"""Snapshot processing: match observations, run checks, update deviations and trigger alerts."""
import logging
import time

from django.contrib.contenttypes.models import ContentType
from django.db import transaction
from django.utils import timezone

from ..choices import ObservationTypeChoices, SnapshotStatusChoices
from ..constants import plugin_setting
from ..models import CheckDefinition, DriftSettings, Observation, Snapshot, canonical_json
from . import lifecycle, normalise
from .checks import Evaluator
from .matching import MatchResult, Matcher
from .proposals import get_model

logger = logging.getLogger("netbox_drift.processing")

TOP_LEVEL = {"device", "cluster", "virtual_machine"}
# Child types still evaluated when they have no parent (matched globally).
PARENTLESS = {"ip_address", "arp_entry", "dns_record", "scan_host", "mac_address", "prefix", "vlan",
              "wireless_lan"}
ORDER = {t: i for i, t in enumerate(ObservationTypeChoices.ORDER)}
# Children checked even though their parent isn't in NetBox, when a fix in the same snapshot creates the parent: their
# fixes refer to it (engine/proposals.Pending) and are applied after it, so one collection lists everything.
PENDING_CHILDREN = {"interface", "ip_address", "neighbor", "module", "inventory_item"}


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
    def scope_key(s):
        return canonical_json({k: v for k, v in (s.scope or {}).items()
                               if k not in ("failed_targets", "excluded_vms", "partial_types")})

    previous = [s for s in previous if not s.errors and scope_key(s) == scope_key(snapshot)][: grace - 1]
    cache = {}

    def previous_matches(label):
        if len(previous) < grace - 1:
            return None
        if label not in cache:
            model = get_model(label)
            ct = ContentType.objects.get_for_model(model)
            cache[label] = [
                set(Observation.objects.filter(in_snapshot=s, matched_type=ct).values_list("matched_id", flat=True))
                for s in previous
            ]
        return cache[label]

    return previous_matches


def process_snapshot(snapshot, logger_=None):
    """Process one snapshot. Returns a summary dict."""
    from .. import events as drift_events

    log = logger_ or logger
    started = time.monotonic()
    source = snapshot.data_source
    Snapshot.objects.filter(pk=snapshot.pk).update(status=SnapshotStatusChoices.PROCESSING)
    snapshot.status = SnapshotStatusChoices.PROCESSING

    checks = {c.slug: c for c in CheckDefinition.objects.filter(enabled=True)}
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
    parent_key_cache = {}
    observed_keys = set()
    match_updates = []

    for obs in observations:
        observed_keys.add(obs.key_str)
        parent_obj, parent_unmatched = None, False
        if obs.parent_id:
            parent_obs = by_pk.get(obs.parent_id)
            parent_match = getattr(parent_obs, "_match", None)
            parent_obj = parent_match.obj if parent_match else None
            parent_unmatched = parent_obj is None
        elif obs.parent_key:
            cache_key = repr(sorted(obs.parent_key.items(), key=str))
            if cache_key not in parent_key_cache:
                parent_key_cache[cache_key] = matcher.match_parent_key(obs.parent_key).obj
            parent_obj = parent_key_cache[cache_key]
            parent_unmatched = parent_obj is None

        if obs.obs_type in TOP_LEVEL:
            from virtualization.models import Cluster

            match = matcher.match_top_level(obs, cluster=parent_obj if isinstance(parent_obj, Cluster) else None)
        elif parent_obj is not None:
            match = matcher.match_child(obs, parent_obj)
        elif parent_unmatched:
            match = MatchResult()
            obs._match = match
            pending = getattr(by_pk.get(obs.parent_id), "_pending", None) if obs.parent_id else None
            if pending is None or obs.obs_type not in PENDING_CHILDREN:
                evaluator.evaluated_keys.add(obs.key_str)
                continue  # children of an undocumented parent Drift won't create are covered by the parent's deviation
            obs.matched_type, obs.matched_id, obs.match_method = None, None, ""
            match_updates.append(obs)
            evaluator.evaluate(obs, match, pending)  # e.g. a new device's interfaces, a new interface's IPs
            continue
        elif obs.obs_type in PARENTLESS:
            match = matcher.match_top_level(obs)
        else:
            match = MatchResult()
        obs._match = match

        if match.obj is not None:
            obs.matched_type = ContentType.objects.get_for_model(match.obj)
            obs.matched_id = match.obj.pk
            obs.match_method = match.method
        else:
            obs.matched_type, obs.matched_id = None, None
            obs.match_method = "ambiguous" if match.ambiguous else ""
        match_updates.append(obs)
        evaluator.evaluate(obs, match, parent_obj)

    Observation.objects.bulk_update(match_updates, ["matched_type", "matched_id", "match_method"], batch_size=1000)
    evaluator.evaluate_unidentified()
    evaluator.evaluate_oob()
    evaluator.evaluate_primary_ip()
    evaluator.evaluate_duplicates()
    evaluator.evaluate_missing(_previous_matches_factory(snapshot))

    evaluator.fold_contained_fixes()  # the same change is never raised twice
    evaluator.link_late_dependents()
    with drift_events.collecting():
        result, produced = lifecycle.record_all(evaluator.detections, source=source)
        lifecycle.link_dependents(evaluator.detections)
        resolved = lifecycle.resolve_unseen(snapshot, evaluator.evaluated_keys, produced, observed_keys,
                                            deferred=evaluator.deferred, covered=evaluator.covered,
                                            keep=evaluator.keeps)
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
    now = timezone.now()
    with transaction.atomic():
        Snapshot.objects.filter(pk=snapshot.pk).update(
            status=SnapshotStatusChoices.COMPLETED, finished=now, counts=counts,
            warnings=(snapshot.warnings or [])[:1000])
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
