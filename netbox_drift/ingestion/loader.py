"""Turn a validated envelope (or batches of observations) into a Snapshot with linked Observation rows."""
import datetime
import ipaddress

from django.db import IntegrityError, transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from ..choices import SnapshotPurposeChoices, SnapshotStatusChoices
from ..engine import normalise
from ..models import Observation, Snapshot, key_string
from .schema import unknown_field_warnings, validate_batch, validate_envelope


class IngestError(Exception):
    def __init__(self, errors, status=400):
        super().__init__("; ".join(e["message"] for e in errors[:3]))
        self.errors = errors
        self.status = status


# Key fields that are normalised so different sources produce the same identity.
_KEY_NORMALISERS = {
    "name": {"interface": normalise.interface_name, "vm_interface": str.lower, "device": normalise.hostname,
             "virtual_machine": str.lower, "cluster": str.lower},
    "hostname": {"device": normalise.hostname},
    "local_interface": {"neighbor": normalise.interface_name},
    "mac": {"mac_address": normalise.mac},
    "address": {"ip_address": normalise.ip_interface, "arp_entry": normalise.ip_host, "dns_record": normalise.ip_host,
                "scan_host": normalise.ip_host},
    "management_ip": {"device": normalise.ip_host},
    "serial": {"*": lambda v: str(v).strip().upper()},
    "prefix": {"prefix": lambda v: str(ipaddress.ip_network(v.strip(), strict=False))},
    "protocol": {"service": str.lower},
}


def normalise_key(obs_type, key):
    result = {}
    for field, value in sorted(key.items()):
        func = _KEY_NORMALISERS.get(field, {})
        func = func.get(obs_type) or func.get("*")
        if func and isinstance(value, str):
            try:
                value = func(value) or value
            except (ValueError, TypeError):
                pass
        result[field] = value
    return result


def _parse_collected_at(value):
    parsed = parse_datetime(value) if isinstance(value, str) else None
    if parsed is None:
        return timezone.now()
    if timezone.is_naive(parsed):
        parsed = timezone.make_aware(parsed, datetime.timezone.utc)
    return parsed


def _build_rows(snapshot, observations, existing_refs, offset=0):
    """Create unsaved Observation rows. existing_refs maps ref -> (key_str, pk) for earlier batches."""
    errors = []
    refs = {}
    for index, obs in enumerate(observations):
        ref = obs.get("ref")
        if ref:
            if ref in refs or ref in existing_refs:
                errors.append({"pointer": f"/observations/{index + offset}/ref", "message": f"Duplicate ref '{ref}'."})
            refs[ref] = index
    if errors:
        raise IngestError(errors)

    key_strs = {}

    def resolve(index, chain=()):
        if index in key_strs:
            return key_strs[index]
        if index in chain:
            raise IngestError([{"pointer": f"/observations/{index + offset}/parent", "message": "Parent cycle."}])
        obs = observations[index]
        parent = obs.get("parent")
        parent_str = ""
        if isinstance(parent, str):
            if parent in refs:
                parent_str = resolve(refs[parent], chain + (index,))
            elif parent in existing_refs:
                parent_str = existing_refs[parent][0]
            else:
                raise IngestError([{"pointer": f"/observations/{index + offset}/parent",
                                    "message": f"Unknown parent ref '{parent}'."}])
        elif isinstance(parent, dict):
            parent_str = key_string(parent["type"], normalise_key(parent["type"], parent["key"]))
        key_strs[index] = key_string(obs["type"], normalise_key(obs["type"], obs["key"]), parent_str)
        return key_strs[index]

    rows = []
    for index, obs in enumerate(observations):
        key_str = resolve(index)
        parent = obs.get("parent")
        data = obs.get("data") or {}
        rows.append(Observation(
            in_snapshot=snapshot,
            obs_type=obs["type"],
            natural_key=obs["key"],
            key_str=key_str[:1000],
            ref=obs.get("ref") or "",
            parent_ref=parent if isinstance(parent, str) else "",
            parent_key=parent if isinstance(parent, dict) else None,
            data=data,
            hash=Observation.compute_hash(obs["type"], key_str, data),
        ))
    return rows


def _save_rows(snapshot, rows, existing_refs):
    created = Observation.objects.bulk_create(rows, batch_size=1000)
    by_ref = {o.ref: o.pk for o in created if o.ref}
    by_ref.update({ref: pk for ref, (_, pk) in existing_refs.items()})
    updates = []
    for obs in created:
        if obs.parent_ref and obs.parent_ref in by_ref:
            obs.parent_id = by_ref[obs.parent_ref]
            updates.append(obs)
    if updates:
        Observation.objects.bulk_update(updates, ["parent"], batch_size=1000)
    return created


def _existing_refs(snapshot):
    return {ref: (key_str, pk) for ref, key_str, pk in
            snapshot.observations.exclude(ref="").values_list("ref", "key_str", "pk")}


def find_idempotent(data_source, key):
    if not key:
        return None
    return Snapshot.objects.filter(data_source=data_source, idempotency_key=key).first()


def create_snapshot(data_source, envelope, status=SnapshotStatusChoices.QUEUED, chunked=False):
    """Validate and store an envelope. Returns (snapshot, created)."""
    errors = validate_envelope(envelope, require_observations=not chunked)
    if errors:
        raise IngestError(errors)
    existing = find_idempotent(data_source, envelope.get("idempotency_key"))
    if existing:
        return existing, False
    scope = envelope.get("scope") or {}
    observations = [] if chunked else envelope.get("observations", [])
    try:
        with transaction.atomic():
            snapshot = Snapshot.objects.create(
                data_source=data_source,
                status=SnapshotStatusChoices.OPEN if chunked else status,
                collected_at=_parse_collected_at(envelope.get("collected_at")),
                schema_version=envelope["schema_version"],
                idempotency_key=envelope.get("idempotency_key") or None,
                scope=scope,
                # A one-device (onboarding) run is never complete: a complete snapshot listing one device would
                # resolve every other device's missing and undocumented deviations for this source.
                complete=bool(scope.get("complete")) and not scope.get("onboarding"),
                purpose=SnapshotPurposeChoices.ONBOARDING if scope.get("onboarding") else SnapshotPurposeChoices.FULL,
                warnings=unknown_field_warnings(observations)[:1000],
            )
            if observations:
                rows = _build_rows(snapshot, observations, {})
                _save_rows(snapshot, rows, {})
            snapshot.counts = {"observations": len(observations)}
            snapshot.save(update_fields=["counts"])
    except IntegrityError:
        # A concurrent retry with the same idempotency key won the race.
        existing = find_idempotent(data_source, envelope.get("idempotency_key"))
        if existing:
            return existing, False
        raise
    return snapshot, True


def append_observations(snapshot, batch, max_batch):
    if snapshot.status != SnapshotStatusChoices.OPEN:
        raise IngestError([{"pointer": "", "message": f"Snapshot is {snapshot.status}, not open."}], status=409)
    errors = validate_batch(batch)
    if errors:
        raise IngestError(errors)
    observations = batch["observations"]
    if len(observations) > max_batch:
        raise IngestError([{"pointer": "/observations", "message": f"At most {max_batch} observations per batch."}],
                          status=413)
    offset = snapshot.counts.get("observations", 0)
    with transaction.atomic():
        locked = Snapshot.objects.select_for_update().get(pk=snapshot.pk)
        existing = _existing_refs(locked)
        rows = _build_rows(locked, observations, existing, offset=offset)
        _save_rows(locked, rows, existing)
        locked.counts = {**locked.counts, "observations": offset + len(observations),
                         "batches": locked.counts.get("batches", 0) + 1}
        locked.warnings = (locked.warnings + unknown_field_warnings(observations, offset))[:1000]
        locked.save(update_fields=["counts", "warnings"])
    return locked


def commit_snapshot(snapshot):
    if snapshot.status != SnapshotStatusChoices.OPEN:
        raise IngestError([{"pointer": "", "message": f"Snapshot is {snapshot.status}, not open."}], status=409)
    snapshot.status = SnapshotStatusChoices.QUEUED
    snapshot.save(update_fields=["status"])
    return snapshot


def queue_processing(snapshot, user=None):
    from ..jobs import ProcessSnapshotJob

    job = ProcessSnapshotJob.enqueue(instance=snapshot, user=user, snapshot_id=snapshot.pk)
    Snapshot.objects.filter(pk=snapshot.pk).update(job_id=job.pk)
    return job
