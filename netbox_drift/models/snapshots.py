import hashlib
import json
from contextlib import contextmanager

from django.contrib.contenttypes.fields import GenericForeignKey
from django.db import models
from django.urls import reverse

from netbox.context import current_request
from netbox.models import NetBoxModel
from netbox.models.features import JobsMixin

from ..choices import ObservationTypeChoices, SnapshotPurposeChoices, SnapshotStatusChoices

__all__ = ("Observation", "Snapshot", "canonical_json", "clear_snapshots", "key_string", "no_change_log")


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def key_string(obs_type, key, parent_key_str=""):
    """A stable string identity for an observation: type, parent identity and natural key."""
    return f"{obs_type}|{parent_key_str}|{canonical_json(key)}"


@contextmanager
def no_change_log():
    """Delete or write collector data without NetBox change records (NetBox skips them with no current request)."""
    token = current_request.set(None)
    try:
        yield
    finally:
        current_request.reset(token)


def clear_snapshots(snapshots):
    """
    Delete these snapshots' observations and unlink their SSH sessions, without change records, before the snapshots
    themselves are deleted. Observations are collector data, often thousands per snapshot: one change record each
    would flood NetBox's change log.
    """
    from .sessions import SSHSession

    with no_change_log():
        Observation.objects.filter(in_snapshot__in=snapshots).delete()
        SSHSession.objects.filter(in_snapshot__in=snapshots).update(in_snapshot=None)


class Snapshot(JobsMixin, NetBoxModel):
    """One collection or ingestion run."""

    data_source = models.ForeignKey("netbox_drift.DataSource", on_delete=models.CASCADE, related_name="snapshots")
    status = models.CharField(max_length=20, choices=SnapshotStatusChoices, default=SnapshotStatusChoices.QUEUED)
    started = models.DateTimeField(auto_now_add=True)
    finished = models.DateTimeField(null=True, blank=True)
    collected_at = models.DateTimeField(null=True, blank=True)
    schema_version = models.CharField(max_length=10, default="1.0")
    idempotency_key = models.CharField(max_length=200, null=True, blank=True)
    scope = models.JSONField(default=dict, blank=True)
    complete = models.BooleanField(default=False)
    # Onboarding snapshots collect one device or VM (scope["onboarding"]). Anything that reads "the source's latest
    # run" (previous matches, retention, ownership, run health) must skip them: see Snapshot.full_runs().
    purpose = models.CharField(max_length=20, choices=SnapshotPurposeChoices, default=SnapshotPurposeChoices.FULL)
    counts = models.JSONField(default=dict, blank=True)
    warnings = models.JSONField(default=list, blank=True)
    errors = models.JSONField(default=list, blank=True)
    job_id = models.PositiveBigIntegerField(null=True, blank=True)

    class Meta:
        ordering = ("-started",)
        constraints = [
            models.UniqueConstraint(fields=("data_source", "idempotency_key"), name="drift_snapshot_idempotency"),
        ]
        indexes = [models.Index(fields=("data_source", "status", "-started"))]

    def __str__(self):
        return f"{self.data_source} #{self.pk}"

    @classmethod
    def full_runs(cls, queryset=None):
        """Snapshots of whole-scope runs (not onboarding runs of a single device or VM)."""
        return (cls.objects.all() if queryset is None else queryset).filter(purpose=SnapshotPurposeChoices.FULL)

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:snapshot", args=[self.pk])

    def delete(self, *args, **kwargs):
        clear_snapshots(Snapshot.objects.filter(pk=self.pk))  # its observations, without a change record each
        return super().delete(*args, **kwargs)

    def get_status_color(self):
        return SnapshotStatusChoices.colors.get(self.status)

    @property
    def object_types(self):
        return set((self.scope or {}).get("object_types") or [])

    def covers_type(self, obs_type):
        types = self.object_types
        return not types or obs_type in types

    @property
    def succeeded(self):
        return self.status == SnapshotStatusChoices.COMPLETED and not self.errors

    def status_payload(self):
        return {
            "snapshot_id": self.pk,
            "status": self.status,
            "status_url": reverse("plugins-api:netbox_drift-api:ingest-snapshot", args=[self.pk]),
            "counts": self.counts,
            "warnings": self.warnings[:100],
            "errors": self.errors[:100],
        }


class Observation(NetBoxModel):
    """One observed object in a snapshot, normalised."""

    # Not called `snapshot`: that would hide NetBox's snapshot() method, which its change log and delete views
    # call ("'Snapshot' object is not callable"). The column is still snapshot_id.
    in_snapshot = models.ForeignKey(Snapshot, on_delete=models.CASCADE, related_name="observations",
                                    db_column="snapshot_id", verbose_name="snapshot")
    obs_type = models.CharField(max_length=20, choices=ObservationTypeChoices, verbose_name="Type")
    natural_key = models.JSONField(default=dict)
    key_str = models.CharField(max_length=1000, db_index=True)
    ref = models.CharField(max_length=100, blank=True)
    parent_ref = models.CharField(max_length=100, blank=True)
    parent_key = models.JSONField(null=True, blank=True)
    parent = models.ForeignKey("self", null=True, blank=True, on_delete=models.CASCADE, related_name="children")
    data = models.JSONField(default=dict, blank=True)
    matched_type = models.ForeignKey("contenttypes.ContentType", null=True, blank=True, on_delete=models.SET_NULL,
                                     related_name="+")
    matched_id = models.PositiveBigIntegerField(null=True, blank=True)
    matched_object = GenericForeignKey("matched_type", "matched_id")
    match_method = models.CharField(max_length=30, blank=True)
    hash = models.CharField(max_length=64)

    class Meta:
        ordering = ("in_snapshot", "pk")
        indexes = [
            models.Index(fields=("in_snapshot", "obs_type")),
            models.Index(fields=("matched_type", "matched_id")),
        ]

    def __str__(self):
        return f"{self.get_obs_type_display()} {self.display_key}"

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:observation", args=[self.pk])

    @property
    def display_key(self):
        key = self.natural_key or {}
        if len(key) == 1:
            return str(next(iter(key.values())))
        return ", ".join(f"{k}={v}" for k, v in key.items())

    @staticmethod
    def compute_hash(obs_type, key_str, data):
        return hashlib.sha256(f"{obs_type}\n{key_str}\n{canonical_json(data)}".encode()).hexdigest()
