"""SSH session log: what the device collector connected to, what it ran and what came back (masked)."""
from django.db import models
from django.urls import reverse

from netbox.models import NetBoxModel

from ..choices import SSHSessionPurposeChoices, SSHSessionStatusChoices

__all__ = ("SSHCommand", "SSHSession")


class SSHSession(NetBoxModel):
    """One SSH connection attempt by the device collector (a collection run or Test connection)."""

    data_source = models.ForeignKey("netbox_drift.DataSource", on_delete=models.CASCADE, related_name="ssh_sessions")
    # Not `snapshot`: see Observation.in_snapshot. The column is still snapshot_id.
    in_snapshot = models.ForeignKey("netbox_drift.Snapshot", null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="ssh_sessions", db_column="snapshot_id", verbose_name="snapshot")
    device = models.ForeignKey("dcim.Device", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    device_name = models.CharField(max_length=200, blank=True)
    host = models.CharField(max_length=255)
    port = models.PositiveIntegerField(default=22)
    driver = models.CharField(max_length=50, blank=True)
    credential = models.ForeignKey("netbox_drift.Credential", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    credential_name = models.CharField(max_length=100, blank=True)
    username = models.CharField(max_length=200, blank=True)
    purpose = models.CharField(max_length=20, choices=SSHSessionPurposeChoices,
                               default=SSHSessionPurposeChoices.COLLECTION)
    started = models.DateTimeField()
    finished = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=20, choices=SSHSessionStatusChoices, default=SSHSessionStatusChoices.SUCCESS)
    error = models.CharField(max_length=500, blank=True)
    command_count = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ("-started", "-pk")
        indexes = [models.Index(fields=("data_source", "-started")), models.Index(fields=("started",))]
        verbose_name = "SSH session"

    def __str__(self):
        return f"{self.device_name or self.host} at {self.started:%Y-%m-%d %H:%M:%S}"

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:sshsession", args=[self.pk])

    def get_status_color(self):
        return SSHSessionStatusChoices.colors.get(self.status)

    def get_purpose_color(self):
        return SSHSessionPurposeChoices.colors.get(self.purpose)

    @property
    def duration(self):
        if self.finished and self.started:
            return self.finished - self.started
        return None


class SSHCommand(models.Model):
    """A command sent in an SSH session and its response (secrets masked, long output truncated)."""

    session = models.ForeignKey(SSHSession, on_delete=models.CASCADE, related_name="commands")
    sequence = models.PositiveIntegerField()
    command = models.CharField(max_length=500)
    output = models.TextField(blank=True)
    started = models.DateTimeField()
    duration_ms = models.PositiveIntegerField(default=0)
    error = models.CharField(max_length=500, blank=True)
    truncated = models.BooleanField(default=False)

    class Meta:
        ordering = ("session", "sequence")
        verbose_name = "SSH command"

    def __str__(self):
        return self.command
