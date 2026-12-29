import copy
import datetime

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.urls import reverse

from netbox.models import NetBoxModel
from netbox.models.features import JobsMixin

from ..choices import RemediationStatusChoices, RemediationTargetChoices
from ..constants import DEFAULT_NETBOX_OWNED_FIELDS

__all__ = ("DriftSettings", "RemediationRun")


class RemediationRun(JobsMixin, NetBoxModel):
    """One apply action (single or bulk)."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    deviations = models.ManyToManyField("netbox_drift.Deviation", related_name="remediation_runs")
    target = models.CharField(max_length=10, choices=RemediationTargetChoices, default=RemediationTargetChoices.LIVE)
    branch_id = models.PositiveBigIntegerField(null=True, blank=True)
    branch_name = models.CharField(max_length=100, blank=True)
    dry_run = models.BooleanField(default=False)
    status = models.CharField(max_length=10, choices=RemediationStatusChoices, default=RemediationStatusChoices.PENDING)
    inputs = models.JSONField(default=dict, blank=True)
    results = models.JSONField(default=dict, blank=True)
    error = models.TextField(blank=True)
    request_id = models.UUIDField(null=True, blank=True)
    job_id = models.PositiveBigIntegerField(null=True, blank=True)
    started = models.DateTimeField(null=True, blank=True)
    finished = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-created",)

    def __str__(self):
        return f"Remediation run #{self.pk}"

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:remediationrun", args=[self.pk])

    def get_status_color(self):
        return RemediationStatusChoices.colors.get(self.status)

    def get_target_color(self):
        return RemediationTargetChoices.colors.get(self.target)

    @property
    def changelog_url(self):
        if self.request_id:
            return f"{reverse('core:objectchange_list')}?request_id={self.request_id}"
        return None


def default_owned_fields():
    return copy.deepcopy(DEFAULT_NETBOX_OWNED_FIELDS)


def default_reminder_days():
    return [30, 14, 7, 1]


class DriftSettings(NetBoxModel):
    """Plugin-wide behaviour settings (single record), including the NetBox-owned field list."""

    netbox_owned_fields = models.JSONField(
        default=default_owned_fields, blank=True,
        help_text='Fields never overwritten from network data, keyed by model label or "*" for all, e.g. '
                  '{"*": ["description"], "dcim.interface": ["mtu"]}',
    )
    show_owned_as_info = models.BooleanField(
        default=True, help_text="Show differences on NetBox-owned fields as informational deviations"
    )
    role_patterns = models.JSONField(
        default=list, blank=True,
        help_text='Best-guess device role for new devices: [{"regex": "-sw-", "role": "access-switch"}]',
    )

    # Behaviour settings. Empty (null) means "use the value from configuration.py, or the built-in default"; see
    # constants.plugin_setting and UI_SETTINGS.
    missing_grace_snapshots = models.PositiveSmallIntegerField(null=True, blank=True)
    missing_excluded_statuses = models.JSONField(null=True, blank=True)
    hostname_regex = models.CharField(max_length=200, null=True, blank=True)
    flap_threshold = models.PositiveSmallIntegerField(null=True, blank=True)
    flap_window_hours = models.PositiveIntegerField(null=True, blank=True)
    retention_days = models.PositiveIntegerField(null=True, blank=True)
    deviation_retention_days = models.PositiveIntegerField(null=True, blank=True)
    bulk_apply_limit = models.PositiveIntegerField(null=True, blank=True)
    background_apply_threshold = models.PositiveIntegerField(null=True, blank=True)
    immediate_throttle_minutes = models.PositiveIntegerField(null=True, blank=True)
    immediate_item_cap = models.PositiveIntegerField(null=True, blank=True)
    new_object_quiet_hours = models.PositiveIntegerField(null=True, blank=True)
    source_stale_days = models.PositiveSmallIntegerField(null=True, blank=True, validators=[MinValueValidator(1)])
    public_url = models.URLField(max_length=300, null=True, blank=True)
    driver_map = models.JSONField(null=True, blank=True,
                                  help_text='Ordered [{"pattern": "^dell-os10", "driver": "netmiko:dell_os10"}]')
    ssh_log_enabled = models.BooleanField(null=True, blank=True)
    ssh_log_retention_days = models.PositiveSmallIntegerField(null=True, blank=True)
    cable_copper_type = models.CharField(max_length=50, null=True, blank=True)
    cable_multimode_type = models.CharField(max_length=50, null=True, blank=True)
    cable_singlemode_type = models.CharField(max_length=50, null=True, blank=True)
    ignored_vm_name_patterns = models.JSONField(null=True, blank=True)
    report_lower_speed = models.BooleanField(null=True, blank=True)

    # System alerts (alerts/system.py): credential rotation reminders.
    credential_alerts_enabled = models.BooleanField(default=True)
    credential_alert_users = models.ManyToManyField(settings.AUTH_USER_MODEL, blank=True, related_name="+")
    credential_alert_groups = models.ManyToManyField("users.Group", blank=True, related_name="+")
    credential_alert_emails = models.JSONField(default=list, blank=True)
    credential_reminder_days = models.JSONField(default=default_reminder_days, blank=True)
    credential_overdue_repeat_days = models.PositiveSmallIntegerField(
        default=7, validators=[MinValueValidator(1), MaxValueValidator(365)])
    credential_alert_time = models.TimeField(default=datetime.time(8, 0))
    last_credential_check = models.DateTimeField(null=True, blank=True, editable=False)
    # System alerts: data source errors.
    source_alerts_enabled = models.BooleanField(default=True)
    source_alert_users = models.ManyToManyField(settings.AUTH_USER_MODEL, blank=True, related_name="+")
    source_alert_groups = models.ManyToManyField("users.Group", blank=True, related_name="+")
    source_alert_emails = models.JSONField(default=list, blank=True)
    source_alert_ignore = models.ManyToManyField("netbox_drift.DataSource", blank=True, related_name="+")
    source_failure_threshold = models.PositiveSmallIntegerField(
        default=1, validators=[MinValueValidator(1), MaxValueValidator(100)])
    source_partial_runs = models.PositiveSmallIntegerField(
        default=3, validators=[MinValueValidator(1), MaxValueValidator(50)])
    source_alert_min_gap_minutes = models.PositiveIntegerField(
        default=60, validators=[MinValueValidator(5), MaxValueValidator(7 * 24 * 60)])
    source_alert_repeat_hours = models.PositiveIntegerField(
        default=24, validators=[MinValueValidator(1), MaxValueValidator(30 * 24)])
    source_alert_recovery = models.BooleanField(default=True)
    last_source_alert = models.DateTimeField(null=True, blank=True, editable=False)

    class Meta:
        verbose_name_plural = "drift settings"

    def __str__(self):
        return "Drift settings"

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:settings")

    @classmethod
    def load(cls):
        obj = cls.objects.order_by("pk").first()
        return obj or cls.objects.create()

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        from ..constants import clear_settings_cache

        clear_settings_cache()

    def owned_fields_for(self, model_label):
        owned = self.netbox_owned_fields or {}
        return set(owned.get("*", [])) | set(owned.get(model_label, []))
