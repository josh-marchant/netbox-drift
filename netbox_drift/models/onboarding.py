"""Onboarding sessions: collect one new device or VM now, review its fixes round by round, alerts held meanwhile."""
import datetime

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.urls import reverse
from django.utils import timezone

from netbox.models import NetBoxModel

from ..choices import DeviationStatusChoices, OnboardingStatusChoices

__all__ = ("Onboarding",)


class Onboarding(NetBoxModel):
    """
    One device or VM being brought into NetBox. Each round collects it now from every source that covers it
    (incomplete onboarding snapshots, engine/onboarding.py), then its open fixes are reviewed and applied. While the
    session is active, alerts about the object are held (alerts/dispatch.rule_queryset) until `hold_until`.
    """

    device = models.ForeignKey("dcim.Device", null=True, blank=True, on_delete=models.CASCADE,
                               related_name="drift_onboardings")
    virtual_machine = models.ForeignKey("virtualization.VirtualMachine", null=True, blank=True,
                                        on_delete=models.CASCADE, related_name="drift_onboardings")
    status = models.CharField(max_length=20, choices=OnboardingStatusChoices, default=OnboardingStatusChoices.QUEUED)
    round = models.PositiveSmallIntegerField(default=0)
    # Sources to use even though they don't cover the object (onboard by address chooses one).
    extra_sources = models.ManyToManyField("netbox_drift.DataSource", blank=True, related_name="+")
    snapshots = models.ManyToManyField("netbox_drift.Snapshot", blank=True, related_name="onboardings")
    # The latest round, per source: [{"source", "name", "snapshot", "ok", "error", "observations"}].
    results = models.JSONField(default=list, blank=True)
    # Each finished round: [{"round", "at", "fixes", "applied"}].
    history = models.JSONField(default=list, blank=True)
    error = models.TextField(blank=True)
    hold_until = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    job_id = models.PositiveBigIntegerField(null=True, blank=True)
    finished = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-created",)
        verbose_name = "onboarding"
        constraints = [
            models.CheckConstraint(
                condition=Q(device__isnull=False, virtual_machine__isnull=True) |
                Q(device__isnull=True, virtual_machine__isnull=False),
                name="drift_onboarding_one_object"),
        ]

    def __str__(self):
        return f"Onboarding {self.object}" if self.object is not None else f"Onboarding #{self.pk}"

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:onboarding", args=[self.pk])

    def get_status_color(self):
        return OnboardingStatusChoices.colors.get(self.status)

    @property
    def object(self):
        return self.device if self.device_id else self.virtual_machine

    @property
    def is_active(self):
        return self.status in OnboardingStatusChoices.ACTIVE

    @property
    def is_running(self):
        return self.status in (OnboardingStatusChoices.QUEUED, OnboardingStatusChoices.COLLECTING)

    @property
    def holds_alerts(self):
        return self.is_active and self.hold_until is not None and self.hold_until > timezone.now()

    def extend_hold(self, hours):
        self.hold_until = timezone.now() + datetime.timedelta(hours=hours) if hours else None

    @classmethod
    def for_object(cls, obj):
        field = "device" if obj._meta.model_name == "device" else "virtual_machine"
        return cls.objects.filter(**{field: obj})

    @classmethod
    def active_for(cls, obj):
        """The object's active session, if any (there is at most one)."""
        return cls.for_object(obj).filter(status__in=OnboardingStatusChoices.ACTIVE).first()

    @classmethod
    def holding(cls):
        """Sessions whose object's alerts are held right now."""
        return cls.objects.filter(status__in=OnboardingStatusChoices.ACTIVE, hold_until__gt=timezone.now())

    def deviation_filter(self):
        """Q for the object's deviations: everything on it, its parts, and (for a stack) every member."""
        if self.device_id:
            device = self.device
            if device.virtual_chassis_id:
                return Q(device__virtual_chassis_id=device.virtual_chassis_id)
            return Q(device_id=device.pk)
        return Q(virtual_machine_id=self.virtual_machine_id)

    def open_deviations(self):
        from .deviations import Deviation

        return Deviation.objects.filter(self.deviation_filter(), status__in=DeviationStatusChoices.OUTSTANDING)
