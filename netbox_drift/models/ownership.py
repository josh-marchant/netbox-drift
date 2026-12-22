"""Which data source is the source of truth for each data area (Drift settings → Sources of truth)."""
from django.db import models
from django.urls import reverse

from netbox.models import NetBoxModel

from ..domains import AREA_CHOICES, AREA_LABELS

__all__ = ("SourceOfTruth",)


class SourceOfTruth(NetBoxModel):
    """
    For one data area: the primary source, and an optional fallback used for objects the primary has no recent
    data for. Other sources' observations in the area are kept but raise no deviations.
    """

    area = models.CharField(max_length=30, choices=AREA_CHOICES, unique=True)
    primary = models.ForeignKey("netbox_drift.DataSource", null=True, blank=True, on_delete=models.SET_NULL,
                                related_name="+")
    fallback = models.ForeignKey("netbox_drift.DataSource", null=True, blank=True, on_delete=models.SET_NULL,
                                 related_name="+")

    class Meta:
        ordering = ("area",)
        verbose_name = "source of truth"
        verbose_name_plural = "sources of truth"

    def __str__(self):
        return f"{AREA_LABELS.get(self.area, self.area)}: {self.primary or 'any source'}"

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:settings")
