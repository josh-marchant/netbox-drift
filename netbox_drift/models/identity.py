"""
Drift's own record of which external object a NetBox object is: a vCenter VM's instance UUID, a pushed device's ID.
Written only when an approved fix creates the object; kept in the plugin's own table so that NetBox custom field
housekeeping can't wipe it.
"""
from django.conf import settings
from django.contrib.contenttypes.fields import GenericForeignKey
from django.db import models
from django.db.models import Q

from netbox.models import NetBoxModel

from ..constants import IDENTITY_MODELS

__all__ = ("ObjectIdentity",)


def identity_types():
    """The NetBox models an identity can belong to (devices, VMs, clusters)."""
    condition = Q()
    for label in IDENTITY_MODELS:
        app_label, model = label.split(".")
        condition |= Q(app_label=app_label, model=model)
    return condition


class ObjectIdentity(NetBoxModel):
    object_type = models.ForeignKey("contenttypes.ContentType", on_delete=models.CASCADE, related_name="+",
                                    limit_choices_to=identity_types, verbose_name="object type")
    object_id = models.PositiveBigIntegerField(verbose_name="object ID")
    assigned_object = GenericForeignKey("object_type", "object_id")
    # A source's IDs only identify objects for that source. Empty: carried over from the old drift_external_id
    # custom field (or the source was deleted), which any source may match.
    data_source = models.ForeignKey("netbox_drift.DataSource", null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="identities", verbose_name="data source")
    external_id = models.CharField(max_length=255, verbose_name="external ID")
    # Recorded by a fix applied to a branch: not used for matching until the branch is merged.
    branch_id = models.PositiveBigIntegerField(null=True, blank=True, editable=False)
    branch_name = models.CharField(max_length=100, blank=True, editable=False)
    recorded_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="+", editable=False)

    class Meta:
        ordering = ("object_type", "object_id", "pk")
        verbose_name = "object identity"
        verbose_name_plural = "object identities"
        indexes = [models.Index(fields=("object_type", "object_id")),
                   models.Index(fields=("object_type", "external_id"))]

    def __str__(self):
        return self.external_id

    @property
    def pending(self):
        return self.branch_id is not None
