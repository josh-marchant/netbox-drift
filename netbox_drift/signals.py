import logging

from django.db import transaction
from django.db.models.signals import post_delete, post_migrate, post_save, pre_delete
from django.dispatch import receiver

from .constants import APP_LABEL

logger = logging.getLogger("netbox_drift")


@receiver(post_migrate)
def seed_plugin_data(sender, app_config=None, **kwargs):
    if app_config is None or app_config.label != APP_LABEL:
        return
    using = kwargs.get("using", "default")
    if using != "default":
        return
    try:
        from .engine.catalogue import sync_builtin_checks

        sync_builtin_checks()
    except Exception:  # never block migrations
        logger.exception("netbox-drift: seeding built-in data failed")


def block_credential_export_templates(sender, instance, action, pk_set, **kwargs):
    """Export templates render arbitrary model attributes; never allow one to target credentials."""
    if action != "pre_add" or not pk_set:
        return
    from core.models import ObjectType
    from django.core.exceptions import ValidationError

    blocked = ObjectType.objects.filter(pk__in=pk_set, app_label=APP_LABEL, model="credential")
    if blocked.exists():
        raise ValidationError("Export templates cannot be assigned to drift credentials.")


def connect_export_template_guard():
    from django.db.models.signals import m2m_changed
    from extras.models import ExportTemplate

    m2m_changed.connect(block_credential_export_templates, sender=ExportTemplate.object_types.through,
                        dispatch_uid="netbox_drift.export_template_guard")


connect_export_template_guard()


def forget_identity(sender, instance, **kwargs):
    """A device, VM or cluster deleted in NetBox takes Drift's identity record for it along."""
    from .engine.identity import forget

    try:
        forget(instance)
    except Exception:  # never block a NetBox delete
        logger.exception("netbox-drift: removing the identity of %s failed", instance)


for _label in ("dcim.Device", "virtualization.VirtualMachine", "virtualization.Cluster"):
    post_delete.connect(forget_identity, sender=_label, dispatch_uid=f"netbox_drift.forget_identity.{_label}")


def _refresh_suppressions():
    from .engine.lifecycle import refresh_suppressions

    try:
        refresh_suppressions()
    except Exception:  # the 5-minute job catches up
        logger.exception("netbox-drift: applying suppressions failed")


@receiver(post_save, sender="netbox_drift.Suppression")
@receiver(post_delete, sender="netbox_drift.Suppression")
def apply_suppressions(sender, instance, **kwargs):
    """
    A suppression added, changed, turned off or deleted (form, bulk edit/delete, import, API) applies at once rather
    than at the next 5-minute refresh: once per transaction, after it commits, however many rows changed.
    """
    connection = transaction.get_connection()
    if any(entry[1] is _refresh_suppressions for entry in connection.run_on_commit):
        return
    transaction.on_commit(_refresh_suppressions)


@receiver(pre_delete, sender="netbox_drift.Credential")
def forget_cached_secret(sender, instance, **kwargs):
    from .secrets.backends import clear_cache

    clear_cache()
