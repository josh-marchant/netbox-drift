"""
Object identities (models.ObjectIdentity): recording them when a fix creates an object, finding objects by them when
matching, and keeping them in step with branches and deletions.
"""
import logging

from django.contrib.contenttypes.models import ContentType
from django.db import transaction
from django.db.models import Q

from .. import branching
from ..constants import IDENTITY_MODELS

logger = logging.getLogger("netbox_drift")


def _rows():
    from ..models import ObjectIdentity

    return ObjectIdentity.objects


def matches(model, source, *values):
    """NetBox objects of `model` the source identifies by any of `values` (confirmed identities only)."""
    values = [str(v).strip() for v in values if v not in (None, "") and str(v).strip()]
    if not values:
        return model.objects.none()
    by_value = Q()
    for value in values:
        by_value |= Q(external_id__iexact=value)
    by_source = Q(data_source__isnull=True) | (Q(data_source=source) if source is not None and source.pk else Q())
    ids = _rows().filter(by_value, by_source, object_type=ContentType.objects.get_for_model(model),
                         branch_id__isnull=True).values_list("object_id", flat=True)
    return model.objects.filter(pk__in=list(ids))


def external_ids(model, source):
    """{object pk: {external IDs, lower case}} the source (or no particular source) has for `model`."""
    by_source = Q(data_source__isnull=True) | (Q(data_source=source) if source is not None and source.pk else Q())
    result = {}
    for pk, value in _rows().filter(by_source, object_type=ContentType.objects.get_for_model(model),
                                    branch_id__isnull=True).values_list("object_id", "external_id"):
        result.setdefault(pk, set()).add(value.lower())
    return result


def record(obj, source_id, external_id, user=None):
    """
    Record that `obj` (just created by a fix) is the source's `external_id`. Inside a branch it is recorded once the
    branch's transaction commits, as pending until the branch is merged; on main, in the caller's transaction.
    """
    external_id = str(external_id or "").strip()[:255]
    if not external_id or obj is None or obj.pk is None:
        return
    branch = branching.active_branch()
    object_type = ContentType.objects.get_for_model(obj)
    user_id = getattr(user, "pk", None)

    def write():
        with branching.on_main():
            # One object per external ID and source: a newer record replaces a stale one (its object deleted).
            _rows().filter(data_source_id=source_id, object_type=object_type,
                           external_id__iexact=external_id).delete()
            _rows().create(object_type=object_type, object_id=obj.pk, data_source_id=source_id,
                           external_id=external_id, branch_id=branch.pk if branch else None,
                           branch_name=str(branch)[:100] if branch else "", recorded_by_id=user_id)

    if branch is None:
        write()
    else:
        transaction.on_commit(write, using=branch.connection_name)


def _model_of(object_type_id):
    return ContentType.objects.get_for_id(object_type_id).model_class()


def confirm_branch(branch_id):
    """A branch was merged: its identities count from now on, where the object reached main."""
    confirmed = removed = 0
    if branch_id is None:
        return confirmed, removed  # never: filtering on None would select every confirmed identity
    for row in _rows().filter(branch_id=branch_id):
        model = _model_of(row.object_type_id)
        if model is not None and model.objects.filter(pk=row.object_id).exists():
            row.branch_id, row.branch_name = None, ""
            row.save()
            confirmed += 1
        else:
            row.delete()
            removed += 1
    return confirmed, removed


def drop_branch(branch_id):
    """A branch was reverted or removed unmerged: the objects its fixes created never reached main."""
    if branch_id is None:
        return 0  # never: filtering on None would delete every confirmed identity
    deleted, _ = _rows().filter(branch_id=branch_id).delete()
    return deleted


def sync_pending():
    """Safety net for branch signals that weren't delivered. Returns {"confirmed": n, "removed": n}."""
    pending = list(_rows().filter(branch_id__isnull=False).values_list("branch_id", flat=True).distinct())
    if not pending:
        return {}
    confirmed = removed = 0
    if not branching.enabled():
        removed = _rows().filter(branch_id__isnull=False).delete()[0]
        return {"confirmed": 0, "removed": removed}
    from netbox_branching.models import Branch

    states = dict(Branch.objects.filter(pk__in=pending).values_list("pk", "status"))
    for branch_id in pending:
        status = states.get(branch_id)
        if status == "merged":
            done, gone = confirm_branch(branch_id)
            confirmed, removed = confirmed + done, removed + gone
        elif status is None or status in ("archived", "reverted", "failed"):
            removed += drop_branch(branch_id)
    return {"confirmed": confirmed, "removed": removed}


def forget(obj):
    """The NetBox object was deleted (on main): its identities go with it."""
    if branching.active_branch() is not None:
        return  # deleted in a branch only; main still has it
    _rows().filter(object_type=ContentType.objects.get_for_model(obj), object_id=obj.pk,
                   branch_id__isnull=True).delete()


def sweep():
    """Remove confirmed identities whose object no longer exists (deletions the signal didn't see)."""
    removed = 0
    for label in IDENTITY_MODELS:
        model = ContentType.objects.get_by_natural_key(*label.split(".")).model_class()
        removed += _rows().filter(object_type=ContentType.objects.get_for_model(model), branch_id__isnull=True) \
            .exclude(object_id__in=model.objects.values("pk")).delete()[0]
    return removed
