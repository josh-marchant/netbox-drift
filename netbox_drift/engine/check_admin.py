"""
Changing a check's settings from the UI or the API: what is allowed, and closing the deviations a change stops
detecting.

Without this, a deviation from a check that was turned off (or a field no longer compared, or a device taken out of
the check's scope) would sit open until the next snapshot resolved it with "agrees with NetBox", which isn't true.
Instead the change closes them straight away, saying why, after the UI has shown how many.
"""
from dataclasses import dataclass, field

from django.core.exceptions import ValidationError
from django.db import transaction

from ..choices import DeviationEventChoices, DeviationStatusChoices as S

# Statuses a change closes. Applied-pending deviations follow their branch instead.
CLOSABLE = (S.OPEN, S.ACKNOWLEDGED, S.STALE, S.SUPPRESSED, S.APPLIED)


@dataclass
class Closures:
    """Deviations a change to a check would close, with the reason for each."""

    turned_off: list = field(default_factory=list)
    fields: dict = field(default_factory=dict)  # field label -> [pk]
    out_of_scope: list = field(default_factory=list)

    @property
    def total(self):
        return len(self.turned_off) + sum(len(v) for v in self.fields.values()) + len(self.out_of_scope)

    def lines(self):
        """Plain-English summary for the confirm step: ['12 because the check is turned off', ...]."""
        result = []
        if self.turned_off:
            result.append(f"{_n(len(self.turned_off))} from this check, because it's being turned off")
        for label, pks in self.fields.items():
            result.append(f"{_n(len(pks))} on {label}, because it will no longer be compared")
        if self.out_of_scope:
            result.append(f"{_n(len(self.out_of_scope))} on devices or VMs outside the new scope")
        return result


def _n(count):
    return f"{count} deviation" if count == 1 else f"{count} deviations"


def _active(check):
    from ..models import Deviation

    return Deviation.objects.filter(check_definition=check, status__in=CLOSABLE)


def _enabled_names(fields):
    return {f.get("field") for f in fields or [] if f.get("enabled", True)}


def scope_filtersets(scope_kind):
    from dcim.filtersets import DeviceFilterSet
    from dcim.models import Device
    from virtualization.filtersets import VirtualMachineFilterSet
    from virtualization.models import VirtualMachine

    sets = []
    if scope_kind in ("device", "device_or_vm"):
        sets.append((DeviceFilterSet, Device))
    if scope_kind in ("vm", "device_or_vm"):
        sets.append((VirtualMachineFilterSet, VirtualMachine))
    return sets


def scope_matches(check, scope=None):
    """{'devices': n, 'vms': n} matching the check's scope (or the scope given); None when the check has none."""
    scope = check.scope_filter if scope is None else scope
    if not check.scopable:
        return None
    counts = {}
    for filterset, model in scope_filtersets(check.scope_kind):
        key = "devices" if model._meta.model_name == "device" else "vms"
        counts[key] = filterset(scope, model.objects.all()).qs.count() if scope else model.objects.count()
    return counts


def pending_closures(before, after):
    """What saving `after` (an unsaved copy of the check with new values) would close. `before` is the saved one."""
    closures = Closures()
    if before.pk is None:
        return closures
    active = _active(before)
    if before.enabled and not after.enabled:
        closures.turned_off = list(active.values_list("pk", flat=True))
        return closures
    if not after.enabled:
        return closures
    taken = set()
    labels = {f.get("field"): f.get("label") or f.get("field") for f in after.fields or []}
    for name in sorted(_enabled_names(before.fields) - _enabled_names(after.fields)):
        pks = list(active.filter(field=name).values_list("pk", flat=True))
        if pks:
            closures.fields[labels.get(name, name)] = pks
            taken.update(pks)
    if after.scopable and after.scope_filter and after.scope_filter != (before.scope_filter or {}):
        closures.out_of_scope = _outside_scope(active.exclude(pk__in=taken), after)
    return closures


def _outside_scope(deviations, check):
    rows = list(deviations.exclude(device=None, virtual_machine=None).values_list("pk", "device_id",
                                                                                 "virtual_machine_id"))
    inside = {}
    for filterset, model in scope_filtersets(check.scope_kind):
        column = 1 if model._meta.model_name == "device" else 2
        ids = {row[column] for row in rows if row[column]}
        if ids:
            inside[column] = set(filterset(check.scope_filter, model.objects.filter(pk__in=ids)).qs
                                 .values_list("pk", flat=True))
    result = []
    for row in rows:
        column = 1 if row[1] else 2
        if column in inside and row[column] not in inside[column]:
            result.append(row[0])
    return result


def close(closures, check, user=None):
    """Resolve the deviations a saved change stopped detecting, noting why. Returns how many were closed."""
    from ..models import Deviation

    who = f" by {user}" if user is not None and getattr(user, "is_authenticated", False) else ""
    notes = {pk: f"Check '{check}' turned off{who}." for pk in closures.turned_off}
    for label, pks in closures.fields.items():
        notes.update({pk: f"{label} no longer compared by '{check}'{who}." for pk in pks})
    notes.update({pk: f"Outside the scope of '{check}' now{who}." for pk in closures.out_of_scope})
    closed = 0
    with transaction.atomic():
        for deviation in Deviation.objects.select_for_update().filter(pk__in=notes, status__in=CLOSABLE):
            deviation.set_status(S.RESOLVED, event=DeviationEventChoices.RESOLVED, user=user,
                                 note=notes[deviation.pk])
            closed += 1
    return closed


def validate_change(check):
    """
    Settings that would do nothing, raised as ValidationError keyed 'fields', 'scope' or 'scope_extra'. `check` holds
    the new values (unsaved).
    """
    errors = {}
    if check.fields and not _enabled_names(check.fields):
        errors["fields"] = "Keep at least one field. To stop this check altogether, turn it off instead."
    scope = check.scope_filter or {}
    if scope:
        if not check.scopable:
            errors["scope"] = f"This check can't be limited to some devices or VMs. {check.scope_reason}"
        else:
            known, invalid = set(), []
            for filterset, model in scope_filtersets(check.scope_kind):
                names = set(filterset.base_filters)
                known.update(names)
                # django-filter skips a filter whose value doesn't validate, which would quietly match everything.
                bound = filterset({k: v for k, v in scope.items() if k in names}, model.objects.none())
                if not bound.is_valid():
                    invalid += [f"{k} ({' '.join(str(m) for m in v)})" for k, v in bound.errors.items()]
            unknown = sorted(set(scope) - known)
            if unknown:
                errors["scope_extra"] = f"Not a NetBox filter here: {', '.join(unknown)}."
            elif invalid:
                errors["scope_extra"] = f"Invalid filter value: {'; '.join(dict.fromkeys(invalid))}"
            elif not any((scope_matches(check) or {}).values()):
                what = "device or VM" if check.scope_kind == "device_or_vm" else \
                    ("VM" if check.scope_kind == "vm" else "device")
                errors["scope"] = f"No {what} matches these filters, so the check would never run. Widen them, " \
                                  f"or turn the check off instead."
    if errors:
        raise ValidationError(errors)


def describe_scope(check):
    """'Site: lon-hq · Role: core-switch' for the list and detail pages, or '' for all."""
    return describe_device_filter(check.scope_filter)


def describe_device_filter(params):
    """A NetBox device filter (DeviceFilterSet parameters) in words: 'Role: Server · Manufacturer: Dell'."""
    from dcim.models import DeviceRole, Manufacturer, Platform, Region, Site
    from extras.models import Tag

    scope = dict(params or {})
    parts = []
    for key, label, model, by in (("site_id", "Site", Site, "pk"), ("region_id", "Region", Region, "pk"),
                                  ("role_id", "Role", DeviceRole, "pk"), ("platform_id", "Platform", Platform, "pk"),
                                  ("manufacturer_id", "Manufacturer", Manufacturer, "pk"),
                                  ("tag", "Tag", Tag, "slug")):
        values = scope.pop(key, None)
        if not values:
            continue
        values = values if isinstance(values, (list, tuple)) else [values]
        names = [str(o) for o in model.objects.filter(**{f"{by}__in": values})] or [str(v) for v in values]
        parts.append(f"{label}: {', '.join(names)}")
    statuses = scope.pop("status", None)
    if statuses:
        parts.append(f"Status: {', '.join(statuses if isinstance(statuses, (list, tuple)) else [statuses])}")
    for key, values in scope.items():
        parts.append(f"{key}={','.join(str(v) for v in (values if isinstance(values, (list, tuple)) else [values]))}")
    return " · ".join(parts)
