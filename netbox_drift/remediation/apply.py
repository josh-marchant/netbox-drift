"""
Applying proposed changes to NetBox. Only ever started by a user (UI or API); nothing is applied automatically.

Every write goes through model.full_clean() and save() under the approving user's request context, so it appears in
NetBox's change log attributed to that user. A run executes in one database transaction: if any item fails, the
whole run rolls back and the failing item is reported.
"""
import hashlib
import logging
import uuid
from contextlib import contextmanager, nullcontext

from django.contrib.contenttypes.fields import GenericForeignKey
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ObjectDoesNotExist, PermissionDenied, ValidationError
from django.db import DEFAULT_DB_ALIAS, transaction
from django.utils import timezone

from .. import branching
from .. import events as drift_events
from ..choices import DeviationEventChoices as E
from ..choices import DeviationStatusChoices as S
from ..choices import RemediationStatusChoices, RemediationTargetChoices
from ..constants import plugin_setting
from ..engine.proposals import (ASSIGN_INPUTS, field_state, get_model, has_pending, is_pending_ref, model_label,
                                rebase)
from ..models import Deviation, RemediationRun
from ..models.snapshots import canonical_json
from ..secrets.masking import sanitise

logger = logging.getLogger("netbox_drift.remediation")

REVIEWED = "_reviewed"  # key in RemediationRun.inputs, beside the per-fix inputs: {deviation pk: digest as reviewed}
ALREADY = "Already in NetBox: nothing to write."


class ApplyError(Exception):
    def __init__(self, message, stale=False, exists=False):
        super().__init__(message)
        self.stale = stale
        self.exists = exists  # a create whose object is already in NetBox


def apply_order(deviation):
    """
    Parents before children, as snapshots are processed (ObservationTypeChoices.ORDER): a module is installed before
    its ports are created, a device before its interfaces, an interface before the IPs assigned to it. Among fixes of
    one kind, those referring to objects other fixes create come later, the more levels the later (a LAG member after
    its new LAG). Detection order (pk) breaks ties.
    """
    from ..choices import ObservationTypeChoices

    order = ObservationTypeChoices.ORDER
    rank = order.index(deviation.object_type) if deviation.object_type in order else len(order)
    return rank, pending_depth(deviation.proposed_change), deviation.pk


def pending_depth(value):
    """How deeply pending references nest in a proposal: 0 when it only refers to existing objects."""
    if isinstance(value, dict):
        inner = max((pending_depth(v) for v in value.values()), default=0)
        return inner + 1 if "pending" in value and isinstance(value.get("pending"), dict) and \
            set(value) <= {"pending", "type", "id", "model", "pk"} else inner
    if isinstance(value, (list, tuple)):
        return max((pending_depth(v) for v in value), default=0)
    return 0


def _lookup_pending(spec):
    filters = resolve_pending(spec.get("filter") or {})
    matches = list(get_model(spec["model"]).objects.filter(**filters)[:2])
    if len(matches) != 1:
        raise ApplyError(f"{spec.get('name') or 'An object this fix needs'} isn't in NetBox: the fix that creates it "
                         f"failed or isn't in this run. Include it, or apply it first.")
    return matches[0]


def resolve_pending(value):
    """
    Replace pending references (engine/proposals.Pending) with the objects created earlier in this run: a plain
    reference becomes a primary key, a GFK gets its "id", a cable end its "pk". Raises ApplyError when one isn't there.
    """
    if isinstance(value, dict):
        spec = value.get("pending")
        if isinstance(spec, dict) and "model" in spec:
            obj = _lookup_pending(spec)
            rest = {k: v for k, v in value.items() if k != "pending"}
            if not rest:
                return obj.pk
            if "type" in rest:
                return {**rest, "id": obj.pk}
            return {**rest, "pk": obj.pk}
        return {k: resolve_pending(v) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve_pending(v) for v in value]
    return value


class _DryRunRollback(Exception):
    pass


# Field assignment ----------------------------------------------------------------------------------------------------

def _assign(obj, fields):
    for name, value in (fields or {}).items():
        if name == "custom_fields":
            obj.custom_field_data = {**(obj.custom_field_data or {}), **(value or {})}
            continue
        field = obj._meta.get_field(name)
        if isinstance(field, GenericForeignKey):
            if value:
                target_model = get_model(value["type"])
                setattr(obj, field.ct_field, ContentType.objects.get_for_model(target_model))
                setattr(obj, field.fk_field, value["id"])
            else:
                setattr(obj, field.ct_field, None)
                setattr(obj, field.fk_field, None)
            continue
        if field.many_to_many:
            continue
        if field.is_relation:
            setattr(obj, field.attname, value)
        else:
            setattr(obj, name, value)


def _merge_inputs(proposal, inputs):
    """Apply user inputs for required_inputs/choices to a copy of the proposal's fields."""
    fields = dict(proposal.get("fields") or {})
    extras = {}
    specs = {spec["name"]: spec for spec in proposal.get("required_inputs") or []}
    for name, spec in specs.items():
        value = (inputs or {}).get(name, spec.get("default"))
        if spec.get("model") and value == "new" and spec.get("create_option"):
            fields[name] = "new"  # "Create new …" chosen in the picker
            continue
        if value in (None, "", []):
            if spec.get("required", True):
                suggested = spec.get("suggested")
                if suggested:
                    label = (spec.get("choice_labels") or {}).get(suggested) or spec.get("suggested_label") or suggested
                    raise ApplyError(f"'{spec['label']}' is required: confirm or change the suggested {label} "
                                     f"({spec.get('help_text', '').rstrip('.')}).")
                raise ApplyError(f"'{spec['label']}' is required.")
            continue
        if spec.get("choices") and str(value) not in [str(c) for c in spec["choices"]]:
            raise ApplyError(f"'{spec['label']}' must be one of: {', '.join(map(str, spec['choices']))}.")
        if name in ("scope_site", "confirm", "create_children", "tag") or name in ASSIGN_INPUTS:
            extras[name] = value
            continue
        fields[name] = int(value) if spec.get("model") else value
    for name, choices in (proposal.get("choices") or {}).items():
        value = (inputs or {}).get(name)
        if value:
            if value not in choices:
                raise ApplyError(f"'{name}' must be one of: {', '.join(choices)}.")
            fields[name] = value
    if fields.get("group") and proposal.get("model") == "ipam.vlan":
        fields.pop("site", None)
    return fields, extras


# Permissions -----------------------------------------------------------------------------------------------------------

def _check_perm(user, model, action, obj=None):
    meta = model._meta
    codename = f"{meta.app_label}.{action}_{meta.model_name}"
    if not user.has_perm(codename):
        raise ApplyError(f"You do not have permission to {action} {meta.verbose_name_plural}.")
    if obj is not None and obj.pk is not None and not model.objects.restrict(user, action).filter(pk=obj.pk).exists():
        raise ApplyError(f"Object permission constraints do not allow you to {action} {obj}.")


def proposal_digest(deviation):
    """
    Identifies a fix as shown to a person: its proposal and the object it's for. Sent back with the review form (and
    optionally by API clients), and checked again when the run executes, so what's applied is what was reviewed.
    """
    return hashlib.sha256(canonical_json({
        "proposal": deviation.proposed_change,
        "object": [deviation.netbox_object_type_id, deviation.netbox_object_id]}).encode()).hexdigest()


def _check_saved(user, obj, action):
    """After a write, as NetBox's own views do: the object must (still) be one the user may add or change."""
    if not type(obj).objects.restrict(user, action).filter(pk=obj.pk).exists():
        raise ApplyError(f"Object permission constraints do not allow you to {'create' if action == 'add' else action} "
                         f"{obj} with these values.")


def check_apply_permission(user, deviation):
    if not user.has_perm("netbox_drift.apply_deviation"):
        raise PermissionDenied("You do not have permission to apply deviation fixes.")
    with branching.on_main():
        if not Deviation.objects.restrict(user, "apply").filter(pk=deviation.pk).exists():
            raise PermissionDenied("Object permission constraints do not allow you to apply this deviation.")


# Single proposal ----------------------------------------------------------------------------------------------------

def _validate_target(proposal):
    model = get_model(proposal["model"])
    try:
        obj = model.objects.get(pk=proposal["pk"])
    except ObjectDoesNotExist:
        raise ApplyError(f"The target {model._meta.verbose_name} no longer exists.", stale=True)
    _, _, changed = field_state(obj, proposal)
    if changed:
        from .preview import field_title

        names = ", ".join(field_title(model, n) for n in changed)
        raise ApplyError(f"{obj}: {names} changed in NetBox since this deviation was detected.", stale=True)
    return model, obj


def _precheck(proposal):
    """'apply', or 'done' when NetBox already holds every proposed value. Raises ApplyError(stale=True)."""
    action = proposal.get("action")
    if action in ("update", "status") and proposal.get("model") and proposal.get("pk"):
        model, obj = _validate_target(proposal)
        done, pending, _ = field_state(obj, proposal)
        return "done" if done and not pending else "apply"
    if action == "create" and proposal.get("unique"):
        unique = proposal["unique"]
        filters = dict(unique.get("filter") or {})
        # A filter naming an object another fix creates can't match anything yet.
        if None not in filters.values() and not has_pending(filters) and \
                get_model(unique["model"]).objects.filter(**filters).exists():
            raise ApplyError("A matching object already exists in NetBox.", stale=True)
    if action == "connect":
        for side in ("a", "b"):
            if is_pending_ref(proposal[side]):
                continue  # created earlier in the run
            end = get_model(proposal[side]["model"]).objects.filter(pk=proposal[side]["pk"]).first()
            if end is None:
                raise ApplyError("A cable endpoint no longer exists.", stale=True)
            if getattr(end, "cable_id", None):
                raise ApplyError(f"{getattr(end, 'device', '')} {end} already has a cable.".strip(), stale=True)
    if action == "remember_type":
        from ..engine.identity import external_ids

        module_type = get_model("dcim.moduletype").objects.filter(pk=proposal.get("pk")).first()
        if module_type is None:
            raise ApplyError("The module type no longer exists.", stale=True)
        known = external_ids(type(module_type), None).get(module_type.pk, set())
        return "done" if set(proposal.get("keys") or []) <= known else "apply"
    if action == "identify_port":
        _identify_duplicate(proposal)  # raises when the duplicate can't safely be deleted any more
        port = _identify_target(proposal, None, required=False)
        if port is not None and _port_identified(port, proposal) and not proposal.get("duplicate"):
            return "done"
    return "apply"


def _identify_target(proposal, inputs, required=True):
    from dcim.models import Interface

    from ..engine.matching import is_port_candidate

    port_pk = proposal.get("port")
    if port_pk is None and inputs is not None:
        fields, _ = _merge_inputs(proposal, inputs)
        port_pk = fields.get("port") if fields.get("port") != "new" else None
    if port_pk is None:
        if required:
            spec = next((s for s in proposal.get("required_inputs") or [] if s.get("name") == "port"), {})
            if spec.get("suggested_label"):
                raise ApplyError(f"'Port' is required: confirm or change the suggested {spec['suggested_label']} "
                                 f"({spec.get('help_text', '').rstrip('.')}), or name a new port.")
            raise ApplyError("'Port' is required: choose the port, or Create new interface and name it.")
        return None
    port = Interface.objects.filter(pk=port_pk, device_id=proposal["device"]).select_related("primary_mac_address").first()
    if port is None:
        raise ApplyError("The port is not on this device any more.", stale=bool(proposal.get("port")))
    if proposal.get("duplicate") and str(port.pk) == str(proposal["duplicate"]):
        return port  # "Use existing vmnicN": the adapter's own interface is kept as its port
    if not is_port_candidate(port):
        raise ApplyError(f"{port} is not a physical port.")
    from ..engine.matching import ALIAS_NAME

    label = (port.label or "").strip()
    if proposal.get("set_label", True) and label and ALIAS_NAME.match(label) and             label.lower() != str(proposal.get("alias") or "").lower():
        raise ApplyError(f"{port} is already recorded as {label}: choose a different port.")
    return port


def _identify_duplicate(proposal):
    from dcim.models import Interface, MACAddress
    from ipam.models import IPAddress

    if not proposal.get("duplicate"):
        return None
    duplicate = Interface.objects.filter(pk=proposal["duplicate"]).first()
    if duplicate is None:
        return None  # already gone
    from ..engine import normalise as _normalise

    if str(duplicate.type) in ("virtual", "lag", "bridge") or             _normalise.interface_name(duplicate.name) != _normalise.interface_name(str(proposal.get("alias") or ""))             and not str(duplicate.name).lower().startswith("vmnic"):
        raise ApplyError(f"{duplicate} isn't a record of {proposal.get('alias')}: it won't be deleted.", stale=True)
    if duplicate.cable_id:
        raise ApplyError(f"{duplicate} has a cable: move or remove it before deleting the duplicate.", stale=True)
    if IPAddress.objects.filter(interface=duplicate).exists():
        raise ApplyError(f"{duplicate} has IP addresses: move them before deleting the duplicate.", stale=True)
    from ..engine import normalise

    others = [m for m in MACAddress.objects.filter(interface=duplicate)
              if normalise.mac(m.mac_address) != normalise.mac(proposal.get("mac"))]
    if others:
        raise ApplyError(f"{duplicate} has other MAC addresses: check it before deleting.", stale=True)
    return duplicate


def _port_identified(port, proposal):
    from ..engine import normalise

    mac = normalise.mac(proposal.get("mac"))
    has_mac = not mac or (port.primary_mac_address and normalise.mac(port.primary_mac_address.mac_address) == mac)
    if not proposal.get("set_label", True):
        return bool(has_mac)
    return has_mac and (port.label or "").strip().lower() == str(proposal.get("alias") or "").lower()


def _diff(obj, fields):
    out = {}
    for name in fields:
        try:
            field = obj._meta.get_field(name)
        except Exception:
            continue
        if isinstance(field, GenericForeignKey):
            out[name] = str(getattr(obj, name, None))
        elif field.many_to_many:
            out[name] = [str(o) for o in getattr(obj, name).all()] if obj.pk else []
        elif field.is_relation:
            out[name] = str(getattr(obj, name, None))
        else:
            out[name] = getattr(obj, name, None)
    return {k: (v if isinstance(v, (int, float, bool, type(None), list)) else str(v)) for k, v in out.items()}


def apply_proposal(proposal, user, inputs=None):
    """Apply one proposal. Returns a result dict. Raises ApplyError (with stale flag) on failure."""
    action = proposal.get("action")
    if action in ("update", "status"):
        model, obj = _validate_target(proposal)
        _check_perm(user, model, "change", obj)
        fields, _ = _merge_inputs(proposal, inputs)
        before = _diff(obj, list(fields) + list(proposal.get("m2m") or {}))
        if hasattr(obj, "snapshot"):
            obj.snapshot()
        _assign(obj, fields)
        obj.full_clean()
        obj.save()
        for name, values in (proposal.get("m2m") or {}).items():
            getattr(obj, name).set(values)
        _run_post(obj, proposal.get("post") or {}, user)
        _check_saved(user, obj, "change")
        return {"action": action, "object": str(obj), "model": model_label(obj), "pk": obj.pk, "before": before,
                "after": _diff(obj, list(fields) + list(proposal.get("m2m") or {}))}

    if action == "create":
        model = get_model(proposal["model"])
        _check_perm(user, model, "add")
        fields, extras = _merge_inputs(proposal, inputs)
        new_type = {name[len("new_type_"):]: fields.pop(name) for name in list(fields) if name.startswith("new_type_")}
        if model._meta.label_lower == "dcim.module":
            existing = _place_module(proposal, fields, user)
            if existing is not None:  # the chosen bay already holds the part: nothing to install
                return existing
            if fields.get("module_type") in (None, ""):
                raise ApplyError("'Module type' is required: choose one, or Create new module type.")
            if fields.get("module_type") == "new":
                fields["module_type"] = _new_module_type(new_type, user).pk
        unique = proposal.get("unique")
        if unique:
            filters = {k: v for k, v in (unique.get("filter") or {}).items()}
            if None not in filters.values() and get_model(unique["model"]).objects.filter(**filters).exists():
                raise ApplyError("A matching object already exists in NetBox; this proposal is stale.", stale=True,
                                 exists=True)
        legacy_identity = _legacy_identity(fields)
        obj = model()
        _assign(obj, fields)
        parent = assign_interface(obj, extras, user)
        if extras.get("scope_site") and hasattr(obj, "scope_type_id"):
            from dcim.models import Site

            obj.scope = Site.objects.get(pk=int(extras["scope_site"]))
        obj.full_clean()
        if model._meta.label_lower == "dcim.module":
            obj._adopt_components = True  # a template named like a port the device already has takes it over
        obj.save()
        for name, values in (proposal.get("m2m") or {}).items():
            getattr(obj, name).set(values)
        if extras.get("tag") and hasattr(obj, "tags"):
            from extras.models import Tag

            obj.tags.add(Tag.objects.get(pk=int(extras["tag"])))
        _check_saved(user, obj, "add")
        if parent is not None and extras.get("make_primary") in (True, "yes", "true", "on"):
            after_primary = _make_primary(parent, obj, user)
        else:
            after_primary = None
        post = proposal.get("post") or {}
        if legacy_identity and not post.get("identity"):
            post = {**post, "identity": {"source": None, "external_id": legacy_identity}}
        _run_post(obj, post, user)
        after = _diff(obj, list(fields))
        if parent is not None:
            after["assigned to"] = f"{parent} {obj.assigned_object}"
        if after_primary:
            after["primary IP of"] = after_primary
        if post.get("children") and extras.get("create_children", "yes") != "no":
            after.update(_create_children(obj, post["children"], post.get("primary_ip"), user))
        _check_saved(user, obj, "add")  # again: the steps above may have changed it
        return {"action": "create", "object": str(obj), "model": model_label(obj), "pk": obj.pk, "after": after}

    if action == "connect":
        from dcim.models import Cable

        _check_perm(user, Cable, "add")
        ends = []
        for side in ("a", "b"):
            model = get_model(proposal[side]["model"])
            end = model.objects.filter(pk=proposal[side]["pk"]).first()
            if end is None:
                raise ApplyError("A cable endpoint no longer exists.", stale=True)
            if getattr(end, "cable_id", None):
                raise ApplyError(f"{end} already has a cable.", stale=True)
            _check_perm(user, model, "change", end)
            ends.append(end)
        fields, _ = _merge_inputs(proposal, inputs)
        length = fields.get("length")
        cable = Cable(a_terminations=[ends[0]], b_terminations=[ends[1]], status="connected",
                      type=fields.get("type") or "", length=length,
                      length_unit=(fields.get("length_unit") or "m") if length else None)
        cable.full_clean()
        cable.save()
        if not Cable.objects.restrict(user, "add").filter(pk=cable.pk).exists():
            raise ApplyError("Object permission constraints do not allow you to create this cable.")
        return {"action": "connect", "object": f"Cable {ends[0].device} {ends[0]} ↔ {ends[1].device} {ends[1]}",
                "model": "dcim.cable", "pk": cable.pk}

    if action == "identify_port":
        return _apply_identify_port(proposal, user, inputs)

    if action == "remember_type":
        from ..engine.hardware import remember_type

        module_type = get_model("dcim.moduletype").objects.filter(pk=proposal.get("pk")).first()
        if module_type is None:
            raise ApplyError("The module type no longer exists.", stale=True)
        remember_type(module_type, proposal.get("keys") or [], None, user)  # Drift's own table, not NetBox data
        return {"action": "remember_type", "object": str(module_type), "model": "dcim.moduletype",
                "pk": module_type.pk, "after": {"remembered": ", ".join(proposal.get("keys") or [])}}

    raise ApplyError(f"Unsupported action {action!r}.")


FILL_POST = ("create_mac", "primary_of")


def _fill_created(proposal, user, inputs):
    """
    A create whose object an earlier fix in the same run already made (a port from the new device's or module's type,
    an address the new management interface was given): set what that object left blank, never overwrite what it has.
    Returns a result dict, or None when there's nothing to add.
    """
    unique = proposal.get("unique") or {}
    if (unique.get("model") or proposal.get("model")) != proposal.get("model"):
        return None
    model = get_model(proposal["model"])
    obj = model.objects.filter(**(unique.get("filter") or {})).first()
    if obj is None:
        return None
    fields, _ = _merge_inputs(proposal, inputs)
    blank = {}
    for name, value in fields.items():
        try:
            field = obj._meta.get_field(name)
        except Exception:
            continue
        if isinstance(field, GenericForeignKey) or field.many_to_many or value in (None, "", "new"):
            continue
        current = getattr(obj, field.attname if field.is_relation else name)
        if current in (None, ""):
            blank[name] = value
    m2m = {name: values for name, values in (proposal.get("m2m") or {}).items()
           if values and not getattr(obj, name).exists()}
    post = {k: v for k, v in (proposal.get("post") or {}).items() if k in FILL_POST}
    if post.get("create_mac") and getattr(obj, "primary_mac_address_id", None):
        post.pop("create_mac")
    if not (blank or m2m or post):
        return None
    _check_perm(user, model, "change", obj)
    if hasattr(obj, "snapshot"):
        obj.snapshot()
    _assign(obj, blank)
    obj.full_clean()
    obj.save()
    for name, values in m2m.items():
        getattr(obj, name).set(values)
    _run_post(obj, post, user)
    _check_saved(user, obj, "change")
    return {"action": "update", "object": str(obj), "model": model_label(obj), "pk": obj.pk,
            "after": _diff(obj, list(blank) + list(m2m)),
            "note": "Created earlier in this run: filled in what it left blank."}


def _place_module(proposal, fields, user):
    """
    The bay of a module install. "Create new bay" adds it (named as proposed, or as edited); a chosen bay Drift doesn't
    find by itself is renamed to the proposed name and position, so the next collection does. When the chosen bay
    already holds a module, that module is the reported part: its serial is filled in, the part's names are remembered
    for its type, and the result is returned (nothing is installed). Otherwise returns None, with fields["module_bay"]
    set.
    """
    from dcim.models import Module, ModuleBay

    from ..engine.hardware import bay_fits

    spec = proposal.get("bay") or {}
    new_bay = {name[len("new_bay_"):]: fields.pop(name) for name in list(fields) if name.startswith("new_bay_")}
    picked, device_id = fields.get("module_bay"), fields.get("device")
    if picked in (None, ""):
        raise ApplyError("'Module bay' is required: choose the bay, or Create new bay.")
    if picked == "new":
        name = str(new_bay.get("name") or spec.get("name") or "").strip()[:64]
        if not name:
            raise ApplyError("Name the new module bay.")
        clash = ModuleBay.objects.filter(device_id=device_id, name__iexact=name).first()
        if clash is not None:
            raise ApplyError(f"{clash.name} already exists on this device: choose it as the module bay.")
        _check_perm(user, ModuleBay, "add")
        bay = ModuleBay(device_id=device_id, name=name, position=str(new_bay.get("position") or "").strip()[:30])
        bay.full_clean()
        bay.save()
        _check_saved(user, bay, "add")
        fields["module_bay"] = bay.pk
        return None
    bay = ModuleBay.objects.filter(pk=picked, device_id=device_id).first()
    if bay is None:
        raise ApplyError("The module bay is not on this device any more.", stale=not proposal.get("bay"))
    installed = Module.objects.filter(module_bay=bay).select_related("module_type").first()
    serial = str(fields.get("serial") or "").strip()
    if installed is not None and serial and installed.serial and installed.serial.strip().lower() != serial.lower():
        raise ApplyError(f"{bay.name} holds {installed.module_type} with serial {installed.serial}, not {serial}: "
                         "choose another bay.")
    renamed = ""
    if spec.get("kind") and spec.get("name") and not bay_fits(bay, spec["kind"], spec.get("slot")):
        clash = ModuleBay.objects.filter(device_id=device_id, name__iexact=spec["name"]).exclude(pk=bay.pk).first()
        if clash is not None:
            raise ApplyError(f"{clash.name} already exists on this device: choose it as the module bay.")
        _check_perm(user, ModuleBay, "change", bay)
        renamed = bay.name
        bay.snapshot()
        bay.name, bay.position = spec["name"][:64], str(spec.get("position") or "")[:30]
        bay.full_clean()
        bay.save()
        _check_saved(user, bay, "change")
    if installed is None:
        fields["module_bay"] = bay.pk
        return None
    _check_perm(user, Module, "change", installed)
    before = _diff(installed, ["serial"])
    if serial and not installed.serial:
        installed.snapshot()
        installed.serial = serial
        installed.full_clean()
        installed.save()
        _check_saved(user, installed, "change")
    post = proposal.get("post") or {}
    _run_post(installed, {k: post[k] for k in ("remember_type", "delete_inventory_item") if post.get(k)}, user)
    after = {**_diff(installed, ["serial"]), "module_bay": bay.name}
    if renamed:
        after["renamed_from"] = renamed
    return {"action": "update", "object": str(installed), "model": "dcim.module", "pk": installed.pk,
            "before": {**before, "module_bay": renamed or bay.name}, "after": after}


def _new_module_type(spec, user):
    """'Create new module type' in an install fix: the type, from the prefilled (or edited) manufacturer/model/part."""
    from dcim.models import Manufacturer, ModuleType, ModuleTypeProfile

    model_name = str(spec.get("model") or "").strip()
    if not model_name or not spec.get("manufacturer"):
        raise ApplyError("'Module type' is required: choose one, or Create new module type with its manufacturer "
                         "and model.")
    manufacturer = Manufacturer.objects.filter(pk=spec["manufacturer"]).first()
    if manufacturer is None:
        raise ApplyError("The manufacturer for the new module type no longer exists.")
    existing = ModuleType.objects.filter(manufacturer=manufacturer, model__iexact=model_name).first()
    if existing is not None:
        return existing  # created by an earlier fix in the same run, or by hand meanwhile
    _check_perm(user, ModuleType, "add")
    module_type = ModuleType(manufacturer=manufacturer, model=model_name[:100],
                             part_number=str(spec.get("part") or "").strip()[:50])
    if spec.get("profile"):
        module_type.profile = ModuleTypeProfile.objects.filter(pk=spec["profile"]).first()
    module_type.full_clean()
    module_type.save()
    _check_saved(user, module_type, "add")
    return module_type


def _apply_identify_port(proposal, user, inputs):
    """Move/create the adapter's MAC on the physical port, make it primary, set the label, delete the duplicate."""
    from dcim.models import Interface, MACAddress

    from ..engine import normalise

    fields, _ = _merge_inputs(proposal, inputs or {})
    new_name = str(fields.get("new_port") or "").strip()
    created = False
    if fields.get("port") == "new" and not new_name:
        raise ApplyError("Name the new interface.")
    if new_name and not proposal.get("port") and fields.get("port") in (None, "", "new"):
        # The adapter's port isn't in NetBox: create it.
        if Interface.objects.filter(device_id=proposal["device"], name__iexact=new_name).exists():
            raise ApplyError(f"The device already has a port named {new_name}: choose it instead.")
        _check_perm(user, Interface, "add")
        port = Interface(device_id=proposal["device"], name=new_name[:64],
                         type=proposal.get("new_port_type") or "other", enabled=True)
        port.full_clean()
        port.save()
        _check_saved(user, port, "add")
        created = True
    else:
        port = _identify_target(proposal, inputs)
    port.snapshot()  # the change log shows the port's before and after
    _check_perm(user, Interface, "change", port)
    kept = bool(proposal.get("duplicate")) and str(port.pk) == str(proposal["duplicate"])
    duplicate = None if kept else _identify_duplicate(proposal)
    if duplicate is not None:
        _check_perm(user, Interface, "delete", duplicate)
    mac = normalise.mac(proposal.get("mac"))
    before = {"label": port.label, "primary_mac_address": str(port.primary_mac_address or "")}
    if mac:
        mac_obj = next((m for m in MACAddress.objects.filter(mac_address=mac)
                        if m.assigned_object_id is None or (m.assigned_object_type.model == "interface" and
                                                            m.assigned_object_id in {port.pk, getattr(duplicate, "pk", 0)})),
                       None)
        if mac_obj is None:  # also when the MAC is shared, e.g. with vmk0: the port gets its own record of it
            _check_perm(user, MACAddress, "add")
            mac_obj = MACAddress(mac_address=mac, assigned_object=port)
            mac_obj.full_clean()
            mac_obj.save()
            _check_saved(user, mac_obj, "add")
        elif mac_obj.assigned_object_id != port.pk or mac_obj.assigned_object_type.model != "interface":
            _check_perm(user, MACAddress, "change", mac_obj)
            if duplicate is not None and duplicate.primary_mac_address_id == mac_obj.pk:
                duplicate.snapshot()
                duplicate.primary_mac_address = None
                duplicate.save()
            mac_obj.snapshot()
            mac_obj.assigned_object = port
            mac_obj.full_clean()
            mac_obj.save()
            _check_saved(user, mac_obj, "change")
        port.primary_mac_address = mac_obj
    if proposal.get("set_label", True):
        port.label = str(proposal.get("alias") or "")[:64]
    port.full_clean()
    port.save()
    _check_saved(user, port, "change")
    if created:
        _check_saved(user, port, "add")  # again, with its label and MAC
    deleted = ""
    if duplicate is not None:
        deleted = str(duplicate)
        duplicate.delete()
    return {"action": "identify_port", "object": f"{port.device} {port}" + (" (created)" if created else ""),
            "model": "dcim.interface", "pk": port.pk,
            "before": {} if created else before,
            "after": {"label": port.label, "primary_mac_address": mac or "", **({"created": port.name} if created else {}),
                      **({"deleted": deleted} if deleted else {})}}


def _legacy_identity(fields):
    """
    A fix proposed before identities moved to Drift's own table sets the drift_external_id custom field: take the
    value out (NetBox may no longer have the field) and record it as an identity instead, for any source.
    """
    custom = fields.get("custom_fields")
    if not isinstance(custom, dict) or "drift_external_id" not in custom:
        return ""
    custom = dict(custom)
    value = str(custom.pop("drift_external_id") or "")
    if custom:
        fields["custom_fields"] = custom
    else:
        fields.pop("custom_fields")
    return value


def interface_choice(values):
    """
    Check the "assign to an interface" inputs (engine/proposals.interface_inputs). Returns the chosen interface or
    None; raises ApplyError for an interface without its device or VM chosen consistently.
    """
    from dcim.models import Device, Interface
    from virtualization.models import VirtualMachine, VMInterface

    def pk(name):
        value = values.get(name)
        value = getattr(value, "pk", value)
        return int(value) if value not in (None, "") else None

    device, port, vm, vm_port = (pk(n) for n in ("assign_device", "assign_interface", "assign_vm",
                                                 "assign_vminterface"))
    kind = values.get("assign_to") or None
    if kind == "none":
        return None
    if kind == "device":
        vm = vm_port = None  # only the chosen kind's pickers count
    elif kind == "vm":
        device = port = None
    elif (device or port) and (vm or vm_port):  # API callers without "assign_to"
        raise ApplyError("Assign it to a device interface or a VM interface, not both.")
    for parent_pk, port_pk, parent_model, port_model, label in (
            (device, port, Device, Interface, "device"), (vm, vm_port, VirtualMachine, VMInterface, "VM")):
        if not (parent_pk or port_pk):
            continue
        if not port_pk:
            parent = parent_model.objects.filter(pk=parent_pk).first()
            raise ApplyError(f"Choose the interface on {parent or 'the ' + label} to assign the address to.")
        interface = port_model.objects.filter(pk=port_pk).first()
        if interface is None:
            raise ApplyError(f"The chosen {label} interface no longer exists.")
        owner = interface.device_id if label == "device" else interface.virtual_machine_id
        if parent_pk and owner != parent_pk:
            raise ApplyError(f"{interface} isn't on the chosen {label}: choose one of its interfaces.")
        return interface
    if kind in ("device", "vm"):
        raise ApplyError(f"Choose the {'device' if kind == 'device' else 'VM'} and its interface, or assign it to "
                         f"nothing.")
    if values.get("make_primary") in (True, "yes", "true", "on"):
        raise ApplyError("Choose an interface to make it the primary IP.")
    return None


def assign_interface(obj, extras, user):
    """Assign a new IP address to the interface chosen in the fix (if any). Returns its device or VM."""
    interface = interface_choice(extras)
    if interface is None:
        return None
    _check_perm(user, type(interface), "view", interface)
    obj.assigned_object = interface
    return interface.parent_object


def _make_primary(parent, ip, user):
    _check_perm(user, type(parent), "change", parent)
    parent.snapshot()
    setattr(parent, "primary_ip6" if ip.address.version == 6 else "primary_ip4", ip)
    parent.full_clean()
    parent.save()
    _check_saved(user, parent, "change")
    return str(parent)


def _create_children(vm, children, primary, user):
    """
    Create a new VM's adapters (with MAC and IP addresses) and virtual disks, then set its primary IP. An address
    already in NetBox is reused when it isn't assigned to anything; one assigned elsewhere is left alone and listed
    (the IP checks report it on the next run). Runs inside the caller's transaction: any failure undoes the VM.
    """
    from ipam.models import IPAddress

    made, skipped, addresses = [], [], {}
    for spec in children:
        model = get_model(spec["model"])
        _check_perm(user, model, "add")
        child = model(virtual_machine=vm)
        _assign(child, spec.get("fields") or {})
        child.full_clean()
        child.save()
        made.append(f"{model._meta.verbose_name} {child}")
        _run_post(child, spec.get("post") or {}, user)
        if spec.get("vlan"):
            done, note = _set_vm_vlan(child, spec["vlan"])
            (made if done else skipped).append(note)
        _check_saved(user, child, "add")
        for ip_spec in spec.get("children") or []:
            fields = dict(ip_spec.get("fields") or {})
            address = fields.pop("address")
            existing = IPAddress.objects.filter(address__net_host=address.split("/")[0])
            if "vrf" in fields:  # the same address in another VRF is a different one; an unused one can be put in it
                existing = existing.filter(vrf=fields["vrf"]) if existing.filter(vrf=fields["vrf"]).exists() else \
                    existing.filter(vrf__isnull=True, assigned_object_id__isnull=True)
            existing = list(existing[:2])
            if len(existing) > 1:
                skipped.append(f"{address} (several in NetBox)")
                continue
            if existing and existing[0].assigned_object_id is not None:
                skipped.append(f"{address} (assigned to {existing[0].assigned_object})")
                continue
            if existing:
                ip = existing[0]
                _check_perm(user, IPAddress, "change", ip)
                ip.snapshot()
                if fields.get("dns_name") and ip.dns_name:
                    fields.pop("dns_name")  # keep the name NetBox already has
            else:
                _check_perm(user, IPAddress, "add")
                ip = IPAddress(address=address)
            _assign(ip, fields)
            ip.assigned_object = child
            ip.full_clean()
            ip.save()
            _check_saved(user, ip, "change" if existing else "add")
            made.append(f"IP address {ip}" + ("" if not existing else " (existing)"))
            addresses[str(ip.address)] = ip
    result = {"created": made}
    if skipped:
        result["not assigned"] = skipped
    ip = addresses.get(str(primary or ""))
    if ip is not None:
        _check_perm(user, type(vm), "change", vm)
        vm.snapshot()
        setattr(vm, "primary_ip6" if ip.address.version == 6 else "primary_ip4", ip)
        vm.full_clean()
        vm.save()
        _check_saved(user, vm, "change")
        result["primary_ip"] = str(ip)
    return result


def _set_vm_vlan(interface, vlan):
    """Give a new VM adapter its port group's VLAN, when NetBox has a single one for the VM; never creates one."""
    from ..engine.relations import vm_vlan

    found = vm_vlan(interface.virtual_machine, vlan.get("vid"), vlan.get("portgroup"))
    if found is None:
        return False, f"VLAN {vlan.get('vid')} on {interface} (no single VLAN {vlan.get('vid')} available to the VM)"
    interface.snapshot()
    interface.mode = "access"
    interface.untagged_vlan = found
    interface.full_clean()
    interface.save()
    return True, f"VLAN {found.vid} ({found.name}) on {interface}"


def _run_post(obj, post, user):
    from dcim.models import MACAddress

    recorded = post.get("identity")
    if recorded and recorded.get("external_id"):
        from ..engine.identity import record

        record(obj, recorded.get("source"), recorded["external_id"], user)  # Drift's own table, not NetBox data

    if post.get("remember_type") and getattr(obj, "module_type_id", None):
        from ..engine.hardware import remember_type

        remember_type(obj.module_type, post["remember_type"], None, user)
    if post.get("delete_inventory_item"):
        from dcim.models import InventoryItem

        item = InventoryItem.objects.filter(pk=post["delete_inventory_item"],
                                            device_id=getattr(obj, "device_id", None)).first()
        if item is not None:  # the same part, now documented as the module
            _check_perm(user, InventoryItem, "delete", item)
            item.snapshot()
            item.delete()

    target = post.get("set_primary_mac")
    if target:
        interface = get_model(target["type"]).objects.get(pk=target["id"])
        _check_perm(user, type(interface), "change", interface)
        interface.snapshot()
        interface.primary_mac_address = obj if isinstance(obj, MACAddress) else None
        interface.full_clean()
        interface.save()
        _check_saved(user, interface, "change")
    mac = post.get("create_mac")
    if mac:
        if hasattr(obj, "_original_device"):
            # An interface built with model() and saved still remembers "no device" as its original device, and
            # NetBox's clean() would read setting its MAC as moving it to another device.
            obj._original_device = obj.device_id
        _check_perm(user, MACAddress, "add")
        mac_obj = MACAddress(mac_address=mac, assigned_object=obj)
        mac_obj.full_clean()
        mac_obj.save()
        _check_saved(user, mac_obj, "add")
        obj.snapshot()
        obj.primary_mac_address = mac_obj
        obj.full_clean()
        obj.save()
    ip_spec = post.get("create_ip")
    if ip_spec:
        ip = _create_ip_on(obj, ip_spec["address"], user)
        if ip is not None and ip_spec.get("primary_of"):
            _make_primary(_post_target(ip_spec["primary_of"]), ip, user)
    if post.get("primary_of"):  # obj is the address: it becomes the device's primary IP
        _make_primary(_post_target(post["primary_of"]), obj, user)


def _post_target(ref):
    obj = get_model(ref["type"]).objects.filter(pk=ref["id"]).first()
    if obj is None:
        raise ApplyError("The device to set the primary IP on no longer exists.", stale=True)
    return obj


def _create_ip_on(interface, address, user):
    """
    Put an address on a new interface: an unassigned one already in NetBox is reused; one assigned elsewhere is left
    alone (the IP checks report it next run), so None.
    """
    from ipam.models import IPAddress

    existing = list(IPAddress.objects.filter(address__net_host=address.split("/")[0])[:2])
    if len(existing) > 1 or (existing and existing[0].assigned_object_id is not None):
        return None
    if existing:
        ip = existing[0]
        _check_perm(user, IPAddress, "change", ip)
        ip.snapshot()
    else:
        _check_perm(user, IPAddress, "add")
        ip = IPAddress(address=address, status="active")
    ip.assigned_object = interface
    ip.full_clean()
    ip.save()
    _check_saved(user, ip, "change" if existing else "add")
    return ip


# Runs -------------------------------------------------------------------------------------------------------------

def create_run(user, deviations, target=RemediationTargetChoices.LIVE, branch_id=None, branch_name="",
               dry_run=False, inputs=None, reviewed=None):
    """
    `reviewed`: {deviation pk: proposal_digest} as the user saw them. When given, every fix must have one and still
    match it. The run keeps the digests either way, so a queued run doesn't apply a fix that changes meanwhile.
    """
    limit = int(plugin_setting("bulk_apply_limit") or 200)
    deviations = list(deviations)
    if not deviations:
        raise ApplyError("Select at least one deviation.")
    if len(deviations) > limit:
        raise ApplyError(f"At most {limit} deviations can be applied in one run.")
    if target == RemediationTargetChoices.BRANCH:
        if not branching.enabled():
            raise ApplyError("netbox-branching is not installed; only live data can be targeted.")
        if not branch_id and not branch_name:
            raise ApplyError("Choose an existing branch or name a new one.")
        try:
            branching.check_branch_permission(user, branch_id)
        except branching.BranchError as exc:
            raise ApplyError(str(exc))
    for deviation in deviations:
        check_apply_permission(user, deviation)
        if not deviation.can_apply:
            raise ApplyError(f"'{deviation}' has no applicable fix (status {deviation.get_status_display()}).")
    digests = {str(deviation.pk): proposal_digest(deviation) for deviation in deviations}
    if reviewed:
        changed = [d for d in deviations if reviewed.get(str(d.pk)) != digests[str(d.pk)]]
        if changed:
            names = ", ".join(f"'{d}'" for d in changed[:3]) + (" …" if len(changed) > 3 else "")
            raise ApplyError(f"{len(changed)} fix{'es' if len(changed) != 1 else ''} changed since you reviewed "
                             f"{'them' if len(changed) != 1 else 'it'}, so nothing was applied: {names}. Review again.")
    with branching.on_main():
        run = RemediationRun.objects.create(user=user, target=target, branch_id=branch_id or None,
                                            branch_name=branch_name or "", dry_run=dry_run,
                                            inputs={**(inputs or {}), REVIEWED: digests})
        run.deviations.set(deviations)
    return run


def _claim(run):
    """
    Take a pending run for execution. Raises ApplyError, leaving the run as it is, when it was taken before: a job
    queued or delivered twice must not apply it twice.
    """
    with branching.on_main(), transaction.atomic():
        current = RemediationRun.objects.select_for_update().filter(pk=run.pk).first()
        if current is None:
            raise ApplyError(f"{run} no longer exists.")
        if current.status != RemediationStatusChoices.PENDING:
            raise ApplyError(f"{run} was already started (status {current.get_status_display().lower()}): "
                             f"it isn't applied again.")
        run.started = timezone.now()
        RemediationRun.objects.filter(pk=run.pk).update(status=RemediationStatusChoices.RUNNING, started=run.started)
        run.user = current.user  # as they are now: a queued run can start much later


def _refuse_unless_permitted(run):
    """Whether the run was refused (and recorded as failed) because its user may not apply these fixes any more."""
    error = ""
    if run.user is None or not run.user.is_active:
        error = "The user who started this run is no longer active: nothing was applied."
    else:
        try:
            for deviation in run.deviations.all():
                check_apply_permission(run.user, deviation)
        except PermissionDenied as exc:
            error = f"{exc} Nothing was applied."
    if error:
        run.status, run.error, run.finished = RemediationStatusChoices.FAILED, error, timezone.now()
        # Not logged as a change by a user who may no longer make one.
        RemediationRun.objects.filter(pk=run.pk).update(status=run.status, error=run.error, finished=run.finished)
    return bool(error)


def _as_reviewed(run, deviations, results):
    """The deviations still as they were reviewed; the others are left out and reported."""
    reviewed = (run.inputs or {}).get(REVIEWED) or {}
    kept = []
    for deviation in deviations:
        if not deviation.can_apply:
            why = f"its status is now {deviation.get_status_display().lower()}" \
                if deviation.status not in S.OUTSTANDING else "it no longer has a fix"
            error = f"This can't be applied any more: {why}."
        elif reviewed.get(str(deviation.pk)) not in (None, proposal_digest(deviation)):
            error = "This fix changed since you reviewed it: review it again."
        else:
            kept.append(deviation)
            continue
        results[str(deviation.pk)] = {"ok": False, "skipped": True, "stale": False, "error": error}
    return kept


def _skipped_note(results, dry_run):
    """What a run left out and why, or ''."""
    skipped = [r for r in results.values() if r.get("skipped")]
    stale = len([r for r in skipped if r.get("stale")])
    changed = len(skipped) - stale
    verb, notes = "would be skipped" if dry_run else "skipped", []
    if stale:
        notes.append(f"{stale} {verb}: changed in NetBox since detection{'' if dry_run else ' (marked stale)'}.")
    if changed:
        notes.append(f"{changed} {verb}: changed or closed since you reviewed {'them' if changed != 1 else 'it'}, "
                     f"review again.")
    return " ".join(notes)


def should_background(run):
    threshold = int(plugin_setting("background_apply_threshold") or 25)
    provisions = run.target == RemediationTargetChoices.BRANCH and not run.branch_id and not run.dry_run
    return provisions or run.deviations.count() > threshold


@contextmanager
def _request_context(request, user):
    """Use the live request when applying from a view; otherwise a fake one so changes are attributed and logged."""
    from netbox.context import current_request

    if request is not None and current_request.get() is not None:
        yield request
        return
    from collections import defaultdict

    from extras.events import flush_events
    from netbox.context import events_queue, query_cache
    from utilities.request import NetBoxFakeRequest

    fake = NetBoxFakeRequest({"META": {}, "COOKIES": {}, "POST": {}, "GET": {}, "FILES": {}, "user": user,
                              "path": "", "id": uuid.uuid4()})
    # Equivalent to netbox.context_managers.event_tracking, but always restores the context variables: that
    # helper has no try/finally, so an exception would leave this request (and its user) attached to later work.
    tokens = (current_request.set(fake), events_queue.set({}), query_cache.set(defaultdict(dict)))
    try:
        yield fake
        events = list(events_queue.get().values())
        if events:
            flush_events(events)
    finally:
        current_request.reset(tokens[0])
        events_queue.reset(tokens[1])
        query_cache.reset(tokens[2])


def _fail(results, group, error, stale=False):
    for deviation in group:
        results[str(deviation.pk)] = {"ok": False, "error": error, "stale": stale}


def _plan(deviations, run_inputs, results, stale):
    """
    Yield (deviations, proposal, inputs) in apply order.

    Every proposal is checked against the untouched objects before anything is written:
    - stale ones (NetBox changed since detection) are left out and reported; the rest still apply,
    - ones NetBox already satisfies (e.g. set by another fix) are recorded as done without a write.
    Several fixes to the same object (e.g. an interface's 802.1Q mode and its untagged VLAN) are merged into one
    update, and the same link reported from both ends into one cable. Conflicting values for the same field fail
    the run with a clear reason.
    """
    groups, order = {}, []
    for deviation in deviations:
        proposal = deviation.proposed_change or {}
        inputs = run_inputs.get(str(deviation.pk), {})
        try:
            state = _precheck(proposal)
        except ApplyError as exc:
            stale.append(deviation.pk)
            results[str(deviation.pk)] = {"ok": False, "skipped": True, "stale": True, "error": str(exc)}
            continue
        if state == "done":
            results[str(deviation.pk)] = {"ok": True, "action": "none", "object": proposal.get("summary", ""),
                                          "note": ALREADY}
            continue
        if proposal.get("action") in ("update", "status") and proposal.get("model") and proposal.get("pk"):
            key = (proposal["model"], proposal["pk"])
        elif proposal.get("action") == "connect" and proposal.get("a") and proposal.get("b") and \
                not has_pending([proposal["a"], proposal["b"]]):
            # The same link reported from both ends: one cable.
            key = ("connect",) + tuple(sorted([(proposal["a"]["model"], proposal["a"]["pk"]),
                                               (proposal["b"]["model"], proposal["b"]["pk"])]))
        else:
            key = ("single", deviation.pk)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append((deviation, proposal, inputs))
    for key in order:
        items = groups[key]
        if len(items) == 1 or key[0] == "connect":
            deviation, proposal, inputs = items[0]
            yield [d for d, _, _ in items], proposal, inputs
            continue
        merged = {"action": "update", "model": key[0], "pk": key[1], "fields": {}, "m2m": {}, "post": {}}
        owner = {}
        group = [deviation for deviation, _, _ in items]
        for deviation, proposal, inputs in items:
            try:
                fields, _ = _merge_inputs(proposal, inputs)
            except ApplyError as exc:
                _fail(results, [deviation], str(exc))
                raise
            for bucket, values in (("fields", fields), ("m2m", proposal.get("m2m") or {}),
                                   ("post", proposal.get("post") or {})):
                for name, value in values.items():
                    if name in merged[bucket] and merged[bucket][name] != value:
                        from .preview import field_title

                        error = (f"Conflicts with deviation {owner[(bucket, name)]}: both change "
                                 f"{field_title(key[0], name)} to different values. Apply them separately.")
                        _fail(results, [deviation], error)
                        raise ApplyError(error)
                    merged[bucket][name] = value
                    owner[(bucket, name)] = deviation.pk
        yield group, merged, {}


def execute_run(run, request=None, logger=None):
    from core.signals import clear_events

    log = logger or logging.getLogger("netbox_drift.remediation")
    _claim(run)
    with branching.on_main():
        if _refuse_unless_permitted(run):
            log.warning("Remediation run %s refused: %s", run.pk, run.error)
            return run
        pks = list(run.deviations.values_list("pk", flat=True))
    deviations = []
    # One request context for the whole run: the fixes, then the deviations' and the run's own status, are all
    # logged in NetBox's change log under the applying user and the run's request ID, as edits in the UI are.
    with _request_context(request, run.user) as req:
        run.snapshot()
        run.request_id = getattr(req, "id", None)
        results, stale, failure = {}, [], None
        branch = None
        try:
            if run.target == RemediationTargetChoices.BRANCH:
                try:
                    with branching.on_main():
                        if run.dry_run and not run.branch_id:
                            # A new branch starts as a copy of live data: check against that, and create nothing.
                            branching.new_branch(run.branch_name, run.user)
                        else:
                            branch = branching.get_or_create_branch(run.branch_id, run.branch_name, run.user, log)
                            run.branch_id, run.branch_name = branch.pk, branch.name
                except branching.BranchError as exc:
                    raise ApplyError(str(exc))
            using = branch.connection_name if branch is not None else DEFAULT_DB_ALIAS
            # The outer transaction, on main, holds the deviations as they were checked until the fixes are written,
            # and undoes what a branch run records in Drift's own tables (always on main) when it fails or is a dry run.
            with transaction.atomic():
                with branching.in_branch(branch) if branch is not None else nullcontext():
                    with transaction.atomic(using=using):
                        deviations = sorted(Deviation.objects.select_for_update().filter(pk__in=pks).order_by("pk"),
                                            key=apply_order)
                        planned = _as_reviewed(run, deviations, results)
                        for group, proposal, inputs in _plan(planned, run.inputs or {}, results, stale):
                            try:
                                # Objects other fixes in this run created (a new device's interfaces, ...).
                                proposal = resolve_pending(proposal)
                                result = apply_proposal(proposal, run.user, inputs)
                            except ApplyError as exc:
                                if exc.exists and proposal.get("action") == "create":
                                    # It wasn't there when the run was checked (_plan), so an earlier fix in this
                                    # run created it, e.g. a module install or a device type creating its ports:
                                    # fill in what that left blank (MAC, VLANs, description, ...).
                                    filled = _fill_created(proposal, run.user, inputs)
                                    for deviation in group:
                                        results[str(deviation.pk)] = {"ok": True, **filled} if filled else {
                                            "ok": True, "action": "none", "object": proposal.get("summary", ""),
                                            "note": "Created earlier in this run: nothing to write."}
                                    continue
                                if exc.stale:
                                    stale.extend(d.pk for d in group)
                                _fail(results, group, str(exc), exc.stale)
                                raise
                            except ValidationError as exc:
                                messages = "; ".join(f"{k}: {', '.join(v)}" for k, v in exc.message_dict.items()) \
                                    if hasattr(exc, "message_dict") else "; ".join(exc.messages)
                                _fail(results, group, f"Validation failed: {messages}")
                                raise ApplyError(f"Validation failed: {messages}")
                            except PermissionDenied as exc:
                                _fail(results, group, str(exc))
                                raise ApplyError(str(exc))
                            for deviation in group:
                                results[str(deviation.pk)] = {"ok": True, **result}
                                if len(group) > 1:
                                    results[str(deviation.pk)]["merged_with"] = [d.pk for d in group
                                                                                 if d.pk != deviation.pk]
                                log.info("Applied deviation %s", deviation.pk)
                        if run.dry_run:
                            raise _DryRunRollback()
        except _DryRunRollback:
            clear_events.send(sender=None)
        except ApplyError as exc:
            clear_events.send(sender=None)
            failure = exc
        except Exception as exc:  # unexpected: still roll back and report
            clear_events.send(sender=None)
            log.exception("Remediation run %s failed", run.pk)
            failure = ApplyError(sanitise(f"{type(exc).__name__}: {exc}"))

        with branching.on_main():
            run.finished = timezone.now()
            for deviation in Deviation.objects.filter(pk__in=[] if run.dry_run else stale):
                deviation.set_status(S.STALE, event=E.STALE, user=run.user,
                                     note=(results.get(str(deviation.pk)) or {}).get("error") or str(failure or ""))
            skipped = _skipped_note(results, run.dry_run)
            succeeded = [d for d in deviations if (results.get(str(d.pk)) or {}).get("ok")]
            if failure is not None:
                failed = next((pk for pk, r in results.items() if not r.get("ok") and not r.get("skipped")), None)
                run.status = RemediationStatusChoices.FAILED
                run.error = f"Deviation {failed}: {failure}" if failed else str(failure)
                # Fixes written before the failure were undone with it. What NetBox already held still holds.
                results = {pk: {**r, "ok": False, "rolled_back": True,
                                "error": "Rolled back: another fix in this run failed."}
                           if r.get("ok") and r.get("note") != ALREADY else r for pk, r in results.items()}
            elif run.dry_run:
                run.status, run.error = RemediationStatusChoices.DRY_RUN, skipped
            elif not succeeded:
                run.status = RemediationStatusChoices.FAILED
                run.error = "Nothing applied: " + "; ".join(r["error"] for r in results.values() if r.get("error"))
            else:
                run.status, run.error = RemediationStatusChoices.COMPLETED, skipped
                with drift_events.collecting(run.user):
                    for deviation in succeeded:
                        if (results[str(deviation.pk)] or {}).get("action") == "none":
                            deviation.set_status(S.APPLIED, event=E.APPLIED, user=run.user,
                                                 note=f"Already in NetBox when run #{run.pk} checked it.")
                            continue
                        if branch is not None:
                            deviation.branch_id, deviation.branch_name = branch.pk, branch.name
                            deviation.set_status(S.APPLIED_PENDING, event=E.APPLIED_PENDING, user=run.user,
                                                 note=f"Applied to branch '{branch}' in run #{run.pk}.")
                        else:
                            deviation.set_status(S.APPLIED, event=E.APPLIED, user=run.user,
                                                 note=f"Applied to live data in run #{run.pk}.")
                        drift_events.queue(deviation, drift_events.APPLIED)
                if branch is None:
                    recheck_siblings(run, results)
            run.results = results
            run.save()
    return run


def recheck_siblings(run, results):
    """
    After a live run, re-check other open fixes on the objects it changed. A fix NetBox now satisfies is closed
    as applied; one that only differs because this run wrote one of its fields is re-anchored on the new values, so it
    does not show as stale.
    """
    from django.contrib.contenttypes.models import ContentType

    written = {}
    for result in results.values():
        if result.get("ok") and result.get("action") in ("update", "status") and result.get("model"):
            written.setdefault((result["model"], result["pk"]), set()).update(result.get("after") or {})
    for (label, pk), fields in written.items():
        model = get_model(label)
        obj = model.objects.filter(pk=pk).first()
        if obj is None:
            continue
        siblings = Deviation.objects.filter(netbox_object_type=ContentType.objects.get_for_model(model),
                                            netbox_object_id=pk, status__in=S.OUTSTANDING) \
            .exclude(pk__in=[int(k) for k in results])
        for deviation in siblings:
            proposal = deviation.proposed_change or {}
            if proposal.get("action") not in ("update", "status"):
                continue
            done, pending, changed = field_state(obj, proposal)
            if done and not pending and not changed:
                deviation.set_status(S.APPLIED, event=E.APPLIED, user=run.user,
                                     note=f"Already in NetBox after run #{run.pk}.")
                continue
            if set(changed) <= fields or (done and not changed):
                deviation.snapshot()
                deviation.proposed_change = rebase(obj, proposal)
                if deviation.status == S.STALE:
                    deviation.status, deviation.status_changed = S.OPEN, timezone.now()
                deviation.save(update_fields=["proposed_change", "status", "status_changed"])
