"""
Compliance rules evaluated against NetBox alone. Conditions are either a filter set (matching objects violate the
rule) or a function from this vetted library; user-supplied Python is never executed.
"""
import re

from django.core.exceptions import ValidationError
from django.utils.module_loading import import_string

from ..choices import ComplianceConditionChoices, DeviationKindChoices
from . import messages as msg
from .checks import Detection, context_for, nb_key


def _no_primary_ip(qs, params):
    # Only objects that have an interface to hold an address: patch panels and fibre trays (front/rear ports only)
    # can never have a primary IP.
    for obj in qs.filter(primary_ip4__isnull=True, primary_ip6__isnull=True, interfaces__isnull=False).distinct():
        yield obj, ""


def _rack_without_position(qs, params):
    for obj in qs.filter(rack__isnull=False, position__isnull=True, parent_bay__isnull=True,
                         device_type__u_height__gt=0):
        yield obj, ""


def _orphaned_ip(qs, params):
    for obj in qs.filter(assigned_object_id__isnull=True, nat_inside__isnull=True):
        yield obj, ""


def _prefix_utilisation(qs, params):
    threshold = float(params.get("threshold", 90))
    for obj in qs.exclude(status="container") if params.get("exclude_containers", True) else qs:
        if obj.prefix.size <= 4:
            continue  # /30, /31, /32 (and IPv6 /126-/128): point-to-point and host prefixes are always full
        try:
            utilisation = obj.get_utilization()
        except Exception:
            continue
        if utilisation >= threshold:
            yield obj, f"{utilisation:.0f}"


def _name_regex(qs, params):
    pattern = re.compile(params.get("regex", ".*"))
    for obj in qs:
        name = getattr(obj, "name", None) or ""
        if not pattern.fullmatch(name):
            yield obj, name


def _required_custom_fields(qs, params):
    fields = params.get("fields") or []
    for obj in qs:
        data = obj.custom_field_data or {}
        empty = [f for f in fields if data.get(f) in (None, "", [], {})]
        if empty:
            yield obj, ", ".join(empty)


# key -> (function, applicable model labels, description)
RULE_LIBRARY = {
    "device_no_primary_ip": (_no_primary_ip, {"dcim.device", "virtualization.virtualmachine"},
                             "Object has no primary IPv4 or IPv6 address"),
    "rack_without_position": (_rack_without_position, {"dcim.device"}, "Device in a rack with no U position"),
    "orphaned_ip": (_orphaned_ip, {"ipam.ipaddress"}, "IP address not assigned to an interface"),
    "prefix_utilisation": (_prefix_utilisation, {"ipam.prefix"}, "Prefix utilisation at or above a threshold"),
    "name_regex": (_name_regex, None, "Name does not match a regular expression"),
    "required_custom_fields": (_required_custom_fields, None, "Required custom fields are empty"),
}


def _filterset_class(model):
    meta = model._meta
    path = f"{meta.app_label}.filtersets.{model.__name__}FilterSet"
    try:
        return import_string(path)
    except ImportError:
        return None


def validate_rule(rule):
    model = rule.object_type.model_class() if rule.object_type_id else None
    if model is None:
        return
    label = f"{model._meta.app_label}.{model._meta.model_name}"
    if rule.condition_type == ComplianceConditionChoices.LIBRARY and rule.rule in RULE_LIBRARY:
        applicable = RULE_LIBRARY[rule.rule][1]
        if applicable and label not in applicable:
            raise ValidationError({"rule": f"Rule '{rule.rule}' does not apply to {label}."})
        if rule.rule == "name_regex":
            try:
                re.compile((rule.parameters or {}).get("regex", ""))
            except re.error as exc:
                raise ValidationError({"parameters": f"Invalid regex: {exc}"})
    if rule.filter:
        filterset = _filterset_class(model)
        if filterset is None:
            raise ValidationError({"filter": f"{label} has no filter set."})
        fs = filterset(rule.filter, model.objects.none())
        if not fs.is_valid():
            raise ValidationError({"filter": f"Invalid filter: {fs.errors.as_text()}"})


def evaluate_all(rule_ids=None, logger=None):
    """Evaluate enabled rules, record violations and resolve deviations whose violation has gone."""
    from .. import events as drift_events
    from ..choices import DeviationStatusChoices as S
    from ..models import ComplianceRule, Deviation
    from . import lifecycle

    rules = ComplianceRule.objects.filter(enabled=True).select_related("object_type")
    if rule_ids:
        rules = rules.filter(pk__in=rule_ids)
    total = lifecycle.LifecycleResult()
    with drift_events.collecting():
        for rule in rules:
            if rule.object_type.model_class() is None:
                continue
            detections = list(evaluate_rule(rule))
            result, produced = lifecycle.record_all(detections)
            for deviation in Deviation.objects.filter(compliance_rule=rule, status__in=S.ACTIVE).exclude(
                    fingerprint__in=produced):
                lifecycle.resolve(deviation, result, note=f"Rule '{rule}' no longer matches.")
            total.merge(result)
            if logger:
                logger.info("%s: %d violation(s)", rule, len(detections))
        if not rule_ids:
            for deviation in Deviation.objects.filter(compliance_rule__enabled=False, status__in=S.ACTIVE):
                lifecycle.resolve(deviation, total, note="Compliance rule disabled.")
    return total


def _builtin_wording(rule):
    """The built-in rule's short wording, while its message template is still the one it shipped with."""
    from .catalogue import BUILTIN_COMPLIANCE_RULES

    for spec in BUILTIN_COMPLIANCE_RULES:
        if spec["rule"] == rule.rule and spec.get("short") and rule.message_template == spec.get("message"):
            return spec
    return None


def evaluate_rule(rule):
    """Yield detections for one rule."""
    model = rule.object_type.model_class()
    qs = model.objects.all()
    if rule.filter:
        filterset = _filterset_class(model)
        qs = filterset(rule.filter, qs).qs if filterset else qs.none()
    if rule.condition_type == ComplianceConditionChoices.FILTER:
        violations = ((obj, "") for obj in qs)
    else:
        violations = RULE_LIBRARY[rule.rule][0](qs, rule.parameters or {})
    template = rule.message_template or "{object} violates {rule}."
    short = _builtin_wording(rule)
    for obj, detail in violations:
        try:
            message = template.format(object=obj, detail=detail, rule=rule.name)
        except (KeyError, IndexError, ValueError):
            message = f"{obj} violates {rule.name}."
        parts = msg.parts(message)
        if short is not None:
            values = {"detail": detail, **(rule.parameters or {})}
            try:
                parts = msg.parts(short["short"].format(**values), emphasis=short.get("emphasis", "").format(**values))
            except (KeyError, IndexError, ValueError):
                pass
        yield Detection(
            kind=DeviationKindChoices.COMPLIANCE, object_type=f"{obj._meta.app_label}.{obj._meta.model_name}",
            key_str=nb_key(obj), field=f"rule:{rule.pk}", name=str(obj), compliance_rule=rule,
            severity=rule.severity, netbox_object=obj, message=message[:500], parts=parts,
            field_diffs={"rule": {"label": rule.name, "observed": detail or "violation", "documented": None}},
            context=context_for(obj),
        )
