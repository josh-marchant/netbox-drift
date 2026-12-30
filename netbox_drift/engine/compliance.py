"""
Compliance rules evaluated against NetBox alone. Conditions are either a filter set (matching objects violate the
rule) or a function from this vetted library; user-supplied Python is never executed.
"""
import logging
import re

from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils.module_loading import import_string
from rq.timeouts import JobTimeoutException

from ..choices import ComplianceConditionChoices, DeviationKindChoices
from . import messages as msg
from .checks import Detection, InvalidFilter, context_for, nb_key, strict_filter

log = logging.getLogger("netbox_drift.engine")


def _no_primary_ip(qs, params):
    # Only objects that have an interface to hold an address: patch panels and fibre trays (front/rear ports only)
    # can never have a primary IP.
    for obj in qs.filter(primary_ip4__isnull=True, primary_ip6__isnull=True, interfaces__isnull=False).distinct():
        yield obj, ""


def _rack_without_position(qs, params):
    for obj in qs.filter(rack__isnull=False, position__isnull=True, parent_bay__isnull=True,
                         device_type__u_height__gt=0):
        yield obj, ""


def _no_contact(qs, params):
    # Contacts on the object itself: NetBox doesn't pass a site's or tenant's contacts on to its devices.
    for obj in qs.filter(contacts__isnull=True):
        yield obj, ""


def _orphaned_ip(qs, params):
    for obj in qs.filter(assigned_object_id__isnull=True, nat_inside__isnull=True):
        yield obj, ""


def _duplicate_ip(qs, params):
    """
    The same host address held more than once in one VRF (or in none), whatever the masks. One result per address, on
    the copy that looks spare. Roles that share an address (VIP, VRRP, anycast...) are left out, as NetBox does.
    """
    from django.contrib.contenttypes.prefetch import GenericPrefetch
    from django.db.models import Count, TextField
    from django.db.models.functions import Cast

    from dcim.models import Device, Interface
    from ipam.constants import IPADDRESS_ROLES_NONUNIQUE
    from ipam.lookups import Host
    from ipam.models import IPAddress
    from virtualization.models import VirtualMachine, VMInterface

    # By primary key: the rule's filter may join other tables, which would count an address more than once.
    addresses = IPAddress.objects.filter(pk__in=qs.order_by().values("pk")).annotate(
        host_text=Cast(Host("address"), TextField()))
    repeated = {(row["vrf"], row["host_text"]) for row in addresses.order_by().values("vrf", "host_text")
                .annotate(copies=Count("pk")).filter(copies__gt=1)}
    if not repeated:
        return
    groups = {}
    owners = [model.objects.select_related(*(f"{root}{path}" for path in ("", "__site", "__tenant", "__role")))
              for model, root in ((Interface, "device"), (VMInterface, "virtual_machine"))]
    for ip in addresses.filter(host_text__in={host for _, host in repeated}).select_related("vrf").prefetch_related(
            GenericPrefetch("assigned_object", owners)):
        if (ip.vrf_id, ip.host_text) in repeated:
            groups.setdefault((ip.vrf_id, ip.host_text), []).append(ip)
    groups = [ips for ips in groups.values() if any(ip.role not in IPADDRESS_ROLES_NONUNIQUE for ip in ips)]

    ids = [ip.pk for ips in groups for ip in ips]
    used = {}
    for model, field, label in ((Device, "primary_ip4", "primary IP"), (Device, "primary_ip6", "primary IP"),
                                (Device, "oob_ip", "out-of-band IP"), (VirtualMachine, "primary_ip4", "primary IP"),
                                (VirtualMachine, "primary_ip6", "primary IP")):
        used.update(dict.fromkeys(model.objects.filter(**{f"{field}__in": ids}).values_list(field, flat=True), label))

    def describe(ip):
        owner = ip.assigned_object
        root = getattr(owner, "device", None) or getattr(owner, "virtual_machine", None)
        where = " ".join(str(x) for x in (root, owner) if x is not None) or "not assigned"
        return f"{ip} ({where}{', ' + used[ip.pk] if ip.pk in used else ''})"

    for ips in groups:
        spare = min(ips, key=lambda ip: (ip.pk in used, ip.assigned_object is not None, -ip.pk))
        yield spare, ", ".join(describe(ip) for ip in sorted(ips, key=lambda ip: (ip.address.prefixlen, ip.pk)))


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
    "no_contact": (_no_contact, {"dcim.device", "virtualization.virtualmachine"}, "Object has no contact assigned"),
    "orphaned_ip": (_orphaned_ip, {"ipam.ipaddress"}, "IP address not assigned to an interface"),
    "duplicate_ip": (_duplicate_ip, {"ipam.ipaddress"}, "IP address recorded more than once in the same VRF"),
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


# The words replaced in a rule's message, and nothing else: a template never reaches into the object.
PLACEHOLDERS = ("object", "detail", "rule")
_PLACEHOLDER = re.compile(r"\{(" + "|".join(PLACEHOLDERS) + r")\}")


def render_message(template, **values):
    """Replace {object}, {detail} and {rule} in one pass (a value's own braces stay). Anything else is left as is."""
    return _PLACEHOLDER.sub(lambda m: str(values.get(m.group(1), "")), template)


def _is_public(model):
    from core.models import ObjectType

    return ObjectType.objects.public().filter(app_label=model._meta.app_label, model=model._meta.model_name).exists()


def validate_rule(rule):
    unknown = re.findall(r"\{[^{}]*\}", _PLACEHOLDER.sub("", rule.message_template or ""))
    if unknown:
        allowed = ", ".join(f"{{{name}}}" for name in PLACEHOLDERS)
        raise ValidationError({"message_template": f"Unknown placeholder {unknown[0]}: only {allowed} are replaced."})
    model = rule.object_type.model_class() if rule.object_type_id else None
    if model is None:
        return
    if not _is_public(model):
        raise ValidationError({"object_type": "Rules can't look at this object type."})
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
        try:
            strict_filter(filterset, rule.filter, model.objects.none())
        except InvalidFilter as exc:
            raise ValidationError({"filter": f"Invalid filter: {exc}"})


def evaluate_all(rule_ids=None, logger=None):
    """
    Evaluate enabled rules, record violations and resolve deviations whose violation has gone. A rule that can't be
    evaluated is logged and skipped: its deviations stay open and the other rules still run.
    """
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
            try:
                with transaction.atomic():  # a failed query doesn't take the other rules with it
                    detections = list(evaluate_rule(rule))
            except InvalidFilter as exc:
                (logger or log).warning("%s: not evaluated, its filter is invalid (%s). Its open deviations are kept.",
                                        rule, exc)
                continue
            except JobTimeoutException:
                raise
            except Exception as exc:
                log.exception("Compliance rule %s failed", rule)
                if logger:
                    logger.warning("%s: not evaluated (%s). Its open deviations are kept.", rule, type(exc).__name__)
                continue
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
        qs = strict_filter(filterset, rule.filter, qs) if filterset else qs.none()
    if rule.condition_type == ComplianceConditionChoices.FILTER:
        violations = ((obj, "") for obj in qs)
    else:
        violations = RULE_LIBRARY[rule.rule][0](qs, rule.parameters or {})
    template = rule.message_template or "{object} violates {rule}."
    short = _builtin_wording(rule)
    for obj, detail in violations:
        message = render_message(template, object=obj, detail=detail, rule=rule.name)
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
