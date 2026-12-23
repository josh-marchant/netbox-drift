"""
The Deviations page's grouped views. Hundreds of deviations are usually a handful of kinds of problem ("Untagged VLAN
differs" on 100 ports): the Issues view lists those, the Devices view lists devices/VMs, each with actions that work
on the whole group through the list's filters.
"""
from django.db.models import Case, Count, IntegerField, Max, Min, Q, Value, When

from ..choices import DeviationKindChoices, DeviationStatusChoices as S, SeverityChoices

# Matches Deviation.can_apply, as a query.
FIXABLE = (Q(proposed_change__isnull=False) & Q(informational=False) & ~Q(kind=DeviationKindChoices.CONFIG)
           & Q(status__in=(S.OPEN, S.ACKNOWLEDGED, S.STALE)))

SEVERITY_RANK = Case(*[When(severity=value, then=Value(rank)) for value, rank in SeverityChoices.RANK.items()],
                     default=Value(0), output_field=IntegerField())
RANK_SEVERITY = {rank: value for value, rank in SeverityChoices.RANK.items()}

MAX_DEVICE_ROWS = 500


def _severity(rank):
    value = RANK_SEVERITY.get(rank, SeverityChoices.INFO)
    label = {v: text for v, text, *_ in SeverityChoices.CHOICES}.get(value, value)
    return {"value": value, "label": label, "color": SeverityChoices.colors.get(value)}


# Whose field it is, for one-field issue lines ('An interface's description differs from NetBox.').
OBJECT_OWNER = {
    "device": "A device's", "interface": "An interface's", "module": "A module's", "inventory_item": "A part's",
    "vlan": "A VLAN's", "ip_address": "An IP address's", "virtual_machine": "A VM's",
    "vm_interface": "A VM adapter's", "virtual_disk": "A VM disk's",
}


def _issue_description(sample):
    """One line on what the issue is: the field for one field of a multi-field check, else the check or rule."""
    check, rule = sample.check_definition, sample.compliance_rule
    if check is not None and sample.field and len(check.fields or []) > 1:
        owner = OBJECT_OWNER.get(check.object_type)
        label = sample.field_label
        if owner and label:
            label = label if label[:2].isupper() else label[:1].lower() + label[1:]
            return f"{owner} {label} differs from NetBox."
    if rule is not None:
        if rule.description:
            return rule.description
        from ..engine.compliance import RULE_LIBRARY

        entry = RULE_LIBRARY.get(rule.rule)  # (function, models, description)
        return f"{entry[2]}." if entry else ""
    return getattr(check, "description", "") or ""


ACKNOWLEDGED = Count("pk", filter=Q(status=S.ACKNOWLEDGED))
MAX_ASSIGNEES = 3


def _assignees(queryset, keys):
    """Who the deviations in each group are assigned to: {group key tuple: {"names": [...], "more": n}}."""
    found = {}
    for row in (queryset.order_by().filter(assigned_to__isnull=False)
                .values(*keys, "assigned_to__username").distinct()):
        found.setdefault(tuple(row[k] for k in keys), []).append(row["assigned_to__username"])
    return {key: {"names": sorted(names)[:MAX_ASSIGNEES], "more": max(len(names) - MAX_ASSIGNEES, 0)}
            for key, names in found.items()}


def issue_filters(row):
    """List filters selecting exactly one issue group."""
    filters = {}
    if row["compliance_rule"]:
        filters["compliance_rule_id"] = row["compliance_rule"]
    elif row["check_definition"]:
        filters["check_id"] = row["check_definition"]
    if row["field"]:
        filters["field"] = row["field"]
    else:
        filters["field__empty"] = "true"
    return filters


def issue_groups(queryset):
    """One row per (check or compliance rule, field), most severe and largest first."""
    from ..models import Deviation

    keys = ("check_definition", "compliance_rule", "field")
    rows = list(queryset.order_by().values(*keys).annotate(
        count=Count("pk"), devices=Count("device", distinct=True), vms=Count("virtual_machine", distinct=True),
        sites=Count("site", distinct=True), fixable=Count("pk", filter=FIXABLE), rank=Max(SEVERITY_RANK),
        first_seen=Min("first_seen"), sample=Max("pk"), acknowledged=ACKNOWLEDGED,
    ))
    assignees = _assignees(queryset, keys)
    samples = Deviation.objects.select_related("check_definition", "compliance_rule").in_bulk(
        [row["sample"] for row in rows])
    groups = []
    for row in rows:
        sample = samples.get(row["sample"])
        if sample is None:
            continue
        source = sample.check_definition or sample.compliance_rule
        groups.append({
            "name": sample.issue_name,
            "description": _issue_description(sample),
            "check": sample.check_definition, "rule": sample.compliance_rule,
            "kind": sample.kind, "kind_label": sample.get_kind_display(), "kind_color": sample.get_kind_color(),
            "sample": sample, "count": row["count"], "places": row["devices"] + row["vms"], "sites": row["sites"],
            "fixable": row["fixable"], "first_seen": row["first_seen"], "rank": row["rank"] or 0,
            "severity": _severity(row["rank"] or 0), "filters": issue_filters(row),
            "acknowledged": row["acknowledged"], "assignees": assignees.get(tuple(row[k] for k in keys)),
        })
    groups.sort(key=lambda g: (-g["rank"], -g["count"], g["name"]))
    return groups


def device_groups(queryset):
    """One row per device/VM (plus one for deviations on neither), with the issues found there."""
    from dcim.models import Device
    from virtualization.models import VirtualMachine

    from ..models import Deviation

    rows = list(queryset.order_by().values("device", "virtual_machine").annotate(
        count=Count("pk"), fixable=Count("pk", filter=FIXABLE), rank=Max(SEVERITY_RANK), acknowledged=ACKNOWLEDGED,
    ).order_by("-rank", "-count")[:MAX_DEVICE_ROWS])
    assignees = _assignees(queryset, ("device", "virtual_machine"))
    devices = Device.objects.select_related("site").in_bulk([r["device"] for r in rows if r["device"]])
    vms = VirtualMachine.objects.select_related("site", "cluster").in_bulk(
        [r["virtual_machine"] for r in rows if r["virtual_machine"]])
    # Kinds of problem per device/VM, counted like the Issues view (check or rule, and field), with the top names.
    top, kinds = {}, {}
    issue_rows = (queryset.order_by()
                  .values("device", "virtual_machine", "check_definition", "compliance_rule", "field")
                  .annotate(n=Count("pk"), sample=Max("pk")).order_by("-n"))
    samples = Deviation.objects.select_related("check_definition", "compliance_rule").in_bulk(
        [r["sample"] for r in issue_rows])
    for r in issue_rows:
        key = (r["device"], r["virtual_machine"])
        kinds[key] = kinds.get(key, 0) + 1
        names = top.setdefault(key, [])
        sample = samples.get(r["sample"])
        if sample is not None and len(names) < 3:
            names.append(f"{sample.issue_name} ({r['n']})")
    groups = []
    for row in rows:
        obj = devices.get(row["device"]) if row["device"] else vms.get(row["virtual_machine"])
        if row["device"]:
            filters = {"device_id": row["device"]}
        elif row["virtual_machine"]:
            filters = {"virtual_machine_id": row["virtual_machine"]}
        else:
            filters = {"no_parent": "true"}
        groups.append({
            "object": obj, "site": getattr(obj, "site", None), "is_vm": bool(row["virtual_machine"]),
            "count": row["count"], "fixable": row["fixable"],
            "issues": kinds.get((row["device"], row["virtual_machine"]), 0),
            "severity": _severity(row["rank"] or 0), "top": top.get((row["device"], row["virtual_machine"]), []),
            "filters": filters,
            "acknowledged": row["acknowledged"],
            "assignees": assignees.get((row["device"], row["virtual_machine"])),
        })
    return groups, len(rows) >= MAX_DEVICE_ROWS


def summary(queryset):
    """Counts for the page header."""
    totals = queryset.order_by().aggregate(
        count=Count("pk"), fixable=Count("pk", filter=FIXABLE),
        devices=Count("device", distinct=True), vms=Count("virtual_machine", distinct=True))
    totals["places"] = totals["devices"] + totals["vms"]
    return totals
