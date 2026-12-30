"""What Drift's sources found that isn't in NetBox: the Discovered page (views/discovered.py)."""
import datetime
from collections import Counter
from dataclasses import dataclass

from django.db.models import Exists, OuterRef, Q

from ..choices import DataSourceTypeChoices as T
from ..choices import DeviationKindChoices
from ..choices import DeviationStatusChoices as S

UNSCHEDULED_QUIET = datetime.timedelta(days=7)  # a source without a schedule: "not reported lately" after this long


@dataclass(frozen=True)
class Tab:
    key: str
    label: str
    check: str  # slug of the check that raises its deviations
    help: str
    empty: str
    source_types: tuple  # the data sources that fill it
    always: bool = True  # shown even when it has no rows


TABS = {tab.key: tab for tab in (
    Tab("devices", "Devices", "device-undocumented",
        "Reported by a source but not in NetBox. Add to NetBox creates the device and everything found on it, in one "
        "review.",
        "No devices waiting. Meraki and vCenter sources list the devices they find here.",
        (T.MERAKI, T.VCENTER)),
    Tab("vms", "Virtual machines", "vm-undocumented",
        "Reported by vCenter or Azure but not in NetBox. Add to NetBox creates the VM and everything found on it, in "
        "one review.",
        "No virtual machines waiting. vCenter and Azure sources list the VMs they find here.",
        T.VIRTUALISATION),
    Tab("clusters", "Clusters", "cluster-undocumented",
        "Create these first: a cluster's VMs are listed once the cluster is in NetBox. For Azure, each "
        "region is a cluster.",
        "No clusters waiting.", T.VIRTUALISATION, always=False),
    Tab("hosts", "Answering hosts", "scan-undocumented",
        "Addresses that answered a network sweep but aren't in NetBox. Add IP address records just the address. Add "
        "by address logs in to a switch, firewall or Dell server and creates the device.",
        "No answering hosts waiting. IP address sources with the network sweep turned on list them here.",
        (T.ADDRESSES,)),
    Tab("mismatched", "Mismatched", "device-undocumented",
        "Drift logged in to a NetBox device but couldn't match what it reported, often because of a wrong serial or "
        "name in NetBox. Correct that device rather than adding a new one.",
        "No mismatched devices.", T.TARGETED, always=False),
)}


def discovered_queryset(queryset, key):
    """
    One tab's deviations, whatever their status. A device reported only by sources that log in to NetBox devices
    (network devices, iDRAC) is one Drift logged in to but couldn't match: Mismatched, not a new device.
    """
    from ..models import Deviation

    tab = TABS.get(key)
    if tab is None:
        return queryset.none()
    queryset = queryset.filter(check_definition__slug=tab.check)
    if tab.check != "device-undocumented":
        return queryset
    links = Deviation.data_sources.through.objects.filter(deviation=OuterRef("pk"))
    mismatched = Exists(links) & ~Exists(links.exclude(datasource__type__in=T.TARGETED))
    return queryset.filter(mismatched if key == "mismatched" else ~mismatched)


def open_fixes(queryset):
    """The deviations whose fix can be applied together with a related one."""
    return (queryset.filter(status__in=S.OUTSTANDING, proposed_change__isnull=False, informational=False)
            .exclude(kind=DeviationKindChoices.CONFIG))


def fix_breakdown(pks, queryset):
    """
    What one review of each deviation carries besides its own fix, as {pk: Counter({(action, model): n})}. Counts the
    fixes with_related_fixes (views/deviations.py) adds, but walks all the deviations together: one query per level
    of dependency, however many rows the page has.
    """
    pks = set(pks)
    fixes = open_fixes(queryset)
    columns = ("pk", "depends_on", "proposed_change__action", "proposed_change__model")
    links = {pk: set() for pk in pks}  # deviation -> the ones it builds on or that build on it
    kinds = {}  # open fixes only: what a walk may pass through

    def link(pk, parent):
        if parent is not None:
            links.setdefault(pk, set()).add(parent)
            links.setdefault(parent, set()).add(pk)

    for pk, parent in queryset.filter(pk__in=pks).values_list("pk", "depends_on"):
        link(pk, parent)
    for pk, _, action, model in fixes.filter(pk__in=pks).values_list(*columns):
        kinds[pk] = (action, model)
    seen, frontier = set(pks), set(pks)
    while frontier:
        found = set()
        for pk, parent, action, model in (fixes.filter(Q(depends_on__in=frontier) | Q(dependents__in=frontier))
                                          .exclude(pk__in=seen).values_list(*columns).distinct()):
            kinds[pk] = (action, model)
            link(pk, parent)
            found.add(pk)
        seen |= found
        frontier = found

    result = {}
    for root in pks:
        reached, stack = {root}, [root]
        while stack:
            for pk in links.get(stack.pop(), ()):
                if pk in kinds and pk not in reached:
                    reached.add(pk)
                    stack.append(pk)
        result[root] = Counter(kinds[pk] for pk in reached - {root})
    return result


def breakdown_text(counts):
    """'8 interfaces, 4 IP addresses, 2 cables, 1 other change' from a fix_breakdown Counter."""
    from django.apps import apps

    named, other = Counter(), 0
    for (action, model), n in counts.items():
        if action == "connect":
            named["dcim.cable"] += n
        elif action == "create" and model:
            named[model] += n
        else:
            other += n
    parts = []
    for label, n in named.most_common():
        try:
            meta = apps.get_model(label)._meta
        except (LookupError, ValueError):
            other += n
            continue
        parts.append(f"{n} {meta.verbose_name if n == 1 else meta.verbose_name_plural}")
    if other:
        parts.append(f"{other} other change{'s' if other != 1 else ''}")
    return ", ".join(parts)


def not_reported(last_seen, sources, now):
    """
    "Source removed" when no data source is left, "Not reported lately" when every one of them should have reported it
    again by now, else "". Goes by the row's own last_seen: a source's last_success also moves when Drift collects one
    other object.
    """
    from .schedule import overdue_after, schedule_period

    if not sources:
        return "Source removed"
    for source in sources:
        period = schedule_period(source, now)
        if now - last_seen <= (overdue_after(period) if period else UNSCHEDULED_QUIET):
            return ""
    return "Not reported lately"
