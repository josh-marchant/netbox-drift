"""What Drift's sources found that isn't in NetBox: the Discovered page (views/discovered.py)."""

DISCOVERED_CHECKS = {
    "device-undocumented": "devices",
    "vm-undocumented": "vms",
    "cluster-undocumented": "clusters",
    "scan-undocumented": "hosts",
}
DISCOVERED_SHOWN = 100


def discovered(user):
    """
    Open "undocumented" deviations of devices, VMs, clusters and answering hosts. A read-only view: nothing is
    stored. A device reported by a source that logs in to NetBox devices (network devices, iDRAC) is a device Drift
    logged in to but couldn't match: its own section, as it most likely needs its serial or name corrected, not a new
    device.
    """
    from ..choices import DataSourceTypeChoices
    from ..choices import DeviationStatusChoices as S
    from ..models import Deviation

    qs = (Deviation.objects.restrict(user, "view")
          .filter(status__in=S.OUTSTANDING, check_definition__slug__in=list(DISCOVERED_CHECKS))
          .select_related("check_definition", "site").prefetch_related("data_sources").order_by("-last_seen"))
    sections = {key: {"rows": [], "count": 0} for key in ("devices", "logged_in", "vms", "clusters", "hosts")}
    for deviation in qs:
        key = DISCOVERED_CHECKS[deviation.check_definition.slug]
        sources = list(deviation.data_sources.all())
        if key == "devices" and sources and all(s.type in DataSourceTypeChoices.TARGETED for s in sources):
            key = "logged_in"
        section = sections[key]
        section["count"] += 1
        if len(section["rows"]) < DISCOVERED_SHOWN:
            lines = (deviation.message_parts or {}).get("lines") or []
            section["rows"].append({"deviation": deviation, "sources": sources,
                                    "lines": [ln for ln in lines if ln.get("label") and ln.get("value")]})
    return sections
