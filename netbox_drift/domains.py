"""
Data areas: the kinds of data a source can be the source of truth for.

Each collector declares which areas its observations belong to (Collector.DATA_AREAS). Drift settings → Sources of
truth picks a primary (and optional fallback) data source per area; see engine/ownership.py. An area with no choice
behaves as before: every source is evaluated and field disagreements go to the higher priority.

Adding a collector later (e.g. iDRAC for physical servers) needs only its class, a DataSourceTypeChoices entry,
register_collector() and its DATA_AREAS; it then appears as a choice for the areas it provides.
"""
from .choices import DataSourceTypeChoices

AREAS = [
    # key, label, help
    ("network_hardware", "Network device hardware", "Serial, model, OS version, modules and inventory of switches, "
                                                    "routers and other network devices."),
    ("network_ports", "Network device ports", "Interfaces, MAC addresses and VLANs of network devices."),
    ("network_cabling", "Network device cabling", "LLDP/CDP neighbours seen by network devices."),
    ("server_hardware", "Server hardware", "Serial, model, vendor and OS/firmware version of physical servers "
                                           "(e.g. ESXi hosts)."),
    ("server_ports", "Server network ports", "Physical network adapters of servers and their MAC addresses."),
    ("server_cabling", "Server cabling", "LLDP/CDP neighbours seen by servers' network adapters."),
    ("virtual_machines", "Virtual machines", "VMs, their interfaces, disks and guest IP addresses."),
    ("clusters", "Clusters", "Virtualisation clusters."),
    ("dns_names", "DNS names", "The DNS names of IP addresses, read from DNS servers."),
    ("wireless", "Wireless LANs", "SSIDs at each site and their VLAN and security settings."),
]
AREA_LABELS = {key: label for key, label, _ in AREAS}
AREA_HELP = {key: text for key, _, text in AREAS}
AREA_CHOICES = [(key, label) for key, label, _ in AREAS]

# External (ingestion API) sources: the area by observation type, unless the observation names
# another one its type can belong to in "area".
EXTERNAL_DEFAULTS = {
    "device": "network_hardware", "module": "network_hardware", "inventory_item": "network_hardware",
    "interface": "network_ports", "mac_address": "network_ports", "vlan": "network_ports",
    "neighbor": "network_cabling", "cluster": "clusters", "virtual_machine": "virtual_machines",
    "vm_interface": "virtual_machines", "virtual_disk": "virtual_machines", "wireless_lan": "wireless",
}


def _collector(source_type):
    from .collectors import collector_class
    from .collectors.base import CollectorError

    try:
        return collector_class(source_type)
    except CollectorError:
        return None


def areas_for_type(obs_type):
    """Areas an observation of this type can belong to: its default, and those built-in collectors place it in."""
    areas = {EXTERNAL_DEFAULTS.get(obs_type)}
    for source_type in DataSourceTypeChoices.BUILT_IN:
        collector = _collector(source_type)
        if collector is not None:
            areas.add(collector.DATA_AREAS.get(obs_type))
    return areas - {None}


def rejected_area(source, obs_type, data):
    """The area an external observation names that its type can't belong to (ignored: see area_for), or None."""
    if source is None or source.type in DataSourceTypeChoices.BUILT_IN:
        return None
    explicit = (data or {}).get("area")
    if explicit in (None, "", EXTERNAL_DEFAULTS.get(obs_type)):
        return None
    return None if isinstance(explicit, str) and explicit in areas_for_type(obs_type) else str(explicit)[:50]


def area_for(source, obs_type, data=None):
    """The area an observation (type + data) from this source belongs to, or None (always evaluated)."""
    if source is None or not obs_type:
        return None
    if source.type not in DataSourceTypeChoices.BUILT_IN:
        if rejected_area(source, obs_type, data) is None and (data or {}).get("area"):
            return data["area"]
        return EXTERNAL_DEFAULTS.get(obs_type)
    collector = _collector(source.type)
    return collector.area_for(obs_type, data) if collector else None


def source_types_for(area):
    """Data source types that can provide an area: built-in collectors that declare it, plus external sources."""
    types = [DataSourceTypeChoices.EXTERNAL]
    for source_type in DataSourceTypeChoices.BUILT_IN:
        collector = _collector(source_type)
        if collector is not None and area in set(collector.DATA_AREAS.values()):
            types.append(source_type)
    return types
