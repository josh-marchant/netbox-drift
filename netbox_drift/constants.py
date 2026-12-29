from django.conf import settings

APP_LABEL = "netbox_drift"
COLLECT_QUEUE = "netbox_drift.collect"
SCHEMA_VERSION = "1.0"
SUPPORTED_SCHEMA_VERSIONS = ("1.0",)
TOKEN_PREFIX = "drift_"

# Custom field created on NetBox objects to record an explicit identity link (only ever written by an approved apply).
IDENTITY_CUSTOM_FIELD = "drift_external_id"  # legacy: identities now live in ObjectIdentity (migration 0014)
# Module types: the parts a source reports as that type (engine/hardware.py), remembered when someone confirms it.
IDENTITY_MODELS = ("dcim.device", "virtualization.virtualmachine", "virtualization.cluster", "dcim.moduletype")

# Default fields the plugin never proposes overwriting from network data.
DEFAULT_NETBOX_OWNED_FIELDS = {
    "*": ["description", "comments", "tenant", "role", "tags", "contacts", "custom_fields"],
}

# Statuses that may still be proposed for a NetBox-owned status field.
STATUS_PROPOSAL_EXCEPTIONS = ("missing_offline", "vm_power_state")

# Map observation types to the NetBox model they describe.
OBSERVATION_MODELS = {
    "device": "dcim.device",
    "module": "dcim.module",
    "inventory_item": "dcim.inventoryitem",
    "interface": "dcim.interface",
    "ip_address": "ipam.ipaddress",
    "mac_address": "dcim.macaddress",
    "vlan": "ipam.vlan",
    "prefix": "ipam.prefix",
    "wireless_lan": "wireless.wirelesslan",
    "neighbor": "dcim.cable",
    "arp_entry": "ipam.ipaddress",
    "dns_record": "ipam.ipaddress",
    "scan_host": "ipam.ipaddress",
    "cluster": "virtualization.cluster",
    "virtual_machine": "virtualization.virtualmachine",
    "vm_interface": "virtualization.vminterface",
    "virtual_disk": "virtualization.virtualdisk",
    "service": "ipam.service",
    "config": "dcim.device",
}


# Behaviour settings that can be changed in the UI (Drift → Drift settings). A value saved there wins; an empty one
# falls back to PLUGINS_CONFIG in configuration.py, then the built-in default. Secrets, encryption keys, vault
# endpoints and ingestion security stay in configuration.py only.
UI_SETTINGS = (
    "missing_grace_snapshots", "missing_excluded_statuses", "hostname_regex", "flap_threshold", "flap_window_hours",
    "retention_days", "deviation_retention_days", "bulk_apply_limit", "background_apply_threshold", "immediate_throttle_minutes",
    "immediate_item_cap", "public_url", "driver_map", "ssh_log_enabled", "ssh_log_retention_days",
    "cable_copper_type", "cable_multimode_type", "cable_singlemode_type",
    "ignored_vm_name_patterns", "report_lower_speed", "new_object_quiet_hours", "source_stale_days",
)
# Time limit of jobs that read or process a whole vCenter or snapshot (RQ's default is 5 minutes).
LONG_JOB_SECONDS = 30 * 60
# Ingestion limits (ingest_max_bytes and the rest) are set in configuration.py only. ingest_max_bytes is enforced while
# the body is read, so Django's DATA_UPLOAD_MAX_MEMORY_SIZE doesn't apply to ingestion; a reverse proxy's limit does.
# A background job still unfinished this long after its time limit is taken as lost: its worker stopped.
JOB_LOST_MARGIN_MINUTES = 10
# A chunked upload that has received nothing for this long is aborted.
OPEN_SNAPSHOT_HOURS = 24
# A queued snapshot whose job was lost is queued again, unless it is older than this: then it is marked failed.
QUEUED_SNAPSHOT_HOURS = 24
# Longest command response kept in the SSH session log; longer output is cut and marked truncated.
SSH_LOG_OUTPUT_LIMIT = 1024 * 1024
_SETTINGS_TTL = 30  # seconds; other worker processes pick up a saved change within this time
_settings_cache = {"at": 0.0, "values": None}


def clear_settings_cache():
    _settings_cache["at"], _settings_cache["values"] = 0.0, None


def _ui_values():
    import time

    now = time.monotonic()
    if _settings_cache["values"] is not None and now - _settings_cache["at"] < _SETTINGS_TTL:
        return _settings_cache["values"]
    values = {}
    try:
        from .models import DriftSettings

        row = DriftSettings.objects.order_by("pk").values(*UI_SETTINGS).first() or {}
        for name, value in row.items():
            if value is None or value == "":
                continue
            if name == "driver_map":  # stored as an ordered list of rows
                value = {r["pattern"]: r["driver"] for r in value if r.get("pattern") and r.get("driver")}
            values[name] = value
    except Exception:  # database not ready (migrations, app start-up): configuration only
        return {}
    _settings_cache["at"], _settings_cache["values"] = now, values
    return values


def configured_setting(name):
    """The value from configuration.py, or the built-in default (ignoring anything saved in the UI)."""
    config = settings.PLUGINS_CONFIG.get(APP_LABEL, {})
    if name in config:
        return config[name]
    from . import DriftConfig

    return DriftConfig.default_settings.get(name)


def plugin_setting(name):
    if name in UI_SETTINGS:
        values = _ui_values()
        if name in values:
            return values[name]
    return configured_setting(name)


def source_stale_after():
    """
    How long what a data source last reported still counts against other sources (source_stale_days): for the higher
    priority to win, a primary source of truth to keep its fallback out, a deviation to stay open for it.
    """
    import datetime

    return datetime.timedelta(days=max(1, int(plugin_setting("source_stale_days") or 7)))
