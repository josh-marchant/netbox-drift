"""The published observation JSON Schema (schema_version 1.0) and validation helpers."""
import math
import re

from jsonschema import Draft202012Validator

from ..constants import SCHEMA_VERSION

# Natural key fields per observation type. "any_of" means at least one must be present.
KEY_FIELDS = {
    "device": {"any_of": ["serial", "name", "hostname", "management_ip", "external_id"]},
    "module": {"any_of": ["bay", "serial", "name"]},
    "inventory_item": {"any_of": ["name", "serial"]},
    "interface": {"required": ["name"]},
    "ip_address": {"required": ["address"]},
    "mac_address": {"required": ["mac"]},
    "vlan": {"required": ["vid"]},
    "prefix": {"required": ["prefix"]},
    "wireless_lan": {"required": ["ssid"]},
    "neighbor": {"required": ["local_interface"]},
    "arp_entry": {"required": ["address"]},
    "dns_record": {"required": ["address"]},
    "scan_host": {"required": ["address"]},
    "cluster": {"any_of": ["name", "external_id"]},
    "virtual_machine": {"any_of": ["external_id", "name", "instance_uuid"]},
    "vm_interface": {"required": ["name"]},
    "virtual_disk": {"required": ["name"]},
    "service": {"required": ["protocol", "port"]},
    "config": {"required": ["kind"]},
}

# Known fields inside "data". Unknown fields are kept but reported as warnings.
DATA_FIELDS = {
    "device": ["hostname", "name", "manufacturer", "model", "part_number", "serial", "os_version", "platform",
               "interfaces_complete",
               "management_ip", "status", "site", "role", "mac", "uptime", "reachable", "cluster", "external_id",
               "vendor", "location", "description", "network", "network_id", "firmware", "product_type", "tags",
               "availability"],
    "module": ["bay", "model", "part_id", "serial", "description", "manufacturer", "name",
               # Bay hints, when the source doesn't know NetBox's bay names: the kind of bay (psu, pcie, integrated,
               # raid, boss), its slot number, and "inventory_item" to treat the part as one when there's no such bay.
               "bay_kind", "slot"],
    "inventory_item": ["name", "part_id", "serial", "description", "manufacturer", "parent_name"],
    "interface": ["enabled", "oper_status", "description", "speed_kbps", "mtu", "mac", "mode", "untagged_vlan",
                  "tagged_vlans", "type", "lag", "duplex", "poe", "is_virtual", "present", "media", "alias",
                  "nic", "names", "mgmt_only", "preferred_name"],
    "ip_address": ["status", "mac", "dns_name", "seen_via", "open_ports", "source", "role", "interface", "primary"],
    "mac_address": ["vendor", "interface", "description"],
    "vlan": ["name", "status", "description", "group"],
    "prefix": ["description", "vlan", "status", "site", "gateway", "network"],
    # An SSID as seen at a site: its number, VLAN and security (NetBox auth_type / auth_cipher values).
    "wireless_lan": ["site", "number", "vlan", "auth_type", "auth_cipher", "description", "status"],
    "neighbor": ["protocol", "remote_system", "remote_port", "remote_chassis_id", "remote_mgmt_ip",
                 "remote_description", "remote_platform", "remote_port_description"],
    "arp_entry": ["mac", "interface", "age", "vrf"],
    # PTR names, A/AAAA names pointing at the address, name -> addresses it resolves to, and whether a zone transfer
    # covered it (so every record pointing at it is known).
    "dns_record": ["ptr", "a_names", "forward", "axfr", "netbox_name"],
    # How the host answered (icmp, tcp:443), round trip, open ports and its DNS records (as for dns_record).
    "scan_host": ["via", "rtt_ms", "open_ports", "ptr", "a_names", "forward"],
    "cluster": ["cluster_type", "site", "group", "datacenter", "description", "hosts", "external_id"],
    "virtual_machine": ["name", "external_id", "power_state", "vcpus", "memory_mb", "disk_gb", "guest_os", "host",
                        "cluster", "instance_uuid", "template", "description", "status", "platform", "site",
                        "bios_uuid", "guest_hostname", "primary_ip", "folder", "resource_pool", "srm_placeholder",
                        "excluded_interfaces", "tenant", "role"],
    "vm_interface": ["mac", "bridge", "vlan", "untagged_vlan", "mode", "enabled", "connected", "portgroup",
                     "description", "mtu"],
    "virtual_disk": ["size_gb", "datastore", "description"],
    "service": ["name", "description", "ports"],
    "config": ["format", "sha256", "retrieved_at", "text"],
}
# Any observation may say which data area it belongs to (netbox_drift.domains; Sources of truth).
for _fields in DATA_FIELDS.values():
    _fields.append("area")

OBSERVATION_TYPES = tuple(KEY_FIELDS)


def _key_schema(obs_type):
    spec = KEY_FIELDS[obs_type]
    # Text or a number, never a list or object: those can't identify anything.
    single = {"type": ["string", "number", "boolean", "null"]}
    fields = {*spec.get("required", ()), *spec.get("any_of", ()), "vrf"}
    schema = {"type": "object", "minProperties": 1, "properties": {field: single for field in sorted(fields)}}
    if "required" in spec:
        schema["required"] = spec["required"]
    if "any_of" in spec:
        schema["anyOf"] = [{"required": [field]} for field in spec["any_of"]]
    return schema


PARENT_SCHEMA = {
    "oneOf": [
        {"type": "string", "minLength": 1, "maxLength": 100},
        {
            "type": "object",
            "required": ["type", "key"],
            "properties": {
                "type": {"enum": list(OBSERVATION_TYPES)},
                "key": {"type": "object", "minProperties": 1},
            },
            "additionalProperties": False,
        },
    ]
}

OBSERVATION_SCHEMA = {
    "type": "object",
    "required": ["type", "key"],
    "properties": {
        "type": {"enum": list(OBSERVATION_TYPES)},
        "ref": {"type": "string", "minLength": 1, "maxLength": 100},
        "parent": PARENT_SCHEMA,
        "key": {"type": "object", "minProperties": 1},
        "data": {"type": "object"},
    },
    "additionalProperties": False,
    "allOf": [
        {"if": {"properties": {"type": {"const": t}}}, "then": {"properties": {"key": _key_schema(t)}}}
        for t in OBSERVATION_TYPES
    ],
}

SCOPE_SCHEMA = {
    "type": "object",
    "properties": {
        "sites": {"type": "array", "items": {"type": "string"}},
        "prefixes": {"type": "array", "items": {"type": "string"}},
        "clusters": {"type": "array", "items": {"type": "string"}},
        "devices": {"type": "array", "items": {"type": "string"}},
        "manufacturers": {"type": "array", "items": {"type": "string"}},
        "object_types": {"type": "array", "items": {"enum": list(OBSERVATION_TYPES)}},
        "complete": {"type": "boolean"},
        # VM names/identifiers a source filter left out: their NetBox records are not reported missing.
        "excluded_vms": {"type": "array", "items": {"type": "string"}},
        # Likewise the prefixes and IP addresses a source setting left out.
        "excluded_prefixes": {"type": "array", "items": {"type": "string"}},
        "excluded_ips": {"type": "array", "items": {"type": "string"}},
        # Object types the source couldn't read in full this time: none of them is reported missing.
        "partial_types": {"type": "array", "items": {"enum": list(OBSERVATION_TYPES)}},
        # Only addresses in these networks were collected ("!network" carves a block out).
        "permitted_subnets": {"type": "array", "items": {"type": "string"}},
        # Set by onboarding runs: the one device or VM collected. The snapshot is then never complete.
        "onboarding": {"type": "object", "properties": {"type": {"enum": ["device", "virtual_machine"]},
                                                         "id": {"type": "integer"}}},
    },
    "additionalProperties": True,
}

ENVELOPE_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://github.com/josh-marchant/netbox-drift/schema/observations-1.0.json",
    "title": "netbox-drift observation envelope",
    "description": "One collection run: who collected it, what scope it covers, and typed observations.",
    "type": "object",
    "required": ["schema_version", "collected_at", "scope"],
    "properties": {
        "schema_version": {"const": SCHEMA_VERSION},
        "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 200},
        "collected_at": {"type": "string", "format": "date-time"},
        "scope": SCOPE_SCHEMA,
        "observations": {"type": "array", "items": OBSERVATION_SCHEMA},
        "collector": {"type": "object"},
    },
    "additionalProperties": False,
}

OBSERVATION_BATCH_SCHEMA = {
    "type": "object",
    "required": ["observations"],
    "properties": {"observations": {"type": "array", "items": OBSERVATION_SCHEMA, "minItems": 1}},
    "additionalProperties": False,
}

_envelope_validator = Draft202012Validator(ENVELOPE_SCHEMA, format_checker=Draft202012Validator.FORMAT_CHECKER)
_batch_validator = Draft202012Validator(OBSERVATION_BATCH_SCHEMA)


def _pointer(path):
    return "/" + "/".join(str(p) for p in path) if path else ""


def _errors(validator, document, limit=100):
    errors = []
    for error in sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path)):
        # For oneOf/anyOf/allOf failures, report the most specific sub-error.
        best = max(error.context, key=lambda e: len(e.absolute_path)) if error.context else error
        errors.append({"pointer": _pointer(list(best.absolute_path)), "message": best.message})
        if len(errors) >= limit:
            break
    return errors


MAX_DEPTH = 100  # levels of nesting accepted; real observations use a handful
_UNSTORABLE = re.compile("[\x00\ud800-\udfff]")


def unusable_values(document, limit=100):
    """
    Values Python's JSON parser accepts but the database can't store: NaN and Infinity, text with a NUL character or
    half a surrogate pair, and very deep nesting. As validation errors.
    """
    errors = []
    todo = [(document, ())]  # (value, path as nested pairs): a path is only spelled out for an error

    def pointer(path):
        parts = []
        while path:
            path, part = path
            parts.append(part)
        return _pointer(parts[::-1])

    depths = [0]
    while todo and len(errors) < limit:
        value, path = todo.pop()
        depth = depths.pop()
        if isinstance(value, float) and not math.isfinite(value):
            errors.append({"pointer": pointer(path), "message": "NaN and Infinity are not valid JSON numbers."})
        elif isinstance(value, str) and _UNSTORABLE.search(value):
            errors.append({"pointer": pointer(path),
                           "message": "Contains a character that can't be stored (NUL or an unpaired surrogate)."})
        elif isinstance(value, (dict, list)):
            if depth >= MAX_DEPTH:
                errors.append({"pointer": pointer(path), "message": f"Nested more than {MAX_DEPTH} levels deep."})
                continue
            for key, child in value.items() if isinstance(value, dict) else enumerate(value):
                if isinstance(key, str) and _UNSTORABLE.search(key):
                    errors.append({"pointer": pointer(path), "message": "A field name contains a character that can't "
                                                                        "be stored (NUL or an unpaired surrogate)."})
                    continue
                todo.append((child, (path, key)))
                depths.append(depth + 1)
    return sorted(errors, key=lambda e: e["pointer"])


def validate_envelope(document, require_observations=True):
    if not isinstance(document, dict):
        return [{"pointer": "", "message": "The body must be a JSON object."}]
    unusable = unusable_values(document)
    if unusable:
        return unusable
    errors = _errors(_envelope_validator, document)
    collected = document.get("collected_at")
    if isinstance(collected, str) and not any(e["pointer"] == "/collected_at" for e in errors):
        from django.utils.dateparse import parse_datetime

        try:
            valid = parse_datetime(collected) is not None
        except ValueError:
            valid = False
        if not valid:
            errors.append({"pointer": "/collected_at", "message": "Must be an ISO 8601 date-time (UTC)."})
    if require_observations and "observations" not in document and not errors:
        errors.append({"pointer": "/observations", "message": "'observations' is a required property"})
    return errors


def validate_batch(document):
    if not isinstance(document, dict):
        return [{"pointer": "", "message": "The body must be a JSON object."}]
    return unusable_values(document) or _errors(_batch_validator, document)


def unknown_field_warnings(observations, offset=0):
    warnings = []
    for index, obs in enumerate(observations):
        known = set(DATA_FIELDS.get(obs.get("type"), []))
        for field in (obs.get("data") or {}):
            if field not in known:
                warnings.append({"pointer": f"/observations/{index + offset}/data/{field}",
                                 "message": f"Unknown field '{field}' kept but not compared."})
    return warnings
