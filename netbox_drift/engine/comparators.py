"""Pluggable field comparators. Each returns True when the observed and documented values agree."""
import re

from . import normalise


def _blank(value):
    return value is None or value == "" or value == [] or value == {}


def exact(observed, documented, spec=None):
    if _blank(observed) and _blank(documented):
        return True
    return observed == documented


def iexact(observed, documented, spec=None):
    if _blank(observed) and _blank(documented):
        return True
    return str(observed or "").strip().lower() == str(documented or "").strip().lower()


def interface_name(observed, documented, spec=None):
    return normalise.interface_name(observed) == normalise.interface_name(documented)


def hostname(observed, documented, spec=None):
    return normalise.hostname(observed) == normalise.hostname(documented)


def dns_name(observed, documented, spec=None):
    """Same name, ignoring case; a short name (Windows guests report one) also equals NetBox's FQDN for it."""
    seen, known = normalise.dns_name(observed), normalise.dns_name(documented)
    return seen == known or ("." not in seen and bool(seen) and known.split(".", 1)[0] == seen)


def numeric(observed, documented, spec=None):
    if _blank(observed) and _blank(documented):
        return True
    try:
        observed, documented = float(observed), float(documented)
    except (TypeError, ValueError):
        return False
    tolerance = float((spec or {}).get("tolerance") or 0)
    if (spec or {}).get("tolerance_percent"):
        tolerance = max(tolerance, abs(documented) * float(spec["tolerance_percent"]) / 100)
    return abs(observed - documented) <= tolerance


def set_compare(observed, documented, spec=None):
    def as_set(value):
        if _blank(value):
            return set()
        if not isinstance(value, (list, tuple, set)):
            value = [value]
        return {str(v).strip().lower() for v in value}

    return as_set(observed) == as_set(documented)


def version(observed, documented, spec=None):
    if _blank(observed) and _blank(documented):
        return True
    return normalise.version_tuple(observed) == normalise.version_tuple(documented)


def version_in(observed, documented, spec=None):
    """True when the observed version string appears in the documented text (e.g. a platform name)."""
    if _blank(observed):
        return True
    if not re.search(r"\d+\.\d+", str(documented or "")):
        return True  # the documented text carries no version (e.g. a plain "dellos6" platform): no opinion
    wanted = normalise.version_string(observed)
    return bool(wanted) and wanted.lower() in str(documented or "").lower()


def mac(observed, documented, spec=None):
    return normalise.mac(observed) == normalise.mac(documented)


def ip(observed, documented, spec=None):
    return normalise.ip_interface(observed) == normalise.ip_interface(documented)


def _slugish(value):
    import re

    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def device_type(observed, documented, spec=None):
    """documented is a DeviceType; matches its model, part number or slug."""
    if _blank(observed):
        return True
    if documented is None:
        return False
    wanted = _slugish(observed)
    names = {_slugish(documented.model), _slugish(documented.part_number), _slugish(documented.slug)} - {""}
    # Vendors' marketing prefixes: "S5224F-ON" matches a device type named "PowerSwitch S5224F-ON".
    return wanted in names or (len(wanted) >= 5 and any(n.endswith(wanted) for n in names))


# How the names of NetBox platforms start, without punctuation, for what the collectors report: with or without the
# vendor ("junos" for juniper_junos). Anything not listed must start with the reported platform itself.
PLATFORM_NAMES = {
    "ciscoios": r"(cisco)?ios(?!xr)",
    "cisconxos": r"(cisco)?nxos",
    "ciscoiosxr": r"(cisco)?iosxr|ciscoxr",
    "aristaeos": r"(arista)?eos",
    "juniperjunos": r"(juniper)?junos",
}


def platform(observed, documented, spec=None):
    """documented is a Platform; matches slug or name, ignoring punctuation, a trailing version and often the vendor."""
    if _blank(observed):
        return True
    if documented is None:
        return False
    wanted = _slugish(observed)
    names = {_slugish(documented.slug), _slugish(documented.name)}
    pattern = PLATFORM_NAMES.get(wanted, re.escape(wanted))
    return wanted in names or any(re.match(pattern, n) for n in names)


POWER_STATES = {
    "poweredon": "active", "on": "active", "running": "active", "active": "active",
    "poweredoff": "offline", "off": "offline", "stopped": "offline", "shutdown": "offline", "offline": "offline",
    "suspended": "offline", "paused": "offline", "deallocated": "offline",
}


def power_status(value):
    return POWER_STATES.get(_slugish(value))


def power_state(observed, documented, spec=None):
    if _blank(observed):
        return True
    mapped = power_status(observed)
    if mapped is None:
        return True  # unknown power state: no opinion
    if mapped == "offline":
        return documented in ("offline", "decommissioning", "planned", "staged", "failed")
    return documented == "active"


AVAILABILITY_STATUS = {"online": "active", "offline": "offline"}
# NetBox statuses that agree with what the network sees. Kit not yet in service (planned, staged, inventory) may be
# either; a device being taken out of service may already be off.
AVAILABILITY_AGREES = {
    "online": ("active", "planned", "staged", "inventory"),
    "offline": ("offline", "failed", "decommissioning", "planned", "staged", "inventory"),
}


def device_availability(observed, documented, spec=None):
    """A device the network sees up (or down for longer than the source's offline period) against its status."""
    if _blank(observed) or str(observed).lower() not in AVAILABILITY_AGREES:
        return True  # not reported, or offline too briefly to say: no opinion
    return documented in AVAILABILITY_AGREES[str(observed).lower()]


COMPARATORS = {
    "device_availability": device_availability,
    "device_type": device_type,
    "platform": platform,
    "power_state": power_state,
    "exact": exact,
    "iexact": iexact,
    "interface_name": interface_name,
    "hostname": hostname,
    "dns_name": dns_name,
    "numeric": numeric,
    "set": set_compare,
    "version": version,
    "version_in": version_in,
    "mac": mac,
    "ip": ip,
}


def compare(comparator, observed, documented, spec=None):
    return COMPARATORS[comparator or "exact"](observed, documented, spec or {})
