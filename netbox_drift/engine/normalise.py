"""Normalisation helpers shared by collectors, matching and comparators."""
import ipaddress
import re

from ..constants import plugin_setting

_DNS_NAME = re.compile(r"[0-9a-z_.-]{1,255}")  # what NetBox accepts as an IP address's DNS name (lower case)


def dns_name(value):
    """A host name as NetBox accepts it for an IP address's DNS name ('app-01.example.com'), or ''."""
    name = str(value or "").strip().lower().rstrip(".")
    return name if _DNS_NAME.fullmatch(name) else ""

# Abbreviation -> canonical long form. Matching is on the alphabetic prefix, case-insensitive.
_INTERFACE_PREFIXES = {
    "gi": "GigabitEthernet", "gig": "GigabitEthernet", "gigabitethernet": "GigabitEthernet", "ge": "GigabitEthernet",
    "fa": "FastEthernet", "fastethernet": "FastEthernet",
    "te": "TenGigabitEthernet", "ten": "TenGigabitEthernet", "tengig": "TenGigabitEthernet",
    "tengigabitethernet": "TenGigabitEthernet", "xe": "TenGigabitEthernet",
    "tw": "TwentyFiveGigE", "twe": "TwentyFiveGigE", "twentyfivegige": "TwentyFiveGigE",
    "twentyfivegigabitethernet": "TwentyFiveGigE",
    "fo": "FortyGigabitEthernet", "fortygigabitethernet": "FortyGigabitEthernet", "fortygige": "FortyGigabitEthernet",
    "hu": "HundredGigE", "hundredgige": "HundredGigE", "hundredgigabitethernet": "HundredGigE",
    "et": "Ethernet", "eth": "Ethernet", "ethernet": "Ethernet",
    "po": "Port-channel", "port-channel": "Port-channel", "portchannel": "Port-channel", "lag": "Port-channel",
    "ae": "Port-channel",
    "vl": "Vlan", "vlan": "Vlan",
    "lo": "Loopback", "loopback": "Loopback",
    "mgmt": "Management", "ma": "Management", "management": "Management",
    "tu": "Tunnel", "tunnel": "Tunnel",
}

_IFACE_RE = re.compile(r"^\s*([A-Za-z][A-Za-z-]*?)\s*([0-9].*)?$")


def interface_name(name):
    """Canonical comparable interface name: Gi0/1, gi 0/1 and GigabitEthernet0/1 all become gigabitethernet0/1."""
    if name is None:
        return ""
    text = str(name).strip()
    match = _IFACE_RE.match(text)
    if not match:
        return text.lower()
    prefix, rest = match.group(1), (match.group(2) or "")
    canonical = _INTERFACE_PREFIXES.get(prefix.lower().rstrip("-"), prefix)
    return f"{canonical}{rest.replace(' ', '')}".lower()


def hostname(name):
    """Lower-case, domain stripped, then the configurable regex's 'name' group (or whole match)."""
    if not name:
        return ""
    text = str(name).strip().lower()
    if _looks_like_ip(text):
        return text
    pattern = plugin_setting("hostname_regex")
    if pattern:
        match = re.search(pattern, text)
        if match:
            text = match.groupdict().get("name") or match.group(0)
    return text.split(".")[0]


def full_hostname(name):
    """Lower case with its domain kept: tells sw1.london from sw1.paris, which hostname() makes the same."""
    return str(name or "").strip().lower().rstrip(".")


def _looks_like_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def mac(value):
    """Normalise a MAC address to lower-case colon-separated form; returns '' if not a MAC."""
    if not value:
        return ""
    digits = re.sub(r"[^0-9a-fA-F]", "", str(value))
    if len(digits) != 12:
        return ""
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2)).lower()


def ip_interface(value):
    """Return 'addr/len' for an IP with prefix length (host routes get /32 or /128)."""
    if not value:
        return ""
    try:
        return str(ipaddress.ip_interface(str(value).strip()))
    except ValueError:
        return ""


def ip_host(value):
    if not value:
        return ""
    try:
        return str(ipaddress.ip_interface(str(value).strip()).ip)
    except ValueError:
        return ""


_DOTTED_RE = re.compile(r"\d+(?:[.\-(]\d+[a-zA-Z]?\)?)+[a-zA-Z0-9]*")


def version_tuple(value):
    """Parse '17.9.4a', '10.5.4.3', '15.2(7)E4' into comparable tuples."""
    text = version_string(value)
    if not text:
        return ()
    parts = re.split(r"[.\-()]+", text)
    result = []
    for part in parts:
        if not part:
            continue
        num = re.match(r"(\d+)(.*)", part)
        result.append((int(num.group(1)), num.group(2).lower()) if num else (0, part.lower()))
    return tuple(result)


def version_string(value):
    """Prefer a dotted version ('OS10 10.5.4.3' -> '10.5.4.3'); fall back to the first number."""
    text = str(value or "")
    match = _DOTTED_RE.search(text) or re.search(r"\d+", text)
    return match.group(0) if match else ""


def speed_kbps(value):
    """Accept kbps ints or strings like '1G', '10000Mb/s', '100M'."""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip().lower().replace("bps", "").replace("/s", "").replace(" ", "")
    match = re.match(r"^(\d+(?:\.\d+)?)([kmgt]?)b?$", text)
    if not match:
        return None
    number = float(match.group(1))
    factor = {"": 1, "k": 1, "m": 1000, "g": 1000_000, "t": 1000_000_000}[match.group(2)]
    return int(number * factor)


_UNIT_RE = re.compile(r"^\D*?(\d+)/")


def unit_one(name):
    """The same port on stack unit 1 ('Hu2/0/1' -> 'Hu1/0/1'), as device type templates name it."""
    return re.sub(r"^(\D*?)\d+/", r"\g<1>1/", str(name or "").strip(), count=1)


def stack_unit(name):
    """Stack unit number of a port name ('Gi2/0/31' -> 2, 'ethernet1/1/5' -> 1), or None."""
    match = _UNIT_RE.match(str(name or "").strip())
    return int(match.group(1)) if match else None


def permitted(address, subnets):
    """
    Whether an address (with or without a prefix length) is inside `subnets`: networks, with "!network" carving out
    a smaller block. No subnets permits everything; only exclusions permits everything outside them.
    """
    if not subnets:
        return True
    try:
        ip = ipaddress.ip_interface(str(address)).ip
    except ValueError:
        return False
    allowed, denied = [], []
    for entry in subnets:
        entry = str(entry).strip()
        target = denied if entry.startswith("!") else allowed
        try:
            target.append(ipaddress.ip_network(entry.lstrip("!").strip(), strict=False))
        except ValueError:
            continue
    if any(ip.version == n.version and ip in n for n in denied):
        return False
    return not allowed or any(ip.version == n.version and ip in n for n in allowed)
