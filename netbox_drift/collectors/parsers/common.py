"""
Parser helpers shared by the Dell and Cisco parsers.

The normalised device structure produced by every driver:

    {"facts": {"hostname", "serial", "model", "vendor", "os_version", "uptime"},
     "interfaces": {name: {"enabled", "oper_status", "description", "speed_kbps", "mtu", "mac", "mode",
                           "untagged_vlan", "tagged_vlans", "lag", "type"}},
     "ips": [{"interface", "address", "vrf"}],
     "vlans": {vid: name},
     "neighbors": [{"local_interface", "protocol", "remote_system", "remote_port", "remote_chassis_id",
                    "remote_mgmt_ip", "remote_description"}],
     "arp": [{"address", "mac", "interface"}],
     "inventory": [{"name", "serial", "part_id", "description"}],
     "config": "<running config text>"}

A value the device wasn't asked for or that couldn't be read is None or absent: nothing is concluded from it. A port
known to have no untagged VLAN has untagged_vlan "" (a trunk with no native VLAN), and one with no tagged VLANs [].
"""
import ipaddress
import re


def empty_device():
    return {"facts": {}, "interfaces": {}, "ips": [], "vlans": {}, "neighbors": [], "arp": [], "inventory": [],
            "config": ""}


def _snap(line, starts, slack=2):
    """Move each column start left onto the start of its value when the data sits a character or two left of the
    header title (Dell OS10 'show lldp neighbors'). Only snaps when a gap is found within `slack` characters."""
    result = [starts[0]]
    for start in starts[1:]:
        if 0 < start < len(line) and line[start - 1] != " ":
            for back in range(1, slack + 1):
                if start - back - 1 >= 0 and line[start - back - 1] == " " and line[start - back] != " ":
                    start -= back
                    break
        result.append(start)
    return result


def split_tables(text, header_regex):
    """
    Split output holding several fixed-width tables into one text per table, each starting at its header line
    (a line matching header_regex). Needed because each table has its own column positions: Dell OS6
    'show interfaces status' prints ports and then port channels under a different header. Text before the first
    header is dropped; with no header found, the whole text is returned as one table.
    """
    tables, current = [], None
    for line in (text or "").splitlines():
        if re.match(header_regex, line):
            current = [line]
            tables.append(current)
        elif current is not None:
            current.append(line)
    return ["\n".join(table) for table in tables] or [text or ""]


def parse_columns(text, columns, row_regex=None, skip_regex=r"^\s*-{3,}\s*$|^\s*[-\s]{6,}$", snap=False):
    """
    Parse a fixed-width table. `columns` lists the header titles in order (e.g. ["Port", "Description", "Vlan"]);
    the header line is the first containing them all in that order, and each column starts where its title does.
    Rows are sliced at those positions; when row_regex is given, only matching rows are kept. Lines whose first
    cell is blank continue the previous row. snap=True tolerates values that start slightly left of their title.
    """
    lines = text.splitlines()
    header_index, starts = None, None
    for index, line in enumerate(lines):
        positions, offset = [], 0
        for title in columns:
            found = line.find(title, offset)
            if found < 0:
                break
            positions.append(found)
            offset = found + len(title)
        if len(positions) == len(columns):
            header_index, starts = index, positions
            break
    if header_index is None:
        return []
    names = [c.strip().lower().replace(" ", "_").replace("-", "_") for c in columns]
    rows = []
    for line in lines[header_index + 1:]:
        if not line.strip() or re.match(skip_regex, line):
            continue
        bounds = _snap(line, starts) if snap else starts
        cells = [line[s:e].strip() if len(line) > s else "" for s, e in zip(bounds, bounds[1:] + [None])]
        if not cells[0]:
            if rows:
                for name, cell in zip(names, cells):
                    if cell:
                        joiner = "" if rows[-1].get(name, "").endswith(",") else " "
                        rows[-1][name] = f"{rows[-1].get(name, '')}{joiner}{cell}".strip()
            continue
        if row_regex and not re.match(row_regex, line):
            continue
        rows.append({**dict(zip(names, cells)), "_line": line})
    return rows


MAX_VLAN = 4094


def expand_vlan_list(text):
    """'10,20-22' -> [10, 20, 21, 22]; 'none'/'' -> []. Only valid VLAN IDs (1-4094) are kept."""
    vlans = []
    for part in re.split(r"[,\s]+", (text or "").strip()):
        if not part or part.lower() in ("none", "-", "all"):
            continue
        if "-" in part:
            low, _, high = part.partition("-")
            try:
                vlans += list(range(max(int(low), 1), min(int(high), MAX_VLAN) + 1))
            except ValueError:
                continue
        else:
            try:
                vlans.append(int(part))
            except ValueError:
                continue
    return sorted(v for v in set(vlans) if 1 <= v <= MAX_VLAN)


def mask_to_prefix(address, mask):
    try:
        return str(ipaddress.ip_interface(f"{address}/{mask}"))
    except ValueError:
        return ""


def parse_speed(text):
    """'10G', '1000', '100M', 'Unknown' -> kbps or None (bare numbers are Mb/s)."""
    if not text:
        return None
    t = str(text).strip().lower().replace("full-", "").replace("half-", "")
    match = re.match(r"^(\d+(?:\.\d+)?)\s*([kmgt]?)(?:b(?:ps|/s)?)?$", t)
    if not match:
        return None
    number = float(match.group(1))
    unit = match.group(2) or "m"
    return int(number * {"k": 1, "m": 1000, "g": 1_000_000, "t": 1_000_000_000}[unit])


_IFACE_LINE = re.compile(r"^interface\s+(.+?)\s*$", re.I)


def parse_ios_style_config(text, cidr_addresses=False, trunk_untagged_from_access=False):
    """
    Parse interface blocks from an IOS-like running config (Cisco IOS, Dell OS6, Dell OS10).
    trunk_untagged_from_access: Dell OS10, where a trunk's untagged VLAN is its "switchport access vlan" (and it has
    none without one). On IOS and OS6 that line doesn't apply to a trunk: its native VLAN does, by default VLAN 1.
    Returns (hostname, interfaces, ips, vlans).
    """
    hostname = ""
    interfaces, ips, vlans = {}, [], {}
    current, current_vlan, name = None, None, None
    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("!") or stripped == "exit":
            if not raw.startswith((" ", "\t")):
                current = current_vlan = None
            continue
        match = re.match(r'^hostname\s+"?([^"\s]+)"?', stripped, re.I)
        if match and not raw.startswith(" "):
            hostname = match.group(1)
            continue
        # Dell OS6 "vlan 10" / " name X" database; IOS "vlan 10" / " name X"
        match = re.match(r"^vlan\s+(\d+)$", stripped, re.I)
        if match and not raw.startswith(" "):
            current_vlan, current = int(match.group(1)), None
            vlans.setdefault(current_vlan, "")
            continue
        match = re.match(r"^vlan\s+([\d,\-]+)$", stripped, re.I)
        if match and not raw.startswith(" "):
            for vid in expand_vlan_list(match.group(1)):
                vlans.setdefault(vid, "")
            current_vlan = current = None
            continue
        match = _IFACE_LINE.match(stripped)
        if match and not raw.startswith(" "):
            name = re.sub(r"\s+", "", match.group(1))
            # Dell OS6 "interface range ..." blocks apply to several ports; they are not expanded.
            current = None if name.lower().startswith("range") else interfaces.setdefault(name, {"enabled": True})
            current_vlan = None
            continue
        if not raw.startswith((" ", "\t")) and re.match(
                r"^(router|line|ip route|ipv6 route|aaa|snmp-server|logging|ntp|spanning-tree mode|management|"
                r"username|class-map|policy-map|monitor|stack|crypto|banner|end$)", stripped, re.I):
            # A new top-level section. Dell OS6 does not indent interface sub-commands and closes blocks with
            # "exit"; IOS and OS10 indent them and close with "!".
            current = current_vlan = None
            continue
        if current_vlan is not None:
            m = re.match(r'^name\s+"?(.+?)"?$', stripped, re.I)
            if m:
                vlans[current_vlan] = m.group(1)
            continue
        if current is None:
            continue
        if stripped == "shutdown":
            current["enabled"] = False
        elif stripped == "no shutdown":
            current["enabled"] = True
        elif m := re.match(r'^description\s+"?(.*?)"?$', stripped, re.I):
            current["description"] = m.group(1)
        elif m := re.match(r"^mtu\s+(\d+)", stripped, re.I):
            current["mtu"] = int(m.group(1))
        elif m := re.match(r"^switchport\s+mode\s+(\S+)", stripped, re.I):
            current["mode"] = {"trunk": "trunk", "access": "access", "general": "general"}.get(m.group(1).lower(),
                                                                                                m.group(1).lower())
        elif m := re.match(r"^switchport\s+access\s+vlan\s+(\d+)", stripped, re.I):
            current["access_vlan"] = int(m.group(1))
        elif m := re.match(r"^switchport\s+(?:trunk\s+)?native\s+vlan\s+(\d+)", stripped, re.I):
            current["native_vlan"] = int(m.group(1))
        elif m := re.match(r"^switchport\s+trunk\s+allowed\s+vlan\s+(?:add\s+)?([\d,\-\s]+)$", stripped, re.I):
            current.setdefault("allowed_vlans", [])
            current["allowed_vlans"] = sorted(set(current["allowed_vlans"]) | set(expand_vlan_list(m.group(1))))
        elif m := re.match(r"^switchport\s+trunk\s+allowed\s+vlan\s+(none|all|(?:except|remove)\s+[\d,\-\s]+)$", stripped,
                           re.I):
            word, _, listed = m.group(1).lower().partition(" ")
            if word == "all":
                current.pop("allowed_vlans", None)
            elif word == "none":
                current["allowed_vlans"] = []
            else:
                before = range(1, MAX_VLAN + 1) if word == "except" else \
                    current.get("allowed_vlans", range(1, MAX_VLAN + 1))
                current["allowed_vlans"] = sorted(set(before) - set(expand_vlan_list(listed)))
        elif m := re.match(r"^switchport\s+general\s+allowed\s+vlan\s+add\s+([\d,\-]+)(\s+tagged)?", stripped, re.I):
            key = "allowed_vlans" if m.group(2) else "general_untagged"
            current[key] = sorted(set(current.get(key, [])) | set(expand_vlan_list(m.group(1))))
        elif m := re.match(r"^switchport\s+general\s+pvid\s+(\d+)", stripped, re.I):
            current["native_vlan"] = int(m.group(1))
        elif m := re.match(r"^channel-group\s+(\d+)", stripped, re.I):
            current["lag"] = f"Port-channel{m.group(1)}"
        elif m := re.match(r"^ip(?:v6)?\s+address\s+(\S+)(?:\s+(\S+))?(?:\s+\S+)*$", stripped, re.I):
            address, mask = m.group(1), m.group(2)
            if address.lower() in ("dhcp", "none", "negotiated"):
                continue
            if "/" in address:
                value = str(ipaddress.ip_interface(address)) if _valid(address) else ""
            elif mask and re.match(r"^\d+\.\d+\.\d+\.\d+$", mask):
                value = mask_to_prefix(address, mask)
            else:
                value = ""
            if value:
                ips.append({"interface": name, "address": value, "vrf": current.get("vrf")})
        elif m := re.match(r"^(?:ip\s+)?vrf\s+(?:forwarding|member)\s+(\S+)", stripped, re.I):
            current["vrf"] = m.group(1)
    for data in interfaces.values():
        _finalise_switchport(data, trunk_untagged_from_access)
    return hostname, interfaces, ips, vlans


def _valid(address):
    try:
        ipaddress.ip_interface(address)
        return True
    except ValueError:
        return False


def _finalise_switchport(data, trunk_untagged_from_access=False):
    mode = data.pop("mode", None)
    access = data.pop("access_vlan", None)
    native = data.pop("native_vlan", None)
    allowed = data.pop("allowed_vlans", None)
    general_untagged = data.pop("general_untagged", None)
    data.pop("vrf", None)
    if mode == "access" or (mode is None and access is not None):
        data["mode"] = "access"
        data["untagged_vlan"] = access or 1
        data["tagged_vlans"] = []
    elif mode in ("trunk", "general"):
        data["mode"] = "tagged"
        if native is not None:
            data["untagged_vlan"] = native
        elif trunk_untagged_from_access:
            # OS10: "switchport access vlan" on a trunk; without one it has no untagged VLAN.
            data["untagged_vlan"] = "" if access is None else access
        else:
            # A leftover "switchport access vlan" on an IOS/OS6 trunk is ignored by the switch (verified on OS6).
            data["untagged_vlan"] = general_untagged[0] if general_untagged else 1
        if allowed is None and mode == "general":
            # General mode carries only the VLANs listed: with none tagged it's an access port (as over SNMP).
            data["mode"] = "access"
            data["tagged_vlans"] = []
        elif allowed is None and trunk_untagged_from_access:
            data["tagged_vlans"] = []  # OS10: a trunk carries no tagged VLANs until some are allowed
        elif allowed is None:
            data["mode"] = "tagged-all"
            data["tagged_vlans"] = []
        else:
            data["tagged_vlans"] = [v for v in allowed if v != data["untagged_vlan"]]
