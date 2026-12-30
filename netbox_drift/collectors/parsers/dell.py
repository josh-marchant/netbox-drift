"""Plugin-maintained parsers for Dell OS6 (N-series) and Dell OS10 command output."""
import re

from ...engine import normalise
from .common import (
    empty_device, expand_vlan_list, parse_columns, parse_ios_style_config, parse_speed, split_tables,
)


def _dotted(text, label):
    """Value from 'Label........ value' lines (OS6) or 'Label : value' lines (OS10)."""
    match = re.search(rf"^\s*{re.escape(label)}\s*(?:\.{{2,}}|:)\s*(.*?)\s*$", text, re.M | re.I)
    return match.group(1) if match else ""


# Dell OS6 ---------------------------------------------------------------------------------------------------------

OS6_COMMANDS = {
    "version": "show version",
    "system": "show system id",  # per-unit service tags (stacks)
    "config": "show running-config",
    "status": "show interfaces status",
    "lldp": "show lldp remote-device all",
    "arp": "show arp",
}


def parse_os6(outputs):
    data = empty_device()
    version = outputs.get("version", "")
    serials = re.findall(r"^\s*Serial Number\.+\s*(\S+)", version, re.M)
    model = _dotted(version, "System Model ID") or _dotted(version, "Machine Type")
    description = _dotted(version, "System Description")
    os_version = ""
    match = re.search(r"^\s*1\s+(\d+\.\d+\.\d+\.\d+)", version, re.M)  # unit table: active image of unit 1
    if match:
        os_version = match.group(1)
    elif description:
        match = re.search(r"(\d+\.\d+\.\d+\.\d+)", description)
        os_version = match.group(1) if match else ""
    # Per-unit service tags from 'show system id' ("Unit  Service tag  Serial number  Asset tag" table).
    unit_tags = {int(m.group(1)): m.group(2) for m in re.finditer(
        r"^\s*(\d+)\s+([A-Z0-9]{7})\s+\S+\s+\S+\s*$", outputs.get("system", ""), re.M)}
    tags = re.findall(r"^\s*Service Tag\s*(?:\.{2,}|:)\s*(\S+)", outputs.get("system", "") + "\n" + version,
                      re.M | re.I)
    # The service tag is what NetBox records as the serial. Without it (e.g. user EXEC mode, where 'show system'
    # is unavailable) no serial is reported rather than the board serial, which would look like a hardware swap.
    data["facts"] = {"serial": tags[0] if tags else "",
                     "model": model.replace("Dell EMC Networking ", "").replace("Dell Networking ", ""),
                     "vendor": "Dell", "os_version": os_version, "platform": "dell_os6", "unit_serials": unit_tags}
    if serials:
        data["inventory"].append({"name": "Unit 1", "serial": serials[0], "part_id": data["facts"]["model"],
                                  "description": "Chassis board serial"})
    for index, serial in enumerate(serials[1:], start=2):
        data["inventory"].append({"name": f"Unit {index}", "serial": serial, "part_id": model,
                                  "description": "Stack member"})

    hostname, interfaces, ips, vlans = parse_ios_style_config(outputs.get("config", ""))
    data["facts"]["hostname"] = hostname
    data["config"] = outputs.get("config", "")
    data["vlans"] = vlans
    data["ips"] = [{**ip, "interface": normalise_os6_name(ip["interface"])} for ip in ips]
    for name, cfg in interfaces.items():
        data["interfaces"][normalise_os6_name(name)] = cfg

    status = outputs.get("status", "")
    # Ports first, then port channels under their own header ("Port Description Link M VLAN" with "Channel" below
    # "Port"): each table is sliced at its own column positions, or "Po2     Po-Ch_to_Core" becomes port "Po2Po".
    # Two port layouts exist across OS6 releases: "Port Description Vlan Duplex Speed Neg Link ..." and (6.8)
    # "Port Description Duplex Speed Neg Link Flow M VLAN".
    rows = []
    for table in split_tables(status, r"^\s*Port\s+Description\b"):
        for layout in OS6_STATUS_LAYOUTS:
            parsed = parse_columns(table, layout, row_regex=r"^\s*[A-Za-z]{2}\d")
            if parsed:
                rows.extend(parsed)
                break
    for row in rows:
        name = normalise_os6_name(row["port"])
        # Rows with empty columns are left-shifted against the header, so anchor on "<speed> <neg> <link state>"
        # in the raw line instead of slicing by position.
        anchored = re.search(r"\s(\S+)\s+(Auto|Off|On|N/A)\s+(Up|Down|Detach)\b", row.get("_line", ""), re.I)
        if anchored:
            row = {**row, "speed": anchored.group(1), "link": anchored.group(3)}
        state = row.get("link", "").split()[0].lower() if row.get("link") else ""
        if state == "detach":
            # Unused breakout/stacking ports and pre-provisioned units: listed but not present. Recorded so a
            # documented port is not reported missing, never reported as undocumented.
            if name not in data["interfaces"]:
                data["interfaces"][name] = {"present": False}
            continue
        entry = data["interfaces"].setdefault(name, {"enabled": True})
        entry["oper_status"] = "up" if state == "up" else "down"
        speed = parse_speed(row.get("speed"))
        if speed and state == "up":
            entry["speed_kbps"] = speed
        if row.get("description") and "description" not in entry:
            entry["description"] = row["description"]

    # The status table lists the ports and the configuration the VLAN interfaces: without either, a documented
    # interface that isn't listed isn't missing.
    data["facts"]["interfaces_complete"] = bool(rows) and bool(interfaces)

    for row in parse_columns(outputs.get("lldp", ""), ["Interface", "RemID", "Chassis ID", "Port ID", "System Name"]):
        if not re.match(r"^[A-Za-z]{2}\d", row.get("interface", "")):
            continue
        data["neighbors"].append({
            "local_interface": normalise_os6_name(row["interface"]), "protocol": "lldp",
            "remote_system": row.get("system_name", ""), "remote_port": row.get("port_id", ""),
            "remote_chassis_id": normalise.mac(row.get("chassis_id")) or row.get("chassis_id", ""),
        })

    for row in parse_columns(outputs.get("arp", ""), ["IP Address", "MAC Address", "Interface", "Type"]):
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", row.get("ip_address", "")):
            data["arp"].append({"address": row["ip_address"], "mac": normalise.mac(row.get("mac_address")),
                                "interface": normalise_os6_name(row.get("interface", ""))})
    return data


_OS6_LONG = (("gigabitethernet", "GigabitEthernet"), ("gi", "GigabitEthernet"),
             ("tengigabitethernet", "TenGigabitEthernet"), ("te", "TenGigabitEthernet"),
             ("twentyfivegigabitethernet", "TwentyFiveGigabitEthernet"), ("tw", "TwentyFiveGigabitEthernet"),
             ("fortygigabitethernet", "FortyGigabitEthernet"), ("fo", "FortyGigabitEthernet"),
             ("hundredgigabitethernet", "Hu"), ("hu", "Hu"),
             ("port-channel", "port-channel"), ("po", "port-channel"), ("vlan", "vlan "), ("vl", "vlan "))


# 'show interfaces status' table layouts, most specific first (the channel layout's titles also appear, in order,
# in the 6.8 port header).
OS6_STATUS_LAYOUTS = (
    ["Port", "Description", "Vlan", "Duplex", "Speed", "Neg", "Link"],
    ["Port", "Description", "Duplex", "Speed", "Neg", "Link", "Flow", "M", "VLAN"],
    ["Port", "Description", "Link", "M", "VLAN"],  # port channels
)


def normalise_os6_name(name):
    """OS6 prints Gi1/0/1, Te1/0/1, Po1, Vl10; NetBox (device type templates) uses GigabitEthernet1/0/1 etc."""
    compact = re.sub(r"\s+", "", name or "")
    lowered = compact.lower()
    for prefix, long in _OS6_LONG:
        if lowered.startswith(prefix) and lowered[len(prefix):][:1].isdigit():
            return f"{long}{compact[len(prefix):]}"
    return compact


# Dell OS10 --------------------------------------------------------------------------------------------------------

OS10_COMMANDS = {
    "version": "show version",
    "inventory": "show inventory",
    "config": "show running-configuration",  # hidden from privilege-1 (read-only) accounts; optional
    "status": "show interface status",
    "interfaces": "show interface",
    "vlan": "show vlan",
    "lldp": "show lldp neighbors",
    "arp": "show ip arp",
}


def cli_output(text):
    """Empty string for CLI error replies ('% Error: Unrecognized command.', permission errors)."""
    stripped = (text or "").strip()
    if not stripped or stripped.startswith("%") or re.match(r"(?i)^(error|invalid input|permission denied)",
                                                             stripped):
        return ""
    return text


MAX_PORT_RANGE = 4096


def expand_port_list(text, prefix_map=None):
    """'Eth1/1/16-1/1/17,1/1/24' -> ['Eth1/1/16', 'Eth1/1/17', 'Eth1/1/24']; prefixes carry across commas."""
    ports, prefix = [], ""
    for part in re.split(r",", (text or "").strip()):
        part = part.strip()
        if not part:
            continue
        match = re.match(r"^([A-Za-z-]+)\s*(.*)$", part)
        if match:
            prefix, part = match.group(1), match.group(2)
        if "-" in part:
            start, _, end = part.partition("-")
            base_start = re.match(r"^(.*?)(\d+)$", start)
            base_end = re.match(r"^(.*?)(\d+)$", end)
            if not base_start or not base_end:
                continue
            base = base_start.group(1)
            if base_end.group(1) and base_end.group(1) != base:
                continue
            first, last = int(base_start.group(2)), int(base_end.group(2))
            if last - first >= MAX_PORT_RANGE:
                continue  # not a real port range
            for number in range(first, last + 1):
                ports.append(f"{prefix}{base}{number}")
        else:
            ports.append(f"{prefix}{part}")
    return ports


def parse_os10_show_vlan(text):
    """Returns ({vid: name}, {port: {"untagged": vid or None, "tagged": [vids]}})."""
    vlans, ports = {}, {}
    current = None
    for line in (text or "").splitlines():
        match = re.match(r"^[*@MRPCIS ]{0,4}\s*(\d{1,4})\s+(Active|Inactive|Suspended)\s+(.*?)\s*$", line)
        if match:
            current = int(match.group(1))
            rest = match.group(3)
            membership = re.search(r"\s([AT])\s+((?:Eth|Po|Vl|Mgmt|ethernet|port-channel)\S*)\s*$", rest, re.I)
            name = rest[:membership.start()] if membership else rest
            vlans[current] = name.strip().strip("*").strip()
            entries = [membership.groups()] if membership else []
        elif current is not None and re.match(r"^\s+([AT])\s+((?:Eth|Po|Vl|Mgmt|ethernet|port-channel)\S*)", line, re.I):
            entries = [re.match(r"^\s+([AT])\s+(\S+)", line).groups()]
        else:
            continue
        for kind, port_text in entries:
            for port in expand_port_list(port_text):
                record = ports.setdefault(normalise_os10_name(port), {"untagged": None, "tagged": []})
                if kind == "A":
                    record["untagged"] = current
                else:
                    record["tagged"].append(current)
    return vlans, ports


def parse_os10_show_interface(text):
    """Per-interface operational detail from 'show interface' (available at privilege level 1)."""
    interfaces = {}
    current = None
    for line in (text or "").splitlines():
        header = re.match(r"^(\S.*?) is (up|down|administratively down|testing),\s*line protocol is (\S+)", line)
        if header:
            current = interfaces.setdefault(normalise_os10_name(header.group(1)), {})
            current["enabled"] = header.group(2) == "up"
            current["oper_status"] = "up" if header.group(3).lower().startswith("up") else "down"
            continue
        if current is None:
            continue
        stripped = line.strip()
        if m := re.match(r"^Description:\s*(.*)$", stripped):
            current["description"] = m.group(1).strip()
        elif m := re.search(r"(?:Hardware is \S+, a|^A)ddress is ([0-9a-fA-F:.]+)", stripped):
            current.setdefault("mac", normalise.mac(m.group(1)))
        elif m := re.match(r"^MTU (\d+) bytes", stripped):
            current["mtu"] = int(m.group(1))
        elif m := re.match(r"^LineSpeed (\S+)", stripped):
            speed = parse_speed(m.group(1).rstrip(","))
            if speed:
                current["speed_kbps"] = speed
        elif m := re.match(r"^Internet address is (\d+\.\d+\.\d+\.\d+/\d+)", stripped):
            current["ip"] = m.group(1)
        elif m := re.match(r"^Pluggable media present,\s*\S+ type is (.+?)\s*$", stripped):
            current["media"] = m.group(1)  # e.g. "SFP28 25GBASE-CR-5.0M": what cable the port takes
    return interfaces


# OS10 reserves VLAN 4094 for the VLT interconnect: it appears on VLT peers and is rarely documented, so it is never
# compared or reported. Its interface is still listed as there: NetBox may have it, and it isn't missing.
OS10_RESERVED_VLAN = 4094


def parse_os10(outputs):
    data = empty_device()
    version = outputs.get("version", "")
    inventory = outputs.get("inventory", "")
    os_version = _dotted(version, "OS Version")
    model = _dotted(version, "System Type") or _dotted(inventory, "Product")
    service_tag = ""
    ppid = ""
    for line in inventory.splitlines():
        # "* 1  S4148F-ON  09H9MN  X01  TW-09H9MN-12345-6AB-0001  5CXXXX2  ..."
        match = re.match(r"^\s*\*\s*\d+\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", line)
        if match:
            ppid, service_tag = match.group(4), match.group(5)
            break
    serial = service_tag or _dotted(inventory, "Product Serial Number") or ppid
    data["facts"] = {"serial": serial, "model": model, "vendor": "Dell", "os_version": os_version,
                     "platform": "dell_os10", "uptime": _dotted(version, "Up Time")}
    for line in inventory.splitlines():
        match = re.match(r"^\s{1,3}(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(\S*)", line)
        if match and not line.strip().startswith("*"):
            # A part whose ID OS10 can't read is listed with "NA" / "NA----": installed, part and serial unknown
            # (left blank, so they aren't compared with NetBox or recorded as "NA").
            data["inventory"].append({"name": match.group(2), "part_id": _known(match.group(3)),
                                      "serial": _known(match.group(5)), "description": f"Unit {match.group(1)} part"})

    config = cli_output(outputs.get("config", ""))
    hostname, interfaces, ips, vlans = parse_ios_style_config(config, cidr_addresses=True,
                                                              trunk_untagged_from_access=True)
    data["facts"]["hostname"] = hostname or outputs.get("_prompt", "")
    data["config"] = config
    if not config:
        data["notes"] = ["The switch refused 'show running-configuration' (OS10 hides it from accounts whose role "
                         "can't read the configuration, e.g. netoperator), so collection used operational commands "
                         "and skipped config compliance. Give the account the netadmin or sysadmin role to include "
                         "the running configuration."]
    data["vlans"] = {vid: name for vid, name in vlans.items()}
    for name, cfg in interfaces.items():
        key = normalise_os10_name(name)
        if key.lower().startswith("breakout"):
            continue  # 'interface breakout 1/1/25 map 100g-1x' sets a port's breakout mode: not an interface
        if key.lower().startswith("vlan") and not vlans.get(int(re.sub(r"\D", "", key) or 0)):
            data["vlans"].setdefault(int(re.sub(r"\D", "", key) or 0), "")
        data["interfaces"][key] = cfg
    data["ips"] = [{**ip, "interface": normalise_os10_name(ip["interface"])} for ip in ips]

    for row in parse_columns(outputs.get("status", ""), ["Port", "Description", "Status", "Speed", "Duplex", "Mode",
                                                          "Vlan", "Tagged-Vlans"]):
        if not re.match(r"^(Eth|Po|Vl|Mgmt|ethernet|port-channel)", row.get("port", ""), re.I):
            continue
        name = normalise_os10_name(row["port"])
        # Admin state comes from the configuration, or without it from 'show interface' below ("is down" there is
        # an administratively down port): the status table's Status column is the link, not the admin state.
        entry = data["interfaces"].setdefault(name, {"enabled": True} if config else {})
        state = (row.get("status") or "").lower()
        entry["oper_status"] = "up" if state.startswith("up") else "down"
        speed = parse_speed(row.get("speed"))
        if speed and entry["oper_status"] == "up":
            entry["speed_kbps"] = speed
        mode = (row.get("mode") or "").upper()
        if mode in ("A", "T") and "mode" not in entry:
            vlan = row.get("vlan") or ""
            entry["mode"] = "access" if mode == "A" else "tagged"
            entry["untagged_vlan"] = int(vlan) if vlan.isdigit() else "" if mode == "T" and vlan == "-" else None
            entry["tagged_vlans"] = expand_vlan_list(row.get("tagged_vlans")) if mode == "T" else []

    # Operational detail fills anything the configuration did not provide (all of it without running-config).
    detail = parse_os10_show_interface(cli_output(outputs.get("interfaces", "")))
    for name, info in detail.items():
        entry = data["interfaces"].setdefault(name, {})
        ip = info.pop("ip", None)
        for key, value in info.items():
            entry.setdefault(key, value)
        if info.get("oper_status") == "down":
            entry.pop("speed_kbps", None)
        if ip and not any(i["interface"] == name for i in data["ips"]):
            data["ips"].append({"interface": name, "address": ip, "vrf": None})
    vlan_names, membership = parse_os10_show_vlan(cli_output(outputs.get("vlan", "")))
    vlan_names.pop(OS10_RESERVED_VLAN, None)
    for vid in vlan_names:
        # 'show vlan' prints the VLAN interface *description* (truncated), not the VLAN name: record the VLAN's
        # existence only, so names are compared only when the configuration provides them.
        data["vlans"].setdefault(vid, "")
    if not config:
        for name, record in membership.items():
            entry = data["interfaces"].setdefault(name, {})
            if record["tagged"]:
                untagged = "" if record["untagged"] is None else record["untagged"]
                entry.update(mode="tagged", untagged_vlan=untagged, tagged_vlans=sorted(record["tagged"]))
            elif record["untagged"] is not None:
                entry.update(mode="access", untagged_vlan=record["untagged"], tagged_vlans=[])
    data["vlans"].pop(OS10_RESERVED_VLAN, None)
    reserved = f"vlan{OS10_RESERVED_VLAN}"
    if reserved in data["interfaces"]:
        data["interfaces"][reserved] = {"present": False}
        data["ips"] = [ip for ip in data["ips"] if ip["interface"] != reserved]
    # Interface coverage is complete only when every interface (including VLAN and management interfaces) was listed.
    data["facts"]["interfaces_complete"] = bool(config) or bool(detail)

    # Values sit a character left of their titles on real OS10 output, and a port can list several neighbours
    # (e.g. a storage array's MAC-only entry plus its named one): keep one per port, preferring a named neighbour.
    by_port = {}
    for row in parse_columns(outputs.get("lldp", ""), ["Loc PortID", "Rem Host Name", "Rem Port Id",
                                                        "Rem Chassis Id"], snap=True):
        if not re.match(r"^(ethernet|mgmt|eth)", row.get("loc_portid", ""), re.I):
            continue
        system = row.get("rem_host_name", "")
        if system.lower() == "not advertised":
            system = ""
        local = normalise_os10_name(row["loc_portid"])
        if local in by_port and (by_port[local]["remote_system"] or not system):
            continue
        by_port[local] = {
            "local_interface": local, "protocol": "lldp",
            "remote_system": system, "remote_port": row.get("rem_port_id", ""),
            "remote_chassis_id": normalise.mac(row.get("rem_chassis_id")) or row.get("rem_chassis_id", ""),
        }
    data["neighbors"].extend(by_port.values())

    for row in parse_columns(outputs.get("arp", ""), ["Address", "Hardware address", "Interface", "Egress Interface"]):
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", row.get("address", "")):
            data["arp"].append({"address": row["address"], "mac": normalise.mac(row.get("hardware_address")),
                                "interface": normalise_os10_name(row.get("interface", ""))})
    return data


def _known(value):
    """'' for OS10's placeholders for an unreadable value ('NA', 'NA----', 'N/A')."""
    return "" if re.fullmatch(r"(?i)N/?A-*", value or "") else value


def normalise_os10_name(name):
    """'Eth 1/1/1' / 'ethernet1/1/1' -> 'ethernet1/1/1'; 'Po 1' -> 'port-channel1'; 'Vl 10' -> 'vlan10'."""
    compact = re.sub(r"\s+", "", name or "").lower()
    if compact == "null":
        return "null0"  # 'show interface' prints the discard interface without a number
    for short, long in (("ethernet", "ethernet"), ("eth", "ethernet"), ("port-channel", "port-channel"),
                        ("po", "port-channel"), ("vlan", "vlan"), ("vl", "vlan"), ("management", "mgmt"),
                        ("mgmt", "mgmt"), ("loopback", "loopback"), ("lo", "loopback"), ("null", "null")):
        if compact.startswith(short) and (compact[len(short):][:1].isdigit()):
            return f"{long}{compact[len(short):]}"
    return compact
