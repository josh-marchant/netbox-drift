"""Convert NAPALM getter results (plus a few CLI commands) into the normalised structure; Cisco IOS by default."""
import ipaddress
import re

from ...engine import normalise
from .common import empty_device, expand_vlan_list, parse_ios_style_config


def from_napalm(facts, interfaces, interfaces_ip, vlans, lldp, arp, config, cdp=None, inventory=None,
                switchport=None, platform="cisco_ios", ios_style_config=True):
    """
    platform: what the device is reported as running, and its config's format ("" when the driver isn't known).
    ios_style_config: the config has IOS-like interface blocks, so port VLANs and LAGs can be read from it.
    """
    data = empty_device()
    data["facts"] = {
        "hostname": facts.get("hostname") or "",
        "serial": facts.get("serial_number") or "",
        "model": facts.get("model") or "",
        "vendor": facts.get("vendor") or ("Cisco" if platform.startswith("cisco") else ""),
        "os_version": _ios_version(facts.get("os_version") or ""),
        "uptime": facts.get("uptime"),
        "platform": platform,
    }
    for name, info in (interfaces or {}).items():
        speed = info.get("speed")
        try:
            speed_kbps = int(float(speed) * 1000) if speed not in (None, -1, 0, "") else None
        except (TypeError, ValueError):
            speed_kbps = None
        entry = {
            "enabled": bool(info.get("is_enabled", True)),
            "oper_status": "up" if info.get("is_up") else "down",
            "description": info.get("description") or "",
            "mac": normalise.mac(info.get("mac_address")),
        }
        if info.get("mtu"):
            entry["mtu"] = int(info["mtu"])
        if speed_kbps and info.get("is_up"):
            entry["speed_kbps"] = speed_kbps
        data["interfaces"][name] = entry
    for name, families in (interfaces_ip or {}).items():
        for family in ("ipv4", "ipv6"):
            for address, meta in (families.get(family) or {}).items():
                try:
                    value = str(ipaddress.ip_interface(f"{address}/{meta.get('prefix_length')}"))
                except ValueError:
                    continue
                if family == "ipv6" and ipaddress.ip_interface(value).ip.is_link_local:
                    continue
                data["ips"].append({"interface": name, "address": value, "vrf": None})
    for vid, info in (vlans or {}).items():
        try:
            data["vlans"][int(vid)] = info.get("name") or ""
        except (TypeError, ValueError):
            continue
    for local, neighbours in (lldp or {}).items():
        for n in neighbours:
            data["neighbors"].append({
                "local_interface": local, "protocol": "lldp",
                "remote_system": n.get("remote_system_name") or "",
                "remote_port": n.get("remote_port") or "",
                "remote_chassis_id": normalise.mac(n.get("remote_chassis_id")) or n.get("remote_chassis_id") or "",
                "remote_description": (n.get("remote_system_description") or "")[:200],
            })
    seen_local = {n["local_interface"] for n in data["neighbors"]}
    for row in cdp or []:
        local = row.get("local_port") or row.get("local_interface")
        if not local or local in seen_local:
            continue
        data["neighbors"].append({
            "local_interface": local, "protocol": "cdp",
            "remote_system": (row.get("destination_host") or row.get("neighbor_name") or "").split(".")[0],
            "remote_port": row.get("remote_port") or row.get("neighbor_interface") or "",
            "remote_mgmt_ip": row.get("management_ip") or row.get("mgmt_address") or "",
            "remote_description": (row.get("platform") or "")[:200],
        })
    for entry in arp or []:
        data["arp"].append({"address": entry.get("ip"), "mac": normalise.mac(entry.get("mac")),
                            "interface": entry.get("interface") or ""})
    for row in inventory or []:
        # Transceivers are listed under their port's name ("TenGigabitEthernet1/1/1", "SFP-10GBase-SR").
        port = _find(data["interfaces"], row.get("name") or "") if row.get("name") else None
        if port is not None and (row.get("descr") or row.get("pid")):
            port["media"] = (row.get("descr") or row.get("pid"))[:100]
        serial = row.get("sn") or row.get("serial") or ""
        if serial and serial != data["facts"]["serial"]:
            data["inventory"].append({"name": (row.get("name") or "")[:64], "serial": serial,
                                      "part_id": row.get("pid") or "", "description": (row.get("descr") or "")[:200]})
    data["config"] = config or ""
    # Switchport details: from structured "show interfaces switchport" when available, else the running config.
    if switchport:
        for row in switchport:
            name = row.get("interface")
            if not name:
                continue
            target = _find(data["interfaces"], name)
            if target is None:
                continue
            mode = (row.get("admin_mode") or row.get("mode") or "").lower()
            if "trunk" in mode:
                target["mode"] = "tagged"
                native = str(row.get("native_vlan") or "").strip()
                target["untagged_vlan"] = "" if native.lower() == "none" else _int(native)
                trunking = row.get("trunking_vlans") or []
                text = ",".join(trunking) if isinstance(trunking, list) else str(trunking)
                if text.strip().upper() in ("ALL", "1-4094", "1-4095"):
                    target["mode"], target["tagged_vlans"] = "tagged-all", []
                elif text.strip():  # "NONE" when none are allowed; blank when the output didn't say
                    target["tagged_vlans"] = [v for v in expand_vlan_list(text) if v != target["untagged_vlan"]]
            elif "access" in mode or "static access" in mode:
                target["mode"] = "access"
                target["untagged_vlan"] = _int(row.get("access_vlan"))
                target["tagged_vlans"] = []
    elif config and ios_style_config:
        _, parsed, _, _ = parse_ios_style_config(config)
        for name, cfg in parsed.items():
            target = _find(data["interfaces"], name)
            if target is not None:
                for key in ("mode", "untagged_vlan", "tagged_vlans", "lag"):
                    if key in cfg:
                        target[key] = cfg[key]
    return data


def _find(interfaces, name):
    wanted = normalise.interface_name(name)
    for key, value in interfaces.items():
        if normalise.interface_name(key) == wanted:
            return value
    return None


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _ios_version(text):
    match = re.search(r"Version\s+([\w.()]+)", text)
    return match.group(1).rstrip(",") if match else text
