"""
What an iDRAC reports, whichever way it was read (Redfish or SNMP), and how that becomes observations.

Both transports fill the same structure (empty_server()):

    facts      serial (service tag), model, manufacturer, management_ip, interfaces_complete
    ports      {port FQDD: {mac, oper_status, speed_kbps, description, nic}}   physical NIC ports
    bmc        {mac, oper_status, speed_kbps, address ("a.b.c.d/len")} or None   the iDRAC's own port
    inventory  [{name (FQDD), serial, part_id, manufacturer, model, description, parent_name}]
    neighbors  [{local_interface (port FQDD, or BMC_NAME), protocol, remote_system, remote_port, remote_chassis_id,
                 remote_mgmt_ip}]
    notes      [text]

Ports are keyed by their physical FQDD (NIC.Slot.1-1): a port split into partitions (NPAR) is one port, reported once.
Parts that sit in a bay (power supplies, NIC cards, RAID and BOSS controllers; module_kind()) are reported as modules,
which the engine places in the matching NetBox module bay, or treats as inventory items when the server has none.
Firmware versions are never collected.
"""
import re

from ...engine import normalise

BMC_NAME = "iDRAC"
BMC_NAMES = ["iDRAC", "iDRAC9", "iDRAC 9", "iDRAC.Embedded.1"]

# Names an interface can be given when Drift renames an ESXi-named one (vmnicN) to the iDRAC's name.
NAME_STYLES = ("description", "device_type", "fqdd")

_PORT = re.compile(r"^NIC\.([A-Za-z]+)\.(\d+)-(\d+)(?:-(\d+))?$")
_CARD = re.compile(r"^NIC\.(Slot|Integrated)\.(\d+)$", re.I)
_RAID = re.compile(r"^RAID\.(SL|Integrated|Mezzanine|Slot|Front)\.(\d+)(?:-\d+)*$", re.I)
_PSU = re.compile(r"^PSU\.Slot\.(\d+)$", re.I)
_BOSS = re.compile(r"^(?:AHCI|BOSS)\.(?:SL|Slot|Embedded|Integrated)\.(\d+)(?:-\d+)*$", re.I)


def module_kind(fqdd):
    """
    (bay kind, slot number or None) for a part that sits in a module bay, else None. Bay kinds: psu, pcie (a PCIe
    slot), integrated (the OCP/LOM NIC slot), raid (the dedicated PERC slot), boss.
    """
    fqdd = str(fqdd or "").strip()
    if match := _PSU.match(fqdd):
        return "psu", int(match.group(1))
    if match := _CARD.match(fqdd):
        return ("pcie" if match.group(1).lower() == "slot" else "integrated"), int(match.group(2))
    if fqdd.upper().startswith("BOSS.") and (match := _BOSS.match(fqdd)):
        return "boss", None
    if match := _RAID.match(fqdd):
        return ("pcie", int(match.group(2))) if match.group(1).lower() == "slot" else ("raid", None)
    return None


def card_fqdd(fqdd):
    """The NIC card a port belongs to: NIC.Slot.1-2-1 -> NIC.Slot.1; '' for anything else."""
    match = _PORT.match(str(fqdd or "").strip())
    return f"NIC.{match.group(1)}.{match.group(2)}" if match else ""


def empty_server():
    return {"facts": {}, "ports": {}, "bmc": None, "inventory": [], "neighbors": [], "notes": []}


def port_fqdd(fqdd):
    """
    The physical port an FQDD names: NIC.Slot.1-1-1 (port 1, partition 1) and NIC.Slot.1-1 are both NIC.Slot.1-1.
    '' for anything that isn't an Ethernet NIC port (FC.*, InfiniBand.*, malformed).
    """
    match = _PORT.match(str(fqdd or "").strip())
    if not match:
        return ""
    kind, card, port, _ = match.groups()
    return f"NIC.{kind}.{card}-{port}"


def partition(fqdd):
    """The partition number of a partition FQDD (NIC.Slot.1-1-2 -> 2); 1 when the FQDD names the port itself."""
    match = _PORT.match(str(fqdd or "").strip())
    return int(match.group(4)) if match and match.group(4) else 1


def _clean_description(description):
    text = re.sub(r"\s+Partition\s+\d+$", "", str(description or "").strip(), flags=re.I)
    return re.sub(r"\s+", " ", text)


def port_names(fqdd, description=""):
    """
    {style: name} for a port: 'description' is Dell's own name ("NIC in Slot 1 Port 1"), 'device_type' the style the
    NetBox device type library uses for PowerEdge servers ("Ethernet Slot1/1", "Ethernet Int/1", "Gig-E 1"),
    'fqdd' the FQDD (NIC.Slot.1-1).

    Dell's name is worked out from the FQDD the way the iDRAC writes it, so Redfish and SNMP (which has no description)
    give the same names; the iDRAC's own description is only used for kinds not listed here. Dell numbers embedded
    ports as separate one-port NICs: NIC.Embedded.2-1 is "Embedded NIC 1 Port 2".
    """
    port = port_fqdd(fqdd) or str(fqdd or "")
    match = _PORT.match(port)
    names = {"fqdd": port}
    dell = _clean_description(description)
    if match:
        kind, card, number, _ = match.groups()
        kind = kind.lower()
        if kind == "slot":
            names["description"] = f"NIC in Slot {card} Port {number}"
            names["device_type"] = f"Ethernet Slot{card}/{number}"
        elif kind == "integrated":
            names["description"] = f"Integrated NIC {card} Port {number}"
            names["device_type"] = f"Ethernet Int/{number}" if card == "1" else f"Ethernet Int{card}/{number}"
        elif kind == "embedded":
            names["description"] = f"Embedded NIC 1 Port {card}"
            names["device_type"] = f"Gig-E {card}"
        elif kind == "mezzanine":
            names["description"] = f"NIC in Mezzanine {card} Port {number}"
            names["device_type"] = f"Ethernet Mezz{card}/{number}"
    names.setdefault("description", dell or port)
    names.setdefault("device_type", names["description"])
    return names


def alternative_names(fqdd, description="", first_style="description"):
    """
    Every name a NetBox interface for this port could have, the chosen style first: the three styles plus spellings
    seen in practice ("Integrated NIC 1 Port 1-1", "Embedded NIC 1", "NIC Slot 1 Port 1") and the partition FQDD.
    """
    styles = port_names(fqdd, description)
    port = styles["fqdd"]
    names = [styles.get(first_style) or styles["description"], styles["description"], styles["device_type"], port,
             _clean_description(description)]
    match = _PORT.match(port)
    if match:
        kind, card, number, _ = match.groups()
        kind = kind.lower()
        if kind == "slot":
            names += [f"NIC Slot {card} Port {number}", f"NIC Slot{card}/{number}", f"Slot {card} Port {number}"]
        elif kind == "integrated":
            names += [f"Integrated NIC {card} Port {number}", f"Integrated NIC {card} Port {number}-1"]
        elif kind == "embedded":
            names += [f"Embedded NIC {card}", f"Embedded NIC 1 Port {card}", f"Embedded NIC {card} Port 1"]
        names.append(f"{port}-1")
    return list(dict.fromkeys(n for n in names if n))


def server_observations(ref, data, device=None, options=None):
    """The structure above -> observations. `device` is the NetBox device the iDRAC was reached for."""
    options = options or {}
    style = options.get("name_style") or "description"
    rename = options.get("esxi_names") == "rename"
    facts = data.get("facts") or {}
    observations = []

    serial = str(facts.get("serial") or "").strip().upper()
    key = {"serial": serial} if serial and not facts.get("serial_conflict") else \
        ({"management_ip": facts["management_ip"]} if facts.get("management_ip") else {"name": getattr(device, "name", "")})
    device_data = {k: facts[k] for k in ("serial", "model", "manufacturer", "management_ip")
                   if facts.get(k) not in (None, "")}
    if device is not None and device.name:
        device_data["name"] = device.name  # a fallback for matching; never compared
    if "interfaces_complete" in facts:
        device_data["interfaces_complete"] = bool(facts["interfaces_complete"])
    observations.append({"type": "device", "ref": ref, "key": key, "data": device_data})

    for index, (fqdd, port) in enumerate(sorted((data.get("ports") or {}).items())):
        names = alternative_names(fqdd, port.get("description"), style)
        payload = {"mac": normalise.mac(port.get("mac")), "oper_status": port.get("oper_status"),
                   "names": names, "nic": str(port.get("nic") or "")[:100]}
        if port.get("oper_status") == "up" and port.get("speed_kbps"):
            payload["speed_kbps"] = int(port["speed_kbps"])
        if rename:
            payload["preferred_name"] = port_names(fqdd, port.get("description"))[style]
        observations.append({"type": "interface", "ref": f"{ref}p{index}", "parent": ref, "key": {"name": fqdd},
                             "data": {k: v for k, v in payload.items() if v not in (None, "", [])}})

    bmc = data.get("bmc")
    if bmc:
        payload = {"mac": normalise.mac(bmc.get("mac")), "oper_status": bmc.get("oper_status"), "names": BMC_NAMES,
                   "mgmt_only": True}
        if bmc.get("oper_status") == "up" and bmc.get("speed_kbps"):
            payload["speed_kbps"] = int(bmc["speed_kbps"])
        observations.append({"type": "interface", "ref": f"{ref}bmc", "parent": ref, "key": {"name": BMC_NAME},
                             "data": {k: v for k, v in payload.items() if v not in (None, "", [])}})
        if bmc.get("address"):
            observations.append({"type": "ip_address", "parent": f"{ref}bmc", "key": {"address": bmc["address"]},
                                 "data": {"status": "active"}})

    if options.get("collect_neighbors", True):
        seen = set()
        for neighbor in data.get("neighbors") or []:
            local = neighbor.get("local_interface")
            if not local or local in seen:
                continue
            seen.add(local)
            payload = {k: v for k, v in neighbor.items() if k != "local_interface" and v}
            observations.append({"type": "neighbor", "parent": ref, "key": {"local_interface": local},
                                 "data": payload})

    if options.get("collect_inventory", True):
        seen = set()
        for item in data.get("inventory") or []:
            name = str(item.get("name") or "")[:64]
            if not name or name in seen:
                continue
            seen.add(name)
            payload = {k: v for k, v in item.items() if k not in ("name", "model") and v not in (None, "")}
            kind = module_kind(name)
            if kind is None:
                observations.append({"type": "inventory_item", "parent": ref, "key": {"name": name},
                                     "data": payload})
                continue
            # A module in the server's bay of that kind (the engine finds or adds the bay).
            payload.pop("parent_name", None)
            payload["bay_kind"] = kind[0]
            if kind[1] is not None:
                payload["slot"] = kind[1]
            if item.get("model"):
                payload["model"] = str(item["model"])[:100]
            observations.append({"type": "module", "parent": ref, "key": {"name": name}, "data": payload})
    return observations
