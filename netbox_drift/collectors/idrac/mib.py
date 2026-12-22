"""
SNMP reading of a Dell iDRAC 9 (IDRAC-MIB-SMIv2, enterprise 674.10892.5), the fallback when Redfish can't be used.

The column numbers below were checked against an R650 on iDRAC 9 firmware 7.30. SNMP has no LLDP information for the
host's NICs and no link speeds, and power supplies and RAID controllers have no serial numbers there. Firmware and BIOS
columns are never read.
"""
import ipaddress

from ...engine import normalise
from .. import snmp
from .model import card_fqdd, empty_server, module_kind, port_fqdd

BASE = "1.3.6.1.4.1.674.10892.5"

SCALARS = {
    "systemServiceTag": f"{BASE}.1.3.2.0",
    "systemModelName": f"{BASE}.1.3.12.0",
    "chassisManufacturerName": f"{BASE}.4.300.10.1.8.1",
}

_CPU, _MEMORY, _NIC, _PSU = f"{BASE}.4.1100.30.1", f"{BASE}.4.1100.50.1", f"{BASE}.4.1100.90.1", f"{BASE}.4.600.12.1"
_CONTROLLER, _DISK = f"{BASE}.5.1.20.130.1.1", f"{BASE}.5.1.20.130.4.1"

NIC_COLUMNS = {
    "networkDeviceFQDD": f"{_NIC}.30",
    "networkDevicePermanentMACAddress": f"{_NIC}.16",
    "networkDeviceCurrentMACAddress": f"{_NIC}.15",
    "networkDeviceConnectionStatus": f"{_NIC}.4",  # 1 connected, 2 disconnected
    "networkDeviceProductName": f"{_NIC}.6",  # "Mellanox ConnectX-5 ... Adapter - E8:EB:D3:00:00:8A"
}

INVENTORY_COLUMNS = {
    "processorDeviceFQDD": f"{_CPU}.26",
    "processorDeviceManufacturerName": f"{_CPU}.8",
    "processorDeviceBrandName": f"{_CPU}.23",
    "processorDeviceCoreCount": f"{_CPU}.17",
    "memoryDeviceFQDD": f"{_MEMORY}.26",
    "memoryDeviceSize": f"{_MEMORY}.14",  # KB
    "memoryDeviceSpeed": f"{_MEMORY}.15",
    "memoryDeviceManufacturerName": f"{_MEMORY}.21",
    "memoryDevicePartNumberName": f"{_MEMORY}.22",
    "memoryDeviceSerialNumberName": f"{_MEMORY}.23",
    "powerSupplyFQDD": f"{_PSU}.15",
    "powerSupplyOutputWatts": f"{_PSU}.6",  # tenths of a watt
    "controllerName": f"{_CONTROLLER}.2",
    "controllerFQDD": f"{_CONTROLLER}.78",
    "physicalDiskManufacturer": f"{_DISK}.3",
    "physicalDiskProductID": f"{_DISK}.6",
    "physicalDiskSerialNo": f"{_DISK}.7",
    "physicalDiskCapacityInMB": f"{_DISK}.11",
    "physicalDiskPPID": f"{_DISK}.27",
    "physicalDiskFQDD": f"{_DISK}.54",
}

# The iDRAC answers MIB-2 about itself: its own port is the interface carrying the address it was polled on.
BMC_COLUMNS = {name: snmp.COLUMNS[name] for name in ("ifPhysAddress", "ifOperStatus", "ifHighSpeed", "ipAdEntIfIndex",
                                                      "ipAdEntNetMask")}

COLUMNS = {**NIC_COLUMNS, **INVENTORY_COLUMNS, **BMC_COLUMNS}


def collect_idrac_snmp(host, credential, secrets, timeout=30, light=False, inventory=True):
    columns = {**NIC_COLUMNS, **BMC_COLUMNS, **({} if light or not inventory else INVENTORY_COLUMNS)}
    raw = snmp.read_snmp_sync(host, credential, secrets, timeout, SCALARS, columns)
    return to_server_data(raw, host)


def _text(value):
    return snmp._text(value)


def _col(raw, name):
    return raw.get(name) or {}


def to_server_data(raw, host=""):
    data = empty_server()
    failed = raw.get("_failed") or {}
    data["facts"] = {"serial": _text(raw.get("systemServiceTag")).upper(), "model": _text(raw.get("systemModelName")),
                     "manufacturer": _text(raw.get("chassisManufacturerName")) or "Dell Inc.",
                     "management_ip": host if normalise.ip_host(host) else "",
                     "interfaces_complete": not any(name in failed for name in NIC_COLUMNS)}
    for index, fqdd in _col(raw, "networkDeviceFQDD").items():
        port = port_fqdd(_text(fqdd))
        if not port or port in data["ports"]:
            continue
        mac = snmp._mac(_col(raw, "networkDevicePermanentMACAddress").get(index)) or \
            snmp._mac(_col(raw, "networkDeviceCurrentMACAddress").get(index))
        status = _col(raw, "networkDeviceConnectionStatus").get(index)
        product = _text(_col(raw, "networkDeviceProductName").get(index)).rsplit(" - ", 1)[0]
        data["ports"][port] = {"mac": mac, "oper_status": "up" if status == 1 else "down" if status else "",
                               "description": "", "nic": product}
    data["bmc"] = _bmc(raw, host)
    inventory_read = any(name in raw or name in failed for name in INVENTORY_COLUMNS)
    data["inventory"] = _inventory(raw) + (_cards(data["ports"]) if inventory_read else [])
    data["notes"] = [f"SNMP: {name} could not be read ({error}); left out." for name, error in sorted(failed.items())]
    return data


def _cards(ports):
    """NIC cards in a slot or the OCP/LOM slot, from their ports: SNMP lists ports, not cards (no serial or part)."""
    cards = {}
    for fqdd, port in sorted(ports.items()):
        card = card_fqdd(fqdd)
        if card and module_kind(card) and card not in cards and port.get("nic"):
            cards[card] = {"name": card, "model": port["nic"], "description": port["nic"]}
    return list(cards.values())


def _bmc(raw, host):
    index = _col(raw, "ipAdEntIfIndex").get(host)
    if index is None:
        return None
    index = str(index)
    mask = _col(raw, "ipAdEntNetMask").get(host)
    try:
        address = str(ipaddress.ip_interface(f"{host}/{mask}")) if mask else ""
    except ValueError:
        address = ""
    oper = _col(raw, "ifOperStatus").get(index)
    speed = _col(raw, "ifHighSpeed").get(index)
    return {"mac": snmp._mac(_col(raw, "ifPhysAddress").get(index)),
            "oper_status": "up" if oper == 1 else "down" if oper else "",
            "speed_kbps": int(speed) * 1000 if speed else None, "address": address}


def _inventory(raw):
    items = []

    def rows(fqdd_column):
        for index, fqdd in sorted(_col(raw, fqdd_column).items()):
            name = _text(fqdd)
            if name:
                yield index, name

    def value(column, index):
        return _text(_col(raw, column).get(index))

    for index, name in rows("processorDeviceFQDD"):
        cores = _col(raw, "processorDeviceCoreCount").get(index)
        items.append({"name": name, "manufacturer": value("processorDeviceManufacturerName", index),
                      "description": value("processorDeviceBrandName", index) + (f", {cores} cores" if cores else "")})
    for index, name in rows("memoryDeviceFQDD"):
        size = int(_col(raw, "memoryDeviceSize").get(index) or 0) // (1024 * 1024)
        speed = _col(raw, "memoryDeviceSpeed").get(index)
        items.append({"name": name, "serial": value("memoryDeviceSerialNumberName", index).upper(),
                      "part_id": value("memoryDevicePartNumberName", index),
                      "manufacturer": value("memoryDeviceManufacturerName", index),
                      "description": " ".join(x for x in (f"{size} GB" if size else "",
                                                          f"{speed} MT/s" if speed else "") if x)})
    for index, name in rows("controllerFQDD"):
        items.append({"name": name, "description": value("controllerName", index)})
    for index, name in rows("physicalDiskFQDD"):
        capacity = int(_col(raw, "physicalDiskCapacityInMB").get(index) or 0) * 1024 * 1024
        size = f"{capacity / 1e12:.2f} TB" if capacity >= 1e12 else f"{capacity / 1e9:.0f} GB" if capacity else ""
        controller = name.rsplit(":", 1)[-1] if name.count(":") >= 2 else ""
        items.append({"name": name, "serial": value("physicalDiskSerialNo", index).upper(),
                      "part_id": value("physicalDiskPPID", index), "manufacturer": value("physicalDiskManufacturer", index),
                      "description": " ".join(x for x in (value("physicalDiskProductID", index), size) if x),
                      "parent_name": controller})
    for index, name in rows("powerSupplyFQDD"):
        watts = int(_col(raw, "powerSupplyOutputWatts").get(index) or 0) // 10
        items.append({"name": name, "description": f"{watts} W power supply" if watts else ""})
    return [{k: v for k, v in item.items() if v not in (None, "")} for item in items]
