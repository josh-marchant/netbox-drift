"""
SNMP collection for network devices: standard MIBs (IF, IP, ENTITY, LLDP, Q-BRIDGE, IEEE 802.3ad) plus vendor MIBs for
Dell OS6, Dell OS10 and Cisco IOS / IOS-XE. Used when CLI collection fails, and on its own for devices that only have an
SNMP credential.

_collect() walks the named columns below one at a time and returns plain Python values (int, bytes, str);
to_device_data() turns them into the same structure the CLI parsers produce, so whether a device was read over SSH or
SNMP doesn't change what Drift reports about it. Only what the device actually answered is reported: a column that
fails part-way is dropped as a whole rather than read as "nothing there".

What SNMP can't provide: the running configuration (no config compliance) and VRF-aware addresses (IP-MIB lists the
global table only).
"""
import asyncio
import ipaddress
import re

from ..engine import normalise
from .base import AuthenticationFailed, CollectorError, DependencyMissing
from .parsers.common import empty_device
from .parsers.dell import OS10_RESERVED_VLAN, normalise_os6_name, normalise_os10_name

SCALARS = {
    "sysDescr": "1.3.6.1.2.1.1.1.0",
    "sysObjectID": "1.3.6.1.2.1.1.2.0",
    "sysName": "1.3.6.1.2.1.1.5.0",
}

# Interface columns. Collection fails when any of these can't be read in full.
REQUIRED = {
    "ifDescr": "1.3.6.1.2.1.2.2.1.2",
    "ifType": "1.3.6.1.2.1.2.2.1.3",
    "ifAdminStatus": "1.3.6.1.2.1.2.2.1.7",
    "ifOperStatus": "1.3.6.1.2.1.2.2.1.8",
    "ifName": "1.3.6.1.2.1.31.1.1.1.1",
}

STANDARD = {
    "ifMtu": "1.3.6.1.2.1.2.2.1.4",
    "ifPhysAddress": "1.3.6.1.2.1.2.2.1.6",
    "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15",
    "ifAlias": "1.3.6.1.2.1.31.1.1.1.18",
    # IP-MIB: IPv4 table (index = address) and the newer table (index = type.length.address) for IPv6.
    "ipAdEntIfIndex": "1.3.6.1.2.1.4.20.1.2",
    "ipAdEntNetMask": "1.3.6.1.2.1.4.20.1.3",
    "ipAddressIfIndex": "1.3.6.1.2.1.4.34.1.3",
    "ipAddressType": "1.3.6.1.2.1.4.34.1.4",
    "ipAddressPrefix": "1.3.6.1.2.1.4.34.1.5",
    # ARP: the IPv4-only table (index = ifIndex.address) and the newer one (index = ifIndex.type.length.address),
    # which is all Dell OS6 fills in.
    "ipNetToMediaPhysAddress": "1.3.6.1.2.1.4.22.1.2",
    "ipNetToMediaType": "1.3.6.1.2.1.4.22.1.4",
    "ipNetToPhysicalPhysAddress": "1.3.6.1.2.1.4.35.1.4",
    "ipNetToPhysicalType": "1.3.6.1.2.1.4.35.1.6",
    # ENTITY-MIB
    "entPhysicalDescr": "1.3.6.1.2.1.47.1.1.1.1.2",
    "entPhysicalContainedIn": "1.3.6.1.2.1.47.1.1.1.1.4",
    "entPhysicalClass": "1.3.6.1.2.1.47.1.1.1.1.5",
    "entPhysicalParentRelPos": "1.3.6.1.2.1.47.1.1.1.1.6",
    "entPhysicalName": "1.3.6.1.2.1.47.1.1.1.1.7",
    "entPhysicalSoftwareRev": "1.3.6.1.2.1.47.1.1.1.1.10",
    "entPhysicalSerialNum": "1.3.6.1.2.1.47.1.1.1.1.11",
    "entPhysicalModelName": "1.3.6.1.2.1.47.1.1.1.1.13",
    "entPhysicalAssetID": "1.3.6.1.2.1.47.1.1.1.1.15",
    # LLDP-MIB. Dell OS10 never answers a request that reaches lldpRemSysCapSupported/Enabled or
    # lldpLocSysCapSupported, so these are walked with GETNEXT (see _GETNEXT_PREFIXES), which reads at most one entry
    # past the column, never a bulk that could run on into those objects.
    "lldpLocPortIdSubtype": "1.0.8802.1.1.2.1.3.7.1.2",
    "lldpLocPortId": "1.0.8802.1.1.2.1.3.7.1.3",
    "lldpLocPortDesc": "1.0.8802.1.1.2.1.3.7.1.4",
    "lldpRemChassisIdSubtype": "1.0.8802.1.1.2.1.4.1.1.4",
    "lldpRemChassisId": "1.0.8802.1.1.2.1.4.1.1.5",
    "lldpRemPortIdSubtype": "1.0.8802.1.1.2.1.4.1.1.6",
    "lldpRemPortId": "1.0.8802.1.1.2.1.4.1.1.7",
    "lldpRemPortDesc": "1.0.8802.1.1.2.1.4.1.1.8",
    "lldpRemSysName": "1.0.8802.1.1.2.1.4.1.1.9",
    # IEEE8023-LAG-MIB: the aggregator a port belongs to. OS6 reports the aggregator's ifIndex; OS10 reports an
    # internal ID, so its members are matched to aggregators by LACP actor admin key (= port-channel number).
    "dot3adAggActorAdminKey": "1.2.840.10006.300.43.1.1.1.1.6",
    "dot3adAggPortActorAdminKey": "1.2.840.10006.300.43.1.2.1.1.4",
    "dot3adAggPortSelectedAggID": "1.2.840.10006.300.43.1.2.1.1.12",
}

# BRIDGE-MIB / Q-BRIDGE-MIB: VLANs and port membership (bitmaps of bridge ports).
BRIDGE = {
    "dot1dBasePortIfIndex": "1.3.6.1.2.1.17.1.4.1.2",
    "dot1qVlanStaticName": "1.3.6.1.2.1.17.7.1.4.3.1.1",
    "dot1qVlanStaticEgressPorts": "1.3.6.1.2.1.17.7.1.4.3.1.2",
    "dot1qVlanStaticUntaggedPorts": "1.3.6.1.2.1.17.7.1.4.3.1.4",
}

DELL_OS6 = {
    # Dell-Vendor-MIB productIdentificationPerUnitTable (index = stack unit)
    "dellUnitBoardSerial": "1.3.6.1.4.1.674.10895.3000.1.2.100.8.1.2",
    "dellUnitServiceTag": "1.3.6.1.4.1.674.10895.3000.1.2.100.8.1.4",
    # DNOS-SWITCHING-MIB agentSwitchportConfigTable (index = ifIndex): the configured switchport mode
    "dnosSwitchportMode": "1.3.6.1.4.1.674.10895.5000.2.6132.1.1.1.2.8.37.1.2",
    "dnosSwitchportAccessVlan": "1.3.6.1.4.1.674.10895.5000.2.6132.1.1.1.2.8.37.1.3",
    "dnosSwitchportNativeVlan": "1.3.6.1.4.1.674.10895.5000.2.6132.1.1.1.2.8.37.1.4",
    "dnosSwitchportTrunkVlans": "1.3.6.1.4.1.674.10895.5000.2.6132.1.1.1.2.8.37.1.6",
    # DNOS routing interface table (index = ifIndex): primary address and mask. OS6 leaves ipAdEntTable empty and gives
    # ipAddressTable rows no prefix, so this is where the mask comes from.
    "dnosIpInterfaceAddress": "1.3.6.1.4.1.674.10895.5000.2.6132.1.1.2.2.3.1.3",
    "dnosIpInterfaceMask": "1.3.6.1.4.1.674.10895.5000.2.6132.1.1.2.2.3.1.4",
}

DELL_OS10 = {
    # DELLEMC-OS10-CHASSIS-MIB os10ChassisServiceTag (index = unit)
    "os10ChassisServiceTag": "1.3.6.1.4.1.674.11000.5000.100.4.1.1.3.1.7",
}

CISCO = {
    # CISCO-VTP-MIB (vtpVlanTable index = management domain.vid; trunk table index = ifIndex)
    "vtpVlanState": "1.3.6.1.4.1.9.9.46.1.3.1.1.2",
    "vtpVlanName": "1.3.6.1.4.1.9.9.46.1.3.1.1.4",
    "vlanTrunkPortVlansEnabled": "1.3.6.1.4.1.9.9.46.1.6.1.1.4",
    "vlanTrunkPortNativeVlan": "1.3.6.1.4.1.9.9.46.1.6.1.1.5",
    "vlanTrunkPortDynamicState": "1.3.6.1.4.1.9.9.46.1.6.1.1.13",
    "vlanTrunkPortDynamicStatus": "1.3.6.1.4.1.9.9.46.1.6.1.1.14",
    "vlanTrunkPortVlansEnabled2k": "1.3.6.1.4.1.9.9.46.1.6.1.1.17",
    "vlanTrunkPortVlansEnabled3k": "1.3.6.1.4.1.9.9.46.1.6.1.1.18",
    "vlanTrunkPortVlansEnabled4k": "1.3.6.1.4.1.9.9.46.1.6.1.1.19",
    # CISCO-VLAN-MEMBERSHIP-MIB vmVlan: access VLAN of static access ports (index = ifIndex)
    "vmVlan": "1.3.6.1.4.1.9.9.68.1.2.2.1.2",
    # CISCO-PAGP-MIB pagpGroupIfIndex: the port-channel a port belongs to (PAgP and LACP)
    "pagpGroupIfIndex": "1.3.6.1.4.1.9.9.98.1.1.1.1.8",
    # CISCO-CDP-MIB cdpCacheTable (index = ifIndex.deviceIndex)
    "cdpCacheAddressType": "1.3.6.1.4.1.9.9.23.1.2.1.1.3",
    "cdpCacheAddress": "1.3.6.1.4.1.9.9.23.1.2.1.1.4",
    "cdpCacheDeviceId": "1.3.6.1.4.1.9.9.23.1.2.1.1.6",
    "cdpCacheDevicePort": "1.3.6.1.4.1.9.9.23.1.2.1.1.7",
    "cdpCachePlatform": "1.3.6.1.4.1.9.9.23.1.2.1.1.8",
}

# Every column, for lookups by name (tests, raw captures).
COLUMNS = {**REQUIRED, **STANDARD, **BRIDGE, **DELL_OS6, **DELL_OS10, **CISCO}

DELL_OS6_PLATFORM, DELL_OS10_PLATFORM, CISCO_PLATFORM = "dell_os6", "dell_os10", "cisco_ios"

# Walked with GETNEXT rather than GETBULK (see the LLDP-MIB note above).
_GETNEXT_PREFIXES = ("1.0.8802.1.1.2.",)

# Most rows read from one column. Far more than a real switch holds; a column that reaches it counts as failed.
MAX_ROWS = 200_000

# Errors that mean the credential was refused (SNMPv3 reports): the next credential or address is worth trying.
_AUTH_ERRORS = ("auth", "unknown user", "unknown usm user", "wrong snmp pdu digest", "ciphertext is broken",
                "unsupported snmp security level", "unknown snmp security name", "unknown snmp community name")

# Columns that can only be read together with others: when one of those failed, using the column alone would report
# something wrong (broadcast addresses as IPs, invalid ARP entries, a MAC address shown as text), so it's left out too.
_NEEDS = {
    "ipAddressIfIndex": ("ipAddressType",),
    "ipNetToMediaPhysAddress": ("ipNetToMediaType",),
    "ipNetToPhysicalPhysAddress": ("ipNetToPhysicalType",),
    "lldpRemChassisId": ("lldpRemChassisIdSubtype",),
    "lldpRemPortId": ("lldpRemPortIdSubtype",),
}

# IANA ifType values; IF-MIB ifOperStatus notPresent
IF_OTHER, IF_LAG = 1, 161
OPER_NOT_PRESENT = 6
# ENTITY-MIB entPhysicalClass values
ENT_CHASSIS, ENT_POWER_SUPPLY, ENT_FAN, ENT_MODULE, ENT_PORT = 3, 6, 7, 9, 10

# Cisco interfaces that "show interfaces" (and so the CLI collector) doesn't list.
_CISCO_HIDDEN = re.compile(r"^(Null\d|StackPort|StackSub|unrouted)", re.I)


def detect_platform(sys_descr, sys_object_id=""):
    """Which vendor's MIBs and port names apply; CISCO_PLATFORM for any Cisco device (see cisco_platform)."""
    text = str(sys_descr or "")
    oid = str(sys_object_id or "")
    if "OS10" in text:
        return DELL_OS10_PLATFORM
    if re.match(r"Dell (EMC )?Networking N\d", text):  # "Dell Networking N3248P-ON, 6.8.1.9, Linux ..."
        return DELL_OS6_PLATFORM
    if oid.startswith("1.3.6.1.4.1.9.") or re.search(r"Cisco IOS", text):
        return CISCO_PLATFORM
    return ""


def cisco_platform(sys_descr):
    """The platform a Cisco device is reported as; "" (no opinion) when it names none of these, e.g. an ASA."""
    for pattern, platform in ((r"\bNX-OS\b", "cisco_nxos"), (r"\bIOS[ -]XR\b", "cisco_iosxr"),
                              (r"\bIOS\b", CISCO_PLATFORM)):
        if re.search(pattern, sys_descr):
            return platform
    return ""


def columns_for(platform):
    """The columns walked for a platform: the standard set plus that vendor's MIBs."""
    columns = {**REQUIRED, **STANDARD}
    if platform != CISCO_PLATFORM:
        columns.update(BRIDGE)  # Cisco keeps per-VLAN bridge data behind community@vlan contexts: use CISCO-VTP-MIB
    vendor = {DELL_OS6_PLATFORM: DELL_OS6, DELL_OS10_PLATFORM: DELL_OS10, CISCO_PLATFORM: CISCO}
    columns.update(vendor.get(platform, {}))
    return columns


# Collection -----------------------------------------------------------------------------------------------------------

def _hlapi():
    try:
        from pysnmp.hlapi.v3arch import asyncio as hlapi
    except ImportError:
        raise DependencyMissing("pysnmp is not installed. Install netbox-drift[snmp].") from None
    return hlapi


def _auth(hlapi, credential, secrets):
    if credential.type == "snmp_v2c":
        return hlapi.CommunityData(secrets.get("community", ""), mpModel=1)
    options = credential.options or {}
    auth_proto = {"md5": hlapi.usmHMACMD5AuthProtocol, "sha": hlapi.usmHMACSHAAuthProtocol,
                  "sha256": hlapi.usmHMAC192SHA256AuthProtocol}.get(options.get("auth_protocol", "sha"),
                                                                   hlapi.usmHMACSHAAuthProtocol)
    priv_proto = {"des": hlapi.usmDESPrivProtocol, "aes": hlapi.usmAesCfb128Protocol,
                  "aes128": hlapi.usmAesCfb128Protocol, "aes256": hlapi.usmAesCfb256Protocol}.get(
        options.get("priv_protocol", "aes"), hlapi.usmAesCfb128Protocol)
    return hlapi.UsmUserData(credential.login_username, authKey=secrets.get("auth_key") or None,
                             privKey=secrets.get("priv_key") or None, authProtocol=auth_proto,
                             privProtocol=priv_proto if secrets.get("priv_key") else hlapi.usmNoPrivProtocol)


def plain(value):
    """A pysnmp value as int, bytes or str (IP addresses dotted, OIDs as text); None for 'no such object'."""
    from pyasn1.type import univ
    from pysnmp.proto import rfc1902

    if type(value).__name__ in ("NoSuchObject", "NoSuchInstance", "EndOfMibView", "Null"):
        return None
    if isinstance(value, rfc1902.IpAddress):
        return value.prettyPrint()  # str() would give the four raw octets
    if isinstance(value, univ.ObjectIdentifier):
        return str(value)
    if isinstance(value, univ.OctetString):
        return bytes(value.asOctets())
    if isinstance(value, univ.Integer):
        return int(value)
    return value.prettyPrint()


async def read_snmp(host, credential, secrets, timeout, scalars, columns, required=()):
    """
    GET `scalars` ({name: oid}), then walk each column of `columns` ({name: oid}, or a callable given the scalar values
    that returns one). Returns {name: value} for scalars and {name: {index: value}} for columns, plus "_failed"
    ({name: error}) for columns that failed part-way and were dropped as a whole. A column in `required` that fails
    raises CollectorError.
    """
    hlapi = _hlapi()
    engine = hlapi.SnmpEngine()
    auth = _auth(hlapi, credential, secrets)
    port = int((credential.options or {}).get("port", 161))
    context = hlapi.ContextData()
    target = None

    async def get(names):
        error_indication, error_status, _, binds = await hlapi.get_cmd(
            engine, auth, target, context, *(hlapi.ObjectType(hlapi.ObjectIdentity(scalars[n])) for n in names))
        if error_indication:
            text = str(error_indication)
            if "timeout" in text.lower() or "no snmp response" in text.lower():
                raise AuthenticationFailed(f"SNMP: no response from {host} (wrong community or credentials, SNMP "
                                           f"disabled, or an ACL blocks this server)")
            if any(error in text.lower() for error in _AUTH_ERRORS):
                raise AuthenticationFailed(f"SNMP: {text}")
            raise CollectorError(f"SNMP: {text}")
        if error_status:
            raise CollectorError(f"SNMP error: {error_status.prettyPrint()}")
        return {name: plain(value) for name, (_, value) in zip(names, binds)}

    async def walk(oid, getnext):
        """One column. Returns (rows, error): rows maps the index suffix to a plain value."""
        rows, prefix, seen = {}, oid + ".", 0
        start = hlapi.ObjectType(hlapi.ObjectIdentity(oid))
        responses = hlapi.walk_cmd(engine, auth, target, context, start, lexicographicMode=False) if getnext else             hlapi.bulk_walk_cmd(engine, auth, target, context, 0, 25, start, lexicographicMode=False)
        async for error_indication, error_status, _, binds in responses:
            if error_indication or error_status:
                return rows, str(error_indication or error_status.prettyPrint())
            seen += len(binds)
            if seen > MAX_ROWS:
                return rows, f"more than {MAX_ROWS} rows"
            for name, value in binds:
                name = str(name)
                if not name.startswith(prefix):
                    continue
                converted = plain(value)
                if converted is not None:
                    rows[name[len(prefix):]] = converted
        return rows, None

    try:
        target = await hlapi.UdpTransportTarget.create((host, port), timeout=min(timeout or 10, 10), retries=1)
        raw = await get(list(scalars))
        raw["_failed"] = {}
        for name, oid in (columns(raw) if callable(columns) else columns).items():
            getnext = oid.startswith(_GETNEXT_PREFIXES)
            rows, error = await walk(oid, getnext)
            if error is not None and not getnext and not error.startswith("more than"):
                # A bulk response that runs past the column into objects the agent can't serve times out: retry the
                # column one entry at a time.
                rows, error = await walk(oid, True)
            if error is None:
                raw[name] = rows
            elif name in required:
                raise CollectorError(f"SNMP: reading {name} from {host} failed part-way ({error}).")
            else:
                raw["_failed"][name] = error  # dropped as a whole: partial data would look like missing data
    finally:
        engine.close_dispatcher()
    return raw


def read_snmp_sync(host, credential, secrets, timeout, scalars, columns, required=()):
    return asyncio.run(read_snmp(host, credential, secrets, timeout, scalars, columns, required))


async def _collect(host, credential, secrets, timeout):
    return await read_snmp(host, credential, secrets, timeout, SCALARS,
                           lambda raw: columns_for(detect_platform(_text(raw.get("sysDescr")), raw.get("sysObjectID"))),
                           REQUIRED)


def collect_snmp(host, credential, secrets, timeout=30):
    raw = asyncio.run(_collect(host, credential, secrets, timeout))
    return to_device_data(raw)


# Parsing --------------------------------------------------------------------------------------------------------------

def _text(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    return str(value).replace("\x00", "").strip()


def _int(value, default=None):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _mac(value):
    if isinstance(value, bytes):
        return normalise.mac(value.hex()) if len(value) == 6 else ""
    return normalise.mac(value)


def _bits(value, first=1):
    """Positions of the set bits in an SNMP bitmap (PortList / VLAN list), most significant bit first."""
    out = []
    for octet, byte in enumerate(value if isinstance(value, bytes) else b""):
        for bit in range(8):
            if byte & (0x80 >> bit):
                out.append(octet * 8 + bit + first)
    return out


def _col(raw, name):
    return raw.get(name) or {}


def _failed(raw, *names):
    """Whether any of these columns failed to read, as opposed to the device having nothing in them."""
    return any(name in (raw.get("_failed") or {}) for name in names)


def to_device_data(raw):
    platform = detect_platform(_text(raw.get("sysDescr")), raw.get("sysObjectID"))
    failed = raw.get("_failed") or {}
    raw = {k: v for k, v in raw.items() if not any(n in failed for n in _NEEDS.get(k, ()))}
    data = empty_device()
    names = _interface_names(raw, platform)
    data["interfaces"] = _interfaces(raw, platform, names)
    present = {n: e for n, e in data["interfaces"].items() if e.get("present") is not False}
    switchports_partial = _switchports(raw, platform, names, present)
    _lags(raw, platform, names, present)
    reserved = f"vlan{OS10_RESERVED_VLAN}" if platform == DELL_OS10_PLATFORM else None
    data["ips"] = [ip for ip in _ips(raw, names)  # not on interfaces that are left out or not compared
                   if ip["interface"] in data["interfaces"] and ip["interface"] != reserved]
    data["arp"] = _arp(raw, names)
    data["vlans"] = _vlans(raw, platform)
    data["neighbors"] = _lldp(raw, names, platform)
    seen = {normalise.interface_name(n["local_interface"]) for n in data["neighbors"]}
    data["neighbors"] += [n for n in _cdp(raw, names) if normalise.interface_name(n["local_interface"]) not in seen]
    data["facts"], data["inventory"] = _hardware(raw, platform, data["interfaces"])
    data["facts"]["interfaces_complete"] = True  # every interface column read in full, or collection failed
    data["notes"] = [f"SNMP: {name} could not be read ({error}); left out." for name, error in sorted(failed.items())]
    if switchports_partial:
        data["notes"].append("SNMP: the 802.1Q mode and VLANs of the ports that depend on those columns were left out.")
    data["notes"].append("Collected over SNMP: no running configuration, so config compliance was skipped.")
    return data


def _interface_names(raw, platform):
    """ifIndex -> the interface name the platform's CLI collector uses (so both paths name ports alike)."""
    names = {}
    if_name, if_descr = _col(raw, "ifName"), _col(raw, "ifDescr")
    for index in set(if_name) | set(if_descr):
        short, long = _text(if_name.get(index)), _text(if_descr.get(index))
        if platform == DELL_OS6_PLATFORM:
            name = normalise_os6_name(short or long)
        elif platform == DELL_OS10_PLATFORM:
            name = normalise_os10_name(short or long)
        elif platform == CISCO_PLATFORM:
            name = long or short  # ifDescr is the full name (GigabitEthernet1/0/1); ifName is abbreviated
        else:
            name = short or long
        if name:
            names[str(index)] = name
    return names


def _lag_members(raw, names):
    """{member ifIndex: aggregator ifIndex}."""
    aggregators = {str(k) for k in _col(raw, "dot3adAggActorAdminKey")}
    by_key = {}
    for index, key in _col(raw, "dot3adAggActorAdminKey").items():
        by_key.setdefault(_int(key), []).append(str(index))
    members = {}
    member_keys = _col(raw, "dot3adAggPortActorAdminKey")
    for index, selected in _col(raw, "dot3adAggPortSelectedAggID").items():
        selected = _int(selected, 0)
        if not selected:
            continue
        if str(selected) in aggregators:
            members[str(index)] = str(selected)
            continue
        candidates = by_key.get(_int(member_keys.get(index), 0)) or []
        if _int(member_keys.get(index), 0) and len(candidates) == 1:
            members[str(index)] = candidates[0]
    for index, group in _col(raw, "pagpGroupIfIndex").items():
        group = str(_int(group, 0))
        if group != "0" and group != str(index) and group in names:
            members.setdefault(str(index), group)
    return members


def _interfaces(raw, platform, names):
    types = _col(raw, "ifType")
    admin, oper = _col(raw, "ifAdminStatus"), _col(raw, "ifOperStatus")
    alias, mtu, speed, phys = _col(raw, "ifAlias"), _col(raw, "ifMtu"), _col(raw, "ifHighSpeed"), \
        _col(raw, "ifPhysAddress")
    lag_parents = set(_lag_members(raw, names).values())
    lags_unknown = _failed(raw, "dot3adAggActorAdminKey", "dot3adAggPortActorAdminKey", "dot3adAggPortSelectedAggID",
                           "ifAlias")
    interfaces = {}
    for index, name in names.items():
        if_type = _int(types.get(index), 0)
        if if_type == IF_OTHER:
            continue  # CPU and null interfaces
        if platform == CISCO_PLATFORM and _CISCO_HIDDEN.match(name):
            continue
        if platform == DELL_OS10_PLATFORM and name == f"vlan{OS10_RESERVED_VLAN}":
            interfaces[name] = {"present": False}  # the VLT interconnect VLAN: not compared, as in the CLI collector
            continue
        if _int(oper.get(index)) == OPER_NOT_PRESENT:
            # Unused stacking/breakout ports and empty slots: listed so a documented port isn't reported missing,
            # never reported as undocumented (as the CLI collectors record detached ports).
            interfaces[name] = {"present": False}
            continue
        up = _int(oper.get(index)) == 1
        if platform == DELL_OS6_PLATFORM and if_type == IF_LAG and index not in lag_parents and not up \
                and not _text(alias.get(index)):
            # OS6 lists all 128 port-channels; only configured ones (members, description or up) count.
            if lags_unknown:
                interfaces[name] = {"present": False}  # may be configured: neither missing nor undocumented
            continue
        entry = {"oper_status": "up" if up else "down"}
        if index in admin:
            entry["enabled"] = _int(admin[index]) == 1
        if index in alias and (_text(alias[index]) or platform not in (DELL_OS6_PLATFORM, DELL_OS10_PLATFORM)):
            # Dell CLI collection only reports configured descriptions; NAPALM (Cisco) reports empty ones too.
            entry["description"] = _text(alias[index])
        if _int(mtu.get(index)) and platform != DELL_OS6_PLATFORM:
            entry["mtu"] = _int(mtu[index])  # OS6 reports the maximum frame size, not the configured MTU
        if up and _int(speed.get(index)) and not (platform == DELL_OS6_PLATFORM and name.startswith("vlan")):
            entry["speed_kbps"] = _int(speed[index]) * 1000  # OS6 gives VLAN interfaces a placeholder 10 Mb/s
        mac = _mac(phys.get(index))
        if mac and platform != DELL_OS6_PLATFORM:
            entry["mac"] = mac  # OS6 ports all derive from the base MAC; its CLI collector doesn't report them
        interfaces[name] = entry
    return interfaces


def _switchports(raw, platform, names, interfaces):
    """
    802.1Q mode, untagged and tagged VLANs per port. Ports that need a column that failed get none of the three (not
    reported) rather than a guess. Returns whether any columns those values come from failed.
    """
    if platform == DELL_OS6_PLATFORM and (_col(raw, "dnosSwitchportMode") or _failed(raw, "dnosSwitchportMode")):
        return _dnos_switchports(raw, names, interfaces)
    if platform == CISCO_PLATFORM:
        return _cisco_switchports(raw, names, interfaces)
    return _bridge_switchports(raw, platform, names, interfaces)


def _set_vlans(entry, mode, untagged, tagged, every_vlan=False):
    if every_vlan:
        entry.update(mode="tagged-all", untagged_vlan=untagged, tagged_vlans=[])
    elif mode == "tagged":
        entry.update(mode="tagged", untagged_vlan=untagged,
                     tagged_vlans=sorted(v for v in set(tagged) if v != untagged))
    else:
        entry.update(mode="access", untagged_vlan=untagged, tagged_vlans=[])


def _all_vlans(vids):
    return set(range(2, 4094)) <= set(vids)  # every VLAN allowed: no explicit list configured


def _dnos_switchports(raw, names, interfaces):
    access, native, allowed = (_col(raw, "dnosSwitchportAccessVlan"), _col(raw, "dnosSwitchportNativeVlan"),
                               _col(raw, "dnosSwitchportTrunkVlans"))
    access_failed = _failed(raw, "dnosSwitchportAccessVlan")
    trunk_failed = _failed(raw, "dnosSwitchportNativeVlan", "dnosSwitchportTrunkVlans")
    general = []
    for index, mode in _col(raw, "dnosSwitchportMode").items():
        entry = interfaces.get(names.get(str(index), ""))
        if entry is None:
            continue
        mode = _int(mode)
        if mode == 1 and access_failed or mode == 2 and trunk_failed:
            continue
        if mode == 1:
            _set_vlans(entry, "access", _int(access.get(index), 1), [])
        elif mode == 2:
            untagged = _int(native.get(index), 1)
            vids = _bits(allowed.get(index))
            _set_vlans(entry, "tagged", untagged, vids, every_vlan=_all_vlans(vids))
        else:
            general.append(str(index))  # general mode: membership from Q-BRIDGE below
    if general:
        membership = _bridge_membership(raw, DELL_OS6_PLATFORM)
        for index in general:
            entry = interfaces.get(names.get(index, ""))
            if entry is not None and index in membership:
                _set_vlans(entry, *membership[index])
    return _failed(raw, "dnosSwitchportMode") or access_failed or trunk_failed or \
        bool(general) and _failed(raw, *MEMBERSHIP)


def _bridge_switchports(raw, platform, names, interfaces):
    for index, values in _bridge_membership(raw, platform).items():
        entry = interfaces.get(names.get(index, ""))
        if entry is not None:
            _set_vlans(entry, *values)
    return _failed(raw, *MEMBERSHIP)


# The columns _bridge_membership() needs, all of them.
MEMBERSHIP = ("dot1dBasePortIfIndex", "dot1qVlanStaticEgressPorts", "dot1qVlanStaticUntaggedPorts")


def _bridge_membership(raw, platform):
    """
    Q-BRIDGE static membership: per VLAN, bitmaps of the bridge ports that carry it and of those that send it
    untagged. Returns {ifIndex: (mode, untagged VLAN or "" for none, tagged VLANs)}; nothing when a column failed
    (without the untagged one, access ports would look like trunks).
    """
    if _failed(raw, *MEMBERSHIP):
        return {}
    port_if = {_int(port): str(index) for port, index in _col(raw, "dot1dBasePortIfIndex").items()}
    if not port_if:
        return {}
    untagged_ports = _col(raw, "dot1qVlanStaticUntaggedPorts")
    membership = {}
    for vid, egress in _col(raw, "dot1qVlanStaticEgressPorts").items():
        vid = _int(str(vid).split(".")[-1])
        if vid is None:
            continue
        untagged = set(_bits(untagged_ports.get(str(vid)) or untagged_ports.get(f"0.{vid}")))
        for port in _bits(egress):
            index = port_if.get(port)
            if index is None:
                continue
            record = membership.setdefault(index, {"untagged": None, "tagged": []})
            if port in untagged:
                record["untagged"] = vid
            else:
                record["tagged"].append(vid)
    result = {}
    for index, record in membership.items():
        if platform == DELL_OS10_PLATFORM and OS10_RESERVED_VLAN in record["tagged"]:
            continue  # the VLT interconnect carries every VLAN implicitly: not a configured trunk
        untagged = "" if record["untagged"] is None else record["untagged"]
        result[index] = ("tagged" if record["tagged"] else "access", untagged, record["tagged"])
    return result


# The allowed VLANs of a trunk, in four bitmaps: column -> its first VLAN.
_CISCO_VLAN_COLUMNS = (("vlanTrunkPortVlansEnabled", 0), ("vlanTrunkPortVlansEnabled2k", 1024),
                       ("vlanTrunkPortVlansEnabled3k", 2048), ("vlanTrunkPortVlansEnabled4k", 3072))
# vlanTrunkPortDynamicState values: configured as a trunk (the others are off, desirable and auto)
TRUNK_ON, TRUNK_ON_NO_NEGOTIATE = 1, 5


def _cisco_vlan_list(raw, index):
    vids = []
    for column, base in _CISCO_VLAN_COLUMNS:
        vids += [v for v in _bits(_col(raw, column).get(index), first=base) if 1 <= v <= 4094]
    return vids


def _cisco_switchports(raw, names, interfaces):
    """
    vlanTrunkPortDynamicStatus is operational: a trunk whose link is down is "not trunking", and vmVlan then gives its
    unused access VLAN. vlanTrunkPortDynamicState is the configured mode, as in the CLI's "Administrative Mode".
    """
    trunking, state = _col(raw, "vlanTrunkPortDynamicStatus"), _col(raw, "vlanTrunkPortDynamicState")
    native, access = _col(raw, "vlanTrunkPortNativeVlan"), _col(raw, "vmVlan")
    mode_failed = _failed(raw, "vlanTrunkPortDynamicStatus", "vlanTrunkPortDynamicState")
    trunk_failed = _failed(raw, "vlanTrunkPortNativeVlan", *(column for column, _ in _CISCO_VLAN_COLUMNS))
    for index, name in names.items():
        entry = interfaces.get(name)
        if entry is None:
            continue
        # Configured as a trunk, and a switchport (vmVlan has no row for routed ports, whose old trunk mode stays).
        down_trunk = _int(state.get(index)) in (TRUNK_ON, TRUNK_ON_NO_NEGOTIATE) and index in access
        if _int(trunking.get(index)) == 1 or down_trunk:
            if trunk_failed:
                continue
            vids = _cisco_vlan_list(raw, index)
            _set_vlans(entry, "tagged", _int(native.get(index), 1), vids, every_vlan=_all_vlans(vids))
        elif index in access and not mode_failed:
            _set_vlans(entry, "access", _int(access[index], 1), [])
    return mode_failed or trunk_failed or _failed(raw, "vmVlan")


def _lags(raw, platform, names, interfaces):
    for member, aggregator in _lag_members(raw, names).items():
        entry, parent = interfaces.get(names.get(member, "")), names.get(aggregator)
        if entry is None or not parent:
            continue
        number = re.search(r"(\d+)$", parent)
        # The CLI collectors name the parent as the configuration does (channel-group N -> Port-channelN).
        entry["lag"] = f"Port-channel{number.group(1)}" if number and platform in (
            DELL_OS6_PLATFORM, DELL_OS10_PLATFORM) else parent


def _dotted(value):
    if isinstance(value, bytes) and len(value) == 4:
        return ".".join(str(b) for b in value)
    return _text(value)


def _ips(raw, names):
    found = {}  # (interface, address) -> entry, so the two tables don't report an address twice

    def add(index, address, prefix):
        name = names.get(str(index))
        try:
            value = ipaddress.ip_interface(f"{address}/{prefix}")
        except ValueError:
            return
        if not name or value.ip.is_link_local or value.ip.is_loopback:
            return
        found.setdefault((name, str(value.ip)), {"interface": name, "address": str(value), "vrf": None})

    masks = _col(raw, "ipAdEntNetMask")
    for address, index in _col(raw, "ipAdEntIfIndex").items():
        if masks.get(address):
            add(index, address, _dotted(masks[address]))
    # The newer table: index "<type>.<length>.<address octets>" (1 = IPv4, 2 = IPv6); the prefix length is the last
    # component of the ipAddressPrefix pointer, or "0.0" when the agent gives none (OS6: mask from DNOS below).
    dnos = {str(i): _dotted(m) for i, m in _col(raw, "dnosIpInterfaceMask").items()}
    dnos_addresses = {str(i): _dotted(a) for i, a in _col(raw, "dnosIpInterfaceAddress").items()}
    prefixes, types = _col(raw, "ipAddressPrefix"), _col(raw, "ipAddressType")
    for suffix, index in _col(raw, "ipAddressIfIndex").items():
        parts = str(suffix).split(".")
        if _int(types.get(suffix), 1) != 1:
            continue  # anycast / broadcast entries
        try:
            octets = bytes(int(p) for p in parts[2:])
            address = ipaddress.ip_address(octets)
        except ValueError:
            continue
        length = _int(str(prefixes.get(suffix, "")).rsplit(".", 1)[-1], 0)
        pointer_ok = str(prefixes.get(suffix, "")) not in ("", "0.0") and 0 < length <= address.max_prefixlen
        if pointer_ok:
            add(index, address, length)
        elif dnos_addresses.get(str(index)) == str(address) and dnos.get(str(index)):
            add(index, address, dnos[str(index)])
    return list(found.values())


def _arp(raw, names):
    entries = {}
    types = _col(raw, "ipNetToMediaType")
    for suffix, mac in _col(raw, "ipNetToMediaPhysAddress").items():
        parts = str(suffix).split(".")
        if len(parts) != 5 or _int(types.get(suffix), 3) == 2:  # 2 = invalid
            continue
        mac = _mac(mac)
        if mac:
            entries[".".join(parts[1:])] = {"address": ".".join(parts[1:]), "mac": mac,
                                            "interface": names.get(parts[0], "")}
    types = _col(raw, "ipNetToPhysicalType")
    for suffix, mac in _col(raw, "ipNetToPhysicalPhysAddress").items():
        parts = str(suffix).split(".")  # ifIndex.type.length.address
        if len(parts) != 7 or parts[1] != "1" or _int(types.get(suffix), 3) == 2:
            continue  # IPv4 only (the CLI collectors read the ARP table); 2 = invalid
        address, mac = ".".join(parts[3:]), _mac(mac)
        if mac and address not in entries:
            entries[address] = {"address": address, "mac": mac, "interface": names.get(parts[0], "")}
    return list(entries.values())


def _vlans(raw, platform):
    vlans = {}
    if platform == CISCO_PLATFORM and _col(raw, "vtpVlanName"):
        states = _col(raw, "vtpVlanState")
        for suffix, name in _col(raw, "vtpVlanName").items():
            vid = _int(str(suffix).split(".")[-1])
            if vid is None or 1002 <= vid <= 1005 or _int(states.get(suffix), 1) != 1:
                continue  # 1002-1005: legacy FDDI/Token Ring VLANs IOS always lists
            vlans[vid] = _text(name)
        return vlans
    for vid, name in _col(raw, "dot1qVlanStaticName").items():
        vid, name = _int(vid), _text(name)
        if vid is None:
            continue
        if platform == DELL_OS10_PLATFORM:
            if vid == OS10_RESERVED_VLAN:
                continue
            if name.lower() == f"vlan{vid}":
                name = ""  # OS10 reports the VLAN interface's name here, not the VLAN's name
        if platform == DELL_OS6_PLATFORM and vid == 1 and name.lower() == "default":
            continue  # the built-in default VLAN, which OS6's configuration (and its CLI collector) never lists
        vlans[vid] = name
    return vlans


# LLDP ID subtypes that carry a MAC or a network address (chassis IDs and port IDs number them differently).
_CHASSIS_MAC, _CHASSIS_ADDRESS, _PORT_MAC, _PORT_ADDRESS = 4, 5, 3, 4


def _lldp_id(subtype, value, chassis):
    """A chassis or port ID as text: MACs normalised, network addresses as IPs, names as sent."""
    subtype = _int(subtype)
    if subtype == (_CHASSIS_MAC if chassis else _PORT_MAC):
        return _mac(value) or _text(value)
    if subtype == (_CHASSIS_ADDRESS if chassis else _PORT_ADDRESS) and isinstance(value, bytes) \
            and len(value) in (5, 17):
        try:
            return str(ipaddress.ip_address(value[1:]))  # first octet: IANA address family
        except ValueError:
            pass
    return _text(value)


def _lldp(raw, names, platform):
    # Local ports: lldpLocPortNum is the ifIndex on OS6 and most IOS releases, an internal number on OS10 (whose
    # port ID is the interface name). Prefer a port ID or description that names an interface.
    by_name = {normalise.interface_name(n): n for n in names.values()}
    ids, descs = _col(raw, "lldpLocPortId"), _col(raw, "lldpLocPortDesc")
    local_ports = {}
    for num in set(ids) | set(descs):
        for candidate in (_text(ids.get(num)), _text(descs.get(num))):
            key = normalise.interface_name(_cli_name(candidate, platform)) if candidate else ""
            if key in by_name:
                local_ports[str(num)] = by_name[key]
                break
        else:
            if str(num) in names:
                local_ports[str(num)] = names[str(num)]

    chassis_sub, chassis = _col(raw, "lldpRemChassisIdSubtype"), _col(raw, "lldpRemChassisId")
    port_sub, port_ids = _col(raw, "lldpRemPortIdSubtype"), _col(raw, "lldpRemPortId")
    port_desc, sys_names = _col(raw, "lldpRemPortDesc"), _col(raw, "lldpRemSysName")
    by_port = {}
    for suffix in sorted(set(chassis) | set(port_ids) | set(sys_names),
                         key=lambda s: [_int(p, 0) for p in str(s).split(".")]):
        parts = str(suffix).split(".")
        if len(parts) < 3:
            continue
        local = local_ports.get(parts[1]) or names.get(parts[1])
        if not local:
            continue
        system = _text(sys_names.get(suffix))
        if system.lower() == "not advertised":
            system = ""  # what OS10 records when the neighbour sends no name
        neighbour = {
            "local_interface": local, "protocol": "lldp",
            "remote_system": system,
            "remote_port": _lldp_id(port_sub.get(suffix), port_ids.get(suffix), chassis=False),
            "remote_chassis_id": _lldp_id(chassis_sub.get(suffix), chassis.get(suffix), chassis=True),
            "remote_port_description": _text(port_desc.get(suffix))[:200],
        }
        current = by_port.get(local)
        if current is None or (neighbour["remote_system"] and not current["remote_system"]):
            by_port[local] = neighbour  # one per port, preferring a neighbour that sends its name
    return list(by_port.values())


def _cli_name(name, platform):
    if platform == DELL_OS6_PLATFORM:
        return normalise_os6_name(name)
    if platform == DELL_OS10_PLATFORM:
        return normalise_os10_name(name)
    return name


def _cdp(raw, names):
    neighbours, seen = [], set()
    addr_types, addresses = _col(raw, "cdpCacheAddressType"), _col(raw, "cdpCacheAddress")
    ports, platforms = _col(raw, "cdpCacheDevicePort"), _col(raw, "cdpCachePlatform")
    for suffix, device_id in _col(raw, "cdpCacheDeviceId").items():
        local = names.get(str(suffix).split(".")[0])
        if not local or local in seen:
            continue
        seen.add(local)
        address = addresses.get(suffix)
        mgmt = ""
        if _int(addr_types.get(suffix)) == 1 and isinstance(address, bytes) and len(address) == 4:
            mgmt = str(ipaddress.IPv4Address(address))
        neighbours.append({
            "local_interface": local, "protocol": "cdp",
            "remote_system": _text(device_id).split(".")[0].split("(")[0],
            "remote_port": _text(ports.get(suffix)), "remote_mgmt_ip": mgmt,
            "remote_description": _text(platforms.get(suffix))[:200],
        })
    return neighbours


def _entities(raw):
    columns = {"descr": "entPhysicalDescr", "parent": "entPhysicalContainedIn", "cls": "entPhysicalClass",
               "pos": "entPhysicalParentRelPos", "name": "entPhysicalName", "sw": "entPhysicalSoftwareRev",
               "serial": "entPhysicalSerialNum", "model": "entPhysicalModelName", "asset": "entPhysicalAssetID"}
    rows = {}
    for key, column in columns.items():
        for index, value in _col(raw, column).items():
            rows.setdefault(str(index), {"index": _int(index, 0)})[key] = \
                _int(value, 0) if key in ("parent", "cls", "pos") else _text(value)
    return sorted(rows.values(), key=lambda r: r["index"])


def _version(sys_descr):
    match = re.search(r"Version\s+([\w.()]+)", sys_descr)  # Cisco: "..., Version 17.9.4a, RELEASE SOFTWARE"
    return match.group(1).rstrip(",") if match else normalise.version_string(sys_descr)


def _hardware(raw, platform, interfaces):
    """(facts, inventory) in the shape each platform's CLI collector produces."""
    sys_descr = _text(raw.get("sysDescr"))
    hostname = _text(raw.get("sysName"))
    entities = _entities(raw)
    chassis = [e for e in entities if e.get("cls") == ENT_CHASSIS]
    first = chassis[0] if chassis else {}
    facts = {"hostname": hostname, "model": first.get("model", ""), "os_version": _version(sys_descr),
             "description": sys_descr[:200]}
    inventory = []

    if platform == DELL_OS6_PLATFORM:
        tags = {_int(u): _text(t) for u, t in _col(raw, "dellUnitServiceTag").items() if _text(t)}
        boards = {_int(u): _text(s) for u, s in _col(raw, "dellUnitBoardSerial").items() if _text(s)}
        # Every ENTITY chassis row carries the management unit's board serial: that identifies the unit whose service
        # tag 'show system id' (and so the CLI collector) reports for the switch.
        manager = next((u for u, s in boards.items() if s == first.get("serial")), min(tags) if tags else None)
        if len(tags) > 1 and _failed(raw, "dellUnitBoardSerial", "entPhysicalSerialNum"):
            manager = None  # which unit manages the stack isn't known: no serial rather than another unit's
        facts.update(serial=tags.get(manager, ""), vendor="Dell", platform=DELL_OS6_PLATFORM, unit_serials=tags,
                     model=first.get("model", "").replace("Dell EMC Networking ", "").replace("Dell Networking ", ""))
        if boards.get(manager):
            inventory.append({"name": "Unit 1", "serial": boards[manager], "part_id": facts["model"],
                              "description": "Chassis board serial"})
        return facts, inventory

    if platform == DELL_OS10_PLATFORM:
        tag = next((_text(t) for t in _col(raw, "os10ChassisServiceTag").values() if _text(t)), "") or \
            first.get("asset", "")
        # Without the service tag column, the chassis entity's serial (a part number) would look like a hardware swap.
        fallback = "" if _failed(raw, "os10ChassisServiceTag") else first.get("serial", "")
        facts.update(serial=tag or fallback, vendor="Dell", platform=DELL_OS10_PLATFORM,
                     os_version=first.get("sw") or facts["os_version"])
        model = facts["model"]
        for entity in entities:
            if entity.get("cls") != ENT_MODULE or not entity.get("serial") or entity.get("serial") == \
                    first.get("serial"):
                continue  # the "Interface Module" is the chassis board itself, under the chassis serial
            item = _os10_part(entity, model)
            if item:
                inventory.append(item)
        return facts, inventory

    if platform == CISCO_PLATFORM:
        facts.update(vendor="Cisco", platform=cisco_platform(sys_descr), hostname=hostname.split(".")[0])
        units = {}
        for entity in chassis:
            match = re.search(r"(?:Switch|Unit)\s*(\d+)", entity.get("name", ""), re.I)
            if match and entity.get("serial"):
                units[int(match.group(1))] = entity["serial"]
        if len(units) > 1:
            facts["unit_serials"] = units
    facts["serial"] = first.get("serial", "")
    for entity in entities:
        serial = entity.get("serial", "")
        if not serial or serial == facts["serial"] or entity.get("cls") not in (
                ENT_CHASSIS, ENT_POWER_SUPPLY, ENT_FAN, ENT_MODULE, ENT_PORT):
            continue
        port = _find(interfaces, entity.get("name", ""))
        if port is not None and (entity.get("descr") or entity.get("model")):
            port["media"] = (entity.get("descr") or entity.get("model"))[:100]  # transceiver in that port
        inventory.append({"name": entity.get("name", "")[:64], "serial": serial,
                          "part_id": entity.get("model", ""), "description": entity.get("descr", "")[:200]})
    return facts, inventory


def _os10_part(entity, model):
    """
    A fan tray or PSU named and numbered as 'show inventory' lists it (S4148F-ON-PWR-1-AC, part 0JR94P,
    serial CN-0JR94P-DED00-328-00TZ), so SNMP and CLI collections report the same NetBox inventory items.
    """
    descr = entity.get("descr", "")
    number = re.search(r"(\d+)\s*$", entity.get("name", "") or descr)
    ppid = re.sub(r"[^A-Z0-9]", "", entity.get("serial", "").upper())
    serial = f"{ppid[:2]}-{ppid[2:8]}-{ppid[8:13]}-{ppid[13:16]}-{ppid[16:]}" if len(ppid) == 20 else \
        entity.get("serial", "")
    part = ppid[2:8] if len(ppid) == 20 else entity.get("model", "")
    if not number:
        return None
    if re.search(r"power supply", descr, re.I):
        current = "DC" if re.search(r"\bDC\b", entity.get("model", "")) else "AC"
        name = f"{model}-PWR-{number.group(1)}-{current}"
    elif re.search(r"fan", descr, re.I):
        name = f"{model}-FANTRAY-{number.group(1)}"
    else:
        name = entity.get("name", "")
    return {"name": name[:64], "part_id": part, "serial": serial, "description": "Unit 1 part"}


def _find(interfaces, name):
    wanted = normalise.interface_name(name)
    if not wanted:
        return None
    for key, value in interfaces.items():
        if normalise.interface_name(key) == wanted:
            return value
    return None
