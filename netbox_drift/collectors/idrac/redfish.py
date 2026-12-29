"""
Redfish (HTTPS REST) reading of a Dell iDRAC 9.

Read-only GETs with HTTP basic authentication. No Redfish session is created: on iDRAC 9 7.x a session login
(POST SessionService/Sessions) can take over a minute and still leave a session behind when it times out, using up one of
the iDRAC's few session slots. Collections are read with $expand=*($levels=1) when the service supports it (iDRAC 9 4.x
and later), so a server takes about 20 requests.

Proxies from the environment are never used: iDRACs sit on the out-of-band network, not behind the web proxy.
"""
import ipaddress
import re
import warnings
from urllib.parse import unquote, urljoin, urlsplit

from ...engine import normalise
from ...secrets import sanitise
from ..base import AuthenticationFailed, CollectorError
from .model import BMC_NAME, empty_server, partition, port_fqdd

SYSTEM = "/redfish/v1/Systems/System.Embedded.1"
CHASSIS = "/redfish/v1/Chassis/System.Embedded.1"
MANAGER = "/redfish/v1/Managers/iDRAC.Embedded.1"
EXPAND = "$expand=*($levels=1)"

# Limits on what one iDRAC can make the collector read; a real server needs a small fraction of each.
MAX_BODY = 16 * 1024 * 1024  # bytes in one response, decompressed
MAX_PAGES = 100  # pages of one collection
MAX_REQUESTS = 2000  # requests per server

# DellSwitchConnections placeholders for ports with nothing to report.
_NO_SWITCH = {"", "no link", "not supported", "not available", "unknown", "n/a"}


class AddressUnreachable(CollectorError):
    """Nothing answers HTTPS at this address: the iDRAC's other addresses may work."""


class RedfishClient:
    def __init__(self, host, credential, secrets, verify=False, timeout=60, login_timeout=30):
        import requests

        self.requests = requests
        port = int((credential.options or {}).get("port", 443))
        name = f"[{host}]" if ":" in host else host  # IPv6
        self.base = f"https://{name}" + ("" if port == 443 else f":{port}")
        self.host = host
        self.credential = credential
        self.session = requests.Session()
        self.session.auth = (credential.login_username or "", secrets.get("password", ""))
        self.session.trust_env = False  # no environment proxies or .netrc
        self.session.verify = bool(verify)
        self.session.headers.update({"Accept": "application/json", "OData-Version": "4.0"})
        self.timeout = (login_timeout or 30, timeout or 60)
        self.expand = False
        self.requests_made = 0

    # Transport ----------------------------------------------------------------------------------------------------
    def _url(self, path):
        """
        The URL of a path or a link from a response. Only Redfish paths on this iDRAC are accepted: every request
        carries the credential, so a link must not be able to send it anywhere else.
        """
        try:
            url = urlsplit(urljoin(f"{self.base}/", path))
            base = urlsplit(self.base)
            same_origin = (url.scheme, url.hostname, url.port or 443) == (base.scheme, base.hostname, base.port or 443) \
                and url.username is None and url.password is None
            allowed = same_origin and url.path.startswith("/redfish/") and "\\" not in url.path and \
                not {".", ".."} & set(unquote(url.path).split("/"))
        except (TypeError, ValueError, AttributeError):  # not text, or not a URL
            allowed = False
        if not allowed:
            raise CollectorError(f"Redfish: {self.host} returned a link that isn't one of its own Redfish paths, so it "
                                 f"wasn't followed.")
        return self.base + url.path + (f"?{url.query}" if url.query else "")

    def _read_body(self, response, path):
        """Load the response's body, up to MAX_BODY."""
        body = bytearray()
        for chunk in response.iter_content(64 * 1024):
            body += chunk
            if len(body) > MAX_BODY:
                response.close()
                raise CollectorError(f"Redfish: the answer to {path} is larger than {MAX_BODY // 1024 // 1024} MB.")
        response._content, response._content_consumed = bytes(body), True  # what .text and .json() read
        response.encoding = response.encoding or "utf-8"  # JSON; guessing the encoding of a large body is slow

    def _send(self, method, path, **kwargs):
        url = self._url(path)
        if self.requests_made >= MAX_REQUESTS:
            raise CollectorError(f"Redfish: stopped after {MAX_REQUESTS} requests to {self.host}.")
        with warnings.catch_warnings():
            if not self.session.verify:
                warnings.simplefilter("ignore")  # InsecureRequestWarning: verification was turned off on purpose
            try:
                self.requests_made += 1
                # Redirects are never followed: a redirect is reported as an error, like any other status.
                response = self.session.request(method, url, timeout=self.timeout, allow_redirects=False, stream=True,
                                                **kwargs)
                self._read_body(response, path)
                return response
            except self.requests.exceptions.SSLError:
                raise CollectorError(
                    f"Redfish: the TLS certificate of {self.host} isn't trusted. Untick 'Verify TLS certificate' on the "
                    f"data source, or install a certificate the NetBox server trusts on the iDRAC.") from None
            except (self.requests.exceptions.ConnectTimeout, self.requests.exceptions.ConnectionError) as exc:
                reason = "no answer" if isinstance(exc, self.requests.exceptions.ConnectTimeout) else \
                    "connection failed"
                raise AddressUnreachable(f"Redfish: {self.host}:443: {reason}") from None
            except self.requests.exceptions.Timeout:
                raise CollectorError(f"Redfish: {self.host} didn't answer {path} within the command timeout "
                                     f"({self.timeout[1]} s).") from None

    def _error(self, response, path):
        text = response.text[:2000] if response is not None else ""
        if response.status_code == 401:
            return AuthenticationFailed("Redfish login failed: wrong username or password, or the account is locked.")
        if response.status_code == 403:
            return CollectorError("Redfish: the account lacks the Login privilege (give it the Read Only role).")
        if "SYS419" in text or "Redfish attribute is disabled" in text:
            return CollectorError("Redfish is disabled on this iDRAC: enable it under iDRAC Settings → Services → "
                                  "Redfish (racadm set iDRAC.Redfish.Enable 1).")
        if "RAC0218" in text or "maximum number of user sessions" in text.lower():
            return CollectorError("Redfish: the iDRAC has no free sessions (RAC0218). Close other sessions or wait "
                                  "for them to time out.")
        message = ""
        try:
            info = (response.json().get("error") or {}).get("@Message.ExtendedInfo") or []
            message = info[0].get("Message", "") if info else ""
        except ValueError:
            pass
        return CollectorError(sanitise(f"Redfish: {path} returned HTTP {response.status_code}"
                                       + (f": {message}" if message else ""))[:300])

    def login(self):
        """Read the service root with the credential: checks the login and whether $expand can be used."""
        root = self.get("/redfish/v1/")
        expand = (root.get("ProtocolFeaturesSupported") or {}).get("ExpandQuery") or {}
        self.expand = bool(expand.get("ExpandAll") and expand.get("Levels"))
        # The service root answers without authentication on some firmware: prove the credential works.
        self.get("/redfish/v1/Systems")
        return root

    def close(self):
        self.session.close()

    def get(self, path, optional=False):
        response = self._send("GET", path)
        if response.status_code == 404 and optional:
            return None
        if response.status_code != 200:
            raise self._error(response, path)
        try:
            return response.json()
        except ValueError:
            raise CollectorError(f"Redfish: {path} didn't return JSON.") from None

    def members(self, path, optional=False):
        """A collection's members, expanded (one request) when the iDRAC supports it, else read one by one."""
        sep = "&" if "?" in path else "?"
        body = self.get(f"{path}{sep}{EXPAND}" if self.expand else path, optional=optional)
        if body is None:
            return None
        items = list(body.get("Members") or [])
        next_link, followed = body.get("Members@odata.nextLink"), set()
        while next_link:
            url = self._url(next_link)
            if url in followed or len(followed) >= MAX_PAGES:
                raise CollectorError(f"Redfish: {path} never stops listing further pages.")
            followed.add(url)
            page = self.get(next_link)
            items += page.get("Members") or []
            next_link = page.get("Members@odata.nextLink")
        return [item if len(item) > 1 or "@odata.id" not in item else self.get(item["@odata.id"]) for item in items]


# Reading ------------------------------------------------------------------------------------------------------------

def _present(item):
    return ((item.get("Status") or {}).get("State") or "Enabled") not in ("Absent", "Disabled")


def _text(value):
    return re.sub(r"\s+", " ", str(value or "")).strip()


def _product(name):
    """'Mellanox ConnectX-5 EN 25GbE Dual-port SFP28 Adapter - E8:EB:D3:00:00:8A' -> the name without the MAC."""
    return re.sub(r"\s+-\s+([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$", "", _text(name))


def decode_port_id(value):
    """LLDP port IDs the iDRAC shows as hex text ('65:74:68:…' = 'ethernet1/1/21'); other values unchanged."""
    text = _text(value)
    if re.fullmatch(r"([0-9A-Fa-f]{2}:){2,}[0-9A-Fa-f]{2}", text) and not normalise.mac(text):
        try:
            decoded = bytes.fromhex(text.replace(":", "")).decode("ascii")
        except (ValueError, UnicodeDecodeError):
            return text
        if decoded.isprintable():
            return decoded.strip()
    return text


def _prefix(address, mask):
    try:
        return str(ipaddress.ip_interface(f"{address}/{mask}"))
    except ValueError:
        return ""


def collect_redfish(host, credential, secrets, verify=False, timeout=60, login_timeout=30, light=False,
                    inventory=True, neighbors=True):
    """Read one iDRAC. `light`: identity and ports only (connection tests)."""
    client = RedfishClient(host, credential, secrets, verify, timeout, login_timeout)
    try:
        client.login()
        return read_server(client, host, light=light, inventory=inventory, neighbors=neighbors)
    finally:
        client.close()


def read_server(client, host, light=False, inventory=True, neighbors=True):
    data = empty_server()
    system = client.get(SYSTEM)
    data["facts"] = {"serial": _text(system.get("SKU") or system.get("SerialNumber")).upper(),
                     "model": _text(system.get("Model")), "manufacturer": _text(system.get("Manufacturer")),
                     "management_ip": host if normalise.ip_host(host) else "", "interfaces_complete": True}
    _ports(client, data, inventory and not light)
    _bmc(client, data, host)
    if neighbors and not light:
        _neighbors(client, data)
    if inventory and not light:
        for reader in (_processors, _memory, _storage, _power_supplies):
            try:
                reader(client, data)
            except CollectorError as exc:
                if isinstance(exc, AuthenticationFailed):
                    raise
                data["notes"].append(f"{reader.__name__.strip('_').replace('_', ' ').capitalize()} not read: {exc}")
    return data


def _ports(client, data, adapters_as_inventory):
    try:
        adapters = client.members(f"{CHASSIS}/NetworkAdapters")
    except CollectorError as exc:
        if isinstance(exc, AuthenticationFailed):
            raise
        data["facts"]["interfaces_complete"] = False
        data["notes"].append(f"NIC ports not read: {exc}")
        return
    for adapter in adapters or []:
        adapter_id = _text(adapter.get("Id"))
        functions = {}
        try:
            for function in client.members(f"{CHASSIS}/NetworkAdapters/{adapter_id}/NetworkDeviceFunctions",
                                           optional=True) or []:
                if str(function.get("NetDevFuncType") or "Ethernet") != "Ethernet":
                    continue
                fqdd = _text(function.get("Id"))
                port = port_fqdd(fqdd)
                if port and (port not in functions or partition(fqdd) == 1):
                    functions[port] = function
            ports = client.members(f"{CHASSIS}/NetworkAdapters/{adapter_id}/Ports", optional=True)
            legacy = ports is None
            if legacy:  # firmware before the Port schema: the deprecated NetworkPorts collection
                ports = client.members(f"{CHASSIS}/NetworkAdapters/{adapter_id}/NetworkPorts", optional=True) or []
        except CollectorError as exc:
            if isinstance(exc, AuthenticationFailed):
                raise
            data["facts"]["interfaces_complete"] = False
            data["notes"].append(f"Ports of {adapter_id} not read: {exc}")
            continue
        product = ""
        for item in ports:
            fqdd = port_fqdd(_text(item.get("Id")))
            if not fqdd or str(item.get("LinkNetworkTechnology") or "Ethernet") != "Ethernet":
                continue
            function = functions.get(fqdd) or {}
            dell = ((function.get("Oem") or {}).get("Dell") or {}).get("DellNIC") or {}
            ethernet = function.get("Ethernet") or {}
            port_eth = item.get("Ethernet") or {}
            macs = port_eth.get("AssociatedMACAddresses") or item.get("AssociatedNetworkAddresses") or []
            mac = normalise.mac(ethernet.get("PermanentMACAddress")) or normalise.mac(ethernet.get("MACAddress")) or \
                normalise.mac(macs[0] if macs else "")
            link = _text(item.get("LinkStatus")).lower()
            oper = "up" if link in ("linkup", "up") else "down" if link else ""
            if legacy:
                speed = int(item.get("CurrentLinkSpeedMbps") or 0) * 1000
            else:
                speed = int(float(item.get("CurrentSpeedGbps") or 0) * 1_000_000)
            product = product or _product(dell.get("ProductName"))
            data["ports"][fqdd] = {"mac": mac, "oper_status": oper, "speed_kbps": speed or None,
                                   "description": _text(dell.get("DeviceDescription")),
                                   "nic": _text(adapter.get("Model")) or _product(dell.get("ProductName")),
                                   "_lldp": port_eth.get("LLDPReceive") or {}}
        model = _text(adapter.get("Model")) or product
        serial = _text(adapter.get("SerialNumber"))
        if adapters_as_inventory and (serial or _text(adapter.get("Model"))):
            data["inventory"].append({"name": adapter_id, "serial": serial.upper(),
                                      "part_id": _text(adapter.get("PartNumber")),
                                      "manufacturer": _text(adapter.get("Manufacturer")), "description": model,
                                      "model": model})


def _bmc(client, data, host):
    try:
        interfaces = client.members(f"{MANAGER}/EthernetInterfaces", optional=True) or []
    except CollectorError as exc:
        if isinstance(exc, AuthenticationFailed):
            raise
        data["notes"].append(f"iDRAC network port not read: {exc}")
        return
    # The interface carrying the address Drift reached, else the first with a routable IPv4 address.
    candidates = []
    for item in interfaces:
        if str(item.get("EthernetInterfaceType") or "Physical") != "Physical":
            continue
        for entry in item.get("IPv4Addresses") or []:
            ip = str(entry.get("Address") or "")
            if ip and not ip.startswith(("169.254.", "0.")):
                candidates.append((ip != host, item, _prefix(ip, entry.get("SubnetMask"))))
    if not candidates:
        return
    _, chosen, address = min(candidates, key=lambda c: c[0])
    enabled = chosen.get("InterfaceEnabled", True) and _present(chosen)
    link = _text(chosen.get("LinkStatus")).lower()
    up = link in ("linkup", "up") or (not link and enabled and bool(chosen.get("SpeedMbps")))
    data["bmc"] = {"mac": normalise.mac(chosen.get("PermanentMACAddress") or chosen.get("MACAddress")),
                   "oper_status": "up" if up else "down",
                   "speed_kbps": int(chosen.get("SpeedMbps") or 0) * 1000 or None, "address": address}


def _neighbors(client, data):
    """LLDP from each port's LLDPReceive; Dell's switch connection view fills the gaps (and covers the iDRAC port)."""
    found = {}
    for fqdd, port in data["ports"].items():
        lldp = port.get("_lldp") or {}
        chassis, port_id = _text(lldp.get("ChassisId")), decode_port_id(lldp.get("PortId"))
        if chassis or lldp.get("SystemName"):
            found[fqdd] = {"local_interface": fqdd, "protocol": "lldp", "remote_system": _text(lldp.get("SystemName")),
                           "remote_port": port_id, "remote_chassis_id": normalise.mac(chassis) or chassis,
                           "remote_mgmt_ip": _text(lldp.get("ManagementAddressIPv4"))}
    try:
        connections = client.members(f"{SYSTEM}/NetworkPorts/Oem/Dell/DellSwitchConnections", optional=True) or []
    except CollectorError as exc:
        if isinstance(exc, AuthenticationFailed):
            raise
        connections = []
        if not found:
            data["notes"].append(f"Switch connection view not read: {exc}")
    for item in connections:
        fqdd = _text(item.get("FQDD") or item.get("Id"))
        local = BMC_NAME if fqdd.lower().startswith("idrac") else port_fqdd(fqdd)
        chassis, switch_port = _text(item.get("SwitchConnectionID")), _text(item.get("SwitchPortConnectionID"))
        if not local or local in found or chassis.lower() in _NO_SWITCH or switch_port.lower() in _NO_SWITCH:
            continue
        if _text(item.get("StaleData")).lower() == "stale":
            continue
        if local != BMC_NAME and local not in data["ports"]:
            continue
        found[local] = {"local_interface": local, "protocol": "lldp", "remote_port": switch_port,
                        "remote_chassis_id": normalise.mac(chassis) or chassis}
    for port in data["ports"].values():
        port.pop("_lldp", None)
    data["neighbors"] = [{k: v for k, v in n.items() if v} for _, n in sorted(found.items())]


def _processors(client, data):
    for item in client.members(f"{SYSTEM}/Processors") or []:
        if not _present(item) or str(item.get("ProcessorType") or "CPU") != "CPU":
            continue
        cores = item.get("TotalCores")
        data["inventory"].append({"name": _text(item.get("Id")), "serial": _text(item.get("SerialNumber")).upper(),
                                  "part_id": _text(item.get("PartNumber")),
                                  "manufacturer": _text(item.get("Manufacturer")),
                                  "description": _text(item.get("Model")) + (f", {cores} cores" if cores else "")})


def _memory(client, data):
    for item in client.members(f"{SYSTEM}/Memory") or []:
        if not _present(item) or not item.get("CapacityMiB"):
            continue
        size = int(item["CapacityMiB"]) // 1024
        kind = _text(item.get("MemoryDeviceType"))
        speed = item.get("OperatingSpeedMhz")
        description = " ".join(x for x in (f"{size} GB" if size else "", kind, f"{speed} MT/s" if speed else "") if x)
        data["inventory"].append({"name": _text(item.get("Id")), "serial": _text(item.get("SerialNumber")).upper(),
                                  "part_id": _text(item.get("PartNumber")),
                                  "manufacturer": _text(item.get("Manufacturer")), "description": description})


def _storage(client, data):
    for storage in client.members(f"{SYSTEM}/Storage") or []:
        storage_id = _text(storage.get("Id"))
        drives = storage.get("Drives") or []
        if not drives:
            continue  # chipset SATA controllers with nothing attached
        controller = (storage.get("StorageControllers") or [{}])[0]
        data["inventory"].append({"name": storage_id, "serial": _text(controller.get("SerialNumber")).upper(),
                                  "part_id": _text(controller.get("PartNumber")),
                                  "manufacturer": _text(controller.get("Manufacturer")),
                                  "description": _text(controller.get("Model") or storage.get("Name")),
                                  "model": _text(controller.get("Model"))})
        if any(len(d) <= 1 for d in drives):  # links only: read them, expanded when possible
            body = client.get(f"{SYSTEM}/Storage/{storage_id}?{EXPAND}") if client.expand else None
            expanded = [d for d in (body or {}).get("Drives") or [] if len(d) > 1]
            drives = expanded or [client.get(d["@odata.id"]) for d in drives if d.get("@odata.id")]
        for drive in drives:
            if not _present(drive):
                continue
            capacity = int(drive.get("CapacityBytes") or 0)
            size = f"{capacity / 1e12:.2f} TB" if capacity >= 1e12 else f"{capacity / 1e9:.0f} GB" if capacity else ""
            description = " ".join(x for x in (_text(drive.get("Model")), size, _text(drive.get("MediaType"))) if x)
            data["inventory"].append({"name": _text(drive.get("Id")), "serial": _text(drive.get("SerialNumber")).upper(),
                                      "part_id": _text(drive.get("PartNumber")),
                                      "manufacturer": _text(drive.get("Manufacturer")), "description": description,
                                      "parent_name": storage_id})


def _power_supplies(client, data):
    supplies = client.members(f"{CHASSIS}/PowerSubsystem/PowerSupplies", optional=True)
    if supplies is None:  # firmware before PowerSubsystem
        supplies = (client.get(f"{CHASSIS}/Power") or {}).get("PowerSupplies") or []
    for item in supplies:
        if not _present(item):
            continue
        name = _text(item.get("Id") or item.get("MemberId"))
        watts = item.get("PowerCapacityWatts")
        description = _text(item.get("Model")) or (f"{int(watts)} W power supply" if watts else "")
        data["inventory"].append({"name": name, "serial": _text(item.get("SerialNumber")).upper(),
                                  "part_id": _text(item.get("PartNumber")),
                                  "manufacturer": _text(item.get("Manufacturer")), "description": description,
                                  "model": _text(item.get("Model"))})
