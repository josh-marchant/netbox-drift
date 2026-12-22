"""
Cisco Meraki collector using the official Dashboard API SDK. Organisation-wide endpoints are preferred over per-device
calls to stay inside rate limits; the SDK honours HTTP 429 and Retry-After. Meraki networks map to NetBox sites only
through the plugin's SiteMapping table: unmapped networks are listed and raise a compliance deviation.

Per device it reports the serial, model, status (offline only once past the source's offline period), role (from the
source's role per product type), switch ports, uplinks and a Management interface carrying the LAN IP (to be primary)
and MAC. Per network it reports the MX VLANs and their subnets, and the enabled SSIDs as Wireless LANs at the site.
"""
import re

from ..choices import CredentialTypeChoices as C
from ..engine import normalise
from ..secrets import resolve_secrets, sanitise, secret_scope
from .base import AuthenticationFailed, Collector, CollectorError

OBJECT_TYPES = ["device", "interface", "vlan", "prefix", "ip_address", "neighbor", "wireless_lan"]
DEFAULT_BASE_URL = "https://api.meraki.com/api/v1"
CALLER = "NetBoxDrift/1.0 NetBoxCommunity"  # Meraki user-agent format
OFFLINE_STATUSES = ("offline", "dormant")  # dormant: not heard from for a week or more
ONLINE_STATUSES = ("online", "alerting")  # alerting: up, with a problem the dashboard flags
DEFAULT_OFFLINE_AFTER = 60  # minutes
MAX_OFFLINE_AFTER = 31 * 24 * 60  # the change history goes back 31 days
# SSID modes whose clients aren't put on a VLAN of the site's network.
NO_VLAN_MODES = ("nat mode", "ethernet over gre", "campus gateway", "vpn")


def ssid_vlan(ssid):
    """The VLAN an SSID puts its clients on (one VLAN for every AP), or None (untagged, NAT, per-AP tags)."""
    def valid(value):
        try:
            return 1 <= int(value) <= 4094
        except (TypeError, ValueError):
            return False

    if str(ssid.get("ipAssignmentMode") or "").lower() in NO_VLAN_MODES:
        return None
    if valid(ssid.get("vlanId")):
        return int(ssid["vlanId"])
    if valid(ssid.get("defaultVlanId")) and not ssid.get("apTagsAndVlanIds"):
        return int(ssid["defaultVlanId"])
    return None


def ssid_security(ssid):
    """(NetBox auth_type, auth_cipher) for an SSID's Meraki auth and encryption settings; None where unknown."""
    auth = str(ssid.get("authMode") or "").lower()
    encryption = str(ssid.get("encryptionMode") or "").lower()
    wpa = str(ssid.get("wpaEncryptionMode") or "").lower()
    if auth.startswith("open"):
        return "open", None
    if encryption == "wep":
        return "wep", None
    if auth.startswith("8021x"):
        auth_type = "wpa-enterprise"
    elif auth == "psk" or auth.startswith("ipsk"):
        auth_type = "wpa-personal"
    else:
        return None, None
    if "wpa1" in wpa and "wpa2" not in wpa:
        cipher = "tkip"
    elif "wpa1" in wpa:
        cipher = "auto"  # WPA1 and WPA2: either
    elif "wpa2" in wpa or "wpa3" in wpa:
        cipher = "aes"
    else:
        cipher = None
    return auth_type, cipher


def list_organisations(credential, base_url=None, timeout=10):
    """
    [(id, name)] of the organisations a Meraki API key can see, for the data source form. Cached for five minutes
    per credential version. Raises CollectorError with a message safe to show (secrets masked).
    """
    import requests
    from django.conf import settings
    from django.core.cache import cache

    base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
    version = credential.last_updated.timestamp() if credential.last_updated else ""
    cache_key = f"netbox_drift:meraki-orgs:{credential.pk}:{version}:{base_url}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached
    if credential.type not in (C.MERAKI, C.API_TOKEN):
        raise CollectorError("The credential is not a Meraki API key.")
    with secret_scope():
        try:
            api_key = resolve_secrets(credential).get("api_key", "")
        except Exception as exc:
            raise CollectorError(sanitise(f"Could not read the API key: {exc}")[:200]) from None
        if not api_key:
            raise CollectorError("The credential has no API key stored.")
        try:
            response = requests.get(f"{base_url}/organizations", timeout=timeout,
                                    proxies=getattr(settings, "HTTP_PROXIES", None),
                                    headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json",
                                             "User-Agent": CALLER})
        except requests.RequestException as exc:
            raise CollectorError(sanitise(f"Could not reach the Meraki API: {type(exc).__name__}")) from None
        if response.status_code in (401, 403):
            raise CollectorError(f"Meraki rejected the API key (HTTP {response.status_code}).")
        if not response.ok:
            raise CollectorError(f"Meraki API error (HTTP {response.status_code}).")
        try:
            organisations = sorted(((str(o["id"]), str(o.get("name") or o["id"])) for o in response.json()),
                                   key=lambda o: o[1].lower())
        except (ValueError, KeyError, TypeError):
            raise CollectorError("Unexpected reply from the Meraki API.") from None
    cache.set(cache_key, organisations, 300)
    return organisations


class MerakiCollector(Collector):
    extra = "meraki"
    DATA_AREAS = {"device": "network_hardware", "module": "network_hardware", "inventory_item": "network_hardware",
                  "interface": "network_ports", "mac_address": "network_ports", "vlan": "network_ports",
                  "ip_address": "network_ports", "neighbor": "network_cabling", "wireless_lan": "wireless"}

    def __init__(self, data_source, logger=None):
        super().__init__(data_source, logger)
        self.dashboard = None
        self.networks = {}
        self.site_slugs = []
        self.partial_types = set()  # object types some network couldn't be read for: nothing of them is 'not seen'

    @property
    def org_id(self):
        return str((self.source.parameters or {}).get("organization_id", ""))

    def connect(self):
        meraki = self.require("meraki", "meraki")
        credential = self.source.credential
        if credential is None or credential.type not in (C.MERAKI, C.API_TOKEN):
            raise CollectorError("Assign a Meraki API key credential to this data source.")
        params = self.source.parameters or {}
        with secret_scope():
            secrets = resolve_secrets(credential)
            self.dashboard = meraki.DashboardAPI(
                api_key=secrets.get("api_key", ""), base_url=params.get("base_url", DEFAULT_BASE_URL),
                suppress_logging=True, output_log=False, print_console=False, wait_on_rate_limit=True,
                maximum_retries=int(params.get("maximum_retries", 5)), single_request_timeout=self.source.timeout,
                caller=params.get("caller", CALLER))
            try:
                self.dashboard.organizations.getOrganization(self.org_id)
            except Exception as exc:
                message = sanitise(f"{type(exc).__name__}: {exc}")[:300]
                status = getattr(exc, "status", None)
                if status in (401, 403):
                    self.note_credential(credential, False, message)
                    raise AuthenticationFailed(f"Meraki API key rejected (HTTP {status}).") from None
                raise CollectorError(f"Meraki API error: {message}") from None
        self.note_credential(credential, True)

    def _call(self, func, *args, **kwargs):
        try:
            return func(*args, **kwargs)
        except Exception as exc:
            message = sanitise(f"{type(exc).__name__}: {exc}")[:200]
            name = getattr(func, "__name__", None) or getattr(func, "_mock_name", None) or "Meraki call"
            self.warnings.append({"pointer": "", "message": f"{name}: {message}"})
            self.logger.warning("Meraki call %s failed: %s", name, message)
            return None

    def collect(self):
        from ..models import SiteMapping

        api = self.dashboard
        params = self.source.parameters or {}
        networks = self._call(api.organizations.getOrganizationNetworks, self.org_id, total_pages="all") or []
        self.networks = {n["id"]: n for n in networks}
        # Keep the mapping table up to date (plugin data only); unmapped networks are reported, never guessed.
        mappings = {m.external_id: m for m in SiteMapping.objects.filter(data_source=self.source)}
        for network in networks:
            mapping = mappings.get(network["id"])
            if mapping is None:
                mappings[network["id"]] = SiteMapping.objects.create(
                    data_source=self.source, external_id=network["id"], external_name=network.get("name", ""))
            elif mapping.external_name != network.get("name", ""):
                mapping.external_name = network.get("name", "")
                mapping.save(update_fields=["external_name"])
        self.site_map = {k: m.site for k, m in mappings.items() if m.site_id}
        self.site_slugs = sorted({s.slug for s in self.site_map.values()})

        devices = self._call(api.organizations.getOrganizationDevices, self.org_id, total_pages="all") or []
        # Availabilities replaced the deprecated devices/statuses call; the LAN IP comes from the device list.
        statuses = {s["serial"]: s for s in (self._call(api.organizations.getOrganizationDevicesAvailabilities,
                                                        self.org_id, total_pages="all") or []) if s.get("serial")}
        recently_changed = self.recently_changed(devices, statuses)
        switch_ports = {}
        for entry in self._call(api.switch.getOrganizationSwitchPortsBySwitch, self.org_id, total_pages="all") or []:
            switch_ports[entry.get("serial")] = entry.get("ports") or []
        vlans = {}
        for network in networks:
            if "appliance" in (network.get("productTypes") or []):
                try:
                    result = api.appliance.getNetworkApplianceVlans(network["id"])
                except Exception as exc:
                    if "not enabled" not in str(exc).lower():  # single-LAN appliances simply have no VLANs
                        self.warnings.append({"pointer": "", "message": sanitise(
                            f"VLANs for network {network.get('name', '')}: {type(exc).__name__}")})
                        if network["id"] in self.site_map:
                            self.partial_types.update(("vlan", "prefix"))  # its VLANs aren't gone, just unread
                    result = None
                if result:
                    vlans[network["id"]] = result
        uplinks = {u["serial"]: u for u in (self._call(api.appliance.getOrganizationApplianceUplinkStatuses,
                                                       self.org_id, total_pages="all") or [])}
        neighbors = {}
        if params.get("collect_neighbors", True):
            for device in devices:
                if device.get("productType") in ("switch", "appliance") and device.get("networkId") in self.site_map:
                    result = self._call(api.devices.getDeviceLldpCdp, device["serial"])
                    if result:
                        neighbors[device["serial"]] = result
        management = {}
        for device in devices:
            if device.get("networkId") in self.site_map and device.get("lanIp") and device.get("serial"):
                management[device["serial"]] = self.management_address(device, vlans.get(device["networkId"]) or [])
        ssids = {}
        for network in networks:
            if network["id"] in self.site_map and "wireless" in (network.get("productTypes") or []):
                result = self._call(api.wireless.getNetworkWirelessSsids, network["id"])
                if isinstance(result, list):
                    ssids[network["id"]] = [self.ssid_detail(network["id"], s) for s in result if s.get("enabled")]
                else:
                    self.partial_types.add("wireless_lan")
        return {"devices": devices, "statuses": statuses, "switch_ports": switch_ports, "vlans": vlans,
                "uplinks": uplinks, "neighbors": neighbors, "management": management,
                "recently_changed": recently_changed, "ssids": ssids}

    def ssid_detail(self, network_id, ssid):
        """The SSID with its VLAN settings: read again on its own when the list left them out (bridge mode)."""
        if any(k in ssid for k in ("vlanId", "defaultVlanId", "apTagsAndVlanIds", "useVlanTagging")) or \
                str(ssid.get("ipAssignmentMode") or "").lower() in NO_VLAN_MODES or ssid.get("number") is None:
            return ssid
        detail = self._call(self.dashboard.wireless.getNetworkWirelessSsid, network_id, ssid["number"])
        return {**ssid, **(detail or {})}

    @property
    def offline_after_minutes(self):
        """How long a device must have been offline before it's reported (the source's setting; 0 = at once)."""
        try:
            minutes = int((self.source.parameters or {}).get("offline_after_minutes", DEFAULT_OFFLINE_AFTER))
        except (TypeError, ValueError):
            minutes = DEFAULT_OFFLINE_AFTER
        return min(max(minutes, 0), MAX_OFFLINE_AFTER)

    def recently_changed(self, devices, statuses):
        """
        Serials of offline devices whose status changed within the offline period: not offline long enough to report.
        None when the change history couldn't be read (then no offline device is reported).
        """
        mapped = {d.get("serial") for d in devices if d.get("networkId") in self.site_map}
        offline = {s for s, v in statuses.items() if s in mapped and v.get("status") in OFFLINE_STATUSES}
        if not offline or not self.offline_after_minutes:
            return set()
        history = self._call(self.dashboard.organizations.getOrganizationDevicesAvailabilitiesChangeHistory,
                             self.org_id, total_pages="all", timespan=self.offline_after_minutes * 60)
        if history is None:
            return None
        return {(entry.get("device") or {}).get("serial") for entry in history} & offline

    def management_address(self, device, network_vlans):
        """
        The device's LAN IP with its mask ("10.1.10.5/24"). The mask comes from, in order:
        1. the appliance VLAN subnet in its network that contains it (no extra call);
        2. a cellular gateway's own LAN settings;
        3. the static wan1/wan2 settings of its management interface.
        Otherwise it is a /32.
        """
        import ipaddress

        lan_ip = str(device.get("lanIp") or "").strip()
        try:
            host = ipaddress.ip_address(lan_ip)
        except ValueError:
            return ""
        for vlan in network_vlans:
            try:
                subnet = ipaddress.ip_network(str(vlan.get("subnet") or ""), strict=False)
            except ValueError:
                continue
            if host in subnet:
                return f"{host}/{subnet.prefixlen}"
        serial = device["serial"]
        candidates = []
        if device.get("productType") == "cellularGateway":
            lan = self._call(self.dashboard.cellularGateway.getDeviceCellularGatewayLan, serial) or {}
            if str(lan.get("deviceLanIp") or "") == lan_ip:
                candidates.append(lan.get("deviceSubnet"))
        if not candidates:
            settings = self._call(self.dashboard.devices.getDeviceManagementInterface, serial) or {}
            for uplink in ("wan1", "wan2"):
                entry = settings.get(uplink) or {}
                if str(entry.get("staticIp") or "") == lan_ip:
                    candidates.append(entry.get("staticSubnetMask"))
        for candidate in candidates:
            candidate = str(candidate or "").strip()
            if not candidate:
                continue
            try:
                # A subnet ("10.1.0.0/24") or a dotted mask ("255.255.255.0").
                network = ipaddress.ip_network(candidate if "/" in candidate else f"{host}/{candidate}", strict=False)
            except ValueError:
                continue
            if host in network:
                return f"{host}/{network.prefixlen}"
        return f"{host}/{host.max_prefixlen}"

    def scope(self):
        # Only mapped networks are in scope; missing devices are judged per mapped site.
        # Authoritative for Meraki hardware at the mapped sites only, never for other vendors' devices there.
        scope = {"sites": self.site_slugs, "manufacturers": (self.source.parameters or {}).get("manufacturers",
                                                                                             ["meraki"]),
                 "object_types": OBJECT_TYPES, "complete": True}
        if self.partial_types:
            scope["partial_types"] = sorted(self.partial_types)
        return scope

    def role_names(self):
        """{product type: NetBox role name} from the source's role picks (stored by ID, so renames follow)."""
        from dcim.models import DeviceRole

        picked = {kind: pk for kind, pk in ((self.source.parameters or {}).get("roles") or {}).items() if pk}
        names = dict(DeviceRole.objects.filter(pk__in=picked.values()).values_list("pk", "name"))
        return {kind: names[int(pk)] for kind, pk in picked.items() if str(pk).isdigit() and int(pk) in names}

    def to_observations(self, raw):
        observations = []
        roles = self.role_names()
        for index, device in enumerate(raw["devices"]):
            serial = device.get("serial")
            network_id = device.get("networkId")
            if not serial or network_id not in self.site_map:
                continue  # unmapped networks are reported separately
            site = self.site_map[network_id]
            ref = f"m{index}"
            product_type = device.get("productType") or ""
            data = {"hostname": device.get("name") or serial, "serial": serial, "model": device.get("model"),
                    "manufacturer": "Cisco Meraki", "os_version": device.get("firmware") or "",
                    "network_id": network_id, "site": site.slug, "product_type": product_type,
                    "mac": normalise.mac(device.get("mac")), "role": roles.get(product_type)}
            lan_ip = device.get("lanIp")
            if lan_ip:
                data["management_ip"] = lan_ip
            status = (raw["statuses"].get(serial) or {}).get("status")
            if status in ONLINE_STATUSES:
                data["availability"] = "online"
            elif status in OFFLINE_STATUSES and raw.get("recently_changed") is not None and (
                    serial not in raw["recently_changed"]
                    # Dormant means a week without contact, whatever changed recently (offline -> dormant).
                    or (status == "dormant" and self.offline_after_minutes <= 7 * 24 * 60)):
                data["availability"] = "offline"  # offline for longer than the source's offline period
            observations.append({"type": "device", "ref": ref, "key": {"serial": serial},
                                 "data": {k: v for k, v in data.items() if v not in (None, "")}})
            if product_type != "switch":
                # Only switches list every port; an appliance reports just its uplinks, an AP or camera nothing.
                observations[-1]["data"]["interfaces_complete"] = False
            address = raw.get("management", {}).get(serial)
            if address or data["mac"]:
                # Where netbox-meraki records it: a management-only interface with the MAC and the LAN IP, which is
                # the device's primary IP.
                mref = f"{ref}mgmt"
                observations.append({"type": "interface", "ref": mref, "parent": ref, "key": {"name": "Management"},
                                     "data": {k: v for k, v in (("mgmt_only", True), ("enabled", True),
                                                                ("mac", data["mac"])) if v}})
                if address:
                    observations.append({"type": "ip_address", "parent": mref, "key": {"address": address},
                                         "data": {"status": "active", "primary": True}})
            for port in raw["switch_ports"].get(serial, []):
                port_id = str(port.get("portId"))
                payload = {"enabled": bool(port.get("enabled", True))}
                if port.get("name"):
                    # An unnamed port has no description to compare (netbox-meraki writes "Meraki switch port N").
                    payload["description"] = port["name"]
                mode = (port.get("type") or "").lower()
                if mode == "access":
                    payload.update(mode="access", untagged_vlan=port.get("vlan"), tagged_vlans=[])
                elif mode == "trunk":
                    allowed = str(port.get("allowedVlans") or "all")
                    payload.update(mode="tagged-all" if allowed.lower() == "all" else "tagged",
                                   untagged_vlan=port.get("vlan"))
                    if allowed.lower() != "all":
                        from .parsers.common import expand_vlan_list

                        payload["tagged_vlans"] = [v for v in expand_vlan_list(allowed) if v != port.get("vlan")]
                observations.append({"type": "interface", "ref": f"{ref}p{port_id}", "parent": ref,
                                     "key": {"name": port_id},
                                     "data": {k: v for k, v in payload.items() if v is not None}})
            uplink = raw["uplinks"].get(serial)
            for item in (uplink or {}).get("uplinks", []):
                ip, name = item.get("ip"), item.get("interface")
                if ip and name:
                    iref = f"{ref}u{name}"
                    observations.append({"type": "interface", "ref": iref, "parent": ref, "key": {"name": name},
                                         "data": {"oper_status": "up" if item.get("status") == "active" else "down"}})
            for port_id, entry in (raw["neighbors"].get(serial, {}).get("ports") or {}).items():
                lldp, cdp = entry.get("lldp") or {}, entry.get("cdp") or {}
                remote = lldp or cdp
                if not remote:
                    continue
                system = lldp.get("systemName") or cdp.get("deviceId") or ""
                observations.append({"type": "neighbor", "parent": ref, "key": {"local_interface": str(port_id)},
                                     "data": {"protocol": "lldp" if lldp else "cdp",
                                              "remote_system": meraki_system_name(system),
                                              "remote_description": system,
                                              "remote_port": lldp.get("portId") or cdp.get("portId") or "",
                                              "remote_mgmt_ip": lldp.get("managementAddress") or cdp.get("address")
                                              or ""}})
            if device.get("productType") == "appliance":
                for vlan in raw["vlans"].get(network_id, []):
                    try:
                        vid = int(vlan.get("id"))
                    except (TypeError, ValueError):
                        continue
                    observations.append({"type": "vlan", "parent": ref, "key": {"vid": vid},
                                         "data": {"name": vlan.get("name") or ""}})
                    subnet = vlan.get("subnet")
                    if subnet:
                        observations.append({"type": "prefix", "key": {"prefix": subnet},
                                             "data": {"site": site.slug, "vlan": vid,
                                                      "description": vlan.get("name") or "",
                                                      "gateway": vlan.get("applianceIp") or ""}})
        seen_ssids = set()  # two networks mapped to one site may broadcast the same SSID: one Wireless LAN
        for network_id, entries in raw.get("ssids", {}).items():
            site = self.site_map.get(network_id)
            for ssid in entries:
                name = str(ssid.get("name") or "").strip()
                if site is None or not name or (name, site.slug) in seen_ssids:
                    continue
                seen_ssids.add((name, site.slug))
                auth_type, cipher = ssid_security(ssid)
                data = {"number": ssid.get("number"), "vlan": ssid_vlan(ssid), "auth_type": auth_type,
                        "auth_cipher": cipher}
                observations.append({"type": "wireless_lan", "key": {"ssid": name, "site": site.slug},
                                     "data": {k: v for k, v in data.items() if v is not None}})
        return observations

    def run(self):
        envelope = super().run()
        if self.only is None:  # an onboarding run sees one device: it says nothing about unmapped networks
            self.report_unmapped()
        return envelope

    def report_unmapped(self):
        """Raise a compliance deviation per unmapped network; resolve it once mapped."""
        from ..choices import DeviationKindChoices, SeverityChoices
        from ..choices import DeviationStatusChoices as S
        from ..engine import lifecycle
        from ..engine import messages as msg
        from ..engine.checks import Detection
        from ..models import Deviation, SiteMapping, make_fingerprint

        for mapping in SiteMapping.objects.filter(data_source=self.source):
            key = f"meraki-network|{self.source.pk}|{mapping.external_id}"
            fingerprint = make_fingerprint(DeviationKindChoices.COMPLIANCE, "site_mapping", key, "site")
            if mapping.site_id is None and mapping.external_id in self.networks:
                lifecycle.record(Detection(
                    kind=DeviationKindChoices.COMPLIANCE, object_type="site_mapping", key_str=key, field="site",
                    name=f"Meraki network {mapping.external_name or mapping.external_id}",
                    severity=SeverityChoices.LOW,
                    field_diffs={"site": {"label": "NetBox site", "observed": mapping.external_name,
                                          "documented": None}},
                    parts=msg.parts(f"Meraki network '{mapping.external_name}' isn't mapped to a NetBox site",
                                    [msg.sentence("Its devices aren't compared.")],
                                    msg.next_step("map it on the data source page")),
                ), source=self.source)
            else:
                for deviation in Deviation.objects.filter(fingerprint=fingerprint, status__in=S.ACTIVE):
                    lifecycle.resolve(deviation, note="Network mapped to a site (or removed).")

    def test_connection(self):
        try:
            self.connect()
            networks = self.dashboard.organizations.getOrganizationNetworks(self.org_id, total_pages="all")
            return True, f"Connected to organisation {self.org_id}; {len(networks)} network(s) visible."
        except CollectorError as exc:
            return False, str(exc)
        except Exception as exc:
            return False, sanitise(f"{type(exc).__name__}")
        finally:
            from .base import record_credential_health

            record_credential_health(self)


_MERAKI_SYSTEM = re.compile(r"^Meraki\s+\S+\s+-\s+(.+)$", re.I)


def meraki_system_name(system):
    """Meraki advertises 'Meraki MS250-48FP - BR-SW-02'; the device name is the part after the model."""
    match = _MERAKI_SYSTEM.match(str(system or "").strip())
    return match.group(1).strip() if match else str(system or "").strip()
