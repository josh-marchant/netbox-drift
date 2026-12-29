"""
Dell iDRAC 9 collector: reads servers' hardware straight from their iDRACs.

Targets are NetBox devices (the source's targets filter). Each is reached on its iDRAC address: the device's OOB IP,
then IPs on its management-only or iDRAC* interfaces; never its primary IP, which belongs to the host's operating
system. Credentials come from credential assignments: HTTP basic (a read-only iDRAC user) for Redfish, tried first,
then SNMP v2c/v3 as the fallback, the same order the network device collector uses for SSH and SNMP.
"""
import math
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from django.db import connections

from ...choices import CredentialTypeChoices as C
from ...secrets import resolve_secrets, sanitise, secret_scope
from ..base import AuthenticationFailed, Collector, CollectorError, CredentialResolver, DependencyMissing, \
    DeviceTargetsMixin
from .mib import collect_idrac_snmp
from .model import server_observations
from .redfish import AddressUnreachable, collect_redfish

REDFISH_TYPES = (C.HTTP_BASIC,)
SNMP_TYPES = (C.SNMP_V2C, C.SNMP_V3)
OBJECT_TYPES = ["device", "interface", "ip_address", "module", "inventory_item", "neighbor"]
MAX_ADDRESSES = 3
# Redfish requests per server, at most (most need fewer); used to size the collect job's time limit.
REQUESTS_PER_SERVER = 25

ASSIGN_HINT = ("Assign an HTTP basic credential (a read-only iDRAC user, for Redfish) or an SNMP credential to the "
               "device, or to its site, region, role, platform or tag.")
NO_CREDENTIAL = f"No iDRAC credential is assigned to this device. {ASSIGN_HINT}"
NO_ADDRESS = ("No iDRAC address: set the device's out-of-band IP, or add the iDRAC's IP address to its iDRAC (or "
              "management-only) interface.")

DEFAULTS = {"verify_ssl": False, "collect_inventory": True, "collect_neighbors": True, "esxi_names": "keep",
            "name_style": "description"}


def addresses_for(device):
    """The device's iDRAC addresses, best first: OOB IP, then IPs on management-only or iDRAC* interfaces."""
    from django.db.models import Q
    from ipam.models import IPAddress

    addresses = [str(device.oob_ip.address.ip)] if device.oob_ip_id else []
    for ip in IPAddress.objects.filter(interface__device=device).filter(
            Q(interface__mgmt_only=True) | Q(interface__name__istartswith="idrac")).order_by("pk"):
        address = str(ip.address.ip)
        if address not in addresses:
            addresses.append(address)
    return addresses[:MAX_ADDRESSES]


class IdracCollector(DeviceTargetsMixin, Collector):
    extra = "idrac"
    DATA_AREAS = {"device": "server_hardware", "module": "server_hardware", "inventory_item": "server_hardware",
                  "interface": "server_ports",
                  "ip_address": "server_ports", "neighbor": "server_cabling"}

    def __init__(self, data_source, logger=None):
        super().__init__(data_source, logger)
        self.targets = []
        self.resolver = None
        self.addresses = {}
        self.options = {**DEFAULTS, **{k: v for k, v in (data_source.parameters or {}).items() if k in DEFAULTS}}

    @classmethod
    def time_limit(cls, source):
        """Seconds before RQ stops the collect job: every server using its full timeouts, waves of `concurrency`."""
        from django.conf import settings

        base = int(getattr(settings, "RQ_DEFAULT_TIMEOUT", 300))
        targets = max(cls(source).target_queryset().count(), 1)
        waves = math.ceil(targets / max(source.concurrency or 1, 1))
        per_server = (source.login_timeout or 30) + REQUESTS_PER_SERVER * (source.timeout or 60) + 60  # + SNMP
        return max(base, waves * per_server + 300)

    def connect(self):
        self.targets = list(self.target_queryset())
        self.resolver = CredentialResolver(self.source, REDFISH_TYPES + SNMP_TYPES)
        if not self.targets:
            raise CollectorError("The targets filter matches no devices.")

    def scope(self):
        types = [t for t in OBJECT_TYPES if (t != "neighbor" or self.options["collect_neighbors"])
                 and (t not in ("module", "inventory_item") or self.options["collect_inventory"])]
        return {"devices": sorted(d.name for d in self.targets if d.name), "object_types": types, "complete": True}

    # Collection ---------------------------------------------------------------------------------------------------
    def _jobs(self, targets):
        jobs = []
        for device in targets:
            self.addresses[device.pk] = addresses_for(device)  # here: worker threads avoid the ORM
            jobs.append((device, self.resolver.for_device(device, REDFISH_TYPES),
                         self.resolver.for_device(device, SNMP_TYPES)))
        return jobs

    def collect(self):
        jobs = self._jobs(self.targets)
        results = {}
        with ThreadPoolExecutor(max_workers=min(self.source.concurrency or 20, len(jobs)) or 1) as pool:
            futures = {pool.submit(self._collect_one, *job): job[0] for job in jobs}
            for future in as_completed(futures):
                device = futures[future]
                data, error = future.result()
                if data is not None:
                    results[device.pk] = (device, data)
                    for note in data.get("notes") or []:
                        self.warnings.append({"pointer": f"device:{device.pk}", "message": f"{device}: {note}"})
                else:
                    self.failed_targets.append(device.name)
                    self.warnings.append({"pointer": f"device:{device.pk}", "message": f"{device}: {error}"})
                    self.logger.warning("%s: %s", device, error)
        return results

    def _collect_one(self, device, redfish_credentials, snmp_credentials, light=False):
        """Runs in a worker thread: no ORM access except closing connections. Returns (data, error)."""
        try:
            hosts = list(self.addresses.get(device.pk) or [])
            if not hosts:
                return None, NO_ADDRESS
            if not redfish_credentials and not snmp_credentials:
                return None, NO_CREDENTIAL
            errors = []
            redfish_hosts = list(hosts)
            for credential in redfish_credentials:
                with secret_scope():  # around the except clauses too: sanitise() needs the secrets still known
                    try:
                        secrets = resolve_secrets(credential)
                        data = self._redfish_any_address(redfish_hosts, credential, secrets, light)
                        self.note_credential(credential, True)
                        data["_via"] = "Redfish"
                        return data, None
                    except Exception as exc:
                        message = sanitise(str(exc) if isinstance(exc, CollectorError) else
                                           f"{type(exc).__name__}: {exc}")[:300]
                        errors.append(f"Redfish ({credential.name}): {message}")
                        if not isinstance(exc, AuthenticationFailed):
                            break  # not a login problem: another credential won't do better
                        self.note_credential(credential, False, message)
            if not redfish_credentials:
                errors.append("no HTTP basic credential assigned for Redfish")
            redfish_errors = list(errors)
            for credential in snmp_credentials:
                with secret_scope():  # around the except clauses too: sanitise() needs the secrets still known
                    try:
                        secrets = resolve_secrets(credential)
                        data = self._snmp_any_address(hosts, credential, secrets, light)
                        self.note_credential(credential, True)
                        data["_via"] = "SNMP"
                        data["notes"] = [f"Collected over SNMP because Redfish couldn't be used ({'; '.join(redfish_errors)}): no "
                                         f"LLDP neighbours, link speeds or NIC cards."] + data.get("notes", [])
                        return data, None
                    except DependencyMissing as exc:
                        errors.append(str(exc))
                        break
                    except Exception as exc:
                        message = sanitise(str(exc) if isinstance(exc, CollectorError) else
                                           f"{type(exc).__name__}: {exc}")[:300]
                        errors.append(f"SNMP ({credential.name}): {message}")
                        if isinstance(exc, AuthenticationFailed):
                            self.note_credential(credential, False, message)
            return None, "; ".join(errors) or "No usable credential."
        finally:
            if threading.current_thread() is not threading.main_thread():
                connections.close_all()  # worker threads must not leak database connections

    def _redfish_any_address(self, hosts, credential, secrets, light):
        """Redfish over the first address that answers HTTPS; unreachable addresses are dropped from `hosts`."""
        while True:
            host = hosts[0]
            try:
                return collect_redfish(host, credential, secrets, verify=bool(self.options["verify_ssl"]),
                                       timeout=self.source.timeout, login_timeout=self.source.login_timeout,
                                       light=light, inventory=bool(self.options["collect_inventory"]),
                                       neighbors=bool(self.options["collect_neighbors"]))
            except AddressUnreachable:
                if len(hosts) == 1:
                    raise
                hosts.pop(0)

    def _snmp_any_address(self, hosts, credential, secrets, light):
        """SNMP over the first address that answers (no answer looks like a wrong community, so try the next)."""
        for position, host in enumerate(hosts):
            try:
                return collect_idrac_snmp(host, credential, secrets, self.source.timeout, light=light,
                                          inventory=bool(self.options["collect_inventory"]))
            except AuthenticationFailed:
                if position == len(hosts) - 1:
                    raise

    # Observations -------------------------------------------------------------------------------------------------
    def to_observations(self, results):
        from dcim.models import Device

        observations = []
        for index, (device, data) in enumerate(results.values()):
            serial = str((data.get("facts") or {}).get("serial") or "").strip()
            if serial and (device.serial or "").strip().upper() != serial.upper():
                other = Device.objects.filter(serial__iexact=serial).exclude(pk=device.pk).first()
                if other is not None:
                    # The service tag is recorded on another device: don't let it pull this server's data there.
                    data["facts"]["serial_conflict"] = True
                    self.warnings.append({"pointer": f"device:{device.pk}", "message": (
                        f"{device}: its iDRAC reports service tag {serial}, which NetBox records on {other}. Check "
                        f"which device is right; until then {device} is matched by its iDRAC address.")})
            observations += server_observations(f"d{index}", data, device, self.options)
        return observations

    def test_connection(self):
        """Reads identity and ports from the first target that has an iDRAC address and a credential."""
        from ..base import record_credential_health

        try:
            self.connect()
        except CollectorError as exc:
            return False, str(exc)
        try:
            for device in self.targets:
                addresses = addresses_for(device)
                redfish = self.resolver.for_device(device, REDFISH_TYPES)
                snmp = self.resolver.for_device(device, SNMP_TYPES)
                if addresses and (redfish or snmp):
                    break
            else:
                return False, (f"None of the {len(self.targets)} target devices has both an iDRAC address and a "
                               f"credential. {ASSIGN_HINT}")
            self.addresses[device.pk] = addresses
            data, error = self._collect_one(device, redfish, snmp, light=True)
            if data is None:
                return False, f"{device}: {error}"
            facts = data.get("facts") or {}
            return True, (f"Connected to {device}'s iDRAC at {facts.get('management_ip') or addresses[0]} over "
                          f"{data['_via']}: service tag {facts.get('serial') or 'unknown'}, "
                          f"{len(data.get('ports') or {})} NIC ports.")
        finally:
            record_credential_health(self)
