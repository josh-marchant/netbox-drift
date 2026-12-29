"""
Network device collector: Cisco, Arista and Juniper through NAPALM, Dell OS6 / OS10 through Netmiko with plugin parsers,
and SNMP as the fallback when CLI collection fails. Targets are NetBox devices selected by the source's filter.
"""
import base64
import os
import re
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager, nullcontext
from typing import NamedTuple

import threading

from django.db import connections

from ..choices import CredentialTypeChoices as C, SSHSessionPurposeChoices
from ..constants import plugin_setting
from ..engine import normalise
from ..secrets import resolve_secrets, sanitise, secret_scope
from .base import (AuthenticationFailed, Collector, CollectorError, CredentialResolver, DependencyMissing,
                   DeviceTargetsMixin)
from .parsers import dell, ios
from .session_log import SessionRecorder
from .snmp import collect_snmp

CLI_TYPES = (C.SSH_PASSWORD, C.SSH_KEY)
SNMP_TYPES = (C.SNMP_V2C, C.SNMP_V3)
# Commands sent per device, at most (Dell OS10 sends the most); used to size the collect job's time limit.
COMMANDS_PER_DEVICE = 10
OBJECT_TYPES = ["device", "interface", "ip_address", "vlan", "neighbor", "inventory_item", "config", "arp_entry",
                "mac_address"]


CDP, INVENTORY, SWITCHPORT = "show cdp neighbors detail", "show inventory", "show interfaces switchport"


class NapalmPlatform(NamedTuple):
    platform: str = ""  # reported platform and config format; blank: no opinion, so never a mismatch
    commands: tuple = ()  # sent on top of the getters, where the platform has them and a TextFSM template
    ios_style_config: bool = False  # port VLANs and LAGs can be read from the config's interface blocks


# NAPALM driver -> what it collects. A driver missing here (driver_map in configuration.py) only uses its getters.
_NXOS = NapalmPlatform("cisco_nxos", (CDP, INVENTORY), True)
_IOSXR = NapalmPlatform("cisco_iosxr")  # its connection speaks XML, not CLI
NAPALM_PLATFORMS = {
    "ios": NapalmPlatform("cisco_ios", (CDP, INVENTORY, SWITCHPORT), True),
    "nxos_ssh": _NXOS,
    "nxos": _NXOS,
    "iosxr": _IOSXR,
    "iosxr_netconf": _IOSXR,
    "eos": NapalmPlatform("arista_eos", (INVENTORY,), True),
    "junos": NapalmPlatform("juniper_junos"),  # NETCONF, not CLI
}


def driver_for(device):
    """Return 'napalm:ios' / 'netmiko:dell_os6' / ... from the plugin's platform mapping, or None."""
    platform = device.platform
    candidates = [platform.slug, platform.name] if platform else []
    for pattern, driver in (plugin_setting("driver_map") or {}).items():
        for value in candidates:
            if value and re.search(pattern, value, re.I):
                return driver
    return None


# Most addresses tried per device when one refuses SSH or is unreachable (both fail fast; timeouts are not retried).
MAX_ADDRESSES = 3


# The start of a version 2 PKCS#8 Ed25519 key, up to its 32-byte private part (the public key follows that), and of
# version 1, which has only the private part.
ED25519_V2 = bytes.fromhex("3051020101300506032b657004220420")
ED25519_V1 = bytes.fromhex("302e020100300506032b657004220420")


def openssh_key(text, passphrase=None):
    """A PKCS#8 private key ("BEGIN PRIVATE KEY", as 1Password returns) in the OpenSSH format Paramiko needs."""
    if "BEGIN PRIVATE KEY" not in text and "BEGIN ENCRYPTED PRIVATE KEY" not in text:
        return text
    from cryptography.hazmat.primitives import serialization

    password = passphrase.encode() if passphrase and "BEGIN ENCRYPTED" in text else None
    try:
        der = b"" if password else base64.b64decode("".join(text.split("-----")[2].split()))
        if der.startswith(ED25519_V2):  # what 1Password returns, but the cryptography library only reads version 1
            key = serialization.load_der_private_key(ED25519_V1 + der[len(ED25519_V2):][:32], None)
        else:
            key = serialization.load_pem_private_key(text.strip().encode(), password)
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                 serialization.NoEncryption()).decode()
    except Exception:
        return text  # the caller reports that the key could not be loaded


def key_login(secrets):
    """
    Netmiko arguments (NAPALM passes them on) to log in with the credential's private key, held in memory only.
    use_keys stays off: it means "look for key files on disk", and Netmiko refuses it without a key_file.
    """
    import io

    import paramiko

    passphrase = secrets.get("key_passphrase") or None
    text = openssh_key(secrets.get("private_key", ""), passphrase)
    for key_class in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            key = key_class.from_private_key(io.StringIO(text), password=passphrase)
        except Exception:
            continue
        return {"pkey": key, "use_keys": False, "allow_agent": False}
    raise AuthenticationFailed("The private key could not be loaded.")


@contextmanager
def memory_key_file(secrets):
    """
    A path to the credential's private key, for a library that only takes a key file (NAPALM's Junos driver). The file
    is anonymous and in memory (Linux memfd): it is never on disk and is gone when the block ends. The key in it has
    no passphrase, because the library would take that from the password, and also offer it to the device as one.
    """
    from cryptography.hazmat.primitives import serialization

    key_login(secrets)  # raises when the key can't be loaded
    passphrase = secrets.get("key_passphrase") or None
    data = openssh_key(secrets["private_key"], passphrase).strip().encode() + b"\n"
    key = None
    for load in (serialization.load_ssh_private_key, serialization.load_pem_private_key):
        for password in (passphrase and passphrase.encode(), None):
            try:
                key = key or load(data, password)
            except Exception:
                continue
    if key is None:
        raise AuthenticationFailed("The private key could not be loaded.")
    if not hasattr(os, "memfd_create"):
        raise CollectorError("SSH key logins with this driver need the collector worker to run on Linux.")
    with os.fdopen(os.memfd_create("drift-key"), "wb") as file:
        file.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                     serialization.NoEncryption()))
        file.flush()
        yield f"/proc/self/fd/{file.fileno()}"


class AddressUnusable(CollectorError):
    """SSH can't be reached at this address (refused or unreachable): another of the device's addresses may work."""


def _connect_reason(exc, login_timeout):
    """
    Netmiko replaces the socket error with generic text ("TCP connection to device failed"); the original is kept on
    the exception chain. Returns (reason, address_unusable).
    """
    import errno

    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, ConnectionRefusedError):
            return "connection refused (SSH is not listening on this address)", True
        if isinstance(exc, (socket.timeout, TimeoutError)):
            return f"no answer within the login timeout ({login_timeout} s)", False
        if isinstance(exc, OSError) and exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
            return "host unreachable", True
        if isinstance(exc, socket.gaierror):
            return "name not found in DNS", True
        exc = exc.__cause__ or exc.__context__
    return None, False


def _connection_error(exc, host, port, login_timeout):
    reason, unusable = _connect_reason(exc, login_timeout)
    message = f"Connection failed: {host}:{port}: {reason or type(exc).__name__}"
    if not reason:
        message += f" (login timeout {login_timeout} s)"
    return (AddressUnusable if unusable else CollectorError)(message)


def _prompt_timeout(host, login_timeout):
    return CollectorError(f"Connection failed: {host}: logged in, but the CLI prompt did not appear within the login "
                          f"timeout ({login_timeout} s)")


def _is_read_timeout(exc):
    """Netmiko's ReadTimeout: the command ran but its output didn't finish within the command timeout."""
    return type(exc).__name__ == "ReadTimeout"


def _timeout_note(command, timeout):
    return (f"'{command}' did not finish within the command timeout ({timeout} s), so its output is missing. "
            f"Raise the data source's command timeout.")


def _logged_in(connection, timeout):
    """After login: every read waits up to the command timeout (also for getters and enable)."""
    if connection is not None:
        connection.read_timeout_override = timeout
    return connection


def collection_time_limit(source):
    """
    Seconds before RQ stops a device collect job: enough for every device to use its full login and command
    timeouts (devices run in waves of `concurrency`), and never less than RQ's default.
    """
    import math

    from django.conf import settings

    base = int(getattr(settings, "RQ_DEFAULT_TIMEOUT", 300))
    targets = max(DeviceCollector(source).target_queryset().count(), 1)
    waves = math.ceil(targets / max(source.concurrency or 1, 1))
    per_device = (source.login_timeout or 30) + COMMANDS_PER_DEVICE * (source.timeout or 60)
    return max(base, waves * per_device + 300)


def _is_auth_error(exc):
    name = type(exc).__name__.lower()
    text = str(exc).lower()
    return "authentication" in name or "autherror" in name or "auth" in text and ("fail" in text or "denied" in text)


ASSIGN_HINT = ("Add a credential assignment for the device, or for its virtual chassis, site, region, role, platform "
               "or tag.")


def has_address(device):
    """Whether the collector has an address for the device (not just its name)."""
    return any((device.primary_ip4, device.primary_ip6, device.oob_ip)) or \
        DeviceCollector.address_for(device) != device.name


def stack_collection_device(members):
    """
    The member a stack (virtual chassis) is logged in to through: its master when that has an address, else the first
    member (by position) that has one, else the first member. The other members are covered by that session.
    """
    members = sorted(members, key=lambda d: (d.vc_position or 0, d.pk))
    master_id = members[0].virtual_chassis.master_id
    return next((d for d in members if d.pk == master_id and has_address(d)), None) or \
        next((d for d in members if has_address(d)), members[0])
NO_CREDENTIAL = f"No credential is assigned to this device. {ASSIGN_HINT}"


class DeviceCollector(DeviceTargetsMixin, Collector):
    extra = "napalm,snmp"
    DATA_AREAS = {"device": "network_hardware", "module": "network_hardware", "inventory_item": "network_hardware",
                  "interface": "network_ports", "mac_address": "network_ports", "vlan": "network_ports",
                  "neighbor": "network_cabling"}

    def __init__(self, data_source, logger=None):
        super().__init__(data_source, logger)
        self.targets = []
        self.resolver = None
        # SSH session log (Drift settings): recorders are filled in worker threads and saved by the main thread.
        self.ssh_log_enabled = False
        self.session_purpose = SSHSessionPurposeChoices.COLLECTION
        self.session_logs = []
        self.addresses = {}  # device pk -> addresses to try, worked out before the worker threads start

    @staticmethod
    def time_limit(source):
        return collection_time_limit(source)

    @staticmethod
    def address_for(device):
        """Primary IPv4/IPv6, OOB IP, then an IP on a management-looking interface, any assigned IP, then the name."""
        return DeviceCollector.addresses_for(device)[0]

    @staticmethod
    def addresses_for(device):
        """
        Addresses to try, best first: primary IPv4/IPv6 and OOB IP, then IPs on management-looking interfaces, then
        VLAN/loopback interfaces, then any other assigned IP; the device name when it has none.
        """
        from ipam.models import IPAddress

        addresses = [str(ip.address.ip) for ip in (device.primary_ip4, device.primary_ip6, device.oob_ip)
                     if ip is not None]
        candidates = list(IPAddress.objects.filter(interface__device=device).select_related("assigned_object_type")
                          .order_by("pk"))

        def rank(ip):
            name = str(getattr(ip.assigned_object, "name", "")).lower()
            mgmt = getattr(ip.assigned_object, "mgmt_only", False)
            if mgmt or name.startswith(("mgmt", "management", "out-of-band", "oob")):
                return 0
            if name.startswith(("vlan", "vl", "loopback")):
                return 1
            return 2

        for ip in sorted(candidates, key=rank):
            address = str(ip.address.ip)
            if address not in addresses:
                addresses.append(address)
        return addresses or [device.name]

    def connect(self):
        self.ssh_log_enabled = bool(plugin_setting("ssh_log_enabled"))  # read here: worker threads avoid the ORM
        self.targets = list(self.target_queryset())
        self.resolver = CredentialResolver(self.source, CLI_TYPES + SNMP_TYPES)
        if not self.targets:
            raise CollectorError("The targets filter matches no devices.")

    def scope(self):
        return {"devices": sorted(d.name for d in self.targets if d.name), "object_types": OBJECT_TYPES,
                "complete": True}

    def collection_targets(self):
        """
        One target per virtual chassis (stack): its master, or the first member with an address. The other members
        are covered by that session; their ports are assigned back to them by unit number.
        """
        self.stack_members = {}
        chosen, by_vc = [], {}
        for device in self.targets:
            if device.virtual_chassis_id:
                by_vc.setdefault(device.virtual_chassis_id, []).append(device)
            else:
                chosen.append(device)

        for members in by_vc.values():
            members.sort(key=lambda d: (d.vc_position or 0, d.pk))
            representative = stack_collection_device(members)
            self.stack_members[representative.pk] = members
            chosen.append(representative)
        return chosen

    def collect(self):
        targets = self.collection_targets()
        concurrency = min(self.source.concurrency or 20, len(targets)) or 1
        results = {}
        jobs = []
        for device in targets:
            self.addresses[device.pk] = self.addresses_for(device)[:MAX_ADDRESSES]  # here: threads avoid the ORM
            driver = driver_for(device)
            cli = self.resolver.for_device(device, CLI_TYPES)
            snmp = self.resolver.for_device(device, SNMP_TYPES)
            jobs.append((device, driver, cli, snmp))
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futures = {pool.submit(self._collect_one, *job): job[0] for job in jobs}
            for future in as_completed(futures):
                device = futures[future]
                data, error = future.result()
                if data is not None:
                    results[device.pk] = (device, data)
                    for note in data.get("notes") or []:
                        self.warnings.append({"pointer": f"device:{device.pk}", "message": f"{device}: {note}"})
                else:
                    self.failed_targets += [m.name for m in self.stack_members.get(device.pk, [device])]
                    self.warnings.append({"pointer": f"device:{device.pk}", "message": f"{device}: {error}"})
                    self.logger.warning("%s: %s", device, error)
        return results

    def _collect_one(self, device, driver, cli_credentials, snmp_credentials):
        """
        Runs in a worker thread; no ORM access except closing stale connections. Only the credentials passed in (those
        assigned to the device) are ever tried.
        """
        if not cli_credentials and not snmp_credentials:
            return None, NO_CREDENTIAL
        try:
            hosts = list(self.addresses.get(device.pk) or self.addresses_for(device)[:MAX_ADDRESSES])
            snmp_hosts = list(hosts)  # SSH drops addresses that refuse it; SNMP may still answer there
            errors = []
            if driver and cli_credentials:
                for credential in cli_credentials:
                    with secret_scope():  # around the except clauses too: sanitise() needs the secrets still known
                        try:
                            secrets = resolve_secrets(credential)
                            data, used = self._cli_any_address(driver, hosts, credential, secrets, device)
                            self.note_credential(credential, True)
                            data["facts"]["management_ip"] = used if normalise.ip_host(used) else ""
                            return data, None
                        except DependencyMissing as exc:
                            errors.append(str(exc))
                            break
                        except Exception as exc:
                            message = sanitise(f"{type(exc).__name__}: {exc}")[:300]
                            errors.append(f"CLI ({credential.name}): {message}")
                            if _is_auth_error(exc):
                                self.note_credential(credential, False, message)
                                continue
                            break
            elif not driver:
                errors.append(f"No collector driver mapped for platform '{device.platform or 'none'}'.")
            elif not cli_credentials:
                errors.append("No CLI credential assigned.")
            for credential in snmp_credentials:
                with secret_scope():  # around the except clauses too: sanitise() needs the secrets still known
                    try:
                        secrets = resolve_secrets(credential)
                        data, used = self._snmp_any_address(snmp_hosts, credential, secrets)
                        self.note_credential(credential, True)
                        data["facts"]["management_ip"] = used if normalise.ip_host(used) else ""
                        data["_via"] = "snmp"
                        if errors:
                            data["notes"] = [f"Collected over SNMP because CLI collection failed ({'; '.join(errors)})."] \
                                + data.get("notes", [])
                        return data, None
                    except DependencyMissing as exc:
                        errors.append(str(exc))
                        break
                    except Exception as exc:
                        message = sanitise(f"{type(exc).__name__}: {exc}")[:300]
                        errors.append(f"SNMP ({credential.name}): {message}")
                        if isinstance(exc, AuthenticationFailed):
                            self.note_credential(credential, False, message)
            return None, "; ".join(errors) or "No usable credential."
        finally:
            if threading.current_thread() is not threading.main_thread():
                connections.close_all()  # worker threads must not leak database connections

    def _snmp_any_address(self, hosts, credential, secrets):
        """
        SNMP over the first address that answers. No answer at all (AuthenticationFailed: SNMP can't tell a wrong
        community from a filtered or unreachable address) moves on to the next address; the last failure is raised.
        Returns (data, address used).
        """
        for position, host in enumerate(hosts):
            try:
                return collect_snmp(host, credential, secrets, self.source.timeout), host
            except AuthenticationFailed:
                if position == len(hosts) - 1:
                    raise

    def _cli_any_address(self, driver, hosts, credential, secrets, device):
        """
        Collect over the first address that accepts SSH. An address that refuses or is unreachable is dropped from
        `hosts` (so later credentials skip it) and the next one is tried; any other failure is raised as is.
        Returns (data, address used).
        """
        refused = []
        while True:
            host = hosts[0]
            try:
                data = self._cli(driver, host, credential, secrets, device=device)
            except AddressUnusable as exc:
                if len(hosts) == 1:
                    raise
                refused.append(f"{exc}".removeprefix("Connection failed: "))
                hosts.pop(0)
                continue
            if refused:
                data["notes"] = data.get("notes", []) + [
                    f"Collected over {host} because {'; '.join(refused)}. If {host} is the management address, make "
                    f"it the device's primary IP in NetBox."]
            return data, host

    def _cli(self, driver, host, credential, secrets, device=None):
        kind, _, name = driver.partition(":")
        timeout = self.source.timeout or 60
        login_timeout = self.source.login_timeout or 30
        port = int((credential.options or {}).get("port", 22))
        if kind not in ("napalm", "netmiko"):
            raise CollectorError(f"Unknown driver {driver!r}.")
        recorder = None
        if self.ssh_log_enabled:
            recorder = SessionRecorder(device, host, port, driver, credential, self.session_purpose)
            self.session_logs.append(recorder)
        try:
            if kind == "napalm":
                data = self._napalm(name, host, port, credential, secrets, timeout, login_timeout,
                                    recorder=recorder)
            else:
                data = self._netmiko(name, host, port, credential, secrets, timeout, login_timeout,
                                     recorder=recorder)
        except Exception as exc:
            if recorder:
                recorder.finish(exc)
            raise
        if recorder:
            recorder.finish()
        return data

    def _netmiko_params(self, device_type, host, port, credential, secrets, timeout, login_timeout=30):
        """
        Everything up to the first CLI prompt uses the login timeout: TCP connect, banner, authentication, and the wait
        for the prompt after login (read_timeout_override; Netmiko otherwise waits a fixed 20 s, which slow switches
        exceed). _logged_in() then switches reads to the command timeout.
        """
        params = {"device_type": device_type, "host": host, "port": port, "username": credential.login_username,
                  "timeout": timeout, "conn_timeout": login_timeout, "auth_timeout": login_timeout,
                  "banner_timeout": login_timeout, "read_timeout_override": max(login_timeout, 20),
                  "fast_cli": False}
        if credential.type == C.SSH_KEY:
            params.update(key_login(secrets))
        else:
            params["password"] = secrets.get("password", "")
        if secrets.get("enable_secret"):
            params["secret"] = secrets["enable_secret"]
        return params

    def _netmiko(self, device_type, host, port, credential, secrets, timeout, login_timeout=30, recorder=None):
        netmiko = self.require("netmiko", "napalm")
        commands = dell.OS6_COMMANDS if device_type == "dell_os6" else dell.OS10_COMMANDS
        params = self._netmiko_params(device_type, host, port, credential, secrets, timeout, login_timeout)
        notes = []
        try:
            connection = _logged_in(netmiko.ConnectHandler(**params), timeout)
            if recorder:
                recorder.wrap(connection)
        except netmiko.NetmikoAuthenticationException as exc:
            raise AuthenticationFailed(f"Authentication failed: {type(exc).__name__}") from None
        except (netmiko.NetmikoTimeoutException, socket.error) as exc:
            raise _connection_error(exc, host, port, login_timeout) from None
        except netmiko.ReadTimeout:
            raise _prompt_timeout(host, login_timeout) from None
        except ValueError as exc:
            if "enable mode" not in str(exc):
                raise
            # Dell OS6 sessions enter enable mode during setup. Without an enable secret, stay in user EXEC and
            # collect what a read-only account can see.
            params = {**params, "device_type": "generic"}
            params.pop("secret", None)
            try:
                connection = _logged_in(netmiko.ConnectHandler(**params), timeout)
                if recorder:
                    recorder.wrap(connection)
                connection.send_command_timing("terminal length 0")
            except netmiko.NetmikoAuthenticationException as exc2:
                raise AuthenticationFailed(f"Authentication failed: {type(exc2).__name__}") from None
            notes.append("No enable secret: collected in user EXEC mode (no running configuration). Add an enable "
                         "secret to the credential for full detail.")
        try:
            if params.get("secret"):
                try:
                    connection.enable()
                except Exception:
                    notes.append("Enable secret rejected; collected in user EXEC mode.")
            outputs = {"_prompt": getattr(connection, "base_prompt", "") or ""}
            for key, command in commands.items():
                try:
                    outputs[key] = dell.cli_output(connection.send_command(command, read_timeout=timeout))
                except Exception as exc:
                    outputs[key] = ""
                    self.logger.debug("%s: '%s' failed: %s", host, command, type(exc).__name__)
                    if _is_read_timeout(exc):
                        notes.append(_timeout_note(command, timeout))
        finally:
            connection.disconnect()
        data = dell.parse_os6(outputs) if device_type == "dell_os6" else dell.parse_os10(outputs)
        data["notes"] = data.get("notes", []) + notes
        return data

    def _napalm(self, driver_name, host, port, credential, secrets, timeout, login_timeout=30, recorder=None):
        napalm = self.require("napalm", "napalm")
        profile = NAPALM_PLATFORMS.get(driver_name, NapalmPlatform())
        driver = napalm.get_network_driver(driver_name)
        # NAPALM passes these to its Netmiko connection. read_timeout_override replaces Netmiko's 10 s default for
        # every command the getters send (show running-config is often the slow one).
        optional = {"port": port, "secret": secrets.get("enable_secret", ""), "transport": "ssh",
                    "conn_timeout": login_timeout, "auth_timeout": login_timeout, "banner_timeout": login_timeout,
                    "read_timeout_override": max(login_timeout, 20)}
        password, key_file = secrets.get("password", ""), nullcontext()
        if credential.type == C.SSH_KEY and driver_name == "junos":
            password, key_file = None, memory_key_file(secrets)  # NETCONF, not Netmiko: it only takes a file
        elif credential.type == C.SSH_KEY:
            optional.update(key_login(secrets))
        with key_file as path:
            if path:
                optional["key_file"] = path
            device = driver(hostname=host, username=credential.login_username, password=password, timeout=timeout,
                            optional_args=optional)
            if driver_name == "junos":
                device.device._look_for_keys = False  # else it also tries key files in the worker's ~/.ssh
            try:
                device.open()
            except Exception as exc:
                if _is_auth_error(exc):
                    raise AuthenticationFailed(f"Authentication failed: {type(exc).__name__}") from None
                if _is_read_timeout(exc):
                    raise _prompt_timeout(host, login_timeout) from None
                raise _connection_error(exc, host, port, login_timeout) from None
        _logged_in(getattr(device, "device", None), timeout)
        if recorder:
            recorder.wrap(getattr(device, "device", None))  # NAPALM getters send their commands through this
        notes = []
        try:
            def safe(getter, default):
                try:
                    return getter()
                except Exception as exc:
                    self.logger.debug("%s: getter failed: %s", host, type(exc).__name__)
                    if _is_read_timeout(exc):
                        notes.append(_timeout_note(getattr(getter, "__name__", "a command"), timeout))
                    return default

            facts = device.get_facts()
            interfaces = safe(device.get_interfaces, {})
            interfaces_ip = safe(device.get_interfaces_ip, {})
            vlans = safe(device.get_vlans, {})
            lldp = safe(device.get_lldp_neighbors_detail, {})
            arp = safe(device.get_arp_table, [])
            config = safe(lambda: device.get_config(retrieve="running").get("running", ""), "")
            connection = getattr(device, "device", None)

            def textfsm(command):
                if connection is None or command not in profile.commands:
                    return []
                try:
                    result = connection.send_command(command, use_textfsm=True)
                    return result if isinstance(result, list) else []
                except Exception as exc:
                    if _is_read_timeout(exc):
                        notes.append(_timeout_note(command, timeout))
                    return []

            cdp = textfsm(CDP)
            inventory = textfsm(INVENTORY)
            switchport = textfsm(SWITCHPORT)
        finally:
            device.close()
        data = ios.from_napalm(facts, interfaces, interfaces_ip, vlans, lldp, arp, config, cdp=cdp,
                               inventory=inventory, switchport=switchport, platform=profile.platform,
                               ios_style_config=profile.ios_style_config)
        data["notes"] = data.get("notes", []) + notes
        return data

    # Observations ---------------------------------------------------------------------------------------------------
    def to_observations(self, results):
        observations = []
        for index, (device, data) in enumerate(results.values()):
            members = self.stack_members.get(device.pk)
            if members and len(members) > 1:
                observations += stack_observations(f"d{index}", data, device, members)
            else:
                observations += device_observations(f"d{index}", data, target=device)
        return observations

    def test_connection(self):
        """Connects to the first target with its first working credential (facts only)."""
        self.session_purpose = SSHSessionPurposeChoices.TEST
        try:
            self.connect()
        except CollectorError as exc:
            return False, str(exc)
        # The first device a real collection would log in to (one per stack) that has a credential assigned.
        for device in self.collection_targets():
            cli = self.resolver.for_device(device, CLI_TYPES)
            snmp = self.resolver.for_device(device, SNMP_TYPES)
            if cli or snmp:
                break
        else:
            return False, f"None of the {len(self.targets)} target devices has a credential assigned. {ASSIGN_HINT}"
        data, error = self._collect_one(device, driver_for(device), cli, snmp)
        from .base import record_credential_health
        from .session_log import save_sessions

        record_credential_health(self)
        save_sessions(self.session_logs, self.source)
        if data is None:
            return False, f"{device}: {error}"
        return True, f"Connected to {device} ({data.get('_via', 'CLI')}); {len(data['interfaces'])} interfaces read."


def stack_observations(ref, data, reached, members):
    """
    A stack collected through one session: one device observation per member (keyed by that unit's service tag), and
    each port and LLDP neighbour placed on the member whose VC position matches the port's unit number. Logical
    interfaces (VLAN, port-channel, out-of-band) and their IPs stay on the member that was reached.
    """
    observations = device_observations(ref, data, target=reached)
    unit_serials = (data.get("facts") or {}).get("unit_serials") or {}
    base = observations[0]
    member_refs, result = {}, []
    for member in members:
        position = member.vc_position or 0
        member_ref = ref if member.pk == reached.pk else f"{ref}u{position}"
        member_refs[position] = member_ref
        serial = unit_serials.get(position) or unit_serials.get(str(position))
        member_data = {k: v for k, v in base["data"].items() if k not in ("serial", "management_ip", "hostname")}
        member_data["hostname"] = member.name
        if serial:
            member_data["serial"] = serial
        if member.pk == reached.pk and base["data"].get("management_ip"):
            member_data["management_ip"] = base["data"]["management_ip"]
        result.append({"type": "device", "ref": member_ref,
                       "key": {"serial": serial} if serial else {"hostname": member.name}, "data": member_data})
    for obs in observations[1:]:
        if obs["type"] == "inventory_item" and str(obs["key"].get("name", "")).startswith("Unit "):
            continue  # stack members are devices here, not inventory items
        name = obs["key"].get("name") if obs["type"] == "interface" else \
            obs["key"].get("local_interface") if obs["type"] == "neighbor" else None
        if name and obs.get("parent") == ref:
            unit = normalise.stack_unit(name)
            if unit in member_refs:
                obs = {**obs, "parent": member_refs[unit]}
        result.append(obs)
    return result


def device_observations(ref, data, target=None):
    """Normalised device structure -> observation list."""
    facts = data.get("facts") or {}
    observations = []
    serial = str(facts.get("serial") or "").strip()
    key = {"serial": serial} if serial else ({"management_ip": facts["management_ip"]} if facts.get("management_ip")
                                             else {"hostname": facts.get("hostname") or (target.name if target else "")})
    device_data = {k: facts[k] for k in ("hostname", "serial", "model", "os_version", "platform", "management_ip",
                                         "vendor") if facts.get(k) not in (None, "")}
    if facts.get("vendor"):
        device_data["manufacturer"] = facts["vendor"]
    if "interfaces_complete" in facts:
        device_data["interfaces_complete"] = bool(facts["interfaces_complete"])
    device_data.pop("vendor", None)
    observations.append({"type": "device", "ref": ref, "key": key, "data": device_data})

    iface_refs = {}
    for index, (name, info) in enumerate(sorted((data.get("interfaces") or {}).items())):
        iref = f"{ref}i{index}"
        iface_refs[normalise.interface_name(name)] = iref
        payload = {k: v for k, v in info.items() if k in ("enabled", "oper_status", "description", "speed_kbps", "mtu",
                                                          "mac", "mode", "untagged_vlan", "tagged_vlans", "lag",
                                                          "type", "present", "media") and v not in (None, "")}
        if info.get("untagged_vlan") == "":
            payload["untagged_vlan"] = ""  # known to have none, unlike a value that couldn't be read
        if "tagged_vlans" in info and info.get("mode") == "tagged":
            payload["tagged_vlans"] = info["tagged_vlans"]
        observations.append({"type": "interface", "ref": iref, "parent": ref, "key": {"name": name},
                             "data": payload})
    for ip in data.get("ips") or []:
        parent = iface_refs.get(normalise.interface_name(ip.get("interface")))
        if not parent:
            continue
        key = {"address": ip["address"]}
        if ip.get("vrf"):
            key["vrf"] = ip["vrf"]
        observations.append({"type": "ip_address", "parent": parent, "key": key, "data": {"status": "active"}})
    for vid, name in sorted((data.get("vlans") or {}).items()):
        observations.append({"type": "vlan", "parent": ref, "key": {"vid": int(vid)},
                             "data": {"name": name} if name else {}})
    seen_neighbors = set()
    for neighbor in data.get("neighbors") or []:
        local = neighbor.get("local_interface")
        if not local or normalise.interface_name(local) in seen_neighbors:
            continue
        seen_neighbors.add(normalise.interface_name(local))
        payload = {k: v for k, v in neighbor.items() if k != "local_interface" and v}
        observations.append({"type": "neighbor", "parent": ref, "key": {"local_interface": local}, "data": payload})
    for item in data.get("inventory") or []:
        if not item.get("name") and not item.get("serial"):
            continue
        key = {"name": item.get("name")} if item.get("name") else {"serial": item["serial"]}
        observations.append({"type": "inventory_item", "parent": ref, "key": key,
                             "data": {k: v for k, v in item.items() if v and k != "name"}})
    for entry in data.get("arp") or []:
        if entry.get("address"):
            observations.append({"type": "arp_entry", "parent": ref, "key": {"address": entry["address"]},
                                 "data": {k: v for k, v in entry.items() if k != "address" and v}})
    if data.get("config"):
        import hashlib

        text = data["config"]
        observations.append({"type": "config", "parent": ref, "key": {"kind": "running"},
                             "data": {"format": facts.get("platform") or "", "text": text,
                                      "sha256": hashlib.sha256(text.encode()).hexdigest()}})
    return observations
