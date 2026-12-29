"""Built-in collectors with mocked libraries: credential resolution, CLI/SNMP fallback, vCenter, Meraki."""
import io
import os
import re
import socket
import tempfile
import threading
import uuid
from types import SimpleNamespace
from unittest import mock

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from dcim.models import Platform, Region, Site
from extras.models import Tag
from utilities.testing import TestCase

from ..collectors import run_collector, test_connection
from ..collectors.base import AuthenticationFailed, CredentialResolver
from ..collectors.devices import DeviceCollector, driver_for
from ..models import Credential, CredentialAssignment, DataSource, Deviation, SiteMapping, Snapshot
from ..secrets import store_secrets
from . import test_units as samples
from .utils import Fixtures, drift_settings, no_alert_jobs


def credential(name, kind="ssh_password", secret=None, **kwargs):
    obj = Credential(name=name, type=kind, username="netops", **kwargs)
    store_secrets(obj, secret or ({"password": f"{name}-pw"} if kind == "ssh_password" else {"community": "c"}))
    obj.save()
    return obj


def os10_outputs():
    return {"show version": samples.OS10_VERSION, "show inventory": samples.OS10_INVENTORY,
            "show running-configuration": samples.OS10_CONFIG, "show interface status": samples.OS10_STATUS,
            "show lldp neighbors": samples.OS10_LLDP, "show ip arp": samples.OS10_ARP}


class FakeConnection:
    def __init__(self, outputs):
        self.outputs = outputs
        self.disconnected = False

    def send_command(self, command, **kwargs):
        return self.outputs.get(command, "")

    def enable(self):
        pass

    def disconnect(self):
        self.disconnected = True


@drift_settings()
class CollectorTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()
        cls.region = Region.objects.create(name="Europe", slug="europe")
        cls.fx.site.region = cls.region
        cls.fx.site.save()

    def setUp(self):
        super().setUp()
        self.source = DataSource.objects.create(name="switches", type="devices", authoritative=True,
                                                targets_filter={"site": [self.fx.site.slug]}, timeout=10)

    def test_job_log_messages_are_formatted(self):
        # NetBox stores record.msg without its arguments; drift jobs merge them first (and still mask secrets).
        from core.models import Job

        from ..jobs import CollectJob

        job = Job.objects.create(name="collect", job_id=uuid.uuid4())
        runner = CollectJob(job)
        runner.logger.warning("%s: %s", "sw1", "No credential is assigned to this device.")
        runner.logger.info("Collected %d observations from %s", 12, "switches")
        runner.logger.info("plain message with a literal %s")
        self.assertEqual([entry["message"] for entry in job.log_entries],
                         ["sw1: No credential is assigned to this device.", "Collected 12 observations from switches",
                          "plain message with a literal %s"])

    def test_collect_job_skips_push_sources(self):
        """A collect job for an external (push) source, e.g. re-run from the job list, finishes without an error."""
        from core.models import Job

        from ..jobs import CollectJob

        external = DataSource.objects.create(name="pushed", type="external")
        job = Job.objects.create(name="collect", job_id=uuid.uuid4())
        CollectJob(job).run(data_source_id=external.pk)
        self.assertFalse(Snapshot.objects.filter(data_source=external).exists())
        self.assertIn("nothing to collect", " ".join(entry["message"] for entry in job.log_entries))

    def test_driver_mapping(self):
        for slug, expected in (("dellos6", "netmiko:dell_os6"), ("dellos10-10543", "netmiko:dell_os10"),
                               ("cisco_ios", "napalm:ios"), ("ios-xe", "napalm:ios"), ("junos", None)):
            platform = Platform(name=slug, slug=slug)
            self.assertEqual(driver_for(SimpleNamespace(platform=platform)), expected, slug)
        self.assertIsNone(driver_for(SimpleNamespace(platform=None)))

    def test_credential_specificity(self):
        tag = Tag.objects.create(name="core", slug="core")
        self.fx.sw1.tags.add(tag)
        creds = {name: credential(name) for name in ("device", "tag", "platform", "role", "site", "region")}
        for name, scope in (("device", self.fx.sw1), ("tag", tag), ("platform", self.fx.platform),
                            ("role", self.fx.role), ("site", self.fx.site), ("region", self.region)):
            CredentialAssignment.objects.create(credential=creds[name], scope=scope)
        order = [c.name for c in CredentialResolver(self.source, ["ssh_password"]).for_device(self.fx.sw1)]
        self.assertEqual(order, ["device", "tag", "platform", "role", "site", "region"])
        order = [c.name for c in CredentialResolver(self.source, ["ssh_password"]).for_device(self.fx.sw2)]
        self.assertEqual(order, ["platform", "role", "site", "region"])
        # A device filter (role and platform together) comes after a tag and before a single platform or role.
        CredentialAssignment.objects.create(credential=credential("filter"), device_filter={
            "role_id": [self.fx.role.pk], "platform_id": [self.fx.platform.pk], "name": ["sw1"]})
        order = [c.name for c in CredentialResolver(self.source, ["ssh_password"]).for_device(self.fx.sw1)]
        self.assertEqual(order, ["device", "tag", "filter", "platform", "role", "site", "region"])
        order = [c.name for c in CredentialResolver(self.source, ["ssh_password"]).for_device(self.fx.sw2)]
        self.assertEqual(order, ["platform", "role", "site", "region"])  # the filter names sw1 only

    def test_scope_prefixes_limit_targets(self):
        from ipam.models import IPAddress

        address = IPAddress.objects.create(address="10.20.0.5/24")
        iface = self.fx.sw1.interfaces.first()
        address.assigned_object = iface
        address.save()
        self.fx.sw1.primary_ip4 = address
        self.fx.sw1.save()
        self.source.scope_prefixes = ["10.20.0.0/16"]
        self.source.save()
        self.assertEqual([d.name for d in DeviceCollector(self.source).target_queryset()], [self.fx.sw1.name])
        self.source.scope_prefixes = ["192.0.2.0/24"]
        self.assertEqual(list(DeviceCollector(self.source).target_queryset()), [])
        # Specific devices are an ID filter, still inside the scope.
        self.source.scope_prefixes = []
        self.source.targets_filter = {"id": [self.fx.sw2.pk]}
        self.assertEqual([d.name for d in DeviceCollector(self.source).target_queryset()], [self.fx.sw2.name])
        # "Other filters" saves every value as a list, booleans included ("has_oob_ip=true").
        self.source.targets_filter = {"id": [self.fx.sw2.pk], "has_primary_ip": ["false"]}
        self.assertEqual([d.name for d in DeviceCollector(self.source).target_queryset()], [self.fx.sw2.name])
        self.source.targets_filter = {"has_primary_ip": "true"}  # only sw1 was given one above
        self.assertEqual([d.name for d in DeviceCollector(self.source).target_queryset()], [self.fx.sw1.name])

    def test_only_assigned_credentials_are_tried(self):
        # A credential assigned elsewhere, or one left on the source from before, is never used for a device.
        other_site = Site.objects.create(name="Elsewhere", slug="elsewhere")
        CredentialAssignment.objects.create(credential=credential("elsewhere"), scope=other_site)
        CredentialAssignment.objects.create(credential=credential("sw2-only"), scope=self.fx.sw2)
        DataSource.objects.filter(pk=self.source.pk).update(credential=credential("stale-default"))
        self.source.refresh_from_db()
        resolver = CredentialResolver(self.source, ["ssh_password", "snmp_v2c"])
        self.assertEqual(resolver.for_device(self.fx.sw1), [])
        self.assertEqual([c.name for c in resolver.for_device(self.fx.sw2)], ["sw2-only"])
        self.assertEqual(resolver.for_device(None), [])

        collector = DeviceCollector(self.source)
        with mock.patch.object(DeviceCollector, "_cli") as cli, mock.patch("netbox_drift.collectors.devices.collect_snmp") as snmp,                 mock.patch("netbox_drift.collectors.devices.resolve_secrets") as secrets:
            data, error = collector._collect_one(self.fx.sw1, "netmiko:dell_os10", [], [])
        self.assertIsNone(data)
        self.assertIn("No credential is assigned", error)
        cli.assert_not_called()
        snmp.assert_not_called()
        secrets.assert_not_called()

    def test_source_credential_cleared_for_network_devices(self):
        self.source.credential = credential("ignored")
        self.source.clean()
        self.assertIsNone(self.source.credential)

    def test_cli_collection_with_auth_fallback_and_health(self):
        bad = credential("bad")
        good = credential("good")
        CredentialAssignment.objects.create(credential=bad, scope=self.fx.site, priority=1)
        CredentialAssignment.objects.create(credential=good, scope=self.fx.site, priority=2)
        import netmiko

        def connect(**params):
            if params["password"] == "bad-pw":
                raise netmiko.NetmikoAuthenticationException("Authentication to device failed.")
            return FakeConnection(os10_outputs())

        with mock.patch("netmiko.ConnectHandler", side_effect=connect), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing") as queue:
            snapshot = run_collector(self.source)
        queue.assert_called_once()
        self.assertEqual(snapshot.status, "queued")
        self.assertEqual(snapshot.scope["devices"], sorted([self.fx.sw1.name, self.fx.sw2.name]))
        self.assertTrue(snapshot.complete)
        devices = snapshot.observations.filter(obs_type="device")
        self.assertEqual(devices.count(), 2)
        self.assertTrue(snapshot.observations.filter(obs_type="interface", natural_key__name="ethernet1/1/1").exists())
        bad.refresh_from_db()
        good.refresh_from_db()
        self.assertEqual(bad.failure_count, 1)
        self.assertNotIn("bad-pw", bad.last_failure_message)
        self.assertIsNotNone(good.last_used)
        self.assertEqual(good.failure_count, 0)

    def test_repeated_auth_failures_raise_compliance_deviation(self):
        only = credential("only")
        CredentialAssignment.objects.create(credential=only, scope=self.fx.site)
        import netmiko

        with mock.patch("netmiko.ConnectHandler",
                        side_effect=netmiko.NetmikoAuthenticationException("Authentication failed")), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            for _ in range(3):  # three consecutive runs with failures
                snapshot = run_collector(self.source)
        self.assertEqual(sorted(snapshot.scope["failed_targets"]), sorted([self.fx.sw1.name, self.fx.sw2.name]))
        deviation = Deviation.objects.get(object_type="credential")
        self.assertEqual(deviation.kind, "compliance")
        with mock.patch("netmiko.ConnectHandler", return_value=FakeConnection(os10_outputs())), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            run_collector(self.source)
        deviation.refresh_from_db()
        self.assertEqual(deviation.status, "resolved")

    def test_snmp_fallback(self):
        CredentialAssignment.objects.create(credential=credential("cli"), scope=self.fx.site)
        CredentialAssignment.objects.create(credential=credential("snmp", kind="snmp_v2c"), scope=self.fx.site)
        snmp_data = {"facts": {"hostname": "sw1", "serial": "AAA111", "model": "SW-48", "os_version": "10.5.4.3"},
                     "interfaces": {"ethernet1/1/1": {"enabled": True, "oper_status": "up"}}, "ips": [], "vlans": {},
                     "neighbors": [], "arp": [], "inventory": [], "config": ""}
        with mock.patch("netmiko.ConnectHandler", side_effect=TimeoutError("timed out")), \
                mock.patch("netbox_drift.collectors.devices.collect_snmp", return_value=snmp_data) as snmp, \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            snapshot = run_collector(self.source)
        self.assertEqual(snmp.call_count, 2)
        self.assertEqual(snapshot.observations.filter(obs_type="device").count(), 2)
        self.assertFalse(snapshot.scope.get("failed_targets"), snapshot.warnings)
        # The snapshot says why SNMP was used.
        self.assertTrue(any("Collected over SNMP because CLI collection failed" in w["message"]
                            for w in snapshot.warnings), snapshot.warnings)

    def test_snmp_tries_each_address(self):
        collector = DeviceCollector(self.source)
        snmp_credential = credential("snmp", kind="snmp_v2c")
        data = {"facts": {}, "interfaces": {}}
        with mock.patch("netbox_drift.collectors.devices.collect_snmp",
                        side_effect=[AuthenticationFailed("SNMP: no response"), data]) as snmp:
            self.assertEqual(collector._snmp_any_address(["192.0.2.1", "192.0.2.2"], snmp_credential, {}),
                             (data, "192.0.2.2"))
        self.assertEqual([c.args[0] for c in snmp.call_args_list], ["192.0.2.1", "192.0.2.2"])
        with mock.patch("netbox_drift.collectors.devices.collect_snmp",
                        side_effect=AuthenticationFailed("SNMP: no response")), self.assertRaises(AuthenticationFailed):
            collector._snmp_any_address(["192.0.2.1", "192.0.2.2"], snmp_credential, {})

    def test_failures_recorded(self):
        self.source.targets_filter = {"site": ["no-such-site"]}
        self.source.save()
        snapshot = run_collector(self.source)
        self.assertEqual(snapshot.status, "failed")
        self.source.refresh_from_db()
        self.assertEqual(self.source.consecutive_failures, 1)
        ok, message = test_connection(self.source)
        self.assertFalse(ok)
        external = DataSource.objects.create(name="ext", type="external")
        self.assertFalse(test_connection(external)[0])

    def test_test_connection_reports_without_secrets(self):
        CredentialAssignment.objects.create(credential=credential("t"), scope=self.fx.site)
        with mock.patch("netmiko.ConnectHandler", return_value=FakeConnection(os10_outputs())):
            ok, message = DeviceCollector(self.source).test_connection()
        self.assertTrue(ok, message)
        self.assertNotIn("t-pw", message)

    def test_login_and_command_timeouts(self):
        """Slow switches: the login timeout covers connect/banner/auth, the command timeout each command's output."""
        import netmiko

        CredentialAssignment.objects.create(credential=credential("slow"), scope=self.fx.site)
        self.source.login_timeout, self.source.timeout = 120, 300
        self.source.save()
        seen, reads = [], []

        class Slow(FakeConnection):
            def send_command(self, command, **kwargs):
                reads.append(kwargs.get("read_timeout"))
                if command == "show running-configuration":
                    raise netmiko.ReadTimeout("Pattern not detected")
                return super().send_command(command, **kwargs)

        def connect(**params):
            seen.append(params)
            return Slow(os10_outputs())

        with mock.patch("netmiko.ConnectHandler", side_effect=connect), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            snapshot = run_collector(self.source)
        self.assertEqual({(p["conn_timeout"], p["auth_timeout"], p["banner_timeout"], p["timeout"]) for p in seen},
                         {(120, 120, 120, 300)})  # no longer capped at 30 s
        # Netmiko waits a fixed 20 s for the first prompt unless read_timeout_override is set.
        self.assertEqual({p["read_timeout_override"] for p in seen}, {120})
        self.assertEqual(set(reads), {300})
        notes = [w["message"] for w in snapshot.warnings if "command timeout" in w["message"]]
        self.assertEqual(len(notes), 2)  # one per switch
        self.assertIn("'show running-configuration' did not finish within the command timeout (300 s)", notes[0])

        # Logged in but no prompt within the login timeout (Netmiko's ReadTimeout during session setup).
        with mock.patch("netmiko.ConnectHandler", side_effect=netmiko.ReadTimeout("Pattern not detected")), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            snapshot = run_collector(self.source)
        self.assertTrue(any("CLI prompt did not appear within the login timeout (120 s)" in w["message"]
                            for w in snapshot.warnings), snapshot.warnings)

        # A login that times out says which timeout to raise.
        with mock.patch("netmiko.ConnectHandler", side_effect=netmiko.NetmikoTimeoutException("timed out")), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            snapshot = run_collector(self.source)
        self.assertTrue(any("login timeout 120 s" in w["message"] for w in snapshot.warnings), snapshot.warnings)

    def test_read_timeout_switches_to_command_timeout_after_login(self):
        import netmiko

        CredentialAssignment.objects.create(credential=credential("rt"), scope=self.fx.site)
        self.source.login_timeout, self.source.timeout = 90, 200
        self.source.save()
        connections = []

        def connect(**params):
            connection = FakeConnection(os10_outputs())
            connection.read_timeout_override = params["read_timeout_override"]
            connections.append(connection)
            return connection

        with mock.patch("netmiko.ConnectHandler", side_effect=connect), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            run_collector(self.source)
        self.assertEqual({c.read_timeout_override for c in connections}, {200})
        self.assertTrue(netmiko)

    def test_falls_back_to_next_address_when_refused(self):
        """A primary IP that refuses SSH (e.g. a data-link address) falls back to the next-best address."""
        import netmiko

        from ipam.models import IPAddress

        CredentialAssignment.objects.create(credential=credential("fb"), scope=self.fx.site)
        IPAddress.objects.create(address="10.99.0.1/24", status="active",
                                 assigned_object=self.fx.iface(self.fx.sw1, "ethernet1/1/3"))
        from dcim.models import Device

        self.assertEqual(DeviceCollector.addresses_for(Device.objects.get(pk=self.fx.sw1.pk)),
                         ["10.10.0.1", "10.99.0.1"])
        hosts = []

        def connect(**params):
            hosts.append(params["host"])
            if params["host"] == "10.10.0.1":
                try:
                    raise ConnectionRefusedError(111, "Connection refused")
                except ConnectionRefusedError:
                    raise netmiko.NetmikoTimeoutException("TCP connection to device failed.")
            return FakeConnection(os10_outputs())

        with mock.patch("netmiko.ConnectHandler", side_effect=connect), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            snapshot = run_collector(self.source)
        self.assertFalse(snapshot.scope.get("failed_targets"), snapshot.warnings)
        self.assertEqual(hosts.count("10.10.0.1"), 1)
        note = next(w["message"] for w in snapshot.warnings if "Collected over" in w["message"])
        self.assertIn("Collected over 10.99.0.1 because 10.10.0.1:22: connection refused", note)
        self.assertIn("make it the device's primary IP", note)

        # With nowhere else to go, the error says why.
        with mock.patch("netmiko.ConnectHandler", side_effect=connect), \
                mock.patch.object(DeviceCollector, "addresses_for", return_value=["10.10.0.1"]), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            snapshot = run_collector(self.source)
        self.assertTrue(any("10.10.0.1:22: connection refused (SSH is not listening on this address)" in w["message"]
                            for w in snapshot.warnings), snapshot.warnings)

    def test_connection_reasons(self):
        import errno

        from ..collectors.devices import _connect_reason

        def chained(cause):
            try:
                try:
                    raise cause
                except OSError:
                    raise RuntimeError("TCP connection to device failed.")
            except RuntimeError as exc:
                return exc

        self.assertEqual(_connect_reason(chained(OSError(errno.EHOSTUNREACH, "No route")), 30),
                         ("host unreachable", True))
        self.assertEqual(_connect_reason(chained(TimeoutError()), 30),
                         ("no answer within the login timeout (30 s)", False))
        self.assertEqual(_connect_reason(RuntimeError("other"), 30), (None, False))

    def test_napalm_gets_login_and_command_timeouts(self):
        self.source.login_timeout, self.source.timeout = 90, 240
        driver = mock.Mock()
        driver.return_value.get_facts.return_value = {}
        collector = DeviceCollector(self.source)
        with mock.patch("napalm.get_network_driver", return_value=driver), \
                mock.patch("netbox_drift.collectors.devices.ios.from_napalm", return_value={"facts": {}}):
            collector._cli("napalm:ios", "10.0.0.1", credential("ios"), {"password": "p"})
        kwargs = driver.call_args.kwargs
        self.assertEqual(kwargs["timeout"], 240)
        self.assertEqual({k: kwargs["optional_args"][k] for k in ("conn_timeout", "auth_timeout", "banner_timeout",
                                                                  "read_timeout_override")},
                         {"conn_timeout": 90, "auth_timeout": 90, "banner_timeout": 90, "read_timeout_override": 90})
        # After open(), the underlying Netmiko connection waits up to the command timeout for every read.
        self.assertEqual(driver.return_value.device.read_timeout_override, 240)

    def test_collect_job_time_limit(self):
        """Long timeouts must not be cut off by RQ's default job limit (300 s)."""
        from ..collectors.devices import COMMANDS_PER_DEVICE, collection_time_limit
        from ..jobs import CollectJob

        self.assertEqual(collection_time_limit(self.source), 300 + 30 + COMMANDS_PER_DEVICE * 10)  # short timeouts
        self.source.login_timeout, self.source.timeout, self.source.concurrency = 120, 300, 1
        # Two switches, one at a time, each allowed a full login and every command.
        self.assertEqual(collection_time_limit(self.source), 2 * (120 + COMMANDS_PER_DEVICE * 300) + 300)
        with mock.patch.object(CollectJob, "enqueue") as enqueue:
            CollectJob.enqueue_for(self.source)
        self.assertEqual(enqueue.call_args.kwargs["job_timeout"], collection_time_limit(self.source))
        vcenter = DataSource.objects.create(name="vc-limit", type="vcenter", parameters={"host": "h"})
        with mock.patch.object(CollectJob, "enqueue") as enqueue:
            CollectJob.enqueue_for(vcenter)
        self.assertEqual(enqueue.call_args.kwargs["job_timeout"], 30 * 60)  # its size isn't known beforehand


class KeyOnlySSHServer:
    """A loopback SSH server that accepts one public key and nothing else, with a bare Cisco/Dell-like prompt and an
    empty NETCONF service (Junos)."""
    PROMPT = "DC1-CORE-01#"

    def __init__(self, public_key):
        self.public_key = public_key
        self.logins = []  # key fingerprints that were let in
        self.transports = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.host_key = paramiko.ECDSAKey.generate()

    def __enter__(self):
        threading.Thread(target=self._accept, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.listener.close()
        for transport in self.transports:
            transport.close()

    def _accept(self):
        server = self

        class Policy(paramiko.ServerInterface):
            def get_allowed_auths(self, username):
                return "publickey"

            def check_auth_publickey(self, username, key):
                if key.asbytes() != server.public_key.asbytes():
                    return paramiko.AUTH_FAILED
                server.logins.append(key.fingerprint)
                return paramiko.AUTH_SUCCESSFUL

            def check_channel_request(self, kind, chanid):
                return paramiko.OPEN_SUCCEEDED

            def check_channel_pty_request(self, *args):
                return True

            def check_channel_shell_request(self, channel):
                threading.Thread(target=server._shell, args=(channel,), daemon=True).start()
                return True

            def check_channel_subsystem_request(self, channel, name):
                threading.Thread(target=server._netconf, args=(channel,), daemon=True).start()
                return name == "netconf"

        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return  # closed by __exit__
            transport = paramiko.Transport(client)
            self.transports.append(transport)
            transport.add_server_key(self.host_key)
            try:
                transport.start_server(server=Policy())
            except (paramiko.SSHException, EOFError):
                continue

    def _shell(self, channel):
        """Echo each command, answer nothing and show the prompt again."""
        try:
            channel.sendall(f"\r\n{self.PROMPT}".encode())
            pending = b""
            while data := channel.recv(1024):
                pending += data
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    channel.sendall(line.strip() + f"\r\n{self.PROMPT}".encode())
        except OSError:
            pass  # the client hung up

    def _netconf(self, channel):
        """Say hello, then answer every request with an empty reply."""
        end, base = b"]]>]]>", 'xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"'
        try:
            channel.sendall(f"<hello {base}><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability>"
                            f"</capabilities><session-id>1</session-id></hello>".encode() + end)
            pending = b""
            while data := channel.recv(4096):
                pending += data
                while end in pending:
                    request, pending = pending.split(end, 1)
                    if message := re.search(rb'message-id="([^"]+)"', request):
                        channel.sendall(f'<rpc-reply {base} message-id="{message[1].decode()}"><ok/></rpc-reply>'
                                        .encode() + end)
        except OSError:
            pass  # the client hung up


@drift_settings()
class SSHKeyLoginTests(TestCase):
    """SSH key credentials log in for real (loopback server), through the real NAPALM and Netmiko drivers."""

    def setUp(self):
        super().setUp()
        self.source = DataSource.objects.create(name="switches", type="devices", timeout=10, login_timeout=10)
        self.key = ed25519.Ed25519PrivateKey.generate()

    def pem(self, key, encoding, passphrase=None):
        protection = serialization.BestAvailableEncryption(passphrase.encode()) if passphrase else \
            serialization.NoEncryption()
        return key.private_bytes(serialization.Encoding.PEM, encoding, protection).decode()

    def login(self, driver, secrets):
        """Collect from the server; returns how many times the stored key was accepted."""
        public_key = paramiko.Ed25519Key.from_private_key(
            io.StringIO(self.pem(self.key, serialization.PrivateFormat.OpenSSH)))
        with KeyOnlySSHServer(public_key) as server:
            cred = Credential(name="key", type="ssh_key", username="netops", options={"port": server.port})
            facts = {"hostname": "DC1-CORE-01"}
            with mock.patch("napalm.ios.IOSDriver.get_facts", return_value=facts), \
                    mock.patch("napalm.junos.JunOSDriver.get_facts", return_value=facts):
                DeviceCollector(self.source)._cli(driver, "127.0.0.1", cred, secrets)
        return len(server.logins)

    def test_napalm_logs_in_with_the_stored_key(self):
        for encoding in (serialization.PrivateFormat.OpenSSH, serialization.PrivateFormat.PKCS8):
            for passphrase in (None, "pass phrase"):
                with self.subTest(encoding=str(encoding), passphrase=bool(passphrase)):
                    secrets = {"private_key": self.pem(self.key, encoding, passphrase), "key_passphrase": passphrase}
                    for driver in ("napalm:ios", "napalm:junos"):
                        with self.subTest(driver=driver):
                            self.assertTrue(self.login(driver, secrets))

    def test_junos_reads_the_key_from_memory(self):
        """Junos only takes a key file path: it gets one to an in-memory file, which is gone after the login."""
        paths = []
        load = paramiko.PKey.from_path

        def from_path(path, passphrase=None):
            paths.append((path, os.readlink(path)))
            return load(path, passphrase)

        secrets = {"private_key": self.pem(self.key, serialization.PrivateFormat.OpenSSH, "pass phrase"),
                   "key_passphrase": "pass phrase"}
        before = set(os.listdir("/proc/self/fd"))
        with mock.patch("paramiko.PKey.from_path", side_effect=from_path):
            self.assertTrue(self.login("napalm:junos", secrets))
        [(path, target)] = paths
        self.assertTrue(target.startswith("/memfd:"), target)
        leaked = [fd for fd in set(os.listdir("/proc/self/fd")) - before
                  if os.path.exists(f"/proc/self/fd/{fd}") and "memfd" in os.readlink(f"/proc/self/fd/{fd}")]
        self.assertEqual(leaked, [])

    def test_junos_never_tries_the_workers_own_keys(self):
        """Only assigned credentials may be tried, not key files in the worker's ~/.ssh."""
        own = self.pem(self.key, serialization.PrivateFormat.OpenSSH)
        other = self.pem(ed25519.Ed25519PrivateKey.generate(), serialization.PrivateFormat.OpenSSH)
        with tempfile.TemporaryDirectory() as home, mock.patch.dict(os.environ, {"HOME": home}):
            os.mkdir(f"{home}/.ssh")
            with open(f"{home}/.ssh/id_ed25519", "w") as f:
                f.write(own)  # the server would accept this one
            with self.assertRaises(AuthenticationFailed):
                self.login("napalm:junos", {"private_key": other})

    def test_netmiko_logs_in_with_the_stored_key(self):
        secrets = {"private_key": self.pem(self.key, serialization.PrivateFormat.OpenSSH)}
        self.assertTrue(self.login("netmiko:dell_os10", secrets))

    def test_wrong_key_is_an_authentication_failure(self):
        """So the next assigned credential is tried and the credential's health is recorded."""
        other = self.pem(ed25519.Ed25519PrivateKey.generate(), serialization.PrivateFormat.OpenSSH)
        for driver in ("napalm:ios", "napalm:junos", "netmiko:dell_os10"):
            with self.subTest(driver=driver), self.assertRaises(AuthenticationFailed):
                self.login(driver, {"private_key": other})

    def test_unreadable_key_is_reported(self):
        for driver in ("napalm:ios", "napalm:junos", "netmiko:dell_os10"):
            with self.subTest(driver=driver), \
                    self.assertRaisesMessage(AuthenticationFailed, "The private key could not be loaded."):
                self.login(driver, {"private_key": "not a key"})


def napalm_driver(connection, hostname="DC1-CORE-01", vendor="", config="", interfaces=()):
    """A NAPALM driver class whose getters return this and whose device connection is `connection`."""
    class Driver:
        def __init__(self, *args, **kwargs):
            self.device = connection

        def open(self):
            pass

        def close(self):
            pass

        def get_facts(self):
            return {"hostname": hostname, "serial_number": "AAA111", "model": "SW-48", "vendor": vendor,
                    "os_version": "1.2.3"}

        def get_interfaces(self):
            return {name: {"is_enabled": True, "is_up": True} for name in interfaces}

        def get_config(self, retrieve="all"):
            return {"running": config}

        def __getattr__(self, name):
            return lambda *a, **k: {}

    return Driver


@drift_settings()
class NapalmDriverTests(TestCase):
    """What each NAPALM driver offered in Drift settings reports, asks for and has parsed."""

    # A config every IOS-style parser reads as an access port on VLAN 10 in LAG 1.
    IOS_STYLE = ("interface Ethernet1\n switchport mode access\n switchport access vlan 10\n"
                 " channel-group 1 mode active\n!\n")

    def setUp(self):
        super().setUp()
        self.source = DataSource.objects.create(name="switches", type="devices", timeout=10)

    def collect(self, driver, **kwargs):
        """Returns (data, commands sent on top of the getters')."""
        connection = mock.Mock()
        connection.send_command.return_value = ""
        with mock.patch("napalm.get_network_driver", return_value=napalm_driver(connection, **kwargs)):
            data = DeviceCollector(self.source)._cli(driver, "192.0.2.1", credential(f"c{uuid.uuid4()}"),
                                                     {"password": "p"})
        return data, [call.args[0] for call in connection.send_command.call_args_list]

    def test_platform_and_config_format_follow_the_driver(self):
        from ..collectors.devices import device_observations

        for driver, platform in (("napalm:ios", "cisco_ios"), ("napalm:nxos_ssh", "cisco_nxos"),
                                 ("napalm:iosxr", "cisco_iosxr"), ("napalm:eos", "arista_eos"),
                                 ("napalm:junos", "juniper_junos")):
            with self.subTest(driver=driver):
                data, _ = self.collect(driver, config="some config\n")
                observations = {o["type"]: o["data"] for o in device_observations("d0", data)}
                self.assertEqual(observations["device"]["platform"], platform)
                self.assertEqual(observations["config"]["format"], platform)

    def test_every_offered_napalm_driver_has_a_platform(self):
        from ..forms.settings import DRIVER_CHOICES

        for driver, _ in DRIVER_CHOICES:
            if driver.startswith("napalm:"):
                with self.subTest(driver=driver):
                    self.assertTrue(self.collect(driver)[0]["facts"]["platform"])

    def test_unknown_driver_reports_no_platform(self):
        """A driver only set in configuration.py: no platform (so no mismatch) and no guessed manufacturer."""
        data, commands = self.collect("napalm:other_os", config=self.IOS_STYLE, interfaces=["Ethernet1"])
        self.assertEqual((data["facts"]["platform"], data["facts"]["vendor"]), ("", ""))
        self.assertNotIn("mode", data["interfaces"]["Ethernet1"])
        self.assertEqual(commands, [])

    def test_only_commands_the_platform_has_are_sent(self):
        cdp, inventory = "show cdp neighbors detail", "show inventory"
        for driver, expected in (("napalm:ios", [cdp, inventory, "show interfaces switchport"]),
                                 ("napalm:nxos_ssh", [cdp, inventory]), ("napalm:eos", [inventory]),
                                 ("napalm:iosxr", []), ("napalm:junos", [])):
            with self.subTest(driver=driver):
                self.assertEqual(self.collect(driver)[1], expected)

    def test_config_is_parsed_only_where_it_is_ios_style(self):
        """NX-OS and EOS port VLANs and LAGs come from their config, which uses the IOS interface syntax."""
        for driver, parsed in (("napalm:ios", True), ("napalm:nxos_ssh", True), ("napalm:eos", True),
                               ("napalm:iosxr", False), ("napalm:junos", False)):
            with self.subTest(driver=driver):
                data, _ = self.collect(driver, config=self.IOS_STYLE, interfaces=["Ethernet1"])
                port = data["interfaces"]["Ethernet1"]
                self.assertEqual((port.get("mode"), port.get("untagged_vlan"), port.get("lag")),
                                 ("access", 10, "Port-channel1") if parsed else (None, None, None))
                self.assertEqual(data["config"], self.IOS_STYLE)

    def test_no_platform_deviation_for_a_correctly_documented_device(self):
        from ..engine.processing import process_snapshot

        fx = Fixtures()
        Platform.objects.create(name="Cisco IOS", slug="cisco_ios")  # what the wrong fix would have set
        CredentialAssignment.objects.create(credential=credential("cli"), scope=fx.site)
        self.source.targets_filter = {"id": [fx.sw1.pk]}
        self.source.save()
        for driver, name, slug in (("napalm:nxos_ssh", "Cisco NX-OS", "cisco-nx-os"),
                                   ("napalm:nxos_ssh", "NX-OS 10.3", "nxos-103"),
                                   ("napalm:iosxr", "Cisco IOS-XR", "cisco-ios-xr"),
                                   ("napalm:iosxr", "IOS XR", "iosxr"),
                                   ("napalm:eos", "Arista EOS", "arista-eos"), ("napalm:eos", "EOS", "eos"),
                                   ("napalm:junos", "Juniper Junos", "juniper-junos"),
                                   ("napalm:junos", "Junos OS", "junos")):
            with self.subTest(driver=driver, slug=slug):
                fx.sw1.platform = Platform.objects.create(name=name, slug=slug)
                fx.sw1.save()
                fake = napalm_driver(mock.Mock(), hostname="sw1")
                with drift_settings(driver_map={f"^{slug}$": driver}), no_alert_jobs(), \
                        mock.patch("napalm.get_network_driver", return_value=fake), \
                        mock.patch("netbox_drift.ingestion.loader.queue_processing"):
                    snapshot = run_collector(self.source)
                    process_snapshot(snapshot)
                self.assertEqual(snapshot.observations.filter(obs_type="device").count(), 1, snapshot.warnings)
                self.assertFalse(Deviation.objects.filter(field="platform").exclude(status="resolved").exists())


@drift_settings()
class SSHSessionLogTests(TestCase):
    """Drift settings → SSH session log: what is recorded, masked, saved and pruned."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        from ..constants import clear_settings_cache

        clear_settings_cache()
        self.addCleanup(clear_settings_cache)
        self.source = DataSource.objects.create(name="ssh-log", type="devices", targets_filter={"site": [self.fx.site.slug]},
                                                timeout=10)

    def outputs(self):
        outputs = os10_outputs()
        outputs["show running-configuration"] += ("\nusername admin password good-pw role sysadmin\n"
                                                   "enable password 7 0822455D0A16\n"
                                                   "snmp-server community s3cr3t-comm ro\n")
        return outputs

    def run_with_fallback(self):
        import netmiko

        bad = credential("bad")
        good = credential("good", secret={"password": "good-pw", "enable_secret": "en-secret"})
        CredentialAssignment.objects.create(credential=bad, scope=self.fx.site, priority=1)
        CredentialAssignment.objects.create(credential=good, scope=self.fx.site, priority=2)

        def connect(**params):
            if params["password"] == "bad-pw":
                raise netmiko.NetmikoAuthenticationException("Authentication to device failed.")
            return FakeConnection(self.outputs())

        with mock.patch("netmiko.ConnectHandler", side_effect=connect), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            return run_collector(self.source)

    def test_off_by_default(self):
        from ..models import SSHSession

        self.run_with_fallback()
        self.assertFalse(SSHSession.objects.exists())

    def test_sessions_commands_and_masking(self):
        from ..models import SSHSession

        with drift_settings(ssh_log_enabled=True):
            snapshot = self.run_with_fallback()
        sessions = SSHSession.objects.filter(data_source=self.source)
        # Two switches, each tried with the rejected credential first, then the working one.
        self.assertEqual(sessions.count(), 4)
        self.assertEqual(set(sessions.values_list("in_snapshot", flat=True)), {snapshot.pk})
        failed = sessions.filter(status="auth_failed")
        self.assertEqual(sorted(failed.values_list("credential_name", flat=True)), ["bad", "bad"])
        self.assertFalse(failed.exclude(command_count=0).exists())
        ok = sessions.get(status="success", device=self.fx.sw1)
        self.assertEqual((ok.credential_name, ok.username, ok.driver, ok.purpose),
                         ("good", "netops", "netmiko:dell_os10", "collection"))
        commands = list(ok.commands.order_by("sequence").values_list("command", flat=True))
        self.assertEqual(commands[0], "enable")  # the enable secret is set, so privileged mode comes first
        self.assertTrue(set(os10_outputs()) <= set(commands[1:]), commands)
        self.assertEqual(ok.command_count, len(commands))
        self.assertIsNotNone(ok.finished)
        config = ok.commands.get(command="show running-configuration").output
        for secret in ("good-pw", "0822455D0A16", "s3cr3t-comm", "en-secret"):
            self.assertNotIn(secret, config)
        self.assertIn("enable password [redacted]", config)
        self.assertIn("snmp-server community [redacted]", config)  # the line is kept, the value masked

    def test_test_connection_is_logged(self):
        from ..models import SSHSession

        CredentialAssignment.objects.create(credential=credential("t"), scope=self.fx.site)
        with drift_settings(ssh_log_enabled=True), \
                mock.patch("netmiko.ConnectHandler", return_value=FakeConnection(os10_outputs())):
            ok, message = DeviceCollector(self.source).test_connection()
        self.assertTrue(ok, message)
        session = SSHSession.objects.get(data_source=self.source)
        self.assertEqual((session.purpose, session.in_snapshot_id, session.status), ("test", None, "success"))

    def test_napalm_getters_are_recorded(self):
        """NAPALM sends its CLI commands through its Netmiko connection, which is what gets wrapped."""
        from ..collectors.session_log import SessionRecorder

        class FakeNapalm:
            def __init__(self, *args, **kwargs):
                self.device = FakeConnection({"show version": "Cisco IOS XE 17.9", "show cdp neighbors detail": ""})

            def open(self):
                pass

            def close(self):
                pass

            def get_facts(self):
                return {"os_version": self.device.send_command("show version")}

            def __getattr__(self, name):
                return lambda *a, **k: {}

        collector = DeviceCollector(self.source)
        collector.ssh_log_enabled = True
        cred = credential("ios")
        with mock.patch("napalm.get_network_driver", return_value=FakeNapalm), \
                mock.patch("netbox_drift.collectors.devices.ios.from_napalm", return_value={"facts": {}}):
            collector._cli("napalm:ios", "10.0.0.1", cred, {"password": "ios-pw"}, device=self.fx.sw1)
        recorder = collector.session_logs[0]
        self.assertIsInstance(recorder, SessionRecorder)
        commands = [c["command"] for c in recorder.commands]
        self.assertEqual(commands[0], "show version")
        self.assertIn("show cdp neighbors detail", commands)
        self.assertEqual(recorder.commands[0]["output"], "Cisco IOS XE 17.9")

    def test_recorder_details(self):
        from ..collectors.base import AuthenticationFailed, CollectorError
        from ..collectors.session_log import SessionRecorder
        from ..secrets import secret_scope

        class Connection(FakeConnection):
            def send_command_timing(self, command, **kwargs):
                raise OSError("socket closed")

        recorder = SessionRecorder(None, "10.0.0.9", 22, "netmiko:dell_os6", None)
        connection = recorder.wrap(Connection({"show big": "x" * 100, "show list": [{"port": "1"}],
                                               "show running-configuration": "% Error: Unrecognized command."}))
        recorder.wrap(connection)  # wrapping twice records once
        with secret_scope({"password": "pw-in-output"}), \
                mock.patch("netbox_drift.collectors.session_log.SSH_LOG_OUTPUT_LIMIT", 50):
            connection.send_command("show big")
            connection.send_command("show list")
            connection.outputs["show echo"] = "banner pw-in-output"
            connection.send_command("show echo")
            with self.assertRaises(OSError):
                connection.send_command_timing("terminal length 0")
            connection.send_command("show running-configuration")
        big, listed, echo, failed, refused = recorder.commands
        self.assertEqual(refused["error"], "Device replied with an error: % Error: Unrecognized command.")
        self.assertEqual(big["error"], "")
        self.assertEqual((len(big["output"]), big["truncated"]), (50, True))
        self.assertIn('"port": "1"', listed["output"])
        self.assertEqual(echo["output"], "banner [redacted]")
        self.assertEqual(failed["error"], "OSError: socket closed")
        for exc, status in ((None, "success"), (AuthenticationFailed("Authentication failed: X"), "auth_failed"),
                            (CollectorError("Connection failed: NetmikoTimeoutException"), "connect_failed"),
                            (ValueError("odd"), "error")):
            recorder.session["status"] = "success"
            recorder.finish(exc)
            self.assertEqual(recorder.session["status"], status)

    def test_retention(self):
        import datetime

        from django.utils import timezone

        from ..collectors.session_log import prune_sessions
        from ..models import SSHSession

        now = timezone.now()
        for days in (1, 6, 8, 40):
            SSHSession.objects.create(data_source=self.source, host=f"h{days}", started=now - datetime.timedelta(days=days))
        self.assertEqual(prune_sessions(now), 2)  # default 7 days, even with logging off
        self.assertEqual(sorted(SSHSession.objects.values_list("host", flat=True)), ["h1", "h6"])
        with drift_settings(ssh_log_retention_days=2):
            self.assertEqual(prune_sessions(now), 1)
        self.assertEqual(list(SSHSession.objects.values_list("host", flat=True)), ["h1"])


@drift_settings()
class VCenterTests(TestCase):
    def test_observations_from_property_collector(self):
        from pyVmomi import vim

        from ..collectors.vcenter import VCenterCollector

        source = DataSource.objects.create(name="vc", type="vcenter", parameters={"host": "vc.example.invalid"})
        datacenter = SimpleNamespace(_moId="datacenter-1", name="DC1", parent=None)
        folder = SimpleNamespace(_moId="group-h1", parent=datacenter)
        cluster = SimpleNamespace(_moId="domain-c1", name="prod", parent=folder)
        host = SimpleNamespace(_moId="host-1", name="esx1.example.invalid", parent=cluster)
        vnic = SimpleNamespace(spec=SimpleNamespace(ip=SimpleNamespace(ipAddress="192.0.2.11")))
        disk = vim.vm.device.VirtualDisk(key=2000, capacityInKB=41943040,
                                         deviceInfo=vim.Description(label="Hard disk 1", summary=""))
        nic = vim.vm.device.VirtualVmxnet3(key=4000, macAddress="00:50:56:aa:bb:cc",
                                           deviceInfo=vim.Description(label="Network adapter 1", summary="VM Net"),
                                           connectable=vim.vm.device.VirtualDevice.ConnectInfo(connected=True))
        guest = SimpleNamespace(macAddress="00:50:56:aa:bb:cc", ipConfig=SimpleNamespace(ipAddress=[
            SimpleNamespace(ipAddress="10.20.0.5", prefixLength=24),
            SimpleNamespace(ipAddress="fe80::1", prefixLength=64)]))
        raw = {
            "clusters": [(cluster, {"name": "prod", "parent": folder})],
            "hosts": [(host, {"name": "esx1.example.invalid", "hardware.systemInfo.serialNumber": "SRV123",
                              "hardware.systemInfo.model": "PowerEdge R650", "hardware.systemInfo.vendor": "Dell",
                              "config.product.version": "8.0.2", "parent": cluster, "config.network.vnic": [vnic]})],
            "vms": [(SimpleNamespace(_moId="vm-10"), {
                "name": "app-01", "config.instanceUuid": "uuid-10", "config.template": False,
                "runtime.powerState": "poweredOn", "config.hardware.numCPU": 4, "config.hardware.memoryMB": 8192,
                "config.hardware.device": [disk, nic], "guest.net": [guest], "guest.guestFullName": "Ubuntu",
                "runtime.host": host}),
                (SimpleNamespace(_moId="vm-11"), {"name": "tmpl", "config.template": True})],
            "datacenters": {"datacenter-1": "DC1"},
        }
        collector = VCenterCollector(source)
        collector.clusters = ["prod"]
        observations = collector.to_observations(raw)
        by_type = {}
        for obs in observations:
            by_type.setdefault(obs["type"], []).append(obs)
        self.assertEqual(by_type["cluster"][0]["data"]["datacenter"], "DC1")
        self.assertEqual(by_type["device"][0]["key"], {"serial": "SRV123"})
        self.assertEqual(by_type["device"][0]["data"]["management_ip"], "192.0.2.11")
        vm = by_type["virtual_machine"]
        self.assertEqual(len(vm), 1)  # templates excluded by default
        self.assertEqual(vm[0]["key"], {"instance_uuid": "uuid-10"})
        # 40 GiB disk / 8 GiB RAM, shown by vSphere as "40 GB" / "8 GB", map to NetBox's decimal convention.
        self.assertEqual((vm[0]["data"]["disk_gb"], vm[0]["data"]["memory_mb"]), (40.0, 8000))
        self.assertEqual(vm[0]["data"]["cluster"], "prod")
        self.assertEqual(by_type["virtual_disk"][0]["data"]["size_gb"], 40.0)
        self.assertEqual(by_type["vm_interface"][0]["data"]["mac"], "00:50:56:aa:bb:cc")
        self.assertEqual([o["key"]["address"] for o in by_type["ip_address"]], ["10.20.0.5/24"])
        self.assertEqual(collector.scope()["clusters"], ["prod"])

    def test_requires_credential(self):
        source = DataSource.objects.create(name="vc2", type="vcenter", parameters={"host": "vc.example.invalid"})
        ok, message = test_connection(source)
        self.assertFalse(ok)
        self.assertIn("credential", message)


@drift_settings()
class MerakiTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def test_list_organisations(self):
        """The data source form's organisation list: sorted by name, cached, key never in errors."""
        from ..collectors.base import CollectorError
        from ..collectors.meraki import list_organisations

        key = credential("orgs-key", kind="meraki_api_key", secret={"api_key": "s3cret-key"})
        reply = mock.Mock(ok=True, status_code=200, json=lambda: [{"id": 2, "name": "zulu"}, {"id": "1", "name": "Alpha"}])
        with mock.patch("requests.get", return_value=reply) as get:
            self.assertEqual(list_organisations(key), [("1", "Alpha"), ("2", "zulu")])
            self.assertEqual(list_organisations(key), [("1", "Alpha"), ("2", "zulu")])
        self.assertEqual(get.call_count, 1)  # second call from the cache
        self.assertEqual(get.call_args.args[0], "https://api.meraki.com/api/v1/organizations")
        self.assertEqual(get.call_args.kwargs["headers"]["Authorization"], "Bearer s3cret-key")
        with mock.patch("requests.get", return_value=mock.Mock(ok=False, status_code=401)):
            with self.assertRaisesMessage(CollectorError, "rejected the API key (HTTP 401)"):
                list_organisations(key, "https://api.meraki.ca/api/v1/")
        ssh = credential("not-meraki")
        with self.assertRaises(CollectorError):
            list_organisations(ssh)

    def dashboard(self):
        api = mock.Mock()
        api.organizations.getOrganization.return_value = {"id": "1"}
        api.organizations.getOrganizationNetworks.return_value = [
            {"id": "N_1", "name": "London", "productTypes": ["switch", "appliance"]},
            {"id": "N_2", "name": "Unmapped", "productTypes": ["wireless"]}]
        api.organizations.getOrganizationDevices.return_value = [
            {"serial": "Q2AA-0001", "name": "ms-01", "model": "MS250-48FP", "networkId": "N_1", "mac": "e0:55:3d:00:00:01",
             "firmware": "switch-16-7", "productType": "switch", "lanIp": "10.1.0.2"},
            {"serial": "Q2AA-0002", "name": "mx-01", "model": "MX85", "networkId": "N_1", "productType": "appliance"},
            {"serial": "Q2AA-0003", "name": "mr-01", "model": "MR44", "networkId": "N_2", "productType": "wireless"}]
        api.organizations.getOrganizationDevicesAvailabilities.return_value = [
            {"serial": "Q2AA-0001", "status": "online"}]
        api.switch.getOrganizationSwitchPortsBySwitch.return_value = [{"serial": "Q2AA-0001", "ports": [
            {"portId": "1", "name": "AP", "enabled": True, "type": "access", "vlan": 10},
            {"portId": "49", "name": "uplink", "enabled": True, "type": "trunk", "vlan": 1, "allowedVlans": "10,20"}]}]
        api.appliance.getNetworkApplianceVlans.return_value = [{"id": 10, "name": "Users", "subnet": "10.1.10.0/24",
                                                                "applianceIp": "10.1.10.1"}]
        api.appliance.getOrganizationApplianceUplinkStatuses.return_value = []
        api.devices.getDeviceLldpCdp.return_value = {"ports": {"49": {"lldp": {"systemName": "core-01",
                                                                               "portId": "Te1/0/1"}}}}
        api.wireless.getNetworkWirelessSsids.return_value = []
        return api

    def test_meraki_collection_and_site_mapping(self):
        source = DataSource.objects.create(name="meraki", type="meraki", parameters={"organization_id": "1"},
                                           credential=Credential.objects.create(name="mk", type="meraki_api_key"))
        store_secrets(source.credential, {"api_key": "mk-key"})
        source.credential.save()
        SiteMapping.objects.create(data_source=source, external_id="N_1", external_name="London", site=self.fx.site)
        api = self.dashboard()
        with mock.patch("meraki.DashboardAPI", return_value=api) as factory, \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            snapshot = run_collector(source)
        self.assertTrue(factory.call_args.kwargs["wait_on_rate_limit"])  # honours 429 / Retry-After
        self.assertEqual(snapshot.scope["sites"], [self.fx.site.slug])
        serials = set(snapshot.observations.filter(obs_type="device").values_list("natural_key__serial", flat=True))
        self.assertEqual(serials, {"Q2AA-0001", "Q2AA-0002"})  # the unmapped network's AP is not guessed
        port1 = snapshot.observations.get(obs_type="interface", natural_key__name="1")
        self.assertEqual((port1.data["mode"], port1.data["untagged_vlan"]), ("access", 10))
        port49 = snapshot.observations.get(obs_type="interface", natural_key__name="49")
        self.assertEqual(port49.data["tagged_vlans"], [10, 20])  # native VLAN 1 is untagged
        self.assertTrue(snapshot.observations.filter(obs_type="prefix", natural_key__prefix="10.1.10.0/24").exists())
        self.assertTrue(snapshot.observations.filter(obs_type="neighbor").exists())
        self.assertTrue(SiteMapping.objects.filter(data_source=source, external_id="N_2", site=None).exists())
        unmapped = Deviation.objects.get(object_type="site_mapping")
        self.assertIn("Unmapped", unmapped.message)
        SiteMapping.objects.filter(external_id="N_2").update(site=self.fx.site_b)
        with mock.patch("meraki.DashboardAPI", return_value=self.dashboard()), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            run_collector(source)
        unmapped.refresh_from_db()
        self.assertEqual(unmapped.status, "resolved")
        self.assertIsInstance(Snapshot.objects.filter(data_source=source).count(), int)

    def test_rejected_key(self):
        source = DataSource.objects.create(name="meraki2", type="meraki", parameters={"organization_id": "1"},
                                           credential=Credential.objects.create(name="mk2", type="meraki_api_key"))
        store_secrets(source.credential, {"api_key": "nope"})
        source.credential.save()
        api = mock.Mock()
        error = Exception("401 Unauthorized")
        error.status = 401
        api.organizations.getOrganization.side_effect = error
        with mock.patch("meraki.DashboardAPI", return_value=api):
            ok, message = test_connection(source)
        self.assertFalse(ok)
        self.assertIn("401", message)
        source.credential.refresh_from_db()
        self.assertEqual(source.credential.failure_count, 1)


@drift_settings()
class StackTests(TestCase):
    def _stack(self, suffix):
        """A three-switch stack whose master (unit 1) has no address; unit 2 is reachable on 192.0.2.60."""
        from dcim.models import Device, Interface, VirtualChassis
        from ipam.models import IPAddress

        fx = Fixtures(suffix=suffix)
        vc = VirtualChassis.objects.create(name=f"stack-{suffix}")
        members = [Device.objects.create(name=f"{suffix}_{n}", site=fx.site, device_type=fx.device_type, role=fx.role,
                                         platform=fx.platform, virtual_chassis=vc, vc_position=n) for n in (1, 2, 3)]
        vc.master = members[0]
        vc.save()
        mgmt = Interface.objects.create(device=members[1], name="vlan 1", type="virtual")
        IPAddress.objects.create(address="192.0.2.60/24", assigned_object=mgmt)
        source = DataSource.objects.create(name=f"stack {suffix}", type="devices",
                                           targets_filter={"site": [fx.site.slug]})
        return fx, vc, members, source

    def test_virtual_chassis_assignment_covers_every_member(self):
        fx, vc, members, source = self._stack("vca")
        tag = Tag.objects.create(name="vca", slug="vca")
        members[1].tags.add(tag)
        for name, scope in (("tag", tag), ("stack", vc), ("unit2", members[1])):
            CredentialAssignment.objects.create(credential=credential(name), scope=scope)
        resolver = CredentialResolver(source, ["ssh_password"])
        self.assertEqual([c.name for c in resolver.for_device(members[1])], ["unit2", "stack", "tag"])
        self.assertEqual([c.name for c in resolver.for_device(members[2])], ["stack"])
        self.assertEqual(resolver.for_device(Fixtures(suffix="vcb").sw1), [])  # not in the stack

    def test_test_connection_uses_the_switch_collection_logs_in_to(self):
        # Unit 1 (the master, no address) has a credential of its own, but a stack is collected through unit 2.
        fx, vc, members, source = self._stack("vct")
        CredentialAssignment.objects.create(credential=credential("unit1-only"), scope=members[0])
        CredentialAssignment.objects.create(credential=credential("stack"), scope=vc)
        with mock.patch.object(DeviceCollector, "_collect_one", return_value=(None, "refused")) as collect:
            ok, message = DeviceCollector(source).test_connection()
        self.assertFalse(ok)
        device, _driver, cli, _snmp = collect.call_args.args
        self.assertEqual(device, members[1])
        self.assertEqual([c.name for c in cli], ["stack"])
        self.assertIn(members[1].name, message)

    def test_device_panel_on_stack_member_shows_collection_switch(self):
        from django.contrib.contenttypes.models import ContentType
        from django.test import override_settings

        fx, vc, members, source = self._stack("vcp")
        CredentialAssignment.objects.create(credential=credential("stack-cred"), scope=vc)
        CredentialAssignment.objects.create(credential=credential("unit3-own"), scope=members[2])
        from users.models import User

        admin = User.objects.create_superuser(username="vcp-admin", password="x")
        self.client.force_login(admin)
        with override_settings(EXEMPT_VIEW_PERMISSIONS=["*"]):
            page = self.client.get(members[2].get_absolute_url())
        self.assertEqual(page.status_code, 200)
        html = page.content.decode()
        self.assertIn("Collected through", html)
        self.assertIn(members[1].name, html)
        self.assertIn("first stack member with a management address; the master has none", html)
        self.assertIn("stack-cred", html)
        self.assertNotIn("unit3-own", html)  # this member is never logged in to
        vc_type = ContentType.objects.get_for_model(vc).pk
        self.assertIn(f"scope_type={vc_type}&amp;scope={vc.pk}", html)  # Assign pre-fills the whole stack

    def test_virtual_chassis_collected_once_and_split_by_unit(self):
        from dcim.models import Device, Interface, VirtualChassis
        from ipam.models import IPAddress

        from ..collectors.devices import stack_observations

        fx = Fixtures(suffix="vc")
        vc = VirtualChassis.objects.create(name="stack")
        members = []
        for position in (1, 2, 3):
            device = Device.objects.create(name=f"stack-01_{position}", site=fx.site, device_type=fx.device_type,
                                           role=fx.role, platform=fx.platform, virtual_chassis=vc,
                                           vc_position=position)
            Interface.objects.create(device=device, name=f"GigabitEthernet{position}/0/1", type="1000base-t")
            members.append(device)
        mgmt = Interface.objects.create(device=members[1], name="vlan 1", type="virtual")
        IPAddress.objects.create(address="192.0.2.50/24", assigned_object=mgmt)
        source = DataSource.objects.create(name="stacks", type="devices", targets_filter={"site": [fx.site.slug]})
        collector = DeviceCollector(source)
        collector.connect()
        targets = collector.collection_targets()
        self.assertEqual([t.name for t in targets if t.virtual_chassis_id], ["stack-01_2"])  # the reachable one
        data = {"facts": {"hostname": "stack-01", "serial": "", "model": "N3248P-ON", "vendor": "Dell",
                          "management_ip": "192.0.2.50", "unit_serials": {1: "AAAAAA1", 2: "AAAAAA2", 3: "AAAAAA3"}},
                "interfaces": {f"GigabitEthernet{u}/0/1": {"enabled": True} for u in (1, 2, 3)} | {"vlan 1": {}},
                "ips": [], "vlans": {}, "neighbors": [{"local_interface": "GigabitEthernet3/0/1",
                                                       "remote_system": "x"}],
                "arp": [], "inventory": [{"name": "Unit 1", "serial": "board"}], "config": ""}
        observations = stack_observations("d0", data, members[1], members)
        devices = {o["ref"]: o for o in observations if o["type"] == "device"}
        self.assertEqual({o["key"]["serial"] for o in devices.values()}, {"AAAAAA1", "AAAAAA2", "AAAAAA3"})
        self.assertEqual(devices["d0"]["data"]["hostname"], "stack-01_2")
        self.assertIn("management_ip", devices["d0"]["data"])
        parents = {o["key"]["name"]: o["parent"] for o in observations if o["type"] == "interface"}
        self.assertEqual(parents["GigabitEthernet1/0/1"], "d0u1")
        self.assertEqual(parents["GigabitEthernet2/0/1"], "d0")
        self.assertEqual(parents["GigabitEthernet3/0/1"], "d0u3")
        self.assertEqual(parents["vlan 1"], "d0")  # logical interfaces stay on the reached member
        self.assertEqual(next(o for o in observations if o["type"] == "neighbor")["parent"], "d0u3")
        self.assertFalse(any(o["type"] == "inventory_item" for o in observations))
