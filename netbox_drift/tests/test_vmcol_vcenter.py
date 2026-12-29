"""vCenter collector: what vCenter doesn't give is unknown, never empty; timeouts; errors without secrets or the host."""
import http.client
import socket
import ssl
from types import SimpleNamespace
from unittest import mock

from dcim.models import Device, DeviceRole, DeviceType, Manufacturer, Site
from rq.timeouts import JobTimeoutException
from utilities.testing import TestCase
from virtualization.models import Cluster, ClusterType, VirtualMachine

from ..collectors import run_collector, test_connection
from ..collectors.base import CollectorError
from ..collectors.vcenter import READ_TIMEOUT, VCenterCollector, list_inventory
from ..engine.processing import process_snapshot
from ..models import Credential, DataSource
from ..secrets import store_secrets
from .test_vcenter import active, by_check, observe, of_type, vcenter_raw
from .utils import drift_settings, no_alert_jobs

UUID = "50160000-0000-0000-0000-000000000001"


def disk(size=41943040):
    from pyVmomi import vim

    return vim.vm.device.VirtualDisk(key=2000, capacityInKB=size,
                                     deviceInfo=vim.Description(label="Hard disk 1", summary=""))


def small_raw(vm=None, host=None):
    """One cluster, one host and one VM; `vm` and `host` replace their properties."""
    folder = SimpleNamespace(_moId="group-h1", parent=None)
    cluster = SimpleNamespace(_moId="domain-c1", name="prod", parent=folder)
    esx = SimpleNamespace(_moId="host-1", name="ESX-01", parent=cluster)
    return {
        "clusters": [(cluster, {"name": "prod", "parent": folder})],
        "hosts": [(esx, host if host is not None else {
            "name": "esx-01.example.com", "parent": cluster, "hardware.systemInfo.serialNumber": "SRV0001",
            "hardware.systemInfo.model": "R650", "config.product.version": "8.0.2", "config.network.pnic": []})],
        "vms": [(SimpleNamespace(_moId="vm-10"), {"runtime.host": esx, **(vm if vm is not None else {
            "name": "app-01", "config.instanceUuid": UUID, "config.uuid": "bios-1", "config.template": False,
            "runtime.powerState": "poweredOn", "runtime.connectionState": "connected",
            "config.hardware.numCPU": 4, "config.hardware.memoryMB": 8192,
            "config.hardware.device": [disk()]})})],
        "datacenters": {},
    }


# What the property collector returns for a VM whose files the host can't read.
UNREADABLE = {"name": "/vmfs/volumes/5f0e/app-01/app-01.vmx", "runtime.powerState": "poweredOff",
              "runtime.connectionState": "inaccessible"}


class SourceMixin:
    def setUp(self):
        self.credential = Credential(name="vc-account", type="vcenter", username="reader@vsphere.local")
        store_secrets(self.credential, {"password": "vc-pass-0001"})
        self.credential.save()
        self.source = DataSource.objects.create(name="vc", type="vcenter", authoritative=True, timeout=20,
                                                credential=self.credential, parameters={"host": "vc.example.com"})


@drift_settings()
class UnreadablePropertyTests(SourceMixin, TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.cluster = Cluster.objects.create(name="prod", type=ClusterType.objects.create(name="VMware", slug="vmware"))
        cls.vm = VirtualMachine.objects.create(name="app-01", cluster=cls.cluster, status="active", vcpus=4,
                                               memory=8000, disk=40000, serial=UUID)

    def collect(self, raw):
        with mock.patch.object(VCenterCollector, "connect"), \
                mock.patch.object(VCenterCollector, "collect", return_value=raw), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            snapshot = run_collector(self.source)
        self.assertNotEqual(snapshot.status, "failed", snapshot.errors)
        with no_alert_jobs():
            process_snapshot(snapshot)
        snapshot.refresh_from_db()
        return snapshot

    def vm_deviations(self):
        return [(d.object_type, d.field, d.name) for d in active()
                if d.object_type in ("virtual_machine", "virtual_disk")]

    def test_unreadable_vm_keeps_its_identity(self):
        self.collect(small_raw())
        before = self.vm_deviations()
        for _ in range(2):  # the second run learns the UUID from the first unreadable one
            snapshot = self.collect(small_raw(vm=UNREADABLE))
            vm = snapshot.observations.get(obs_type="virtual_machine")
            self.assertEqual((vm.natural_key, vm.matched_id), ({"instance_uuid": UUID}, self.vm.pk))
            self.assertEqual(vm.data["name"], "app-01")
            for field in ("disk_gb", "vcpus", "memory_mb", "power_state", "bios_uuid"):
                self.assertNotIn(field, vm.data)
            self.assertEqual(self.vm_deviations(), before)  # the undocumented disk isn't closed either
            self.assertTrue(any("didn't give the configuration of app-01" in w["message"] for w in snapshot.warnings))

    def test_unreadable_vm_never_seen_before(self):
        snapshot = self.collect(small_raw(vm={**UNREADABLE, "name": "app-01"}))
        vm = snapshot.observations.get(obs_type="virtual_machine")
        self.assertEqual(vm.natural_key, {"external_id": "vc.example.com/vm-10"})
        self.assertEqual(vm.matched_id, self.vm.pk)
        self.assertEqual(self.vm_deviations(), [])
        # Nothing to go by at all: not reported, and noted.
        snapshot = self.collect(small_raw(vm={"name": "Unknown"}))
        self.assertFalse(snapshot.observations.filter(obs_type="virtual_machine").exists())
        self.assertTrue(any("host or name of vm-10" in w["message"] for w in snapshot.warnings))

    def test_summary_is_used_when_the_configuration_is_unreadable(self):
        summary = SimpleNamespace(instanceUuid=UUID, uuid="bios-1", template=False, managedBy=None)
        snapshot = self.collect(small_raw(vm={**UNREADABLE, "summary.config": summary}))
        self.assertEqual(snapshot.observations.get(obs_type="virtual_machine").matched_id, self.vm.pk)
        summary.template = True
        snapshot = self.collect(small_raw(vm={**UNREADABLE, "summary.config": summary}))
        self.assertFalse(snapshot.observations.filter(obs_type="virtual_machine").exists())

    def test_vms_on_an_unreadable_host_are_not_missing(self):
        raw = small_raw()
        raw["hosts"] = []  # the account can't see the host, only its cluster and VMs
        snapshot = self.collect(raw)
        self.assertFalse(by_check("vm-missing").exists())
        self.assertIn("app-01", snapshot.scope["excluded_vms"])
        raw["vms"] = []
        self.collect(raw)
        self.assertTrue(by_check("vm-missing").exists())  # really gone

    def test_host_without_hardware_details(self):
        site = Site.objects.create(name="HQ", slug="hq")
        maker = Manufacturer.objects.create(name="Acme", slug="acme")
        device = Device.objects.create(
            name="server-0001", site=site, cluster=self.cluster, serial="SRV0001",
            device_type=DeviceType.objects.create(manufacturer=maker, model="R650", slug="r650"),
            role=DeviceRole.objects.create(name="Server", slug="server"))
        self.collect(small_raw())
        cluster = small_raw()["clusters"][0][0]
        snapshot = self.collect(small_raw(host={"name": "esx-01.example.com", "parent": cluster,
                                                "runtime.connectionState": "notResponding"}))
        host = snapshot.observations.get(obs_type="device")
        self.assertEqual((host.natural_key, host.matched_id), ({"serial": "SRV0001"}, device.pk))
        self.assertFalse({"model", "manufacturer", "os_version", "serial"} & set(host.data))
        self.assertFalse(by_check("device-missing").exists() or by_check("device-undocumented").exists())
        self.assertEqual(set(snapshot.scope["partial_types"]), {"interface", "neighbor"})


@drift_settings()
class UnreadableTreeTests(TestCase):
    def observe(self, parameters, change):
        raw = vcenter_raw()
        change(raw)
        with mock.patch("netbox_drift.tests.test_vcenter.vcenter_raw", return_value=raw):
            return observe(parameters)

    def test_folders_and_pools(self):
        def change(raw):
            del raw["folders"]["group-v2"], raw["pools"]["resgroup-2"]

        _, observations = self.observe({}, change)
        web = next(o for o in of_type(observations, "virtual_machine") if o["key"]["instance_uuid"] == "uuid-vm-1")
        self.assertFalse({"folder", "resource_pool"} & set(web["data"]))
        for name in ("folder_exclude", "pool_exclude"):
            collector, observations = self.observe({name: ["^Nothing$"]}, change)
            self.assertNotIn("uuid-vm-1", [o["key"]["instance_uuid"] for o in of_type(observations,
                                                                                    "virtual_machine")])
            self.assertIn("uuid-vm-1", collector.scope()["excluded_vms"])

    def test_port_groups(self):
        def change(raw):
            raw["portgroups"] = {}

        _, observations = self.observe({}, change)
        nics = {o["key"]["name"]: o["data"] for o in of_type(observations, "vm_interface")}
        self.assertFalse({"portgroup", "untagged_vlan"} & set(nics["Network adapter 1"]))
        self.assertEqual(nics["Network adapter 3"]["portgroup"], "Backup")
        # It may be one of the port groups to skip: left alone.
        _, observations = self.observe({"vm_interface_exclude": ["^Prod-Web$"]}, change)
        web = next(o for o in of_type(observations, "virtual_machine") if o["key"]["instance_uuid"] == "uuid-vm-1")
        self.assertEqual(web["data"]["excluded_interfaces"], ["Network adapter 1", "Network adapter 2"])

    def test_disk_without_a_size(self):
        def change(raw):
            raw["vms"][0][1]["config.hardware.device"] = [disk(0)]

        _, observations = self.observe({}, change)
        self.assertEqual(of_type(observations, "virtual_disk")[0]["data"], {})
        web = next(o for o in of_type(observations, "virtual_machine") if o["key"]["instance_uuid"] == "uuid-vm-1")
        self.assertNotIn("disk_gb", web["data"])


@drift_settings()
class VCenterConnectionTests(SourceMixin, TestCase):
    def connected(self, **kwargs):
        """SmartConnect and the reachability check mocked; yields both."""
        return mock.patch("pyVim.connect.SmartConnect", **kwargs), \
            mock.patch("netbox_drift.collectors.vcenter.socket.create_connection")

    def test_timeouts(self):
        stub = SimpleNamespace(schemeArgs={"timeout": 20}, DropConnections=mock.Mock())
        smart, probe = self.connected(return_value=SimpleNamespace(_stub=stub))
        with smart as connect, probe as create:
            collector = VCenterCollector(self.source)
            collector.connect()
            self.assertEqual(create.call_args, mock.call(("vc.example.com", 443), timeout=20))
            self.assertEqual(connect.call_args.kwargs["httpConnectionTimeout"], 20)
            self.assertEqual(stub.schemeArgs["timeout"], READ_TIMEOUT)  # bulk reads get longer than the login
            stub.DropConnections.assert_called_once()
            self.source.timeout = 600
            collector.connect()
            self.assertEqual(stub.schemeArgs["timeout"], 600)
            collector.http_timeout = 10  # the form
            stub.schemeArgs["timeout"] = 10
            collector.connect()
            self.assertEqual(connect.call_args.kwargs["httpConnectionTimeout"], 10)
            self.assertEqual(stub.schemeArgs["timeout"], 10)

    def test_password_is_masked_in_errors(self):
        smart, probe = self.connected(side_effect=Exception("sent vc-pass-0001"))
        with smart, probe:
            ok, message = test_connection(self.source)
            self.assertFalse(ok)
            self.assertIn("sent [redacted]", message)
            self.assertIn("sent [redacted]", run_collector(self.source).errors[0]["message"])
        smart, probe = self.connected()
        with smart, probe, mock.patch("pyVim.connect.Disconnect"), \
                mock.patch.object(VCenterCollector, "collect", side_effect=ValueError("sent vc-pass-0001")):
            self.assertEqual(run_collector(self.source).errors[0]["message"], "ValueError: sent [redacted]")

    def test_job_time_limit_is_not_swallowed(self):
        limit = JobTimeoutException("too long")
        smart, probe = self.connected(side_effect=limit)
        with smart, probe, self.assertRaises(JobTimeoutException):
            VCenterCollector(self.source).run()
        host = mock.Mock()
        host.configManager.networkSystem.QueryNetworkHint.side_effect = limit
        with self.assertRaises(JobTimeoutException):
            VCenterCollector(self.source)._network_hints(host, {"config.network.pnic": [SimpleNamespace(
                device="vmnic0")]})
        collector = VCenterCollector(self.source)
        collector.si = mock.Mock()
        with mock.patch("pyVim.connect.Disconnect", side_effect=limit), self.assertRaises(JobTimeoutException):
            collector.close()

    def test_list_inventory_never_repeats_the_address(self):
        failures = ((http.client.InvalidURL("{h}"), "isn't valid"), (UnicodeError("{h}"), "isn't valid"),
                    (socket.gaierror(-2, "{h}"), "can't be looked up"), (TimeoutError("{h}"), "answer in time"),
                    (ssl.SSLCertVerificationError("{h}"), "certificate"), (ssl.SSLError("{h}"), "TLS"),
                    (ConnectionRefusedError("{h}"), "ConnectionRefusedError"), (Exception("{h}"), "Exception"))
        for index, (error, expected) in enumerate(failures):
            host = f"<b>nope{index}</b>.example.com"
            error.args = tuple(host if a == "{h}" else a for a in error.args)
            for target in ("pyVim.connect.SmartConnect", "netbox_drift.collectors.vcenter.socket.create_connection"):
                smart, probe = self.connected()
                with self.subTest(error=error, target=target), smart, probe, mock.patch(target, side_effect=error):
                    from django.core.cache import cache

                    cache.clear()
                    with self.assertRaises(CollectorError) as caught:
                        list_inventory(host, self.credential)
                    self.assertIn(expected, str(caught.exception))
                    self.assertNotIn("nope", str(caught.exception))
        with self.assertRaises(CollectorError) as caught:
            list_inventory("vc.example.com", self.credential, port="nope")
        self.assertNotIn("nope", str(caught.exception))
