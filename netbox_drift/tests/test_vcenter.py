"""vCenter: collector filters and data, VM checks driven by source options, relation rules and VM ingestion."""
from types import SimpleNamespace

from extras.models import Tag
from utilities.testing import TestCase
from virtualization.models import Cluster, ClusterType, VirtualMachine, VMInterface

from ..choices import DeviationStatusChoices as S
from ..engine.normalise import permitted
from ..models import DataSource, Deviation
from .utils import drift_settings, ingest_and_process, make_source


def active(**filters):
    return Deviation.objects.filter(status__in=S.ACTIVE, **filters)


def by_check(slug, **filters):
    return active(check_definition__slug=slug, **filters)


def vcenter_raw():
    """Property-collector output for two clusters, one host each, and a handful of VMs."""
    from pyVmomi import vim

    datacenter = SimpleNamespace(_moId="datacenter-1", name="DC1", parent=None)
    host_folder = SimpleNamespace(_moId="group-h1", parent=datacenter)
    prod = SimpleNamespace(_moId="domain-c1", name="prod", parent=host_folder)
    lab = SimpleNamespace(_moId="domain-c2", name="lab", parent=host_folder)
    esx1 = SimpleNamespace(_moId="host-1", name="esx1", parent=prod)
    esx2 = SimpleNamespace(_moId="host-2", name="esx2", parent=lab)
    vm_root = SimpleNamespace(_moId="group-v1")
    web_folder = SimpleNamespace(_moId="group-v2")
    linux_folder = SimpleNamespace(_moId="group-v3")
    root_pool = SimpleNamespace(_moId="resgroup-1")
    web_pool = SimpleNamespace(_moId="resgroup-2")

    def nic(key, mac, label, backing):
        return vim.vm.device.VirtualVmxnet3(
            key=key, macAddress=mac, deviceInfo=vim.Description(label=label, summary="DVSwitch: 50 2a"),
            connectable=vim.vm.device.VirtualDevice.ConnectInfo(connected=True), backing=backing)

    dvs_backing = vim.vm.device.VirtualEthernetCard.DistributedVirtualPortBackingInfo(
        port=vim.dvs.PortConnection(portgroupKey="dvportgroup-10", switchUuid="50 2a"))
    trunk_backing = vim.vm.device.VirtualEthernetCard.DistributedVirtualPortBackingInfo(
        port=vim.dvs.PortConnection(portgroupKey="dvportgroup-11", switchUuid="50 2a"))
    std_backing = vim.vm.device.VirtualEthernetCard.NetworkBackingInfo(deviceName="Backup")
    guest = [SimpleNamespace(macAddress="00:50:56:00:00:01", ipConfig=SimpleNamespace(ipAddress=[
                 SimpleNamespace(ipAddress="10.20.0.5", prefixLength=24),
                 SimpleNamespace(ipAddress="192.168.99.5", prefixLength=24),
                 SimpleNamespace(ipAddress="10.23.42.9", prefixLength=24)])),
             SimpleNamespace(macAddress="00:50:56:00:00:03", ipConfig=SimpleNamespace(ipAddress=[
                 SimpleNamespace(ipAddress="10.30.0.5", prefixLength=24)]))]

    def vm(moid, name, **props):
        base = {"name": name, "config.instanceUuid": f"uuid-{moid}", "config.uuid": f"bios-{moid}",
                "config.template": False, "runtime.powerState": "poweredOn", "config.hardware.numCPU": 2,
                "config.hardware.memoryMB": 4096, "config.hardware.device": [], "runtime.host": esx1,
                "parent": web_folder, "resourcePool": web_pool}
        base.update(props)
        return SimpleNamespace(_moId=moid), base

    portgroup = SimpleNamespace(spec=SimpleNamespace(name="Backup", vlanId=30))
    trunk_pg = SimpleNamespace(spec=SimpleNamespace(name="Trunk", vlanId=4095))
    return {
        "clusters": [(prod, {"name": "prod", "parent": host_folder}), (lab, {"name": "lab", "parent": host_folder})],
        "hosts": [(esx1, {"name": "esx1", "parent": prod, "config.network.portgroup": [portgroup, trunk_pg]}),
                  (esx2, {"name": "esx2", "parent": lab})],
        "vms": [
            vm("vm-1", "web-01", **{
                "config.hardware.device": [nic(4000, "00:50:56:00:00:01", "Network adapter 1", dvs_backing),
                                           nic(4001, "00:50:56:00:00:02", "Network adapter 2", trunk_backing),
                                           nic(4002, "00:50:56:00:00:03", "Network adapter 3", std_backing)],
                "guest.net": guest, "guest.ipAddress": "10.20.0.5", "guest.hostName": "WEB-01.example.invalid"}),
            vm("vm-2", "lab-01", **{"runtime.host": esx2}),  # in the excluded cluster
            vm("vm-3", "db-01", parent=linux_folder, resourcePool=root_pool),
            vm("vm-4", "tmp-test", parent=vm_root),
            vm("vm-5", "web-01", **{"config.managedBy": SimpleNamespace(extensionKey="com.vmware.vcDr",
                                                                        type="placeholderVm")}),
        ],
        "datacenters": {"datacenter-1": "DC1"},
        "folders": {"group-v1": ("vm", "datacenter-1"), "group-v2": ("Web", "group-v1"),
                    "group-v3": ("Linux", "group-v4"), "group-v4": ("Servers", "group-v1")},
        "pools": {"resgroup-1": ("Resources", "domain-c1"), "resgroup-2": ("Web", "resgroup-1")},
        "portgroups": {"dvportgroup-10": ("Prod-Web", 20), "dvportgroup-11": ("Trunk-All", None)},
    }


def observe(parameters):
    from ..collectors.vcenter import VCenterCollector

    source = DataSource(name="vc", type="vcenter", parameters={"host": "vc.example.invalid", **parameters})
    collector = VCenterCollector(source)
    observations = collector.to_observations(vcenter_raw())
    return collector, observations


def of_type(observations, obs_type):
    return [o for o in observations if o["type"] == obs_type]


@drift_settings()
class VCenterCollectorTests(TestCase):
    def test_vm_data(self):
        collector, observations = observe({"cluster_exclude": ["^lab$"]})
        vms = {o["data"]["name"] + "/" + o["key"]["instance_uuid"]: o["data"] for o in
               of_type(observations, "virtual_machine")}
        self.assertEqual(sorted(vms), ["db-01/uuid-vm-3", "tmp-test/uuid-vm-4", "web-01/uuid-vm-1"])
        web = vms["web-01/uuid-vm-1"]
        self.assertEqual((web["folder"], web["resource_pool"], web["bios_uuid"]), ("Web", "Web", "bios-vm-1"))
        self.assertEqual(web["guest_hostname"], "web-01.example.invalid")
        ips = {o["key"]["address"]: o["data"] for o in of_type(observations, "ip_address")}
        self.assertEqual(ips["10.20.0.5/24"].get("dns_name"), "web-01.example.invalid")  # the primary IP only
        self.assertFalse([a for a, d in ips.items() if d.get("dns_name") and a != "10.20.0.5/24"])
        self.assertEqual(web["primary_ip"], "10.20.0.5/24")
        db = vms["db-01/uuid-vm-3"]
        self.assertEqual((db["folder"], db["resource_pool"]), ("Servers/Linux", "Resources"))
        self.assertEqual(vms["tmp-test/uuid-vm-4"]["folder"], "vm")
        # Port groups: a distributed one with a VLAN, a trunk (no VLAN), a standard one with the host's VLAN.
        nics = {o["key"]["name"]: o["data"] for o in of_type(observations, "vm_interface")}
        self.assertEqual((nics["Network adapter 1"]["portgroup"], nics["Network adapter 1"]["untagged_vlan"]),
                         ("Prod-Web", 20))
        self.assertEqual(nics["Network adapter 2"]["portgroup"], "Trunk-All")
        self.assertNotIn("untagged_vlan", nics["Network adapter 2"])
        self.assertEqual((nics["Network adapter 3"]["portgroup"], nics["Network adapter 3"]["untagged_vlan"]),
                         ("Backup", 30))
        self.assertEqual(nics["Network adapter 3"]["mode"], "access")
        # The excluded cluster, its host and its VM are gone; the SRM placeholder is skipped by default.
        self.assertEqual([o["key"]["name"] for o in of_type(observations, "cluster")], ["prod"])
        self.assertEqual([o["data"]["hostname"] for o in of_type(observations, "device")], ["esx1"])
        scope = collector.scope()
        self.assertEqual(scope["clusters"], ["prod"])
        self.assertNotIn("excluded_vms", scope)  # a placeholder isn't filtered out: it's a copy of web-01

    def test_vm_filters(self):
        collector, observations = observe({"vm_exclude": ["^tmp-"], "folder_include": ["^Web$", "Linux"],
                                           "skip_srm_placeholders": False})
        names = sorted(o["data"]["name"] for o in of_type(observations, "virtual_machine"))
        self.assertEqual(names, ["db-01", "lab-01", "web-01", "web-01"])  # folder by path or by its own name
        self.assertIn("tmp-test", collector.scope()["excluded_vms"])
        _, observations = observe({"pool_exclude": ["^Resources$"], "vm_include": ["web", "DB"]})
        self.assertEqual(sorted(o["data"]["name"] for o in of_type(observations, "virtual_machine")), ["web-01"])
        _, observations = observe({"cluster_include": ["DC1/lab"]})
        self.assertEqual([o["data"]["name"] for o in of_type(observations, "virtual_machine")], ["lab-01"])

    def test_interface_and_subnet_filters(self):
        collector, observations = observe({"vm_interface_exclude": ["^Backup$"],
                                           "permitted_subnets": ["10.0.0.0/8", "!10.23.42.0/24"]})
        web = next(o for o in of_type(observations, "virtual_machine") if o["key"]["instance_uuid"] == "uuid-vm-1")
        self.assertEqual(web["data"]["excluded_interfaces"], ["Network adapter 3"])  # by port group
        self.assertEqual(sorted(o["key"]["name"] for o in of_type(observations, "vm_interface")),
                         ["Network adapter 1", "Network adapter 2"])
        self.assertEqual([o["key"]["address"] for o in of_type(observations, "ip_address")], ["10.20.0.5/24"])
        self.assertEqual(collector.scope()["permitted_subnets"], ["10.0.0.0/8", "!10.23.42.0/24"])

    def test_permitted(self):
        self.assertTrue(permitted("192.0.2.1", []))
        self.assertTrue(permitted("10.1.1.1/24", ["10.0.0.0/8"]))
        self.assertFalse(permitted("10.23.42.1", ["10.0.0.0/8", "!10.23.42.0/24"]))
        self.assertTrue(permitted("172.16.0.1", ["!10.0.0.0/8"]))  # only exclusions: everything else is fine
        self.assertFalse(permitted("2001:db8::1", ["10.0.0.0/8"]))
        self.assertFalse(permitted("not-an-ip", ["10.0.0.0/8"]))


def inventory_retrieve(self, vim_type, props):
    """A fake _retrieve answering the inventory read: one cluster, VM folders among other folders, pools, networks."""
    from pyVmomi import vim

    dc = SimpleNamespace(_moId="datacenter-1", name="DC1", parent=None)
    host_folder = SimpleNamespace(_moId="group-h1", parent=dc)
    vm_root = SimpleNamespace(_moId="group-v1", parent=dc)
    servers = SimpleNamespace(_moId="group-v2", parent=vm_root)
    linux = SimpleNamespace(_moId="group-v3", parent=servers)
    cluster = SimpleNamespace(_moId="domain-c1", name="prod", parent=host_folder)
    root_pool = SimpleNamespace(_moId="resgroup-1", parent=cluster)
    web_pool = SimpleNamespace(_moId="resgroup-2", parent=root_pool)
    vm_types = ["Folder", "VirtualMachine", "VirtualApp"]
    rows = {
        vim.Datacenter: [(dc, {"name": "DC1"})],
        vim.ClusterComputeResource: [(cluster, {"name": "prod", "parent": host_folder})],
        vim.Folder: [(host_folder, {"name": "host", "parent": dc, "childType": ["Folder", "ComputeResource"]}),
                     (vm_root, {"name": "vm", "parent": dc, "childType": vm_types}),
                     (servers, {"name": "Servers", "parent": vm_root, "childType": vm_types}),
                     (linux, {"name": "Linux", "parent": servers, "childType": vm_types})],
        vim.ResourcePool: [(root_pool, {"name": "Resources", "parent": cluster}),
                           (web_pool, {"name": "Web", "parent": root_pool})],
        vim.Network: [(None, {"name": "VM Network"}), (None, {"name": "DSwitch-DVUplinks-35"}),
                      (None, {"name": "Prod-Web"}), (None, {"name": "backup"})],
    }
    return rows[vim_type]


class VCenterPickListTests(TestCase):
    """The data source form's pick-lists: picked names stored as anchored patterns, and the live inventory read."""

    def test_patterns_round_trip(self):
        from ..collectors.vcenter import passes
        from ..forms.fields import exact_pattern, join_patterns, picked_name, split_patterns

        odd = "DC1/prod (old) [2]*"
        self.assertEqual(picked_name(exact_pattern(odd)), odd)
        self.assertTrue(passes({"cluster_include": [exact_pattern(odd)]}, "cluster", odd))
        self.assertFalse(passes({"cluster_include": [exact_pattern("prod")]}, "cluster", "prod2"))
        stored = ["^prod$", "^lab", exact_pattern(odd), "prod$"]
        self.assertEqual(split_patterns(stored), (["prod", odd], ["^lab", "prod$"]))
        self.assertEqual(join_patterns(*split_patterns(stored)), [stored[0], stored[2], "^lab", "prod$"])
        self.assertEqual(join_patterns(["prod"], ["^prod$", "^lab"]), ["^prod$", "^lab"])  # no duplicates
        # Folders and pools: the picked path and everything below it, but not a sibling with a longer name.
        servers = exact_pattern("Servers", subtree=True)
        self.assertEqual(split_patterns([servers, "^Servers$"], subtree=True), (["Servers"], ["^Servers$"]))
        self.assertIsNone(picked_name(servers))  # a folder pattern isn't an exact name
        for path, expected in (("Servers", True), ("Servers/Linux", True), ("Servers2", False), ("vm", False)):
            self.assertEqual(passes({"folder_include": [servers]}, "folder", path), expected, path)

    def credential(self):
        from ..models import Credential

        return Credential.objects.create(name="vc-account", type="vcenter", username="reader")

    def test_list_inventory(self):
        import uuid
        from unittest import mock

        from ..collectors.base import CollectorError
        from ..collectors.vcenter import VCenterCollector, list_inventory

        credential, host = self.credential(), f"{uuid.uuid4().hex}.example.invalid"
        with mock.patch.object(VCenterCollector, "connect") as connect, \
                mock.patch.object(VCenterCollector, "close") as close, \
                mock.patch.object(VCenterCollector, "_retrieve", autospec=True,
                                  side_effect=inventory_retrieve) as retrieve:
            inventory = list_inventory(host, credential)
            self.assertEqual(inventory, {"clusters": ["DC1/prod"], "folders": ["Servers", "Servers/Linux", "vm"],
                                         "pools": ["Resources", "Web"],
                                         "portgroups": ["backup", "Prod-Web", "VM Network"]})
            self.assertEqual((connect.call_count, close.call_count), (1, 1))
            calls = retrieve.call_count
            self.assertEqual(list_inventory(host, credential), inventory)  # cached: vCenter isn't asked again
            self.assertEqual(retrieve.call_count, calls)
            # Folder and pool paths are the ones the collector matches its filters against.
            raw_folders = {"group-v1": ("vm", "datacenter-1"), "group-v2": ("Servers", "group-v1"),
                           "group-v3": ("Linux", "group-v2")}
            from ..collectors.vcenter import ROOT_FOLDER, tree_path

            self.assertEqual(tree_path(SimpleNamespace(_moId="group-v3"), raw_folders, ROOT_FOLDER), "Servers/Linux")
        # A failure is remembered briefly, so each form redraw doesn't wait for vCenter again; the session closes.
        failing = f"{uuid.uuid4().hex}.example.invalid"
        with mock.patch.object(VCenterCollector, "connect", side_effect=OSError("secret detail")) as connect, \
                mock.patch.object(VCenterCollector, "close") as close:
            for _ in range(2):
                with self.assertRaisesMessage(CollectorError, "Could not read the vCenter inventory: OSError"):
                    list_inventory(failing, credential)
            self.assertEqual((connect.call_count, close.call_count), (1, 1))
        with self.assertRaisesMessage(CollectorError, "Enter the vCenter address"):
            list_inventory("", credential)
        from ..models import Credential

        with self.assertRaisesMessage(CollectorError, "Choose a vCenter account credential"):
            list_inventory(host, Credential.objects.create(name="ssh", type="ssh_password"))


@drift_settings()
class VCenterOptionTests(TestCase):
    """Source options the checks apply: filtered VMs and adapters, permitted subnets, statuses, powered-off VMs."""

    def setUp(self):
        cluster_type = ClusterType.objects.create(name="VMware vSphere", slug="vmware-vsphere")
        self.cluster = Cluster.objects.create(name="prod", type=cluster_type)
        self.source = make_source()

    def envelope(self, key, observations, **scope):
        return {"schema_version": "1.0", "idempotency_key": key, "collected_at": "2026-12-08T02:00:00Z",
                "scope": {"clusters": ["prod"], "complete": True,
                          "object_types": ["cluster", "virtual_machine", "vm_interface", "ip_address"], **scope},
                "observations": [{"type": "cluster", "ref": "c", "key": {"name": "prod"}, "data": {}}] + observations}

    def test_filtered_vms_and_preserved_statuses_are_not_missing(self):
        from django.contrib.contenttypes.models import ContentType

        from ..models import ObjectIdentity

        VirtualMachine.objects.create(name="gone", cluster=self.cluster, status="active")
        VirtualMachine.objects.create(name="Filtered-By-Name", cluster=self.cluster, status="active")
        renamed = VirtualMachine.objects.create(name="renamed", cluster=self.cluster, status="active")
        ObjectIdentity.objects.create(object_type=ContentType.objects.get_for_model(VirtualMachine),
                                      object_id=renamed.pk, data_source=self.source, external_id="uuid-9")
        VirtualMachine.objects.create(name="planned-vm", cluster=self.cluster, status="planned")
        self.source.parameters = {"status_preserve": ["planned"]}
        self.source.save()
        tag = Tag.objects.create(name="prod", slug="prod")
        for vm in VirtualMachine.objects.all():
            vm.tags.add(tag)
        self.source.scope_tags.add(tag)  # an external source needs a Coverage to report VMs missing
        ingest_and_process(self.source, self.envelope("filtered", [],
                                                      excluded_vms=["filtered-by-name", "uuid-9"]))
        self.assertEqual(list(by_check("vm-missing").values_list("name", flat=True)), ["gone"])

    def test_preserved_status_is_not_changed_by_power_state(self):
        VirtualMachine.objects.create(name="staged-vm", cluster=self.cluster, status="staged")
        VirtualMachine.objects.create(name="active-vm", cluster=self.cluster, status="active")
        observations = [
            {"type": "virtual_machine", "ref": "v1", "parent": "c", "key": {"instance_uuid": "u1"},
             "data": {"name": "staged-vm", "power_state": "poweredOff"}},
            {"type": "virtual_machine", "ref": "v2", "parent": "c", "key": {"instance_uuid": "u2"},
             "data": {"name": "active-vm", "power_state": "poweredOff"}},
        ]
        self.source.parameters = {"status_preserve": ["staged", "planned"]}
        self.source.save()
        ingest_and_process(self.source, self.envelope("power", observations))
        self.assertEqual(list(by_check("vm-fields", field="power_state").values_list("name", flat=True)),
                         ["active-vm"])

    def test_powered_off_vms_are_not_proposed(self):
        observations = [
            {"type": "virtual_machine", "ref": "v1", "parent": "c", "key": {"instance_uuid": "u1"},
             "data": {"name": "off-vm", "power_state": "poweredOff"}},
            {"type": "virtual_machine", "ref": "v2", "parent": "c", "key": {"instance_uuid": "u2"},
             "data": {"name": "on-vm", "power_state": "poweredOn"}},
        ]
        ingest_and_process(self.source, self.envelope("off-1", observations))
        self.assertEqual(by_check("vm-undocumented").count(), 2)
        self.source.parameters = {"skip_powered_off": True}
        self.source.save()
        ingest_and_process(self.source, self.envelope("off-2", observations))
        self.assertEqual(list(by_check("vm-undocumented").values_list("name", flat=True)), ["on-vm"])

    def test_renamed_vms_match_by_serial_then_mac(self):
        """The serial holds the instance UUID (Drift, and existing NetBox data) or the BIOS UUID; then a MAC."""
        from dcim.models import MACAddress

        from ..engine.catalogue import sync_builtin_checks
        from ..models import CheckDefinition

        by_instance = VirtualMachine.objects.create(name="old-name", cluster=self.cluster, serial="U1")
        by_bios = VirtualMachine.objects.create(name="old-bios", cluster=self.cluster, serial="BIOS-4")
        by_mac = VirtualMachine.objects.create(name="other-old-name", cluster=self.cluster)
        nic = VMInterface.objects.create(virtual_machine=by_mac, name="eth0")
        mac = MACAddress.objects.create(mac_address="00:50:56:00:00:99", assigned_object=nic)
        VMInterface.objects.filter(pk=nic.pk).update(primary_mac_address=mac)
        observations = [
            {"type": "virtual_machine", "ref": "v1", "parent": "c", "key": {"instance_uuid": "u1"},
             "data": {"name": "new-name", "bios_uuid": "bios-1", "power_state": "poweredOn"}},
            {"type": "virtual_machine", "ref": "v2", "parent": "c", "key": {"instance_uuid": "u2"},
             "data": {"name": "other-new-name", "bios_uuid": "BIOS-2", "power_state": "poweredOn"}},
            {"type": "vm_interface", "parent": "v2", "key": {"name": "Network adapter 1"},
             "data": {"mac": "00:50:56:00:00:99", "enabled": True}},
            {"type": "virtual_machine", "ref": "v3", "parent": "c", "key": {"instance_uuid": "u3"},
             "data": {"name": "brand-new", "bios_uuid": "BIOS-3", "power_state": "poweredOn"}},
            {"type": "virtual_machine", "ref": "v4", "parent": "c", "key": {"instance_uuid": "u4"},
             "data": {"name": "new-bios", "bios_uuid": "bios-4", "power_state": "poweredOn"}},
        ]
        snapshot = ingest_and_process(self.source, self.envelope("rename", observations))
        methods = dict(snapshot.observations.filter(obs_type="virtual_machine")
                       .values_list("natural_key__instance_uuid", "match_method"))
        self.assertEqual(methods, {"u1": "serial", "u2": "mac", "u3": "", "u4": "serial"})
        renames = by_check("vm-fields", field="name")
        self.assertEqual(sorted(d.proposed_change["fields"]["name"] for d in renames),
                         ["new-bios", "new-name", "other-new-name"])
        # Either UUID in the serial is fine; a blank serial isn't reported; a new VM gets the instance UUID.
        self.assertFalse(by_check("vm-fields", field="vm_uuid").exists())
        self.assertEqual(by_check("vm-undocumented").get().proposed_change["fields"]["serial"], "u3")
        VirtualMachine.objects.filter(pk=by_instance.pk).update(serial="SOMETHING-ELSE", name="new-name")
        VirtualMachine.objects.filter(pk=by_bios.pk).update(name="new-bios")
        ingest_and_process(self.source, self.envelope("rename-2", observations))
        serial = by_check("vm-fields", field="vm_uuid").get()
        self.assertEqual((serial.name, serial.proposed_change["fields"]), ("new-name", {"serial": "u1"}))
        # The retired bios_uuid field is removed from the check on sync.
        check = CheckDefinition.objects.get(slug="vm-fields")
        check.fields = [*check.fields, {"field": "bios_uuid", "netbox": "serial", "comparator": "iexact"}]
        check.save()
        sync_builtin_checks()
        check.refresh_from_db()
        self.assertNotIn("bios_uuid", [f["field"] for f in check.fields])
        self.assertIn("vm_uuid", [f["field"] for f in check.fields])

    def test_filtered_adapters_and_addresses_are_not_missing(self):
        from ipam.models import IPAddress

        vm = VirtualMachine.objects.create(name="app", cluster=self.cluster, status="active")
        nic1 = VMInterface.objects.create(virtual_machine=vm, name="Network adapter 1")
        VMInterface.objects.create(virtual_machine=vm, name="Network adapter 2")
        VMInterface.objects.create(virtual_machine=vm, name="Network adapter 3")
        IPAddress.objects.create(address="10.0.0.5/24", assigned_object=nic1)
        IPAddress.objects.create(address="10.0.0.6/24", assigned_object=nic1)
        IPAddress.objects.create(address="192.168.1.5/24", assigned_object=nic1)
        observations = [
            {"type": "virtual_machine", "ref": "v1", "parent": "c", "key": {"instance_uuid": "u1"},
             "data": {"name": "app", "power_state": "poweredOn", "excluded_interfaces": ["Network adapter 2"]}},
            {"type": "vm_interface", "ref": "n1", "parent": "v1", "key": {"name": "Network adapter 1"},
             "data": {"enabled": True}},
            {"type": "ip_address", "parent": "n1", "key": {"address": "10.0.0.5/24"}, "data": {}},
        ]
        ingest_and_process(self.source, self.envelope("nics", observations, permitted_subnets=["10.0.0.0/8"]))
        self.assertEqual(list(by_check("vminterface-missing").values_list("name", flat=True)),
                         ["Network adapter 3"])
        self.assertEqual(list(by_check("ip-missing").values_list("name", flat=True)), ["10.0.0.6/24"])


@drift_settings()
class RelationRuleTests(TestCase):
    """Site, tenant, role and platform from a vCenter source's relation rules."""

    def setUp(self):
        from dcim.models import DeviceRole, Platform, Site
        from tenancy.models import Tenant

        from ..models import RelationRule

        cluster_type = ClusterType.objects.create(name="VMware vSphere", slug="vmware-vsphere")
        self.cluster = Cluster.objects.create(name="prod", type=cluster_type)
        self.source = make_source(name="vc-rules", type="vcenter", parameters={"host": "vc.example.invalid"})
        self.london = Site.objects.create(name="London", slug="london")
        self.paris = Site.objects.create(name="Paris", slug="paris")
        self.finance = Tenant.objects.create(name="Finance", slug="finance")
        self.web = DeviceRole.objects.create(name="Web server", slug="web-server", vm_role=True)
        self.ubuntu = Platform.objects.create(name="Ubuntu", slug="ubuntu")
        self.windows = Platform.objects.create(name="Windows Server 2022", slug="windows-2022")

        def rule(**kwargs):
            return RelationRule.objects.create(data_source=self.source, **kwargs)

        rule(field="site", match_on="cluster", pattern="^prod$", site=self.london)
        rule(field="site", match_on="cluster", pattern="^paris", site=self.paris)
        rule(field="tenant", match_on="folder", pattern="^Finance$", tenant=self.finance)
        rule(field="role", match_on="vm_name", pattern="^web-", role=self.web, weight=10)
        rule(field="platform", match_on="guest_os", pattern="ubuntu", platform=self.ubuntu)

    def envelope(self, key, vms):
        return {"schema_version": "1.0", "idempotency_key": key, "collected_at": "2026-12-08T02:00:00Z",
                "scope": {"clusters": ["prod"], "complete": True, "object_types": ["cluster", "virtual_machine"]},
                "observations": [{"type": "cluster", "ref": "c", "key": {"name": "prod"}, "data": {}}] + vms}

    @staticmethod
    def vm(ref, name, **data):
        return {"type": "virtual_machine", "ref": ref, "parent": "c", "key": {"instance_uuid": ref},
                "data": {"name": name, "power_state": "poweredOn", "cluster": "prod", **data}}

    def test_resolve(self):
        from ..engine.relations import Relations

        relations = Relations(self.source)
        resolved = relations.resolve({"name": "web-01", "cluster": "prod", "folder": "Corp/Finance",
                                      "guest_os": "Ubuntu Linux (64-bit)"})
        self.assertEqual(resolved, {"site": self.london, "tenant": self.finance, "role": self.web,
                                    "platform": self.ubuntu})  # the folder by its own name
        # No platform rule matches: a platform named exactly like the guest OS.
        self.assertEqual(relations.resolve({"guest_os": "windows server 2022"}), {"platform": self.windows})
        self.assertEqual(relations.resolve({"name": "web-01", "cluster": "lyon-1"}, cluster_only=True), {})
        self.assertEqual(relations.resolve({"cluster": "paris-1"}, cluster_only=True), {"site": self.paris})

    def test_new_vm_is_prefilled(self):
        ingest_and_process(self.source, self.envelope("new", [
            self.vm("u1", "web-01", folder="Finance", guest_os="Ubuntu Linux (64-bit)")]))
        proposal = by_check("vm-undocumented").get().proposed_change
        inputs = {i["name"]: i.get("default") for i in proposal["required_inputs"]}
        self.assertEqual(inputs, {"cluster": self.cluster.pk, "site": self.london.pk, "tenant": self.finance.pk,
                                  "role": self.web.pk, "platform": self.ubuntu.pk})
        role = next(i for i in proposal["required_inputs"] if i["name"] == "role")
        self.assertEqual(role["query"], {"vm_role": "true"})
        # A cluster scoped to a site gives the VM that site: no site input.
        self.cluster.scope = self.paris
        self.cluster.save()
        ingest_and_process(self.source, self.envelope("new-2", [self.vm("u1", "web-01")]))
        names = [i["name"] for i in by_check("vm-undocumented").get().proposed_change["required_inputs"]]
        self.assertNotIn("site", names)

    def test_new_vm_created_with_inputs(self):
        from django.contrib.auth import get_user_model

        from ..remediation.apply import apply_proposal

        ingest_and_process(self.source, self.envelope("apply", [self.vm("u1", "web-01", folder="Finance")]))
        proposal = by_check("vm-undocumented").get().proposed_change
        user = get_user_model().objects.create_user("vm-admin", is_superuser=True)
        apply_proposal(proposal, user, {"platform": self.windows.pk})
        vm = VirtualMachine.objects.get(name="web-01")
        self.assertEqual((vm.site, vm.tenant, vm.role, vm.platform),
                         (self.london, self.finance, self.web, self.windows))

    def test_matched_vm_is_compared(self):
        VirtualMachine.objects.create(name="web-01", cluster=self.cluster, site=self.paris, platform=self.ubuntu)
        VirtualMachine.objects.create(name="db-01", cluster=self.cluster, site=self.london)
        VirtualMachine.objects.create(name="win-01", cluster=self.cluster, site=self.london, platform=self.ubuntu)
        VirtualMachine.objects.create(name="win-02", cluster=self.cluster, site=self.london)
        ingest_and_process(self.source, self.envelope("match", [
            self.vm("u1", "web-01", folder="Finance", guest_os="Ubuntu 22.04"),
            self.vm("u2", "db-01", guest_os="Something unknown"),
            self.vm("u3", "win-01", guest_os="Windows Server 2022"),
            self.vm("u4", "win-02", guest_os="Windows Server 2022")]))
        found = {(d.name, d.field): (d.proposed_change or {}).get("fields", d.message) for d in by_check("vm-fields")}
        # db-01: nothing applies. win-01: a platform named like the guest OS never replaces one chosen in NetBox, but
        # fills it in for win-02, which has none.
        self.assertEqual(found, {("web-01", "site"): {"site": self.london.pk},
                                 ("web-01", "tenant"): {"tenant": self.finance.pk},
                                 ("web-01", "role"): {"role": self.web.pk},
                                 ("win-02", "platform"): {"platform": self.windows.pk}})

    def test_cluster_site_from_rules(self):
        ingest_and_process(self.source, {**self.envelope("cl", []), "observations": [
            {"type": "cluster", "ref": "c", "key": {"name": "paris-02"}, "data": {}}]})
        proposal = by_check("cluster-undocumented").get().proposed_change
        inputs = {i["name"]: i.get("default") for i in proposal["required_inputs"]}
        self.assertEqual(inputs["scope_site"], self.paris.pk)

    def test_rule_pages(self):
        from django.urls import reverse

        from ..models import RelationRule

        user = get_user_model_superuser()
        self.client.force_login(user)
        add = reverse("plugins:netbox_drift:relationrule_add")
        page = self.client.get(f"{add}?data_source={self.source.pk}")
        self.assertContains(page, 'data-show-when="field=tenant"')
        base = {"data_source": self.source.pk, "match_on": "vm_name", "pattern": "^app-", "field": "tenant",
                "weight": 50}
        bad = self.client.post(add, {**base, "pattern": "(unclosed", "tenant": self.finance.pk})
        self.assertIn("pattern", bad.context["form"].errors)
        missing = self.client.post(add, base)
        self.assertIn("tenant", missing.context["form"].errors)
        response = self.client.post(add, {**base, "tenant": self.finance.pk, "site": self.london.pk})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        rule = RelationRule.objects.get(pattern="^app-")
        self.assertEqual((rule.tenant, rule.site), (self.finance, None))  # only the chosen target is kept
        self.assertContains(self.client.get(rule.get_absolute_url()), "Finance")
        source_page = self.client.get(self.source.get_absolute_url())
        self.assertContains(source_page, "VM relation rules")  # the tab
        rules_tab = self.client.get(reverse("plugins:netbox_drift:datasource_relationrules", args=[self.source.pk]))
        self.assertContains(rules_tab, "^app-")
        listing = self.client.get(reverse("plugins:netbox_drift:relationrule_list") + "?field=tenant")
        self.assertContains(listing, "^app-")
        self.assertNotContains(listing, "^prod$")
        api = self.client.get(reverse("plugins-api:netbox_drift-api:relationrule-list"))
        self.assertEqual(api.json()["count"], 6)


def get_user_model_superuser():
    from django.contrib.auth import get_user_model

    return get_user_model().objects.create_user("rules-admin", is_superuser=True)


@drift_settings()
class VMIngestionTests(TestCase):
    """One fix creates a new VM with its adapters, MACs, disks and IP addresses, and sets its primary IP."""

    def setUp(self):
        from django.contrib.auth import get_user_model

        cluster_type = ClusterType.objects.create(name="VMware vSphere", slug="vmware-vsphere")
        self.cluster = Cluster.objects.create(name="prod", type=cluster_type)
        self.source = make_source(name="vc-ingest", type="vcenter", parameters={"host": "vc.example.invalid"})
        self.user = get_user_model().objects.create_user("ingest-admin", is_superuser=True)

    def envelope(self, key):
        return {
            "schema_version": "1.0", "idempotency_key": key, "collected_at": "2026-12-08T02:00:00Z",
            "scope": {"clusters": ["prod"], "complete": True,
                      "object_types": ["cluster", "virtual_machine", "vm_interface", "virtual_disk", "ip_address"]},
            "observations": [
                {"type": "cluster", "ref": "c", "key": {"name": "prod"}, "data": {}},
                {"type": "virtual_machine", "ref": "v", "parent": "c", "key": {"instance_uuid": "uuid-new"},
                 "data": {"name": "app-07", "power_state": "poweredOn", "vcpus": 2, "memory_mb": 4000,
                          "disk_gb": 60, "cluster": "prod", "guest_hostname": "app-07.example.invalid",
                          "primary_ip": "10.0.0.7/24"}},
                {"type": "virtual_disk", "parent": "v", "key": {"name": "Hard disk 1"}, "data": {"size_gb": 40}},
                {"type": "virtual_disk", "parent": "v", "key": {"name": "Hard disk 2"}, "data": {"size_gb": 20}},
                {"type": "vm_interface", "ref": "n1", "parent": "v", "key": {"name": "Network adapter 1"},
                 "data": {"mac": "00:50:56:00:07:01", "enabled": True, "portgroup": "Prod-Web",
                          "untagged_vlan": 20, "mode": "access"}},
                {"type": "ip_address", "parent": "n1", "key": {"address": "10.0.0.7/24"},
                 "data": {"dns_name": "app-07.example.invalid"}},
                {"type": "ip_address", "parent": "n1", "key": {"address": "10.0.0.8/24"}, "data": {}},
                {"type": "vm_interface", "ref": "n2", "parent": "v", "key": {"name": "Network adapter 2"},
                 "data": {"mac": "00:50:56:00:07:02", "enabled": False, "portgroup": "Lab-99",
                          "untagged_vlan": 99, "mode": "access"}},
                {"type": "ip_address", "parent": "n2", "key": {"address": "192.168.5.7/24"}, "data": {}},
            ]}

    def test_create_with_children(self):
        from dcim.models import Device, DeviceRole, DeviceType, Manufacturer, Site
        from ipam.models import VLAN, IPAddress

        from ..remediation.apply import apply_proposal
        from ..remediation.preview import preview_rows

        # 10.0.0.8 is already in NetBox, unassigned: reused. 192.168.5.7 belongs to a device: left alone.
        spare = IPAddress.objects.create(address="10.0.0.8/24", dns_name="kept.example.invalid")
        site = Site.objects.create(name="S", slug="s")
        device = Device.objects.create(
            name="sw", site=site, role=DeviceRole.objects.create(name="R", slug="r"),
            device_type=DeviceType.objects.create(manufacturer=Manufacturer.objects.create(name="M", slug="m"),
                                                  model="T", slug="t"))
        from dcim.models import Interface

        port = Interface.objects.create(device=device, name="e1", type="1000base-t")
        taken = IPAddress.objects.create(address="192.168.5.7/24", assigned_object=port)
        web = VLAN.objects.create(vid=20, name="Prod-Web")  # global; NetBox has no VLAN 99
        ingest_and_process(self.source, self.envelope("ingest-1"))
        deviation = by_check("vm-undocumented").get()
        self.assertEqual(deviation.message_parts["lines"][1:], [
            {"label": "With", "value": "2 adapters, 2 disks, 3 IP addresses"},
            {"label": "Primary IP", "value": "10.0.0.7/24"}])
        self.assertFalse(by_check("vminterface-undocumented").exists())  # covered by the VM's fix
        proposal = deviation.proposed_change
        self.assertNotIn("disk", proposal["fields"])  # NetBox adds up the virtual disks
        changes = {c["field"]: c["after"] for c in preview_rows([deviation])[0]["changes"]}
        self.assertEqual(changes["Adapter Network adapter 1"],
                         "MAC 00:50:56:00:07:01, VLAN 20, 10.0.0.7/24, 10.0.0.8/24")
        self.assertEqual(changes["Disk Hard disk 2"], "20 GB")

        result = apply_proposal(proposal, self.user, {})
        vm = VirtualMachine.objects.get(name="app-07")
        self.assertEqual(result["after"]["not assigned"], [
            "VLAN 99 on Network adapter 2 (no single VLAN 99 available to the VM)",
            "192.168.5.7/24 (assigned to e1)"])
        self.assertEqual(vm.disk, 60000)
        nics = {i.name: i for i in vm.interfaces.all()}
        self.assertEqual(str(nics["Network adapter 1"].primary_mac_address), "00:50:56:00:07:01")
        self.assertFalse(nics["Network adapter 2"].enabled)
        self.assertEqual((nics["Network adapter 1"].mode, nics["Network adapter 1"].untagged_vlan), ("access", web))
        self.assertIsNone(nics["Network adapter 2"].untagged_vlan)
        self.assertEqual(str(vm.primary_ip4), "10.0.0.7/24")
        self.assertEqual(vm.primary_ip4.dns_name, "app-07.example.invalid")
        spare.refresh_from_db()
        self.assertEqual((spare.assigned_object, spare.dns_name), (nics["Network adapter 1"], "kept.example.invalid"))
        taken.refresh_from_db()
        self.assertEqual(taken.assigned_object.device, device)
        self.assertEqual(vm.serial, "uuid-new")

        # The next run matches everything: nothing left to add.
        ingest_and_process(self.source, self.envelope("ingest-2"))
        open_checks = set(active().values_list("check_definition__slug", flat=True))
        self.assertFalse(open_checks & {"vm-undocumented", "vminterface-undocumented", "virtualdisk-undocumented",
                                        "ip-undocumented"}, open_checks)
        # VLAN 99 is still unknown to NetBox: reported, without a fix (Drift never creates VLANs).
        unknown = by_check("vminterface-fields", field="untagged_vlan").get()
        self.assertIsNone(unknown.proposed_change)
        self.assertIn("single VLAN 99 is available to app-07", str(unknown.message_parts))

    def test_vlan_compared_on_existing_vms(self):
        from dcim.models import Site
        from ipam.models import VLAN, VLANGroup

        from ..remediation.apply import apply_proposal

        site, other = Site.objects.create(name="Paris", slug="paris"), Site.objects.create(name="Oslo", slug="oslo")
        self.cluster.scope = site
        self.cluster.save()
        vm = VirtualMachine.objects.create(name="app-07", cluster=self.cluster, serial="uuid-new")
        for name in ("Network adapter 1", "Network adapter 2"):
            VMInterface.objects.create(virtual_machine=vm, name=name)
        VLAN.objects.create(vid=20, name="Prod-Web", site=other)  # another site's: not available to the VM
        group = VLANGroup.objects.create(name="Paris VLANs", slug="paris-vlans", scope=site)
        mine = VLAN.objects.create(vid=20, name="Web", group=group)
        VLAN.objects.create(vid=99, name="Lab", group=group)
        lab = VLAN.objects.create(vid=99, name="Lab-99")  # two VLAN 99s available: the port group's name decides
        ingest_and_process(self.source, self.envelope("vlan-1"))
        fixes = {d.name: d.proposed_change for d in by_check("vminterface-fields", field="untagged_vlan")}
        self.assertEqual(set(fixes), {"Network adapter 1", "Network adapter 2"})
        for proposal in fixes.values():
            apply_proposal(proposal, self.user, {})
        nics = {i.name: i for i in vm.interfaces.all()}
        self.assertEqual((nics["Network adapter 1"].mode, nics["Network adapter 1"].untagged_vlan), ("access", mine))
        self.assertEqual(nics["Network adapter 2"].untagged_vlan, lab)
        ingest_and_process(self.source, self.envelope("vlan-2"))
        self.assertFalse(by_check("vminterface-fields", field="untagged_vlan").exists())

    def test_primary_ip_and_dns_name_on_existing_vms(self):
        from ipam.models import IPAddress

        from ..remediation.apply import apply_proposal

        vm = VirtualMachine.objects.create(name="app-07", cluster=self.cluster, serial="uuid-new")
        nic = VMInterface.objects.create(virtual_machine=vm, name="Network adapter 1")
        VMInterface.objects.create(virtual_machine=vm, name="Network adapter 2")
        # NetBox's primary IP is another of the VM's addresses: the operator's choice stands.
        vm.primary_ip4 = IPAddress.objects.create(address="10.0.0.8/24", assigned_object=nic)
        vm.save()
        ingest_and_process(self.source, self.envelope("pip-1"))
        self.assertFalse(by_check("vm-fields", field="primary_ip").exists())

        # Now it's an address the guest no longer has, and 10.0.0.7 isn't in NetBox yet: reported, no fix.
        vm.primary_ip4 = IPAddress.objects.create(address="10.0.0.99/24", assigned_object=nic)
        vm.save()
        ingest_and_process(self.source, self.envelope("pip-2"))
        primary = by_check("vm-fields", field="primary_ip").get()
        self.assertIsNone(primary.proposed_change)
        self.assertIn("isn't assigned to one of app-07's interfaces", str(primary.message_parts))

        # Once the address is on the VM (the IP fix), the primary IP fix follows; the DNS name is compared too.
        apply_proposal(by_check("ip-undocumented", name="10.0.0.7/24").get().proposed_change, self.user, {})
        new_ip = IPAddress.objects.get(address="10.0.0.7/24")
        self.assertEqual(new_ip.dns_name, "app-07.example.invalid")  # added with the guest's name
        new_ip.dns_name = "old-name.example.invalid"
        new_ip.save()
        ingest_and_process(self.source, self.envelope("pip-3"))
        primary = by_check("vm-fields", field="primary_ip").get()
        apply_proposal(primary.proposed_change, self.user, {})
        dns = by_check("ip-dns-name").get()
        self.assertEqual(dns.message_parts["lines"][0]["after"], "app-07.example.invalid")
        apply_proposal(dns.proposed_change, self.user, {})
        vm.refresh_from_db()
        new_ip.refresh_from_db()
        self.assertEqual((vm.primary_ip4, new_ip.dns_name), (new_ip, "app-07.example.invalid"))
        ingest_and_process(self.source, self.envelope("pip-4"))
        self.assertFalse(by_check("vm-fields", field="primary_ip").exists() or by_check("ip-dns-name").exists())
        # A guest reporting only its short name matches NetBox's FQDN for it; a different name doesn't.
        from ..engine.comparators import dns_name

        self.assertTrue(dns_name("app-07", "App-07.example.invalid"))
        self.assertFalse(dns_name("app-08", "app-07.example.invalid"))
        self.assertFalse(dns_name("app-07.other.invalid", "app-07.example.invalid"))
        self.assertFalse(dns_name("app-07.example.invalid", "app-07"))  # NetBox's short name: the FQDN is proposed

    def test_only_the_vm_and_rollback(self):
        from django.db import transaction

        from ..remediation.apply import apply_proposal

        ingest_and_process(self.source, self.envelope("ingest-3"))
        proposal = by_check("vm-undocumented").get().proposed_change
        with transaction.atomic():
            apply_proposal(proposal, self.user, {"create_children": "no"})
            vm = VirtualMachine.objects.get(name="app-07")
            self.assertEqual((vm.interfaces.count(), vm.virtualdisks.count(), vm.primary_ip4), (0, 0, None))
            transaction.set_rollback(True)
        # A child that can't be created undoes the whole VM (runs apply inside one transaction).
        broken = {**proposal, "post": {**proposal["post"], "children": [
            *proposal["post"]["children"],
            {"model": "virtualization.vminterface", "fields": {"name": "Network adapter 1", "enabled": True}}]}}
        with self.assertRaises(Exception):
            with transaction.atomic():
                apply_proposal(broken, self.user, {})
        self.assertFalse(VirtualMachine.objects.filter(name="app-07").exists())


class ObjectIdentityTests(TestCase):
    """Drift's identity table: recorded by a create fix, matched first, per source, kept in step with NetBox."""

    setUp = VMIngestionTests.setUp
    envelope = VMIngestionTests.envelope

    def test_recorded_by_the_fix_and_matched_after_a_rename(self):
        from ..models import ObjectIdentity, Observation
        from ..remediation.apply import apply_proposal

        ingest_and_process(self.source, self.envelope("id-1"))
        apply_proposal(by_check("vm-undocumented").get().proposed_change, self.user, {})
        vm = VirtualMachine.objects.get(name="app-07")
        self.assertEqual(vm.custom_field_data.get("drift_external_id"), None)  # nothing written to NetBox fields
        row = ObjectIdentity.objects.get()
        self.assertEqual((row.assigned_object, row.data_source, row.external_id, row.recorded_by, row.pending),
                         (vm, self.source, "uuid-new", self.user, False))
        # Renamed in vCenter, serial and MACs gone from NetBox: still the same VM, by its identity.
        VirtualMachine.objects.filter(pk=vm.pk).update(serial="")
        envelope = self.envelope("id-2")
        envelope["observations"][1]["data"]["name"] = "app-07-renamed"
        envelope["observations"] = [o for o in envelope["observations"] if o["type"] in ("cluster", "virtual_machine")]
        ingest_and_process(self.source, envelope)
        observation = Observation.objects.filter(obs_type="virtual_machine").latest("pk")
        self.assertEqual((observation.matched_id, observation.match_method), (vm.pk, "explicit"))
        self.assertEqual(by_check("vm-fields", field="name").get().proposed_change["fields"],
                         {"name": "app-07-renamed"})

    def test_fix_proposed_before_the_table_records_an_identity(self):
        from ..models import ObjectIdentity
        from ..remediation.apply import apply_proposal

        ingest_and_process(self.source, self.envelope("id-legacy"))
        proposal = by_check("vm-undocumented").get().proposed_change
        old = {**proposal, "fields": {**proposal["fields"], "custom_fields": {"drift_external_id": "uuid-new"}},
               "post": {k: v for k, v in proposal["post"].items() if k != "identity"}}
        apply_proposal(old, self.user, {})
        vm = VirtualMachine.objects.get(name="app-07")
        self.assertNotIn("drift_external_id", vm.custom_field_data)
        row = ObjectIdentity.objects.get()
        self.assertEqual((row.assigned_object, row.data_source, row.external_id), (vm, None, "uuid-new"))

    def test_per_source_legacy_pending_and_cleanup(self):
        from django.contrib.contenttypes.models import ContentType

        from ..engine import identity
        from ..models import ObjectIdentity

        vm = VirtualMachine.objects.create(name="app-07", cluster=self.cluster)
        other_vm = VirtualMachine.objects.create(name="app-08", cluster=self.cluster)
        other = make_source(name="vc-other", type="vcenter", parameters={"host": "vc2.example.invalid"})
        vm_type = ContentType.objects.get_for_model(VirtualMachine)
        ObjectIdentity.objects.create(object_type=vm_type, object_id=vm.pk, data_source=self.source,
                                      external_id="UUID-A")
        ObjectIdentity.objects.create(object_type=vm_type, object_id=other_vm.pk, external_id="uuid-legacy")
        pending = ObjectIdentity.objects.create(object_type=vm_type, object_id=other_vm.pk, data_source=self.source,
                                                external_id="uuid-branch", branch_id=41, branch_name="fixes")
        self.assertEqual(list(identity.matches(VirtualMachine, self.source, "uuid-a")), [vm])  # case ignored
        self.assertFalse(identity.matches(VirtualMachine, other, "uuid-a").exists())  # another source's ID
        self.assertEqual(list(identity.matches(VirtualMachine, other, "uuid-legacy")), [other_vm])  # any source
        self.assertFalse(identity.matches(VirtualMachine, self.source, "uuid-branch").exists())  # not merged yet

        # Branch merged: the object reached main, so the identity counts. Reverted: dropped.
        self.assertEqual(identity.confirm_branch(41), (1, 0))
        pending.refresh_from_db()
        self.assertFalse(pending.pending)
        ObjectIdentity.objects.create(object_type=vm_type, object_id=999999, data_source=self.source,
                                      external_id="uuid-gone", branch_id=42)
        self.assertEqual(identity.confirm_branch(42), (0, 1))  # its object never reached main
        ObjectIdentity.objects.create(object_type=vm_type, object_id=vm.pk, external_id="uuid-x", branch_id=43)
        self.assertEqual(identity.drop_branch(43), 1)
        # A deleted branch reaches the signal with no pk: nothing confirmed may be touched.
        from types import SimpleNamespace

        from ..branching import _on_merge, _on_revert

        before = ObjectIdentity.objects.count()
        _on_revert(None, SimpleNamespace(pk=None))
        _on_merge(None, SimpleNamespace(pk=None))
        self.assertEqual((identity.drop_branch(None), identity.confirm_branch(None)), (0, (0, 0)))
        self.assertEqual(ObjectIdentity.objects.count(), before)

        # Deleting the VM in NetBox removes its identities; the sweep catches anything the signal missed.
        vm.delete()
        self.assertFalse(ObjectIdentity.objects.filter(external_id="UUID-A").exists())
        ObjectIdentity.objects.create(object_type=vm_type, object_id=888888, external_id="uuid-orphan")
        self.assertEqual(identity.sweep(), 1)
        self.assertEqual(set(ObjectIdentity.objects.values_list("external_id", flat=True)),
                         {"uuid-legacy", "uuid-branch"})

    def test_pages_panel_and_read_only_api(self):
        from django.contrib.contenttypes.models import ContentType
        from django.urls import NoReverseMatch, reverse

        from ..models import ObjectIdentity

        vm = VirtualMachine.objects.create(name="app-07", cluster=self.cluster)
        row = ObjectIdentity.objects.create(object_type=ContentType.objects.get_for_model(VirtualMachine),
                                            object_id=vm.pk, data_source=self.source, external_id="uuid-new")
        self.client.force_login(self.user)
        self.assertContains(self.client.get(reverse("plugins:netbox_drift:objectidentity_list")), "uuid-new")
        detail = self.client.get(row.get_absolute_url())
        self.assertContains(detail, "app-07")
        self.assertNotContains(detail, 'href="None"')  # no Edit/Clone button without an edit view
        panel = self.client.get(vm.get_absolute_url())
        self.assertContains(panel, "Drift identity")
        self.assertContains(panel, reverse("plugins:netbox_drift:objectidentity_delete", kwargs={"pk": row.pk}))
        for name in ("objectidentity_add", "objectidentity_bulk_delete", "objectidentity_bulk_import"):
            with self.assertRaises(NoReverseMatch):
                reverse(f"plugins:netbox_drift:{name}")
        api = reverse("plugins-api:netbox_drift-api:objectidentity-list")
        self.assertEqual(self.client.get(api).json()["results"][0]["external_id"], "uuid-new")
        self.assertEqual(self.client.post(api, {"external_id": "x"}, content_type="application/json").status_code,
                         405)
        # Unlinking is deliberate: one record, through its delete confirmation.
        self.client.post(reverse("plugins:netbox_drift:objectidentity_delete", kwargs={"pk": row.pk}),
                         {"confirm": True})
        self.assertFalse(ObjectIdentity.objects.exists())
        self.assertNotContains(self.client.get(vm.get_absolute_url()), "Drift identity")
