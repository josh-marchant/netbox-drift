"""Azure data source end to end: a mocked Resource Manager API, collected and processed. No real tenant is used."""
import copy
from types import SimpleNamespace
from unittest import mock

from django.urls import reverse
from ipam.models import VRF, IPAddress, Prefix
from utilities.testing import TestCase
from virtualization.models import Cluster, ClusterType, VirtualMachine

from ..choices import DeviationStatusChoices as S
from ..collectors import run_collector, test_connection
from ..collectors.azure import API_HOST, AzureClient, ApiError, list_inventory, power_state, size_of, tenant_error
from ..collectors.base import AuthenticationFailed, CollectorError
from ..engine.processing import process_snapshot
from ..models import Credential, DataSource, Deviation, RelationRule, VNetMapping
from ..secrets import store_secrets
from .utils import drift_settings, no_alert_jobs

PROD, TEST = "00000000-0000-0000-0000-00000000000a", "00000000-0000-0000-0000-00000000000b"
TENANT = "example.onmicrosoft.com"
SECRET = "az-secret-0001"


def active(**filters):
    return Deviation.objects.filter(status__in=S.ACTIVE, **filters)


def by_check(slug, **filters):
    return active(check_definition__slug=slug, **filters)


def reply(body, status=200, headers=None):
    return SimpleNamespace(status_code=status, headers=headers or {}, json=lambda: body)


def error(status, code="Oops"):
    return reply({"error": {"code": code, "message": "private details"}}, status)


def rid(kind, name, sub=PROD, group="rg-web"):
    return f"/subscriptions/{sub}/resourceGroups/{group}/providers/{kind}/{name}"


def vnet(name="vnet-prod", space=("10.60.0.0/16",), subnets=(("snet-web", "10.60.1.0/24"),), sub=PROD, group="rg-net"):
    vnet_id = rid("Microsoft.Network/virtualNetworks", name, sub, group)
    return {"id": vnet_id, "name": name, "location": "uksouth", "properties": {
        "addressSpace": {"addressPrefixes": list(space)},
        "subnets": [{"id": f"{vnet_id}/subnets/{s}", "name": s, "properties": {"addressPrefix": p}}
                    for s, p in subnets]}}


class FakeAzure:
    """Azure Resource Manager's lists, by path. A value may be a reply (an error) instead of a list."""

    def __init__(self):
        self.calls = []
        self.lists = {"/subscriptions": [{"subscriptionId": PROD, "displayName": "Production"}]}
        self.subscription(PROD)
        self.add_vm("app-01", public="203.0.113.10")
        self.lists[self.path("Microsoft.Network/virtualNetworks")] = [vnet()]

    @staticmethod
    def path(kind, sub=PROD):
        return f"/subscriptions/{sub}/providers/{kind}"

    def subscription(self, sub):
        self.lists[f"/subscriptions/{sub}/locations"] = [{"name": "uksouth", "displayName": "UK South"},
                                                         {"name": "ukwest", "displayName": "UK West",
                                                          "metadata": {"regionType": "Physical"}},
                                                         {"name": "uk", "displayName": "United Kingdom",
                                                          "metadata": {"regionType": "Logical"}}]
        self.lists[f"/subscriptions/{sub}/resourcegroups"] = [{"name": "rg-web"}, {"name": "rg-net"}]
        for kind in ("Microsoft.Compute/virtualMachines", "Microsoft.Network/networkInterfaces",
                     "Microsoft.Compute/disks", "Microsoft.Network/publicIPAddresses",
                     "Microsoft.Network/virtualNetworks"):
            self.lists[self.path(kind, sub)] = []
        self.lists[self.path("Microsoft.Compute/virtualMachines", sub) + "?status"] = []
        self.lists[self.path("Microsoft.Compute/skus", sub)] = [
            {"name": "Standard_D2s_v5", "resourceType": "virtualMachines", "capabilities": [
                {"name": "vCPUs", "value": "2"}, {"name": "MemoryGB", "value": "8"}]},
            {"name": "Standard_D2s_v5", "resourceType": "disks", "capabilities": []}]

    def of(self, kind, sub=PROD):
        return self.lists[self.path(kind, sub)]

    def add_vm(self, name, host=4, state="running", public="", sub=PROD, group="rg-web", **properties):
        nic_id = rid("Microsoft.Network/networkInterfaces", f"{name}-nic", sub, group)
        disk_id = rid("Microsoft.Compute/disks", f"{name}-os", sub, group)
        subnet = rid("Microsoft.Network/virtualNetworks", "vnet-prod", sub, "rg-net") + "/subnets/snet-web"
        config = {"properties": {"primary": True, "privateIPAddress": f"10.60.1.{host}", "subnet": {"id": subnet}}}
        if public:
            public_id = rid("Microsoft.Network/publicIPAddresses", f"{name}-pip", sub, group)
            config["properties"]["publicIPAddress"] = {"id": public_id}
            self.of("Microsoft.Network/publicIPAddresses", sub).append(
                {"id": public_id, "properties": {"ipAddress": public}})
        self.of("Microsoft.Network/networkInterfaces", sub).append({
            "id": nic_id, "name": f"{name}-nic", "properties": {
                "macAddress": f"00-0D-3A-00-00-{host:02X}", "ipConfigurations": [config]}})
        self.of("Microsoft.Compute/disks", sub).append(
            {"id": disk_id, "name": f"{name}-os", "properties": {"diskSizeGB": 128}})
        # Azure writes the same ID in different cases in different replies.
        vm = {"id": rid("Microsoft.Compute/virtualMachines", name, sub, group.upper()), "name": name,
              "location": "uksouth", "properties": {
                  "vmId": f"UUID-{name}", "hardwareProfile": {"vmSize": "Standard_D2s_v5"},
                  "storageProfile": {"imageReference": {"offer": "ubuntu-24_04-lts", "sku": "server"},
                                     "osDisk": {"name": f"{name}-os", "osType": "Linux",
                                                "managedDisk": {"id": disk_id.upper()}}},
                  "networkProfile": {"networkInterfaces": [{"id": nic_id, "properties": {"primary": True}}]},
                  **properties}}
        self.of("Microsoft.Compute/virtualMachines", sub).append(vm)
        self.lists[self.path("Microsoft.Compute/virtualMachines", sub) + "?status"].append(
            {"id": vm["id"].lower(), "properties": {"instanceView": {"statuses": [
                {"code": "ProvisioningState/succeeded"}, {"code": f"PowerState/{state}"}]}}})
        return vm

    def get(self, url, params=None, headers=None, **kwargs):
        self.calls.append((url, params, kwargs))
        path = url.removeprefix(f"https://{API_HOST}")
        value = self.lists[path + ("?status" if (params or {}).get("statusOnly") else "")]
        return reply({"value": copy.deepcopy(value)}) if isinstance(value, list) else value


class Token:
    def get_token(self, scope):
        return SimpleNamespace(token="token-0001")


class AzureClientTests(TestCase):
    def client_for(self, *replies):
        client = AzureClient(Token())
        client.session = mock.Mock()
        client.session.get.side_effect = replies
        return client

    def test_pages_are_followed_on_azures_own_address(self):
        client = self.client_for(reply({"value": [{"a": 1}], "nextLink": f"https://{API_HOST}/next?t=2"}),
                                 reply({"value": [{"a": 2}]}))
        self.assertEqual(client.list("/subscriptions", "v"), [{"a": 1}, {"a": 2}])
        for call in client.session.get.call_args_list:
            self.assertIs(call.kwargs["allow_redirects"], False)

    def test_the_token_never_goes_to_another_address(self):
        for link in ("https://azure.example.com/next", f"http://{API_HOST}/next", f"https://{API_HOST}:8443/next",
                     f"https://{API_HOST}@azure.example.com/", f"https://{API_HOST}.example.com/"):
            client = self.client_for(reply({"value": [], "nextLink": link}), reply({"value": []}))
            with self.assertRaisesMessage(ApiError, "another address"):
                client.list("/subscriptions", "v")
            self.assertEqual(client.session.get.call_count, 1, link)

    @mock.patch("netbox_drift.collectors.azure.time.sleep")
    def test_throttled_and_failing_requests_are_retried(self, sleep):
        client = self.client_for(reply({}, 429, {"Retry-After": "7"}), error(503), reply({"value": []}))
        self.assertEqual(client.list("/subscriptions", "v"), [])
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [7, 4])
        with self.assertRaises(ApiError):
            self.client_for(*[error(503)] * 5).list("/subscriptions", "v")

    def test_refused_requests_are_not_retried(self):
        client = self.client_for(error(403, "AuthorizationFailed"))
        with self.assertRaises(ApiError) as caught:
            client.list("/subscriptions", "v")
        self.assertIn("Reader role", str(caught.exception))
        self.assertNotIn("private details", str(caught.exception))

    def test_unexpected_replies_are_errors_not_empty_lists(self):
        for body in ({}, {"value": None}, []):
            with self.assertRaises(ApiError):
                self.client_for(reply(body)).list("/subscriptions", "v")

    def test_sign_in_failure_gives_only_the_code(self):
        login = mock.Mock()
        login.get_token.side_effect = ValueError(f"AADSTS7000215: Invalid secret {SECRET} for app 'x'")
        with self.assertRaises(AuthenticationFailed) as caught:
            AzureClient(login).token()
        self.assertEqual(str(caught.exception), "Azure sign-in failed (AADSTS7000215).")

    def test_helpers(self):
        self.assertEqual(tenant_error(TENANT), "")
        for bad in ("", "a/b", "a b", "x?y", None):
            self.assertTrue(tenant_error(bad), bad)
        for code, state in (("PowerState/deallocated", "deallocated"), ("PowerState/starting", ""), ("Other/x", "")):
            self.assertEqual(power_state({"properties": {"instanceView": {"statuses": [{"code": code}]}}}), state)
        constrained = [{"name": "vCPUs", "value": "8"}, {"name": "vCPUsAvailable", "value": "2"},
                       {"name": "MemoryGB", "value": "3.5"}]
        self.assertEqual(size_of({"capabilities": constrained}), (2, 3584))
        self.assertEqual(size_of({}), (None, None))


class AzureSourceMixin:
    def setUp(self):
        super().setUp()
        self.credential = Credential(name="azure-reader", type="azure_sp", username="client-0001")
        store_secrets(self.credential, {"password": SECRET})
        self.credential.save()
        self.source = DataSource.objects.create(name="azure", type="azure", authoritative=True,
                                                credential=self.credential, parameters={"tenant_id": TENANT})
        self.azure = FakeAzure()

    def set(self, **parameters):
        self.source.parameters = {**self.source.parameters, **parameters}
        self.source.save()

    def mocked(self):
        """Azure as FakeAzure answers it, without a real sign-in."""
        stack = mock.patch.multiple("netbox_drift.collectors.azure", sign_in=mock.Mock(return_value=Token()))
        session = mock.patch("requests.Session", return_value=mock.Mock(get=self.azure.get))
        sleep = mock.patch("netbox_drift.collectors.azure.time.sleep")
        return stack, session, sleep

    def collect(self, process=True):
        sign_in, session, sleep = self.mocked()
        with sign_in, session, sleep, mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            snapshot = run_collector(self.source)
        if process:
            with no_alert_jobs():
                process_snapshot(snapshot)
        snapshot.refresh_from_db()
        return snapshot

    def warnings(self, snapshot):
        return " ".join(str(e) for e in snapshot.warnings or [])

    def assertFails(self, text):
        """The run fails, for a reason that includes `text`, and nothing is processed from it."""
        snapshot = self.collect(process=False)
        self.assertEqual((snapshot.status, snapshot.complete), ("failed", False))
        self.assertIn(text, str(snapshot.errors))
        self.assertNotIn(SECRET, str(snapshot.errors))

    @staticmethod
    def observed(snapshot, obs_type):
        return {next(iter(o.natural_key.values())): o for o in snapshot.observations.filter(obs_type=obs_type)}


@drift_settings()
class AzureCollectorTests(AzureSourceMixin, TestCase):
    def test_what_a_vm_is_in_netbox_terms(self):
        snapshot = self.collect(process=False)
        vm = self.observed(snapshot, "virtual_machine")["uuid-app-01"]
        expected = {"name": "app-01", "vcpus": 2, "memory_mb": 8000, "power_state": "running", "cluster": "UK South",
                    "folder": "Production/RG-WEB", "guest_os": "ubuntu-24_04-lts server",
                    "primary_ip": "10.60.1.4/24"}
        self.assertEqual({k: vm.data.get(k) for k in expected}, expected)
        nic = self.observed(snapshot, "vm_interface")["app-01-nic"]
        self.assertEqual(nic.data["mac"].lower(), "00:0d:3a:00:00:04")
        self.assertEqual(nic.data["portgroup"], "vnet-prod/snet-web")
        self.assertEqual(set(self.observed(snapshot, "ip_address")), {"10.60.1.4/24", "203.0.113.10/32"})
        self.assertEqual(self.observed(snapshot, "virtual_disk")["app-01-os"].data["size_gb"], 128)
        prefixes = self.observed(snapshot, "prefix")
        self.assertEqual({k: (v.data["status"], v.data["description"]) for k, v in prefixes.items()},
                         {"10.60.0.0/16": ("container", "VNet vnet-prod"),
                          "10.60.1.0/24": ("active", "vnet-prod / snet-web")})
        self.assertEqual(snapshot.scope["clusters"], ["UK South"])
        self.assertFalse(snapshot.errors)

    def test_only_reads(self):
        self.collect(process=False)
        self.assertTrue(all(url.startswith(f"https://{API_HOST}/") for url, _, _ in self.azure.calls))

    def test_exact_sizes(self):
        self.set(size_units="exact")
        vm = self.observed(self.collect(process=False), "virtual_machine")["uuid-app-01"]
        self.assertEqual(vm.data["memory_mb"], 8192)

    def test_scale_sets_and_filters_leave_vms_alone(self):
        self.azure.add_vm("pool-1", 5, virtualMachineScaleSet={"id": "x"})
        self.azure.add_vm("dbx-1", 6, group="databricks-rg-1")
        self.azure.add_vm("tmp-1", 7)
        self.set(resource_group_exclude=["^databricks-rg-"], vm_exclude=["^tmp"])
        snapshot = self.collect(process=False)
        self.assertEqual(set(self.observed(snapshot, "virtual_machine")), {"uuid-app-01"})
        self.assertLessEqual({"pool-1", "dbx-1", "tmp-1"}, set(snapshot.scope["excluded_vms"]))
        self.set(include_scale_sets=True)
        self.assertIn("uuid-pool-1", self.observed(self.collect(process=False), "virtual_machine"))

    def test_overlapping_networks_are_reported_once(self):
        self.azure.of("Microsoft.Network/virtualNetworks").append(vnet("vnet-test"))
        snapshot = self.collect(process=False)
        prefixes = self.observed(snapshot, "prefix")
        self.assertEqual(len(prefixes), 2)
        self.assertEqual(prefixes["10.60.1.0/24"].data["description"], "vnet-prod / snet-web, vnet-test / snet-web")
        self.assertIn("more than one virtual network", self.warnings(snapshot))

    def test_a_long_overlap_warning_is_not_cut_off(self):
        ranges = [f"10.{i}.0.0/16" for i in range(70, 95)]
        self.azure.of("Microsoft.Network/virtualNetworks").extend(
            vnet(f"vnet-with-a-long-name-{i}", ranges, ()) for i in range(8))
        text = next(w["message"] for w in self.collect(process=False).warnings if "more than one" in w["message"])
        self.assertLess(len(text), 500)
        self.assertRegex(text, r"\); and \d+ more\. To tell them apart")

    def test_region_names_are_read_once(self):
        self.azure.lists["/subscriptions"].append({"subscriptionId": TEST, "displayName": "Testing"})
        self.azure.subscription(TEST)
        self.azure.add_vm("lab-01", 9, sub=TEST)
        snapshot = self.collect(process=False)
        self.assertEqual(sum("/locations" in url for url, _, _ in self.azure.calls), 1)
        self.assertEqual(snapshot.scope["clusters"], ["UK South"])

    def test_public_addresses_can_be_left_out(self):
        self.set(collect_public_ips=False)
        snapshot = self.collect(process=False)
        self.assertEqual(set(self.observed(snapshot, "ip_address")), {"10.60.1.4/24"})
        self.assertEqual(snapshot.scope["excluded_ips"], ["203.0.113.10"])

    def test_details_that_cannot_be_read(self):
        for kind, partial, gone in (("Microsoft.Network/networkInterfaces", {"vm_interface", "ip_address"},
                                     "vm_interface"),
                                    ("Microsoft.Compute/disks", {"virtual_disk"}, "virtual_disk"),
                                    ("Microsoft.Network/publicIPAddresses", {"ip_address"}, "ip_address")):
            with self.subTest(kind):
                self.azure = FakeAzure()
                self.azure.lists[self.azure.path(kind)] = error(403, "AuthorizationFailed")
                snapshot = self.collect(process=False)
                self.assertEqual(set(snapshot.scope["partial_types"]), partial)
                self.assertFalse(self.observed(snapshot, gone))
                self.assertIn("uuid-app-01", self.observed(snapshot, "virtual_machine"))
                self.assertIn("Could not read", self.warnings(snapshot))

    def test_unknown_size_is_not_reported(self):
        self.azure.lists[self.azure.path("Microsoft.Compute/skus")] = []
        snapshot = self.collect(process=False)
        data = self.observed(snapshot, "virtual_machine")["uuid-app-01"].data
        self.assertNotIn("vcpus", data)
        self.assertNotIn("memory_mb", data)
        self.assertIn("size of app-01", self.warnings(snapshot))

    def test_required_lists_fail_the_run(self):
        for kind in ("Microsoft.Compute/virtualMachines", "Microsoft.Network/virtualNetworks"):
            with self.subTest(kind):
                self.azure = FakeAzure()
                self.azure.lists[self.azure.path(kind)] = error(403)
                self.assertFails("of subscription Production")

    def test_unused_service_is_an_empty_list(self):
        self.azure.lists[self.azure.path("Microsoft.Compute/virtualMachines")] = error(
            409, "MissingSubscriptionRegistration")
        self.assertFalse(self.observed(self.collect(process=False), "virtual_machine"))

    def test_subscription_that_vanished_fails_the_run(self):
        self.azure.lists["/subscriptions"].append({"subscriptionId": TEST, "displayName": "Testing"})
        self.azure.subscription(TEST)
        self.collect()
        self.azure.lists["/subscriptions"].pop()
        self.assertFails("Testing")
        self.set(subscriptions=[PROD])  # the way out the message gives
        self.collect()
        self.set(subscriptions=[TEST])
        self.assertFails("Not visible")

    def test_connection_check(self):
        sign_in, session, sleep = self.mocked()
        with sign_in, session, sleep:
            self.assertEqual(test_connection(self.source),
                             (True, "Connected. Subscriptions to collect: Production."))
            self.azure.lists["/subscriptions"] = []
            ok, message = test_connection(self.source)
        self.assertFalse(ok)
        self.assertIn("Reader", message)

    def test_signs_in_with_the_service_principal_or_as_itself(self):
        from ..collectors.azure import sign_in
        from ..secrets import secret_scope

        with secret_scope(), mock.patch("azure.identity.ClientSecretCredential") as login:
            sign_in(self.credential, TENANT)
        self.assertEqual(login.call_args.args, (TENANT, "client-0001", SECRET))
        with mock.patch("netbox_drift.secrets.backends._azure_credential", return_value="own") as own:
            self.assertEqual(sign_in(None, ""), "own")
        own.assert_called_once()
        with self.assertRaises(CollectorError):
            sign_in(self.credential, "")


class PipelineMixin(AzureSourceMixin):
    def setUp(self):
        super().setUp()
        self.type = ClusterType.objects.create(name="Azure", slug="azure")
        self.cluster = Cluster.objects.create(name="UK South", type=self.type)

    def admin(self):
        from users.models import User

        return User.objects.get_or_create(username="az-admin", defaults={"is_superuser": True})[0]

    def fix(self, deviation, **inputs):
        from ..remediation.apply import apply_proposal

        proposal = deviation.proposed_change
        defaults = {i["name"]: i["default"] for i in proposal.get("required_inputs") or [] if i.get("default")}
        return apply_proposal(proposal, self.admin(), {**defaults, **inputs})

    def fix_everything(self):
        self.collect()
        for deviation in by_check("prefix-undocumented"):
            self.fix(deviation, confirm="yes")
        self.fix(by_check("vm-undocumented").get())

    def left(self):
        return list(active().values_list("check_definition__slug", "name", "field", "message"))


@drift_settings()
class AzurePipelineTests(PipelineMixin, TestCase):
    def test_missing_region_is_a_cluster_to_add(self):
        self.cluster.delete()
        self.collect()
        found = by_check("cluster-undocumented").get()
        self.assertEqual(found.name, "UK South")
        self.fix(found)
        self.assertEqual(Cluster.objects.get(name="UK South").type, self.type)

    def test_fixes_add_the_vm_and_networks_then_nothing_is_left(self):
        self.collect()
        self.assertEqual(set(active().values_list("check_definition__slug", flat=True)),
                         {"vm-undocumented", "prefix-undocumented"}, self.left())
        self.fix_everything()
        vm = VirtualMachine.objects.get(name="app-01")
        self.assertEqual((vm.cluster, int(vm.vcpus), vm.memory, vm.status), (self.cluster, 2, 8000, "active"))
        self.assertEqual(str(vm.primary_ip4), "10.60.1.4/24")
        self.assertEqual(vm.virtualdisks.get().size, 128000)
        self.assertEqual({str(ip.address) for ip in IPAddress.objects.all()}, {"10.60.1.4/24", "203.0.113.10/32"})
        self.assertEqual({str(p.prefix): p.status for p in Prefix.objects.all()},
                         {"10.60.0.0/16": "container", "10.60.1.0/24": "active"})
        self.collect()
        self.assertEqual(self.left(), [])

    def test_missing_subnet_is_one_deviation(self):
        """The subnet's own deviation is enough: its VMs' addresses don't each say their prefix is missing."""
        self.fix_everything()
        Prefix.objects.all().delete()
        self.collect()
        self.assertEqual(set(active().values_list("check_definition__slug", flat=True)), {"prefix-undocumented"},
                         self.left())

    def test_deallocated_vm_is_offline(self):
        self.fix_everything()
        self.azure = FakeAzure()
        self.azure.lists[self.azure.path("Microsoft.Compute/virtualMachines") + "?status"][0]["properties"][
            "instanceView"]["statuses"][1]["code"] = "PowerState/deallocated"
        self.collect()
        self.assertEqual(by_check("vm-fields", field="power_state").get().proposed_change["fields"],
                         {"status": "offline"})

    def remove_app(self):
        """Azure without the VM, and with its subnet and address space gone too."""
        self.azure.lists.update({k: [] for k in self.azure.lists if "/providers/" in k})

    def test_removed_vm_and_networks_are_reported(self):
        self.fix_everything()
        self.collect()
        self.remove_app()
        self.collect()
        self.assertEqual(by_check("vm-missing").get().netbox_object, VirtualMachine.objects.get())
        self.assertEqual({d.name for d in by_check("prefix-missing")}, {"10.60.0.0/16", "10.60.1.0/24"})
        for deviation in by_check("prefix-missing"):
            self.fix(deviation)
        self.assertEqual(set(Prefix.objects.values_list("status", flat=True)), {"deprecated"})

    def test_grace_period(self):
        with drift_settings(missing_grace_snapshots=2):
            self.fix_everything()
            self.collect()
            self.remove_app()
            self.collect()
            self.assertFalse(by_check("vm-missing").exists())
            self.assertFalse(by_check("prefix-missing").exists())
            self.collect()
            self.assertTrue(by_check("vm-missing").exists())
            self.assertTrue(by_check("prefix-missing").exists())

    def test_what_a_filter_leaves_out_is_not_gone(self):
        self.fix_everything()
        self.collect()
        self.set(resource_group_exclude=["^rg-"], collect_public_ips=False)
        self.collect()
        self.assertEqual(self.left(), [])

    def test_public_addresses_left_out_are_not_gone(self):
        self.fix_everything()
        self.set(collect_public_ips=False)
        self.collect()
        self.assertEqual(self.left(), [])

    def test_unreadable_details_are_not_gone(self):
        self.fix_everything()
        self.collect()
        for kind in ("Microsoft.Network/networkInterfaces", "Microsoft.Compute/disks",
                     "Microsoft.Network/publicIPAddresses", "Microsoft.Compute/skus"):
            self.azure.lists[self.azure.path(kind)] = error(403)
        self.azure.lists[self.azure.path("Microsoft.Compute/virtualMachines") + "?status"] = error(500)
        self.collect()
        self.assertEqual(self.left(), [])

    def test_failed_run_reports_nothing_missing(self):
        self.fix_everything()
        self.collect()
        self.azure.lists[self.azure.path("Microsoft.Compute/virtualMachines")] = error(403)
        self.assertFails("virtual machines of subscription Production")
        self.assertEqual(self.left(), [])

    def test_vm_of_an_unpicked_subscription_is_not_gone(self):
        self.fix_everything()
        self.azure.lists["/subscriptions"].append({"subscriptionId": TEST, "displayName": "Testing"})
        self.azure.subscription(TEST)
        self.azure.add_vm("lab-01", 9, sub=TEST)
        VirtualMachine.objects.create(name="lab-01", cluster=self.cluster)
        self.set(subscriptions=[PROD])
        self.collect()
        self.assertEqual(self.left(), [])

    def test_relation_rule_on_the_resource_group(self):
        from tenancy.models import Tenant

        tenant = Tenant.objects.create(name="Web team", slug="web-team")
        rule = RelationRule(data_source=self.source, field="tenant", match_on="folder", pattern="rg-web$",
                            tenant=tenant)
        rule.full_clean()
        rule.save()
        self.collect()
        inputs = {i["name"]: i for i in by_check("vm-undocumented").get().proposed_change["required_inputs"]}
        self.assertEqual(inputs["tenant"]["default"], tenant.pk)

    def test_same_name_in_two_resource_groups(self):
        """Azure VM names are only unique in their resource group: the second isn't taken for the first."""
        self.fix_everything()
        self.azure.add_vm("app-01", 8, group="rg-dr", vmId="UUID-other")
        first = VirtualMachine.objects.get()
        self.collect()
        self.assertFalse(by_check("vm-fields").exists(), self.left())
        self.assertEqual(by_check("vm-undocumented").count(), 1, self.left())
        first.refresh_from_db()
        self.assertEqual(first.serial, "uuid-app-01")

    def test_renamed_vm_is_the_same_vm(self):
        self.fix_everything()
        self.azure.of("Microsoft.Compute/virtualMachines")[0]["name"] = "app-01b"
        self.collect()
        self.assertFalse(by_check("vm-undocumented").exists())
        self.assertEqual(by_check("vm-fields", field="name").get().netbox_object, VirtualMachine.objects.get())


@drift_settings()
class VNetVrfTests(PipelineMixin, TestCase):
    """Virtual networks that use the same addresses, each with its own VRF."""

    def setUp(self):
        super().setUp()
        self.vrfs = {name: VRF.objects.create(name=name) for name in ("prod", "test")}

    def second_network(self):
        """A second subscription with the same ranges, and a VM with app-01's address."""
        self.azure.lists["/subscriptions"].append({"subscriptionId": TEST, "displayName": "Testing"})
        self.azure.subscription(TEST)
        self.azure.of("Microsoft.Network/virtualNetworks", TEST).append(vnet(sub=TEST))
        self.azure.add_vm("lab-01", 4, sub=TEST)

    def map(self, **vrfs):
        """map(Production="prod"): put that subscription's VNet in the VRF. The first run lists the VNets."""
        for subscription, vrf in vrfs.items():
            mapping = VNetMapping.objects.get(data_source=self.source, external_name=f"{subscription}/vnet-prod")
            mapping.vrf = self.vrfs[vrf] if vrf else None
            mapping.full_clean()
            mapping.save()

    def fix_all(self):
        self.collect()
        for deviation in [*by_check("prefix-undocumented"), *by_check("vm-undocumented")]:
            self.fix(deviation, confirm="yes")

    def assertBothRecorded(self, prod, test):
        self.assertEqual(self.left(), [])
        for name, vrf in (("app-01", prod), ("lab-01", test)):
            vm = VirtualMachine.objects.get(name=name)
            self.assertEqual((str(vm.primary_ip4), vm.primary_ip4.vrf), ("10.60.1.4/24", vrf), name)
        for prefix in ("10.60.0.0/16", "10.60.1.0/24"):
            self.assertEqual({p.vrf for p in Prefix.objects.filter(prefix=prefix)}, {prod, test})

    def test_each_run_lists_the_virtual_networks(self):
        self.collect()
        mapping = VNetMapping.objects.get()
        self.assertEqual((mapping.external_name, mapping.address_spaces, mapping.vrf),
                         ("Production/vnet-prod", ["10.60.0.0/16"], None))
        self.map(Production="prod")
        self.azure.of("Microsoft.Network/virtualNetworks")[0]["properties"]["addressSpace"]["addressPrefixes"] = [
            "10.60.0.0/16", "10.61.0.0/16"]
        self.azure.of("Microsoft.Network/virtualNetworks")[0]["id"] = mapping.external_id.upper()
        self.collect()
        mapping = VNetMapping.objects.get()
        self.assertEqual((mapping.address_spaces, mapping.vrf), (["10.60.0.0/16", "10.61.0.0/16"], self.vrfs["prod"]))

    def test_same_addresses_in_two_vrfs(self):
        self.second_network()
        self.assertIn("different VRFs", self.warnings(self.collect()))
        self.assertEqual(by_check("prefix-undocumented").count(), 2)  # told apart by nothing: reported once
        self.map(Production="prod", Testing="test")
        self.assertNotIn("more than one", self.warnings(self.collect()))
        self.assertEqual(set(by_check("prefix-undocumented").values_list("name", flat=True)), {
            f"{prefix} in VRF {vrf}" for prefix in ("10.60.0.0/16", "10.60.1.0/24") for vrf in self.vrfs})
        self.fix_all()
        self.collect()
        self.assertBothRecorded(self.vrfs["prod"], self.vrfs["test"])
        # A public address is the same everywhere, so it has no VRF.
        self.assertIsNone(IPAddress.objects.get(address="203.0.113.10/32").vrf)

    def test_one_vrf_and_the_global_table(self):
        self.second_network()
        self.collect(process=False)
        self.map(Testing="test")
        self.fix_all()
        self.collect()
        self.assertBothRecorded(None, self.vrfs["test"])

    def test_the_other_networks_records_are_not_taken_for_its_own(self):
        """With one VM and its networks recorded, the other's are still missing: whichever of them has the VRF."""
        self.second_network()
        self.collect(process=False)
        for vrf_of in ("Production", "Testing"):
            VirtualMachine.objects.all().delete()
            IPAddress.objects.all().delete()
            Prefix.objects.all().delete()
            self.map(**{"Production": None, "Testing": None, vrf_of: "prod"})
            self.collect()
            self.fix(by_check("vm-undocumented", name="app-01").get())
            for deviation in by_check("prefix-undocumented"):
                if ("VRF" in deviation.name) == (vrf_of == "Production"):
                    self.fix(deviation, confirm="yes")
            self.collect()
            self.assertEqual(set(active().values_list("check_definition__slug", flat=True)),
                             {"vm-undocumented", "prefix-undocumented"}, self.left())
            self.fix(by_check("vm-undocumented").get())
            for deviation in by_check("prefix-undocumented"):
                self.fix(deviation, confirm="yes")
            self.collect()
            self.assertEqual(self.left(), [])

    def test_choosing_a_vrf_later_moves_the_addresses(self):
        self.fix_everything()
        self.collect()
        self.assertEqual(self.left(), [])
        Prefix.objects.filter(prefix="10.60.1.0/24").update(description="Web servers")
        self.collect()
        self.assertEqual(by_check("prefix-fields").count(), 1)
        self.map(Production="prod")
        self.collect()
        self.assertEqual(by_check("prefix-fields").count(), 0)  # that prefix isn't this network's any more
        moved = by_check("ip-vrf").get()
        self.fix(moved)
        self.assertEqual(IPAddress.objects.get(address="10.60.1.4/24").vrf, self.vrfs["prod"])
        self.assertEqual(IPAddress.objects.count(), 2)
        # The prefixes can be moved by hand, or added to the VRF by the fix.
        self.assertEqual(["without a VRF" in str(d.message) for d in by_check("prefix-undocumented")], [True, True])
        Prefix.objects.update(vrf=self.vrfs["prod"])
        self.collect()
        self.assertEqual(set(active().values_list("check_definition__slug", flat=True)), {"prefix-fields"})

    def test_a_new_adapter_address_goes_in_the_vrf(self):
        self.collect(process=False)
        self.map(Production="prod")
        self.fix_all()
        config = self.azure.of("Microsoft.Network/networkInterfaces")[0]["properties"]["ipConfigurations"]
        config.append(copy.deepcopy(config[0]))
        config[1]["properties"] = {**config[1]["properties"], "primary": False, "privateIPAddress": "10.60.1.40"}
        config[1]["properties"].pop("publicIPAddress")
        IPAddress.objects.create(address="10.60.1.40/24")  # unused, without a VRF: this could be it
        self.collect()
        for deviation in active():
            self.fix(deviation)
        self.assertEqual(IPAddress.objects.get(address="10.60.1.40/24").vrf, self.vrfs["prod"])
        self.collect()
        self.assertEqual(self.left(), [])

    def test_vrf_names_must_be_unique(self):
        from django.core.exceptions import ValidationError

        VRF.objects.create(name="PROD", rd="65000:1")
        self.collect()
        with self.assertRaisesMessage(ValidationError, "Several VRFs are called prod"):
            self.map(Production="prod")
        VNetMapping.objects.update(vrf=self.vrfs["prod"])  # made ambiguous after it was chosen
        self.collect()
        self.assertEqual([d.proposed_change for d in by_check("prefix-undocumented") if d.proposed_change], [])

    def test_pages(self):
        self.second_network()
        self.collect()
        self.user.is_superuser = True
        self.user.save()
        self.client.force_login(self.user)
        tab = reverse("plugins:netbox_drift:datasource_vnetmappings", args=[self.source.pk])
        self.assertContains(self.client.get(self.source.get_absolute_url()), tab)
        page = self.client.get(tab)
        self.assertContains(page, "10.60.0.0/16", count=2)
        self.assertEqual(VNetMapping.overlaps(self.source.pk)[VNetMapping.objects.first().pk], ["Testing/vnet-prod"])
        mapping = VNetMapping.objects.get(external_name="Testing/vnet-prod")
        edit = reverse("plugins:netbox_drift:vnetmapping_edit", args=[mapping.pk])
        self.assertEqual(self.client.get(edit).status_code, 200)
        response = self.client.post(edit, {"vrf": self.vrfs["test"].pk, "external_id": "changed"})
        self.assertEqual(response.status_code, 302)
        before, mapping = mapping, VNetMapping.objects.get(pk=mapping.pk)
        self.assertEqual((mapping.vrf, mapping.external_id), (self.vrfs["test"], before.external_id))
        self.assertEqual(set(map(tuple, VNetMapping.overlaps(self.source.pk).values())), {()})
        bulk = reverse("plugins:netbox_drift:vnetmapping_bulk_edit")
        self.client.post(bulk, {"pk": [mapping.pk], "_nullify": ["vrf"], "_apply": "1"})
        self.assertIsNone(VNetMapping.objects.get(pk=mapping.pk).vrf)

    def test_subscription_and_network_are_separate_columns(self):
        self.user.is_superuser = True
        self.user.save()
        self.client.force_login(self.user)
        VNetMapping.objects.bulk_create(VNetMapping(data_source=self.source, external_id=f"/id/{i}", external_name=name)
                                        for i, name in enumerate(("Prod/EU/vnet-a", "Lab/vnet-b", "")))
        for tab in (reverse("plugins:netbox_drift:datasource_vnetmappings", args=[self.source.pk]),
                    reverse("plugins:netbox_drift:vnetmapping_list")):
            def rows(sort):
                table = self.client.get(tab, {"sort": sort}).context["table"]
                return [(row.get_cell_value("subscription") or "", row.record.network_name) for row in table.rows]

            by_subscription = [("", "/id/2"), ("Lab", "vnet-b"), ("Prod/EU", "vnet-a")]
            by_network = [("", "/id/2"), ("Prod/EU", "vnet-a"), ("Lab", "vnet-b")]
            self.assertEqual(rows("subscription"), by_subscription)
            self.assertEqual(rows("-subscription"), by_subscription[::-1])
            self.assertEqual(rows("external_name"), by_network)
            self.assertEqual(rows("-external_name"), by_network[::-1])
            page = self.client.get(tab)
            self.assertContains(page, ">vnet-a</a>")
            self.assertContains(page, ">/id/2</a>")
            self.assertNotContains(page, ">Prod/EU/vnet-a<")


class AzureFormTests(AzureSourceMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()
        self.client.force_login(self.user)
        self.url = reverse("plugins:netbox_drift:datasource_edit", args=[self.source.pk])

    def form_data(self, page):
        """What the browser would send back for the page as drawn."""
        form = page.context["form"]
        data = {}
        for name, field in form.fields.items():
            value = form.get_initial_for_field(field, name)
            if field.disabled or value in (None, "", [], False):
                continue
            value = [getattr(v, "pk", v) for v in value] if isinstance(value, (list, tuple)) else \
                "\n".join(value) if isinstance(value, set) else "on" if value is True else getattr(value, "pk", value)
            data[name] = value
        return data

    def with_lists(self, error_message=""):
        return mock.patch("netbox_drift.collectors.azure.list_inventory",
                          side_effect=CollectorError(error_message) if error_message else None,
                          return_value={"subscriptions": [(PROD, "Production"), (TEST, "Testing")],
                                        "regions": ["UK South", "UK West"],
                                        "groups": ["Production/rg-net", "Production/rg-web", "Testing/rg-web"]})

    def test_saves_every_setting(self):
        with self.with_lists():
            page = self.client.get(self.url)
            self.assertContains(page, "Testing")
            data = self.form_data(page)
            data.update({"azure_subscriptions": [PROD], "azure_vm_exclude": "^tmp\n^test",
                         "azure_status_preserve": ["planned"], "azure_size_units": "exact"})
            data.pop("azure_collect_public_ips")
            response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 302, getattr(response, "context", None) and
                         response.context["form"].errors)
        self.source.refresh_from_db()
        params = self.source.parameters
        self.assertEqual(params["subscriptions"], [PROD])
        self.assertEqual(params["vm_exclude"], ["^tmp", "^test"])
        self.assertEqual(params["status_preserve"], ["planned"])
        self.assertIs(params["collect_public_ips"], False)
        self.assertIs(params["collect_vms"], True)
        self.assertEqual(params["tenant_id"], TENANT)
        page = self.client.get(self.source.get_absolute_url())
        for text in ("Azure settings", "Public IP addresses", "^tmp", TENANT):
            self.assertContains(page, text)

    def test_picks_are_kept_while_azure_is_unreachable(self):
        self.set(subscriptions=[TEST], region_exclude=[r"^UK\ West$", "north"])
        with self.with_lists(error_message="Azure sign-in failed (AADSTS7000215)."):
            page = self.client.get(self.url)
            self.assertContains(page, "AADSTS7000215")
            response = self.client.post(self.url, self.form_data(page))
        self.assertEqual(response.status_code, 302)
        self.source.refresh_from_db()
        self.assertEqual(self.source.parameters["subscriptions"], [TEST])
        self.assertEqual(self.source.parameters["region_exclude"], [r"^UK\ West$", "north"])

    def test_regions_and_resource_groups_are_picked_from_lists(self):
        """Picks and patterns are stored together, and each comes back in its own field."""
        self.set(region_include=["^uksouth$", "west"], resource_group_exclude=[r"^rg\-web$", "^Testing/gone$", "^mc_"])
        with self.with_lists():
            page = self.client.get(self.url)
            form = page.context["form"]
            self.assertEqual(form.fields["azure_region_include"].initial, ["west"])
            self.assertEqual(form.fields["azure_resource_group_exclude"].initial, ["^mc_"])
            # Names saved another way still match, so they aren't said to be missing.
            self.assertEqual(form.fields["azure_region_include_pick"].choices,
                             [("UK South", "UK South"), ("UK West", "UK West"), ("uksouth", "UK South")])
            self.assertEqual(form.fields["azure_resource_group_exclude_pick"].choices[3:],
                             [("rg-web", "rg-web (in any subscription)"),
                              ("Testing/gone", "Testing/gone (not found in Azure)")])
            data = self.form_data(page)
            data.update({"azure_region_include_pick": ["UK South"], "azure_resource_group_exclude_pick": [],
                         "azure_resource_group_include_pick": ["Production/rg-web"]})
            self.assertEqual(self.client.post(self.url, data).status_code, 302)
        self.source.refresh_from_db()
        params = self.source.parameters
        self.assertEqual(params["region_include"], [r"^UK\ South$", "west"])
        self.assertEqual(params["resource_group_include"], [r"^Production/rg\-web$"])
        self.assertEqual(params["resource_group_exclude"], ["^mc_"])
        self.assertContains(self.client.get(self.source.get_absolute_url()), "Production/rg-web")
        self.set(region_include=params["region_include"][:1])
        self.assertEqual(len(self.observed(self.collect(process=False), "virtual_machine")), 1)

    def test_credential_form_uses_azures_names(self):
        import json

        add = reverse("plugins:netbox_drift:credential_add")
        form = self.client.get(add).context["form"]
        for name, own, usual in (("username", "Application (client) ID", "Username"),
                                 ("password", "Client secret value", "Password"),
                                 ("variable_username", "Application (client) ID variable", "Username variable"),
                                 ("variable_password", "Client secret value variable", "Password variable")):
            rule = json.loads(form.fields[name].widget.attrs["data-label-when"])
            self.assertEqual((rule["control"], rule["labels"], rule["other"]), ("type", {"azure_sp": own}, usual))
        page = self.client.get(self.credential.get_absolute_url())
        self.assertContains(page, "Application (client) ID")
        self.assertContains(page, "(Client secret value)")
        self.assertNotContains(page, ">Username<")

    def test_credential_form_catches_the_wrong_id(self):
        add = reverse("plugins:netbox_drift:credential_add")
        base = {"name": "az-new", "type": "azure_sp", "backend": "local", "username": PROD, "password": SECRET}
        for wrong, field in (({"username": "NetBox Drift Reader"}, "username"), ({"password": TEST}, "password")):
            response = self.client.post(add, {**base, **wrong})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(list(response.context["form"].errors), [field])
        self.assertEqual(self.client.post(add, base).status_code, 302)
        # Other types take any username and password.
        self.assertEqual(self.client.post(add, {**base, "name": "vc-new", "type": "vcenter", "username": "reader",
                                                "password": TEST}).status_code, 302)

    def test_opening_a_link_never_reads_azure(self):
        add = reverse("plugins:netbox_drift:datasource_add")
        for query in ({"type": "azure"}, {"type": "azure", "credential": self.credential.pk,
                                          "azure_tenant_id": "other.example.com"}):
            with self.with_lists() as listed:
                self.assertContains(self.client.get(add, query), "only read when you ask")
            listed.assert_not_called()

    def test_checks_what_was_entered(self):
        wrong = Credential(name="vc", type="vcenter", username="x")
        store_secrets(wrong, {"password": "p"})
        wrong.save()
        base = {"name": "az2", "type": "azure", "enabled": "on", "schedule_type": "manual", "priority": 100,
                "timeout": 30, "concurrency": 1, "azure_collect_vms": "on"}
        for extra, field in (({"credential": self.credential.pk}, "azure_tenant_id"),
                             ({"credential": wrong.pk, "azure_tenant_id": TENANT}, "credential"),
                             ({"azure_collect_vms": ""}, "azure_collect_vms")):
            with self.with_lists():
                response = self.client.post(reverse("plugins:netbox_drift:datasource_add"), {**base, **extra})
            self.assertEqual(response.status_code, 200, field)
            self.assertIn(field, response.context["form"].errors)

    def test_lists_are_read_and_cached(self):
        self.azure.lists["/subscriptions"].insert(0, {"subscriptionId": TEST, "displayName": "Testing"})
        self.azure.subscription(TEST)
        for resource in ("resourcegroups", "locations"):  # one that can't be read doesn't stop the others
            self.azure.lists[f"/subscriptions/{TEST}/{resource}"] = error(403, "AuthorizationFailed")
        sign_in, session, sleep = self.mocked()
        with sign_in, session, sleep:
            first = list_inventory(self.credential, TENANT)
            calls = len(self.azure.calls)
            self.assertEqual(list_inventory(self.credential, TENANT), first)
        self.assertEqual(first, {"subscriptions": [(PROD, "Production"), (TEST, "Testing")],
                                 "regions": ["UK South", "UK West"],
                                 "groups": ["Production/rg-net", "Production/rg-web"]})
        self.assertEqual(len(self.azure.calls), calls)

    def test_relation_rules_tab(self):
        page = self.client.get(self.source.get_absolute_url())
        self.assertContains(page, "relation-rules")
        self.assertEqual(self.client.get(self.source.get_absolute_url() + "relation-rules/").status_code, 200)
