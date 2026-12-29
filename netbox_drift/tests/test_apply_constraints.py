"""Object permission constraints hold for every object a fix writes, checked on the result as NetBox's views do."""
from dcim.models import Interface, MACAddress
from ipam.models import IPAddress
from utilities.testing import TestCase

from ..remediation.apply import ApplyError, apply_proposal
from .test_remediation import grant
from .utils import Fixtures, drift_settings


@drift_settings()
class ApplyConstraintTests(TestCase):
    user_permissions = ()

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def refused(self, proposal, inputs=None):
        with self.assertRaisesMessage(ApplyError, "Object permission constraints"):
            apply_proposal(proposal, type(self.user).objects.get(pk=self.user.pk), inputs)

    def identify(self, **extra):
        return {"action": "identify_port", "device": self.fx.sw1.pk, "alias": "vmnic3", "mac": "02:00:00:00:00:03",
                "required_inputs": [{"name": "port", "label": "Port", "model": "dcim.interface", "required": False,
                                     "create_option": "Create new interface"},
                                    {"name": "new_port", "label": "New port", "required": False}], **extra}

    def test_constraints_on_a_new_port(self):
        grant(self.user, ["view", "change"], Interface)
        grant(self.user, ["add"], Interface, constraints={"name__startswith": "ethernet"})
        grant(self.user, ["view", "add"], MACAddress)
        self.refused(self.identify(), {"port": "new", "new_port": "NIC 3"})
        result = apply_proposal(self.identify(), type(self.user).objects.get(pk=self.user.pk),
                                {"port": "new", "new_port": "ethernet1/1/8"})
        self.assertIn("created", result["object"])

    def test_constraints_on_mac_addresses(self):
        grant(self.user, ["view", "add", "change", "delete"], Interface)
        grant(self.user, ["view", "add", "change"], MACAddress, constraints={"mac_address": "02:00:00:00:00:99"})
        self.refused(self.identify(port=self.fx.iface(self.fx.sw1, "ethernet1/1/2").pk))
        create = {"action": "create", "model": "dcim.interface",
                  "fields": {"device": self.fx.sw1.pk, "name": "ethernet1/1/7", "type": "1000base-t"}}
        self.refused({**create, "post": {"create_mac": "02:00:00:00:00:07"}})

    def test_constraints_on_ip_addresses(self):
        grant(self.user, ["view", "add", "change", "delete"], Interface)
        grant(self.user, ["view", "add", "change"], IPAddress, constraints={"assigned_object_id__isnull": True})
        create = {"action": "create", "model": "dcim.interface",
                  "fields": {"device": self.fx.sw1.pk, "name": "ethernet1/1/7", "type": "1000base-t"}}
        self.refused({**create, "post": {"create_ip": {"address": "10.10.0.77/24"}}})
        IPAddress.objects.create(address="10.10.0.78/24")  # an unassigned one is reused: a change
        create["fields"]["name"] = "ethernet1/1/6"
        self.refused({**create, "post": {"create_ip": {"address": "10.10.0.78/24"}}})

    def test_constraints_on_a_new_vm_and_its_children(self):
        from virtualization.models import Cluster, ClusterType, VirtualMachine, VMInterface

        cluster = Cluster.objects.create(name="Test Cluster",
                                         type=ClusterType.objects.create(name="Test", slug="test"))
        grant(self.user, ["view", "add", "change"], VMInterface)
        grant(self.user, ["view", "add"], VirtualMachine)
        grant(self.user, ["change"], VirtualMachine, constraints={"primary_ip4__isnull": True})
        grant(self.user, ["view", "add"], IPAddress, constraints={"address__net_host": "10.10.0.80"})

        def vm(address):
            return {"action": "create", "model": "virtualization.virtualmachine",
                    "fields": {"name": f"VM-{address[-5:-3]}", "cluster": cluster.pk, "status": "active"},
                    "post": {"primary_ip": address, "children": [
                        {"model": "virtualization.vminterface", "fields": {"name": "eth0"},
                         "children": [{"fields": {"address": address, "status": "active"}}]}]}}

        self.refused(vm("10.10.0.81/24"))  # the address
        self.refused(vm("10.10.0.80/24"))  # the VM, once it has a primary IP
