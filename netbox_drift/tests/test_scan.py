"""Network scan data sources: the sweep (ping and TCP mocked), its checks, the editable create fix and the form."""
from contextlib import contextmanager
from unittest import mock

from django.contrib.auth import get_user_model
from django.urls import reverse

from extras.models import Tag
from ipam.models import IPAddress, Prefix
from utilities.testing import TestCase

from ..choices import DeviationStatusChoices as S
from ..collectors.dns_lookup import Resolver
from ..collectors.addresses import PING_UNAVAILABLE, IpAddressCollector
from ..models import CheckDefinition, DataSource, Deviation
from ..remediation.apply import apply_proposal
from .test_dns import FakeResolver
from .utils import drift_settings, ingest_and_process


def active(slug):
    return Deviation.objects.filter(status__in=S.ACTIVE, check_definition__slug=slug)


@contextmanager
def network(pings=(), ports=None, ping_permitted=True, dns=None):
    """A fake network: these hosts answer ping, these ports are open (host -> [ports])."""
    ports = ports or {}

    async def ping_all(self, addresses):
        return {a: {"via": "icmp", "rtt_ms": 1.5, "open_ports": []} for a in addresses if a in pings}

    async def open_ports(self, host, wanted):
        found = [p for p in wanted if p in ports.get(host, [])]
        return found, (2.0 if found else None)

    with mock.patch.object(IpAddressCollector, "_icmp_permitted", staticmethod(lambda: ping_permitted)), \
            mock.patch.object(IpAddressCollector, "_ping_all", ping_all), \
            mock.patch.object(IpAddressCollector, "_open_ports", open_ports), \
            mock.patch.object(Resolver, "for_source", return_value=dns or FakeResolver()):
        yield


@drift_settings()
class ScanTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.prefix = Prefix.objects.create(prefix="10.90.0.0/29", status="active")
        cls.known = IPAddress.objects.create(address="10.90.0.1/29", status="active")
        cls.quiet = IPAddress.objects.create(address="10.90.0.3/29", status="active")
        cls.dhcp = IPAddress.objects.create(address="10.90.0.4/29", status="dhcp")

    def setUp(self):
        super().setUp()
        self.source = DataSource.objects.create(
            name="scan", type="addresses", authoritative=True,
            parameters={"check_dns": False, "sweep": True, "prefixes": [self.prefix.pk], "tcp_ports": [22, 443],
                        "servers": ["192.0.2.53"], "zones": ["corp.example"]})
        CheckDefinition.objects.filter(slug="scan-not-responding").update(enabled=True)

    def dns_server(self):
        return FakeResolver(ptr={"10.90.0.5": ["app07.corp.example"]},
                            a={"app07.corp.example": ["10.90.0.5"], "alias.corp.example": ["10.90.0.5"]},
                            transferable={"corp.example"})

    def scan(self, **net):
        net.setdefault("dns", self.dns_server())
        with network(**net):
            collector = IpAddressCollector(self.source)
            envelope = collector.run()
        return collector, envelope

    def test_sweep(self):
        collector, envelope = self.scan(pings={"10.90.0.1"}, ports={"10.90.0.5": [443], "10.90.0.1": [22]})
        hosts = {o["key"]["address"]: o["data"] for o in envelope["observations"]}
        self.assertEqual(set(hosts), {"10.90.0.1", "10.90.0.5"})
        self.assertEqual(hosts["10.90.0.1"]["via"], "icmp")
        self.assertEqual(hosts["10.90.0.1"]["open_ports"], [22])
        self.assertEqual(hosts["10.90.0.5"]["via"], "tcp:443")
        self.assertEqual(hosts["10.90.0.5"]["ptr"], ["app07.corp.example"])
        scope = envelope["scope"]
        self.assertEqual(scope["prefixes"], ["10.90.0.0/29"])
        self.assertEqual(scope["methods"], ["icmp", "tcp:22", "tcp:443"])
        self.assertNotIn("ping_unavailable", scope)
        self.assertEqual(collector.warnings, [])
        # The collect job's time limit grows with the addresses to sweep.
        # One zone transfer (120 s) + 300 s, then one round of 6 addresses (1 s × 8) + 300 s.
        self.assertEqual(IpAddressCollector.time_limit(self.source), 728)
        self.source.parameters = {**self.source.parameters, "sweep_concurrency": 1, "probe_timeout": 10}
        self.assertEqual(IpAddressCollector.time_limit(self.source), 420 + 6 * 10 * 8 + 300)

    def test_without_ping_permission(self):
        collector, envelope = self.scan(ports={"10.90.0.5": [443]}, ping_permitted=False)
        self.assertEqual([w["message"] for w in collector.warnings], [PING_UNAVAILABLE])
        self.assertTrue(envelope["scope"]["ping_unavailable"])
        ingest_and_process(self.source, envelope)
        self.assertFalse(active("scan-not-responding").exists())  # can't judge without ping

    def test_undocumented_host_and_editable_fix(self):
        _, envelope = self.scan(pings={"10.90.0.1"}, ports={"10.90.0.5": [22, 443]})
        ingest_and_process(self.source, envelope)
        deviation = active("scan-undocumented").get()
        self.assertEqual(deviation.name, "10.90.0.5/29")
        self.assertIn("Not in NetBox: IP 10.90.0.5", deviation.message)
        self.assertIn("PTR records: app07.corp.example", deviation.message)
        self.assertIn("Other names pointing here: alias.corp.example", deviation.message)
        inputs = {i["name"]: i for i in deviation.proposed_change["required_inputs"]}
        self.assertEqual(inputs["address"]["default"], "10.90.0.5/29")
        self.assertEqual(inputs["status"]["default"], "active")
        self.assertEqual(inputs["dns_name"]["default"], "app07.corp.example")
        self.assertRegex(inputs["description"]["default"], r"^Seen by network scan \d{4}-\d\d-\d\d \(ports 22, 443\)$")
        self.assertEqual(inputs["tag"]["model"], "extras.tag")

        user = get_user_model().objects.create_superuser("scan-admin", "a@example.invalid", "x")
        tag = Tag.objects.create(name="Discovered", slug="discovered")
        apply_proposal(deviation.proposed_change, user, {
            "address": "10.90.0.5/29", "status": "reserved", "dns_name": "app07.corp.example",
            "description": "Build server", "tag": str(tag.pk)})
        created = IPAddress.objects.get(address="10.90.0.5/29")
        self.assertEqual((created.status, created.dns_name, created.description),
                         ("reserved", "app07.corp.example", "Build server"))
        self.assertEqual(list(created.tags.all()), [tag])
        # Cleared inputs stay empty instead of falling back to the suggestion.
        created.delete()
        apply_proposal(deviation.proposed_change, user, {"address": "10.90.0.5/29", "status": "active",
                                                         "dns_name": "", "description": ""})
        created = IPAddress.objects.get(address="10.90.0.5/29")
        self.assertEqual((created.dns_name, created.description), ("", ""))

    def test_discovered_page_offers_the_address_or_the_device(self):
        user = get_user_model().objects.create_superuser("scan-admin", "a@example.invalid", "x")
        self.client.force_login(user)
        _, envelope = self.scan(pings={"10.90.0.1"}, ports={"10.90.0.5": [443]})
        ingest_and_process(self.source, envelope)
        deviation = active("scan-undocumented").get()
        page = self.client.get(reverse("plugins:netbox_drift:discovered"))
        self.assertEqual(page.context["tab"].key, "hosts")
        self.assertContains(page, "Add selected IP addresses")
        self.assertContains(page, reverse("plugins:netbox_drift:deviation_quick_apply", args=[deviation.pk]))
        self.assertContains(page, "?address=10.90.0.5&amp;name=app07")

    def test_fix_assigns_to_an_interface(self):
        from dcim.models import Device, DeviceRole, DeviceType, Interface, Manufacturer, Site
        from virtualization.models import VirtualMachine, VMInterface

        from ..remediation.apply import ApplyError

        _, envelope = self.scan(pings={"10.90.0.1"}, ports={"10.90.0.5": [22]})
        ingest_and_process(self.source, envelope)
        deviation = active("scan-undocumented").get()
        proposal = deviation.proposed_change
        inputs = {i["name"]: i for i in proposal["required_inputs"]}
        self.assertEqual((inputs["assign_to"]["suggested"], inputs["assign_to"]["choices"]), ("none", ["none", "device", "vm"]))
        self.assertEqual(inputs["assign_interface"]["query_inputs"], {"device_id": "assign_device"})
        self.assertEqual(inputs["assign_vm"]["shown_when"], {"input": "assign_to", "values": ["vm"]})
        self.assertFalse(inputs["assign_device"]["required"])
        self.assertTrue(inputs["make_primary"]["checkbox"])

        site = Site.objects.create(name="Scan site", slug="scan-site")
        maker = Manufacturer.objects.create(name="Scan maker", slug="scan-maker")
        dtype = DeviceType.objects.create(manufacturer=maker, model="Box", slug="scan-box")
        role = DeviceRole.objects.create(name="Scan role", slug="scan-role")
        device = Device.objects.create(name="build01", site=site, device_type=dtype, role=role)
        other = Device.objects.create(name="build02", site=site, device_type=dtype, role=role)
        eth0 = Interface.objects.create(device=device, name="eth0", type="1000base-t")
        other_eth0 = Interface.objects.create(device=other, name="eth0", type="1000base-t")
        vm = VirtualMachine.objects.create(name="vm01", site=site)
        vm_eth0 = VMInterface.objects.create(virtual_machine=vm, name="eth0")
        user = get_user_model().objects.create_superuser("scan-admin", "a@example.invalid", "x")
        base = {"address": "10.90.0.5/29", "status": "active"}

        for bad, error in (({"assign_to": "device", "assign_device": str(device.pk)}, "Choose the interface on build01"),
                           ({"assign_to": "device"}, "Choose the device and its interface"),
                           ({"assign_to": "vm"}, "Choose the VM and its interface"),
                           ({"assign_to": "device", "assign_device": str(device.pk),
                             "assign_interface": str(other_eth0.pk)}, "isn't on"),
                           ({"assign_interface": str(eth0.pk), "assign_vminterface": str(vm_eth0.pk)}, "not both"),
                           ({"make_primary": "yes"}, "Choose an interface")):
            with self.assertRaisesMessage(ApplyError, error):
                apply_proposal(proposal, user, {**base, **bad})
            self.assertFalse(IPAddress.objects.filter(address="10.90.0.5/29").exists())

        # "Nothing" ignores any picker values left over.
        apply_proposal(proposal, user, {**base, "assign_to": "none", "assign_interface": str(eth0.pk)})
        self.assertIsNone(IPAddress.objects.get(address="10.90.0.5/29").assigned_object)
        IPAddress.objects.filter(address="10.90.0.5/29").delete()

        result = apply_proposal(proposal, user, {**base, "assign_to": "device", "assign_device": str(device.pk),
                                                 "assign_interface": str(eth0.pk), "make_primary": "yes",
                                                 "assign_vminterface": str(vm_eth0.pk)})
        created = IPAddress.objects.get(address="10.90.0.5/29")
        self.assertEqual(created.assigned_object, eth0)
        device.refresh_from_db()
        self.assertEqual(device.primary_ip4, created)
        self.assertEqual(result["after"]["primary IP of"], "build01")

        device.primary_ip4 = None
        device.save()
        created.delete()
        apply_proposal(proposal, user, {**base, "assign_to": "vm", "assign_vm": str(vm.pk),
                                        "assign_vminterface": str(vm_eth0.pk)})
        created = IPAddress.objects.get(address="10.90.0.5/29")
        self.assertEqual(created.assigned_object, vm_eth0)
        vm.refresh_from_db()
        self.assertIsNone(vm.primary_ip4)  # not ticked

    def test_fix_form_interface_pickers(self):
        from django.test import override_settings

        _, envelope = self.scan(pings={"10.90.0.1"}, ports={"10.90.0.5": [22]})
        ingest_and_process(self.source, envelope)
        deviation = active("scan-undocumented").get()
        user = get_user_model().objects.create_superuser("scan-admin", "a@example.invalid", "x")
        self.client.force_login(user)
        url = reverse("plugins:netbox_drift:deviation_quick_apply", args=[deviation.pk])
        with override_settings(EXEMPT_VIEW_PERMISSIONS=["*"]):
            html = self.client.get(url, HTTP_HX_REQUEST="true").content.decode()
            self.assertIn(f'name="{deviation.pk}__assign_interface"', html)
            self.assertIn(f'type="radio" name="{deviation.pk}__assign_to" value="none" class="form-check-input"', html)
            self.assertIn(f'data-shown-when="{deviation.pk}__assign_to=device"', html)
            # The interface picker lists the chosen device's interfaces.
            self.assertIn(f"&quot;fieldName&quot;:&quot;{deviation.pk}__assign_device&quot;,"
                          f"&quot;queryParam&quot;:&quot;device_id&quot;", html)
            box = html[html.index(f'type="checkbox" name="{deviation.pk}__make_primary"'):]
            self.assertIn('class="form-check-input', box[:300])
            self.assertIn('class="form-check-label small"', box[:500])
            # A device without an interface: refused under the interface picker, nothing written.
            from dcim.models import Device, DeviceRole, DeviceType, Manufacturer, Site

            site = Site.objects.create(name="Scan site", slug="scan-site")
            maker = Manufacturer.objects.create(name="Scan maker", slug="scan-maker")
            dtype = DeviceType.objects.create(manufacturer=maker, model="Box", slug="scan-box")
            role = DeviceRole.objects.create(name="Scan role", slug="scan-role")
            device = Device.objects.create(name="build01", site=site, device_type=dtype, role=role)
            response = self.client.post(url, {f"{deviation.pk}__address": "10.90.0.5/29",
                                              f"{deviation.pk}__status": "active",
                                              f"{deviation.pk}__assign_to": "device",
                                              f"{deviation.pk}__assign_device": device.pk, "target": "live"},
                                        HTTP_HX_REQUEST="true")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.context["form"].errors[f"{deviation.pk}__assign_interface"],
                             ["Choose the interface on build01 to assign the address to."])
        self.assertFalse(IPAddress.objects.filter(address="10.90.0.5/29").exists())

    def test_not_responding_after_missed_scans(self):
        self.source.parameters = {**self.source.parameters, "missed_scans": 2}
        self.source.save()
        _, envelope = self.scan(pings={"10.90.0.1"})
        ingest_and_process(self.source, envelope)
        self.assertFalse(active("scan-not-responding").exists())  # one miss isn't enough
        _, envelope = self.scan(pings={"10.90.0.1"})
        ingest_and_process(self.source, envelope)
        deviation = active("scan-not-responding").get()  # not the DHCP address, nor the one that answered
        self.assertEqual(deviation.netbox_object, self.quiet)
        self.assertEqual(deviation.proposed_change["choices"], {"status": ["deprecated", "reserved"]})
        # It answers again: resolved.
        _, envelope = self.scan(pings={"10.90.0.1", "10.90.0.3"})
        ingest_and_process(self.source, envelope)
        self.assertFalse(active("scan-not-responding").exists())

    def test_address_recorded_twice_answers_for_both(self):
        """The sweep finds addresses, not NetBox records: an address that answers isn't "not responding"."""
        from ipam.models import VRF

        self.source.parameters = {**self.source.parameters, "missed_scans": 1}
        self.source.save()
        vrf = VRF.objects.create(name="Lab")
        twice = [IPAddress.objects.create(address="10.90.0.4/29", status="active"),
                 IPAddress.objects.create(address="10.90.0.4/32", status="active"),
                 IPAddress.objects.create(address="10.90.0.4/29", status="active", vrf=vrf)]
        # The record that is matched needn't be an active one.
        IPAddress.objects.create(address="10.90.0.6/32", status="reserved")
        other = IPAddress.objects.create(address="10.90.0.6/29", status="active", vrf=vrf)

        def missing():
            return {d.netbox_object for d in active("scan-not-responding")}

        _, envelope = self.scan(pings={"10.90.0.1", "10.90.0.3", "10.90.0.4", "10.90.0.6"})
        ingest_and_process(self.source, envelope)
        self.assertEqual(missing(), set())
        # It stops answering: every active record of it is reported, and resolved when it answers again.
        _, envelope = self.scan(pings={"10.90.0.1", "10.90.0.3"})
        ingest_and_process(self.source, envelope)
        self.assertEqual(missing(), {*twice, other})
        _, envelope = self.scan(pings={"10.90.0.1", "10.90.0.3", "10.90.0.4", "10.90.0.6"})
        ingest_and_process(self.source, envelope)
        self.assertEqual(missing(), set())

    def test_by_ip_range(self):
        from .test_dns import ip_range

        big = Prefix.objects.create(prefix="10.92.0.0/16", status="active")
        ip_range("10.92.1.1", "10.92.1.4")
        known = IPAddress.objects.create(address="10.92.1.4/16", status="active")
        IPAddress.objects.create(address="10.92.1.9/16", status="active")  # outside the range: never flagged
        self.source.parameters = {"check_dns": False, "sweep": True, "scope_by": "ranges",
                                  "ranges_within": [big.pk], "missed_scans": 1, "tcp_ports": []}
        self.source.save()
        collector, envelope = self.scan(pings={"10.92.1.1"})
        self.assertEqual(envelope["scope"]["ranges"], ["10.92.1.1-10.92.1.4"])
        ingest_and_process(self.source, envelope)
        self.assertEqual([d.name for d in active("scan-undocumented")], ["10.92.1.1/16"])
        self.assertEqual([d.netbox_object for d in active("scan-not-responding")], [known])


@drift_settings()
class ScanFormTests(TestCase):
    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()

    def test_scan_source_form(self):
        prefix = Prefix.objects.create(prefix="10.91.0.0/24")
        add = reverse("plugins:netbox_drift:datasource_add")
        base = {"name": "scan", "type": "addresses", "priority": 100, "schedule_type": "manual", "concurrency": 20,
                "timeout": 60, "prefix_pick": [prefix.pk], "addresses_sweep": "on"}
        form = self.client.get(add).context["form"]
        self.assertEqual(form["scan_tcp_ports"].value(), "22\n80\n443\n445\n3389")
        nothing = self.client.post(add, {**base, "scan_tcp_ports": ""})  # ping off and no ports
        self.assertIn("scan_tcp_ports", nothing.context["form"].errors)
        response = self.client.post(add, {**base, "scan_icmp": "on", "scan_tcp_ports": "443\n22",
                                          "scan_missed_scans": 3, "scan_sweep_concurrency": 25,
                                          "scan_max_prefix_length": 24})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        source = DataSource.objects.get(name="scan")
        self.assertEqual(source.parameters["tcp_ports"], [443, 22])
        self.assertIs(source.parameters["icmp"], True)
        self.assertEqual((source.parameters["check_dns"], source.parameters["sweep"]), (False, True))
        self.assertEqual(source.parameters["sweep_concurrency"], 25)
        self.assertEqual(source.parameters["missed_scans"], 3)
        self.assertEqual(source.parameters["max_prefix_length"], 24)
        # Emptying the ports keeps the empty list (ping only), instead of going back to the defaults.
        edit = reverse("plugins:netbox_drift:datasource_edit", args=[source.pk])
        response = self.client.post(edit, {**base, "scan_icmp": "on", "scan_tcp_ports": ""})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        source.refresh_from_db()
        self.assertEqual(source.parameters["tcp_ports"], [])
        self.assertEqual(self.client.get(edit).context["form"]["scan_tcp_ports"].value(), "")
