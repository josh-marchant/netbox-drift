"""One IP addresses source: DNS records and the network sweep ticked on the same source, sharing its scope and DNS."""
import importlib
from collections import Counter
from unittest import mock

from django.apps import apps
from django.urls import reverse

from ipam.models import IPAddress, Prefix
from utilities.testing import TestCase

from ..choices import DeviationStatusChoices as S
from ..collectors.addresses import IpAddressCollector
from ..models import DataSource, Deviation
from .test_dns import FakeResolver
from .test_scan import network
from .utils import drift_settings, ingest_and_process


def active(slug):
    return Deviation.objects.filter(status__in=S.ACTIVE, check_definition__slug=slug)


class CountingResolver(FakeResolver):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.calls = Counter()

    def ptr(self, ip):
        self.calls[f"ptr {ip}"] += 1
        return super().ptr(ip)

    def transfer(self, zone):
        self.calls[f"axfr {zone}"] += 1
        return super().transfer(zone)


@drift_settings()
class IpAddressSourceTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.prefix = Prefix.objects.create(prefix="10.93.0.0/29", status="active")
        cls.named = IPAddress.objects.create(address="10.93.0.1/29", status="active", dns_name="a.corp.example")
        cls.unnamed = IPAddress.objects.create(address="10.93.0.2/29", status="active")

    def setUp(self):
        super().setUp()
        self.source = DataSource.objects.create(
            name="addresses", type="addresses", authoritative=True,
            parameters={"check_dns": True, "sweep": True, "prefixes": [self.prefix.pk], "tcp_ports": [443],
                        "servers": ["192.0.2.53"], "zones": ["corp.example"]})

    def server(self):
        return CountingResolver(ptr={"10.93.0.1": ["a.corp.example"], "10.93.0.2": ["b.corp.example"],
                                     "10.93.0.5": ["c.corp.example"]},
                                a={"a.corp.example": ["10.93.0.1"], "b.corp.example": ["10.93.0.2"],
                                   "c.corp.example": ["10.93.0.5"]},
                                transferable={"corp.example"})

    def run_source(self, server, **net):
        with network(dns=server, **net):
            collector = IpAddressCollector(self.source)
            envelope = collector.run()
        return collector, envelope

    def test_both(self):
        server = self.server()
        _, envelope = self.run_source(server, pings={"10.93.0.1", "10.93.0.5"})
        found = {(o["type"], o["key"]["address"]) for o in envelope["observations"]}
        self.assertEqual(found, {("dns_record", "10.93.0.1"), ("dns_record", "10.93.0.2"),
                                 ("scan_host", "10.93.0.1"), ("scan_host", "10.93.0.5")})
        hosts = {o["key"]["address"]: o["data"] for o in envelope["observations"] if o["type"] == "scan_host"}
        self.assertEqual(hosts["10.93.0.5"]["ptr"], ["c.corp.example"])  # named from the same source's servers
        # One zone transfer per run, and the DNS check's lookups are reused for the hosts the sweep found.
        self.assertEqual(server.calls["axfr corp.example"], 1)
        self.assertEqual(server.calls["ptr 10.93.0.1"], 1)
        self.assertEqual(envelope["scope"]["object_types"], ["dns_record", "scan_host"])
        ingest_and_process(self.source, envelope)
        self.assertEqual([d.name for d in active("scan-undocumented")], ["10.93.0.5/29"])
        self.assertEqual([d.netbox_object for d in active("ip-dns-missing")], [self.unnamed])

    def test_dns_only_never_sweeps(self):
        self.source.parameters["sweep"] = False

        async def no_sweep(*args):
            raise AssertionError("swept although the sweep isn't ticked")

        with mock.patch.object(IpAddressCollector, "_ping_all", no_sweep), \
                mock.patch.object(IpAddressCollector, "_open_ports", no_sweep), \
                mock.patch("netbox_drift.collectors.dns_lookup.Resolver.for_source", return_value=self.server()):
            envelope = IpAddressCollector(self.source).run()
        self.assertEqual({o["type"] for o in envelope["observations"]}, {"dns_record"})
        self.assertEqual(envelope["scope"]["object_types"], ["dns_record"])
        self.assertNotIn("methods", envelope["scope"])

    def test_unticking_dns_leaves_its_deviations(self):
        self.source.parameters["sweep"] = False
        _, envelope = self.run_source(self.server())
        ingest_and_process(self.source, envelope)
        self.assertTrue(active("ip-dns-missing").exists())
        self.source.parameters.update(check_dns=False, sweep=True)
        _, envelope = self.run_source(self.server(), pings={"10.93.0.1", "10.93.0.2"})
        ingest_and_process(self.source, envelope)
        self.assertTrue(active("ip-dns-missing").exists())  # not resolved: DNS wasn't checked this time

    def test_nothing_ticked(self):
        self.source.parameters.update(check_dns=False, sweep=False)
        ok, message = IpAddressCollector(self.source).test_connection()
        self.assertFalse(ok)
        self.assertIn("Nothing to do", message)


@drift_settings()
class IpAddressFormTests(TestCase):
    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()

    def test_what_to_check(self):
        prefix = Prefix.objects.create(prefix="10.94.0.0/24")
        add = reverse("plugins:netbox_drift:datasource_add")
        form = self.client.get(add).context["form"]
        self.assertNotIn("scan_dns_source", form.fields)
        self.assertEqual((form["addresses_check_dns"].value(), form["addresses_sweep"].value()), (True, False))
        base = {"name": "ip", "type": "addresses", "priority": 100, "schedule_type": "manual", "concurrency": 20,
                "timeout": 60, "prefix_pick": [prefix.pk]}
        response = self.client.post(add, base)
        self.assertIn("addresses_check_dns", response.context["form"].errors)
        # The sweep's settings only matter when sweeping: ping off and no ports is fine for DNS alone.
        response = self.client.post(add, {**base, "addresses_check_dns": "on", "scan_tcp_ports": "",
                                          "dns_servers": "10.0.0.53", "dns_lookup_concurrency": 5})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        source = DataSource.objects.get(name="ip")
        self.assertEqual((source.parameters["check_dns"], source.parameters["sweep"]), (True, False))
        self.assertEqual(source.parameters["servers"], ["10.0.0.53"])
        self.assertEqual(source.parameters["lookup_concurrency"], 5)
        form = self.client.get(reverse("plugins:netbox_drift:datasource_edit", args=[source.pk])).context["form"]
        self.assertEqual((form["addresses_check_dns"].value(), form["addresses_sweep"].value()), (True, False))
        self.assertEqual(form.fields["scan_icmp"].widget.attrs["data-show-when"], "addresses_sweep=on")
        self.assertEqual(form.fields["dns_ip_statuses"].widget.attrs["data-show-when"], "addresses_check_dns=on")


    def test_report_ips_that_stop_answering(self):
        from ..models import CheckDefinition

        prefix = Prefix.objects.create(prefix="10.95.0.0/29")
        IPAddress.objects.create(address="10.95.0.1/29", status="active")
        IPAddress.objects.create(address="10.95.0.2/29", status="reserved")  # only active addresses count
        add = reverse("plugins:netbox_drift:datasource_add")
        form = self.client.get(add).context["form"]
        # Asked under Network sweep, not as the devices-and-VMs "Report what's missing".
        self.assertNotIn("addresses", form.fields["authoritative"].widget.attrs["data-show-when"].split("=")[1]
                         .split("|"))
        self.assertEqual(form.fields["scan_report_missing"].widget.attrs["data-show-when"], "addresses_sweep=on")
        self.assertEqual(form.fields["scan_missed_scans"].widget.attrs["data-show-when"], "scan_report_missing=on")
        base = {"name": "ip", "type": "addresses", "priority": 100, "schedule_type": "manual", "concurrency": 20,
                "timeout": 60, "prefix_pick": [prefix.pk], "addresses_sweep": "on", "scan_icmp": "on",
                "scan_report_missing": "on", "scan_missed_scans": 2}
        response = self.client.post(add, base)
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        source = DataSource.objects.get(name="ip")
        self.assertTrue(source.authoritative)
        edit = reverse("plugins:netbox_drift:datasource_edit", args=[source.pk])
        form = self.client.get(edit).context["form"]
        self.assertTrue(form["scan_report_missing"].value())
        help_text = form.fields["scan_report_missing"].help_text
        self.assertIn("1 active address</a> in what's swept, once one misses 2 sweeps in a row.", help_text)
        self.assertIn("check is off", help_text)
        CheckDefinition.objects.filter(slug="scan-not-responding").update(enabled=True)
        page = self.client.get(source.get_absolute_url())
        self.assertContains(page, "Report IPs that stop answering")
        self.assertNotContains(page, "check is off")
        # Without a sweep nothing can be reported missing, whatever the box said.
        response = self.client.post(edit, {**base, "addresses_sweep": "", "addresses_check_dns": "on"})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        source.refresh_from_db()
        self.assertFalse(source.authoritative)
        self.assertContains(self.client.get(source.get_absolute_url()), "this source doesn't sweep")


class MergeMigrationTests(TestCase):
    def test_dns_and_scan_sources_become_ip_address_sources(self):
        merge = importlib.import_module("netbox_drift.migrations.0017_ip_address_sources").merge
        dns = DataSource.objects.create(name="dns", type="addresses", parameters={
            "servers": ["10.0.0.53"], "zones": ["corp.example"], "use_axfr": False, "concurrency": 5,
            "ip_statuses": ["active"]})
        linked = DataSource.objects.create(name="scan", type="addresses", parameters={
            "tcp_ports": [22], "concurrency": 80, "dns_source": dns.pk})
        alone = DataSource.objects.create(name="scan2", type="addresses", parameters={"icmp": False})
        # Created through the current model, whose type choices no longer include the old types.
        DataSource.objects.filter(pk=dns.pk).update(type="dns")
        DataSource.objects.filter(pk__in=[linked.pk, alone.pk]).update(type="scan")
        merge(apps, None)
        dns.refresh_from_db()
        linked.refresh_from_db()
        alone.refresh_from_db()
        self.assertEqual({dns.type, linked.type, alone.type}, {"addresses"})
        self.assertEqual(dns.parameters, {"servers": ["10.0.0.53"], "zones": ["corp.example"], "use_axfr": False,
                                          "lookup_concurrency": 5, "ip_statuses": ["active"], "check_dns": True,
                                          "sweep": False})
        self.assertEqual(linked.parameters, {"tcp_ports": [22], "sweep_concurrency": 80, "check_dns": False,
                                             "sweep": True, "servers": ["10.0.0.53"], "zones": ["corp.example"],
                                             "use_axfr": False})
        self.assertEqual(alone.parameters, {"icmp": False, "check_dns": False, "sweep": True})


@drift_settings()
class DnsDomainTests(TestCase):
    """Short names in DNS (a PTR record holding just 'hostb') are proposed with the domain NetBox documents."""

    @classmethod
    def setUpTestData(cls):
        from dcim.models import Site
        from ipam.models import IPRange
        from netaddr import IPNetwork

        cls.site = Site.objects.create(name="DR site", slug="dr-site")
        cls.main = Prefix.objects.create(prefix="10.96.0.0/24", status="active")
        cls.dr = Prefix.objects.create(prefix="10.97.0.0/24", status="active", scope=cls.site)
        cls.lab = IPRange.objects.create(start_address=IPNetwork("10.96.0.200/24"),
                                         end_address=IPNetwork("10.96.0.210/24"))
        cls.renamed = IPAddress.objects.create(address="10.96.0.10/24", status="active",
                                               dns_name="hosta.example.com")
        cls.same = IPAddress.objects.create(address="10.96.0.11/24", status="active", dns_name="host.example.com")
        cls.unnamed = IPAddress.objects.create(address="10.96.0.12/24", status="active")
        cls.dr_ip = IPAddress.objects.create(address="10.97.0.5/24", status="active", dns_name="old.example.local")

    def setUp(self):
        super().setUp()
        self.source = DataSource.objects.create(
            name="dns", type="addresses", parameters={
                "check_dns": True, "sweep": False, "prefixes": [self.main.pk, self.dr.pk],
                "servers": ["192.0.2.53"], "default_domain": "example.com"})

    def rule(self, domain, weight=100, **picks):
        from ..models import DnsDomainRule

        rule = DnsDomainRule.objects.create(data_source=self.source, domain=domain, weight=weight)
        for name, objects in picks.items():
            getattr(rule, name).set(objects)
        return rule

    def test_domain_rules(self):
        from ..engine.dns_domains import DomainRules

        self.rule("example.local", sites=[self.site])
        self.rule("lab.example.com", weight=10, ip_ranges=[self.lab])
        self.rule("never.example", weight=200, prefixes=[self.main])  # the default wins nothing; weight 200 > lab
        rules = DomainRules(self.source)
        self.assertEqual(rules.qualify("app01", "10.97.0.9"), "app01.example.local")  # a prefix at the site
        self.assertEqual(rules.qualify("app01", "10.96.0.200"), "app01.lab.example.com")  # range, both ends
        self.assertEqual(rules.qualify("app01", "10.96.0.210"), "app01.lab.example.com")
        self.assertEqual(rules.qualify("app01", "10.96.0.211"), "app01.never.example")
        self.assertEqual(rules.qualify("app01", "10.99.0.1"), "app01.example.com")  # no rule: the default
        self.assertEqual(rules.qualify("app01.other.example", "10.99.0.1"), "app01.other.example")  # has a domain
        self.source.parameters["domain_skip"] = "^printer-"
        self.assertEqual(DomainRules(self.source).qualify("PRINTER-2", "10.99.0.1"), "PRINTER-2")
        self.source.parameters["default_domain"] = ""
        self.assertEqual(DomainRules(self.source).qualify("app01", "10.99.0.1"), "app01")

    def test_short_ptr_names_are_proposed_with_the_domain(self):
        self.rule("example.local", sites=[self.site])
        server = FakeResolver(ptr={"10.96.0.10": ["hostb"], "10.96.0.11": ["host"], "10.96.0.12": ["new01"],
                                   "10.97.0.5": ["drhost"]},
                              a={"hostb": ["10.96.0.10"], "host": ["10.96.0.11"], "new01": ["10.96.0.12"],
                                 "drhost": ["10.97.0.5"]})
        with mock.patch("netbox_drift.collectors.dns_lookup.Resolver.for_source", return_value=server):
            envelope = IpAddressCollector(self.source).run()
        ingest_and_process(self.source, envelope)
        mismatches = {d.netbox_object: d for d in active("ip-dns-mismatch")}
        # 'host' is host.example.com already: no deviation.
        self.assertEqual(set(mismatches), {self.renamed, self.dr_ip})
        deviation = mismatches[self.renamed]
        self.assertEqual(deviation.proposed_change["fields"], {"dns_name": "hostb.example.com"})
        self.assertIn("PTR records: hostb", deviation.message)  # what DNS holds
        self.assertIn("Proposed as: hostb.example.com", deviation.message)
        self.assertEqual(mismatches[self.dr_ip].proposed_change["fields"], {"dns_name": "drhost.example.local"})
        missing = active("ip-dns-missing").get()
        self.assertEqual(missing.proposed_change["fields"], {"dns_name": "new01.example.com"})

    def test_sweep_fix_uses_the_domain(self):
        self.source.parameters.update(check_dns=False, sweep=True, tcp_ports=[443])
        server = FakeResolver(ptr={"10.96.0.77": ["app77"]}, a={"app77": ["10.96.0.77"]})
        with network(dns=server, pings={"10.96.0.77"}):
            envelope = IpAddressCollector(self.source).run()
        ingest_and_process(self.source, envelope)
        deviation = active("scan-undocumented").get()
        inputs = {i["name"]: i for i in deviation.proposed_change["required_inputs"]}
        self.assertEqual(inputs["dns_name"]["default"], "app77.example.com")


@drift_settings()
class DnsDomainFormTests(TestCase):
    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()

    def test_source_and_rule_forms(self):
        from dcim.models import Site
        from ..models import DnsDomainRule

        prefix = Prefix.objects.create(prefix="10.98.0.0/24")
        add = reverse("plugins:netbox_drift:datasource_add")
        base = {"name": "ip", "type": "addresses", "priority": 100, "schedule_type": "manual", "concurrency": 20,
                "timeout": 60, "prefix_pick": [prefix.pk], "addresses_check_dns": "on"}
        bad = self.client.post(add, {**base, "dns_default_domain": "not a domain", "dns_domain_skip": "("})
        self.assertIn("dns_default_domain", bad.context["form"].errors)
        self.assertIn("dns_domain_skip", bad.context["form"].errors)
        response = self.client.post(add, {**base, "dns_default_domain": "Example.com.",
                                          "dns_domain_skip": "^printer-"})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        source = DataSource.objects.get(name="ip")
        self.assertEqual(source.parameters["default_domain"], "example.com")
        self.assertEqual(source.parameters["domain_skip"], "^printer-")
        form = self.client.get(reverse("plugins:netbox_drift:datasource_edit", args=[source.pk])).context["form"]
        self.assertIn("0 DNS domain rules", form.fields["dns_default_domain"].help_text)

        rule_add = reverse("plugins:netbox_drift:dnsdomainrule_add")
        nothing = self.client.post(rule_add, {"data_source": source.pk, "domain": "example.local", "weight": 100})
        self.assertIn("prefixes", nothing.context["form"].errors)
        site = Site.objects.create(name="Rule site", slug="rule-site")
        response = self.client.post(rule_add, {"data_source": source.pk, "domain": "Example.local",
                                               "sites": [site.pk], "weight": 100})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        rule = DnsDomainRule.objects.get()
        self.assertEqual((rule.domain, list(rule.sites.all())), ("example.local", [site]))
        tab = reverse("plugins:netbox_drift:datasource_dnsdomainrules", args=[source.pk])
        self.assertContains(self.client.get(tab), "example.local")
        self.assertContains(self.client.get(source.get_absolute_url()), 'href="' + tab + '"')
        vcenter = DataSource.objects.create(name="vc", type="vcenter", parameters={"host": "vc.example"})
        with self.assertRaises(Exception):
            DnsDomainRule(data_source=vcenter, domain="example.com").full_clean()
