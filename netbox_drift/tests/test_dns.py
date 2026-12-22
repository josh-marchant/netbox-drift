"""DNS data sources: prefix scope, lookups and zone transfers (a fake server), the DNS checks and the form."""
import ipaddress
from unittest import mock

from django.urls import reverse
from netaddr import IPNetwork

from dcim.models import Site
from extras.models import Tag
from ipam.models import IPAddress, IPRange, Prefix, Role
from utilities.testing import TestCase

from ..choices import DeviationStatusChoices as S
from ..collectors.addresses import IpAddressCollector
from ..collectors.dns_lookup import LookupFailed, Resolver, check_server, reverse_zone_network, same_host
from ..engine import prefix_scope
from ..models import DataSource, Deviation
from .utils import drift_settings, ingest_and_process


def active(slug):
    return Deviation.objects.filter(status__in=S.ACTIVE, check_definition__slug=slug)


class FakeResolver(Resolver):
    """A DNS server in memory: PTR and A records, zones that allow a transfer, addresses that time out."""

    def __init__(self, ptr=None, a=None, transferable=(), failing=()):
        super().__init__(servers=["192.0.2.53"], timeout=1)
        self.ptr_records = ptr or {}  # ip -> [names]
        self.a_records = a or {}  # name -> [ips]
        self.transferable = set(transferable)
        self.failing = set(failing)

    def ptr(self, ip):
        if str(ip) in self.failing:
            raise LookupFailed(f"{ip} PTR: Timeout")
        return sorted(self.ptr_records.get(str(ip), []))

    def forward(self, name):
        return sorted(self.a_records.get(name, []))

    def _query(self, name, rdtype):
        """Raw queries (Test connection): SOA for the zones it holds, PTR as above, the root zone's servers."""
        if name in self.failing:
            raise LookupFailed(f"{name} {rdtype}: 192.0.2.53 answered SERVFAIL")
        if rdtype == "SOA":
            return ["ns1. hostmaster. 1 2 3 4 5"] if name.rstrip(".") in self.transferable else []
        if rdtype == "PTR":
            import dns.reversename

            return self.ptr(dns.reversename.to_address(dns.name.from_text(name)))
        return ["a.root-servers.net."] if (name, rdtype) == (".", "NS") else []

    def transfer(self, zone):
        if zone not in self.transferable:
            raise LookupFailed(f"zone transfer of {zone} refused or failed (TransferError)")
        records = []
        if zone.endswith(".in-addr.arpa"):
            network = reverse_zone_network(zone)
            for ip, names in self.ptr_records.items():
                if ipaddress.ip_address(ip) in network:
                    reverse = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
                    records += [(reverse, "PTR", n) for n in names]
        else:
            for name, ips in self.a_records.items():
                if name.endswith(zone):
                    records += [(name, "A", ip) for ip in ips]
        return records


@drift_settings()
class PrefixScopeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.site = Site.objects.create(name="DNS site", slug="dns-site")
        cls.servers = Prefix.objects.create(prefix="10.50.1.0/28", status="active", scope=cls.site)
        cls.lab = Prefix.objects.create(prefix="10.50.2.0/28", status="reserved", scope=cls.site)
        cls.big = Prefix.objects.create(prefix="10.60.0.0/16", status="active")
        cls.pool_role = Role.objects.create(name="DHCP pool", slug="dhcp-pool")
        IPRange.objects.create(start_address=IPNetwork("10.50.1.10/28"), end_address=IPNetwork("10.50.1.14/28"),
                               role=cls.pool_role)

    def source(self, targets=None, **params):
        return DataSource(name="s", type="addresses", targets_filter=targets or {}, parameters=params)

    def test_nothing_chosen_means_nothing_in_scope(self):
        self.assertEqual(prefix_scope.build(self.source()).networks, [])

    def test_filter_picks_exclusions_and_size_cap(self):
        source = self.source({"site_id": [self.site.pk], "status": ["active"]}, prefixes=[self.big.pk],
                             exclude_range_roles=[self.pool_role.pk])
        scope = prefix_scope.build(source, sweep=True)
        self.assertEqual([str(n) for n in scope.networks], ["10.50.1.0/28"])
        self.assertEqual([str(n) for n in scope.too_large], ["10.60.0.0/16"])
        self.assertIn("larger than /22", scope.warnings[0])
        hosts = [str(ip) for ip in scope.hosts()]
        # Network and broadcast addresses and the DHCP pool are left out.
        self.assertEqual(hosts, [f"10.50.1.{i}" for i in range(1, 10)])
        self.assertEqual(scope.describe(), {"prefixes": ["10.50.1.0/28"], "excluded": ["10.50.1.10-10.50.1.14"]})
        # DNS checks aren't capped: the /16 counts.
        self.assertIn("10.60.0.0/16", [str(n) for n in prefix_scope.build(source).networks])

    def test_documented_ips_in_scope(self):
        inside = IPAddress.objects.create(address="10.50.1.5/28", status="active")
        IPAddress.objects.create(address="10.50.1.11/28", status="active")  # in the excluded pool
        IPAddress.objects.create(address="10.50.1.6/28", status="deprecated")
        IPAddress.objects.create(address="10.50.2.5/28", status="active")  # reserved prefix, not chosen
        source = self.source({"status": ["active"]}, exclude_range_roles=[self.pool_role.pk])
        scope = prefix_scope.build(source)
        self.assertEqual(prefix_scope.documented_ips(source, scope, ["active"]), [inside])


def ip_range(first, last, mask=16, **kwargs):
    return IPRange.objects.create(start_address=IPNetwork(f"{first}/{mask}"), end_address=IPNetwork(f"{last}/{mask}"),
                                  **kwargs)


@drift_settings()
class RangeScopeTests(TestCase):
    """Checking by IP range: the parts of a large prefix in use, not the whole thing."""

    @classmethod
    def setUpTestData(cls):
        cls.big = Prefix.objects.create(prefix="10.70.0.0/16", status="active")
        cls.lan = Role.objects.create(name="LAN", slug="lan")
        cls.mgmt = Role.objects.create(name="Management", slug="mgmt")
        cls.pool = Role.objects.create(name="Pool", slug="pool")
        cls.tag = Tag.objects.create(name="Sweep", slug="sweep")
        cls.lan_range = ip_range("10.70.1.10", "10.70.1.20", role=cls.lan, description="Servers")
        cls.lan_range.tags.add(cls.tag)
        cls.mgmt_range = ip_range("10.70.2.1", "10.70.2.5", role=cls.mgmt, status="reserved")
        cls.elsewhere = ip_range("10.71.0.1", "10.71.0.5", role=cls.lan)
        cls.huge = ip_range("10.70.16.0", "10.70.31.255", role=cls.lan)  # 4,096 addresses: over a /22
        cls.dhcp = ip_range("10.70.1.15", "10.70.1.16", role=cls.pool)

    def source(self, targets=None, **params):
        return DataSource(name="s", type="addresses", targets_filter=targets or {}, parameters={"scope_by": "ranges",
                                                                                           **params})

    def chosen(self, source):
        return [r.pk for r in prefix_scope.selected_ranges(source)]

    def test_nothing_chosen_means_nothing_in_scope(self):
        self.assertTrue(prefix_scope.build(self.source()).empty)
        self.assertIn("Nothing yet", prefix_scope.describe_text(self.source()))

    def test_selection(self):
        within = {"ranges_within": [self.big.pk]}
        self.assertEqual(self.chosen(self.source({"role_id": [self.lan.pk]}, **within)),
                         [self.lan_range.pk, self.huge.pk])
        self.assertEqual(self.chosen(self.source(**within)),
                         [self.lan_range.pk, self.dhcp.pk, self.mgmt_range.pk, self.huge.pk])
        self.assertEqual(self.chosen(self.source({"status": ["reserved"]})), [self.mgmt_range.pk])
        self.assertEqual(self.chosen(self.source({"tag": ["sweep"]})), [self.lan_range.pk])
        # A picked range counts whatever the filters say.
        self.assertEqual(self.chosen(self.source({"role_id": [self.lan.pk]}, ranges=[self.mgmt_range.pk], **within)),
                         [self.lan_range.pk, self.mgmt_range.pk, self.huge.pk])
        # Checking by prefix ignores ranges, and the other way round.
        self.assertEqual(self.chosen(DataSource(type="addresses", targets_filter={"role_id": [self.lan.pk]})), [])
        self.assertFalse(prefix_scope.selected_prefixes(self.source({"role_id": [self.lan.pk]})).exists())

    def test_sweep_skips_large_ranges_and_exclusions(self):
        source = self.source({"role_id": [self.lan.pk]}, ranges_within=[self.big.pk], exclude_range_roles=[self.pool.pk])
        scope = prefix_scope.build(source, sweep=True)
        self.assertEqual(scope.networks, [])
        self.assertEqual([(str(a), str(b)) for a, b, _ in scope.ranges], [("10.70.1.10", "10.70.1.20")])
        self.assertEqual(scope.too_large, ["10.70.16.0–10.70.31.255 (LAN)"])
        self.assertIn("larger than /22", scope.warnings[0])
        # Both ends of the range count; the DHCP pool inside it doesn't.
        self.assertEqual([str(ip) for ip in scope.hosts()],
                         [f"10.70.1.{i}" for i in range(10, 21) if i not in (15, 16)])
        self.assertTrue(scope.contains(ipaddress.ip_address("10.70.1.20")))
        self.assertFalse(scope.contains(ipaddress.ip_address("10.70.1.21")))
        self.assertEqual(scope.describe(), {"prefixes": [], "excluded": ["10.70.1.15-10.70.1.16"],
                                            "ranges": ["10.70.1.10-10.70.1.20"]})
        source.parameters.update(check_dns=False, sweep=True)
        self.assertEqual(prefix_scope.describe_text(source),
                         "2 IP ranges: 10.70.1.10–10.70.1.20 (Servers), 10.70.16.0–10.70.31.255 (LAN). Sweeps 9 "
                         "addresses; too large to sweep: 10.70.16.0–10.70.31.255 (LAN). Leaves out 1 skipped block.")
        # A bigger size limit takes the large range too.
        source.parameters["max_prefix_length"] = 16
        self.assertEqual(len(prefix_scope.build(source, sweep=True).ranges), 2)

    def test_summary(self):
        source = self.source({"role_id": [self.lan.pk]}, ranges_within=[self.big.pk],
                             exclude_range_roles=[self.pool.pk], sweep=True)
        summary = prefix_scope.summary(source)
        self.assertEqual(summary["what"], "2 IP ranges")
        self.assertEqual([(i["span"], i["name"], i["size"]) for i in summary["items"]],
                         [("10.70.1.10–20", "Servers", 11), ("10.70.16.0–10.70.31.255", "LAN", 4096)])
        self.assertEqual((summary["sweep"], summary["skipped"]), (9, 1))
        self.assertEqual(summary["too_large"], ["10.70.16.0–10.70.31.255 (LAN)"])
        self.assertEqual(summary["dns"], 0)
        self.assertTrue(prefix_scope.summary(self.source())["empty"])

    def test_documented_ips_in_ranges(self):
        # Masks don't matter: only the address is compared with the range's ends.
        first = IPAddress.objects.create(address="10.70.1.10/24", status="active")
        last = IPAddress.objects.create(address="10.70.1.20/16", status="active")
        IPAddress.objects.create(address="10.70.1.9/24", status="active")  # just outside
        IPAddress.objects.create(address="10.70.1.21/24", status="active")  # just outside
        IPAddress.objects.create(address="10.70.1.15/24", status="active")  # in the excluded pool
        source = self.source(ranges=[self.lan_range.pk], exclude_range_roles=[self.pool.pk])
        scope = prefix_scope.build(source)
        self.assertEqual(sorted(ip.pk for ip in prefix_scope.documented_ips(source, scope, ["active"])),
                         sorted([first.pk, last.pk]))
        self.assertIn("Checks the DNS records of 2 documented addresses.", prefix_scope.describe_text(source))


@drift_settings()
class IpAddressCollectorTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.prefix = Prefix.objects.create(prefix="10.70.0.0/24", status="active")
        cls.source = DataSource.objects.create(
            name="dns", type="addresses", authoritative=True,
            parameters={"prefixes": [cls.prefix.pk], "servers": ["192.0.2.53"],
                        "zones": ["corp.example", "0.70.10.in-addr.arpa"]})
        cls.ok = IPAddress.objects.create(address="10.70.0.10/24", status="active", dns_name="app01.corp.example")
        cls.empty = IPAddress.objects.create(address="10.70.0.11/24", status="active")
        cls.wrong = IPAddress.objects.create(address="10.70.0.12/24", status="active", dns_name="old.corp.example")
        cls.norecord = IPAddress.objects.create(address="10.70.0.13/24", status="active", dns_name="gone.corp.example")
        cls.multi = IPAddress.objects.create(address="10.70.0.14/24", status="active", dns_name="web.corp.example")
        cls.short = IPAddress.objects.create(address="10.70.0.15/24", status="active", dns_name="db01")
        cls.moved = IPAddress.objects.create(address="10.70.0.16/24", status="active", dns_name="mail.corp.example")
        cls.timeout = IPAddress.objects.create(address="10.70.0.17/24", status="active", dns_name="x.corp.example")

    def server(self, transferable=()):
        return FakeResolver(
            ptr={"10.70.0.10": ["app01.corp.example"], "10.70.0.11": ["new01.corp.example"],
                 "10.70.0.12": ["app02.corp.example"], "10.70.0.14": ["web.corp.example", "old-web.corp.example"],
                 "10.70.0.15": ["db01.corp.example"], "10.70.0.16": ["mail.corp.example"]},
            a={"app01.corp.example": ["10.70.0.10"], "new01.corp.example": ["10.70.0.11"],
               "app02.corp.example": ["10.70.0.12"], "web.corp.example": ["10.70.0.14"],
               "old-web.corp.example": ["10.70.0.14"], "db01.corp.example": ["10.70.0.15"],
               "mail.corp.example": ["10.70.0.99"], "stray.corp.example": ["10.70.0.10"]},
            transferable=transferable, failing={"10.70.0.17"})

    def collect(self, server):
        with mock.patch.object(Resolver, "for_source", return_value=server):
            collector = IpAddressCollector(self.source)
            envelope = collector.run()
        return collector, envelope

    def test_lookups_without_zone_transfers(self):
        collector, envelope = self.collect(self.server())
        records = {o["key"]["address"]: o["data"] for o in envelope["observations"]}
        self.assertNotIn("10.70.0.17", records)  # the server didn't answer: nothing concluded
        self.assertEqual(records["10.70.0.14"]["ptr"], ["old-web.corp.example", "web.corp.example"])
        self.assertEqual(records["10.70.0.16"]["forward"]["mail.corp.example"], ["10.70.0.99"])
        self.assertNotIn("stray.corp.example", records["10.70.0.10"]["a_names"])  # needs a zone transfer
        messages = [w["message"] for w in collector.warnings]
        self.assertTrue(any("zone transfer of corp.example refused" in m for m in messages), messages)
        self.assertTrue(any("1 address(es) skipped" in m for m in messages), messages)
        self.assertEqual(envelope["scope"]["object_types"], ["dns_record"])
        self.assertEqual(IpAddressCollector.time_limit(self.source), 600)

    def test_zone_transfer_finds_names_without_ptr(self):
        _, envelope = self.collect(self.server(transferable={"corp.example", "0.70.10.in-addr.arpa"}))
        records = {o["key"]["address"]: o["data"] for o in envelope["observations"]}
        self.assertEqual(records["10.70.0.10"]["a_names"], ["app01.corp.example", "stray.corp.example"])
        self.assertTrue(records["10.70.0.10"]["axfr"])

    def test_checks(self):
        _, envelope = self.collect(self.server(transferable={"corp.example"}))
        ingest_and_process(self.source, envelope)

        missing = active("ip-dns-missing").get()
        self.assertEqual(missing.netbox_object, self.empty)
        self.assertEqual(missing.proposed_change["fields"], {"dns_name": "new01.corp.example"})

        mismatch = active("ip-dns-mismatch").get()
        self.assertEqual(mismatch.netbox_object, self.wrong)
        self.assertEqual(mismatch.proposed_change["fields"], {"dns_name": "app02.corp.example"})
        self.assertIn("old.corp.example → app02.corp.example", mismatch.message)

        self.assertEqual(active("ip-dns-no-record").get().netbox_object, self.norecord)
        multiple = {d.netbox_object for d in active("ip-dns-multiple")}
        self.assertEqual(multiple, {self.ok, self.multi})  # app01 also has the stray A record
        forward = active("ip-dns-forward").get()
        self.assertEqual(forward.netbox_object, self.moved)
        self.assertIn("10.70.0.99", forward.message)
        # A short NetBox name matches the PTR record's full name: nothing for db01.
        self.assertFalse(Deviation.objects.filter(netbox_object_id=self.short.pk,
                                                  check_definition__slug__startswith="ip-dns").exists())

    def test_fixed_in_netbox_resolves(self):
        _, envelope = self.collect(self.server())
        ingest_and_process(self.source, envelope)
        self.assertTrue(active("ip-dns-mismatch").exists())
        IPAddress.objects.filter(pk=self.wrong.pk).update(dns_name="app02.corp.example")
        _, envelope = self.collect(self.server())
        ingest_and_process(self.source, envelope)
        self.assertFalse(active("ip-dns-mismatch").exists())

    def test_several_ptr_names_ask_which_one(self):
        IPAddress.objects.filter(pk=self.multi.pk).update(dns_name="")
        _, envelope = self.collect(self.server())
        ingest_and_process(self.source, envelope)
        proposal = active("ip-dns-missing").get(netbox_object_id=self.multi.pk).proposed_change
        spec = proposal["required_inputs"][0]
        self.assertEqual(spec["name"], "dns_name")
        self.assertEqual(spec["choices"], ["old-web.corp.example", "web.corp.example"])


class DnsHelperTests(TestCase):
    def test_check_server(self):
        server = FakeResolver(ptr={"10.0.0.5": ["app.corp.example"]}, transferable={"corp.example"})
        # Nothing to ask about: the root zone. Never 'localhost', whose AAAA record Windows DNS answers SERVFAIL for.
        self.assertEqual(check_server(server), (True, "DNS lookups through 192.0.2.53 work."))
        ok, message = check_server(server, ["corp.example", "other.example"], ["10.0.0.5", "10.0.0.6"])
        self.assertTrue(ok)
        self.assertEqual(message, "DNS lookups through 192.0.2.53 work. Not found there: zone other.example.")
        # Some answers are enough; the failures are listed.
        server.failing = {"corp.example."}
        self.assertIn("Some lookups failed: corp.example. SOA: 192.0.2.53 answered SERVFAIL.",
                      check_server(server, ["corp.example"], ["10.0.0.5"])[1])
        with self.assertRaisesRegex(Exception, "didn't answer: corp.example. SOA: 192.0.2.53 answered SERVFAIL"):
            check_server(server, ["corp.example"])

    def test_same_host(self):
        self.assertTrue(same_host("App01.corp.example.", "app01.corp.example"))
        self.assertTrue(same_host("app01", "app01.corp.example"))
        self.assertTrue(same_host("app01.corp.example", "app01"))
        self.assertFalse(same_host("app01.corp.example", "app01.other.example"))
        self.assertFalse(same_host("", "app01"))

    def test_reverse_zone_network(self):
        self.assertEqual(str(reverse_zone_network("20.10.in-addr.arpa")), "10.20.0.0/16")
        self.assertEqual(str(reverse_zone_network("3.20.10.in-addr.arpa.")), "10.20.3.0/24")
        self.assertIsNone(reverse_zone_network("corp.example"))
        self.assertIsNone(reverse_zone_network("0-25.3.20.10.in-addr.arpa"))


@drift_settings()
class DnsFormTests(TestCase):
    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()

    def test_dns_source_form(self):
        site = Site.objects.create(name="Form site", slug="form-site")
        pool = Role.objects.create(name="Pool", slug="pool")
        prefix = Prefix.objects.create(prefix="10.80.0.0/24")
        add = reverse("plugins:netbox_drift:datasource_add")
        base = {"name": "dns", "type": "addresses", "addresses_check_dns": "on", "priority": 100, "schedule_type": "manual", "concurrency": 20,
                "timeout": 60}
        response = self.client.post(add, base)
        self.assertEqual(response.status_code, 200)
        self.assertIn("prefix_pick", response.context["form"].errors)
        response = self.client.post(add, {**base, "prefix_pick": [prefix.pk], "prefix_sites": [site.pk],
                                          "prefix_statuses": ["active"], "exclude_range_roles": [pool.pk],
                                          "dns_servers": "10.0.0.53\n10.0.0.54", "dns_zones": "Corp.Example.",
                                          "dns_use_axfr": "on", "dns_ip_statuses": ["active"]})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        source = DataSource.objects.get(name="dns")
        self.assertEqual(source.targets_filter, {"site_id": [site.pk], "status": ["active"]})
        self.assertEqual(source.parameters["prefixes"], [prefix.pk])
        self.assertEqual(source.parameters["exclude_range_roles"], [pool.pk])
        self.assertEqual(source.parameters["servers"], ["10.0.0.53", "10.0.0.54"])
        self.assertEqual(source.parameters["zones"], ["corp.example"])
        self.assertEqual(source.parameters["ip_statuses"], ["active"])
        # Shown again on the edit page.
        form = self.client.get(reverse("plugins:netbox_drift:datasource_edit", args=[source.pk])).context["form"]
        self.assertEqual(form["prefix_pick"].value(), [prefix.pk])
        self.assertEqual(form["prefix_sites"].value(), [site.pk])
        bad = self.client.post(add, {**base, "name": "dns2", "prefix_pick": [prefix.pk], "dns_servers": "dc01"})
        self.assertIn("dns_servers", bad.context["form"].errors)

    def test_check_by_ip_ranges(self):
        big = Prefix.objects.create(prefix="10.61.0.0/16")
        lan = Role.objects.create(name="LAN", slug="lan")
        servers = ip_range("10.61.1.10", "10.61.1.200", role=lan)
        printers = ip_range("10.61.9.1", "10.61.9.50")
        add = reverse("plugins:netbox_drift:datasource_add")
        base = {"name": "dns", "type": "addresses", "addresses_check_dns": "on", "priority": 100, "schedule_type": "manual", "concurrency": 20,
                "timeout": 60, "dns_servers": "10.0.0.53", "scope_by": "ranges"}
        # The prefix fields don't count when checking by IP range.
        response = self.client.post(add, {**base, "prefix_pick": [big.pk]})
        self.assertIn("range_pick", response.context["form"].errors)
        response = self.client.post(add, {**base, "range_within": [big.pk], "range_roles": [lan.pk],
                                          "range_statuses": ["active"], "range_pick": [printers.pk]})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        source = DataSource.objects.get(name="dns")
        self.assertEqual(source.targets_filter, {"role_id": [lan.pk], "status": ["active"]})
        self.assertEqual(source.parameters["scope_by"], "ranges")
        self.assertEqual(source.parameters["ranges"], [printers.pk])
        self.assertEqual(source.parameters["ranges_within"], [big.pk])
        self.assertNotIn("prefixes", source.parameters)
        self.assertEqual(sorted(r.pk for r in prefix_scope.selected_ranges(source)), [servers.pk, printers.pk])
        # Shown again on the edit page, with what it covers.
        edit = reverse("plugins:netbox_drift:datasource_edit", args=[source.pk])
        form = self.client.get(edit).context["form"]
        self.assertEqual(form["scope_by"].value(), "ranges")
        self.assertEqual(form.fields["range_pick"].label, "IP ranges")
        order = list(form.fields)
        self.assertLess(order.index("range_pick"), order.index("range_within"))  # picked first, as for prefixes
        self.assertEqual(form["range_roles"].value(), [lan.pk])
        self.assertEqual(form["range_within"].value(), [big.pk])
        self.assertEqual(form["range_pick"].value(), [printers.pk])
        self.assertEqual(form["prefix_statuses"].value(), [])  # not read from the range filter
        self.assertIn("As saved", form.fields["scope_by"].help_text)
        self.assertIn("2 IP ranges:", form.fields["scope_by"].help_text)
        self.assertIn("<code>10.61.1.10–200</code>", form.fields["scope_by"].help_text)
        page = self.client.get(source.get_absolute_url())
        self.assertContains(page, "Addresses to check")
        self.assertContains(page, "<code>10.61.1.10–200</code>")
        self.assertContains(page, "IP address settings")  # parameters as a card, not raw JSON
        self.assertNotContains(page, "<th scope=\"row\">Parameters</th>")
        # Back to whole prefixes: the range choices are dropped.
        response = self.client.post(edit, {**base, "scope_by": "prefixes", "prefix_pick": [big.pk],
                                           "range_roles": [lan.pk]})
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        source.refresh_from_db()
        self.assertEqual(source.parameters["scope_by"], "prefixes")
        self.assertEqual(source.parameters["prefixes"], [big.pk])
        self.assertNotIn("ranges", source.parameters)
        self.assertNotIn("ranges_within", source.parameters)
        self.assertEqual(source.targets_filter, {})

    def test_older_sources_check_by_prefix(self):
        prefix = Prefix.objects.create(prefix="10.80.0.0/24")
        source = DataSource.objects.create(name="old", type="addresses", parameters={"prefixes": [prefix.pk]})
        form = self.client.get(reverse("plugins:netbox_drift:datasource_edit", args=[source.pk])).context["form"]
        self.assertEqual(form["scope_by"].value(), "prefixes")
        self.assertEqual(form["prefix_pick"].value(), [prefix.pk])
