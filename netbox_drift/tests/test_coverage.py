"""What each data source answers for (engine/coverage.py): the 'not seen' checks and the preview agree."""
from django.apps import apps
from django.urls import reverse

from dcim.models import Device, Manufacturer
from utilities.testing import TestCase
from virtualization.models import Cluster, ClusterType, VirtualMachine

from ..choices import DeviationStatusChoices as S
from ..engine.coverage import device_candidates, preview
from ..models import DataSource, Deviation
from .utils import Fixtures, drift_settings, ingest_and_process


def missing(slug):
    return set(Deviation.objects.filter(status__in=S.ACTIVE, check_definition__slug=slug)
               .values_list("netbox_object_id", flat=True))


def envelope(key, scope):
    return {"schema_version": "1.0", "idempotency_key": key, "collected_at": "2026-12-09T02:00:00Z",
            "scope": {"complete": True, **scope}, "observations": []}


@drift_settings(missing_grace_snapshots=1)
class CoverageTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()
        kind = ClusterType.objects.create(name="vSphere", slug="vsphere")
        cls.cluster = Cluster.objects.create(name="Prod", type=kind)
        cls.other_cluster = Cluster.objects.create(name="Lab", type=kind)
        fx = cls.fx
        cls.host = Device.objects.create(name="esx1", site=fx.site, device_type=fx.device_type, role=fx.role,
                                         cluster=cls.cluster)
        cls.lab_host = Device.objects.create(name="esx-lab", site=fx.site, device_type=fx.device_type, role=fx.role,
                                             cluster=cls.other_cluster)
        cls.vm = VirtualMachine.objects.create(name="app-01", cluster=cls.cluster, status="active")

    def vcenter(self, **kwargs):
        return DataSource.objects.create(name="vc", type="vcenter", authoritative=True,
                                         parameters={"host": "vc.example.invalid"}, **kwargs)

    def test_vcenter_answers_for_its_clusters_hosts_and_vms_only(self):
        source = self.vcenter()
        source.scope_sites.add(self.fx.site)  # an old scope must not make the site's switches its business
        ingest_and_process(source, envelope("vc1", {"clusters": ["Prod"],
                                                    "object_types": ["cluster", "device", "virtual_machine"]}))
        self.assertEqual(missing("device-missing"), {self.host.pk})  # not sw1/sw2, not the Lab cluster's host
        self.assertEqual(missing("vm-missing"), {self.vm.pk})
        # The preview shows exactly what the checks raised.
        result = preview(source)
        self.assertEqual({d.pk for d in result["devices"]}, missing("device-missing"))
        self.assertEqual({v.pk for v in result["vms"]}, missing("vm-missing"))
        self.assertIn("1 device", result["text"])
        self.assertIn("1 VM", result["text"])

    def test_vcenter_before_its_first_collection(self):
        result = preview(self.vcenter())
        self.assertIsNone(result["devices"])
        self.assertIn("first complete collection", result["text"])

    def test_meraki_answers_for_its_manufacturer_at_mapped_sites(self):
        meraki = Manufacturer.objects.create(name="Cisco Meraki", slug="cisco-meraki")
        from dcim.models import DeviceType

        mx_type = DeviceType.objects.create(manufacturer=meraki, model="MX68", slug="mx68")
        mx = Device.objects.create(name="mx1", site=self.fx.site, device_type=mx_type, role=self.fx.role)
        Device.objects.create(name="mx-elsewhere", site=self.fx.site_b, device_type=mx_type, role=self.fx.role)
        source = DataSource.objects.create(name="mer", type="meraki", authoritative=True,
                                           parameters={"organization_id": "1"})
        source.site_mappings.create(external_id="N_1", external_name="HQ", site=self.fx.site)
        ingest_and_process(source, envelope("m1", {"sites": [self.fx.site.slug], "manufacturers": ["meraki"],
                                                   "object_types": ["device"]}))
        self.assertEqual(missing("device-missing"), {mx.pk})
        self.assertEqual({d.pk for d in preview(source)["devices"]}, {mx.pk})

    def test_targeted_sources_answer_for_the_devices_they_collect(self):
        source = DataSource.objects.create(name="sw", type="devices", authoritative=True,
                                           targets_filter={"role_id": [self.fx.role.pk]})
        source.scope_sites.add(self.fx.site)
        expected = {self.fx.sw1.pk, self.fx.sw2.pk, self.host.pk, self.lab_host.pk}
        self.assertEqual({d.pk for d in preview(source)["devices"]}, expected)
        names = [d.name for d in Device.objects.filter(pk__in=expected)]
        ingest_and_process(source, envelope("d1", {"devices": names, "object_types": ["device"]}))
        self.assertEqual(missing("device-missing"), expected)
        # Specific devices: only those.
        source.targets_filter = {"id": [self.fx.sw1.pk]}
        source.save()
        self.assertEqual([d.pk for d in preview(source)["devices"]], [self.fx.sw1.pk])

    def test_external_answers_for_its_coverage(self):
        source = DataSource.objects.create(name="feed", type="external", authoritative=True)
        self.assertIsNone(device_candidates(source, {}))
        self.assertIn("set a Coverage first", preview(source)["text"])
        ingest_and_process(source, envelope("e1", {"object_types": ["device"]}))
        self.assertEqual(missing("device-missing"), set())  # unbounded: absence can't be proven
        source.scope_sites.add(self.fx.site_b)
        self.assertEqual(preview(source)["text"], "Nothing at the moment.")
        source.scope_sites.set([self.fx.site])
        on_site = {self.fx.sw1.pk, self.fx.sw2.pk, self.host.pk, self.lab_host.pk}
        self.assertEqual({d.pk for d in preview(source)["devices"]}, on_site)
        # The snapshot narrows it: its sites outside the coverage leave nothing.
        self.assertEqual(device_candidates(source, {"sites": [self.fx.site_b.slug]}), [])
        ingest_and_process(source, envelope("e2", {"object_types": ["device"]}))
        self.assertEqual(missing("device-missing"), on_site)

    def test_page_and_form_show_the_preview(self):
        self.user.is_superuser = True
        self.user.save()
        source = self.vcenter()
        ingest_and_process(source, envelope("vc1", {"clusters": ["Prod"], "object_types": ["device"]}))
        page = self.client.get(source.get_absolute_url())
        self.assertContains(page, "Report what's missing")
        self.assertContains(page, "Answers for")
        self.assertContains(page, "1 device")
        self.assertNotContains(page, ">Coverage<")  # external sources only
        form = self.client.get(reverse("plugins:netbox_drift:datasource_edit", args=[source.pk])).context["form"]
        self.assertIn("1 device", form.fields["authoritative"].help_text)
        self.assertEqual(form.fields["authoritative"].label, "Report what's missing")


class CoverageMigrationTests(TestCase):
    def test_scopes_cleared_where_nothing_shows_them(self):
        import importlib

        migration = importlib.import_module("netbox_drift.migrations.0016_source_coverage")
        fx = Fixtures()
        sources = {
            "vc": DataSource.objects.create(name="vc", type="vcenter", parameters={"host": "h"},
                                            scope_prefixes=["10.0.0.0/8"]),
            "mer": DataSource.objects.create(name="mer", type="meraki", parameters={"organization_id": "1"}),
            "feed": DataSource.objects.create(name="feed", type="external", scope_prefixes=["10.0.0.0/8"]),
            "filter": DataSource.objects.create(name="filter", type="devices",
                                                targets_filter={"role_id": [fx.role.pk]}),
            "picked": DataSource.objects.create(name="picked", type="idrac", targets_filter={"id": [fx.sw1.pk]}),
        }
        for source in sources.values():
            source.scope_sites.add(fx.site)
        migration.clear_unused_scopes(apps, None)
        kept = {name for name, source in sources.items() if DataSource.objects.get(pk=source.pk).scope_sites.exists()}
        self.assertEqual(kept, {"feed", "filter"})
        self.assertEqual(DataSource.objects.get(name="vc").scope_prefixes, [])
        self.assertEqual(DataSource.objects.get(name="feed").scope_prefixes, ["10.0.0.0/8"])
