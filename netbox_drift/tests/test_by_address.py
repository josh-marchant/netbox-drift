"""Onboard by address: probe an address with one credential, create the device from what it reports, onboard it."""
import uuid
from types import SimpleNamespace
from unittest import mock

from core.models import Job
from dcim.models import Device, DeviceType, Manufacturer
from django.contrib.auth import get_user_model
from django.urls import reverse
from utilities.testing import TestCase

from ..engine import by_address
from ..models import CredentialAssignment, DataSource, Onboarding
from .test_collectors import FakeConnection, credential, os10_outputs
from .utils import Fixtures, drift_settings

ADDRESS = "192.0.2.50"


def switch_result(**overrides):
    return {"hostname": "core-sw-09", "serial": "NEW999", "model": "S4148F-ON", "vendor": "Dell", "os_version": "10.5",
            "via": "cli", "interfaces": 54, "mgmt_interface": "mgmt1/1/1", "mgmt_address": f"{ADDRESS}/24",
            **overrides}


@drift_settings()
class ProbeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.source = DataSource.objects.create(name="switches", type="devices", timeout=10)
        self.ssh = credential("ssh")

    def test_probe_logs_in_to_the_address_only(self):
        with mock.patch("netmiko.ConnectHandler", return_value=FakeConnection(os10_outputs())) as connect:
            result = by_address.probe(self.source, ADDRESS, self.ssh, self.fx.platform)
        self.assertEqual({c.kwargs["host"] for c in connect.call_args_list}, {ADDRESS})
        self.assertEqual(result["hostname"], "core-sw-01")
        self.assertEqual(result["model"], "S4148F-ON")
        self.assertEqual(result["mgmt_address"].split("/")[0], ADDRESS)
        self.assertGreater(result["interfaces"], 0)
        self.ssh.refresh_from_db()
        self.assertIsNotNone(self.ssh.last_used)

    def test_probe_failure(self):
        with mock.patch("netmiko.ConnectHandler", side_effect=OSError("unreachable")):
            with self.assertRaisesRegex(by_address.ProbeError, "Connection failed"):
                by_address.probe(self.source, ADDRESS, self.ssh, self.fx.platform)

    def test_inputs_checked_before_logging_in(self):
        self.assertIn("platform", by_address.check_probe_inputs(self.source, self.ssh, None))
        self.assertEqual(by_address.check_probe_inputs(self.source, self.ssh, self.fx.platform), "")
        basic = credential("basic", kind="http_basic", secret={"password": "x"})
        self.assertIn("SSH or SNMP", by_address.check_probe_inputs(self.source, basic, self.fx.platform))
        idrac = DataSource.objects.create(name="idracs", type="idrac", timeout=10)
        self.assertEqual(by_address.check_probe_inputs(idrac, basic, None), "")
        self.assertIn("HTTP basic", by_address.check_probe_inputs(idrac, self.ssh, None))

    def test_device_type_and_duplicates(self):
        self.assertEqual(by_address.guess_device_type(self.fx.device_type.model), self.fx.device_type)
        self.assertIsNone(by_address.guess_device_type("nothing-like-it"))
        self.assertEqual(by_address.existing_device(self.fx.sw1.serial, "", ""), (self.fx.sw1, "serial"))
        self.assertEqual(by_address.existing_device("", self.fx.sw2.name.upper(), ""), (self.fx.sw2, "name"))
        self.assertEqual(by_address.existing_device("", "", ADDRESS), (None, ""))


@drift_settings()
class CreateDeviceTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.ssh = credential("ssh")

    def create(self, source, **kwargs):
        args = {"source": source, "credential": self.ssh, "address": ADDRESS, "name": "core-sw-09",
                "serial": "NEW999", "site": self.fx.site, "role": self.fx.role, "status": "planned",
                "device_type": self.fx.device_type, "mgmt_interface": "mgmt1/1/1", "mgmt_address": f"{ADDRESS}/24"}
        return by_address.create_device(**{**args, **kwargs})

    def test_switch(self):
        source = DataSource.objects.create(name="switches", type="devices")
        device = self.create(source, platform=self.fx.platform)
        self.assertEqual(device.status, "planned")
        self.assertEqual(device.platform, self.fx.platform)
        self.assertEqual(str(device.primary_ip4.address), f"{ADDRESS}/24")
        self.assertEqual(device.primary_ip4.assigned_object.name, "mgmt1/1/1")
        assignment = CredentialAssignment.objects.get(credential=self.ssh)
        self.assertEqual(assignment.scope, device)
        self.assertEqual(by_address.existing_device("", "", ADDRESS), (device, "IP address"))

    def test_server_gets_an_oob_ip_and_a_new_device_type(self):
        source = DataSource.objects.create(name="idracs", type="idrac")
        dell = Manufacturer.objects.create(name="Dell Inc.", slug="dell-inc")
        device = self.create(source, device_type=None, new_type={"manufacturer": dell, "model": "PowerEdge R760"},
                             name="", mgmt_interface="iDRAC", assign_credential=False)
        self.assertIsNone(device.name)
        self.assertEqual(device.device_type.model, "PowerEdge R760")
        self.assertEqual(DeviceType.objects.filter(model="PowerEdge R760").count(), 1)
        self.assertEqual(device.oob_ip.assigned_object.name, "iDRAC")
        self.assertTrue(device.oob_ip.assigned_object.mgmt_only)
        self.assertIsNone(device.primary_ip4)
        self.assertFalse(CredentialAssignment.objects.exists())

    def test_reuses_an_unassigned_address_and_sets_tenant_and_tags(self):
        from extras.models import Tag
        from ipam.models import IPAddress
        from tenancy.models import Tenant

        source = DataSource.objects.create(name="switches", type="devices")
        spare = IPAddress.objects.create(address=f"{ADDRESS}/24", dns_name="from-a-scan")
        tenant = Tenant.objects.create(name="Ops", slug="ops")
        tag = Tag.objects.create(name="os10", slug="os10")
        device = self.create(source, tenant=tenant, tags=[tag])
        self.assertEqual(device.primary_ip4.pk, spare.pk)
        self.assertEqual(IPAddress.objects.filter(address__net_host=ADDRESS).count(), 1)
        self.assertEqual(device.tenant, tenant)
        self.assertEqual(list(device.tags.all()), [tag])

    def test_role_and_site_guesses(self):
        from ipam.models import Prefix

        from ..models import DriftSettings

        settings = DriftSettings.load()
        settings.role_patterns = [{"regex": "^core-", "role": self.fx.role.slug}]
        settings.save()
        self.assertEqual(by_address.guess_role("core-sw-09"), self.fx.role)
        self.assertIsNone(by_address.guess_role("edge-1"))
        Prefix.objects.create(prefix="192.0.2.0/24", scope=self.fx.site)
        Prefix.objects.create(prefix="192.0.0.0/16")  # less specific, no site
        self.assertEqual(by_address.guess_site(ADDRESS), self.fx.site)
        self.assertIsNone(by_address.guess_site("198.51.100.1"))

    def test_nothing_is_created_when_it_fails(self):
        source = DataSource.objects.create(name="switches", type="devices")
        with self.assertRaises(Exception):
            self.create(source, mgmt_address="not-an-address")
        self.assertFalse(Device.objects.filter(serial="NEW999").exists())


@drift_settings()
class ByAddressViewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()
        self.client.force_login(self.user)
        self.source = DataSource.objects.create(name="switches", type="devices", timeout=10)
        self.ssh = credential("ssh")

    def probe_job(self, user=None, **data):
        inputs = {"source_id": self.source.pk, "credential_id": self.ssh.pk, "address": ADDRESS,
                  "platform_id": self.fx.platform.pk}
        return Job.objects.create(name="Drift: probe address", user=user or self.user, status="completed",
                                  job_id=uuid.uuid4(), data={"inputs": inputs, **data})

    def test_form_page(self):
        url = reverse("plugins:netbox_drift:onboarding_address")
        response = self.client.get(f"{url}?address={ADDRESS}&name=core-sw-09")
        self.assertContains(response, ADDRESS)
        self.assertEqual(self.client.session["drift_onboard_name"], "core-sw-09")

    def test_post_queues_the_probe(self):
        url = reverse("plugins:netbox_drift:onboarding_address")
        with mock.patch("netbox_drift.jobs.ProbeJob.enqueue", return_value=SimpleNamespace(pk=5)) as enqueue:
            response = self.client.post(url, {"address": ADDRESS, "source": self.source.pk,
                                              "credential": self.ssh.pk, "platform": self.fx.platform.pk})
        self.assertRedirects(response, reverse("plugins:netbox_drift:onboarding_probe", args=[5]),
                             fetch_redirect_response=False)
        self.assertEqual(enqueue.call_args.kwargs["address"], ADDRESS)
        self.assertEqual(enqueue.call_args.kwargs["queue_name"], "netbox_drift.collect")

    def test_only_usable_credentials_are_offered(self):
        url = reverse("plugins:netbox_drift:onboarding_address")
        api_key = credential("dashboard", kind="meraki_api_key", secret={"api_key": "k"})
        response = self.client.post(url, {"address": ADDRESS, "source": self.source.pk, "credential": api_key.pk,
                                          "platform": self.fx.platform.pk})
        self.assertContains(response, "Select a valid choice")

    def test_post_rejects_a_missing_platform(self):
        url = reverse("plugins:netbox_drift:onboarding_address")
        with mock.patch("netbox_drift.jobs.ProbeJob.enqueue") as enqueue:
            response = self.client.post(url, {"address": ADDRESS, "source": self.source.pk,
                                              "credential": self.ssh.pk})
        enqueue.assert_not_called()
        self.assertContains(response, "platform")

    def test_probe_job_records_the_result(self):
        from ..jobs import ProbeJob

        job = Job.objects.create(name="Drift: probe address", user=self.user, status="running", job_id=uuid.uuid4())
        with mock.patch("netmiko.ConnectHandler", return_value=FakeConnection(os10_outputs())):
            ProbeJob(job).run(source_id=self.source.pk, credential_id=self.ssh.pk, address=ADDRESS,
                              platform_id=self.fx.platform.pk)
        self.assertEqual(job.data["result"]["hostname"], "core-sw-01")
        self.assertEqual(job.data["inputs"]["address"], ADDRESS)

    def test_confirm_page_and_create(self):
        job = self.probe_job(result=switch_result())
        url = reverse("plugins:netbox_drift:onboarding_probe", args=[job.pk])
        response = self.client.get(url)
        self.assertContains(response, "core-sw-09")
        self.assertContains(response, "Create and onboard")
        with mock.patch("netbox_drift.jobs.OnboardJob.enqueue", return_value=SimpleNamespace(pk=8)) as enqueue:
            response = self.client.post(url, {"name": "core-sw-09", "serial": "NEW999",
                                              "device_type": self.fx.device_type.pk, "site": self.fx.site.pk,
                                              "role": self.fx.role.pk, "status": "active", "assign_credential": "on"})
        device = Device.objects.get(name="core-sw-09")
        session = Onboarding.objects.get(device=device)
        self.assertRedirects(response, session.get_absolute_url(), fetch_redirect_response=False)
        self.assertEqual(list(session.extra_sources.all()), [self.source])
        enqueue.assert_called_once()
        self.assertEqual(str(device.primary_ip4.address), f"{ADDRESS}/24")
        self.assertTrue(CredentialAssignment.objects.filter(credential=self.ssh, scope_id=device.pk).exists())

    def test_create_refuses_a_duplicate(self):
        job = self.probe_job(result=switch_result(serial=self.fx.sw1.serial))
        url = reverse("plugins:netbox_drift:onboarding_probe", args=[job.pk])
        self.assertContains(self.client.get(url), "already in NetBox")
        response = self.client.post(url, {"name": "core-sw-09", "serial": self.fx.sw1.serial,
                                          "device_type": self.fx.device_type.pk, "site": self.fx.site.pk,
                                          "role": self.fx.role.pk, "status": "active"})
        self.assertContains(response, "already has this serial")
        self.assertFalse(Device.objects.filter(name="core-sw-09").exists())

    def test_failed_probe(self):
        job = self.probe_job(error="CLI (ssh): Authentication failed.")
        response = self.client.get(reverse("plugins:netbox_drift:onboarding_probe", args=[job.pk]))
        self.assertContains(response, "Authentication failed")
        self.assertContains(response, "Try again")

    def test_someone_elses_probe_is_not_found(self):
        other = get_user_model().objects.create_user(username="other-prober")
        job = self.probe_job(user=other, result=switch_result())
        response = self.client.get(reverse("plugins:netbox_drift:onboarding_probe", args=[job.pk]))
        self.assertEqual(response.status_code, 404)

    def test_needs_permissions(self):
        self.user.is_superuser = False
        self.user.save()
        self.add_permissions("netbox_drift.add_onboarding")
        response = self.client.get(reverse("plugins:netbox_drift:onboarding_address"))
        self.assertEqual(response.status_code, 403)
