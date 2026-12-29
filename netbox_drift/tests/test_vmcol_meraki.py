"""Meraki collector: a failed API call is never read as an empty answer, and errors never carry the key or an address."""
from unittest import mock

from rq.timeouts import JobTimeoutException
from utilities.testing import TestCase

from ..collectors import run_collector, test_connection
from ..collectors.base import CollectorError
from ..collectors.meraki import MerakiCollector, list_organisations
from ..engine.processing import process_snapshot
from ..models import Credential, DataSource, SiteMapping
from ..secrets import store_secrets
from .test_meraki import MerakiSite, active, by_check, dashboard
from .utils import drift_settings, no_alert_jobs


def api_error(status, text="error"):
    error = Exception(f"{status} {text}")
    error.status = status
    return error


class MerakiSourceMixin:
    @classmethod
    def setUpTestData(cls):
        cls.fx = MerakiSite()

    def setUp(self):
        self.credential = Credential(name="mk", type="meraki_api_key")
        store_secrets(self.credential, {"api_key": "mk-key-0001"})
        self.credential.save()
        self.source = DataSource.objects.create(name="meraki", type="meraki", authoritative=True,
                                                parameters={"organization_id": "1"}, credential=self.credential)
        SiteMapping.objects.create(data_source=self.source, external_id="N_1", external_name="London",
                                   site=self.fx.site)

    def collect(self, api=None):
        with mock.patch("meraki.DashboardAPI", return_value=api or dashboard()), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            snapshot = run_collector(self.source)
        if snapshot.status != "failed":
            with no_alert_jobs():
                process_snapshot(snapshot)
            snapshot.refresh_from_db()
        return snapshot


@drift_settings()
class MerakiFailureTests(MerakiSourceMixin, TestCase):
    def test_unreadable_networks_or_devices_fail_the_run(self):
        for name in ("getOrganizationNetworks", "getOrganizationDevices"):
            for failure in ({"side_effect": api_error(502)}, {"return_value": None}):
                with self.subTest(name=name, failure=failure):
                    api = dashboard()
                    getattr(api.organizations, name).configure_mock(**failure)
                    snapshot = self.collect(api)
                    self.assertEqual(snapshot.status, "failed")
                    self.assertIn("Could not read the Meraki", snapshot.errors[0]["message"])
                    self.assertFalse(active().exists())

    def test_unreadable_ports_are_not_missing(self):
        for failure in ({"side_effect": api_error(500)}, {"return_value": []}, {"return_value": None},
                        {"return_value": [{"serial": "Q2AA-0001"}]}):
            with self.subTest(failure=failure):
                api = dashboard()
                api.organizations.getOrganizationDevices.return_value[0]["mac"] = "e0:55:3d:00:00:01"
                api.switch.getOrganizationSwitchPortsBySwitch.configure_mock(**failure)
                snapshot = self.collect(api)
                self.assertFalse(by_check("interface-missing").exists())
                switch = snapshot.observations.get(obs_type="device", natural_key__serial="Q2AA-0001")
                self.assertIs(switch.data["interfaces_complete"], False)
                self.assertIn("interface", snapshot.scope["partial_types"])

    def test_unreadable_types_close_nothing(self):
        """Deviations raised by a full run stay open when the next one can't read their type."""
        api = dashboard()
        ports = api.switch.getOrganizationSwitchPortsBySwitch.return_value[0]["ports"]
        ports.pop(1)  # port 2 gone
        ports.append({"portId": "50", "name": None, "enabled": True})  # not in NetBox
        api.appliance.getNetworkApplianceVlans.return_value = [{"id": 10, "name": "Users", "subnet": "10.1.10.0/24"}]
        api.devices.getDeviceLldpCdp.side_effect = lambda serial: {"ports": {"1": {"lldp": {
            "systemName": "DC1-CORE-01", "portId": "Te1/0/1"}}}} if serial == "Q2AA-0001" else {}
        self.collect(api)
        slugs = ("interface-missing", "interface-undocumented", "prefix-undocumented", "cable-missing")
        before = {slug: by_check(slug).count() for slug in slugs}
        self.assertTrue(all(before.values()), before)
        failing = dashboard()
        failing.organizations.getOrganizationDevices.return_value[0]["mac"] = "e0:55:3d:00:00:01"
        failing.switch.getOrganizationSwitchPortsBySwitch.side_effect = api_error(500)
        failing.appliance.getNetworkApplianceVlans.side_effect = api_error(500)
        failing.devices.getDeviceLldpCdp.side_effect = api_error(500)
        snapshot = self.collect(failing)
        self.assertEqual(set(snapshot.scope["partial_types"]), {"interface", "neighbor", "prefix", "vlan"})
        for slug in ("interface-missing", "prefix-undocumented", "cable-missing"):
            self.assertEqual(by_check(slug).count(), before[slug], slug)
        self.assertTrue(by_check("interface-undocumented", name="50").exists())
        self.collect()  # read in full again, and all of it gone
        for slug in slugs:
            self.assertFalse(by_check(slug).exists(), slug)

    def test_unreadable_statuses_and_uplinks_are_left_out(self):
        api = dashboard()
        api.organizations.getOrganizationDevicesAvailabilities.side_effect = api_error(500)
        api.appliance.getOrganizationApplianceUplinkStatuses.side_effect = api_error(500)
        snapshot = self.collect(api)
        self.assertEqual(snapshot.status, "completed")
        self.assertFalse(snapshot.observations.filter(obs_type="device", data__has_key="availability").exists())
        self.assertFalse(snapshot.observations.filter(obs_type="interface", natural_key__name="wan1").exists())
        self.assertFalse(active().exists(), list(active().values_list("name", "message")))
        api = dashboard()
        del api.appliance.getOrganizationApplianceUplinkStatuses.return_value[0]["uplinks"][0]["status"]
        snapshot = self.collect(api)
        self.assertNotIn("oper_status", snapshot.observations.get(natural_key__name="wan1").data)

    def test_endpoint_a_product_lacks_is_not_a_failure(self):
        api = dashboard()
        api.devices.getDeviceLldpCdp.side_effect = api_error(404)
        api.appliance.getNetworkApplianceVlans.side_effect = api_error(400, "VLANs are not enabled for this network")
        snapshot = self.collect(api)
        self.assertNotIn("partial_types", snapshot.scope)
        self.assertTrue(any("getDeviceLldpCdp" in w["message"] for w in snapshot.warnings))

    def test_mask_is_not_guessed(self):
        """A LAN IP whose mask couldn't be read isn't reported as a /32."""
        def api(vlans=None, settings=None):
            result = dashboard()
            result.organizations.getOrganizationDevices.return_value[0]["lanIp"] = "10.1.10.5"
            result.appliance.getNetworkApplianceVlans.configure_mock(**(vlans or {}))
            result.devices.getDeviceManagementInterface.configure_mock(**(settings or {"return_value": {}}))
            return result

        failed = {"side_effect": api_error(500)}
        for kwargs in ({"vlans": failed}, {"settings": failed}):
            snapshot = self.collect(api(**kwargs))
            self.assertFalse(snapshot.observations.filter(obs_type="ip_address").exists(), kwargs)
            self.assertIn("ip_address", snapshot.scope["partial_types"])
        for settings in ({"return_value": {}}, {"side_effect": api_error(404)}):
            snapshot = self.collect(api(settings=settings))
            self.assertEqual(snapshot.observations.get(obs_type="ip_address").natural_key["address"], "10.1.10.5/32")

    def test_job_time_limit_is_not_swallowed(self):
        calls = ("organizations.getOrganizationNetworks", "organizations.getOrganizationDevicesAvailabilities",
                 "switch.getOrganizationSwitchPortsBySwitch", "appliance.getNetworkApplianceVlans",
                 "devices.getDeviceLldpCdp")
        for call in calls:
            with self.subTest(call=call):
                api = dashboard()
                api.configure_mock(**{f"{call}.side_effect": JobTimeoutException("too long")})
                collector = MerakiCollector(self.source)
                with mock.patch("meraki.DashboardAPI", return_value=api), self.assertRaises(JobTimeoutException):
                    collector.run()
                snapshot = self.collect(api)
                self.assertEqual(snapshot.status, "failed")
                self.assertIn("JobTimeoutException", snapshot.errors[0]["message"])


@drift_settings()
class MerakiConnectionTests(MerakiSourceMixin, TestCase):
    def test_key_is_masked_in_errors_and_warnings(self):
        api = dashboard()
        api.switch.getOrganizationSwitchPortsBySwitch.side_effect = Exception("sent mk-key-0001")
        snapshot = self.collect(api)
        self.assertTrue(any("sent [redacted]" in w["message"] for w in snapshot.warnings), snapshot.warnings)
        for call in ("organizations.getOrganization", "organizations.getOrganizationDevices"):
            api = dashboard()
            api.configure_mock(**{f"{call}.side_effect": Exception("sent mk-key-0001")})
            message = self.collect(api).errors[0]["message"]
            self.assertIn("sent [redacted]", message)
        with mock.patch.object(MerakiCollector, "to_observations", side_effect=ValueError("sent mk-key-0001")):
            self.assertEqual(self.collect().errors[0]["message"], "ValueError: sent [redacted]")

    def test_base_url_must_be_https(self):
        for url in ("http://api.meraki.com/api/v1", "api.meraki.com/api/v1", "https://", "https://[bad/api/v1"):
            with self.subTest(url=url):
                self.source.parameters["base_url"] = url
                with mock.patch("meraki.DashboardAPI") as factory, mock.patch("requests.get") as get:
                    ok, message = test_connection(self.source)
                    with self.assertRaisesMessage(CollectorError, "must be a valid address starting with https://"):
                        list_organisations(self.credential, url)
                self.assertFalse(ok)
                self.assertIn("starting with https://", message)
                self.assertNotIn("bad", message)
                factory.assert_not_called()
                get.assert_not_called()

    def test_list_organisations_wraps_any_error(self):
        import http.client

        for error in (http.client.InvalidURL("nope.example.com"), UnicodeError("nope.example.com"),
                      OSError("nope.example.com")):
            with mock.patch("requests.get", side_effect=error):
                with self.assertRaises(CollectorError) as caught:
                    list_organisations(self.credential, "https://nope.example.com/api/v1")
            self.assertNotIn("nope", str(caught.exception))
            self.assertIn("Could not reach the Meraki API", str(caught.exception))

    def test_request_timeout_retries_and_job_limit(self):
        from ..jobs import CollectJob

        for value, expected in ((None, 5), (0, 1), (99, 10), ("x", 5)):
            self.source.parameters["maximum_retries"] = value if value is not None else 5
            with mock.patch("meraki.DashboardAPI", return_value=dashboard()) as factory:
                self.assertTrue(test_connection(self.source)[0])
            self.assertEqual(factory.call_args.kwargs["maximum_retries"], expected)
            self.assertEqual(factory.call_args.kwargs["single_request_timeout"], self.source.timeout)
        with mock.patch.object(CollectJob, "enqueue") as enqueue:
            CollectJob.enqueue_for(self.source)
        # 5 retries of 60 s, one mapped network and its two devices.
        self.assertEqual(enqueue.call_args.kwargs["job_timeout"], 900 + 5 * 60 + 3 * (2 + 3 * 2))
