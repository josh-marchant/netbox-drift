"""Meraki data source end to end: a mocked Dashboard API, collected and processed against a small Meraki site."""
from unittest import mock

from dcim.models import Device, DeviceRole, DeviceType, Interface, Manufacturer, Site
from utilities.testing import TestCase

from ..choices import DeviationStatusChoices as S
from ..collectors import run_collector
from ..engine.processing import process_snapshot
from ..models import Credential, DataSource, Deviation, SiteMapping
from ..secrets import store_secrets
from .utils import drift_settings, no_alert_jobs


def active(**filters):
    return Deviation.objects.filter(status__in=S.ACTIVE, **filters)


def by_check(slug, **filters):
    return active(check_definition__slug=slug, **filters)


class MerakiSite:
    """One mapped Meraki network: a switch (ports 1, 2, 49) and an MX (wan1 plus LAN ports 3 and 4)."""

    def __init__(self):
        self.site = Site.objects.create(name="Meraki Site", slug="meraki-site")
        self.manufacturer = Manufacturer.objects.create(name="Cisco Meraki", slug="cisco-meraki")
        self.ms_type = DeviceType.objects.create(manufacturer=self.manufacturer, model="MS250-48FP", slug="ms250-48fp")
        self.mx_type = DeviceType.objects.create(manufacturer=self.manufacturer, model="MX85", slug="mx85")
        self.role = DeviceRole.objects.create(name="Meraki", slug="meraki")
        self.ms = Device.objects.create(name="ms-01", site=self.site, device_type=self.ms_type, role=self.role,
                                        serial="Q2AA-0001", status="active")
        self.mx = Device.objects.create(name="mx-01", site=self.site, device_type=self.mx_type, role=self.role,
                                        serial="Q2AA-0002", status="active")
        for name in ("1", "2", "49"):
            Interface.objects.create(device=self.ms, name=name, type="1000base-t", enabled=True)
        for name in ("wan1", "3", "4"):
            Interface.objects.create(device=self.mx, name=name, type="1000base-t", enabled=True)


def dashboard():
    """A Dashboard API whose answers match MerakiSite exactly."""
    api = mock.Mock()
    api.organizations.getOrganization.return_value = {"id": "1"}
    api.organizations.getOrganizationNetworks.return_value = [
        {"id": "N_1", "name": "London", "productTypes": ["switch", "appliance"]}]
    api.organizations.getOrganizationDevices.return_value = [
        {"serial": "Q2AA-0001", "name": "ms-01", "model": "MS250-48FP", "networkId": "N_1", "productType": "switch"},
        {"serial": "Q2AA-0002", "name": "mx-01", "model": "MX85", "networkId": "N_1", "productType": "appliance"}]
    api.organizations.getOrganizationDevicesAvailabilities.return_value = [
        {"serial": "Q2AA-0001", "status": "online"}, {"serial": "Q2AA-0002", "status": "online"}]
    api.organizations.getOrganizationDevicesAvailabilitiesChangeHistory.return_value = []
    api.switch.getOrganizationSwitchPortsBySwitch.return_value = [{"serial": "Q2AA-0001", "ports": [
        {"portId": "1", "name": None, "enabled": True},
        {"portId": "2", "name": None, "enabled": True},
        {"portId": "49", "name": None, "enabled": True}]}]
    api.appliance.getNetworkApplianceVlans.return_value = []
    api.appliance.getOrganizationApplianceUplinkStatuses.return_value = [
        {"serial": "Q2AA-0002", "uplinks": [{"interface": "wan1", "ip": "203.0.113.5", "status": "active"}]}]
    api.devices.getDeviceLldpCdp.return_value = {}
    api.wireless.getNetworkWirelessSsids.return_value = []
    return api


@drift_settings()
class MerakiProcessingTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = MerakiSite()

    def setUp(self):
        credential = Credential(name="mk", type="meraki_api_key")
        store_secrets(credential, {"api_key": "mk-key"})
        credential.save()
        self.source = DataSource.objects.create(name="meraki", type="meraki", authoritative=True,
                                                parameters={"organization_id": "1"}, credential=credential)
        SiteMapping.objects.create(data_source=self.source, external_id="N_1", external_name="London",
                                   site=self.fx.site)

    def collect(self, api=None):
        """Run the collector against the mocked API, then process its snapshot."""
        with mock.patch("meraki.DashboardAPI", return_value=api or dashboard()), \
                mock.patch("netbox_drift.ingestion.loader.queue_processing"):
            snapshot = run_collector(self.source)
        with no_alert_jobs():
            process_snapshot(snapshot)
        snapshot.refresh_from_db()
        return snapshot

    # Piece 1: false positives ----------------------------------------------------------------------------------------
    def test_matching_site_raises_nothing(self):
        snapshot = self.collect()
        self.assertEqual(snapshot.status, "completed", snapshot.errors)
        self.assertFalse(active().exists(), list(active().values_list("name", "field", "message")))

    def test_unnamed_port_has_no_description(self):
        """netbox-meraki writes "Meraki switch port N" on unnamed ports: that isn't drift."""
        Interface.objects.filter(device=self.fx.ms, name="1").update(description="Meraki switch port 1")
        api = dashboard()
        api.switch.getOrganizationSwitchPortsBySwitch.return_value[0]["ports"][1]["name"] = "Printer"
        snapshot = self.collect(api)
        port1 = snapshot.observations.get(obs_type="interface", natural_key__name="1")
        self.assertNotIn("description", port1.data)
        self.assertFalse(by_check("interface-fields", name="1").exists())
        port2 = by_check("interface-fields", field="description").get()
        self.assertEqual(port2.field_diffs["description"]["observed"], "Printer")

    def test_appliance_lan_ports_never_missing(self):
        """An MX reports only its uplinks: its LAN ports aren't 'not seen', a switch's unreported port is."""
        api = dashboard()
        api.switch.getOrganizationSwitchPortsBySwitch.return_value[0]["ports"].pop(1)  # port 2 gone
        self.collect(api)
        missing = by_check("interface-missing")
        self.assertEqual({(d.device, d.name) for d in missing}, {(self.fx.ms, "2")})
        mx = DataSource.objects.get(pk=self.source.pk).snapshots.get().observations.get(
            obs_type="device", natural_key__serial="Q2AA-0002")
        self.assertIs(mx.data["interfaces_complete"], False)

    # Piece 2: management interface, IP, MAC and primary IP -----------------------------------------------------------
    def admin(self):
        from users.models import User

        return User.objects.create_superuser(username="mgmt-admin", password="x")

    @staticmethod
    def with_lan_ip(api, ip="10.1.10.5", mac="e0:55:3d:00:00:01"):
        device = api.organizations.getOrganizationDevices.return_value[0]
        device.update(lanIp=ip, mac=mac)
        api.appliance.getNetworkApplianceVlans.return_value = [
            {"id": 10, "name": "Users", "subnet": "10.1.10.0/24", "applianceIp": "10.1.10.1"}]
        return api

    def test_management_interface_created_with_mac_ip_and_primary(self):
        from ..remediation.apply import create_run, execute_run

        self.collect(self.with_lan_ip(dashboard()))
        new = by_check("interface-undocumented").get()
        self.assertEqual(new.name, "Management")
        self.assertTrue(new.proposed_change["fields"]["mgmt_only"])
        self.assertEqual(new.proposed_change["post"], {"create_mac": "e0:55:3d:00:00:01"})
        # The address is its own fix, on the interface the first one creates, applied after it in the same run.
        ip = by_check("ip-undocumented").get()
        self.assertEqual(ip.depends_on, new)
        self.assertEqual(ip.proposed_change["post"], {"primary_of": {"type": "dcim.device", "id": self.fx.ms.pk}})
        run = create_run(self.admin(), [ip, new])
        execute_run(run)
        self.assertEqual(run.status, "completed", run.error)
        ms = Device.objects.get(pk=self.fx.ms.pk)
        self.assertEqual(str(ms.primary_ip4.address), "10.1.10.5/24")
        mgmt = ms.interfaces.get(name="Management")
        self.assertTrue(mgmt.mgmt_only)
        self.assertEqual(str(mgmt.primary_mac_address.mac_address).upper(), "E0:55:3D:00:00:01")
        self.collect(self.with_lan_ip(dashboard()))
        for slug in ("interface-undocumented", "ip-undocumented", "ip-assignment", "mac-undocumented",
                     "device-primary-ip"):
            self.assertFalse(by_check(slug).exists(), slug)

    def test_existing_management_port_matched_and_made_primary(self):
        """NetBox's own mgmt-only port takes the LAN IP whatever it's called; the IP there just isn't primary yet."""
        from ipam.models import IPAddress

        port = Interface.objects.create(device=self.fx.ms, name="mgmt0", type="1000base-t", mgmt_only=True)
        ip = IPAddress.objects.create(address="10.1.10.5/24", assigned_object=port)
        self.collect(self.with_lan_ip(dashboard()))
        self.assertFalse(by_check("interface-undocumented").exists())
        primary = by_check("device-primary-ip").get()
        self.assertEqual(primary.netbox_object, self.fx.ms)
        self.assertEqual(primary.proposed_change["fields"], {"primary_ip4": ip.pk})
        self.assertEqual(primary.message, "Primary IP: not set → 10.1.10.5/24")
        Device.objects.filter(pk=self.fx.ms.pk).update(primary_ip4=ip)
        self.collect(self.with_lan_ip(dashboard()))
        self.assertFalse(by_check("device-primary-ip").exists())

    def test_undocumented_primary_ip_fix_makes_it_primary(self):
        from ..remediation.apply import apply_proposal

        Interface.objects.create(device=self.fx.ms, name="Management", type="other", mgmt_only=True)
        self.collect(self.with_lan_ip(dashboard()))
        new_ip = by_check("ip-undocumented").get()
        self.assertEqual(new_ip.proposed_change["post"], {"primary_of": {"type": "dcim.device", "id": self.fx.ms.pk}})
        self.assertFalse(by_check("device-primary-ip").exists())  # one deviation, one fix
        apply_proposal(new_ip.proposed_change, self.admin())
        self.assertEqual(str(Device.objects.get(pk=self.fx.ms.pk).primary_ip4.address), "10.1.10.5/24")

    # Piece 3: device status ------------------------------------------------------------------------------------------
    @staticmethod
    def ms_offline(api, status="offline", changed_recently=False):
        api.organizations.getOrganizationDevicesAvailabilities.return_value[0]["status"] = status
        api.organizations.getOrganizationDevicesAvailabilitiesChangeHistory.return_value = [
            {"ts": "2026-12-10T09:55:00Z", "device": {"serial": "Q2AA-0001"},
             "details": {"new": [{"name": "status", "value": status}]}}] if changed_recently else []
        return api

    def test_offline_past_the_period_is_reported(self):
        from ..remediation.apply import apply_proposal

        api = self.ms_offline(dashboard())
        self.collect(api)
        history = api.organizations.getOrganizationDevicesAvailabilitiesChangeHistory
        self.assertEqual(history.call_args.kwargs["timespan"], 3600)  # the default period: 60 minutes
        status = by_check("device-fields", field="availability").get()
        self.assertEqual(status.netbox_object, self.fx.ms)
        self.assertEqual(status.proposed_change["fields"], {"status": "offline"})
        self.assertFalse(status.informational)
        apply_proposal(status.proposed_change, self.admin())
        self.collect(self.ms_offline(dashboard()))
        self.assertFalse(by_check("device-fields", field="availability").exists())

    def test_offline_within_the_period_is_not_reported(self):
        self.source.parameters["offline_after_minutes"] = 240
        self.source.save()
        api = self.ms_offline(dashboard(), changed_recently=True)
        self.collect(api)
        history = api.organizations.getOrganizationDevicesAvailabilitiesChangeHistory
        self.assertEqual(history.call_args.kwargs["timespan"], 240 * 60)
        self.assertFalse(by_check("device-fields", field="availability").exists())
        # Dormant is a week without contact: reported even though it changed (offline -> dormant) just now.
        self.collect(self.ms_offline(dashboard(), status="dormant", changed_recently=True))
        self.assertTrue(by_check("device-fields", field="availability").exists())

    def test_status_agreement(self):
        """Back online with NetBox offline is drift; planned kit is left alone either way."""
        Device.objects.filter(pk=self.fx.ms.pk).update(status="offline")
        self.collect()
        back = by_check("device-fields", field="availability").get()
        self.assertEqual(back.proposed_change["fields"], {"status": "active"})
        Device.objects.filter(pk=self.fx.ms.pk).update(status="planned")
        self.collect()
        self.assertFalse(by_check("device-fields", field="availability").exists())
        self.collect(self.ms_offline(dashboard()))
        self.assertFalse(by_check("device-fields", field="availability").exists())

    def test_change_history_unreadable_reports_no_offline(self):
        api = self.ms_offline(dashboard())
        api.organizations.getOrganizationDevicesAvailabilitiesChangeHistory.side_effect = Exception("HTTP 500")
        snapshot = self.collect(api)
        self.assertFalse(by_check("device-fields", field="availability").exists())
        self.assertTrue(any("getOrganizationDevicesAvailabilitiesChangeHistory" in w["message"]
                            for w in snapshot.warnings))

    # Piece 4: device role by product type ----------------------------------------------------------------------------
    def test_role_by_product_type(self):
        from ..remediation.apply import apply_proposal

        self.collect()
        self.assertFalse(by_check("device-fields", field="role").exists())  # no roles set: not compared
        switch_role = DeviceRole.objects.create(name="Access switch", slug="access-switch")
        self.source.parameters["roles"] = {"switch": switch_role.pk, "appliance": self.fx.role.pk}
        self.source.save()
        self.collect()
        role = by_check("device-fields", field="role").get()  # the MX already has its role
        self.assertEqual(role.netbox_object, self.fx.ms)
        self.assertFalse(role.informational)  # the operator's own map, though NetBox owns 'role' by default
        self.assertEqual(role.proposed_change["fields"], {"role": switch_role.pk})
        apply_proposal(role.proposed_change, self.admin())
        self.collect()
        self.assertFalse(by_check("device-fields", field="role").exists())

    def test_new_device_defaults_to_mapped_role(self):
        switch_role = DeviceRole.objects.create(name="Access switch", slug="access-switch")
        self.source.parameters["roles"] = {"switch": switch_role.pk}
        self.source.save()
        api = dashboard()
        api.organizations.getOrganizationDevices.return_value.append(
            {"serial": "Q2AA-0009", "name": "ms-09", "model": "MS250-48FP", "networkId": "N_1",
             "productType": "switch"})
        self.collect(api)
        new = by_check("device-undocumented").get()
        inputs = {i["name"]: i for i in new.proposed_change["required_inputs"]}
        self.assertEqual(inputs["role"]["default"], switch_role.pk)

    # Piece 5: prefix details -----------------------------------------------------------------------------------------
    def users_vlan(self, api=None):
        """The MX's VLAN 10 (10.1.10.0/24), with VLANs 10 and 20 documented at the site."""
        from ipam.models import VLAN

        self.vlan10 = VLAN.objects.create(vid=10, name="Users", site=self.fx.site)
        self.vlan20 = VLAN.objects.create(vid=20, name="Voice", site=self.fx.site)
        api = api or dashboard()
        api.appliance.getNetworkApplianceVlans.return_value = [
            {"id": 10, "name": "Users", "subnet": "10.1.10.0/24", "applianceIp": "10.1.10.1"}]
        return api

    def test_prefix_vlan_and_description(self):
        from ipam.models import Prefix

        from ..remediation.apply import apply_proposal

        api = self.users_vlan()
        prefix = Prefix.objects.create(prefix="10.1.10.0/24", scope=self.fx.site, vlan=self.vlan20)
        self.collect(api)
        vlan = by_check("prefix-fields", field="vlan").get()
        self.assertEqual(vlan.netbox_object, prefix)
        self.assertEqual(vlan.proposed_change["fields"], {"vlan": self.vlan10.pk})
        self.assertFalse(by_check("prefix-fields", field="description").exists())  # blank in NetBox: skipped
        self.assertFalse(by_check("prefix-fields", field="site").exists())
        apply_proposal(vlan.proposed_change, self.admin())
        Prefix.objects.filter(pk=prefix.pk).update(description="Old users")
        self.collect(self.users_vlan_api())
        self.assertFalse(by_check("prefix-fields", field="vlan").exists())
        description = by_check("prefix-fields", field="description").get()
        self.assertTrue(description.informational)  # NetBox owns descriptions by default

    def users_vlan_api(self):
        api = dashboard()
        api.appliance.getNetworkApplianceVlans.return_value = [
            {"id": 10, "name": "Users", "subnet": "10.1.10.0/24", "applianceIp": "10.1.10.1"}]
        return api

    def test_prefix_site_scope(self):
        from dcim.models import Region
        from ipam.models import Prefix

        from ..remediation.apply import apply_proposal

        api = self.users_vlan()
        other = Site.objects.create(name="Elsewhere", slug="elsewhere")
        prefix = Prefix.objects.create(prefix="10.1.10.0/24", scope=other, vlan=self.vlan10)
        self.collect(api)
        site = by_check("prefix-fields", field="site").get()
        self.assertEqual(site.message, "Site scope: Elsewhere → Meraki Site")
        apply_proposal(site.proposed_change, self.admin())
        prefix.refresh_from_db()
        self.assertEqual(prefix.scope, self.fx.site)
        self.collect(self.users_vlan_api())
        self.assertFalse(by_check("prefix-fields", field="site").exists())
        # A region containing the site is the right place too; no scope at all is not.
        region = Region.objects.create(name="UK", slug="uk")
        Site.objects.filter(pk=self.fx.site.pk).update(region=region)
        prefix.scope = region
        prefix.save()
        self.collect(self.users_vlan_api())
        self.assertFalse(by_check("prefix-fields", field="site").exists())
        prefix.scope = None
        prefix.save()
        self.collect(self.users_vlan_api())
        self.assertEqual(by_check("prefix-fields", field="site").get().message, "Site scope: not set → Meraki Site")

    def test_same_subnet_at_two_sites_matches_the_reported_site(self):
        from ipam.models import Prefix

        api = self.users_vlan()
        other = Site.objects.create(name="Elsewhere", slug="elsewhere")
        Prefix.objects.create(prefix="10.1.10.0/24", scope=other)
        here = Prefix.objects.create(prefix="10.1.10.0/24", scope=self.fx.site, vlan=self.vlan10)
        snapshot = self.collect(api)
        self.assertEqual(snapshot.observations.get(obs_type="prefix").matched_id, here.pk)
        self.assertFalse(active(field="ambiguous_identity").exists())

    # Piece 6: SSIDs as Wireless LANs ---------------------------------------------------------------------------------
    @staticmethod
    def with_ssids(api, *ssids):
        api.organizations.getOrganizationNetworks.return_value[0]["productTypes"].append("wireless")
        api.wireless.getNetworkWirelessSsids.return_value = list(ssids)
        return api

    CORP = {"number": 0, "name": "Corp", "enabled": True, "authMode": "8021x-radius", "encryptionMode": "wpa",
            "wpaEncryptionMode": "WPA2 only", "ipAssignmentMode": "Bridge mode", "useVlanTagging": True,
            "vlanId": 10}
    GUEST = {"number": 1, "name": "Guest", "enabled": True, "authMode": "psk", "encryptionMode": "wpa",
             "wpaEncryptionMode": "WPA1 and WPA2", "ipAssignmentMode": "NAT mode"}
    OFF = {"number": 2, "name": "Unconfigured SSID 3", "enabled": False, "authMode": "open"}

    def test_ssid_settings_map_to_netbox(self):
        from ..collectors.meraki import ssid_security, ssid_vlan

        self.assertEqual(ssid_security(self.CORP), ("wpa-enterprise", "aes"))
        self.assertEqual(ssid_security(self.GUEST), ("wpa-personal", "auto"))
        self.assertEqual(ssid_security({"authMode": "open-enhanced"}), ("open", None))
        self.assertEqual(ssid_security({"authMode": "ipsk-without-radius", "wpaEncryptionMode": "WPA3 only"}),
                         ("wpa-personal", "aes"))
        self.assertEqual(ssid_security({"authMode": "psk", "encryptionMode": "wep"}), ("wep", None))
        self.assertEqual(ssid_vlan(self.CORP), 10)
        self.assertIsNone(ssid_vlan(self.GUEST))  # NAT: no site VLAN
        self.assertEqual(ssid_vlan({"defaultVlanId": 30}), 30)
        self.assertIsNone(ssid_vlan({"defaultVlanId": 30, "apTagsAndVlanIds": [{"tags": ["x"], "vlanId": 31}]}))

    def test_undocumented_ssids_created_at_the_site(self):
        from wireless.models import WirelessLAN

        from ..remediation.apply import apply_proposal

        api = self.users_vlan(self.with_ssids(dashboard(), self.CORP, self.GUEST, self.OFF))
        snapshot = self.collect(api)
        self.assertEqual(set(snapshot.observations.filter(obs_type="wireless_lan")
                             .values_list("natural_key__ssid", flat=True)), {"Corp", "Guest"})  # disabled left out
        corp = by_check("wlan-undocumented", name="Corp").get()
        self.assertEqual(corp.proposed_change["fields"], {"ssid": "Corp", "status": "active",
                                                          "auth_type": "wpa-enterprise", "auth_cipher": "aes",
                                                          "vlan": self.vlan10.pk})
        admin = self.admin()
        for deviation in by_check("wlan-undocumented"):
            apply_proposal(deviation.proposed_change, admin)
        self.assertEqual(set(WirelessLAN.objects.filter(_site=self.fx.site).values_list("ssid", flat=True)),
                         {"Corp", "Guest"})
        self.collect(self.users_vlan_api_with(self.CORP, self.GUEST))
        self.assertFalse(by_check("wlan-undocumented").exists())
        self.assertFalse(by_check("wlan-fields").exists())

    def users_vlan_api_with(self, *ssids):
        return self.with_ssids(self.users_vlan_api(), *ssids)

    def test_ssid_settings_differ(self):
        from dcim.models import Region
        from wireless.models import WirelessLAN

        api = self.users_vlan(self.with_ssids(dashboard(), self.CORP, self.GUEST))
        corp = WirelessLAN.objects.create(ssid="Corp", scope=self.fx.site, vlan=self.vlan20, auth_type="wpa-personal",
                                          auth_cipher="aes")
        # Guest is one Wireless LAN for the whole region: matched, its VLAN never compared.
        region = Region.objects.create(name="UK", slug="uk")
        Site.objects.filter(pk=self.fx.site.pk).update(region=region)
        WirelessLAN.objects.create(ssid="Guest", scope=region, vlan=self.vlan20, auth_type="wpa-personal",
                                   auth_cipher="auto")
        # Another site's Corp is never this site's.
        WirelessLAN.objects.create(ssid="Corp", scope=Site.objects.create(name="Elsewhere", slug="elsewhere"))
        self.collect(api)
        self.assertFalse(by_check("wlan-undocumented").exists())
        diffs = {(d.netbox_object.ssid, d.field): d for d in by_check("wlan-fields")}
        self.assertEqual(set(diffs), {("Corp", "vlan"), ("Corp", "auth_type")})
        self.assertEqual(diffs[("Corp", "vlan")].proposed_change["fields"], {"vlan": self.vlan10.pk})
        self.assertEqual(diffs[("Corp", "auth_type")].proposed_change["fields"], {"auth_type": "wpa-enterprise"})
        self.assertEqual(diffs[("Corp", "vlan")].netbox_object, corp)

    def test_management_mask(self):
        """The mask: the MX VLAN containing the address, else the static management settings, else /32."""
        from ..collectors.meraki import MerakiCollector

        collector = MerakiCollector(self.source)
        collector.dashboard = dashboard()
        collector.dashboard.devices.getDeviceManagementInterface.return_value = {
            "wan1": {"usingStaticIp": True, "staticIp": "10.9.0.5", "staticSubnetMask": "255.255.255.0"}}
        vlans = [{"subnet": "10.1.10.0/24"}]
        self.assertEqual(collector.management_address({"serial": "A", "lanIp": "10.1.10.5"}, vlans), "10.1.10.5/24")
        self.assertEqual(collector.management_address({"serial": "B", "lanIp": "10.9.0.5"}, vlans), "10.9.0.5/24")
        self.assertEqual(collector.management_address({"serial": "C", "lanIp": "10.8.0.5"}, vlans), "10.8.0.5/32")
        collector.dashboard.cellularGateway.getDeviceCellularGatewayLan.return_value = {
            "deviceLanIp": "192.168.0.33", "deviceSubnet": "192.168.0.32/27"}
        self.assertEqual(collector.management_address(
            {"serial": "D", "lanIp": "192.168.0.33", "productType": "cellularGateway"}, []), "192.168.0.33/27")

    # Piece 7: VLANs, prefixes and SSIDs no longer reported -----------------------------------------------------------
    def test_removed_vlan_prefix_and_ssid_reported(self):
        from ipam.models import VLAN, Prefix
        from wireless.models import WirelessLAN

        from ..remediation.apply import apply_proposal

        api = self.users_vlan(self.with_ssids(dashboard(), self.CORP))
        prefix = Prefix.objects.create(prefix="10.1.10.0/24", scope=self.fx.site, vlan=self.vlan10)
        corp = WirelessLAN.objects.create(ssid="Corp", scope=self.fx.site, vlan=self.vlan10,
                                          auth_type="wpa-enterprise", auth_cipher="aes")
        switch_only = VLAN.objects.create(vid=30, name="Printers", site=self.fx.site)  # never on the MX
        self.collect(api)
        self.assertFalse(active(check_definition__slug__in=["vlan-missing", "prefix-missing", "wlan-missing"])
                         .exists())
        # The MX's VLAN 10 and the Corp SSID are gone.
        self.collect(self.with_ssids(dashboard()))
        vlan = by_check("vlan-missing").get()
        self.assertEqual(vlan.netbox_object, self.vlan10)
        self.assertEqual(vlan.proposed_change["fields"], {"status": "deprecated"})
        self.assertEqual(by_check("prefix-missing").get().netbox_object, prefix)
        wlan = by_check("wlan-missing").get()
        self.assertEqual(wlan.netbox_object, corp)
        self.assertEqual(wlan.proposed_change["fields"], {"status": "disabled"})
        # VLAN 30 lives only on switches and VLAN 20 was never reported: neither is 'not seen'.
        self.assertFalse(by_check("vlan-missing", netbox_object_id__in=[switch_only.pk, self.vlan20.pk]).exists())
        apply_proposal(wlan.proposed_change, self.admin())
        self.collect(self.with_ssids(dashboard()))
        self.assertFalse(by_check("wlan-missing").exists())  # disabled now: nothing to report

    def test_unreadable_vlans_and_ssids_report_nothing_missing(self):
        from ipam.models import Prefix
        from wireless.models import WirelessLAN

        api = self.users_vlan(self.with_ssids(dashboard(), self.CORP))
        Prefix.objects.create(prefix="10.1.10.0/24", scope=self.fx.site, vlan=self.vlan10)
        WirelessLAN.objects.create(ssid="Corp", scope=self.fx.site, vlan=self.vlan10, auth_type="wpa-enterprise",
                                   auth_cipher="aes")
        self.collect(api)
        api = self.with_ssids(dashboard())
        api.appliance.getNetworkApplianceVlans.side_effect = Exception("HTTP 500")
        api.wireless.getNetworkWirelessSsids.side_effect = Exception("HTTP 500")
        snapshot = self.collect(api)
        self.assertEqual(set(snapshot.scope["partial_types"]), {"vlan", "prefix", "wireless_lan"})
        self.assertFalse(active(check_definition__slug__in=["vlan-missing", "prefix-missing", "wlan-missing"])
                         .exists())
