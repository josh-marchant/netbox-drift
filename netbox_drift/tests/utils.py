"""Synthetic fixtures shared by the test suite. No real inventory is used."""
import base64
import os
from unittest import mock

from django.conf import settings
from django.test import override_settings

from dcim.models import Device, DeviceRole, DeviceType, Interface, Manufacturer, Platform, Site
from ipam.models import VLAN, IPAddress, Prefix

TEST_KEK = base64.b64encode(b"k" * 32).decode()
TEST_KEK_2 = base64.b64encode(b"n" * 32).decode()


def drift_settings(**overrides):
    """override_settings for PLUGINS_CONFIG['netbox_drift'] (merged with the current config)."""
    config = {k: dict(v) if isinstance(v, dict) else v for k, v in settings.PLUGINS_CONFIG.items()}
    config["netbox_drift"] = {**config.get("netbox_drift", {}), "kek": {"1": TEST_KEK}, "kek_current": "1",
                              "ingest_require_https": False, "missing_grace_snapshots": 1, **overrides}
    return override_settings(PLUGINS_CONFIG=config)


def no_alert_jobs():
    """Snapshot processing schedules alert jobs; tests that do not exercise alerting stub it out."""
    return mock.patch("netbox_drift.alerts.dispatch.schedule_immediate", return_value=None)


class Fixtures:
    """Builds a small synthetic site: two switches, interfaces, VLANs, IPs and a prefix."""

    def __init__(self, suffix=""):
        s = suffix
        self.site = Site.objects.create(name=f"Test Site{s}", slug=f"test-site{s}")
        self.site_b = Site.objects.create(name=f"Other Site{s}", slug=f"other-site{s}")
        self.manufacturer = Manufacturer.objects.create(name=f"Acme{s}", slug=f"acme{s}")
        self.device_type = DeviceType.objects.create(manufacturer=self.manufacturer, model=f"SW-48{s}",
                                                     slug=f"sw-48{s}", part_number=f"PN-48{s}")
        self.device_type_2 = DeviceType.objects.create(manufacturer=self.manufacturer, model=f"SW-24{s}",
                                                       slug=f"sw-24{s}")
        self.role = DeviceRole.objects.create(name=f"Access{s}", slug=f"access{s}")
        self.platform = Platform.objects.create(name=f"Dell OS10 10.5.4.3{s}", slug=f"dellos10{s}")
        self.sw1 = Device.objects.create(name=f"sw1{s}", site=self.site, device_type=self.device_type, role=self.role,
                                         platform=self.platform, serial=f"AAA111{s}".upper(), status="active")
        self.sw2 = Device.objects.create(name=f"sw2{s}", site=self.site, device_type=self.device_type, role=self.role,
                                         platform=self.platform, serial=f"BBB222{s}".upper(), status="active")
        self.vlan10 = VLAN.objects.create(vid=10, name="USERS", site=self.site)
        self.vlan20 = VLAN.objects.create(vid=20, name="VOICE", site=self.site)
        self.prefix = Prefix.objects.create(prefix="10.10.0.0/24")
        self.ifaces = {}
        for device in (self.sw1, self.sw2):
            for name, kind in (("ethernet1/1/1", "1000base-t"), ("ethernet1/1/2", "1000base-t"),
                               ("ethernet1/1/3", "1000base-t"), ("vlan10", "virtual")):
                self.ifaces[(device.name, name)] = Interface.objects.create(
                    device=device, name=name, type=kind, enabled=True, mtu=1500 if kind != "virtual" else None)
        sw1_e1 = self.ifaces[(self.sw1.name, "ethernet1/1/1")]
        sw1_e1.mode = "access"
        sw1_e1.untagged_vlan = self.vlan10
        sw1_e1.description = "uplink"
        sw1_e1.save()
        self.ip1 = IPAddress.objects.create(address="10.10.0.1/24", status="active",
                                            assigned_object=self.ifaces[(self.sw1.name, "vlan10")])
        self.ip2 = IPAddress.objects.create(address="10.10.0.2/24", status="active",
                                            assigned_object=self.ifaces[(self.sw2.name, "vlan10")])
        self.sw1.primary_ip4 = self.ip1
        self.sw1.save()

    def iface(self, device, name):
        return self.ifaces[(device.name, name)]


def device_envelope(fx, key="run-1", complete=True, mutate=None, include_sw2=True, object_types=None):
    """An envelope that matches the fixtures exactly unless mutate(observations) changes it."""
    observations = []
    for index, device in enumerate([fx.sw1] + ([fx.sw2] if include_sw2 else [])):
        ref = f"d{index}"
        observations.append({"type": "device", "ref": ref, "key": {"serial": device.serial},
                             "data": {"hostname": device.name, "model": fx.device_type.model,
                                      "platform": fx.platform.slug, "os_version": "10.5.4.3"}})
        for iname in ("ethernet1/1/1", "ethernet1/1/2", "ethernet1/1/3", "vlan10"):
            iface = fx.iface(device, iname)
            data = {"enabled": True, "oper_status": "up", "description": iface.description}
            if iface.mtu:
                data["mtu"] = iface.mtu
            if iface.mode == "access":
                data.update(mode="access", untagged_vlan=iface.untagged_vlan.vid, tagged_vlans=[])
            observations.append({"type": "interface", "ref": f"{ref}-{iname}", "parent": ref,
                                 "key": {"name": iname}, "data": data})
        ip = fx.ip1 if device == fx.sw1 else fx.ip2
        observations.append({"type": "ip_address", "parent": f"{ref}-vlan10", "key": {"address": str(ip.address)},
                             "data": {"status": "active"}})
        for vlan in (fx.vlan10, fx.vlan20):
            observations.append({"type": "vlan", "parent": ref, "key": {"vid": vlan.vid},
                                 "data": {"name": vlan.name}})
    if mutate:
        mutate(observations)
    return {
        "schema_version": "1.0",
        "idempotency_key": key,
        "collected_at": "2026-11-23T02:00:14Z",
        "scope": {"sites": [fx.site.slug],
                  "object_types": object_types or ["device", "interface", "ip_address", "vlan", "neighbor"],
                  "complete": complete},
        "observations": observations,
    }


def find(observations, obs_type, **key):
    for obs in observations:
        if obs["type"] == obs_type and all(obs["key"].get(k) == v for k, v in key.items()):
            return obs
    raise KeyError(f"{obs_type} {key}")


def ingest_and_process(source, envelope):
    from ..engine.processing import process_snapshot
    from ..ingestion.loader import create_snapshot

    snapshot, _ = create_snapshot(source, envelope)
    with no_alert_jobs():
        process_snapshot(snapshot)
    snapshot.refresh_from_db()
    return snapshot


def make_source(name="Test feed", authoritative=True, **kwargs):
    from ..models import DataSource

    return DataSource.objects.create(name=name, type=kwargs.pop("type", "external"), authoritative=authoritative,
                                     **kwargs)


def env_kek():
    return os.environ.get("DRIFT_KEK")
