"""
Add by address: a device that's not in NetBox and that no source can discover (a new switch, firewall or Dell
server). Drift logs in to the address with the chosen credential (a probe, through the same code as collection),
proposes the device from what it reports, then creates it with its management interface, IP and credential
assignment, and collects it at once (engine/collect_now.py) so every other fix is listed together.

The probe sends the credential to the address typed, so it needs the permissions that already allow aiming a
credential at a device: adding credential assignments and running collectors.
"""
from django.db import transaction
from django.utils.text import slugify

from ..choices import DataSourceTypeChoices
from ..collectors import CollectorError

PERMISSIONS = ("netbox_drift.run_datasource",
               "netbox_drift.add_credentialassignment", "dcim.add_device", "dcim.add_interface",
               "ipam.add_ipaddress", "dcim.change_device")
SOURCE_TYPES = DataSourceTypeChoices.TARGETED  # network devices (SSH/SNMP) and Dell iDRAC (Redfish/SNMP)


VIA = {"cli": "SSH", "snmp": "SNMP", "redfish": "Redfish"}


class ProbeError(Exception):
    pass


def missing_permissions(user):
    return [p for p in PERMISSIONS if not user.has_perm(p)]


def _split(credential, *groups):
    return [[credential] if credential.type in group else [] for group in groups]


def probe(source, address, credential, platform=None):
    """
    Log in to `address` the way `source` collects, with `credential` only. Returns what the device reports:
    {hostname, serial, model, vendor, os_version, via, interfaces, mgmt_interface, mgmt_address}. Raises ProbeError.
    """
    from dcim.models import Device

    from ..collectors.base import record_credential_health

    stub = Device(name=address, platform=platform)  # never saved: carries the platform (driver) and a name
    if source.type == DataSourceTypeChoices.DEVICES:
        from ..collectors.devices import CLI_TYPES, SNMP_TYPES, DeviceCollector, driver_for

        collector = DeviceCollector(source)
        collector.addresses = {None: [address]}
        cli, snmp = _split(credential, CLI_TYPES, SNMP_TYPES)
        if cli and driver_for(stub) is None:
            raise ProbeError(f"No collector driver is mapped for platform '{platform or 'none'}'. Choose the "
                             f"device's platform (Drift settings > Network device drivers maps platforms to drivers).")
        try:
            data, error = collector._collect_one(stub, driver_for(stub), cli, snmp)
        finally:
            record_credential_health(collector)
    elif source.type == DataSourceTypeChoices.IDRAC:
        from ..collectors.idrac.collector import REDFISH_TYPES, SNMP_TYPES, IdracCollector

        collector = IdracCollector(source)
        collector.addresses = {None: [address]}
        redfish, snmp = _split(credential, REDFISH_TYPES, SNMP_TYPES)
        try:
            data, error = collector._collect_one(stub, redfish, snmp, light=True)
        finally:
            record_credential_health(collector)
    else:
        raise ProbeError("Choose a network devices or Dell iDRAC data source.")
    if data is None:
        raise ProbeError(error or "No answer.")
    return summarise(source, address, data)


def summarise(source, address, data):
    from . import normalise

    facts = data.get("facts") or {}
    host = normalise.ip_host(address)
    mgmt_interface, mgmt_address = "", ""
    if source.type == DataSourceTypeChoices.IDRAC:
        from ..collectors.idrac.model import BMC_NAME

        bmc = data.get("bmc") or {}
        mgmt_interface, mgmt_address = BMC_NAME, bmc.get("address") or ""
        interfaces = len(data.get("ports") or {})
    else:
        for ip in data.get("ips") or []:
            if normalise.ip_host(ip.get("address")) == host and ip.get("interface"):
                mgmt_interface, mgmt_address = ip["interface"], ip["address"]
                break
        interfaces = len(data.get("interfaces") or {})
    if not mgmt_address or normalise.ip_host(mgmt_address) != host:
        mgmt_address = f"{host}/{'128' if ':' in host else '32'}"
    return {"hostname": str(facts.get("hostname") or "").strip(), "serial": str(facts.get("serial") or "").strip(),
            "model": str(facts.get("model") or "").strip(),
            "vendor": str(facts.get("vendor") or facts.get("manufacturer") or "").strip(),
            "os_version": str(facts.get("os_version") or "").strip(),
            "via": VIA.get(str(data.get("_via", "cli")).lower(), data.get("_via")),
            "interfaces": interfaces, "mgmt_interface": mgmt_interface or "", "mgmt_address": mgmt_address}


def guess_device_type(model):
    """The NetBox device type for a reported model, when exactly one matches (same lookups as undocumented devices)."""
    from dcim.models import DeviceType

    if not model:
        return None
    for lookup in ("model__iexact", "part_number__iexact", "slug__iexact", "model__iendswith"):
        hits = list(DeviceType.objects.filter(**{lookup: model})[:2])
        if len(hits) == 1:
            return hits[0]
    return None


def guess_manufacturer(vendor):
    from dcim.models import Manufacturer

    if not vendor:
        return None
    first = vendor.split()[0]
    return (Manufacturer.objects.filter(name__iexact=vendor).first() or
            Manufacturer.objects.filter(name__istartswith=first).first())


def guess_role(name):
    """The role from the hostname rules in Drift settings (as for undocumented devices), or None."""
    import re

    from dcim.models import DeviceRole

    from ..models import DriftSettings

    for pattern in DriftSettings.load().role_patterns or []:
        try:
            if name and re.search(pattern.get("regex", ""), name, re.I):
                role = DeviceRole.objects.filter(slug=pattern.get("role")).first()
                if role:
                    return role
        except re.error:
            continue
    return None


def guess_site(address):
    """The site of the most specific NetBox prefix containing the address, if it has one."""
    from ipam.models import Prefix

    from . import normalise

    host = normalise.ip_host(address)
    if not host:
        return None
    for prefix in Prefix.objects.filter(prefix__net_contains_or_equals=host, _site__isnull=False).select_related(
            "_site").order_by("-prefix__net_mask_length")[:1]:
        return prefix._site
    return None


def existing_device(serial, name, address):
    """A NetBox device that is already this one: same serial, same name, or the address assigned to it."""
    from dcim.models import Device
    from ipam.models import IPAddress

    from . import normalise

    if serial:
        hit = Device.objects.filter(serial__iexact=serial).first()
        if hit:
            return hit, "serial"
    if name:
        hit = Device.objects.filter(name__iexact=name).first()
        if hit:
            return hit, "name"
    host = normalise.ip_host(address)
    if host:
        for ip in IPAddress.objects.filter(address__net_host=host):
            device = getattr(ip.assigned_object, "device", None)
            if device is not None:
                return device, "IP address"
    return None, ""


def create_device(*, source, credential, address, name, serial, site, role, status, platform=None,
                  device_type=None, new_type=None, mgmt_interface="", mgmt_address="", assign_credential=True,
                  tenant=None, tags=()):
    """
    Create the device, its management interface and IP (primary for a network device, out-of-band for a server)
    and, optionally, a credential assignment for it. One transaction; the caller's request context records it in
    the change log. `new_type`: {"manufacturer": Manufacturer, "model": str, "part_number": str} to create a basic
    device type instead of using `device_type`.
    """
    from dcim.choices import InterfaceTypeChoices
    from dcim.models import Device, DeviceType, Interface
    from extras.models import CustomField
    from ipam.models import IPAddress

    from ..models import CredentialAssignment
    from . import normalise

    server = source.type == DataSourceTypeChoices.IDRAC
    with transaction.atomic():
        if new_type:
            model = new_type["model"]
            device_type = DeviceType.objects.filter(manufacturer=new_type["manufacturer"], model=model).first()
            if device_type is None:
                slug = slugify(model)[:100] or "device"
                if DeviceType.objects.filter(manufacturer=new_type["manufacturer"], slug=slug).exists():
                    slug = f"{slug}-{new_type['manufacturer'].slug}"[:100]
                device_type = DeviceType(manufacturer=new_type["manufacturer"], model=model, slug=slug,
                                         part_number=new_type.get("part_number") or "")
                device_type.full_clean()
                device_type.save()
        device = Device(name=name or None, device_type=device_type, role=role, site=site, status=status,
                        platform=platform, serial=serial or "", tenant=tenant)
        # As NetBox's own add form does. (Device.populate_custom_field_defaults() is gone in NetBox 4.7.)
        device.custom_field_data = CustomField.objects.get_defaults_for_model(Device)
        device.full_clean()
        device.save()
        if tags:
            device.tags.set(tags)
        interface_name = mgmt_interface or ("iDRAC" if server else "Management")
        interface = Interface.objects.filter(device=device, name=interface_name).first()  # from the type's templates
        if interface is None:
            interface = Interface(device=device, name=interface_name, type=InterfaceTypeChoices.TYPE_1GE_FIXED
                                  if server else InterfaceTypeChoices.TYPE_VIRTUAL, mgmt_only=server)
            interface.full_clean()
            interface.save()
        # An address already in IPAM and assigned to nothing (from a scan, or left by a deleted device) is reused.
        ip = IPAddress.objects.filter(address__net_host=normalise.ip_host(mgmt_address), vrf__isnull=True,
                                      assigned_object_id__isnull=True).first()
        if ip is None:
            ip = IPAddress(address=mgmt_address, status="active")
        ip.assigned_object = interface
        ip.full_clean()
        ip.save()
        if server:
            device.oob_ip = ip
        elif ":" in mgmt_address:
            device.primary_ip6 = ip
        else:
            device.primary_ip4 = ip
        device.save()
        if assign_credential and credential is not None:
            CredentialAssignment.objects.create(credential=credential, scope=device)
    return device


def check_probe_inputs(source, credential, platform):
    """Problems with the chosen source/credential/platform before logging in, or ''."""
    if source.type not in SOURCE_TYPES:
        return "Choose a network devices or Dell iDRAC data source."
    if source.type == DataSourceTypeChoices.DEVICES:
        from ..collectors.devices import CLI_TYPES, SNMP_TYPES

        if credential.type not in CLI_TYPES + SNMP_TYPES:
            return f"{credential} is a {credential.get_type_display()} credential: network devices use SSH or SNMP."
        if credential.type in CLI_TYPES and platform is None:
            return "Choose the device's platform: it picks how Drift talks to it over SSH."
    else:
        from ..collectors.idrac.collector import REDFISH_TYPES, SNMP_TYPES

        if credential.type not in REDFISH_TYPES + SNMP_TYPES:
            return (f"{credential} is a {credential.get_type_display()} credential: iDRACs use HTTP basic (Redfish) "
                    f"or SNMP.")
    return ""


__all__ = ("CollectorError", "ProbeError", "check_probe_inputs", "create_device", "existing_device",
           "guess_device_type", "guess_manufacturer", "missing_permissions", "probe")
