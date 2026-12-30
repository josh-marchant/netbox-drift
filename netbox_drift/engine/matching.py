"""
Identity matching: observation -> NetBox object.

Top-level objects are matched in priority order, stopping at the first unique hit: explicit link, serial held by one
device, the plugin's own previous match, management IP, hostname (the full name first, then normalised), MAC.
After the serial step, a device whose NetBox serial differs from the reported one is passed over when another device
in the same snapshot reports that serial: that box is accounted for, so this is a different one (a Meraki AP given an
address NetBox has on a switch). A NetBox serial no device reports still matches, and is raised as a field mismatch.
VMs: explicit link, serial (the vCenter instance or BIOS UUID), previous match, name (within the cluster first),
adapter MAC. A VM whose serial is the UUID of another reported VM is that one, so a re-used name doesn't match it.
Child objects are matched within their already-matched parent. Two or more candidates at one step is "ambiguous":
the caller raises a compliance deviation instead of guessing. Ports reported under an OS name ("alias", e.g. ESXi
vmnic2) are matched to the physical port by MAC, label or the cable to the switch port LLDP/CDP reports. Ports reported
under a hardware name NetBox may not use (iDRAC FQDDs such as NIC.Slot.1-1, with "names" listing what else they may be
called) are matched by name, then MAC, then those names, then the cable; their labels are never read or written.
"""
import re
from collections import Counter
from dataclasses import dataclass, field

from django.contrib.contenttypes.models import ContentType
from django.db.models import Q

from ..choices import DataSourceTypeChoices
from . import identity, normalise


@dataclass
class MatchResult:
    obj: object = None
    method: str = ""
    candidates: list = field(default_factory=list)
    passed_over: list = field(default_factory=list)  # IP addresses not matched: another device's, in another VRF

    @property
    def ambiguous(self):
        return self.obj is None and len(self.candidates) > 1


# Interface names an operating system gives a physical port (ESXi vmnicN; VMkernel and USB NICs are never ports).
ALIAS_NAME = re.compile(r"^(vmnic|vmk|vusb)\d+$", re.I)


def kept_as_port(interface, alias=None):
    """An OS-named interface (vmnicN) chosen as the adapter's port: it carries its own name as label."""
    name = str(interface.name or "")
    return (str(getattr(interface, "type", "")) not in ("virtual", "lag", "bridge") and name.lower().startswith("vmnic")
            and (interface.label or "").strip().lower() == name.lower()
            and (alias is None or name.lower() == str(alias).lower()))


def is_adapter_record(interface):
    """An interface recording an OS-named physical adapter (vmnicN), as opposed to vmk/vusb/virtual ones."""
    return (str(getattr(interface, "type", "")) not in ("virtual", "lag", "bridge")
            and str(interface.name or "").lower().startswith("vmnic"))


def is_port_candidate(interface):
    """A NetBox interface that can be a server's physical network port (not virtual/LAG/management/OS-named)."""
    return (str(getattr(interface, "type", "")) not in ("virtual", "lag", "bridge")
            and not getattr(interface, "mgmt_only", False) and not ALIAS_NAME.match(interface.name or ""))


def _unique(queryset_or_list, method):
    items = list(dict.fromkeys(queryset_or_list))  # de-duplicate while keeping order
    if len(items) == 1:
        return MatchResult(items[0], method)
    if len(items) > 1:
        return MatchResult(None, method, items)
    return None


def _field(obs, name):
    key, data = obs.natural_key or {}, obs.data or {}
    value = key.get(name)
    return value if value not in (None, "") else data.get(name)


def _device_names():
    from dcim.models import Device

    return Device.objects.exclude(name__isnull=True).exclude(name="").values_list("pk", "name")


class InterfaceIndex:
    """
    A device's or VM's interfaces by normalised name. NetBox can hold names that normalise alike (Gi0/1 and
    GigabitEthernet0/1): the one spelt as asked for wins, and without one the name is ambiguous.
    """

    def __init__(self, interfaces, normaliser):
        self._all, self._normaliser, self._by_name = list(interfaces), normaliser, {}
        for interface in self._all:
            self._by_name.setdefault(normaliser(interface.name), []).append(interface)

    def values(self):
        return list(self._all)

    def named(self, name):
        """Every interface the name can mean."""
        hits = self._by_name.get(self._normaliser(name), [])
        if len(hits) > 1:
            text = str(name or "").strip()
            exact = [i for i in hits if i.name == text] or [i for i in hits if i.name.lower() == text.lower()]
            return exact or list(hits)
        return list(hits)

    def get(self, name):
        """The one interface with this name, or None."""
        hits = self.named(name)
        return hits[0] if len(hits) == 1 else None


def _owner(assigned):
    """The device or VM an IP address's assigned interface belongs to, or None."""
    return getattr(assigned, "device", None) or getattr(assigned, "virtual_machine", None)


def _same_owner(a, b):
    """The same device or VM, or members of the same stack."""
    if a is None or b is None or type(a) is not type(b):
        return False
    stack = getattr(a, "virtual_chassis_id", None)
    return a.pk == b.pk or (stack is not None and stack == getattr(b, "virtual_chassis_id", None))


class Matcher:
    """Caches lookups for one snapshot's processing run."""

    def __init__(self, data_source, exclude_snapshot=None):
        self.data_source = data_source
        # Azure's VNets are separate networks: the same address in another VRF, or in none, on another VM is a different
        # one. Reported without a VRF ("vrf": ""), it's one in the global table.
        self.vrfs_apart = getattr(data_source, "type", None) == DataSourceTypeChoices.AZURE
        self.exclude_snapshot = exclude_snapshot
        self._previous = None
        self._previous_objects = {}
        self._device_names = None
        self._serials = None
        self._reported = None
        self._reported_vm_uuids = None
        self._interfaces = {}
        self.aliases = {}  # (device pk, normalised OS name) -> matched physical port (None when not identified)
        self._mac_ports = {}
        self._vm_interfaces = {}

    # Previous matches recorded by the plugin for this source (plugin data, never written to NetBox).
    def _load_previous(self):
        """One query: key -> matched object from the source's latest completed snapshot."""
        from ..models import Observation, Snapshot

        self._previous = {}
        # Full runs only: an onboarding run collected one device, so it would hide every other device's matches.
        latest = (Snapshot.objects.filter(data_source=self.data_source, status="completed", purpose="full")
                  .exclude(pk=self.exclude_snapshot).order_by("-started").values_list("pk", flat=True).first())
        if latest is None:
            return
        rows = (Observation.objects.filter(in_snapshot_id=latest, matched_id__isnull=False)
                .exclude(match_method__in=("", "ambiguous")).values_list("key_str", "matched_type_id", "matched_id"))
        for key_str, ct_id, obj_id in rows:
            self._previous[(key_str, ct_id)] = obj_id

    def previous_match(self, obs, model):
        if self._previous is None:
            self._load_previous()
        ct = ContentType.objects.get_for_model(model)
        prior = self._previous.get((obs.key_str, ct.pk))
        if not prior:
            return None
        if ct.pk not in self._previous_objects:
            ids = [obj_id for (_, ct_id), obj_id in self._previous.items() if ct_id == ct.pk]
            self._previous_objects[ct.pk] = model.objects.in_bulk(ids)
        return self._previous_objects[ct.pk].get(prior)

    # Devices ------------------------------------------------------------------------------------------------------
    def _load_reported(self):
        """What identifies the devices this snapshot reports: (upper-case serials, full host names)."""
        from ..models import Observation

        if self._reported is None:
            serials, names = set(), set()
            if self.exclude_snapshot:
                rows = Observation.objects.filter(in_snapshot_id=self.exclude_snapshot, obs_type="device") \
                    .values_list("natural_key", "data")
                for key, data in rows:
                    both = {**(data or {}), **{k: v for k, v in (key or {}).items() if v not in (None, "")}}
                    if both.get("serial"):
                        serials.add(str(both["serial"]).strip().upper())
                    names.add(normalise.full_hostname(both.get("hostname") or both.get("name")))
            self._reported = serials, names - {""}
        return self._reported

    def reported_serials(self):
        """Upper-cased serials of the devices this snapshot reports."""
        return self._load_reported()[0]

    def another_box(self, device, serial):
        """`device` has its own serial, not `serial`, and this snapshot reports that device under it."""
        own = str(getattr(device, "serial", "") or "").strip().upper()
        return bool(serial and own and own != str(serial).strip().upper() and own in self.reported_serials())

    def another_name(self, device, full):
        """`device` has the same name in another domain, which this snapshot reports too (sw1.london, sw1.paris)."""
        known = normalise.full_hostname(device.name)
        return known != full and "." in known and "." in full and known in self._load_reported()[1]

    def named_devices(self, name):
        """
        Groups of device primary keys the name can mean, best first: the devices with that full name, then those
        whose normalised name (no domain) is the same. With several of those, one in another domain is left out.
        """
        full, short = normalise.full_hostname(name), normalise.hostname(name)
        if not short:
            return
        if self._device_names is None:
            self._device_names = {}, {}
            for pk, value in _device_names():
                self._device_names[0].setdefault(normalise.full_hostname(value), []).append(pk)
                self._device_names[1].setdefault(normalise.hostname(value), []).append(
                    (pk, normalise.full_hostname(value)))
        exact = self._device_names[0].get(full, [])
        if exact:
            yield exact
        alike = self._device_names[1].get(short, [])
        if len(alike) > 1 and "." in full:
            alike = [(pk, known) for pk, known in alike if known == full or "." not in known] or alike
        if alike:
            yield [pk for pk, _ in alike]

    def match_device(self, obs):
        from dcim.models import Device, MACAddress
        from ipam.models import IPAddress

        hit = _unique(identity.matches(Device, self.data_source, _field(obs, "external_id")), "explicit")
        if hit:
            return hit
        serial, by_serial = str(_field(obs, "serial") or "").strip(), None
        if serial:
            if self._serials is None:
                self._serials = {}
                for pk, value in Device.objects.exclude(serial="").values_list("pk", "serial"):
                    self._serials.setdefault(value.strip().upper(), []).append(pk)
            pks = self._serials.get(serial.upper(), [])
            by_serial = _unique(list(Device.objects.filter(pk__in=pks)), "serial") if pks else None
        if by_serial and by_serial.obj is not None:
            return by_serial
        previous = self.previous_match(obs, Device) if obs.pk else None
        if previous is not None and not self.another_box(previous, serial):
            return MatchResult(previous, "previous")
        if by_serial:
            return by_serial

        mgmt = normalise.ip_host(_field(obs, "management_ip"))
        if mgmt:
            devices = []
            for ip in IPAddress.objects.filter(address__net_host=mgmt).select_related("assigned_object_type"):
                obj = ip.assigned_object
                device = getattr(obj, "device", None)
                if device is not None:
                    devices.append(device)
            devices += list(Device.objects.filter(Q(primary_ip4__address__net_host=mgmt) |
                                                  Q(primary_ip6__address__net_host=mgmt) |
                                                  Q(oob_ip__address__net_host=mgmt)))
            hit = _unique([d for d in devices if not self.another_box(d, serial)], "management_ip")
            if hit:
                return hit

        host = _field(obs, "hostname") or _field(obs, "name")
        full = normalise.full_hostname(host)
        for pks in self.named_devices(host):
            hit = _unique([d for d in Device.objects.filter(pk__in=pks) if not self.another_box(d, serial)
                           and not self.another_name(d, full)], "hostname")
            if hit:
                return hit

        mac = normalise.mac(_field(obs, "mac"))
        if mac:
            devices = [getattr(m.assigned_object, "device", None) for m in MACAddress.objects.filter(mac_address=mac)]
            hit = _unique([d for d in devices if d is not None and not self.another_box(d, serial)], "mac")
            if hit:
                return hit
        return MatchResult()

    # Virtualisation -----------------------------------------------------------------------------------------------
    def match_cluster(self, obs):
        from virtualization.models import Cluster

        hit = _unique(identity.matches(Cluster, self.data_source, _field(obs, "external_id")), "explicit")
        if hit:
            return hit
        name = _field(obs, "name")
        if name:
            hit = _unique(Cluster.objects.filter(name__iexact=name), "name")
            if hit:
                return hit
        return MatchResult()

    def reported_vm_uuids(self):
        """How many of the VMs this snapshot reports have each UUID (lower case)."""
        from ..models import Observation

        if self._reported_vm_uuids is None:
            self._reported_vm_uuids = Counter()
            if self.exclude_snapshot:
                for key, data in Observation.objects.filter(in_snapshot_id=self.exclude_snapshot,
                                                            obs_type="virtual_machine") \
                        .values_list("natural_key", "data"):
                    both = [{**(data or {}), **(key or {})}.get(k) for k in ("instance_uuid", "bios_uuid")]
                    self._reported_vm_uuids.update({str(u).lower() for u in both if u})
        return self._reported_vm_uuids

    def another_vm(self, vm, uuids):
        """`vm`'s serial is a UUID this snapshot reports for another VM, not one of `uuids`."""
        own = str(vm.serial or "").strip().lower()
        return bool(uuids and own and own not in uuids and self.reported_vm_uuids()[own])

    def match_virtual_machine(self, obs, cluster=None):
        from virtualization.models import VirtualMachine

        hit = _unique(identity.matches(VirtualMachine, self.data_source, _field(obs, "external_id"),
                                       _field(obs, "instance_uuid")), "explicit")
        if hit:
            return hit
        # The VM's serial records its instance UUID (or, in some NetBox installations, its BIOS UUID, which copied VMs
        # share: then it says nothing on its own).
        instance, bios = (str(_field(obs, k) or "").strip().lower() for k in ("instance_uuid", "bios_uuid"))
        for uuid in (instance, bios if self.reported_vm_uuids()[bios] < 2 else ""):
            hit = _unique(VirtualMachine.objects.filter(serial__iexact=uuid), "serial") if uuid else None
            if hit and hit.obj is not None:
                return hit
        uuids = [u for u in (instance, bios) if u]
        previous = self.previous_match(obs, VirtualMachine) if obs.pk else None
        if previous is not None and not self.another_vm(previous, uuids):
            return MatchResult(previous, "previous")
        name = _field(obs, "name")
        if name:
            named = [vm for vm in VirtualMachine.objects.filter(name__iexact=name) if not self.another_vm(vm, uuids)]
            if cluster is not None:
                scoped = _unique([vm for vm in named if vm.cluster_id == cluster.pk], "name")
                if scoped:
                    return scoped
            hit = _unique(named, "name")
            if hit:
                return hit
        # No name to go by either: a UUID several VMs have, then the MAC address of any of its network adapters.
        if uuids:
            serial = Q()
            for uuid in uuids:
                serial |= Q(serial__iexact=uuid)
            hit = _unique(VirtualMachine.objects.filter(serial), "serial")
            if hit:
                return hit
        macs = getattr(obs, "_child_macs", None)
        if macs:
            from virtualization.models import VMInterface

            owners = VMInterface.objects.filter(primary_mac_address__mac_address__in=sorted(macs)) \
                .values_list("virtual_machine_id", flat=True)
            hit = _unique([vm for vm in VirtualMachine.objects.filter(pk__in=list(owners))
                           if not self.another_vm(vm, uuids)], "mac")
            if hit:
                return hit
        return MatchResult()

    # Children -----------------------------------------------------------------------------------------------------
    def device_interfaces(self, device):
        if device.pk not in self._interfaces:
            from dcim.models import Interface

            self._interfaces[device.pk] = InterfaceIndex(
                Interface.objects.filter(device=device).select_related(
                    "lag", "untagged_vlan", "primary_mac_address", "cable", "vrf").prefetch_related("tagged_vlans"),
                normalise.interface_name)
        return self._interfaces[device.pk]

    def vm_interfaces(self, vm):
        if vm.pk not in self._vm_interfaces:
            from virtualization.models import VMInterface

            self._vm_interfaces[vm.pk] = InterfaceIndex(
                VMInterface.objects.filter(virtual_machine=vm).select_related("primary_mac_address"),
                lambda name: str(name or "").lower())
        return self._vm_interfaces[vm.pk]

    def match_child(self, obs, parent):
        """Match a child observation within its matched parent (Device, VM, Interface...)."""
        from dcim.models import Device, Interface, InventoryItem, MACAddress, Module
        from ipam.models import VLAN, IPAddress, Prefix, Service
        from virtualization.models import VirtualDisk, VirtualMachine, VMInterface

        t = obs.obs_type
        device = parent if isinstance(parent, Device) else getattr(parent, "device", None)
        vm = parent if isinstance(parent, VirtualMachine) else getattr(parent, "virtual_machine", None)

        if t == "interface" and device is not None:
            if (obs.data or {}).get("alias"):
                return self.match_alias_port(obs, device)
            name = _field(obs, "name")
            interfaces = self.device_interfaces(device)
            hits = interfaces.named(name)
            if len(hits) > 1:
                return MatchResult(None, "name", hits)
            obj = hits[0] if hits else None
            if obj is None and device.virtual_chassis_id and device.vc_position and device.vc_position != 1 \
                    and normalise.stack_unit(name) == device.vc_position:
                # A stack member whose ports kept the device type's unit-1 names (Hu1/0/1 on member 2, which the
                # switch calls Hu2/0/1): on this member, that name can only be this port.
                obj = interfaces.get(normalise.unit_one(name))
            if obj is None and (obs.data or {}).get("names"):
                return self.match_hardware_port(obs, device)
            if obj is None and (obs.data or {}).get("mgmt_only"):
                return self.match_management_port(device, interfaces)
            return MatchResult(obj, "name") if obj else MatchResult()
        if t == "vm_interface" and vm is not None:
            interfaces = self.vm_interfaces(vm)
            hit = _unique(interfaces.named(_field(obs, "name")), "name")
            if hit:
                return hit
            # Naming conventions differ ("Network adapter 1" in vCenter, "vNIC 1 (Production)" in NetBox): the MAC
            # address is the stable identity of a virtual NIC.
            mac = normalise.mac(_field(obs, "mac"))
            if mac:
                by_mac = [i for i in interfaces.values()
                          if i.primary_mac_address and normalise.mac(i.primary_mac_address.mac_address) == mac]
                hit = _unique(by_mac, "mac")
                if hit:
                    return hit
            return MatchResult()
        if t == "virtual_disk" and vm is not None:
            hit = _unique(VirtualDisk.objects.filter(virtual_machine=vm, name__iexact=_field(obs, "name")), "name")
            return hit or MatchResult()
        if t == "module" and device is not None:
            serial = _field(obs, "serial")
            if serial:
                hit = _unique(Module.objects.filter(device=device, serial__iexact=serial), "serial")
                if hit:
                    return hit
            bay_kind = _field(obs, "bay_kind")
            if bay_kind:  # reported by kind of bay and slot number (iDRAC): NetBox's bay names vary
                from .hardware import resolve_bay

                bay, _ = resolve_bay(device, bay_kind, _field(obs, "slot"))
                if bay is not None:
                    hit = _unique(Module.objects.filter(module_bay=bay), "bay")
                    return hit or MatchResult()
                return MatchResult()  # the install fix adds the bay, or lets someone pick it
            else:
                bay = _field(obs, "bay") or _field(obs, "name")
                if bay:
                    hit = _unique(Module.objects.filter(device=device, module_bay__name__iexact=bay), "bay")
                    if hit:
                        return hit
                return MatchResult()
        if t == "inventory_item" and device is not None:
            name = _field(obs, "name")
            if name:
                hit = _unique(InventoryItem.objects.filter(device=device, name__iexact=name), "name")
                if hit:
                    return hit
            serial = _field(obs, "serial")
            if serial:
                hit = _unique(InventoryItem.objects.filter(device=device, serial__iexact=serial), "serial")
                if hit:
                    return hit
            return MatchResult()
        if t in ("ip_address", "arp_entry", "dns_record", "scan_host"):
            host = normalise.ip_host(_field(obs, "address"))
            if not host:
                return MatchResult()
            qs = IPAddress.objects.filter(address__net_host=host).select_related("vrf")
            vrf = _field(obs, "vrf")
            apart = self.vrfs_apart
            if "vrf" in (obs.natural_key or {}):
                scoped = qs.filter(vrf__name__iexact=vrf) if vrf else qs.filter(vrf__isnull=True)
                if scoped.exists():
                    qs = scoped
                elif vrf or apart:
                    # Not recorded in that VRF: the address may be recorded without one, on nothing, or on this
                    # device. The same address on another device in another VRF is a different one.
                    known = list(qs)
                    qs = [ip for ip in known if _same_owner(_owner(ip.assigned_object), device or vm) or (
                        (ip.vrf_id is None and ip.assigned_object is None) if apart else
                        (ip.vrf_id is None or ip.assigned_object is None))]
                    if not qs:
                        return MatchResult(passed_over=known)
            items = list(qs)
            # Tie-breakers for duplicate hosts, most specific first: exact address with prefix length (the same host
            # recorded twice with different masks), then assignment to the observed interface, then global VRF.
            if len(items) > 1:
                exact = normalise.ip_interface(_field(obs, "address"))
                same_mask = [ip for ip in items if str(ip.address) == exact]
                if same_mask:
                    items = same_mask
            if len(items) > 1 and isinstance(parent, (Interface, VMInterface)):
                parent_ct = ContentType.objects.get_for_model(parent).pk
                on_parent = [ip for ip in items if ip.assigned_object_id == parent.pk
                             and ip.assigned_object_type_id == parent_ct]
                if on_parent:
                    items = on_parent
            if len(items) > 1 and "vrf" not in (obs.natural_key or {}):
                global_vrf = [ip for ip in items if ip.vrf_id is None]
                if len(global_vrf) == 1:
                    items = global_vrf
            return _unique(items, "address") or MatchResult()
        if t == "mac_address":
            mac = normalise.mac(_field(obs, "mac"))
            if not mac:
                return MatchResult()
            items = list(MACAddress.objects.filter(mac_address=mac))
            # A switch's VLAN interfaces share one MAC, each with its own MAC object in NetBox: the one on the
            # interface that reported it. If there are several and none is on it, it isn't recorded there.
            if len(items) > 1 and isinstance(parent, (Interface, VMInterface)):
                parent_ct = ContentType.objects.get_for_model(parent).pk
                items = [m for m in items if m.assigned_object_id == parent.pk
                         and m.assigned_object_type_id == parent_ct]
            return _unique(items, "mac") or MatchResult()
        if t == "vlan":
            vid = _field(obs, "vid")
            try:
                vid = int(vid)
            except (TypeError, ValueError):
                return MatchResult()
            if device is not None:
                qs = VLAN.objects.get_for_device(device).filter(vid=vid)
            elif vm is not None:
                qs = VLAN.objects.get_for_virtualmachine(vm).filter(vid=vid)
            else:
                qs = VLAN.objects.filter(vid=vid)
            items = list(qs)
            if len(items) > 1 and device is not None and device.site_id:
                site_scoped = [v for v in items if getattr(v, "_site_id", None) == device.site_id
                               or getattr(v, "site_id", None) == device.site_id]
                if len(site_scoped) == 1:
                    return MatchResult(site_scoped[0], "vid")
            return _unique(items, "vid") or MatchResult()
        if t == "prefix":
            prefix = _field(obs, "prefix")
            if not prefix:
                return MatchResult()
            qs = Prefix.objects.filter(prefix=prefix)
            vrf = _field(obs, "vrf")
            if vrf:
                qs = qs.filter(vrf__name__iexact=vrf)
            elif self.vrfs_apart and "vrf" in (obs.natural_key or {}):
                qs = qs.filter(vrf__isnull=True)
            site = _field(obs, "site")
            if site and qs.count() > 1:  # the same subnet at several sites: the one at the reported site
                at_site = qs.filter(_site__slug=site)
                if at_site.count() == 1:
                    return MatchResult(at_site.first(), "prefix")
            return _unique(qs, "prefix") or MatchResult()
        if t == "wireless_lan":
            return self.match_wireless_lan(_field(obs, "ssid"), _field(obs, "site"))
        if t == "service" and (device is not None or vm is not None):
            owner = device or vm
            ct = ContentType.objects.get_for_model(owner)
            try:
                port = int(_field(obs, "port"))
            except (TypeError, ValueError):
                return MatchResult()
            qs = Service.objects.filter(parent_object_type=ct, parent_object_id=owner.pk,
                                        protocol=str(_field(obs, "protocol")).lower(), ports__contains=[port])
            return _unique(qs, "port") or MatchResult()
        if t == "neighbor" and device is not None:
            local = normalise.interface_name(_field(obs, "local_interface"))
            if (device.pk, local) in self.aliases:  # reported under an OS name: use the physical port it maps to
                obj = self.aliases[(device.pk, local)]
                return MatchResult(obj, "alias") if obj else MatchResult()
            obj = self.device_interfaces(device).get(_field(obs, "local_interface"))
            return MatchResult(obj, "local_interface") if obj else MatchResult()
        if t == "config" and device is not None:
            return MatchResult(device, "parent")
        return MatchResult()

    @staticmethod
    def match_wireless_lan(ssid, site_slug):
        """
        An SSID seen at a site: the Wireless LAN with that SSID scoped to the site (or one of its locations), else one
        scoped to a region or site group containing the site, else an unscoped one, each only when there's one.
        """
        from dcim.models import Site
        from wireless.models import WirelessLAN

        if not ssid:
            return MatchResult()
        qs = WirelessLAN.objects.filter(ssid=ssid)
        site = Site.objects.filter(slug=site_slug).select_related("region", "group").first() if site_slug else None
        if site is not None:
            hit = _unique(qs.filter(_site=site), "ssid")
            if hit:
                return hit
            wider = []
            if site.region_id:
                wider += list(qs.filter(_region__in=site.region.get_ancestors(include_self=True), _site__isnull=True))
            if site.group_id:
                wider += list(qs.filter(_site_group__in=site.group.get_ancestors(include_self=True),
                                        _site__isnull=True))
            hit = _unique(wider, "ssid")
            if hit:
                return hit
        return _unique(qs.filter(scope_type__isnull=True), "ssid") or MatchResult()

    @staticmethod
    def match_management_port(device, interfaces):
        """
        A source's management interface (Meraki's LAN IP and MAC), whatever NetBox calls it: the device's only
        management-only interface, else its only interface named mgmt/management.
        """
        mgmt_only = [i for i in interfaces.values() if i.mgmt_only]
        if len(mgmt_only) == 1:
            return MatchResult(mgmt_only[0], "mgmt_only")
        named = [i for i in interfaces.values() if str(i.name).strip().lower() in ("mgmt", "management")]
        if len(named) == 1:
            return MatchResult(named[0], "name")
        return MatchResult()

    def port_candidates(self, device):
        return [i for i in self.device_interfaces(device).values() if is_port_candidate(i)]

    def device_by_hostname(self, name):
        from dcim.models import Device

        for pks in self.named_devices(name):
            return Device.objects.filter(pk=pks[0]).first() if len(pks) == 1 else None
        return None

    def device_by_mac(self, mac):
        """The one device with an interface holding this MAC (a switch's chassis MAC, as LLDP reports it)."""
        from dcim.models import Device, Interface

        mac = normalise.mac(mac)
        if not mac:
            return None
        pks = set(Interface.objects.filter(mac_addresses__mac_address=mac).values_list("device_id", flat=True))
        return Device.objects.filter(pk=pks.pop()).first() if len(pks) == 1 else None

    def match_alias_port(self, obs, device):
        """
        An OS-named port (ESXi vmnic2) is the physical port NetBox records under its own name ('Ethernet Slot1/1').
        Tied by, in order: the port's MAC; its label; the cable from the switch port LLDP/CDP reports for it. A host
        documented only with OS names (no physical ports) matches by name.
        """
        alias = str(_field(obs, "name") or "")
        key = (device.pk, normalise.interface_name(alias))
        candidates = self.port_candidates(device)
        result = MatchResult()
        if not candidates:
            obj = self.device_interfaces(device).get(alias)
            result = MatchResult(obj, "name") if obj else MatchResult()
        else:
            mac = normalise.mac(_field(obs, "mac"))
            by_mac = [i for i in candidates if mac and i.primary_mac_address
                      and normalise.mac(i.primary_mac_address.mac_address) == mac]
            by_label = [i for i in candidates if (i.label or "").strip().lower() == alias.lower()]
            # "Use existing vmnic2": the adapter's own interface was kept as its port (labelled with its name).
            by_label += [i for i in self.device_interfaces(device).values() if kept_as_port(i, alias)]
            result = _unique(by_mac, "mac") or _unique(by_label, "label") or self._by_cable(obs, device, candidates) \
                or self._by_switch_lldp(mac, device, candidates) or MatchResult()
        self.aliases[key] = result.obj
        return result

    def match_hardware_port(self, obs, device):
        """
        A port the iDRAC reports by FQDD (NIC.Slot.1-1), which NetBox calls something else ('Ethernet Slot1/1').
        Tied by, in order: the port's MAC; the other names the port goes by (data "names", best first); the cable from
        the switch port LLDP reports for it; a switch hearing its MAC. Labels are never used, so vCenter's vmnicN
        labels are left alone. A host documented only with ESXi names (vmnicN, no physical ports), or whose adapter
        was kept as its vmnicN interface, is matched to that interface by MAC.

        The iDRAC's own port (data "mgmt_only") is looked for among management-only and iDRAC* interfaces.
        """
        data = obs.data or {}
        reported = str(_field(obs, "name") or "")
        interfaces = self.device_interfaces(device)
        mac = normalise.mac(data.get("mac"))

        def has_mac(iface):
            return bool(mac) and iface.primary_mac_address_id is not None and                 normalise.mac(iface.primary_mac_address.mac_address) == mac

        if data.get("mgmt_only"):
            candidates = [i for i in interfaces.values() if str(i.type) not in ("virtual", "lag", "bridge")
                          and (i.mgmt_only or str(i.name).lower().startswith("idrac"))]
        else:
            candidates = self.port_candidates(device)
        by_name = None
        for name in data.get("names") or []:
            hits = [i for i in candidates if normalise.interface_name(i.name) == normalise.interface_name(name)]
            if len(hits) == 1:
                by_name = MatchResult(hits[0], "name")
                break
        result = _unique([i for i in candidates if has_mac(i)], "mac") or by_name
        if result is None and not data.get("mgmt_only"):
            result = self._by_cable(obs, device, candidates) or self._by_switch_lldp(mac, device, candidates)
            if result is None:
                # The adapter's vmnicN interface, when the host has no physical ports or it was kept as the port.
                records = [i for i in interfaces.values() if is_adapter_record(i) and has_mac(i)
                           and (not candidates or kept_as_port(i))]
                result = _unique(records, "mac")
        if result is None and len(candidates) == 1 and data.get("mgmt_only"):
            result = MatchResult(candidates[0], "mgmt_only")
        result = result or MatchResult()
        self.aliases[(device.pk, normalise.interface_name(reported))] = result.obj
        return result

    def _by_cable(self, obs, device, candidates):
        """The candidate cabled (in NetBox) to the switch port this port's LLDP/CDP neighbour reports."""
        neighbor = getattr(obs, "_neighbor", None) or {}
        remote = self.device_by_hostname(neighbor.get("remote_system")) or             self.device_by_mac(neighbor.get("remote_chassis_id"))
        if remote is None or not neighbor.get("remote_port"):
            return None
        port = self.device_interfaces(remote).get(neighbor["remote_port"])
        if port is None or not port.cable_id:
            return None
        pks = {c.pk for c in candidates}
        peers = [p for p in (port.link_peers or []) if getattr(p, "device_id", None) == device.pk and p.pk in pks]
        return _unique([c for c in candidates if c.pk in {p.pk for p in peers}], "cable")

    def _by_switch_lldp(self, mac, device, candidates):
        """
        A switch port that hears this adapter's MAC (NICs such as Mellanox ConnectX send LLDP themselves, with the MAC
        as port ID) and is cabled in NetBox to one of the host's ports: the adapter is that port.
        """
        from dcim.models import Interface

        from ..models import Observation

        if not mac:
            return None
        rows = (Observation.objects.filter(obs_type="neighbor", in_snapshot__status="completed")
                .filter(Q(data__remote_port__iexact=mac) | Q(data__remote_chassis_id__iexact=mac))
                .exclude(matched_id=None).order_by("-in_snapshot__started").values_list("matched_id", flat=True)[:3])
        pks = {c.pk for c in candidates}
        for switch_port in Interface.objects.filter(pk__in=list(rows)).exclude(cable=None):
            peers = [p for p in (switch_port.link_peers or []) if getattr(p, "device_id", None) == device.pk
                     and p.pk in pks]
            hit = _unique(peers, "cable")
            if hit:
                return hit
        return None

    def host_port_by_mac(self, mac):
        """
        (device, port or None, adapter name) for a server adapter MAC heard over LLDP, or None. The port is the
        physical port holding the MAC, else the one labelled with the adapter's name (vmnicN record holding it),
        else the port vCenter's latest observation of that adapter was matched to.
        """
        from dcim.models import Device, Interface

        from ..models import Observation

        mac = normalise.mac(mac)
        if not mac:
            return None
        if mac not in self._mac_ports:
            result = None
            holders = list(Interface.objects.filter(mac_addresses__mac_address=mac).select_related("device"))
            physical = [i for i in holders if is_port_candidate(i)]
            records = [i for i in holders if str(i.type) not in ("virtual", "lag", "bridge")
                       and str(i.name).lower().startswith("vmnic")]
            if len(physical) == 1:
                result = (physical[0].device, physical[0], physical[0].label or physical[0].name)
            elif len(records) == 1:
                record = records[0]
                labelled = [c for c in self.port_candidates(record.device)
                            if (c.label or "").strip().lower() == record.name.lower()]
                port = labelled[0] if len(labelled) == 1 else (record if kept_as_port(record) else None)
                result = (record.device, port, record.name)
            else:
                obs = (Observation.objects.filter(obs_type="interface", data__alias=True, data__mac=mac)
                       .exclude(parent__matched_id=None).select_related("parent")
                       .order_by("-in_snapshot__started").first())
                host = Device.objects.filter(pk=obs.parent.matched_id).first() if obs else None
                if host is not None:
                    port = Interface.objects.filter(pk=obs.matched_id, device=host).first() if obs.matched_id else None
                    result = (host, port, (obs.natural_key or {}).get("name") or "")
            self._mac_ports[mac] = result
        return self._mac_ports[mac]

    def match_top_level(self, obs, cluster=None):
        t = obs.obs_type
        if t == "device":
            return self.match_device(obs)
        if t == "cluster":
            return self.match_cluster(obs)
        if t == "virtual_machine":
            return self.match_virtual_machine(obs, cluster=cluster)
        # Children without a parent: matched globally where that is meaningful.
        if t in ("ip_address", "arp_entry", "dns_record", "scan_host", "mac_address", "prefix", "vlan",
                 "wireless_lan"):
            return self.match_child(obs, None)
        return MatchResult()

    def match_parent_key(self, parent_key):
        """Resolve {"type": ..., "key": {...}} to an existing NetBox object."""

        class _Pseudo:
            pk = None
            in_snapshot_id = None
            key_str = ""

        pseudo = _Pseudo()
        pseudo.obs_type = parent_key.get("type")
        pseudo.natural_key = parent_key.get("key") or {}
        pseudo.data = {}
        result = self.match_top_level(pseudo)
        return result
