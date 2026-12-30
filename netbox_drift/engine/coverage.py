"""
What a data source answers for: the NetBox devices and VMs a complete snapshot from it can report as "not seen".

Built-in sources answer for exactly what they collect, so nobody configures it separately:

- network devices and iDRACs: the devices the collector tried to collect (the snapshot's "devices");
- vCenter: the collected clusters' VMs, and the ESXi hosts, which are the NetBox devices assigned to those clusters,
  less those another vCenter source reports;
- Azure: the VMs in the clusters of the regions it collects, less those another Azure source reports;
- Meraki: devices of the Meraki manufacturers at the sites its networks are mapped to.

External (pushed) sources answer for their Coverage: the source's sites, regions, device tags and prefixes, narrowed by
the sites, devices or manufacturers a snapshot declares. With neither a coverage nor sites or devices in the snapshot,
nothing.

The checks (Evaluator._missing_devices / _missing_vms) and the preview on the data source (`preview`) both use these
functions, so the preview shows what the checks would raise.
"""

from dataclasses import dataclass, field
from urllib.parse import urlencode

from django.contrib.contenttypes.models import ContentType
from django.db.models import Q
from django.urls import reverse
from django.utils.html import escape
from django.utils import timezone

from ..choices import DataSourceTypeChoices, SnapshotStatusChoices
from ..constants import source_stale_after
from . import identity, normalise

__all__ = ("SourceCoverage", "device_candidates", "preview", "preview_scope", "sources_for", "vm_candidates")

MERAKI_DEFAULT_MANUFACTURERS = ["meraki"]


def _of_manufacturers(devices, manufacturers):
    """Devices whose manufacturer's name contains any of these (lower case), e.g. "meraki"."""
    wanted = [str(m).lower() for m in manufacturers or []]
    if not wanted:
        return list(devices)
    return [d for d in devices if any(m in d.device_type.manufacturer.name.lower() for m in wanted)]


def devices_named(queryset, names):
    """
    The devices a scope names: by full name, else by name without the domain when only one side has one (sw1 and
    sw1.example.com, but never sw1.london and sw1.paris).
    """
    full, short = {normalise.full_hostname(n) for n in names or []}, {}
    for name in full:
        short.setdefault(normalise.hostname(name), set()).add(name)
    devices = list(queryset.exclude(name=None)) if full else []
    exact = {normalise.full_hostname(d.name) for d in devices} & full
    result = []
    for device in devices:
        known = normalise.full_hostname(device.name)
        if known in full or any(("." in known) != ("." in name) for name in
                                short.get(normalise.hostname(known), set()) - exact):
            result.append(device)
    return result


def scope_clusters(source, scope, snapshot=None):
    """
    Primary keys of the NetBox clusters a scope's cluster names stand for, or None when it names none: those the
    snapshot's own cluster observations were matched to, since NetBox (and another vCenter) can have a cluster of the
    same name. A name nothing was matched to counts when just one NetBox cluster has it; an ambiguous one never does.
    """
    from virtualization.models import Cluster

    from ..models import Observation

    names = {str(n).strip().lower() for n in (scope or {}).get("clusters") or []} - {""}
    if not names:
        return None
    found, settled = set(), set()
    if snapshot is not None:
        for key, data, pk, method in Observation.objects.filter(in_snapshot=snapshot, obs_type="cluster").values_list(
                "natural_key", "data", "matched_id", "match_method"):
            name = str((key or {}).get("name") or (data or {}).get("name") or "").strip().lower()
            if name in names and (pk or method == "ambiguous"):
                settled.add(name)
                found.update({pk} if pk else ())
    by_name = {}
    for pk, name in Cluster.objects.values_list("pk", "name"):
        by_name.setdefault(name.strip().lower(), []).append(pk)
    for name in names - settled:
        if len(by_name.get(name, [])) == 1:
            found.update(by_name[name])
    return found


def _seen_by_another(source, model):
    """
    Primary keys of the devices or VMs another source of the same type reported in its latest run (of the last
    source_stale_days). Two vCenters, or two Azure sources, can share one NetBox cluster: neither can say the other's
    hosts and VMs are gone.
    """
    from ..models import DataSource, Observation, Snapshot

    cutoff = timezone.now() - source_stale_after()
    others = DataSource.objects.filter(type=source.type, enabled=True).exclude(pk=source.pk)
    latest = [Snapshot.objects.filter(data_source=other, status=SnapshotStatusChoices.COMPLETED, purpose="full",
                                      started__gte=cutoff).order_by("-started").values_list("pk", flat=True).first()
              for other in others]
    return set(Observation.objects.filter(in_snapshot__in=[pk for pk in latest if pk], matched_id__isnull=False,
                                          matched_type=ContentType.objects.get_for_model(model))
               .values_list("matched_id", flat=True))


def device_candidates(source, scope, excluded_statuses=(), snapshot=None):
    """
    The devices a complete snapshot with this scope answers for, or None when nothing bounds it (then absence can't be
    proven and no device is reported missing). `snapshot` is the one the scope is from: its clusters say which NetBox
    clusters are meant.
    """
    from dcim.models import Device, Site

    scope = scope or {}
    qs = Device.objects.exclude(status__in=list(excluded_statuses)).select_related("device_type__manufacturer")
    kind = source.type
    if kind in DataSourceTypeChoices.TARGETED:
        return devices_named(qs, scope.get("devices"))
    if kind == DataSourceTypeChoices.VCENTER:
        clusters = scope_clusters(source, scope, snapshot)
        if clusters is None:
            return None
        elsewhere = _seen_by_another(source, Device)
        return [d for d in qs.filter(cluster__in=clusters) if d.pk not in elsewhere]
    if kind == DataSourceTypeChoices.AZURE:
        return None  # it reports no devices
    if kind == DataSourceTypeChoices.MERAKI:
        sites = scope.get("sites") or []
        if not sites:
            return None
        return _of_manufacturers(qs.filter(site__slug__in=sites),
                                 scope.get("manufacturers") or MERAKI_DEFAULT_MANUFACTURERS)
    # External: the source's coverage, narrowed by what the snapshot declares.
    if scope.get("devices"):
        qs = Device.objects.filter(pk__in=[d.pk for d in devices_named(qs, scope["devices"])]) \
            .select_related("device_type__manufacturer")
    declared = set(Site.objects.filter(slug__in=scope.get("sites") or []).values_list("pk", flat=True))
    covered = source.scope_site_ids()
    site_ids = (declared & covered) if declared and covered else (declared or covered)
    prefixes = source.scope_prefixes or []
    tag_ids = list(source.scope_tags.values_list("pk", flat=True))
    if declared and covered and not site_ids:
        return []  # the snapshot's sites are all outside the coverage
    if not (scope.get("devices") or site_ids or prefixes or tag_ids):
        return None
    return _of_manufacturers(source.limit_devices(qs, site_ids, tag_ids, prefixes), scope.get("manufacturers"))


def has_coverage(source):
    """Whether an external source's Coverage limits it to anything (a region without sites doesn't)."""
    return bool(source.scope_site_ids() or source.scope_prefixes or source.scope_tags.exists())


def _covered_vms(source, vms):
    """The VMs inside an external source's Coverage, as limit_devices does for devices."""
    sites, tags = source.scope_site_ids(), list(source.scope_tags.values_list("pk", flat=True))
    if sites:
        vms = vms.filter(Q(site__in=sites) | Q(site__isnull=True, cluster___site__in=sites))
    if tags:
        vms = vms.filter(tags__in=tags).distinct()
    if source.scope_prefixes:
        inside = Q()
        for prefix in source.scope_prefixes:
            for name in ("primary_ip4", "primary_ip6"):
                inside |= Q(**{f"{name}__address__net_host_contained": str(prefix)})
        vms = vms.filter(inside)
    return vms


def vm_candidates(source, scope, excluded_statuses=(), snapshot=None):
    """
    The VMs a complete snapshot with this scope answers for (VMs in its clusters), or None without clusters. For an
    external source, only those inside its Coverage, and None without one: the clusters are whatever the sender
    declares, so they prove nothing on their own.
    """
    from virtualization.models import VirtualMachine

    scope = scope or {}
    if source.type == DataSourceTypeChoices.EXTERNAL and not has_coverage(source):
        return None
    clusters = scope_clusters(source, scope, snapshot)
    if clusters is None:
        return None
    vms = VirtualMachine.objects.filter(cluster__in=clusters)
    elsewhere = set()
    if source.type in DataSourceTypeChoices.VIRTUALISATION:
        elsewhere = _seen_by_another(source, VirtualMachine)
    elif source.type == DataSourceTypeChoices.EXTERNAL:
        vms = _covered_vms(source, vms)
    excluded = set(excluded_statuses) | set((source.parameters or {}).get("status_preserve") or [])
    filtered = {str(n).lower() for n in scope.get("excluded_vms") or []}
    identities = identity.external_ids(VirtualMachine, source) if filtered else {}
    return [vm for vm in vms.exclude(status__in=excluded)
            if vm.pk not in elsewhere and not (vm.name.lower() in filtered or identities.get(vm.pk, set()) & filtered)]


def _last_complete(source):
    return source.snapshots.filter(status=SnapshotStatusChoices.COMPLETED, complete=True).order_by("-started").first()


def preview_scope(source):
    """
    The scope the source's next complete snapshot is expected to have, and why it can't be known yet (or "").
    """
    from ..collectors import CollectorError, collector_class

    kind = source.type
    if kind in DataSourceTypeChoices.TARGETED:
        try:
            targets = collector_class(kind)(source).target_queryset()
        except (CollectorError, ImportError) as exc:
            return None, f"Can't list the devices to collect: {escape(exc)}"
        return {"devices": [d.name for d in targets if d.name]}, ""
    if kind == DataSourceTypeChoices.MERAKI:
        sites = sorted({m.site.slug for m in source.site_mappings.select_related("site") if m.site_id})
        if not sites:
            return None, "Known once its Meraki networks are mapped to NetBox sites."
        return {"sites": sites, "manufacturers": (source.parameters or {}).get(
            "manufacturers", MERAKI_DEFAULT_MANUFACTURERS)}, ""
    if kind in DataSourceTypeChoices.VIRTUALISATION:
        last = _last_complete(source)
        if last is None:
            return None, "Known after its first complete collection, which finds the clusters."
        return last.scope or {}, ""
    return {}, ""


def preview(source):
    """
    What the source can report as "not seen", for the data source form and page:
    {"reports": bool, "devices": [...] | None, "vms": [...] | None, "pending": str, "text": str (HTML)}.
    Check scopes (Checks) and statuses Drift leaves alone still apply on top, as in the checks.
    """
    from ..constants import plugin_setting

    if source.type == DataSourceTypeChoices.ADDRESSES:
        return {"reports": source.authoritative, "devices": None, "vms": None, "pending": "",
                "text": address_preview(source)}
    excluded = set(plugin_setting("missing_excluded_statuses") or [])
    scope, pending = preview_scope(source) if source.pk else (None, "Known once the source is saved.")
    devices = vms = None
    if scope is not None:
        last = _last_complete(source) if source.type in DataSourceTypeChoices.VIRTUALISATION else None
        devices = device_candidates(source, scope, excluded, last)
        vms = vm_candidates(source, scope, excluded, last)
    result = {"reports": source.authoritative, "devices": devices, "vms": vms, "pending": pending}
    result["text"] = _describe(source, result)
    return result


def address_preview(source):
    """
    IP addresses sources: what "Report documented IPs that stop answering" covers (checks._missing_scan_ips), as HTML.
    Only a sweep can tell an address stopped answering; the DNS checks never report anything missing.
    """
    from ..constants import plugin_setting
    from ..models import CheckDefinition
    from .prefix_scope import build, documented_ips

    params = source.parameters or {}
    if not params.get("sweep"):
        return "Nothing: only a sweep can tell an address stopped answering, and this source doesn't sweep."
    if not source.pk:
        return "Known once the source is saved."
    active = [ip for ip in documented_ips(source, build(source, sweep=True), ["active"]) if ip.address.version == 4]
    missed = max(int(params.get("missed_scans") or plugin_setting("missing_grace_snapshots") or 1), 1)
    text = _link(reverse("ipam:ipaddress_list"), {"id": [ip.pk for ip in active]},
                 _count(active, "active address", "active addresses")) +         f" in what's swept, once one misses {missed} sweep{'s' if missed != 1 else ''} in a row."
    check = CheckDefinition.objects.filter(slug="scan-not-responding").first()
    if check is not None and not check.enabled:
        text += f' The <a href="{check.get_absolute_url()}">Documented IP not responding</a> check is off, so nothing is raised until '                 "it's turned on."
    return text


def _link(url, params, text):
    return f'<a href="{url}?{urlencode(params, doseq=True)}">{text}</a>'


def _count(items, one, many):
    return f"{len(items)} {one if len(items) == 1 else many}"


def _describe(source, result):
    devices, vms = result["devices"], result["vms"]
    if result["pending"]:
        return result["pending"]
    parts = []
    if devices:
        parts.append(_link(reverse("dcim:device_list"), {"id": [d.pk for d in devices]},
                           _count(devices, "device", "devices")))
    if vms:
        parts.append(_link(reverse("virtualization:virtualmachine_list"), {"id": [v.pk for v in vms]},
                           _count(vms, "VM", "VMs")))
    if not parts:
        if source.type == DataSourceTypeChoices.EXTERNAL and devices is None:
            return "Nothing: set a Coverage first."
        return "Nothing at the moment."
    return " and ".join(parts)


# Onboarding: which sources can collect one device or VM now -------------------------------------------------------

@dataclass
class SourceCoverage:
    """Whether one data source can collect a device or VM, how, and (when it can't) why not."""

    source: object
    covers: bool
    reason: str = ""  # why it doesn't cover the object, or a note when it does
    in_scope: bool = True  # False when an onboarding run works but scheduled runs would skip the object
    credentials: list = field(default_factory=list)  # names, best first
    addresses: list = field(default_factory=list)  # tried in order
    collected_via: object = None  # the stack member a session logs in to, when not the device itself

    @property
    def usable(self):
        return self.covers and not self.problems

    @property
    def problems(self):
        """What stops a targeted source logging in (no credential, no address)."""
        return [p for p in (self._credential_problem, self._address_problem) if p]

    _credential_problem: str = ""
    _address_problem: str = ""


def _targeted(source, device, chosen=False):
    from dcim.models import Device

    from ..collectors import CollectorError, collector_class
    from ..collectors.base import CredentialResolver

    result = SourceCoverage(source=source, covers=True)
    collector = collector_class(source.type)(source)
    try:
        in_targets = collector.target_queryset().filter(pk=device.pk).exists()
    except (CollectorError, ImportError) as exc:
        return SourceCoverage(source=source, covers=False, reason=f"Can't list its targets: {exc}")
    if not in_targets:
        # Onboarding only uses a source that doesn't target the device when asked to (onboard by address); the
        # reason says why scheduled runs skip it.
        result.covers = result.in_scope = False
        everything = Device.objects.filter(pk=device.pk)
        if not source.devices_in_scope(everything).exists():
            result.reason = "Outside the source's scope (sites, regions, tags or prefixes), so scheduled runs skip it."
        else:
            result.reason = "Not matched by the source's targets filter, so scheduled runs skip it."
        if not chosen:
            return result  # login details only matter for a source that will log in to it

    via = device
    if device.virtual_chassis_id:
        from ..collectors.devices import stack_collection_device

        via = stack_collection_device(list(device.virtual_chassis.members.select_related(
            "virtual_chassis", "primary_ip4", "primary_ip6", "oob_ip", "platform")))
    result.collected_via = via if via.pk != device.pk else None

    if source.type == DataSourceTypeChoices.IDRAC:
        from ..collectors.idrac.collector import NO_ADDRESS, REDFISH_TYPES, SNMP_TYPES, addresses_for

        types = REDFISH_TYPES + SNMP_TYPES
        result.addresses = addresses_for(via)
        if not result.addresses:
            result._address_problem = NO_ADDRESS
    else:
        from ..collectors.devices import CLI_TYPES, SNMP_TYPES, DeviceCollector, has_address

        types = CLI_TYPES + SNMP_TYPES
        result.addresses = DeviceCollector.addresses_for(via)[:3]
        if not has_address(via):
            result._address_problem = (f"{via} has no IP address in NetBox, so only its name ({via.name}) can be "
                                       f"tried. Set a primary or out-of-band IP.")
    credentials = CredentialResolver(source, types).for_device(via, types)
    result.credentials = [c.name for c in credentials]
    if not credentials:
        result._credential_problem = "No credential is assigned to this device (or its stack, tags, role, site, " \
                                     "region or platform)."
    return result


def _meraki(source, device):
    scope, _ = preview_scope(source)
    sites = set((scope or {}).get("sites") or [])
    manufacturers = (scope or {}).get("manufacturers") or MERAKI_DEFAULT_MANUFACTURERS
    if not _of_manufacturers([device], manufacturers):
        return SourceCoverage(source=source, covers=False, reason="Not a Meraki device (by its manufacturer).")
    if not device.serial:
        return SourceCoverage(source=source, covers=False,
                              reason="It has no serial number in NetBox, which Meraki devices are matched by.")
    if device.site.slug not in sites:
        return SourceCoverage(source=source, covers=False,
                              reason="Its site isn't mapped to a network of this Meraki organisation.")
    return SourceCoverage(source=source, covers=True)


def _collected_clusters(source):
    last = source.snapshots.filter(status=SnapshotStatusChoices.COMPLETED, complete=True, purpose="full") \
        .order_by("-started").first()
    return set((last.scope or {}).get("clusters") or []) if last else None


def _virtualisation(source, obj, kind):
    clusters = _collected_clusters(source)
    cluster = getattr(obj, "cluster", None)
    if cluster is None:
        what = "an ESXi host in a cluster" if kind == "device" else "in a cluster"
        return SourceCoverage(source=source, covers=False, reason=f"It isn't {what} in NetBox.")
    if clusters is None:
        return SourceCoverage(source=source, covers=True,
                              reason="The source hasn't finished a full run yet, so its clusters aren't known: it "
                                     "will be tried.")
    if cluster.name not in clusters:
        return SourceCoverage(source=source, covers=False,
                              reason=f"Its cluster ({cluster.name}) isn't one this {source.get_type_display()} source "
                                     "collects.")
    return SourceCoverage(source=source, covers=True)


def sources_for(obj, sources=None, chosen=()):
    """
    Every enabled built-in source that could collect this device or VM, with whether it covers it and why not.
    Sources that can't hold the object at all (IP address sweeps, external sources, device-only sources for a VM) are
    left out. Covering sources come first. `chosen` sources (onboard by address) get their login details even when
    they don't target the device.
    """
    from ..models import DataSource

    kind = obj._meta.model_name
    if sources is None:
        sources = DataSource.objects.filter(enabled=True).order_by("name")
    results = []
    for source in sources:
        if kind == "device" and source.type in DataSourceTypeChoices.TARGETED:
            results.append(_targeted(source, obj, chosen=source in chosen))
        elif kind == "device" and source.type == DataSourceTypeChoices.MERAKI:
            results.append(_meraki(source, obj))
        elif source.type == DataSourceTypeChoices.VCENTER and kind in ("device", "virtualmachine"):
            results.append(_virtualisation(source, obj, "device" if kind == "device" else "vm"))
        elif source.type == DataSourceTypeChoices.AZURE and kind == "virtualmachine":
            results.append(_virtualisation(source, obj, "vm"))
    results.sort(key=lambda r: (not r.usable, not r.covers, r.source.name.lower()))
    return results
