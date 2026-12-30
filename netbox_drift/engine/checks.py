"""
The check engine: compares matched observations with NetBox (read through the ORM) and yields detections.
It only ever writes plugin models; proposals describe NetBox changes that a user may later approve.
"""
import dataclasses
import ipaddress
import logging
import re
from dataclasses import dataclass
from decimal import Decimal

from django.contrib.contenttypes.models import ContentType
from django.db import transaction
from django.utils import timezone
from rq.timeouts import JobTimeoutException

from .. import domains
from ..choices import DataSourceTypeChoices, DeviationKindChoices, SeverityChoices
from ..constants import source_stale_after
from ..models import canonical_json, make_fingerprint
from . import comparators, normalise, proposals
from . import messages as msg
from .proposals import model_label, required_input
from .relations import vm_vlan

logger = logging.getLogger("netbox_drift.engine")

OBJECT_COMPARATORS = {"device_type", "platform"}
COMPARE_TRANSFORMS = {"gb_to_mb", "int", "bool", "interface_mode", "upper"}
# Transforms from an object's name to its primary key: model, extra filters.
NAMED_MODELS = {"site": ("dcim.site", {}), "tenant": ("tenancy.tenant", {}),
                "vm_role": ("dcim.devicerole", {"vm_role": True}), "device_role": ("dcim.devicerole", {})}

INTERFACE_MODES = {
    "access": "access", "trunk": "tagged", "tagged": "tagged", "tagged-all": "tagged-all", "tagged_all": "tagged-all",
    "general": "tagged", "q-in-q": "q-in-q", "routed": "", "none": "", "": "",
}


# Fields a source can report as empty (no description, routed port, not in a LAG); for every other one an empty value,
# like null for all of them, means the source couldn't read it.
MAY_BE_EMPTY = {"description", "mode", "lag", "untagged_vlan", "tagged_vlans", "vlan", "vrf", "auth_type", "auth_cipher"}


def reported(name, value):
    """Whether an observed field value says anything: null, or empty where that makes no sense, isn't a report."""
    if value is None:
        return False
    return name in MAY_BE_EMPTY or not isinstance(value, str) or bool(value.strip())


def reported_enabled(data):
    """An interface's admin state for the fix creating it: on unless the source says otherwise."""
    value = data.get("enabled")
    if isinstance(value, str):
        return value.strip().lower() in ("", "true", "up", "enabled", "1", "yes")
    return True if value is None else bool(value)


def only(queryset):
    """The one object a name stands for; None when there's none, or several to choose between."""
    hits = list(queryset[:2])
    return hits[0] if len(hits) == 1 else None


class InvalidFilter(Exception):
    """A stored filter NetBox no longer accepts (the site it names was deleted): it would match everything."""


def strict_filter(filterset, params, queryset):
    """Filter a queryset by stored filter parameters, raising InvalidFilter where NetBox would ignore a bad one."""
    from django.http import QueryDict
    from extras.models import SavedFilter

    data = QueryDict(mutable=True)
    for key, value in (params or {}).items():
        if key not in PAGE_PARAMS:
            data.setlist(key, [str(v) for v in (value if isinstance(value, (list, tuple)) else [value])
                               if v is not None])
    saved = {("slug", v) for v in data.getlist("filter")} | {("pk", v) for v in data.getlist("filter_id")}
    for field_name, value in saved:
        if (field_name == "pk" and not value.isdigit()) or not SavedFilter.objects.filter(**{field_name: value}).exists():
            raise InvalidFilter(f"saved filter {value} doesn't exist")
    result = filterset(data, queryset)
    unknown = sorted(k for k in result.data if k not in result.filters)
    if unknown:
        raise InvalidFilter(f"unknown filter {', '.join(unknown)}")
    if not result.is_valid():
        raise InvalidFilter("; ".join(f"{name}: {' '.join(str(e) for e in errors)}"
                                      for name, errors in result.errors.items()))
    return result.qs


# List page parameters that come along when a filter is copied from the address bar or an API URL.
PAGE_PARAMS = {"page", "per_page", "sort", "export", "limit", "offset", "ordering", "format", "brief", "fields", "omit"}


def _is_adapter_record(interface):
    """An interface recording an OS-named physical adapter (vmnicN), as opposed to vmk/vusb/virtual ones."""
    return (str(getattr(interface, "type", "")) not in ("virtual", "lag", "bridge")
            and str(interface.name or "").lower().startswith("vmnic"))


def display_name(obj):
    """NetBox names a labelled interface 'name (label)': when the label is the name, say it once."""
    name, label = getattr(obj, "name", None), getattr(obj, "label", None)
    if name and label and str(label).strip().lower() == str(name).strip().lower():
        return str(name)
    return str(obj)


def _words(value):
    """'poweredOff' -> 'powered off' (vCenter power states)."""
    return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", str(value)).lower() if value else ""


def nb_key(obj):
    return f"nb|{model_label(obj)}|{obj.pk}"


def root_of(obj):
    """The device or VM an object belongs to (for context and scope filters)."""
    from dcim.models import Device
    from virtualization.models import VirtualMachine

    if obj is None:
        return None
    if isinstance(obj, (Device, VirtualMachine)):
        return obj
    for attr in ("device", "virtual_machine"):
        value = getattr(obj, attr, None)
        if isinstance(value, (Device, VirtualMachine)):
            return value
    assigned = getattr(obj, "assigned_object", None)
    if assigned is not None and assigned is not obj:
        return root_of(assigned)
    parent = getattr(obj, "parent_object", None)
    if parent is not None:
        return root_of(parent)
    return None


def context_for(obj, fallback=None):
    from dcim.models import Device, Site
    from virtualization.models import VirtualMachine

    root = root_of(obj) or root_of(fallback)
    ctx = {}
    if isinstance(obj, Site):
        ctx["site"] = obj
    if root is not None:
        ctx["site"] = getattr(root, "site", None)
        ctx["tenant"] = getattr(root, "tenant", None)
        ctx["role"] = getattr(root, "role", None)
        if isinstance(root, Device):
            ctx["device"] = root
        elif isinstance(root, VirtualMachine):
            ctx["virtual_machine"] = root
    return ctx


def resolve_path(obj, path, as_object=False):
    """Read 'a.b.c' from obj. Many-to-many hops return lists."""
    if obj is None or not path:
        return None
    parts = path.split(".")
    value = obj
    for index, part in enumerate(parts):
        if value is None:
            return None
        if isinstance(value, list):
            return sorted({resolve_path(v, ".".join(parts[index:])) for v in value} - {None}, key=str)
        if part == "custom_fields":
            return (getattr(value, "custom_field_data", {}) or {}).get(parts[index + 1]) if index + 1 < len(parts) \
                else getattr(value, "custom_field_data", {})
        attr = getattr(value, part, None)
        if hasattr(attr, "all") and callable(attr.all):
            value = list(attr.all())
        else:
            value = attr
    if as_object:
        return value
    if isinstance(value, list):
        return value
    return value


def display(value):
    if value is None:
        return None
    if isinstance(value, (list, tuple, set)):
        return [display(v) for v in value]
    if isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


@dataclass
class Detection:
    kind: str
    object_type: str
    key_str: str
    name: str
    check: object = None
    compliance_rule: object = None
    field: str = ""
    severity: str = SeverityChoices.MEDIUM
    netbox_object: object = None
    observed_key: dict = dataclasses.field(default_factory=dict)
    field_diffs: dict = dataclasses.field(default_factory=dict)
    proposed_change: dict = None
    message: str = ""
    informational: bool = False
    conflicts: dict = dataclasses.field(default_factory=dict)
    observation: object = None
    context: dict = dataclasses.field(default_factory=dict)
    parts: dict = None  # the problem laid out (engine/messages.py); the plain message is built from it
    depends_on: str = ""  # fingerprint of the detection whose fix creates the object this one's fix builds on

    def __post_init__(self):
        if self.parts and not self.message:
            self.message = msg.brief(msg.text(self.parts))

    @property
    def fingerprint(self):
        return make_fingerprint(self.kind, self.object_type, self.key_str, self.field)


class Evaluator:
    def __init__(self, snapshot, checks, drift_settings, matcher):
        self.snapshot = snapshot
        self.source = snapshot.data_source
        self.checks = checks  # slug -> CheckDefinition (enabled only)
        self.settings = drift_settings
        from ..constants import plugin_setting

        self.report_lower_speed = bool(plugin_setting("report_lower_speed"))
        self.matcher = matcher
        self.detections = []
        self.evaluated_keys = set()
        self.matched = {}  # model label -> set(pk)
        self.possible = {}  # model label -> set(pk): seen, but not compared (an ambiguous match, or a failed check)
        self.unjudged_keys = set()  # keys of observations whose checks failed
        self.unjudged_observations = set()  # ... and (type, key, device or VM) of those observations
        self.broken_checks = {}  # check pk -> why its scope filter can't be used
        self.observed_ips = {}  # (VRF name, host) -> {root device/vm pk: label}
        self.observed_ips_by_interface = {}  # (ct id, interface pk) -> set(host)
        self.interfaces_observed = set()  # Interface pks observed
        self.vm_interfaces_observed = set()
        self.undocumented_networks = set()  # reported prefixes missing from NetBox, each with a deviation
        self.partial_devices = set()
        self.alias_devices = set()  # devices whose ports were reported under OS names (ESXi vmnicN)
        self.kept_alias_devices = set()  # ... and whose adapters are kept as their own vmnicN interfaces
        self._monitored = {}  # device pk -> whether any data source reports it
        self._unidentified = []  # (obs, device) OS-named ports not tied to a physical port yet
        self._bmc_ports = []  # (obs, interface, device): iDRAC ports matched, for the out-of-band IP check
        self._primary_ips = []  # (obs, ip or None, interface, device): addresses a source says are primary
        self._scope_cache = {}
        self._others = None
        self._multi_source = None
        self._prefix_cache = {}
        self._links = set()
        self._new_interfaces = {}  # (device pk, or id() of a new device's stand-in; name) -> Pending interface
        self._late_links = []  # (detection, interface key): depends on a fix found later in the snapshot (its LAG)
        from .ownership import Ownership

        self.ownership = Ownership(self.source)
        params = self.source.parameters or {}
        self.vm_status_preserve = set(params.get("status_preserve") or [])
        self.skip_powered_off = bool(params.get("skip_powered_off"))
        self.permitted_subnets = (snapshot.scope or {}).get("permitted_subnets") or []
        self.excluded_vm_interfaces = set()  # (VM pk, lower-case name): adapters a source filter leaves out
        self.rejected_areas = set()  # (observation type, area) already warned about
        self.deferred = {}  # fingerprint -> why another source is the source of truth for it
        self.covered = {}  # fingerprint -> which other deviation's fix includes it (e.g. a VLAN fix setting the mode)

    # Helpers ------------------------------------------------------------------------------------------------------
    def check(self, slug):
        return self.checks.get(slug)

    @property
    def relations(self):
        """The source's vCenter relation rules (site/tenant/role/platform for VMs), loaded on first use."""
        if not hasattr(self, "_relations"):
            from .relations import Relations

            self._relations = Relations(self.source)
        return self._relations

    def add(self, detection):
        """Record a detection, unless another data source is the source of truth for its data area."""
        parent = detection.observation and getattr(detection.observation, "_parent_obj", None)
        if detection.compliance_rule is None and self.ownership.rules and not self._always_own(detection):
            obs = detection.observation
            area = self.ownership.area(obs.obs_type, obs.data) if obs is not None else \
                self.ownership.area(detection.object_type)
            in_charge, reason = self.ownership.in_charge(area, root_of(detection.netbox_object) or root_of(parent))
            if not in_charge:
                self.deferred[detection.fingerprint] = reason
                return None
        detection.context = detection.context or context_for(detection.netbox_object, parent)
        self.detections.append(detection)
        return detection

    @staticmethod
    def _always_own(detection):
        """
        Tying an ESXi adapter (vmnicN) to its port is only ever reported by the source that knows vmnic names
        (vCenter), so it runs even when another source (an iDRAC) is the source of truth for server ports.
        """
        obs = detection.observation
        return detection.check is not None and detection.check.slug == "host-nic-identity" and obs is not None \
            and bool((obs.data or {}).get("alias"))

    def note_match(self, obs, obj):
        self.evaluated_keys.add(obs.key_str)
        if obj is not None:
            self.evaluated_keys.add(nb_key(obj))
            self.matched.setdefault(model_label(obj), set()).add(obj.pk)

    def seen(self, label):
        """Primary keys of the objects this snapshot saw: matched, or one of several an observation could be."""
        return self.matched.get(label, set()) | self.possible.get(label, set())

    @property
    def failed_devices(self):
        """Primary keys of the devices the collector couldn't read this time."""
        if not hasattr(self, "_failed_devices"):
            from dcim.models import Device

            from .coverage import devices_named

            names = (self.snapshot.scope or {}).get("failed_targets")
            self._failed_devices = {d.pk for d in devices_named(Device.objects.all(), names)} if names else set()
        return self._failed_devices - self.matched.get("dcim.device", set())

    def keeps(self, deviation):
        """
        Whether an open deviation stays as it is because this run couldn't judge it: its device wasn't reachable or
        may be one of several, its check failed, or the check's scope filter is broken. Used by
        lifecycle.resolve_unseen, which would otherwise take "not detected" for "agrees with NetBox".
        """
        ct = deviation.netbox_object_type
        label = f"{ct.app_label}.{ct.model}" if ct is not None else ""
        if deviation.kind == DeviationKindChoices.MISSING and deviation.netbox_object_id in self.seen(label):
            return False  # it was seen: no longer missing, whatever else couldn't be checked
        if deviation.check_definition_id in self.broken_checks or deviation.device_id in self.failed_devices:
            return True
        for name, pk in ((label, deviation.netbox_object_id), ("dcim.device", deviation.device_id),
                         ("virtualization.virtualmachine", deviation.virtual_machine_id)):
            if pk in self.possible.get(name, set()) and pk not in self.matched.get(name, set()):
                return True
        if deviation.key_str in self.unjudged_keys or f"nb|{label}|{deviation.netbox_object_id}" in self.unjudged_keys:
            return True
        return any((deviation.object_type, canonical_json(deviation.observed_key or {}), root) in
                   self.unjudged_observations
                   for root in (("device", deviation.device_id), ("virtualmachine", deviation.virtual_machine_id)))

    def in_scope(self, check, obj, parent=None):
        """Apply a check's scope filter to the device/VM the object belongs to. A broken filter matches nothing."""
        scope = check.scope_filter or {}
        if not scope:
            return True
        root = root_of(obj) or root_of(parent)
        if root is None:
            return True
        cache_key = (check.pk, model_label(root), root.pk)
        if cache_key not in self._scope_cache:
            filterset = _filterset_for(root)
            if filterset is None:
                self._scope_cache[cache_key] = True
            else:
                qs = type(root).objects.filter(pk=root.pk)
                try:
                    self._scope_cache[cache_key] = strict_filter(filterset, scope, qs).exists()
                except InvalidFilter as exc:
                    self._scope_cache[cache_key] = False
                    if check.pk not in self.broken_checks:
                        self.broken_checks[check.pk] = str(exc)
                        logger.warning("Check %s skipped: its scope filter is invalid (%s)", check.slug, exc)
                        self.snapshot.warnings.append({
                            "pointer": f"check:{check.slug}",
                            "message": f"Check '{check.name}' skipped: its scope filter is invalid ({exc}). Its open "
                                       f"deviations are kept until the filter is corrected."[:500]})
        return self._scope_cache[cache_key]

    def label(self, obs, obj=None, parent=None):
        """The affected object only (device/VM are separate columns): 'Gi2/0/31', 'app-01', '10.0.0.5/24'."""
        if obj is not None:
            return display_name(obj)
        data, key = obs.data or {}, obs.natural_key or {}
        return str(data.get("hostname") or data.get("name") or key.get("name") or key.get("address") or
                   key.get("vid") or key.get("serial") or obs.display_key)

    @staticmethod
    def where(obj):
        """'HQ-ACCESS-01_2 Gi2/0/31' for proposal summaries (which stand alone in run results and emails)."""
        if isinstance(obj, proposals.Pending):
            return obj.described
        root = root_of(obj)
        return f"{root} {display_name(obj)}" if root is not None and root is not obj else display_name(obj)

    def vlan_names(self, obj, parent=None):
        """VID -> name for VLANs available to the device/VM, for readable VLAN changes."""
        from ipam.models import VLAN

        root = root_of(obj) or root_of(parent)
        key = (model_label(root), root.pk) if root is not None else None
        if not hasattr(self, "_vlan_names"):
            self._vlan_names = {}
        if key not in self._vlan_names:
            if root is not None and hasattr(root, "device_type"):
                qs = VLAN.objects.get_for_device(root)
            elif root is not None:
                qs = VLAN.objects.get_for_virtualmachine(root)
            else:
                qs = VLAN.objects.none()
            names = {}
            for vid, name in qs.values_list("vid", "name"):
                names.setdefault(vid, name)
            self._vlan_names[key] = names
        return self._vlan_names[key]

    def owned(self, label, field_name, status_exception=False):
        if status_exception and field_name == "status":
            return False
        return field_name in self.settings.owned_fields_for(label)

    # Multi-source support -----------------------------------------------------------------------------------------
    def multi_source(self):
        if self._multi_source is None:
            from ..models import DataSource

            self._multi_source = DataSource.objects.filter(enabled=True).exclude(pk=self.source.pk).exists()
        return self._multi_source

    def other_observations(self, obj):
        """
        Latest observation of obj from each other source that reported it in the last source_stale_days:
        {name: (priority, data, source pk)}.
        """
        if not self.multi_source():
            return {}
        from ..models import Observation

        if self._others is None:
            self._others = {}
        ct = ContentType.objects.get_for_model(obj)
        cache_key = (ct.pk, obj.pk)
        if cache_key not in self._others:
            rows = (Observation.objects
                    .filter(matched_type=ct, matched_id=obj.pk, in_snapshot__status="completed",
                            in_snapshot__data_source__enabled=True,
                            in_snapshot__started__gte=timezone.now() - source_stale_after())
                    .exclude(in_snapshot__data_source=self.source)
                    # Order by the raw FK column: ordering by the relation would use DataSource's default ordering
                    # (name) and no longer match DISTINCT ON.
                    .order_by("in_snapshot__data_source_id", "-in_snapshot__started")
                    .distinct("in_snapshot__data_source_id")
                    .values("data", "natural_key", "in_snapshot__data_source__name", "in_snapshot__data_source__priority",
                            "in_snapshot__data_source_id"))
            self._others[cache_key] = {
                r["in_snapshot__data_source__name"]: (r["in_snapshot__data_source__priority"],
                                                   {**(r["natural_key"] or {}), **(r["data"] or {})},
                                                   r["in_snapshot__data_source_id"])
                for r in rows
            }
        return self._others[cache_key]

    # Generic field comparison -------------------------------------------------------------------------------------
    def run_fields(self, slug, obs, obj, parent=None, skip=()):
        check = self.check(slug)
        if check is None or obj is None or not self.in_scope(check, obj, parent):
            return
        label = model_label(obj)
        data = {**(obs.natural_key or {}), **(obs.data or {})}
        for spec in check.enabled_fields():
            name = spec["field"]
            if not reported(name, data.get(name)) or name in skip:
                continue  # the source does not report this field (or the caller compares it itself)
            if spec.get("only_when_up") and str(data.get("oper_status", "up")).lower() not in ("up", "true", "1"):
                continue
            if name in ("mode", "untagged_vlan", "tagged_vlans") and _default_switchport(obj, data):
                continue  # an access port on VLAN 1 is the default, equivalent to NetBox recording no mode
            if name == "untagged_vlan" and _default_native_vlan(obj, data):
                continue  # a trunk's native VLAN 1 is the switch default, as on access ports
            if spec.get("skip_if_documented_blank") and resolve_path(obj, spec.get("netbox") or name) in (None, ""):
                continue  # NetBox does not document this value at all: not drift
            if spec.get("skip_if_virtual_disks") and getattr(obj, "virtualdisks", None) is not None \
                    and obj.virtualdisks.exists():
                continue
            if spec.get("apply") == "status" and label == "virtualization.virtualmachine" and \
                    obj.status in self.vm_status_preserve:
                continue  # the source keeps this status as NetBox has it (planned, staged, ...)
            comparator = spec.get("comparator", "exact")
            documented = resolve_path(obj, spec.get("netbox") or name,
                                      as_object=comparator in OBJECT_COMPARATORS)
            observed = data[name]
            sources = {self.source.name: observed}
            winner_priority, winner_value = self.source.priority, observed
            # With a source of truth for this data area exactly one source is in charge of the object, so other
            # sources' values don't count; without one, the higher priority wins.
            chosen = self.ownership.rules.get(self.ownership.area(obs.obs_type, obs.data))
            for source_name, (priority, other, source_id) in self.other_observations(obj).items():
                if chosen is not None:
                    break
                if reported(name, other.get(name)):
                    sources[source_name] = other[name]
                    if priority > winner_priority:
                        winner_priority, winner_value = priority, other[name]
            observed = winner_value
            compare_value = observed
            transform = spec.get("transform")
            if transform in COMPARE_TRANSFORMS:
                compare_value, ok = self.transform(transform, observed, obj, parent)
                if not ok:
                    compare_value = observed
            if comparators.compare(comparator, compare_value, documented, spec):
                continue
            if name == "speed_kbps" and _slower(compare_value, documented) and not self.report_lower_speed:
                continue  # negotiated down: NetBox keeps the intended speed unless the setting asks otherwise
            conflicts = {k: display(v) for k, v in sources.items()} if len({str(v) for v in sources.values()}) > 1 \
                else {}
            apply_field = spec.get("apply")
            # A relation rule is the operator's own decision, so it applies even to a NetBox-owned field.
            informational = bool(apply_field) and self.owned(label, apply_field, spec.get("status_exception")) \
                and name not in getattr(obs, "_rule_fields", ())
            if informational and (not self.settings.show_owned_as_info or observed in (None, "", [])):
                continue  # hidden, or the network has nothing to say about a NetBox-owned field
            proposal, note = (None, "")
            if apply_field and not informational:
                proposal, note = self.field_proposal(obj, spec, observed, parent, data)
            display_documented = display(documented)
            kind = msg.FIELD_KINDS.get(name)
            vlan_names = self.vlan_names(obj, parent) if kind in ("vlan", "vlans") else None
            shown_observed = compare_value if transform in ("gb_to_mb",) else observed
            # Decimals (vCPUs) go to the wording as numbers, so they read '6', not '6.00'.
            lines = [msg.change_line(spec.get("label", name),
                                     documented if isinstance(documented, Decimal) else display_documented,
                                     display(shown_observed), kind, vlan_names)]
            if proposal and "mode" in (proposal.get("fields") or {}) and name != "mode":
                # The VLAN fix sets the 802.1Q mode too: its own line, so it doesn't read as one more VLAN.
                lines.append(msg.change_line("802.1Q mode", getattr(obj, "mode", None) or None,
                                             proposal["fields"]["mode"], "mode"))
            if informational:
                note = msg.info("NetBox-owned: information only")
            elif apply_field and not proposal and note:
                note = msg.no_fix(note.split("no fix:", 1)[-1])
            else:
                note = None
            self.add(Detection(
                kind=check.kind, object_type=obs.obs_type, key_str=nb_key(obj), field=name,
                name=self.label(obs, obj), check=check, severity=check.default_severity, netbox_object=obj,
                observed_key=obs.natural_key, observation=obs, informational=informational, conflicts=conflicts,
                field_diffs={name: {"label": spec.get("label", name), "observed": display(observed),
                                    "documented": display_documented, "netbox_field": apply_field or ""}},
                proposed_change=proposal,
                parts=msg.parts(lines=lines, note=note),
            ))

    # Observed -> NetBox value conversion --------------------------------------------------------------------------
    def transform(self, name, value, obj=None, parent=None, data=None):
        """Returns (converted, ok). `data` is the observation's data, for transforms that need its site."""
        from dcim.models import DeviceType, Platform
        from ipam.models import VLAN, VRF
        from virtualization.models import Cluster

        try:
            if name in (None, ""):
                return value, True
            if name in ("upper", "int", "bool", "gb_to_mb") and value in (None, ""):
                return None, False  # not reported: nothing to compare or write
            if name == "upper":
                return str(value).strip().upper(), True
            if name == "int":
                return int(float(value)), True
            if name == "bool":
                if isinstance(value, str):
                    return value.strip().lower() in ("true", "up", "enabled", "1", "yes"), True
                return bool(value), True
            if name == "gb_to_mb":
                return int(round(float(value) * 1000)), True
            if name == "interface_mode":
                return INTERFACE_MODES.get(str(value or "").lower(), None), str(value or "").lower() in INTERFACE_MODES
            if name == "power_status":
                status = comparators.power_status(value)
                return status, status is not None
            if name == "availability":
                status = comparators.AVAILABILITY_STATUS.get(str(value or "").lower())
                return status, status is not None
            if name == "site_vlan":
                if value in (None, ""):
                    return None, True
                vlan = site_vlan(value, observed_site(obj, data))
                return (vlan.pk if vlan else None), vlan is not None
            root = root_of(obj) or root_of(parent)
            if name in ("vlan", "vlans"):
                vids = value if isinstance(value, (list, tuple)) else ([value] if value not in (None, "") else [])
                qs = VLAN.objects.get_for_device(root) if hasattr(root, "device_type") else VLAN.objects.all()
                pks = []
                for vid in vids:
                    hits = list(qs.filter(vid=int(vid)).values_list("pk", flat=True)[:2])
                    if len(hits) != 1:
                        return None, False
                    pks.append(hits[0])
                if name == "vlan":
                    return (pks[0] if pks else None), True
                return pks, True
            if name == "lag":
                if value in (None, ""):
                    return None, True
                lag = self.matcher.device_interfaces(root).get(value) if root else None
                return (lag.pk if lag else None), lag is not None
            if name == "vrf":
                if value in (None, ""):
                    return None, True
                hits = list(VRF.objects.filter(name__iexact=value).values_list("pk", flat=True)[:2])
                return (hits[0] if len(hits) == 1 else None), len(hits) == 1
            if name == "cluster":
                hits = list(Cluster.objects.filter(name__iexact=value).values_list("pk", flat=True)[:2])
                return (hits[0] if len(hits) == 1 else None), len(hits) == 1
            if name in NAMED_MODELS:
                if value in (None, ""):
                    return None, True
                filters = {"name__iexact": value, **NAMED_MODELS[name][1]}
                hits = list(proposals.get_model(NAMED_MODELS[name][0]).objects.filter(**filters)
                            .values_list("pk", flat=True)[:2])
                return (hits[0] if len(hits) == 1 else None), len(hits) == 1
            if name == "device_type":
                for lookup in ("model__iexact", "part_number__iexact", "slug__iexact", "model__iendswith"):
                    hits = list(DeviceType.objects.filter(**{lookup: value}).values_list("pk", flat=True)[:2])
                    if len(hits) == 1:
                        return hits[0], True
                return None, False
            if name == "platform":
                for lookup in ("slug__iexact", "name__iexact"):
                    hits = list(Platform.objects.filter(**{lookup: value}).values_list("pk", flat=True)[:2])
                    if len(hits) == 1:
                        return hits[0], True
                return None, False
            if name == "mac":
                mac = normalise.mac(value)
                return mac, bool(mac)
        except (TypeError, ValueError):
            return None, False
        return value, True

    def field_proposal(self, obj, spec, observed, parent=None, data=None):
        apply_field = spec["apply"]
        transform = spec.get("transform")
        if transform == "mac":
            mac = normalise.mac(observed)
            if not mac:
                return None, "no fix: invalid MAC"
            return self.mac_proposal(obj, mac, set_primary=True), ""
        if transform == "vm_primary_ip":
            return self.primary_ip_proposal(obj, observed)
        if transform == "vm_vlan":
            vlan = vm_vlan(obj.virtual_machine, observed, (data or {}).get("portgroup"))
            value, ok = (vlan.pk if vlan else None), vlan is not None
        else:
            value, ok = self.transform(transform, observed, obj, parent, data=data)
        if not ok:
            return None, f"no fix: {self.no_match_reason(transform, observed, obj, parent, data=data)}"
        kind = msg.FIELD_KINDS.get(spec["field"])
        shown = value if transform == "gb_to_mb" else observed
        summary = f"{self.where(obj)}: " + msg.change(
            spec.get("label", apply_field), display(resolve_path(obj, spec.get("netbox") or apply_field)),
            display(shown), kind, self.vlan_names(obj, parent) if kind in ("vlan", "vlans") else None)
        try:
            model_field = obj._meta.get_field(apply_field)
        except Exception:
            return None, "no fix: field cannot be updated"
        fields = {}
        if apply_field in ("untagged_vlan", "tagged_vlans") and not getattr(obj, "mode", None):
            # NetBox only accepts VLANs on an interface with an 802.1Q mode: set the observed mode in the same fix.
            mode = INTERFACE_MODES.get(str((data or {}).get("mode") or "").lower())
            if not mode:
                return None, "no fix: no 802.1Q mode known"
            fields["mode"] = mode
            summary += f"; 802.1Q mode: {msg.NOT_SET} → {msg.format_value(mode, 'mode')}"
        if model_field.many_to_many:
            effective_mode = fields.get("mode") or getattr(obj, "mode", None)
            if apply_field == "tagged_vlans" and effective_mode != "tagged":
                return None, "no fix: interface is not in tagged mode"
            return proposals.update(obj, fields, summary, m2m={apply_field: value}), ""
        return proposals.update(obj, {**fields, apply_field: value}, summary), ""

    def no_match_reason(self, transform, value, obj=None, parent=None, data=None):
        """Why an observed value has no NetBox counterpart, in words ('VLANs 42, 43 aren't available to sw1 ...')."""
        from ipam.models import VLAN

        root = root_of(obj) or root_of(parent)
        where = f" to {root}" if root is not None else ""
        if transform == "vm_vlan":
            return f"no single VLAN {value} is available to {root} in NetBox (Drift doesn't create VLANs)"
        if transform == "site_vlan":
            site = observed_site(obj, data)
            return f"no single VLAN {value} is available at {site or 'its site'} in NetBox"
        if transform in ("vlan", "vlans"):
            vids = value if isinstance(value, (list, tuple)) else ([value] if value not in (None, "") else [])
            qs = VLAN.objects.get_for_device(root) if hasattr(root, "device_type") else VLAN.objects.all()
            absent, several = [], []
            for vid in vids:
                try:
                    count = qs.filter(vid=int(vid)).count()
                except (TypeError, ValueError):
                    count = 0
                (absent if count == 0 else several if count > 1 else []).append(str(vid))
            parts = []
            if absent:
                parts.append(f"VLAN{'s' if len(absent) > 1 else ''} {', '.join(absent)} "
                             f"{'aren' if len(absent) > 1 else 'isn'}'t available{where} in NetBox")
            if several:
                parts.append(f"VLAN{'s' if len(several) > 1 else ''} {', '.join(several)} "
                             f"{'are' if len(several) > 1 else 'is'} defined more than once{where}")
            return "; ".join(parts) or "no matching VLAN in NetBox"
        reasons = {
            "lag": f"no LAG {value} on {root} in NetBox" if root else f"no LAG {value} in NetBox",
            "vrf": f"no single VRF named {value} in NetBox",
            "cluster": f"no single cluster named {value} in NetBox",
            "site": f"no site named {value} in NetBox",
            "tenant": f"no tenant named {value} in NetBox",
            "vm_role": f"no VM role named {value} in NetBox",
            "device_role": f"no device role named {value} in NetBox",
            "device_type": f"no device type matching {value} in NetBox",
            "platform": f"no platform matching {value} in NetBox",
            "interface_mode": f"unknown 802.1Q mode {value}",
            "power_status": f"unknown power state {value}",
            "availability": f"unknown device status {value}",
            "mac": f"{value} isn't a valid MAC address",
        }
        return reasons.get(transform, "no matching NetBox value")

    def mac_proposal(self, interface, mac, set_primary=False, also_on=()):
        from dcim.models import MACAddress

        existing = MACAddress.objects.filter(mac_address=mac).first()
        if existing is not None and also_on:
            names = ", ".join(sorted(str(i) for i in also_on))
            return proposals.create("dcim.macaddress", {"mac_address": mac, "assigned_object": proposals.gfk(interface)},
                                    f"{self.where(interface)}: add MAC {mac} (also recorded on {names}, ESXi's name "
                                    f"for this port)",
                                    unique={"model": "dcim.macaddress",
                                            "filter": {"mac_address": mac, "interface": interface.pk}},
                                    post={"set_primary_mac": proposals.gfk(interface)} if set_primary else None)
        if existing is not None:
            if existing.assigned_object_id is None:
                extra = {"post": {"set_primary_mac": proposals.gfk(interface)}} if set_primary else None
                return proposals.update(existing, {"assigned_object": proposals.gfk(interface)},
                                        f"{self.where(interface)}: assign existing MAC {mac}", extra=extra)
            return None  # assigned elsewhere: say so rather than record it twice
        # The same MAC can sit on several interfaces (a switch's VLAN interfaces share one), so "already there" means
        # on this interface: a fix in the same run that gives another interface this MAC doesn't stand in for it.
        on = "vminterface" if interface._meta.model_name == "vminterface" else "interface"
        return proposals.create("dcim.macaddress", {"mac_address": mac, "assigned_object": proposals.gfk(interface)},
                                f"{self.where(interface)}: add MAC {mac}",
                                unique={"model": "dcim.macaddress",
                                        "filter": {"mac_address": mac, on: proposals.ref(interface)}},
                                post={"set_primary_mac": proposals.gfk(interface)} if set_primary else None)

    def undocumented(self, slug, obs, parent, proposal, parts=None, name=None, depends_on=None):
        check = self.check(slug)
        if check is None:
            return None
        if parent is not None and check.scope_filter and not self.in_scope(check, parent, parent):
            return None
        if depends_on is None:
            depends_on = parent.fingerprint if isinstance(parent, proposals.Pending) else ""
        return self.add(Detection(
            kind=check.kind, object_type=obs.obs_type, key_str=obs.key_str, name=name or self.label(obs, None, parent),
            check=check, severity=check.default_severity, observed_key=obs.natural_key, observation=obs,
            field_diffs={"_object": {"label": "Object", "observed": display(obs.data), "documented": None}},
            proposed_change=proposal,
            parts=parts or msg.not_in_netbox(obs.get_obs_type_display().lower(), name or self.label(obs, None, parent)),
            context=context_for(parent), depends_on=depends_on or "",
        ))

    # Dispatch ------------------------------------------------------------------------------------------------------
    def warn_rejected_area(self, obs):
        """One snapshot warning per observation type and area that don't go together."""
        area = domains.rejected_area(self.source, obs.obs_type, obs.data)
        if area is None or (obs.obs_type, area) in self.rejected_areas:
            return
        self.rejected_areas.add((obs.obs_type, area))
        self.snapshot.warnings.append({
            "pointer": f"observation:{obs.pk}",
            "message": f"The data area '{area}' was ignored: observations of type {obs.obs_type} can't belong to it. "
                       f"They count as their type's usual area."})

    def evaluate(self, obs, match, parent):
        obs._parent_obj, obs._passed_over = parent, match.passed_over
        self.warn_rejected_area(obs)
        if match.ambiguous:
            self.evaluated_keys.add(obs.key_str)
            for candidate in match.candidates:  # any of them may be the one seen: none is missing
                self.possible.setdefault(model_label(candidate), set()).add(candidate.pk)
            candidates = ", ".join(str(c) for c in match.candidates[:5])
            self.add(Detection(
                kind=DeviationKindChoices.COMPLIANCE, object_type=obs.obs_type, key_str=obs.key_str,
                field="ambiguous_identity", name=self.label(obs, None, parent), severity=SeverityChoices.MEDIUM,
                observed_key=obs.natural_key, observation=obs,
                field_diffs={"_identity": {"label": f"Ambiguous match by {match.method}", "observed": obs.natural_key,
                                           "documented": [str(c) for c in match.candidates[:10]]}},
                parts=msg.parts(f"Matches {len(match.candidates)} NetBox objects by {match.method}",
                                [msg.line("Candidates", candidates)],
                                msg.next_step("remove the duplicate in NetBox, or make it unique")),
                context=context_for(match.candidates[0] if match.candidates else parent),
            ))
            return
        # The keys this observation covers only count once its checks have run: after a failure nothing is known about
        # its open deviations, and counting them as evaluated would resolve them.
        evaluated, self.evaluated_keys = self.evaluated_keys, set()
        try:
            self.note_match(obs, match.obj)
            handler = getattr(self, f"eval_{obs.obs_type}", None)
            if handler is not None:
                # A savepoint keeps a failed query from aborting the surrounding transaction.
                with transaction.atomic():
                    handler(obs, match.obj, parent)
        except JobTimeoutException:
            raise
        except Exception as exc:  # keep one bad observation from failing the whole snapshot
            logger.exception("Check evaluation failed for observation %s", obs.pk)
            obs._failed = True  # not checked: processing.Unchecked keeps its deviations
            self.snapshot.warnings.append({"pointer": f"observation:{obs.pk}",
                                           "message": f"Evaluation error: {type(exc).__name__}"})
            self.unjudged_keys |= self.evaluated_keys
            self.evaluated_keys = set()
            root = root_of(match.obj) or root_of(parent)
            if root is not None:
                self.unjudged_observations.add((obs.obs_type, canonical_json(obs.natural_key or {}),
                                                (root._meta.model_name, root.pk)))
            if match.obj is not None:
                self.possible.setdefault(model_label(match.obj), set()).add(match.obj.pk)
        finally:
            evaluated |= self.evaluated_keys
            self.evaluated_keys = evaluated

    # Devices ------------------------------------------------------------------------------------------------------
    def eval_device(self, obs, obj, parent):
        if obj is not None and (obs.data or {}).get("interfaces_complete") is False:
            self.partial_devices.add(obj.pk)  # the source could not list every interface on this device
        if obj is not None:
            if self.source.type == DataSourceTypeChoices.MERAKI and "role" in (obs.data or {}):
                # The role comes from the source's own role map (the operator's choice, like a relation rule), so
                # it's compared and fixed even though NetBox owns the role field by default.
                obs._rule_fields = {"role"}
            self.run_fields("device-fields", obs, obj, parent)
            return
        from dcim.models import DeviceType, Platform

        data = {**(obs.data or {}), **(obs.natural_key or {})}
        hostname = data.get("hostname") or data.get("name") or ""
        fields = {"name": hostname or None, "serial": str(data.get("serial") or "").upper(), "status": "active"}
        inputs = []
        device_type = None
        for lookup in ("model__iexact", "part_number__iexact", "slug__iexact", "model__iendswith"):
            if data.get("model"):
                hits = list(DeviceType.objects.filter(**{lookup: data["model"]})[:2])
                if len(hits) == 1:
                    device_type = hits[0]
                    break
        inputs.append(required_input("device_type", "dcim.devicetype", "Device type",
                                     default=device_type.pk if device_type else None,
                                     help_text=f"Observed model: {data.get('model') or 'unknown'}"))
        if data.get("platform"):
            platform = only(Platform.objects.filter(slug__iexact=data["platform"])) or \
                only(Platform.objects.filter(name__iexact=data["platform"]))
            if platform:
                fields["platform"] = platform.pk
        site = self.guess_site(obs, parent)
        inputs.append(required_input("site", "dcim.site", "Site", default=site.pk if site else None))
        from dcim.models import DeviceRole

        role = (only(DeviceRole.objects.filter(name__iexact=data["role"])) if data.get("role") else None) or \
            self.guess_role(hostname)
        inputs.append(required_input("role", "dcim.devicerole", "Device role", default=role.pk if role else None))
        unique = {"model": "dcim.device", "filter": {"serial__iexact": fields["serial"]}} if fields["serial"] else \
            {"model": "dcim.device", "filter": {"name__iexact": hostname}}
        proposal = proposals.create("dcim.device", fields, f"Add device {hostname or fields['serial']}",
                                    unique=unique, required_inputs=inputs,
                                    post=self.identity_post(data.get("external_id")))
        mgmt = normalise.ip_host(data.get("management_ip"))
        detail = ", ".join(str(data[k]) for k in ("model", "serial", "management_ip") if data.get(k))
        detection = self.undocumented("device-undocumented", obs, parent, proposal,
                                      parts=msg.not_in_netbox("device", hostname or mgmt or fields["serial"], detail),
                                      name=hostname or mgmt or fields["serial"])
        if detection is not None:
            # Its interfaces, modules and inventory are checked too, with fixes that refer to it (applied after it).
            obs._pending = proposals.Pending("dcim.device", unique["filter"], hostname or fields["serial"],
                                             fingerprint=detection.fingerprint, site=site, device_type=device_type)

    def guess_site(self, obs, parent):
        from dcim.models import Site

        from ..models import SiteMapping

        data = obs.data or {}
        for key in ("network_id", "datacenter", "site"):
            if data.get(key):
                mapping = SiteMapping.objects.filter(data_source=self.source, external_id=str(data[key])) \
                    .exclude(site=None).first()
                if mapping:
                    return mapping.site
        if data.get("site"):
            site = Site.objects.filter(slug__iexact=data["site"]).first() or \
                Site.objects.filter(name__iexact=data["site"]).first()
            if site:
                return site
        if parent is not None and getattr(parent, "site", None) is not None:
            return parent.site
        scope_sites = (self.snapshot.scope or {}).get("sites") or []
        if len(scope_sites) == 1:
            site = Site.objects.filter(slug=scope_sites[0]).first()
            if site:
                return site
        site_ids = self.source.scope_site_ids()
        if len(site_ids) == 1:
            return Site.objects.filter(pk__in=site_ids).first()
        return None

    def guess_role(self, hostname):
        import re

        from dcim.models import DeviceRole

        for pattern in self.settings.role_patterns or []:
            try:
                if hostname and re.search(pattern.get("regex", ""), hostname, re.I):
                    role = DeviceRole.objects.filter(slug=pattern.get("role")).first()
                    if role:
                        return role
            except re.error:
                continue
        return None

    def eval_module(self, obs, obj, parent):
        from dcim.models import ModuleBay, ModuleType

        data = {**(obs.data or {}), **(obs.natural_key or {})}
        if obj is not None:
            self.run_fields("module-fields", obs, obj, parent, skip=("model",))
            self.module_type_check(obs, obj, parent, data)
            return
        if isinstance(parent, proposals.Pending):
            return self.pending_module(obs, parent, data)
        if data.get("bay_kind"):
            return self.undocumented_hinted_module(obs, parent, data)
        proposal, note = None, ""
        bay = ModuleBay.objects.filter(device=parent, name__iexact=data.get("bay") or data.get("name") or "").first() \
            if parent is not None else None
        module_type = only(ModuleType.objects.filter(model__iexact=data["model"])) if data.get("model") \
            else None
        if bay is not None and module_type is not None and getattr(bay, "installed_module", None) is None:
            proposal = proposals.create("dcim.module", {"device": parent.pk, "module_bay": bay.pk,
                                                        "module_type": module_type.pk,
                                                        "serial": str(data.get("serial") or "").upper(),
                                                        "status": "active"},
                                        f"{parent} {bay}: install {module_type}",
                                        unique={"model": "dcim.module", "filter": {"module_bay": bay.pk}})
        else:
            note = "the bay or module type isn't in NetBox, or several module types have that model"
        self.undocumented("module-undocumented", obs, parent, proposal,
                          parts=msg.not_in_netbox("module", f"{data.get('model') or '?'} in {data.get('bay') or '?'}",
                                                  data.get("serial") and f"serial {data['serial']}", note,
                                                  label="Seen with"),
                          name=f"{data.get('bay') or data.get('model') or '?'}")

    def pending_module(self, obs, device, data):
        """
        A module in a device Drift creates: installed in the bay the device type gives it, by the same run. Parts
        reported by kind of bay (iDRAC) need the device's bays to choose from: they're checked once it exists.
        """
        from dcim.models import ModuleBayTemplate, ModuleType

        bay_name = data.get("bay") or data.get("name") or ""
        device_type = getattr(device, "device_type", None)
        if data.get("bay_kind") or device_type is None or not bay_name:
            return
        template = ModuleBayTemplate.objects.filter(device_type=device_type, name__iexact=bay_name).first()
        module_type = only(ModuleType.objects.filter(model__iexact=data["model"])) if data.get("model") \
            else None
        proposal, note = None, ""
        if template is not None and module_type is not None:
            bay = proposals.Pending("dcim.modulebay", {"device": device, "name": template.name}, template.name,
                                    device=device)
            proposal = proposals.create("dcim.module", {"device": proposals.ref(device), "module_bay": bay.ref(),
                                                        "module_type": module_type.pk,
                                                        "serial": str(data.get("serial") or "").upper(),
                                                        "status": "active"},
                                        f"{device} {template.name}: install {module_type}",
                                        unique={"model": "dcim.module", "filter": {"module_bay": bay.ref()}})
        else:
            note = "the bay or module type isn't in NetBox, or several module types have that model"
        self.undocumented("module-undocumented", obs, device, proposal,
                          parts=msg.not_in_netbox("module", f"{data.get('model') or '?'} in {bay_name}",
                                                  data.get("serial") and f"serial {data['serial']}", note,
                                                  label="Seen with"),
                          name=bay_name)

    def undocumented_hinted_module(self, obs, parent, data):
        """
        A part reported by kind of bay (iDRAC): install it in the server's bay of that kind, choosing or creating its
        module type. With no such bay the fix adds it; when Drift can't tell which bay (or a module NetBox has may be
        this part, in a bay Drift doesn't recognise), the bay is chosen in the fix and renamed so it's found from then
        on. An inventory item recorded for the part is replaced by the module.
        """
        from dcim.models import InventoryItem, Manufacturer, ModuleTypeProfile

        from .hardware import (module_type_for, normalise_part, resolve_bay, slot_missing, standard_bay, type_keys,
                               type_matches, unclaimed_modules)

        if parent is None or not hasattr(parent, "device_type"):
            return
        name = str(data.get("name") or "")
        kind, slot = data["bay_kind"], data.get("slot")
        bay, candidates = resolve_bay(parent, kind, slot)
        bay_name, bay_position = standard_bay(parent, kind, slot)
        shown = " ".join(x for x in (data.get("model") or data.get("description") or "", f"({name})") if x)
        serial = data.get("serial") and f"serial {data['serial']}"
        unclaimed, suggested_bay = [], None
        if bay is None:
            unclaimed = unclaimed_modules(parent, kind, self.reported_modules(obs))
            if slot_missing(candidates, slot):
                candidates = []  # bays of that kind exist, but not this slot's: it's added like a missing one
            reported = bool(data.get("model") or data.get("part_id"))
            alike = [m for m in unclaimed if reported and type_matches(m.module_type, data, self.source)]
            pick = alike if len(alike) == 1 else unclaimed if len(unclaimed) == 1 else []
            suggested_bay = pick[0].module_bay if pick else None

        suggested = module_type_for(data, self.source)
        maker = Manufacturer.objects.filter(name__iexact=data.get("manufacturer") or "").first() \
            or Manufacturer.objects.filter(name__iexact="Dell").first() \
            or Manufacturer.objects.filter(name__istartswith="Dell").first()
        profile_name = {"psu": "Power supply"}.get(kind, "Expansion card")
        profile = ModuleTypeProfile.objects.filter(name__iexact=profile_name).first()
        part = str(data.get("part_id") or "")
        hint = f"Best guess: {suggested}, from the part number, the model or a module type chosen before." \
            if suggested else "No module type matches this part yet: choose one, or create it."
        inputs = []
        where = bay.name if bay is not None else bay_name
        if bay is None:
            if candidates or unclaimed:
                options = [f"{b.name} (empty)" for b in candidates if getattr(b, "installed_module", None) is None]
                options += [f"{m.module_bay.name} holds {m.module_type}, not reported by the iDRAC" for m in unclaimed]
                bay_help = (f"Drift can't tell which bay this is: {'; '.join(options)}. Choose it (it's renamed "
                            f"{bay_name} so it's found from then on), or Create new bay.")
                where = "a bay to choose"
            else:
                bay_help = f"No bay for it on this server: the fix adds {bay_name}, or choose an existing bay."
            inputs += [
                required_input("module_bay", "dcim.modulebay", "Module bay", help_text=bay_help,
                               create_option="Create new bay", query={"device_id": parent.pk},
                               default=None if candidates or unclaimed else "new",
                               suggested=suggested_bay.pk if suggested_bay else None,
                               suggested_label=suggested_bay.name if suggested_bay else None),
                required_input("new_bay_name", None, "Bay name", required=False, create_for="module_bay",
                               default=bay_name),
                required_input("new_bay_position", None, "Bay position", required=False, create_for="module_bay",
                               optional=True, default=bay_position),
            ]
        inputs += [
            required_input("module_type", "dcim.moduletype", "Module type", help_text=hint,
                           # not when the chosen bay may already hold the module (then there's nothing to install)
                           create_option="Create new module type",
                           required=bay is not None or not (candidates or unclaimed),
                           suggested=suggested.pk if suggested else None,
                           suggested_label=str(suggested) if suggested else None),
            required_input("new_type_manufacturer", "dcim.manufacturer", "Manufacturer", required=False,
                           create_for="module_type", default=maker.pk if maker else None),
            required_input("new_type_model", None, "Model", required=False, create_for="module_type",
                           default=str(data.get("model") or data.get("description") or name)[:100]),
            required_input("new_type_part", None, "Part number", required=False, create_for="module_type",
                           optional=True, default=normalise_part(part)),
        ]
        if profile is not None:
            inputs.append(required_input("new_type_profile", "dcim.moduletypeprofile", "Profile", required=False,
                                         create_for="module_type", optional=True, default=profile.pk))
        duplicate = InventoryItem.objects.filter(device=parent, name__iexact=name).first() if name else None
        if duplicate is None and data.get("serial"):
            duplicate = InventoryItem.objects.filter(device=parent, serial__iexact=data["serial"]).first()
        post = {"remember_type": type_keys(data)}
        summary = f"{parent} {where}: install {data.get('model') or name}"
        if duplicate is not None:
            post["delete_inventory_item"] = duplicate.pk
            summary += f"; remove inventory item {duplicate.name}"
        proposal = proposals.create(
            "dcim.module", {"device": parent.pk, "module_bay": bay.pk if bay else None,
                            "module_type": suggested.pk if suggested else None,
                            "serial": str(data.get("serial") or "").upper(), "status": "active"},
            summary, unique={"model": "dcim.module", "filter": {"module_bay": bay.pk if bay else None}},
            required_inputs=inputs, post=post)
        if bay is None:
            # What a chosen bay is renamed to, and how to tell whether it needs renaming.
            proposal["bay"] = {"name": bay_name, "position": bay_position, "kind": kind, "slot": slot}
        if bay is not None:
            note = None
        elif candidates or unclaimed:
            note = msg.next_step("can't tell which bay it's in: choose it in the fix")
        else:
            note = msg.info(f"no bay for it on this server: the fix adds {bay_name}")
        self.undocumented("module-undocumented", obs, parent, proposal, name=name,
                          parts=msg.not_in_netbox("module", f"{shown} in {where}", serial, label="Seen with",
                                                  note=note))

    def reported_modules(self, obs):
        """The module parts reported alongside this one (same server, same snapshot), as observation data."""
        from ..models import Observation

        cache = self.__dict__.setdefault("_reported_modules", {})
        key = obs.parent_id or repr(sorted((obs.parent_key or {}).items(), key=str))
        if key not in cache:
            siblings = Observation.objects.filter(in_snapshot_id=obs.in_snapshot_id, obs_type="module")
            siblings = siblings.filter(parent_id=obs.parent_id) if obs.parent_id \
                else siblings.filter(parent_key=obs.parent_key)
            cache[key] = [{**(o.data or {}), **(o.natural_key or {})} for o in siblings]
        return cache[key]

    def module_type_check(self, obs, module, parent, data):
        """The installed module's type against the reported model/part, knowing the iDRAC names remembered for it."""
        from .hardware import type_keys, type_matches

        check = self.check("module-fields")
        if check is None or not any(spec["field"] == "model" for spec in check.enabled_fields()):
            return
        if not self.in_scope(check, module, parent) or not (data.get("model") or data.get("part_id")):
            return
        module_type = module.module_type
        if type_matches(module_type, data, self.source):
            return
        reported = data.get("model") or data.get("part_id")
        keys = type_keys(data)
        proposal = proposals.remember_type(
            module_type, keys, f"Remember '{reported}' as module type {module_type}") if data.get("bay_kind") and keys \
            else None
        note = None if proposal else msg.no_fix("replace the module in NetBox by hand")
        self.add(Detection(
            kind=check.kind, object_type=obs.obs_type, key_str=nb_key(module), field="model",
            name=self.label(obs, module), check=check, severity=check.default_severity, netbox_object=module,
            observed_key=obs.natural_key, observation=obs,
            field_diffs={"model": {"label": "Model", "observed": str(reported), "documented": str(module_type),
                                   "netbox_field": ""}},
            proposed_change=proposal,
            parts=msg.parts(lines=[msg.change_line("Model", str(module_type), str(reported), None)],
                            note=note or (msg.next_step("if it's the same part, remember the name; if not, replace "
                                                        "the module in NetBox") if proposal else None)),
        ))

    def eval_inventory_item(self, obs, obj, parent):
        if obj is not None:
            self.run_fields("inventoryitem-fields", obs, obj, parent)
            return
        if parent is None or not hasattr(parent, "device_type"):
            return
        from dcim.models import Manufacturer

        data = {**(obs.data or {}), **(obs.natural_key or {})}
        fields = {"device": proposals.ref(parent), "name": (data.get("name") or data.get("serial"))[:64],
                  "serial": str(data.get("serial") or "").upper(), "part_id": data.get("part_id") or "",
                  "description": (data.get("description") or "")[:200]}
        manufacturer = Manufacturer.objects.filter(name__iexact=data.get("manufacturer") or "").first() \
            if data.get("manufacturer") else None
        if manufacturer:
            fields["manufacturer"] = manufacturer.pk
        proposal = proposals.create("dcim.inventoryitem", fields, f"{parent}: add inventory item {fields['name']}",
                                    unique={"model": "dcim.inventoryitem",
                                            "filter": {"device": proposals.ref(parent), "name": fields["name"]}})
        self.undocumented("inventoryitem-undocumented", obs, parent, proposal)

    # Interfaces ---------------------------------------------------------------------------------------------------
    def eval_interface(self, obs, obj, parent):
        if parent is None or not hasattr(parent, "device_type"):
            return
        data = obs.data or {}
        if data.get("present") is False:
            if obj is not None:
                self.interfaces_observed.add(obj.pk)  # listed by the device (e.g. a detached port): not missing
            return  # nothing else is known about a port that is not present
        if isinstance(parent, proposals.Pending):
            if data.get("alias") and not data.get("names"):
                return  # an OS name (vmnicN) for a port of a device Drift creates: nothing to tie it to
            self.new_interface(obs, parent)
            return
        if data.get("alias") and self.matcher.port_candidates(parent):
            self.eval_alias_port(obs, obj, parent)
            return
        if data.get("names"):
            self.eval_hardware_port(obs, obj, parent)
            return
        if obj is None:
            self.new_interface(obs, parent)
            return
        self.interfaces_observed.add(obj.pk)
        self.run_fields("interface-fields", obs, obj, parent)
        self.run_fields("interface-vlans", obs, obj, parent)
        self.run_fields("interface-lag", obs, obj, parent)
        mac = normalise.mac(data.get("mac"))
        if mac:
            self.check_interface_mac(obs, obj, mac)

    def new_interface(self, obs, device):
        """
        An interface the source reports that NetBox doesn't have: one fix creates it with everything known about it
        (mode, VLANs, LAG, MAC, MTU, speed, description). Its addresses and cable are separate fixes that refer to it
        (obs._pending), applied after it in the same run. `device` is a NetBox device, or the stand-in (Pending) for
        one a fix creates.
        """
        from dcim.models import MACAddress

        data = obs.data or {}
        names = data.get("names") or []
        reported = str((obs.natural_key or {}).get("name") or "")
        name = str(data.get("preferred_name") or names[0] or reported)[:64] if names else reported
        new_device = isinstance(device, proposals.Pending)
        if not new_device and names:
            self.alias_devices.add(device.pk)
        fields = {"device": proposals.ref(device), "name": name, "type": self.interface_type(name, data),
                  "enabled": True if names else reported_enabled(data)}
        for src, dst in (("mtu", "mtu"), ("speed_kbps", "speed")):
            if data.get(src) not in (None, ""):
                try:
                    fields[dst] = int(data[src])
                except (TypeError, ValueError):
                    pass
        if data.get("description"):
            fields["description"] = str(data["description"])[:200]
        mode = INTERFACE_MODES.get(str(data.get("mode") or "").lower())
        if mode:
            fields["mode"] = mode
        if data.get("mgmt_only"):
            fields["mgmt_only"] = True
        m2m, unresolved = {}, []
        if mode in ("access", "tagged") and data.get("untagged_vlan") not in (None, ""):
            vlan = self.vlan_for(device, data["untagged_vlan"])
            if vlan is not None:
                fields["untagged_vlan"] = vlan
            else:
                unresolved.append(f"untagged VLAN {data['untagged_vlan']}")
        if mode == "tagged" and data.get("tagged_vlans"):
            tagged = [(vid, self.vlan_for(device, vid)) for vid in data["tagged_vlans"]]
            if tagged and all(pk is not None for _, pk in tagged):
                m2m["tagged_vlans"] = [pk for _, pk in tagged]
            else:
                unresolved.append("tagged VLANs " + ", ".join(str(vid) for vid, pk in tagged if pk is None))
        depends_on = device.fingerprint if new_device else ""
        lag = self.lag_for(obs, device, data.get("lag")) if data.get("lag") and fields["type"] != "lag" else None
        if isinstance(lag, proposals.Pending):
            fields["lag"] = lag.ref()
            depends_on = lag.fingerprint or depends_on
        elif lag is not None:
            fields["lag"] = lag.pk
        elif data.get("lag") and fields["type"] != "lag":
            unresolved.append(f"LAG {data['lag']}")
        post = {}
        mac = normalise.mac(data.get("mac"))
        if mac and not MACAddress.objects.filter(mac_address=mac).exists():
            post["create_mac"] = mac
        unique_filter = {"device": device, "name": name}
        proposal = proposals.create("dcim.interface", fields, f"{self.where(device)}: add interface {name}",
                                    unique={"model": "dcim.interface",
                                            "filter": {k: proposals.ref(v) for k, v in unique_filter.items()}},
                                    m2m=m2m or None, post=post or None)
        detail = ", ".join(x for x in (
            reported if names and reported != name else "",
            msg.format_speed(fields["speed"]) if fields.get("speed") else "",
            "up" if data.get("oper_status") in ("up", True) else "",
            "disabled" if not fields["enabled"] else "",
            f"MAC {mac}" if names and mac else "", data.get("nic") or "") if x)
        parts = msg.not_in_netbox("interface", name, detail)
        if unresolved:
            parts = msg.not_in_netbox("interface", name, detail, note=msg.next_step(
                "add " + "; ".join(unresolved) + " in NetBox: the fix creates the interface without them"))
        detection = self.undocumented("interface-undocumented", obs, device, proposal, parts=parts, name=name,
                                      depends_on=depends_on)
        if detection is not None and isinstance(lag, proposals.Pending) and not lag.fingerprint:
            self._late_links.append((detection, (id(device) if new_device else device.pk,
                                                 normalise.interface_name(lag.name))))
        if detection is not None:
            obs._pending = proposals.Pending("dcim.interface", unique_filter, name, fingerprint=detection.fingerprint,
                                             device=device, type=fields["type"], media=data.get("media"),
                                             cable_id=None)
            self._new_interfaces[(id(device) if new_device else device.pk, normalise.interface_name(name))] = \
                obs._pending
            if reported and reported != name:
                self._new_interfaces[(id(device) if new_device else device.pk,
                                      normalise.interface_name(reported))] = obs._pending

    def link_late_dependents(self):
        """A LAG member found before its LAG: it depends on the LAG's fix, now that it is known."""
        for detection, key in self._late_links:
            lag = self._new_interfaces.get(key)
            if lag is not None and lag.fingerprint:
                detection.depends_on = lag.fingerprint

    def new_interface_ref(self, device, name):
        """The stand-in for an interface this snapshot proposes creating on the device, or None."""
        if device is None or not name:
            return None
        key = id(device) if isinstance(device, proposals.Pending) else device.pk
        return self._new_interfaces.get((key, normalise.interface_name(name)))

    def vlan_for(self, device, vid):
        """The primary key of the one VLAN with this ID available to the device (a new one: at its site)."""
        if isinstance(device, proposals.Pending):
            vlan = site_vlan(vid, getattr(device, "site", None))
            return vlan.pk if vlan else None
        pk, ok = self.transform("vlan", vid, None, device)
        return pk if ok else None

    def lag_for(self, obs, device, lag_name):
        """
        The LAG a new interface belongs to: the device's interface of that name, or the stand-in for one this snapshot
        reports and proposes creating (a LAG listed after its members is looked up among the reported siblings).
        """
        if not isinstance(device, proposals.Pending):
            lag = self.matcher.device_interfaces(device).get(lag_name)
            if lag is not None:
                return lag
        pending = self.new_interface_ref(device, lag_name)
        if pending is not None:
            return pending
        parent_obs = getattr(obs, "_parent_obs", None)
        for sibling in getattr(parent_obs, "_children", []):
            if sibling.obs_type == "interface" and normalise.interface_name(
                    (sibling.natural_key or {}).get("name")) == normalise.interface_name(lag_name):
                # Reported, not evaluated yet: its own fix creates it, and is found by this filter.
                return proposals.Pending("dcim.interface", {"device": device, "name": (sibling.natural_key or {})["name"]},
                                         (sibling.natural_key or {})["name"], device=device)
        return None

    @staticmethod
    def interface_type(name, data):
        explicit = str(data.get("type") or "").lower()
        lowered = normalise.interface_name(name)
        if explicit in ("virtual", "lag", "bridge"):
            return explicit
        if lowered.startswith(("port-channel", "bond", "ae")):
            return "lag"
        if lowered.startswith(("vlan", "loopback", "tunnel", "null", "nve", "bdi", "virtual")):
            return "virtual"
        speed = data.get("speed_kbps")
        try:
            speed = int(speed)
        except (TypeError, ValueError):
            speed = 0
        return {1_000_000: "1000base-t", 10_000_000: "10gbase-x-sfpp", 25_000_000: "25gbase-x-sfp28",
                40_000_000: "40gbase-x-qsfpp", 100_000_000: "100gbase-x-qsfp28", 100_000: "100base-tx"}.get(
            speed, explicit if explicit and "base" in explicit else "other")

    # Server ports reported under hardware names (iDRAC) -----------------------------------------------------------
    def eval_hardware_port(self, obs, port, device):
        """
        A port the iDRAC reports by FQDD. Matched: compare its fields and MAC (and offer the ESXi→iDRAC rename when the
        source asks for it). Not matched, on a device with physical ports: like an OS-named adapter, ask which port it
        is once every port has been through matching (evaluate_unidentified). Not matched, with no port to tie it to:
        propose creating it under the name the source prefers. Labels are never touched.
        """
        from .matching import is_port_candidate

        data = obs.data or {}
        self.alias_devices.add(device.pk)  # missing ports: only physical ports count
        if port is None:
            if not data.get("mgmt_only") and self.matcher.port_candidates(device):
                self.partial_devices.add(device.pk)
                self._unidentified.append((obs, device))
                return
            self.new_interface(obs, device)
            return
        self.interfaces_observed.add(port.pk)
        if not is_port_candidate(port) and not port.mgmt_only:
            self.kept_alias_devices.add(device.pk)  # the vmnicN interface is the port: physical ports can't be judged
        if data.get("mgmt_only"):
            self._bmc_ports.append((obs, port, device))
        self.run_fields("interface-fields", obs, port, device)
        mac = normalise.mac(data.get("mac"))
        if mac:
            self.check_interface_mac(obs, port, mac, share_with_adapter=True)
        self.check_idrac_name(obs, port, device)

    def check_idrac_name(self, obs, port, device):
        """An interface named by ESXi (vmnic4) that the source wants under its iDRAC name: rename it, keep vmnic4 as
        the label (vCenter matches ports by label, so it keeps working)."""
        from .matching import ALIAS_NAME

        preferred = str((obs.data or {}).get("preferred_name") or "").strip()[:64]
        check = self.check("interface-name-idrac")
        if not preferred or check is None or not ALIAS_NAME.match(port.name or "") or not self.in_scope(check, port):
            return
        if normalise.interface_name(port.name) == normalise.interface_name(preferred):
            return
        clash = next((i for i in self.matcher.device_interfaces(device).values()
                      if i.pk != port.pk and normalise.interface_name(i.name) == normalise.interface_name(preferred)),
                     None)
        fields = {"name": preferred}
        if not (port.label or "").strip():
            fields["label"] = port.name[:64]
        keeps = port.label.strip() if (port.label or "").strip() else port.name
        proposal = None if clash is not None else proposals.update(
            port, fields, f"{self.where(port)}: rename to {preferred}" +
            (f", label {port.name}" if "label" in fields else ""))
        fqdd = str((obs.natural_key or {}).get("name") or "")
        self.add(Detection(
            kind=check.kind, object_type="interface", key_str=f"{nb_key(port)}|idrac_name", field="name",
            name=str(port), check=check, severity=check.default_severity, netbox_object=port,
            observed_key=obs.natural_key, observation=obs,
            field_diffs={"name": {"label": "Name", "observed": preferred, "documented": port.name,
                                  "netbox_field": "name"}},
            proposed_change=proposal,
            parts=msg.parts(f"{port.name} is the iDRAC's {preferred} ({fqdd})",
                            [msg.line("Rename to", preferred), msg.line("Label (ESXi name)", keeps)],
                            msg.next_step(f"rename {clash} first, or leave this one as {port.name}")
                            if clash is not None else None)))

    def evaluate_oob(self):
        """
        The address a server's iDRAC answered on, recorded on its iDRAC interface but not as the device's
        out-of-band IP: propose setting it. Needs the IP to be in NetBox on one of the device's interfaces (the
        'IP not in NetBox' fix on the iDRAC interface adds it).
        """
        from ipam.models import IPAddress

        check = self.check("device-oob-ip")
        if check is None:
            return
        for obs, port, device in self._bmc_ports:
            if not self.in_scope(check, device):
                continue
            hosts = [normalise.ip_host((c.natural_key or {}).get("address"))
                     for c in getattr(obs, "_children", []) if c.obs_type == "ip_address"]
            host = next((h for h in hosts if h), "")
            if not host:
                continue
            key = f"{nb_key(device)}|oob_ip"
            self.evaluated_keys.add(key)
            current = device.oob_ip
            if current is not None and str(current.address.ip) == host:
                continue
            on_device = IPAddress.objects.filter(address__net_host=host, interface__device=device).first()
            proposal = proposals.update(device, {"oob_ip": on_device.pk}, f"{device}: out-of-band IP → {on_device}") \
                if on_device is not None else None
            self.add(Detection(
                kind=check.kind, object_type="device", key_str=key, field="oob_ip", name=str(device), check=check,
                severity=check.default_severity, netbox_object=device, observation=obs,
                field_diffs={"oob_ip": {"label": "Out-of-band IP", "observed": host,
                                        "documented": str(current) if current else None, "netbox_field": "oob_ip"}},
                proposed_change=proposal,
                parts=msg.parts(f"The iDRAC answers on {host}" + (f", not {current}" if current else
                                                                    ", which isn't the out-of-band IP"),
                                [msg.line("iDRAC port", port)],
                                None if on_device is not None else
                                msg.next_step(f"add {host} to {port} first (its 'IP not in NetBox' fix)")),
                context=context_for(device)))

    def evaluate_primary_ip(self):
        """
        An address the source says is the device's primary IP (Meraki's LAN IP), already on the interface it was seen
        on, but not the device's primary IP: propose making it primary. An address not in NetBox yet, or on another
        interface, is raised by the IP checks, whose fixes set the primary IP too.
        """
        check = self.check("device-primary-ip")
        if check is None:
            return
        for obs, ip, interface, device in self._primary_ips:
            if ip is None or not self.in_scope(check, device):
                continue
            field = "primary_ip6" if ip.address.version == 6 else "primary_ip4"
            key = f"{nb_key(device)}|{field}"
            self.evaluated_keys.add(key)
            if ip.assigned_object_id != interface.pk or not isinstance(ip.assigned_object, type(interface)):
                continue  # 'IP on a different interface' says so, and its fix sets the primary IP too
            current = getattr(device, field)
            if current is not None and current.pk == ip.pk:
                continue
            self.add(Detection(
                kind=check.kind, object_type="device", key_str=key, field=field, name=str(device), check=check,
                severity=check.default_severity, netbox_object=device, observation=obs,
                field_diffs={field: {"label": "Primary IP", "observed": str(ip.address),
                                     "documented": str(current.address) if current else None, "netbox_field": field}},
                proposed_change=proposals.update(device, {field: ip.pk}, f"{device}: " + msg.change(
                    "Primary IP", str(current.address) if current else None, str(ip.address))),
                parts=msg.parts(lines=[msg.change_line("Primary IP", str(current.address) if current else None,
                                                       str(ip.address))],
                                note=None),
                context=context_for(device)))

    # Server ports reported under OS names ------------------------------------------------------------------------
    def eval_alias_port(self, obs, port, device):
        """
        An adapter reported as vmnicN, on a device that has physical ports in NetBox. Matched: compare its fields and
        check the port carries its MAC and label. Not matched: the device's ports can't be judged as missing until it
        is; a 'choose the port' deviation is raised once every adapter has been matched (evaluate_unidentified).
        """
        self.alias_devices.add(device.pk)
        if port is None:
            self.partial_devices.add(device.pk)
            self._unidentified.append((obs, device))
            return
        self.interfaces_observed.add(port.pk)
        from .matching import is_port_candidate

        if not is_port_candidate(port):
            # Kept as its own vmnicN interface: which physical port this adapter is stays unknown, so the
            # device's physical ports can't be judged missing.
            self.kept_alias_devices.add(device.pk)
        self.run_fields("interface-fields", obs, port, device)
        self.port_identity(obs, device, port)

    def _alias_duplicate(self, device, alias, mac, port=None):
        """
        A separate NetBox interface for the same adapter: the one named like it, else another adapter-named
        interface (vmnicN) holding its MAC. Never a VMkernel/USB/virtual interface: ESXi gives vmk0 the MAC of the
        uplink it uses, so a MAC match alone would pick the management interface.
        """
        wanted = normalise.interface_name(alias)
        others = [i for i in self.matcher.device_interfaces(device).values() if port is None or i.pk != port.pk]
        for iface in others:
            if normalise.interface_name(iface.name) == wanted:
                return iface
        for iface in others:
            same_mac = mac and iface.primary_mac_address and normalise.mac(iface.primary_mac_address.mac_address) == mac
            if same_mac and _is_adapter_record(iface):
                return iface
        return None

    def port_identity(self, obs, device, port):
        data = obs.data or {}
        alias = str((obs.natural_key or {}).get("name") or "")
        mac = normalise.mac(data.get("mac"))
        has_mac = not mac or (port.primary_mac_address and normalise.mac(port.primary_mac_address.mac_address) == mac)
        has_label = (port.label or "").strip().lower() == alias.lower()
        duplicate = self._alias_duplicate(device, alias, mac, port)
        if has_mac and has_label and duplicate is None:
            return
        todo = [x for x in (f"MAC {mac}" if not has_mac else "", f"label {alias}" if not has_label else "") if x]
        summary = f"{self.where(port)}: " + (f"record {' and '.join(todo)}" if todo else "already identified")
        if duplicate is not None:
            summary += f"; delete duplicate interface {duplicate}"
        proposal = proposals.identify_port(device, alias, mac, port, duplicate, summary)
        self._identity_detection(obs, device, port, proposal, msg.parts(
            f"{alias} is {port}", [msg.line("Record on it", " and ".join(todo)),
                                   msg.line("Duplicate interface", duplicate)]))

    def evaluate_unidentified(self):
        """OS-named ports still not tied to a physical port: ask which port, suggesting one when it's clear."""
        taken = {obj.pk for obj in self.matcher.aliases.values() if obj is not None}
        for obs, device in self._unidentified:
            if (obs.data or {}).get("names"):
                self._unidentified_hardware_port(obs, device, taken)
                continue
            data = obs.data or {}
            alias = str((obs.natural_key or {}).get("name") or "")
            mac = normalise.mac(data.get("mac"))
            speed = data.get("speed_kbps")
            prefix = {1_000_000: "1000base", 10_000_000: "10gbase", 25_000_000: "25gbase", 40_000_000: "40gbase",
                      100_000_000: "100gbase"}.get(int(speed or 0))
            free = [c for c in self.matcher.port_candidates(device)
                    if c.pk not in taken and not c.primary_mac_address and not (c.label or "").strip()]
            same_speed = [c for c in free if prefix and str(c.type).startswith(prefix)]
            suggested = same_speed[0] if len(same_speed) == 1 else None
            detail = " · ".join(x for x in (f"MAC {mac}" if mac else "", msg.format_speed(int(speed)) if speed else "",
                                           data.get("oper_status") or "", data.get("nic") or "") if x)
            hint = f"Best guess: {suggested}, the only free {prefix.upper()} port." if suggested else ""
            duplicate = self._alias_duplicate(device, alias, mac)
            # Either an existing port, or (when the right one isn't in NetBox, e.g. a card the device type lacks) a
            # new port created with a type matching the link speed.
            if duplicate is not None and suggested is not None:
                hint = f"Best guess for a physical port: {suggested}, the only free {prefix.upper()} port."
            # The adapter's own interface (vmnic0), when there is one, is the default: keeping it changes least.
            spec = required_input("port", "dcim.interface", "Port", help_text=hint, required=False,
                                  create_option="Create new interface",
                                  query={"device_id": device.pk, "kind": "physical", "mgmt_only": "false",
                                         "name__nisw": ["vmnic", "vmk", "vusb"]},
                                  default=duplicate.pk if duplicate is not None else None,
                                  suggested=suggested.pk if suggested and duplicate is None else None,
                                  suggested_label=str(suggested) if suggested and duplicate is None else None)
            new_type = self.interface_type(alias, data)
            new_spec = required_input("new_port", None, "New interface name", required=False, create_for="port",
                                      help_text=f"Creates the port ({new_type}) on {device}, e.g. NIC Slot3/1.")
            summary = f"{device}: record {alias} (MAC {mac}) on the chosen port" + \
                (f"; delete duplicate interface {duplicate}" if duplicate is not None else "")
            proposal = proposals.identify_port(device, alias, mac, None, duplicate, summary,
                                               required_inputs=[spec, new_spec])
            proposal["new_port_type"] = new_type
            if duplicate is not None:
                parts = msg.parts(f"{alias} isn't tied to a physical port",
                                  [msg.line("Adapter", detail),
                                   msg.sentence(f"It's only recorded as its own {duplicate} interface.")],
                                  msg.next_step(f"keep the {duplicate} interface as the port, or choose the "
                                                f"physical port"))
            else:
                parts = msg.parts(f"{alias} isn't tied to a NetBox port", [msg.line("Adapter", detail)],
                                  msg.next_step("choose which port it is"))
            self._identity_detection(obs, device, None, proposal, parts)

    def _unidentified_hardware_port(self, obs, device, taken):
        """An iDRAC port that matched no NetBox port by MAC, name or cable: ask which port it is (no label is set)."""
        data = obs.data or {}
        fqdd = str((obs.natural_key or {}).get("name") or "")
        names = data.get("names") or [fqdd]
        shown = f"{names[0]} ({fqdd})" if names[0] != fqdd else fqdd
        mac = normalise.mac(data.get("mac"))
        speed = data.get("speed_kbps")
        prefix = {1_000_000: "1000base", 10_000_000: "10gbase", 25_000_000: "25gbase", 40_000_000: "40gbase",
                  100_000_000: "100gbase"}.get(int(speed or 0))
        free = [c for c in self.matcher.port_candidates(device) if c.pk not in taken and not c.primary_mac_address]
        same_speed = [c for c in free if prefix and str(c.type).startswith(prefix)]
        suggested = same_speed[0] if len(same_speed) == 1 else None
        detail = " · ".join(x for x in (f"MAC {mac}" if mac else "", msg.format_speed(int(speed)) if speed else "",
                                       data.get("oper_status") or "", data.get("nic") or "") if x)
        hint = f"Best guess: {suggested}, the only free {prefix.upper()} port." if suggested else ""
        spec = required_input("port", "dcim.interface", "Port", help_text=hint, required=False,
                              create_option="Create new interface",
                              query={"device_id": device.pk, "kind": "physical", "mgmt_only": "false",
                                     "name__nisw": ["vmnic", "vmk", "vusb"]},
                              suggested=suggested.pk if suggested else None,
                              suggested_label=str(suggested) if suggested else None)
        new_name = str(data.get("preferred_name") or names[0])[:64]
        new_type = self.interface_type(new_name, data)
        new_spec = required_input("new_port", None, "New interface name", required=False, create_for="port",
                                  default=new_name, help_text=f"Creates the port ({new_type}) on {device}.")
        summary = f"{device}: record the MAC {mac} of {shown} on the chosen port" if mac else \
            f"{device}: tie {shown} to the chosen port"
        proposal = proposals.identify_port(device, fqdd, mac, None, None, summary,
                                           required_inputs=[spec, new_spec], set_label=False)
        proposal["new_port_type"] = new_type
        parts = msg.parts(f"{shown} isn't tied to a NetBox port", [msg.line("Port", detail)],
                          msg.next_step("choose which port it is"))
        self._identity_detection(obs, device, None, proposal, parts)

    def _identity_detection(self, obs, device, port, proposal, parts):
        check = self.check("host-nic-identity")
        if check is None or not self.in_scope(check, device, device):
            return
        alias = str((obs.natural_key or {}).get("name") or "")
        self.add(Detection(
            kind=check.kind, object_type="interface", key_str=f"alias|{nb_key(device)}|{normalise.interface_name(alias)}",
            field="identity", name=str(port) if port is not None else alias, check=check,
            severity=check.default_severity, netbox_object=port if port is not None else device,
            observed_key=obs.natural_key, observation=obs,
            field_diffs={"identity": {"label": f"Port for {alias}", "observed": f"{alias} {(obs.data or {}).get('mac') or ''}".strip(),
                                      "documented": str(port) if port is not None else None}},
            proposed_change=proposal, parts=parts, context=context_for(device)))

    def fold_contained_fixes(self):
        """
        Never raise the same change twice. When every change a field fix makes to a NetBox object is also made by
        another, larger fix on the same object, drop the smaller one; an existing deviation for it closes as
        included in the larger fix. E.g. a VLAN fix on a port with no 802.1Q mode sets the mode too, so a separate
        "802.1Q mode" fix wanting that same mode is not raised.

        Only plain field updates are folded (no inputs to choose, nothing done afterwards), never informational ones.
        """
        def changes(detection):
            proposal = detection.proposed_change or {}
            if detection.informational or proposal.get("action") != "update" or proposal.get("required_inputs") \
                    or proposal.get("post") or not proposal.get("model") or not proposal.get("pk"):
                return None
            items = {("fields", k): _comparable(v) for k, v in (proposal.get("fields") or {}).items()}
            items.update({("m2m", k): _comparable(v) for k, v in (proposal.get("m2m") or {}).items()})
            return (proposal["model"], proposal["pk"]), items

        by_object = {}
        for detection in self.detections:
            parsed = changes(detection)
            if parsed is not None:
                by_object.setdefault(parsed[0], []).append((detection, parsed[1]))
        for fixes in by_object.values():
            for detection, items in fixes:
                container = next((other for other, other_items in fixes if other is not detection
                                  and len(other_items) > len(items)
                                  and all(other_items.get(k, _MISSING) == v for k, v in items.items())), None)
                if container is None:
                    continue
                self.detections.remove(detection)
                label = (container.field_diffs.get(container.field) or {}).get("label") or container.field
                self.covered[detection.fingerprint] = f"Included in the {label} fix, which makes this change too."

    def check_interface_mac(self, obs, interface, mac, share_with_adapter=False):
        """
        share_with_adapter: a server port whose MAC NetBox records only on the host's vmnicN interface (ESXi's record
        of the same adapter) gets its own record of it; vCenter's identity fix then removes the vmnicN duplicate.
        """
        check = self.check("mac-undocumented")
        if check is None or not self.in_scope(check, interface):
            return
        known = {normalise.mac(m) for m in interface.mac_addresses.values_list("mac_address", flat=True)}
        if mac in known:
            return
        records = self._adapter_records(interface, mac) if share_with_adapter else []
        if not records and self._shared_chassis_mac(interface, mac):
            return  # VLAN interfaces and port channels share the switch's MAC, already recorded on another one
        proposal = self.mac_proposal(interface, mac, set_primary=interface.primary_mac_address_id is None,
                                     also_on=records)
        self.add(Detection(
            kind=check.kind, object_type="interface", key_str=f"{nb_key(interface)}|mac|{mac}", field="mac",
            name=f"{interface} MAC {mac}", check=check, severity=check.default_severity,
            netbox_object=interface, observed_key={"mac": mac}, observation=obs,
            field_diffs={"mac": {"label": "MAC address", "observed": mac,
                                 "documented": sorted(known) or None, "netbox_field": "mac_addresses"}},
            proposed_change=proposal,
            parts=msg.not_in_netbox("MAC", mac,
                                    no_fix_text="" if proposal else "the MAC is assigned elsewhere in NetBox"),
        ))

    @staticmethod
    def _adapter_records(interface, mac):
        """The host's vmnicN interfaces holding this MAC, when those are its only holders and `interface` is a
        physical port of the same device."""
        from dcim.models import MACAddress

        from .matching import is_adapter_record, is_port_candidate

        if not is_port_candidate(interface):
            return []
        holders = [m.assigned_object for m in MACAddress.objects.filter(mac_address=mac)]
        if not holders or any(h is None or getattr(h, "device_id", None) != interface.device_id
                              or not is_adapter_record(h) for h in holders):
            return []
        return holders

    @staticmethod
    def _shared_chassis_mac(interface, mac):
        """The MAC is already recorded on another interface of the same switch (or stack)."""
        from dcim.models import Interface, MACAddress

        device = getattr(interface, "device", None)
        if device is None:
            return False
        devices = [device.pk]
        if device.virtual_chassis_id:
            devices = list(type(device).objects.filter(virtual_chassis_id=device.virtual_chassis_id)
                           .values_list("pk", flat=True))
        holders = MACAddress.objects.filter(mac_address=mac, assigned_object_type=ContentType.objects.get_for_model(
            Interface)).exclude(assigned_object_id=interface.pk).values_list("assigned_object_id", flat=True)
        return Interface.objects.filter(pk__in=list(holders), device_id__in=devices).exists()

    def eval_mac_address(self, obs, obj, parent):
        from dcim.models import Interface
        from virtualization.models import VMInterface

        if obj is not None:
            return
        mac = normalise.mac((obs.natural_key or {}).get("mac"))
        if not mac:
            return
        proposal = self.mac_proposal(parent, mac) if isinstance(parent, (Interface, VMInterface)) else None
        self.undocumented("mac-undocumented", obs, parent, proposal, parts=msg.not_in_netbox("MAC", mac), name=mac)

    def eval_vm_interface(self, obs, obj, parent):
        if parent is None or not hasattr(parent, "vcpus"):
            return
        data = obs.data or {}
        if obj is None:
            name = (obs.natural_key or {}).get("name")
            fields = {"virtual_machine": parent.pk, "name": name, "enabled": reported_enabled(data)}
            mac = normalise.mac(data.get("mac"))
            proposal = proposals.create("virtualization.vminterface", fields, f"{parent}: add interface {name}",
                                        unique={"model": "virtualization.vminterface",
                                                "filter": {"virtual_machine": parent.pk, "name": name}},
                                        post={"create_mac": mac} if mac else None)
            self.undocumented("vminterface-undocumented", obs, parent, proposal)
            return
        self.vm_interfaces_observed.add(obj.pk)
        self.run_fields("vminterface-fields", obs, obj, parent)

    # VLANs and prefixes -------------------------------------------------------------------------------------------
    def eval_vlan(self, obs, obj, parent):
        if obj is not None:
            self.run_fields("vlan-fields", obs, obj, parent)
            return
        vid = (obs.natural_key or {}).get("vid")
        try:
            vid = int(vid)
        except (TypeError, ValueError):
            return
        if vid == 1:
            return  # the default VLAN is rarely documented
        observed_name = str((obs.data or {}).get("name") or "").strip()
        # Switches name unnamed VLANs 'VLAN0043': that's no name, so it isn't shown or copied.
        named = bool(observed_name) and not re.fullmatch(rf"vlan0*{vid}", observed_name, re.I)
        name = observed_name if named else f"VLAN{vid:04d}"
        site = getattr(parent, "site", None)
        fields = {"vid": vid, "name": str(name)[:64], "status": "active"}
        inputs = [required_input("site", "dcim.site", "Site (or leave empty and choose a group)",
                                 default=site.pk if site else None, required=False),
                  required_input("group", "ipam.vlangroup", "VLAN group", required=False)]
        proposal = proposals.create("ipam.vlan", fields, f"Add VLAN {vid} ({name})", required_inputs=inputs)
        self.undocumented("vlan-undocumented", obs, parent, proposal,
                          parts=msg.parts(f"Not in NetBox: VLAN {vid} ({name})" if named else
                                          f"Not in NetBox: VLAN {vid}",
                                          [msg.sentence(f"No VLAN {vid} is available to this device." if parent
                                                        else "")]),
                          name=f"VLAN {vid}")

    def eval_prefix(self, obs, obj, parent):
        from ipam.models import Prefix

        key = obs.natural_key or {}
        if self.matcher.vrfs_apart and "vrf" in key:
            # The same prefix elsewhere isn't this one (any more: the VRF may just have been chosen). Unless another
            # observation is about it, what's open on it is settled.
            self.evaluated_keys.update(nb_key(p) for p in Prefix.objects.filter(prefix=key.get("prefix")))
        if obj is not None:
            self.run_fields("prefix-fields", obs, obj, parent, skip=("site",))
            self.check_prefix_site(obs, obj)
            return
        prefix = (obs.natural_key or {}).get("prefix")
        try:
            network = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return
        site = self.guess_site(obs, parent)
        inputs = [required_input("scope_site", "dcim.site", "Site scope", default=site.pk if site else None,
                                 required=False),
                  required_input("confirm", None, "I have confirmed this prefix is correct", choices=["yes"])]
        status = "container" if (obs.data or {}).get("status") == "container" else "active"
        vrf, vrf_problem = self.vrf_in_key(obs)
        if self.check("prefix-undocumented") is not None:
            self.undocumented_networks.add(str(network))
        fields = {"prefix": str(network), "status": status,
                  "description": str((obs.data or {}).get("description") or "")[:200], **vrf}
        where = str(obs.natural_key.get("vrf") or "")
        name = f"{network} in VRF {where}" if where else str(network)
        proposal = None if vrf_problem else proposals.create(
            "ipam.prefix", fields, f"Add prefix {name}", required_inputs=inputs,
            unique={"model": "ipam.prefix", "filter": {"prefix": str(network), **self.vrf_filter(vrf)}})
        parts = msg.not_in_netbox("prefix", name, no_fix_text=vrf_problem)
        if where and Prefix.objects.filter(prefix=str(network), vrf__isnull=True).exists():
            parts["lines"].append(msg.line("Also in NetBox", f"{network} without a VRF",
                                           hint="if it's this one, set its VRF instead of adding another"))
        self.undocumented("prefix-undocumented", obs, parent, proposal, name=name, parts=parts)

    def vrf_in_key(self, obs):
        """({"vrf": ID, or None for the global table} for a fix, why there can't be one). {} when it isn't said."""
        key = obs.natural_key or {}
        if not key.get("vrf"):
            return ({"vrf": None} if "vrf" in key and self.matcher.vrfs_apart else {}), ""
        vrf, problem = self.vrf_named(key["vrf"], passed_over=True)
        return ({"vrf": vrf.pk} if vrf else {}), problem

    @staticmethod
    def vrf_filter(fields):
        """vrf_in_key()'s fields as a filter. A proposal's filter can't have None: that means "not chosen yet"."""
        if "vrf" not in fields:
            return {}
        return {"vrf": fields["vrf"]} if fields["vrf"] else {"vrf__isnull": True}

    def eval_wireless_lan(self, obs, obj, parent):
        """An SSID broadcast at a site (Meraki): its NetBox Wireless LAN, with its VLAN and security."""
        key, data = obs.natural_key or {}, obs.data or {}
        ssid = str(key.get("ssid") or "")
        site = observed_site(None, key)
        if obj is not None:
            # The VLAN is the site's: only compared on a Wireless LAN of that site, not one shared by many sites.
            own = site is not None and obj._site_id == site.pk
            self.run_fields("wlan-fields", obs, obj, parent, skip=() if own else ("vlan",))
            return
        fields = {"ssid": ssid[:32], "status": "active",
                  **{k: data[k] for k in ("auth_type", "auth_cipher") if data.get(k)}}
        vlan = site_vlan(data.get("vlan"), site) if data.get("vlan") else None
        if vlan is not None:
            fields["vlan"] = vlan.pk
        inputs = [required_input("scope_site", "dcim.site", "Site scope", default=site.pk if site else None,
                                 required=False)]
        unique = {"model": "wireless.wirelesslan", "filter": {"ssid": ssid, "scope_id": site.pk}} if site else None
        detail = ", ".join(str(x) for x in (
            f"VLAN {data['vlan']}" if data.get("vlan") else "", data.get("auth_type") or "") if x)
        self.undocumented("wlan-undocumented", obs, None,
                          proposals.create("wireless.wirelesslan", fields,
                                           f"Add Wireless LAN {ssid}" + (f" at {site}" if site else ""),
                                           unique=unique, required_inputs=inputs),
                          parts=msg.not_in_netbox("Wireless LAN", ssid, detail), name=ssid)

    def check_prefix_site(self, obs, prefix):
        """
        A prefix the source places at a site (Meraki: its network's site) but scoped elsewhere in NetBox, or not scoped
        at all. Scoped to the site itself, one of its locations, or a region or site group containing it is fine.
        """
        from dcim.models import Site

        check = self.check("prefix-fields")
        slug = (obs.data or {}).get("site")
        if check is None or not slug or not any(f["field"] == "site" for f in check.enabled_fields()):
            return
        site = Site.objects.filter(slug=slug).select_related("region", "group").first()
        if site is None or prefix._site_id == site.pk:
            return
        if prefix._region_id and site.region_id and \
                site.region.get_ancestors(include_self=True).filter(pk=prefix._region_id).exists():
            return
        if prefix._site_group_id and site.group_id and \
                site.group.get_ancestors(include_self=True).filter(pk=prefix._site_group_id).exists():
            return
        current = prefix.scope
        documented = str(current) if current is not None else None
        site_type = ContentType.objects.get_for_model(Site)
        self.add(Detection(
            kind=check.kind, object_type="prefix", key_str=nb_key(prefix), field="site", name=str(prefix.prefix),
            check=check, severity=check.default_severity, netbox_object=prefix, observed_key=obs.natural_key,
            observation=obs,
            field_diffs={"site": {"label": "Site scope", "observed": site.name, "documented": documented,
                                  "netbox_field": "scope"}},
            proposed_change=proposals.update(prefix, {"scope_type": site_type.pk, "scope_id": site.pk},
                                             f"{prefix.prefix}: " + msg.change("Scope", documented, site.name)),
            parts=msg.parts(lines=[msg.change_line("Site scope", documented, site.name)]),
            context=context_for(site)))

    # IP addressing ------------------------------------------------------------------------------------------------
    def prefix_exists(self, host, vrf_id=None):
        from ipam.models import Prefix

        cache_key = (host, vrf_id)
        if cache_key not in self._prefix_cache:
            self._prefix_cache[cache_key] = Prefix.objects.filter(prefix__net_contains_or_equals=host).exists()
        return self._prefix_cache[cache_key]

    def eval_ip_address(self, obs, obj, parent):
        from dcim.models import Interface
        from virtualization.models import VMInterface

        key = obs.natural_key or {}
        address = normalise.ip_interface(key.get("address"))
        host = normalise.ip_host(address)
        if not host:
            return
        if isinstance(parent, proposals.Pending):
            return self.ip_on_new_interface(obs, parent, address, host)
        interface = parent if isinstance(parent, (Interface, VMInterface)) else None
        root = root_of(interface)
        if root is not None:
            vrf_name = str(key.get("vrf") or getattr(interface, "vrf", None) or "").strip()
            self.observed_ips.setdefault((vrf_name, host), {})[(model_label(root), root.pk)] = str(root)
            ct = ContentType.objects.get_for_model(interface)
            self.observed_ips_by_interface.setdefault((ct.pk, interface.pk), set()).add(host)
        vrf, vrf_problem = self.vrf_named(key.get("vrf"), obs._passed_over)
        ip = ipaddress.ip_interface(address)

        # The device's primary IP, as the source reports it (Meraki's LAN IP): the fixes that put it on its interface
        # make it primary too, and the primary-IP check compares it once it's there.
        post = None
        if (obs.data or {}).get("primary") and isinstance(interface, Interface) and root is not None:
            current = root.primary_ip6 if ip.version == 6 else root.primary_ip4
            if current is None or str(current.address.ip) != host:
                post = {"primary_of": proposals.gfk(root)}
            self._primary_ips.append((obs, obj, interface, root))

        # IP outside any documented prefix (host routes and link-local excluded).
        check = self.check("ip-no-prefix")
        if check is not None and not ip.ip.is_link_local and not ip.ip.is_loopback and ip.network.prefixlen < \
                ip.max_prefixlen and self.in_scope(check, interface) and not self.prefix_exists(host) \
                and str(ip.network) not in self.undocumented_networks:  # that prefix has its own deviation
            network = str(ip.network)
            site = getattr(root, "site", None)
            self.add(Detection(
                kind=check.kind, object_type="ip_address", key_str=f"prefix|{network}", field="prefix",
                name=network, check=check, severity=check.default_severity, observed_key=key, observation=obs,
                field_diffs={"prefix": {"label": "Containing prefix", "observed": network, "documented": None}},
                proposed_change=proposals.create(
                    "ipam.prefix", {"prefix": network, "status": "active", **({"vrf": vrf.pk} if vrf else {})},
                    f"Add prefix {network}",
                    unique={"model": "ipam.prefix", "filter": {"prefix": network}},
                    required_inputs=[
                        required_input("scope_site", "dcim.site", "Site scope", default=site.pk if site else None,
                                       required=False),
                        required_input("confirm", None, "I have confirmed this prefix is correct", choices=["yes"])])
                if not vrf_problem else None,
                parts=msg.parts(f"No NetBox prefix contains {address}", note=msg.no_fix(vrf_problem)), context=context_for(root),
            ))

        if obj is None:
            fields = {"address": address, "status": "active"}
            if vrf:
                fields["vrf"] = vrf.pk
            if interface is not None:
                fields["assigned_object"] = proposals.gfk(interface)
            dns = (obs.data or {}).get("dns_name")
            if dns:
                fields["dns_name"] = str(dns)[:255]
            where = f"{self.where(interface)}: " if interface is not None else ""
            unique = {"address__net_host": host}
            if self.matcher.vrfs_apart:  # another fix of the same run may add the same address in another VRF
                unique.update(self.vrf_filter(self.vrf_in_key(obs)[0]))
            elif vrf and obs._passed_over:
                unique["vrf"] = vrf.pk
            proposal = None if vrf_problem else proposals.create(
                "ipam.ipaddress", fields, f"{where}add IP {address}",
                unique={"model": "ipam.ipaddress", "filter": unique}, post=post)
            parts = msg.not_in_netbox("IP", address, interface, label="Seen on", no_fix_text=vrf_problem)
            parts["lines"] += self.passed_over_lines(obs)
            self.undocumented("ip-undocumented", obs, interface, proposal, parts=parts, name=address)
            return

        # Reassignment to the observed interface.
        check = self.check("ip-assignment")
        if check is not None and interface is not None and self.in_scope(check, interface):
            same = obj.assigned_object_id == interface.pk and obj.assigned_object_type_id == \
                ContentType.objects.get_for_model(interface).pk
            if not same:
                current = obj.assigned_object
                self.add(Detection(
                    kind=check.kind, object_type="ip_address", key_str=nb_key(obj), field="assigned_object",
                    name=f"{obj}", check=check, severity=check.default_severity, netbox_object=obj,
                    observed_key=key, observation=obs,
                    field_diffs={"assigned_object": {"label": "Assigned interface",
                                                     "observed": self.label(obs, interface),
                                                     "documented": self.label(obs, current) if current else None,
                                                     "netbox_field": "assigned_object"}},
                    proposed_change=proposals.update(
                        obj, {"assigned_object": proposals.gfk(interface)},
                        f"{obj}: " + msg.change("interface", self.where(current) if current else None,
                                                self.where(interface)),
                        extra={"post": post} if post else None),
                    parts=msg.parts(lines=[msg.change_line("Interface", self.where(current) if current else None,
                                                           self.where(interface))]),
                    context=context_for(interface),
                ))
        if "vrf" in key:
            self.run_fields("ip-vrf", obs, obj, interface)
        if normalise.dns_name((obs.data or {}).get("dns_name")):
            self.run_fields("ip-dns-name", obs, obj, interface)

    @staticmethod
    def vrf_named(name, passed_over=()):
        """
        (VRF or None, why no fix can use it). Names aren't unique in NetBox, so several is no answer. A VRF that isn't
        in NetBox is only a problem when the address is recorded in another one: the fix would add it outside both.
        """
        from ipam.models import VRF

        if not name:
            return None, ""
        hits = list(VRF.objects.filter(name__iexact=name)[:2])
        if len(hits) > 1:
            return None, f"several VRFs in NetBox are called {name}"
        if not hits and passed_over:
            return None, f"VRF {name} isn't in NetBox: add it first"
        return (hits[0] if hits else None), ""

    @staticmethod
    def passed_over_lines(obs):
        """The same address recorded in other VRFs, on other devices: a different address, so it wasn't matched."""
        return [msg.line("Also in NetBox", f"{ip} in VRF {ip.vrf}" if ip.vrf_id else f"{ip} without a VRF", hint=f"on {root_of(ip) or ip.assigned_object}")
                for ip in obs._passed_over[:3]]

    def ip_on_new_interface(self, obs, interface, address, host):
        """
        An address on an interface a fix creates: put on it by the same run, after it (and made the device's primary IP
        when the source says it is). An address NetBox has on another interface is left to the next collection.
        """
        from ipam.models import IPAddress

        key = obs.natural_key or {}
        device = interface.device
        vrf, vrf_problem = self.vrf_named(key.get("vrf"))
        if vrf_problem:
            self.undocumented("ip-undocumented", obs, interface, None, name=address, parts=msg.not_in_netbox(
                "IP", address, interface.described, label="Seen on", no_fix_text=vrf_problem))
            return
        addresses = IPAddress.objects.filter(address__net_host=host)
        elsewhere = False
        if vrf is not None:  # an address on something else in another VRF is a different one
            others = addresses.exclude(vrf=vrf).filter(vrf__isnull=False, assigned_object_id__isnull=False)
            elsewhere = others.exists()
            addresses = addresses.exclude(pk__in=others.values("pk"))
        existing = list(addresses[:2])
        if len(existing) > 1 or (existing and existing[0].assigned_object_id is not None):
            return
        post = None
        if (obs.data or {}).get("primary") and device is not None:
            version = ipaddress.ip_interface(address).version
            current = None if isinstance(device, proposals.Pending) else \
                (device.primary_ip6 if version == 6 else device.primary_ip4)
            if current is None or str(current.address.ip) != host:
                post = {"primary_of": proposals.gfk(device)}
        where = f"{interface.described}: "
        primary = " (primary IP)" if post else ""
        if existing:
            proposal = proposals.update(existing[0], {"assigned_object": proposals.gfk(interface)},
                                        f"{where}assign existing IP {address}{primary}",
                                        extra={"post": post} if post else None)
        else:
            fields = {"address": address, "status": "active", "assigned_object": proposals.gfk(interface)}
            if vrf:
                fields["vrf"] = vrf.pk
            dns = (obs.data or {}).get("dns_name")
            if dns:
                fields["dns_name"] = str(dns)[:255]
            unique = {"address__net_host": host, **({"vrf": vrf.pk} if elsewhere else {})}
            proposal = proposals.create("ipam.ipaddress", fields, f"{where}add IP {address}{primary}",
                                        unique={"model": "ipam.ipaddress", "filter": unique},
                                        post=post)
        self.undocumented("ip-undocumented", obs, interface, proposal,
                          parts=msg.not_in_netbox("IP", address, interface.described, label="Seen on"), name=address)

    def eval_arp_entry(self, obs, obj, parent):
        if obj is not None:
            return
        from ipam.models import Prefix

        host = normalise.ip_host((obs.natural_key or {}).get("address"))
        if not host:
            return
        container = Prefix.objects.filter(prefix__net_contains_or_equals=host).order_by("-prefix").first()
        length = container.prefix.prefixlen if container else (32 if ":" not in host else 128)
        address = f"{host}/{length}"
        proposal = proposals.create("ipam.ipaddress", {"address": address, "status": "active",
                                                       "description": "Seen in ARP"},
                                    f"Add IP {address}",
                                    unique={"model": "ipam.ipaddress", "filter": {"address__net_host": host}})
        mac = (obs.data or {}).get("mac")
        self.undocumented("arp-undocumented", obs, None, proposal, name=address,
                          parts=msg.not_in_netbox("IP", host, f"ARP, MAC {mac}" if mac else "ARP", label="Seen in"))

    # DNS and network sweeps --------------------------------------------------------------------------------------
    @staticmethod
    def dns_names(data):
        """(PTR names, every name pointing at the address), cleaned and without repeats."""
        ptr = list(dict.fromkeys(n for n in (normalise.dns_name(v) for v in data.get("ptr") or []) if n))
        others = (normalise.dns_name(v) for v in data.get("a_names") or [])
        names = list(dict.fromkeys(ptr + [n for n in others if n]))
        return ptr, names

    @staticmethod
    def dns_lines(ptr, names, proposed=None):
        """What DNS holds, and the names proposed when a domain was added to short ones (engine/dns_domains.py)."""
        aliases = [n for n in names if n not in ptr]
        lines = [msg.line("PTR records", ", ".join(ptr) or "none"),
                 msg.line("Other names pointing here", ", ".join(aliases))]
        shown = set(ptr) | set(names)
        if proposed and any(n not in shown for n in proposed):
            lines.append(msg.line("Proposed as", ", ".join(proposed), hint="domain added to the short name in DNS"))
        return lines

    @property
    def domain_rules(self):
        """The source's domains for short DNS names, loaded once per run."""
        rules = getattr(self, "_domain_rules", None)
        if rules is None:
            from .dns_domains import DomainRules

            rules = self._domain_rules = DomainRules(self.source)
        return rules

    def dns_detection(self, slug, obs, ip, field, parts, field_diffs, proposal=None, informational=False):
        check = self.check(slug)
        if check is None:
            return None
        return self.add(Detection(
            kind=check.kind, object_type=obs.obs_type, key_str=nb_key(ip), field=field, name=str(ip), check=check,
            severity=check.default_severity, netbox_object=ip, observed_key=obs.natural_key, observation=obs,
            field_diffs=field_diffs, proposed_change=proposal, informational=informational, parts=parts,
            context=context_for(ip.assigned_object) if ip.assigned_object_id else {},
        ))

    def dns_name_proposal(self, ip, candidates):
        """Set the DNS name to the one candidate, or to the one the person chooses when there are several."""
        if self.owned("ipam.ipaddress", "dns_name"):
            return None
        current = ip.dns_name or None
        if len(candidates) == 1:
            return proposals.update(ip, {"dns_name": candidates[0]},
                                    f"{ip}: " + msg.change("DNS name", current, candidates[0]))
        return proposals.update(
            ip, {"dns_name": candidates[0]}, f"{ip}: set the DNS name from DNS",
            extra={"required_inputs": [required_input(
                "dns_name", None, "DNS name", choices=candidates, suggested=candidates[0],
                help_text="DNS has several names for this address; choose the one NetBox should record.")]})

    def eval_dns_record(self, obs, obj, parent):
        """A documented address's DNS records against its DNS name in NetBox (DNS is right)."""
        if obj is None:
            return  # DNS checks only look up documented addresses; one deleted since is nothing to compare
        from ..collectors.dns_lookup import same_host

        data = obs.data or {}
        host = str(obj.address.ip)
        ptr, names = self.dns_names(data)
        forward = {normalise.dns_name(k): v or [] for k, v in (data.get("forward") or {}).items()}
        documented = normalise.dns_name(obj.dns_name)
        owned = self.owned("ipam.ipaddress", "dns_name")
        note = msg.info("NetBox-owned: information only") if owned else None

        if not documented and names:
            candidates = self.domain_rules.qualify_all(ptr or names, host)
            records = self.dns_lines(ptr, names, candidates)
            proposal = self.dns_name_proposal(obj, candidates)
            shown = candidates[0] if len(candidates) == 1 else " or ".join(candidates)
            self.dns_detection(
                "ip-dns-missing", obs, obj, "dns_name_empty",
                msg.parts(lines=[msg.change_line("DNS name", None, shown), *records], note=note),
                {"dns_name": {"label": "DNS name", "observed": shown, "documented": None, "netbox_field": "dns_name"}},
                proposal, informational=owned)
        elif documented and ptr and not any(same_host(documented, p) for p in ptr):
            candidates = self.domain_rules.qualify_all(ptr, host)
            records = self.dns_lines(ptr, names, candidates)
            proposal = self.dns_name_proposal(obj, candidates)
            shown = candidates[0] if len(candidates) == 1 else " or ".join(candidates)
            self.dns_detection(
                "ip-dns-mismatch", obs, obj, "dns_name",
                msg.parts(lines=[msg.change_line("DNS name", documented, shown), *records], note=note),
                {"dns_name": {"label": "DNS name", "observed": shown, "documented": documented,
                              "netbox_field": "dns_name"}},
                proposal, informational=owned)
        elif documented and not ptr and not any(same_host(documented, n) for n in names) and \
                host not in forward.get(documented, []):
            found = forward.get(documented)
            self.dns_detection(
                "ip-dns-no-record", obs, obj, "dns_record",
                msg.parts(f"No DNS record for {documented}",
                          [msg.line("In NetBox", documented),
                           msg.line("DNS", "no PTR record; " + (f"the name resolves to {', '.join(found)}" if found
                                                                else "the name doesn't resolve"))],
                          msg.no_fix("create the record on the DNS server, or clear the name in NetBox")),
                {"dns_record": {"label": "DNS record", "observed": None, "documented": documented}})

        records = self.dns_lines(ptr, names)
        if len(ptr) > 1 or len(names) > 1:
            what = "PTR records" if len(ptr) > 1 else "names"
            count = len(ptr) if len(ptr) > 1 else len(names)
            self.dns_detection(
                "ip-dns-multiple", obs, obj, "dns_records",
                msg.parts(f"{count} {what} for {host}", records,
                          msg.no_fix("remove the stale records on the DNS server")),
                {"dns_records": {"label": "DNS records", "observed": names, "documented": documented or None}})

        # PTR names that don't resolve back to this address. (A stale name in NetBox is the mismatch or "no record"
        # above, which say where it resolves.)
        wrong = [(name, forward[name]) for name in ptr if name in forward and host not in forward[name]]
        if wrong:
            lines = [msg.line(f"{name} resolves to", ", ".join(resolved) if resolved else "nothing (no A record)",
                              hint=f"not {host}") for name, resolved in wrong]
            self.dns_detection(
                "ip-dns-forward", obs, obj, "dns_forward",
                msg.parts("DNS name doesn't point back to this address", lines,
                          msg.no_fix("correct the A or PTR record on the DNS server")),
                {"dns_forward": {"label": "Forward lookup", "observed": {n: r for n, r in wrong},
                                 "documented": host}})

    def eval_scan_host(self, obs, obj, parent):
        """An address that answered the scan: raise it when NetBox doesn't have it."""
        if obj is not None:
            return  # documented: seen (note_match), so it isn't reported as not responding
        from ipam.choices import IPAddressStatusChoices
        from ipam.models import Prefix

        host = normalise.ip_host((obs.natural_key or {}).get("address"))
        if not host:
            return
        data = obs.data or {}
        container = Prefix.objects.filter(prefix__net_contains_or_equals=host).order_by("-prefix").first()
        length = container.prefix.prefixlen if container else (32 if ":" not in host else 128)
        address = f"{host}/{length}"
        ptr, names = self.dns_names(data)
        candidates = self.domain_rules.qualify_all(ptr or names, host)
        ports = [str(p) for p in data.get("open_ports") or []]
        via = "ping" if data.get("via") == "icmp" else "TCP"
        answered = ", ".join([via] + ([f"port{'s' if len(ports) > 1 else ''} {', '.join(ports)}"] if ports else []))
        if data.get("rtt_ms") is not None:
            answered += f" ({data['rtt_ms']} ms)"
        description = f"Seen by network scan {self.snapshot.started:%Y-%m-%d}" + \
            (f" (ports {', '.join(ports)})" if ports else "")
        # The DNS name and description come from their inputs (defaults pre-filled), so clearing one leaves it empty.
        fields = {"address": address, "status": IPAddressStatusChoices.STATUS_ACTIVE}
        if container is not None and container.vrf_id:
            fields["vrf"] = container.vrf_id
        statuses = [value for value, *_ in IPAddressStatusChoices.CHOICES]
        inputs = [
            required_input("address", None, "Address", default=address,
                           help_text="With the prefix length of the smallest NetBox prefix containing it."),
            required_input("status", None, "Status", default=IPAddressStatusChoices.STATUS_ACTIVE, choices=statuses,
                           choice_labels={value: str(label) for value, label, *_ in IPAddressStatusChoices.CHOICES}),
        ]
        if len(candidates) > 1:
            inputs.append(required_input("dns_name", None, "DNS name", choices=candidates, required=False,
                                         help_text="DNS has several names for this address."))
        else:
            inputs.append(required_input("dns_name", None, "DNS name", default=candidates[0] if candidates else None,
                                         required=False))
        inputs += [required_input("description", None, "Description", default=description[:200], required=False),
                   required_input("tag", "extras.tag", "Tag", required=False,
                                  help_text="Optional: tag the address, e.g. to review what scans added.")]
        inputs += proposals.interface_inputs()
        proposal = proposals.create("ipam.ipaddress", fields, f"Add IP {address}",
                                    unique={"model": "ipam.ipaddress", "filter": {"address__net_host": host}},
                                    required_inputs=inputs)
        self.undocumented("scan-undocumented", obs, None, proposal, name=address,
                          parts=msg.parts(f"Not in NetBox: IP {host}",
                                          [msg.line("Answered", answered),
                                           *(self.dns_lines(ptr, names, candidates) if "ptr" in data else [])]))

    # Cabling ------------------------------------------------------------------------------------------------------
    def cable_from_new_interface(self, obs, local):
        """A neighbour seen from an interface a fix creates: cable it, in the same run, when the far port is free."""
        check = self.check("cable-missing")
        if check is None:
            return
        data = obs.data or {}
        found = self.resolve_neighbor(data)
        remote = found.interface
        protocol = str(data.get("protocol") or "LLDP").upper()
        remote_label = " ".join(str(x) for x in (data.get("remote_system") or data.get("remote_chassis_id"),
                                                 data.get("remote_port")) if x) or "unknown"
        proposal, cable_line, note = None, None, None
        if remote is not None and not remote.cable_id:
            proposal, cable_line, note = self.cable_proposal(local, remote)
        else:
            note = msg.no_fix("that port already has a cable in NetBox: check which cable is right"
                              if remote is not None else found.no_fix)
        sees = self.where(remote) if remote is not None else (found.sees or remote_label)
        self.add(Detection(
            kind=check.kind, object_type="neighbor", key_str=obs.key_str, field="cable", name=local.name,
            check=check, severity=check.default_severity, observed_key=obs.natural_key, observation=obs,
            field_diffs={"cable": {"label": "Cable peer", "observed": sees, "documented": None}},
            proposed_change=proposal,
            parts=msg.parts("No cable in NetBox", [msg.line(f"{protocol} sees", sees), cable_line], note),
            context=context_for(local.device if not isinstance(local.device, proposals.Pending) else None),
            depends_on=local.fingerprint))

    def cable_proposal(self, a, b):
        """
        The connect fix with its cable type: set when a module identifies it, otherwise a guess to confirm. Returns
        (proposal, 'Cable type' line, note).
        """
        from . import cabling

        def media(end):
            return getattr(end, "media", None) if isinstance(end, proposals.Pending) else cabling.media_for(end)

        guess = cabling.guess_cable(a, b, media(a), media(b))
        labels = cabling.type_labels()
        fields = {}
        if guess["type"] and guess["certain"]:
            fields["type"] = guess["type"]
        if guess["length"] and guess["certain"]:
            fields.update(length=guess["length"], length_unit="m")
        spec = proposals.required_input(
            "type", None, "Cable type", choices=list(labels), choice_labels=labels, help_text=guess["reason"],
            default=guess["type"] if guess["certain"] else None,
            suggested=guess["type"] if guess["type"] and not guess["certain"] else None)
        proposal = proposals.connect(a, b, f"Cable {self.where(a)} ↔ {self.where(b)}", fields=fields,
                                     required_inputs=[spec])
        reason = guess["reason"].rstrip(".")
        reason = reason[:1].lower() + reason[1:]
        if guess["certain"]:
            return proposal, msg.line("Cable type", cabling.describe(guess, labels), reason), None
        if guess["type"]:
            return proposal, msg.line("Cable type (to confirm)", cabling.describe(guess, labels), reason), None
        return proposal, None, msg.next_step("choose the cable type when applying")

    def eval_neighbor(self, obs, local, parent):
        if local is None and parent is not None:
            pending = self.new_interface_ref(parent, (obs.natural_key or {}).get("local_interface"))
            if pending is not None:
                return self.cable_from_new_interface(obs, pending)
        if local is None or parent is None or isinstance(parent, proposals.Pending):
            return
        data = obs.data or {}
        found = self.resolve_neighbor(data)
        remote_iface = found.interface
        peers = [p for p in (local.connected_endpoints or []) if hasattr(p, "device")]
        remote_label = " ".join(str(x) for x in (data.get("remote_system") or data.get("remote_chassis_id"),
                                                 data.get("remote_port")) if x) or "unknown"
        protocol = str(data.get("protocol") or "LLDP").upper()
        sees = self.where(remote_iface) if remote_iface is not None else (found.sees or remote_label)
        loop = found.device is not None and _same_chassis(found.device, local.device)
        link_key = None
        if remote_iface is not None and remote_iface.pk != local.pk:
            # One key per pair of ports, so a link (or a loop) seen from both ends is one deviation.
            ends = sorted((local, remote_iface), key=lambda i: i.pk)
            link_key = f"{'loop' if loop else 'cable'}|{nb_key(ends[0])}|{nb_key(ends[1])}"
            self.evaluated_keys.add(link_key)
        if not local.cable_id:
            check = self.check("cable-missing")
            if check is None or not self.in_scope(check, local):
                return
            anchor, other, key_str, proposal = local, None, nb_key(local), None
            if loop and link_key is not None:
                if link_key in self._links:
                    return  # the same loop was already reported from its other end in this snapshot
                self._links.add(link_key)
                anchor, other = sorted((local, remote_iface), key=lambda i: i.pk)
                key_str = link_key
                parts = msg.parts(f"Loop on {anchor.device}", [msg.line(f"{protocol} links", f"{anchor} ↔ {other}")])
            elif loop:
                own = data.get("remote_port") or remote_label
                parts = msg.parts(f"Loop on {local.device}", [msg.line(f"{protocol} sees", f"its own port {own}")])
            elif remote_iface is not None and not remote_iface.cable_id:
                if link_key in self._links:
                    return  # the same link was already reported from its other end in this snapshot
                self._links.add(link_key)
                anchor, other = sorted((local, remote_iface), key=lambda i: i.pk)
                key_str = link_key
                proposal, cable_line, note = self.cable_proposal(anchor, other)
                parts = msg.parts("No cable in NetBox", [msg.line(f"{protocol} sees", self.where(other)), cable_line],
                                  note)
            else:
                # No fix: say what the neighbour is and what has to happen first.
                reason = "that port already has a cable in NetBox: check which cable is right" \
                    if remote_iface is not None else found.no_fix
                parts = msg.parts("No cable in NetBox", [msg.line(f"{protocol} sees", sees)], msg.no_fix(reason))
            self.add(Detection(
                kind=check.kind, object_type="neighbor", key_str=key_str, field="cable",
                name=str(anchor), check=check, severity=check.default_severity, netbox_object=anchor,
                observed_key=obs.natural_key, observation=obs,
                field_diffs={"cable": {"label": "Cable peer",
                                       "observed": self.where(other) if other is not None else sees,
                                       "documented": None,
                                       **({"related": found.related} if found.related and other is None else {})}},
                proposed_change=proposal, parts=parts,
            ))
            return
        check = self.check("cable-mismatch")
        if check is None or not self.in_scope(check, local) or loop:
            return
        if remote_iface is not None:
            if any(p.pk == remote_iface.pk and isinstance(p, type(remote_iface)) for p in peers):
                return
        elif found.device is not None:
            if any(_same_chassis(getattr(p, "device", None), found.device) for p in peers):
                return
        else:
            return  # the neighbour is not identifiable in NetBox: no confident opinion about the cable
        if self._through_unmonitored(peers, remote_iface):
            return  # e.g. both ends cabled to a provider's NTE: LLDP passes through the circuit, the cables are right
        documented = ", ".join(f"{p.device} {p}" for p in peers) or "no connected endpoint"
        self.add(Detection(
            kind=check.kind, object_type="neighbor", key_str=nb_key(local), field="cable_peer",
            name=str(local), check=check, severity=check.default_severity, netbox_object=local,
            observed_key=obs.natural_key, observation=obs,
            field_diffs={"cable_peer": {"label": "Cable peer", "observed": sees,
                                        "documented": documented}},
            parts=msg.parts("Cable doesn't match", [msg.line("NetBox cable", documented),
                                                    msg.line(f"{protocol} sees", sees)]),
        ))

    def monitored(self, device):
        """Whether any data source reports this device (an NTE or media converter usually isn't)."""
        if device is None:
            return False
        if device.pk not in self._monitored:
            from dcim.models import Device

            from ..models import Observation

            self._monitored[device.pk] = Observation.objects.filter(
                matched_type=ContentType.objects.get_for_model(Device), matched_id=device.pk).exists()
        return self._monitored[device.pk]

    def _through_unmonitored(self, peers, remote_iface):
        """
        The local cable and the far end's cable both end on devices no source monitors: a transparent box in between
        (a provider's NTE, a media converter), so LLDP seeing the far switch is expected, not a wrong cable.
        """
        if not peers or remote_iface is None or not remote_iface.cable_id:
            return False
        far = [p for p in (remote_iface.connected_endpoints or []) if hasattr(p, "device")]
        return bool(far) and not any(self.monitored(p.device) for p in [*peers, *far])

    def resolve_neighbor(self, data):
        """
        The NetBox device and interface an LLDP/CDP neighbour refers to.

        Order: advertised name, virtual chassis (stack) name, chassis MAC, then management IP, which is only used when
        no name was advertised: NetBox management IPs go stale (DHCP), and a name that resolves elsewhere wins.
        """
        system = str(data.get("remote_system") or "").strip()
        if system.lower() == "not advertised":
            system = ""
        device = None
        if system:
            for name in dict.fromkeys((system, system.rsplit(" - ", 1)[-1])):
                device = self._neighbor_device(hostname=name) or self._virtual_chassis_member(name, data)
                if device is not None:
                    break
        if device is None and normalise.mac(data.get("remote_chassis_id")):
            device = self._neighbor_device(mac=data.get("remote_chassis_id"))
        if device is None and not system and data.get("remote_mgmt_ip"):
            device = self._neighbor_device(management_ip=data.get("remote_mgmt_ip"))
        if device is None and not system:
            # Server NICs that send LLDP themselves advertise only their MAC: find the host port that has it.
            for value in (data.get("remote_port"), data.get("remote_chassis_id")):
                hit = self.matcher.host_port_by_mac(value)
                if hit:
                    host, port, alias = hit
                    if port is not None:
                        return NeighborMatch(host, port)
                    return NeighborMatch(
                        host, related=f"alias|{nb_key(host)}|{normalise.interface_name(alias)}",
                        sees=f"{host} adapter {alias} (MAC {normalise.mac(value)})",
                        no_fix=f"that adapter isn't tied to a NetBox port yet. First record which port on {host} "
                               f"is {alias} (its 'Server NIC not tied to a NetBox port' deviation), then the cable "
                               f"can be added")
        if device is None:
            remote_port = data.get("remote_port")
            if system:
                return NeighborMatch(sees=" ".join(str(x) for x in (system, remote_port) if x),
                                     no_fix=f"there's no {system} in NetBox: add it first")
            macs = ", ".join(dict.fromkeys(str(x) for x in (data.get("remote_chassis_id"), remote_port) if x))
            return NeighborMatch(sees=f"only a MAC address ({macs})" if macs else "a neighbour with no name",
                                 no_fix="it matches nothing in NetBox")
        port = data.get("remote_port")
        iface = self.matcher.device_interfaces(device).get(port)
        from .matching import ALIAS_NAME

        if port and (iface is None or ALIAS_NAME.match(iface.name)):
            labelled = [i for i in self.matcher.device_interfaces(device).values()
                        if (i.label or "").strip().lower() == str(port).strip().lower() and i is not iface]
            if len(labelled) == 1:  # e.g. a host advertising vmnic2, recorded as 'Ethernet Slot1/1' label vmnic2
                iface = labelled[0]
        if iface is None and device.virtual_chassis_id:
            member = self._stack_member(device.virtual_chassis_id, port)
            if member is not None:
                device = member
                iface = self.matcher.device_interfaces(member).get(port)
        if iface is None:
            iface = _only_wired_port(self.matcher.device_interfaces(device).values())
        if iface is None:
            return NeighborMatch(device, sees=f"{device} {port or '(no port name)'}",
                                 no_fix=f"there's no port called {port or '(none)'} on {device} in NetBox: add or "
                                        f"rename the port")
        return NeighborMatch(device, iface)

    def _neighbor_device(self, **fields):
        class _Pseudo:
            pk = None
            in_snapshot_id = None
            key_str = ""
            obs_type = "device"
            natural_key = {}

        pseudo = _Pseudo()
        pseudo.data = {"hostname": fields.get("hostname"), "mac": fields.get("mac"),
                       "management_ip": fields.get("management_ip")}
        return self.matcher.match_device(pseudo).obj

    def _virtual_chassis_member(self, name, data):
        """A stack advertises its virtual chassis name; the port's unit number picks the member."""
        from dcim.models import VirtualChassis

        host = normalise.hostname(name)
        if not host:
            return None
        chassis = [vc for vc in VirtualChassis.objects.filter(name__istartswith=host.split(".")[0])
                   if normalise.hostname(vc.name) == host]
        if len(chassis) != 1:
            return None
        return self._stack_member(chassis[0].pk, data.get("remote_port")) or chassis[0].master

    @staticmethod
    def _stack_member(chassis_id, port):
        from dcim.models import Device

        unit = normalise.stack_unit(port)
        if unit is None:
            return None
        return Device.objects.filter(virtual_chassis_id=chassis_id, vc_position=unit).first()

    # Services -----------------------------------------------------------------------------------------------------
    def eval_service(self, obs, obj, parent):
        if obj is not None or parent is None:
            return
        key = obs.natural_key or {}
        try:
            port = int(key.get("port"))
        except (TypeError, ValueError):
            return
        protocol = str(key.get("protocol")).lower()
        name = (obs.data or {}).get("name") or f"{protocol}-{port}"
        proposal = proposals.create("ipam.service", {"parent_object": proposals.gfk(parent), "protocol": protocol,
                                                     "ports": [port], "name": str(name)[:100]},
                                    f"{parent}: add service {name} ({protocol}/{port})")
        self.undocumented("service-undocumented", obs, parent, proposal, name=f"{protocol}/{port}",
                          parts=msg.not_in_netbox("service", f"{name} ({protocol}/{port})"))

    # Virtualisation -----------------------------------------------------------------------------------------------
    def eval_cluster(self, obs, obj, parent):
        if obj is not None:
            return
        from virtualization.models import ClusterType

        data = {**(obs.data or {}), **(obs.natural_key or {})}
        kind = "azure" if self.source.type == DataSourceTypeChoices.AZURE else "vmware"
        cluster_type = ClusterType.objects.filter(name__iexact=data.get("cluster_type") or "").first() or \
            ClusterType.objects.filter(slug__icontains=kind).first()
        fields = {"name": data.get("name"), "status": "active"}
        site = self.relations.resolve({"cluster": data.get("name")}, cluster_only=True).get("site")
        proposal = proposals.create("virtualization.cluster", fields, f"Add cluster {data.get('name')}",
                                    unique={"model": "virtualization.cluster",
                                            "filter": {"name__iexact": data.get("name")}},
                                    post=self.identity_post(data.get("external_id")),
                                    required_inputs=[
                                        required_input("type", "virtualization.clustertype", "Cluster type",
                                                       default=cluster_type.pk if cluster_type else None),
                                        required_input("scope_site", "dcim.site", "Site scope", required=False,
                                                       default=site.pk if site else None)])
        self.undocumented("cluster-undocumented", obs, None, proposal, name=data.get("name"),
                          parts=msg.not_in_netbox("cluster", data.get("name")))

    def eval_virtual_machine(self, obs, obj, parent):
        from virtualization.models import Cluster

        if obj is not None:
            for name in (obs.data or {}).get("excluded_interfaces") or []:
                self.excluded_vm_interfaces.add((obj.pk, str(name).lower()))
            observed = {**(obs.natural_key or {}), **(obs.data or {})}
            derived = self.relations.compared(observed, obj)
            uuids = {str(u).lower() for u in (observed.get("instance_uuid"), observed.get("bios_uuid")) if u}
            if uuids:  # the serial records either UUID; propose the instance UUID when it holds neither
                derived["vm_uuid"] = obj.serial if (obj.serial or "").lower() in uuids else \
                    str(observed.get("instance_uuid") or observed.get("bios_uuid"))
            if derived:  # what the source reports itself wins (an external source may send a site)
                obs._rule_fields = {k for k in derived if k not in (obs.data or {})}
                obs.data = {**derived, **(obs.data or {})}
            if "primary_ip" in (obs.data or {}):
                obs.data = {k: v for k, v in obs.data.items() if k != "primary_ip"}
                primary = self.compared_primary_ip(obs, observed.get("primary_ip"), obj)
                if primary:
                    obs.data["primary_ip"] = primary
            self.run_fields("vm-fields", obs, obj, parent)
            return
        data = {**(obs.data or {}), **(obs.natural_key or {})}
        if data.get("template"):
            return
        name = data.get("name")
        if ignored_vm(name, data.get("power_state")):
            return  # powered off and named for decommissioning (Drift settings)
        if self.skip_powered_off and comparators.power_status(data.get("power_state")) == "offline":
            return  # the source doesn't propose adding powered-off VMs
        fields = {"name": name, "status": comparators.power_status(data.get("power_state")) or "active"}
        for src, dst, factor in (("vcpus", "vcpus", 1), ("memory_mb", "memory", 1), ("disk_gb", "disk", 1000)):
            if data.get(src) not in (None, ""):
                try:
                    fields[dst] = int(round(float(data[src]) * factor))
                except (TypeError, ValueError):
                    pass
        cluster = parent if isinstance(parent, Cluster) else None
        if cluster is None and data.get("cluster"):
            cluster = only(Cluster.objects.filter(name__iexact=data["cluster"]))
        inputs = [required_input("cluster", "virtualization.cluster", "Cluster",
                                 default=cluster.pk if cluster else None)]
        related = self.relations.resolve(data)
        if cluster is None or not cluster._site_id:  # otherwise the VM takes its cluster's site
            inputs.append(required_input("site", "dcim.site", "Site", required=False,
                                         default=related["site"].pk if "site" in related else None))
        inputs += [
            required_input("tenant", "tenancy.tenant", "Tenant", required=False,
                           default=related["tenant"].pk if "tenant" in related else None),
            required_input("role", "dcim.devicerole", "Role", required=False, query={"vm_role": "true"},
                           default=related["role"].pk if "role" in related else None),
            required_input("platform", "dcim.platform", "Platform", required=False,
                           default=related["platform"].pk if "platform" in related else None),
        ]
        uuid = data.get("instance_uuid") or data.get("bios_uuid")
        if uuid:
            fields["serial"] = str(uuid)[:50]  # matched on later runs, also after a rename
        children, primary, contents = self.vm_children(obs, data)
        post = self.identity_post(data.get("instance_uuid") or data.get("external_id")) or {}
        if children:
            post["children"] = children
            if primary:
                post["primary_ip"] = primary
            if any(c["model"] == "virtualization.virtualdisk" for c in children):
                fields.pop("disk", None)  # NetBox adds up the virtual disks
            inputs.append(required_input(
                "create_children", None, "Create", choices=["yes", "no"], default="yes",
                choice_labels={"yes": "The VM with its adapters, disks and IP addresses", "no": "Only the VM"}))
        proposal = proposals.create("virtualization.virtualmachine", fields, f"Add VM {name}",
                                    unique={"model": "virtualization.virtualmachine",
                                            "filter": {"name__iexact": name, "cluster": cluster.pk if cluster
                                                       else None}},
                                    required_inputs=inputs, post=post or None)
        parts = msg.not_in_netbox("VM", name, " · ".join(
            str(x) for x in (_words(data.get("power_state")), data.get("guest_os")) if x))
        parts["lines"] += [ln for ln in (msg.line("With", contents), msg.line("Primary IP", primary)) if ln]
        self.undocumented("vm-undocumented", obs, cluster, proposal, name=name, parts=parts)

    def identity_post(self, external_id):
        """The fix's instruction to record the new object's identity for this source (see engine.identity)."""
        external_id = str(external_id or "").strip()
        if not external_id:
            return None
        return {"identity": {"source": self.source.pk, "external_id": external_id[:255]}}

    @staticmethod
    def compared_primary_ip(obs, observed, vm):
        """
        The primary IP to compare with the NetBox VM's: the guest's own address, unless NetBox's primary IP is still
        one of the VM's addresses (the operator's choice stands) or sits on an adapter the source filters out.
        Nothing when VMware Tools reports no address.
        """
        observed = normalise.ip_interface(observed)
        current = vm.primary_ip
        if not observed or current is None:
            return observed
        guest = {normalise.ip_host((ip.natural_key or {}).get("address"))
                 for nic in getattr(obs, "_children", []) if nic.obs_type == "vm_interface"
                 for ip in getattr(nic, "_children", []) if ip.obs_type == "ip_address"}
        assigned = getattr(current, "assigned_object", None)
        excluded = {str(n).lower() for n in (obs.data or {}).get("excluded_interfaces") or []}
        if normalise.ip_host(str(current.address)) in guest or str(getattr(assigned, "name", "")).lower() in excluded:
            return str(current.address)
        return observed

    def primary_ip_proposal(self, vm, observed):
        """Make the guest's primary address the VM's primary IP, once it's assigned to one of the VM's interfaces."""
        from ipam.models import IPAddress
        from virtualization.models import VMInterface

        host = normalise.ip_host(observed)
        hits = list(IPAddress.objects.filter(
            address__net_host=host, assigned_object_type=ContentType.objects.get_for_model(VMInterface),
            assigned_object_id__in=vm.interfaces.values("pk"))[:2])
        if len(hits) != 1:
            return None, f"no fix: {observed} isn't assigned to one of {vm}'s interfaces in NetBox yet"
        ip = hits[0]
        field = "primary_ip6" if ip.address.version == 6 else "primary_ip4"
        current = vm.primary_ip
        summary = f"{self.where(vm)}: " + msg.change("Primary IP", str(current.address) if current else None,
                                                     str(ip.address))
        return proposals.update(vm, {field: ip.pk}, summary), ""

    def vm_children(self, obs, data):
        """
        What the fix adding a VM also creates: its adapters (with MAC, untagged VLAN and IP addresses) and virtual
        disks, as specs for remediation.apply; the primary IP; and a summary ('2 adapters, 1 disk, 3 IP addresses').
        """
        primary = normalise.ip_interface(data.get("primary_ip")) or ""
        children, counts, found_primary = [], {"adapter": 0, "disk": 0, "IP address": 0}, ""
        for child in getattr(obs, "_children", []):
            child_data, key = child.data or {}, child.natural_key or {}
            if child.obs_type == "vm_interface" and key.get("name"):
                spec = {"model": "virtualization.vminterface",
                        "fields": {"name": str(key["name"])[:64], "enabled": reported_enabled(child_data)},
                        "children": []}
                mac = normalise.mac(child_data.get("mac"))
                if mac:
                    spec["post"] = {"create_mac": mac}
                if child_data.get("untagged_vlan"):
                    spec["vlan"] = {"vid": child_data["untagged_vlan"], "portgroup": child_data.get("portgroup", "")}
                for ip_obs in getattr(child, "_children", []):
                    address = normalise.ip_interface((ip_obs.natural_key or {}).get("address"))
                    if ip_obs.obs_type != "ip_address" or not address:
                        continue
                    ip_fields, vrf_name = {"address": address, "status": "active"}, ""
                    if self.matcher.vrfs_apart:
                        vrf, vrf_problem = self.vrf_in_key(ip_obs)
                        if vrf_problem:
                            continue  # reported on the next run, with the reason
                        ip_fields.update(vrf)
                        vrf_name = str((ip_obs.natural_key or {}).get("vrf") or "")
                    if address == primary:
                        found_primary = address
                    dns_name = normalise.dns_name((ip_obs.data or {}).get("dns_name"))
                    if dns_name:
                        ip_fields["dns_name"] = dns_name
                    spec["children"].append({"model": "ipam.ipaddress", "fields": ip_fields,
                                             **({"vrf_name": vrf_name} if vrf_name else {})})
                    counts["IP address"] += 1
                children.append(spec)
                counts["adapter"] += 1
            elif child.obs_type == "virtual_disk" and key.get("name"):
                try:
                    size = int(round(float(child_data.get("size_gb") or 0) * 1000))
                except (TypeError, ValueError):
                    size = 0
                children.append({"model": "virtualization.virtualdisk",
                                 "fields": {"name": str(key["name"])[:64], "size": size}})
                counts["disk"] += 1
        contents = ", ".join(f"{n} {what}{'es' if what.endswith('ss') and n != 1 else 's' if n != 1 else ''}"
                             for what, n in counts.items() if n)
        return children, found_primary, contents

    def eval_virtual_disk(self, obs, obj, parent):
        if parent is None or not hasattr(parent, "vcpus"):
            return
        if obj is not None:
            self.run_fields("virtualdisk-fields", obs, obj, parent)
            return
        data = obs.data or {}
        name = (obs.natural_key or {}).get("name")
        try:
            size = int(round(float(data.get("size_gb") or 0) * 1000))
        except (TypeError, ValueError):
            size = 0
        proposal = proposals.create("virtualization.virtualdisk", {"virtual_machine": parent.pk, "name": name,
                                                                   "size": size},
                                    f"{parent}: add disk {name} ({msg.format_mb(size)})",
                                    unique={"model": "virtualization.virtualdisk",
                                            "filter": {"virtual_machine": parent.pk, "name": name}})
        self.undocumented("virtualdisk-undocumented", obs, parent, proposal, name=name,
                          parts=msg.not_in_netbox("disk", name, msg.format_mb(size), label="Size"))

    # Config compliance --------------------------------------------------------------------------------------------
    def eval_config(self, obs, obj, parent):
        device = obj or parent
        if device is None or not hasattr(device, "get_config_template"):
            return
        check = self.check("config-compliance")
        if check is None or not self.in_scope(check, device):
            return
        from .configdiff import config_diff, render_intended

        text = (obs.data or {}).get("text")
        if not text:
            return
        intended, error = render_intended(device)
        if intended is None:
            if error:
                self.snapshot.warnings.append({"pointer": f"observation:{obs.pk}", "message": error})
            return
        result = config_diff(intended, text, check.ignore_patterns())
        if not result["changed"]:
            return
        self.add(Detection(
            kind=check.kind, object_type="config", key_str=nb_key(device), field="running_config",
            name=str(device), check=check, severity=check.default_severity, netbox_object=device,
            observed_key=obs.natural_key, observation=obs,
            field_diffs={"config": {"label": "Running config", "observed": f"{result['added']} line(s) not in intent",
                                    "documented": f"{result['removed']} intended line(s) missing",
                                    "sha256": (obs.data or {}).get("sha256", "")}},
            parts=msg.parts("Running config differs from template",
                            [msg.counts_line("Lines", result["added"], result["removed"])]),
        ))

    # Missing objects ----------------------------------------------------------------------------------------------
    def evaluate_missing(self, previous_matches):
        """
        previous_matches(model_label) -> list of sets of matched pks for the previous N-1 qualifying snapshots,
        or None when there are not enough snapshots yet.
        """
        from ..constants import plugin_setting

        snap = self.snapshot
        if not (snap.complete and self.source.authoritative and not snap.errors):
            return
        excluded = set(plugin_setting("missing_excluded_statuses") or [])

        def window(label):
            return len(previous_matches(label) or []) + 1

        self.missing_window = window

        def confirmed(label, pk):
            history = previous_matches(label)
            if history is None:
                return False
            return all(pk not in seen for seen in history)

        if snap.covers_type("device"):
            self._missing_devices(excluded, confirmed)
        if snap.covers_type("interface"):
            self._missing_children("interface-missing", "dcim.interface", confirmed)
        if snap.covers_type("ip_address"):
            self._missing_ips(confirmed)
        if snap.covers_type("virtual_machine"):
            self._missing_vms(excluded, confirmed)
        if "scan_host" in snap.object_types:
            self._missing_scan_ips(confirmed)
        if snap.covers_type("vm_interface"):
            self._missing_children("vminterface-missing", "virtualization.vminterface", confirmed)
        if self.source.type in (DataSourceTypeChoices.MERAKI, DataSourceTypeChoices.AZURE):
            # Network-wide objects: only ones this source reported before can be missed (a switch-only VLAN at the
            # same site never is), and none of a type the source couldn't read in full this time.
            partial = set((snap.scope or {}).get("partial_types") or [])
            for slug, label, obs_type in (("vlan-missing", "ipam.vlan", "vlan"),
                                          ("prefix-missing", "ipam.prefix", "prefix"),
                                          ("wlan-missing", "wireless.wirelesslan", "wireless_lan")):
                if snap.covers_type(obs_type) and obs_type not in partial:
                    self._missing_reported(slug, label, obs_type, confirmed)

    def _missing_devices(self, excluded, confirmed):
        from .coverage import device_candidates

        check = self.check("device-missing")
        if check is None:
            return
        candidates = device_candidates(self.source, self.snapshot.scope, excluded, self.snapshot)
        if candidates is None:
            return  # nothing bounds what the source answers for, so absence can't be proven
        seen = self.seen("dcim.device")
        for device in candidates:
            if device.pk in self.failed_devices:
                continue  # not reached: nothing is known about it, so its open deviations stay too (keeps)
            key = nb_key(device)
            self.evaluated_keys.add(key)
            if device.pk in seen:
                continue
            if not self.in_scope(check, device) or not confirmed("dcim.device", device.pk):
                continue
            self.add(Detection(
                kind=check.kind, object_type="device", key_str=key, name=str(device), check=check,
                severity=check.default_severity, netbox_object=device,
                field_diffs={"_presence": {"label": "Presence", "observed": "not seen",
                                           "documented": device.get_status_display()}},
                proposed_change=proposals.status_change(device, ["offline", "decommissioning"],
                                                        f"{device}: status → offline"),
                parts=msg.not_seen(self.missing_window("dcim.device"), device.get_status_display()),
            ))

    def _missing_children(self, slug, label, confirmed):
        from dcim.models import Interface
        from virtualization.models import VMInterface

        check = self.check(slug)
        if check is None:
            return
        if label == "dcim.interface":
            parents = self.matched.get("dcim.device", set())
            seen = self.interfaces_observed | self.possible.get(label, set())
            qs = Interface.objects.filter(device__in=parents, enabled=True).exclude(mgmt_only=True) \
                .select_related("device")
            # Only devices whose interfaces were actually reported in this snapshot.
            reported = set(Interface.objects.filter(pk__in=self.interfaces_observed).values_list("device_id", flat=True))
            qs = qs.filter(device__in=reported - self.partial_devices).exclude(name__istartswith="null")
        else:
            parents = self.matched.get("virtualization.virtualmachine", set())
            seen = self.vm_interfaces_observed | self.possible.get(label, set())
            reported = set(VMInterface.objects.filter(pk__in=self.vm_interfaces_observed).values_list("virtual_machine_id", flat=True))
            qs = VMInterface.objects.filter(virtual_machine__in=reported, enabled=True) \
                .select_related("virtual_machine")
        from .matching import is_port_candidate

        for iface in qs:
            key = nb_key(iface)
            self.evaluated_keys.add(key)
            if label == "dcim.interface" and iface.device_id in self.alias_devices and not is_port_candidate(iface):
                continue  # vmk/vusb/virtual/duplicate interfaces of a host reporting OS names: not physical ports
            if label == "dcim.interface" and iface.device_id in self.kept_alias_devices and is_port_candidate(iface):
                continue  # adapters kept as vmnicN interfaces: which physical port each one is isn't known
            if label != "dcim.interface" and (iface.virtual_machine_id, iface.name.lower()) in \
                    self.excluded_vm_interfaces:
                continue  # left out by the source's adapter filter
            if iface.pk in seen or not self.in_scope(check, iface) or not confirmed(label, iface.pk):
                continue
            proposal = proposals.update(iface, {"enabled": False}, f"{self.where(iface)}: enabled → disabled") \
                if label == "dcim.interface" else None
            self.add(Detection(
                kind=check.kind, object_type="interface" if label == "dcim.interface" else "vm_interface",
                key_str=key, name=self.label(None, iface), check=check, severity=check.default_severity,
                netbox_object=iface,
                field_diffs={"_presence": {"label": "Presence", "observed": "not seen", "documented": "enabled"}},
                proposed_change=proposal, parts=msg.not_seen(self.missing_window(label), "enabled"),
            ))

    # Statuses a VLAN, prefix or Wireless LAN no longer in use is set to by the fix ('not seen' only for active ones).
    RETIRED_STATUSES = {"ipam.vlan": ["deprecated"], "ipam.prefix": ["deprecated"],
                        "wireless.wirelesslan": ["disabled", "deprecated"]}

    def _missing_reported(self, slug, label, obs_type, confirmed):
        """
        Objects this source matched in its recent complete snapshots but not in this one (an MX VLAN removed, an SSID
        turned off): reported once absent for the missing grace period, if NetBox still has them active.
        """
        from ..choices import SnapshotStatusChoices
        from ..models import Observation, Snapshot
        from .proposals import get_model

        check = self.check(slug)
        if check is None:
            return
        model = get_model(label)
        recent = list(Snapshot.objects.filter(data_source=self.source, status=SnapshotStatusChoices.COMPLETED,
                                              complete=True).exclude(pk=self.snapshot.pk)
                      .order_by("-started").values_list("pk", flat=True)[:50])
        if not recent:
            return
        ct = ContentType.objects.get_for_model(model)
        reported = set(Observation.objects.filter(in_snapshot__in=recent, obs_type=obs_type, matched_type=ct)
                       .values_list("matched_id", flat=True))
        seen = self.seen(label)
        left_out = set((self.snapshot.scope or {}).get("excluded_prefixes") or [])  # by a source filter
        # A container is in use too: a virtual network's address space.
        for obj in model.objects.filter(pk__in=reported - seen, status__in=("active", "container")):
            key = nb_key(obj)
            self.evaluated_keys.add(key)
            if obs_type == "prefix" and str(obj.prefix) in left_out:
                continue
            if not confirmed(label, obj.pk):
                continue
            name = str(getattr(obj, "ssid", None) or obj)
            self.add(Detection(
                kind=check.kind, object_type=obs_type, key_str=key, name=name, check=check,
                severity=check.default_severity, netbox_object=obj,
                field_diffs={"_presence": {"label": "Presence", "observed": "not seen",
                                           "documented": obj.get_status_display()}},
                proposed_change=proposals.status_change(obj, self.RETIRED_STATUSES[label],
                                                        f"{name}: status → {self.RETIRED_STATUSES[label][0]}"),
                parts=msg.not_seen(self.missing_window(label), obj.get_status_display()),
                context=context_for(getattr(obj, "_site", None) or getattr(obj, "site", None)),
            ))

    def _missing_ips(self, confirmed):
        from ipam.models import IPAddress

        check = self.check("ip-missing")
        if check is None:
            return
        left_out = set((self.snapshot.scope or {}).get("excluded_ips") or [])  # by a source setting
        for (ct_id, iface_pk), hosts in list(self.observed_ips_by_interface.items()):
            for ip in IPAddress.objects.filter(assigned_object_type_id=ct_id, assigned_object_id=iface_pk):
                key = nb_key(ip)
                self.evaluated_keys.add(key)
                if str(ip.address.ip) in hosts or ip.pk in self.possible.get("ipam.ipaddress", set()) or not self.in_scope(check, ip.assigned_object) or \
                        not confirmed("ipam.ipaddress", ip.pk):
                    continue
                if str(ip.address.ip) in left_out or \
                        not normalise.permitted(str(ip.address.ip), self.permitted_subnets):
                    continue  # outside the networks the source collects
                self.add(Detection(
                    kind=check.kind, object_type="ip_address", key_str=key, name=str(ip), check=check,
                    severity=check.default_severity, netbox_object=ip,
                    field_diffs={"_presence": {"label": "Presence", "observed": "not on interface",
                                               "documented": str(ip.assigned_object)}},
                    parts=msg.not_seen(self.missing_window("ipam.ipaddress"), f"on {ip.assigned_object}"),
                ))

    def _missing_scan_ips(self, confirmed):
        """Active NetBox addresses in the swept prefixes that didn't answer (IP addresses sources that sweep)."""
        from ipam.choices import IPAddressStatusChoices

        from .prefix_scope import documented_ips, from_snapshot

        check = self.check("scan-not-responding")
        scope = self.snapshot.scope or {}
        if check is None or scope.get("ping_unavailable"):
            return  # without ping, hosts that only answer ping would all look offline
        swept = from_snapshot(scope)
        seen = self.seen("ipam.ipaddress")
        # A sweep finds addresses, but an answer is matched to one NetBox record. The same address can be recorded
        # more than once (with another mask or in another VRF), so an answer counts for every record of it.
        documented = documented_ips(self.source, swept)
        records = {}
        for ip in documented:
            records.setdefault(ip.address.ip, []).append(ip.pk)
        for ip in documented:
            if ip.address.version != 4 or ip.status != IPAddressStatusChoices.STATUS_ACTIVE:
                continue
            key = nb_key(ip)
            self.evaluated_keys.add(key)
            same = records[ip.address.ip]
            if not seen.isdisjoint(same) or not all(confirmed("ipam.ipaddress", pk) for pk in same):
                continue
            self.add(Detection(
                kind=check.kind, object_type="scan_host", key_str=key, name=str(ip), check=check,
                severity=check.default_severity, netbox_object=ip,
                field_diffs={"_presence": {"label": "Presence", "observed": "not responding",
                                           "documented": ip.get_status_display()}},
                proposed_change=proposals.status_change(ip, ["deprecated", "reserved"], f"{ip}: status → deprecated"),
                parts=msg.not_seen(self.missing_window("ipam.ipaddress"), ip.get_status_display()),
                context=context_for(ip.assigned_object) if ip.assigned_object_id else {},
            ))

    def _missing_vms(self, excluded, confirmed):
        from .coverage import has_coverage, vm_candidates

        check = self.check("vm-missing")
        if check is None:
            return
        if self.source.type == DataSourceTypeChoices.EXTERNAL and (self.snapshot.scope or {}).get("clusters") \
                and not has_coverage(self.source):
            self.snapshot.warnings.append({"pointer": "/scope/clusters", "message": (
                "No VMs were checked for being missing: set a Coverage (sites, regions, tags or prefixes) on the data "
                "source first.")})
            return
        candidates = vm_candidates(self.source, self.snapshot.scope, excluded, self.snapshot)
        if candidates is None:
            return
        seen = self.seen("virtualization.virtualmachine")
        for vm in candidates:
            key = nb_key(vm)
            self.evaluated_keys.add(key)
            if vm.pk in seen or not self.in_scope(check, vm) or not confirmed("virtualization.virtualmachine", vm.pk):
                continue
            self.add(Detection(
                kind=check.kind, object_type="virtual_machine", key_str=key, name=str(vm), check=check,
                severity=check.default_severity, netbox_object=vm,
                field_diffs={"_presence": {"label": "Presence", "observed": "not seen",
                                           "documented": vm.get_status_display()}},
                proposed_change=proposals.status_change(vm, ["offline", "decommissioning"],
                                                        f"{vm}: status → offline"),
                parts=msg.not_seen(self.missing_window("virtualization.virtualmachine"), vm.get_status_display()),
            ))

    def evaluate_duplicates(self):
        check = self.check("ip-duplicate")
        if check is None:
            return
        groups = {}  # VRF names in different case are one VRF; the first spelling is shown
        for (vrf, host), owners in self.observed_ips.items():
            groups.setdefault((vrf.lower(), host), (vrf, {}))[1].update(owners)
        for (_, host), (vrf, owners) in groups.items():
            address = ipaddress.ip_address(host)
            if len(owners) < 2 or address.is_loopback or address.is_link_local:
                continue  # every device has these: they never leave it, or the link
            names = sorted(owners.values())
            self.add(Detection(
                kind=check.kind, object_type="ip_address", name=host, field="duplicate",
                key_str=f"duplicate|{vrf.lower()}|{host}" if vrf else f"duplicate|{host}",
                check=check, severity=check.default_severity,
                observed_key={"address": host, **({"vrf": vrf} if vrf else {})},
                field_diffs={"owners": {"label": "Observed on", "observed": names, "documented": None}},
                parts=msg.parts(f"Seen on {len(names)} devices", [msg.line("Devices", ", ".join(names)), msg.line("VRF", vrf)]),
            ))


_MISSING = object()


def observed_site(obj=None, data=None):
    """The NetBox site an observation is about: the site it names (slug), else the object's own site."""
    from dcim.models import Site

    slug = (data or {}).get("site")
    if slug:
        site = Site.objects.filter(slug=slug).first()
        if site is not None:
            return site
    return getattr(obj, "_site", None) or getattr(obj, "site", None) if obj is not None else None


def site_vlan(vid, site):
    """The one VLAN with this ID available at a site (its own, its groups', global); a site-scoped one wins a tie."""
    from ipam.models import VLAN

    try:
        vid = int(vid)
    except (TypeError, ValueError):
        return None
    qs = VLAN.objects.get_for_site(site) if site is not None else VLAN.objects.filter(site__isnull=True)
    hits = list(qs.filter(vid=vid)[:20])
    if len(hits) > 1 and site is not None:
        own = [v for v in hits if v.site_id == site.pk]
        hits = own if len(own) == 1 else hits
    return hits[0] if len(hits) == 1 else None


def _comparable(value):
    """Order-insensitive form of a proposed value (tagged VLAN lists) for comparing two fixes."""
    if isinstance(value, (list, tuple, set)):
        return tuple(sorted(value, key=str))
    if isinstance(value, dict):
        return tuple(sorted((k, _comparable(v)) for k, v in value.items()))
    return value


class NeighborMatch:
    """
    The NetBox device/port an LLDP/CDP neighbour is. When there's no port to cable to, `sees` names the neighbour in
    words ("ESX-02 adapter vmnic7 (MAC ...)") and `no_fix` says why there's no cable fix and what to do first.
    """

    def __init__(self, device=None, interface=None, no_fix="", sees="", related=""):
        self.device, self.interface, self.no_fix, self.sees = device, interface, no_fix, sees
        self.related = related  # key of the deviation to resolve first (an untied server adapter)


def _same_chassis(a, b):
    """The same device, or members of the same stack (virtual chassis)."""
    if a is None or b is None:
        return False
    return a.pk == b.pk or (a.virtual_chassis_id is not None and a.virtual_chassis_id == b.virtual_chassis_id)


def _only_wired_port(interfaces):
    """The device's single wired data port (e.g. an access point's uplink when LLDP reports port '0'), or None."""
    from dcim.constants import VIRTUAL_IFACE_TYPES, WIRELESS_IFACE_TYPES

    wired = [i for i in interfaces if not i.mgmt_only and i.type != "lag"
             and i.type not in VIRTUAL_IFACE_TYPES and i.type not in WIRELESS_IFACE_TYPES]
    return wired[0] if len(wired) == 1 else None


def _default_native_vlan(obj, data):
    """Observed trunk whose native (untagged) VLAN is the default VLAN 1, on an interface NetBox gives none."""
    if getattr(obj, "untagged_vlan_id", None) is not None:
        return False
    mode = INTERFACE_MODES.get(str(data.get("mode") or "").lower())
    return mode in ("tagged", "tagged-all") and str(data.get("untagged_vlan")) == "1"


def _slower(observed, documented):
    """True when the observed speed is below the documented one (both numbers)."""
    try:
        return documented not in (None, "") and observed not in (None, "") and int(observed) < int(documented)
    except (TypeError, ValueError):
        return False


def ignored_vm(name, power_state):
    """An undocumented VM not to report: powered off and its name matches one of ignored_vm_name_patterns."""
    from ..constants import plugin_setting

    if not name or comparators.power_status(power_state) != "offline":  # unknown or on: report it
        return False
    for pattern in plugin_setting("ignored_vm_name_patterns") or []:
        try:
            if str(pattern).strip() and re.search(str(pattern).strip(), str(name), re.IGNORECASE):
                return True
        except re.error:
            continue  # an invalid pattern from configuration.py matches nothing (the UI refuses them)
    return False


def _default_switchport(obj, data):
    """Observed default switchport (access, VLAN 1, nothing tagged) on an interface with no NetBox 802.1Q mode."""
    if getattr(obj, "mode", None):
        return False
    return (str(data.get("mode") or "access").lower() == "access" and data.get("untagged_vlan") in (None, 1, "1")
            and not data.get("tagged_vlans"))


def _filterset_for(obj):
    from dcim.filtersets import DeviceFilterSet
    from virtualization.filtersets import VirtualMachineFilterSet

    label = model_label(obj)
    return {"dcim.device": DeviceFilterSet, "virtualization.virtualmachine": VirtualMachineFilterSet}.get(label)
