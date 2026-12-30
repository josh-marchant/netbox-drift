import json
import logging
import re
import zoneinfo

from django import forms
from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ValidationError
from django.db import transaction
from django.urls import NoReverseMatch, reverse
from django.utils.html import escape, format_html
from django.utils.safestring import mark_safe

from core.models import ObjectType
from dcim.models import Device, DeviceRole, Manufacturer, Platform, Region, Site
from extras.models import Tag
from ipam.choices import IPAddressStatusChoices, IPRangeStatusChoices, PrefixStatusChoices
from ipam.models import VRF, IPRange, Prefix, Role
from netbox.context import current_request
from netbox.forms import NetBoxModelForm
from tenancy.models import Contact, ContactRole, Tenant
from users.models import Group
from utilities.exceptions import PermissionsViolation
from utilities.forms import add_blank_choice, get_field_value
from utilities.forms.fields import (
    ContentTypeChoiceField, DynamicModelChoiceField, DynamicModelMultipleChoiceField,
)
from utilities.forms.rendering import FieldSet
from utilities.forms.widgets import DateTimePicker, HTMXSelect
from utilities.views import get_action_url
from virtualization.choices import VirtualMachineStatusChoices
from virtualization.models import ClusterType

from ..choices import (
    MERAKI_PRODUCT_TYPES, AlertModeChoices, AlertTriggerChoices, AssignmentScopeChoices, CredentialTypeChoices, DataSourceTypeChoices,
    DeviationKindChoices, ObservationTypeChoices, RecipientTypeChoices, RelationFieldChoices, RelationMatchChoices,
    SecretBackendChoices, SeverityChoices,
)
from ..models import (
    AlertRecipient, AlertRule, CheckDefinition, ComplianceRule, Credential, CredentialAssignment, DataSource,
    DnsDomainRule, EmailSettings, RelationRule, SiteMapping, Suppression,
    VNetMapping,
)
from ..secrets.targets import (
    check_assignment, check_data_source, check_email_settings, may_aim, meraki_url_error, source_destination,
    vcenter_host_error,
)
from .fields import (
    CheckboxList, LinesField, QueryStringField, RadioList, dns_zone, ip_address, join_patterns, network,
    network_or_exclusion, regex, split_patterns, tcp_port,
)

User = get_user_model()
logger = logging.getLogger(__name__)

GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
SECRET_LABELS = {
    "password": "Password",
    "enable_secret": "Enable secret",
    "private_key": "Private key",
    "key_passphrase": "Key passphrase",
    "community": "SNMP community",
    "auth_key": "SNMPv3 auth key",
    "priv_key": "SNMPv3 privacy key",
    "api_key": "API key",
}


# In a help text: redraws the data source form with the lists read live (see DataSourceEditView).
LOAD_LISTS = ('<button type="button" class="btn btn-sm btn-outline-primary" hx-post="." hx-target="#form_fields" '
              """hx-vals='{"_load_lists": "1"}'>Load lists</button>""")


def show_when(field, rule):
    """Only show `field` when another field has one of the values: show_when(f, "type=vcenter|meraki"). Join rules with ";" to need both."""
    field.widget.attrs["data-show-when"] = rule
    return field


def help_when(field, control, texts):
    """
    Help text that depends on another field's value, so each choice reads only what applies to it rather than "X
    does this, Y does that": help_when(f, "type", {"devices": "...", "vcenter|meraki": "..."}). Each text is shown
    while `control` has one of its values (generic/object_edit.html). Text added to help_text afterwards always shows.
    """
    field.help_text = "".join(f'<span data-help-when="{control}={values}">{text}</span>'
                              for values, text in texts.items())
    return field


def label_when(field, control, labels):
    """
    A label that depends on another field's value: label_when(f, "type", {"azure_sp": "Client secret value"}). Any other
    value has the field's usual label. It changes in the browser (generic/object_edit.html) without redrawing the form,
    which would empty the secret fields.
    """
    rule = {"control": control, "labels": labels, "other": str(field.label)}
    field.widget.attrs["data-label-when"] = json.dumps(rule)
    return field


def own_labels(field, name, suffix=""):
    """Label a credential field as each type's own service does (CredentialTypeChoices.OWN_LABELS)."""
    labels = {t: own[name] + suffix for t, own in CredentialTypeChoices.OWN_LABELS.items() if name in own}
    return label_when(field, "type", labels) if labels else field


def advanced(field):
    """
    Collapse `field` behind a toggle in its place, so expanding shows it directly below (generic/object_edit.html).
    Put it right after the field it extends. The toggle opens by itself when the field has a value, so nothing in
    effect stays hidden.
    """
    field.widget.attrs["data-advanced"] = ""
    return field


def by_field(name):
    """
    Arguments for a NetBox picker whose value is an attribute other than the ID (e.g. slug or name). `to_field_name`
    alone isn't enough: the browser widget would still submit the ID, and the form would reject every pick.
    """
    return {"to_field_name": name, "context": {"value": name}}


class RedrawnForm:
    """
    Put before NetBoxModelForm in forms redrawn over HTMX: goes by what the browser sent (`self.sent`), so a list
    emptied on a saved object isn't filled again from the object. Fields added later are for keep_cleared_values().
    """

    def __init__(self, *args, initial=None, **kwargs):
        self.sent = dict(initial or {})
        super().__init__(*args, initial=initial, **kwargs)
        if not self.is_bound and self.sent.get("redrawn"):
            for name, field in self.fields.items():
                if name not in self.sent:
                    self.initial[name] = False if isinstance(field, forms.BooleanField) else None


def keep_cleared_values(form):
    """
    For forms redrawn over HTMX (a select that re-renders the form; see RedrawnForm): the browser sends the current
    values back as initial data, but an unticked box or an emptied list sends nothing, which would bring back the
    saved or default value. Call at the end of __init__, after every field exists.
    """
    form.fields["redrawn"] = forms.CharField(required=False, widget=forms.HiddenInput, initial="1")
    if form.is_bound or not form.initial.get("redrawn"):
        return
    for name, field in form.fields.items():
        if name not in form.initial:
            form.initial[name] = False if isinstance(field, forms.BooleanField) else None


def redraw_on_change(field, never_send=()):
    """
    Re-render the whole form (HTMX) when this field changes, as NetBox's HTMXSelect does. The current values go in the
    URL, and so into web server logs: name every secret field in `never_send`.
    """
    field.widget.attrs.update({"hx-get": ".", "hx-include": "#form_fields", "hx-target": "#form_fields",
                               "hx-trigger": "change"})
    if never_send:
        field.widget.attrs["hx-params"] = "not " + ",".join(never_send)
    return field


def current_value(form, name):
    """The value a field has right now: posted data, else initial (including values sent by an HTMX redraw)."""
    if form.is_bound:
        return form.data.get(form.add_prefix(name))
    return form.get_initial_for_field(form.fields[name], name)


def object_picker(form, type_name, object_name, current_type_id=None, current_object_id=None):
    """
    A "type, then object" pair for a generic reference (content type + object ID), as NetBox does for scopes.
    `type_name` is a ContentTypeChoiceField with an HTMXSelect widget: choosing a type re-renders the form with
    `object_name` turned into a searchable picker for that type, so nobody has to look up an object ID.

    A hidden '<object_name>_drawn_for' field records which type the picker was drawn for, so a value picked for one
    type is dropped when the type changes instead of being read as an ID of the new type.
    """
    marker = f"{object_name}_drawn_for"
    form.fields[marker] = forms.CharField(required=False, widget=forms.HiddenInput)
    field = form.fields[object_name]
    type_id = get_field_value(form, type_name)
    content_type = ContentType.objects.filter(pk=type_id).first() if type_id else None
    model = content_type.model_class() if content_type else None
    if model is None:
        field.disabled = True
        field.help_text = "Choose a type first."
        form.initial[object_name] = None
        return
    if not form.is_bound:
        drawn_for = form.initial.get(marker)
        if drawn_for:  # an HTMX re-render: keep the pick only if it was made for this type
            if str(drawn_for) != str(type_id):
                form.initial[object_name] = None
        elif current_type_id:  # first render of an edit page
            same = str(current_type_id) == str(type_id)
            form.initial[object_name] = current_object_id if same else None
        # First render of an add page: keep any pick passed in the URL (?scope_type=..&scope=..).
    form.initial[marker] = type_id
    label = str(model._meta.verbose_name)
    try:
        get_action_url(model, action="list", rest_api=True)
    except NoReverseMatch:  # no REST API for this model: fall back to a plain (non-searching) dropdown
        plain = forms.ModelMultipleChoiceField if isinstance(field, forms.ModelMultipleChoiceField)             else forms.ModelChoiceField
        form.fields[object_name] = plain(queryset=model.objects.all(), required=field.required,
                                         label=label[:1].upper() + label[1:], initial=form.initial.get(object_name))
        return
    field.queryset = model.objects.all()
    field.disabled = False
    field.label = label[:1].upper() + label[1:]


def request_user():
    """The user this form is for, or None outside a request (a script, the shell)."""
    return getattr(current_request.get(), "user", None)


def check_credential_target(form, check, field, m2m=None):
    """
    At the end of _post_clean: refuse to send a stored credential somewhere new for a user who may not change it.
    `check` is a function of secrets/targets.py; the error goes on `field` if the form has it.
    """
    if form.errors:
        return
    try:
        check(request_user(), form.instance, m2m)
    except ValidationError as exc:
        form.add_error(field if field in form.fields else None, exc.messages)


class DeviceFilterFields:
    """
    Device filter parameters (as used by NetBox's DeviceFilterSet) edited as proper fields: roles, platforms,
    manufacturers, sites, regions, tags and statuses, plus any other filter typed the way it appears in a NetBox URL.
    """

    FILTER_FIELDS = (
        # form field, filter key (ids), legacy slug key, model
        ("sites", "site_id", "site", Site),
        ("regions", "region_id", "region", Region),
        ("roles", "role_id", "role", DeviceRole),
        ("platforms", "platform_id", "platform", Platform),
        ("manufacturers", "manufacturer_id", "manufacturer", Manufacturer),
        ("tags", "tag", None, Tag),
    )

    @classmethod
    def build(cls, form, prefix, value, include=None, show=None):
        value = dict(value or {})
        names = []
        for name, key, slug_key, model in cls.FILTER_FIELDS:
            if include and name not in include:
                continue
            field_name = f"{prefix}{name}"
            field = DynamicModelMultipleChoiceField(queryset=model.objects.all(), required=False,
                                                    label=name.capitalize(),
                                                    **(by_field("slug") if key == "tag" else {}))
            ids = value.pop(key, [])
            slugs = value.pop(slug_key, []) if slug_key else []
            if key == "tag":
                field.initial = list(model.objects.filter(slug__in=_as_list(ids)))
            else:
                field.initial = list(model.objects.filter(pk__in=[i for i in _as_list(ids) if str(i).isdigit()])) + \
                    list(model.objects.filter(slug__in=_as_list(slugs)))
            form.fields[field_name] = show_when(field, show) if show else field
            names.append(field_name)
        if include is None or "statuses" in include:
            from dcim.choices import DeviceStatusChoices

            field = forms.MultipleChoiceField(choices=DeviceStatusChoices, required=False, label="Statuses",
                                              initial=_as_list(value.pop("status", [])))
            form.fields[f"{prefix}statuses"] = show_when(field, show) if show else field
            names.append(f"{prefix}statuses")
        extra = QueryStringField(label="Other filters", initial=value,
                                 help_text="Any other NetBox device filter, written as it appears after '?' in the "
                                           "device list URL, e.g. name__ic=core&has_primary_ip=true")
        form.fields[f"{prefix}extra"] = show_when(extra, show) if show else extra
        names.append(f"{prefix}extra")
        return names

    @classmethod
    def collect(cls, cleaned, prefix, include=None):
        result = {}
        for name, key, _, _ in cls.FILTER_FIELDS:
            if include and name not in include:
                continue
            objects = cleaned.get(f"{prefix}{name}") or []
            if objects:
                result[key] = [o.slug if key == "tag" else o.pk for o in objects]
        statuses = cleaned.get(f"{prefix}statuses") or []
        if statuses:
            result["status"] = list(statuses)
        for key, values in (cleaned.get(f"{prefix}extra") or {}).items():
            result.setdefault(key, values)
        return result


class PrefixFilterFields:
    """
    Which NetBox prefixes an IP addresses source covers: NetBox prefix filter parameters (PrefixFilterSet) edited
    as fields, stored in the source's targets_filter (see engine/prefix_scope.py).
    """

    FILTER_FIELDS = (
        # form field, filter key, model, label
        ("sites", "site_id", Site, "Sites"),
        ("roles", "role_id", Role, "Prefix roles"),
        ("vrfs", "vrf_id", VRF, "VRFs"),
        ("tags", "tag", Tag, "Prefix tags"),
    )
    STATUS_CHOICES = PrefixStatusChoices
    STATUS_LABEL = "Prefix statuses"
    EXTRA_LABEL = "Other prefix filters"
    EXTRA_HELP = ("Any other NetBox prefix filter, written as it appears after '?' in the prefix list URL, e.g. "
                  "mask_length__gte=24&family=4")

    @classmethod
    def build(cls, form, prefix, value, show):
        value = dict(value or {})
        names = []
        for name, key, model, label in cls.FILTER_FIELDS:
            field = DynamicModelMultipleChoiceField(queryset=model.objects.all(), required=False, label=label,
                                                    **(by_field("slug") if key == "tag" else {}))
            stored = _as_list(value.pop(key, []))
            if key == "tag":
                field.initial = list(model.objects.filter(slug__in=stored))
            else:
                field.initial = [int(i) for i in stored if str(i).isdigit()]
            form.fields[f"{prefix}{name}"] = show_when(field, show)
            names.append(f"{prefix}{name}")
        statuses = forms.MultipleChoiceField(
            choices=cls.STATUS_CHOICES, required=False, label=cls.STATUS_LABEL, widget=CheckboxList(grid=True),
            initial=_as_list(value.pop("status", [])), help_text="Empty: any status. Usually Active.")
        form.fields[f"{prefix}statuses"] = show_when(statuses, show)
        extra = QueryStringField(label=cls.EXTRA_LABEL, initial=value, help_text=cls.EXTRA_HELP)
        form.fields[f"{prefix}extra"] = advanced(show_when(extra, show))
        return names + [f"{prefix}statuses", f"{prefix}extra"]

    @classmethod
    def collect(cls, cleaned, prefix):
        result = {}
        for name, key, _, _ in cls.FILTER_FIELDS:
            objects = cleaned.get(f"{prefix}{name}") or []
            if objects:
                result[key] = [o.slug if key == "tag" else o.pk for o in objects]
        if cleaned.get(f"{prefix}statuses"):
            result["status"] = list(cleaned[f"{prefix}statuses"])
        for key, values in (cleaned.get(f"{prefix}extra") or {}).items():
            result.setdefault(key, values)
        return result


class RangeFilterFields(PrefixFilterFields):
    """Which NetBox IP ranges an IP addresses source covers (IPRangeFilterSet), as for prefixes."""

    FILTER_FIELDS = (
        ("roles", "role_id", Role, "Range roles"),
        ("tags", "tag", Tag, "Range tags"),
    )
    STATUS_CHOICES = IPRangeStatusChoices
    STATUS_LABEL = "Range statuses"
    EXTRA_LABEL = "Other range filters"
    EXTRA_HELP = ("Any other NetBox IP range filter, written as it appears after '?' in the IP range list URL, e.g. "
                  "vrf_id=3&family=4")


SCOPE_PREFIXES, SCOPE_RANGES = "prefixes", "ranges"


def _as_list(value):
    if value in (None, ""):
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


TARGET_FILTERS = ("roles", "platforms", "manufacturers", "statuses")
TARGET_FILTER, TARGET_DEVICES = "filter", "devices"
# Sites, regions, tags and prefixes: stored in the source's scope_* fields. Network device and iDRAC sources edit them
# as part of "Devices to collect" (the scope_* fields), external sources as their Coverage (the coverage_* fields).
COVERAGE_FIELDS = ("sites", "regions", "tags", "prefixes")

# Credential assignments: to chosen objects, or to every device matching a filter.
ASSIGN_OBJECTS, ASSIGN_FILTER = "objects", "filter"
ASSIGN_FILTER_FIELDS = ("filter_roles", "filter_manufacturers", "filter_platforms", "filter_sites", "filter_regions",
                        "filter_tags", "filter_statuses", "filter_extra")


class DataSourceForm(RedrawnForm, NetBoxModelForm):
    target_mode = forms.ChoiceField(
        label="Collect", initial=TARGET_FILTER, required=False,
        choices=((TARGET_FILTER, "Devices matching filters"), (TARGET_DEVICES, "Specific devices")),
        widget=RadioList(option_help={
            TARGET_FILTER: "Every device that matches all the filters you fill in. With no filters, every device "
                           "in NetBox.",
            TARGET_DEVICES: "Only the devices you pick."}),
        help_text="These devices are also what the source answers for: one it doesn't hear from can be reported as "
                  "not seen (see Report what's missing).")
    target_devices = DynamicModelMultipleChoiceField(
        queryset=Device.objects.all(), required=False, label="Devices")
    scope_sites = DynamicModelMultipleChoiceField(
        queryset=Site.objects.all(), required=False, label="Sites", help_text="Devices at any of these sites.")
    scope_regions = DynamicModelMultipleChoiceField(
        queryset=Region.objects.all(), required=False, label="Regions",
        help_text="Adds every site in these regions to the sites above.")
    scope_tags = DynamicModelMultipleChoiceField(
        queryset=Tag.objects.all(), required=False, label="Device tags",
        help_text="Devices with any of these tags. (The Tags field above only labels this data source.)")
    scope_prefixes = DynamicModelMultipleChoiceField(
        queryset=Prefix.objects.all(), required=False, label="Prefixes",
        help_text="Devices whose primary or out-of-band IP is in one of these prefixes.")
    coverage_sites = DynamicModelMultipleChoiceField(
        queryset=Site.objects.all(), required=False, label="Sites",
        help_text="Devices at these sites that a complete snapshot doesn't include are reported as not seen.")
    coverage_regions = DynamicModelMultipleChoiceField(
        queryset=Region.objects.all(), required=False, label="Regions",
        help_text="Adds every site in these regions to the sites above.")
    coverage_tags = DynamicModelMultipleChoiceField(
        queryset=Tag.objects.all(), required=False, label="Device tags",
        help_text="Only devices with any of these tags. (The Tags field above only labels this data source.)")
    coverage_prefixes = DynamicModelMultipleChoiceField(
        queryset=Prefix.objects.all(), required=False, label="Prefixes",
        help_text="Only devices whose primary or out-of-band IP is in one of these prefixes.")
    token_allowed_networks = LinesField(label="Allowed source networks", item_validator=network,
                                        help_text="Networks allowed to push data with this source's token, one per "
                                                  "line. Empty allows any address.")
    credential = DynamicModelChoiceField(queryset=Credential.objects.all(), required=False,
                                         query_params={"for_source_type": "$type"})

    # Meraki (the organisation becomes a dropdown once a Meraki API key credential is chosen)
    meraki_organization_id = forms.CharField(required=False, label="Organisation")
    meraki_collect_neighbors = forms.BooleanField(required=False, initial=True, label="Collect LLDP/CDP neighbours",
                                                  help_text="Used to detect undocumented cables.")
    meraki_manufacturers = DynamicModelMultipleChoiceField(
        queryset=Manufacturer.objects.all(), required=False, **by_field("name"),
        label="Meraki hardware manufacturers",
        help_text="NetBox manufacturers this source is authoritative for. Empty: any manufacturer whose name "
                  "contains 'meraki'.")
    meraki_offline_after = forms.IntegerField(
        required=False, min_value=0, max_value=31 * 24 * 60, initial=60, label="Report offline after (minutes)",
        help_text="A device the Meraki dashboard shows offline or dormant is only reported (against an active NetBox "
                  "device) once it has been offline this long. 0 reports it at once. At most 31 days, as far back "
                  "as Meraki's availability history goes.")
    # Meraki: the NetBox role each kind of Meraki device should have (compared, and used for new devices)
    meraki_role_switch = DynamicModelChoiceField(queryset=DeviceRole.objects.all(), required=False,
                                                 label="Switches (MS)")
    meraki_role_appliance = DynamicModelChoiceField(queryset=DeviceRole.objects.all(), required=False,
                                                    label="Security appliances (MX)")
    meraki_role_wireless = DynamicModelChoiceField(queryset=DeviceRole.objects.all(), required=False,
                                                   label="Access points (MR)")
    meraki_role_camera = DynamicModelChoiceField(queryset=DeviceRole.objects.all(), required=False,
                                                 label="Cameras (MV)")
    meraki_role_sensor = DynamicModelChoiceField(queryset=DeviceRole.objects.all(), required=False,
                                                 label="Sensors (MT)")
    meraki_role_cellularGateway = DynamicModelChoiceField(queryset=DeviceRole.objects.all(), required=False,
                                                          label="Cellular gateways (MG)",
                                                          help_text="A Meraki device whose role differs is reported; "
                                                                    "a kind left empty isn't compared.")
    meraki_base_url = forms.URLField(required=False, label="API base URL",
                                     help_text="Leave empty for https://api.meraki.com/api/v1 (change only for "
                                               "regional dashboards).")
    # Dell iDRAC: connection (each server's address comes from NetBox, its credentials from assignments)
    idrac_verify_ssl = forms.BooleanField(
        required=False, initial=False, label="Verify TLS certificate",
        help_text="Leave unticked while the iDRACs use Dell's self-signed certificates. The connection is still "
                  "encrypted, but the iDRAC's identity isn't checked.")
    # Dell iDRAC: what to collect
    idrac_collect_inventory = forms.BooleanField(
        required=False, initial=True, label="Hardware inventory",
        help_text="CPUs, memory, disks, RAID controllers, power supplies and NIC cards, named by their Dell FQDD.")
    idrac_collect_neighbors = forms.BooleanField(
        required=False, initial=True, label="LLDP neighbours",
        help_text="The switch port each NIC and the iDRAC itself is plugged into, to check cables. Redfish only.")
    # Dell iDRAC: interfaces named by ESXi
    idrac_esxi_names = forms.ChoiceField(
        label="vmnicN interfaces", initial="keep", required=False,
        choices=(("keep", "Keep the vCenter names"), ("rename", "Rename to the iDRAC's names")),
        widget=RadioList(option_help={
            "keep": "The iDRAC's ports are matched to them by MAC. Nothing is renamed.",
            "rename": "Proposes renaming them, keeping the vmnic name as the label so vCenter still matches them."}),
        help_text="Only for servers documented with ESXi's names. Other interfaces are never renamed.")
    idrac_name_style = forms.ChoiceField(
        label="Name style", initial="description", required=False,
        choices=(("description", "Dell description"), ("device_type", "Device-type style"), ("fqdd", "FQDD")),
        widget=RadioList(option_help={
            "description": "NIC in Slot 1 Port 1, Integrated NIC 1 Port 1, Embedded NIC 1 Port 1",
            "device_type": "Ethernet Slot1/1, Ethernet Int/1, Gig-E 1",
            "fqdd": "NIC.Slot.1-1, NIC.Integrated.1-1, NIC.Embedded.1-1"}),
        help_text="Also used for ports a fix creates.")
    # vCenter: connection
    vcenter_host = forms.CharField(
        required=False, label="vCenter address",
        help_text="Host name or IP address of the vCenter Server (not an ESXi host). Choose its account under "
                  "Collection: Credential.")
    vcenter_port = forms.IntegerField(required=False, min_value=1, max_value=65535, initial=443, label="Port",
                                      help_text="HTTPS port of the vCenter API, almost always 443.")
    vcenter_verify_ssl = forms.BooleanField(
        required=False, initial=True, label="Verify TLS certificate",
        help_text="Untick only if vCenter uses a self-signed certificate NetBox doesn't trust. The connection is "
                  "still encrypted, but the server's identity isn't checked.")
    # What to collect
    vcenter_host_nics = forms.BooleanField(
        required=False, initial=True, label="ESXi host network adapters",
        help_text="Read each ESXi host's physical NICs (MAC addresses, link speed) and the LLDP/CDP neighbours "
                  "they hear, to check the hosts' ports, MAC addresses and cables in NetBox.")
    vcenter_collect_ips = forms.BooleanField(
        required=False, initial=True, label="Guest IP addresses",
        help_text="The addresses VMware Tools reports inside each VM. VMs without Tools running report none.")
    vcenter_include_templates = forms.BooleanField(
        required=False, label="VM templates",
        help_text="Treat templates as VMs. Usually off: templates are rarely recorded in NetBox.")
    vcenter_skip_srm_placeholders = forms.BooleanField(
        required=False, initial=True, label="Skip Site Recovery Manager placeholders",
        help_text="Placeholder VMs at an SRM recovery site duplicate the protected VMs, so they're left out.")
    # Clusters, VMs, adapters: picked from vCenter (stored as exact patterns) or written as patterns
    vcenter_cluster_include_pick = forms.MultipleChoiceField(
        required=False, label="Clusters to collect",
        help_text="Only these clusters, their ESXi hosts and their VMs are collected. Empty: every cluster.")
    vcenter_cluster_include = LinesField(
        label="Cluster patterns to collect (advanced)", item_validator=regex,
        help_text="Regular expressions, one per line, searched in the cluster name or 'Datacenter/Cluster', "
                  "ignoring case (e.g. ^Prod). Added to the clusters picked above.")
    vcenter_cluster_exclude_pick = forms.MultipleChoiceField(
        required=False, label="Clusters to skip",
        help_text="Left out with their hosts and VMs. Their NetBox records are never reported as missing.")
    vcenter_cluster_exclude = LinesField(label="Cluster patterns to skip (advanced)", item_validator=regex,
                                         help_text="Regular expressions, as for the patterns to collect.")
    vcenter_folder_include_pick = forms.MultipleChoiceField(
        required=False, label="VM folders to collect",
        help_text="Only VMs in these folders or their sub-folders. 'vm' is a datacenter's top-level VM folder. "
                  "Empty: every folder.")
    vcenter_folder_include = LinesField(
        label="Folder patterns to collect (advanced)", item_validator=regex,
        help_text="Regular expressions searched in the folder path below the datacenter (e.g. Prod/Web) and in "
                  "the folder's own name, ignoring case.")
    vcenter_folder_exclude_pick = forms.MultipleChoiceField(
        required=False, label="VM folders to skip",
        help_text="VMs in these folders or their sub-folders are left out and never reported as missing.")
    vcenter_folder_exclude = LinesField(label="Folder patterns to skip (advanced)", item_validator=regex,
                                        help_text="Regular expressions, as for the folder patterns to collect.")
    vcenter_pool_include_pick = forms.MultipleChoiceField(
        required=False, label="Resource pools to collect",
        help_text="Only VMs in these resource pools or pools below them. 'Resources' is a cluster's root pool, "
                  "which holds every VM not in a pool of its own. Empty: every pool.")
    vcenter_pool_include = LinesField(
        label="Resource pool patterns to collect (advanced)", item_validator=regex,
        help_text="Regular expressions searched in the pool path (e.g. Prod/Web) and the pool's own name.")
    vcenter_pool_exclude_pick = forms.MultipleChoiceField(
        required=False, label="Resource pools to skip",
        help_text="VMs in these pools or pools below them are left out and never reported as missing.")
    vcenter_pool_exclude = LinesField(label="Resource pool patterns to skip (advanced)", item_validator=regex,
                                      help_text="Regular expressions, as for the pool patterns to collect.")
    vcenter_vm_include = LinesField(
        label="VM name patterns to collect", item_validator=regex,
        help_text="Regular expressions, one per line, searched in the VM name, ignoring case: ^web- (starts "
                  "with), -old$ (ends with), ^app-0[1-4]$ (exact names). Empty: every VM.")
    vcenter_vm_exclude = LinesField(
        label="VM name patterns to skip", item_validator=regex,
        help_text="VMs whose name matches are left out and never reported as missing. Matching VMs already "
                  "skipped by the name patterns in Drift settings don't need repeating here.")
    vcenter_vm_interface_exclude_pick = forms.MultipleChoiceField(
        required=False, label="Port groups to skip",
        help_text="VM network adapters on these port groups are left out with their IP addresses (e.g. iSCSI or "
                  "backup networks). NetBox interfaces for them are never reported as missing.")
    vcenter_vm_interface_exclude = LinesField(
        label="Adapter patterns to skip (advanced)", item_validator=regex,
        help_text="Regular expressions searched in the adapter name (Network adapter 2) or its port group.")
    vcenter_subnets_only = DynamicModelMultipleChoiceField(
        queryset=Prefix.objects.all(), required=False, label="Guest IP networks to collect",
        help_text="Only guest addresses inside these prefixes are collected. Empty: every address.")
    vcenter_subnets_except = DynamicModelMultipleChoiceField(
        queryset=Prefix.objects.all(), required=False, label="Guest IP networks to skip",
        help_text="Addresses inside these prefixes are left out, even inside a network above (e.g. a NAT or "
                  "storage block).")
    vcenter_permitted_subnets = LinesField(
        label="Other networks (advanced)", item_validator=network_or_exclusion,
        help_text="Networks that aren't NetBox prefixes, one per line. Start a line with ! to skip it "
                  "(e.g. !10.23.42.0/24).")
    # Comparing with NetBox
    vcenter_size_units = forms.ChoiceField(
        required=False, label="Memory and disk sizes", initial="decimal",
        choices=(("decimal", "As vSphere shows them"), ("exact", "Exact")),
        widget=RadioList(option_help={
            "decimal": "A VM vSphere shows with 8 GB is expected as 8000 MB in NetBox, the usual convention.",
            "exact": "Compared in exact MiB: 8 GB is expected as 8192 MB."}))
    vcenter_dns_from_guest = forms.BooleanField(
        required=False, initial=True, label="DNS name from the guest host name",
        help_text="The primary IP's DNS name is the host name VMware Tools reports.")
    vcenter_status_preserve = forms.MultipleChoiceField(
        required=False, widget=CheckboxList(grid=True), choices=VirtualMachineStatusChoices,
        label="Statuses Drift leaves alone",
        help_text="No changes are proposed for VMs in these statuses, for power state or for being gone from "
                  "vCenter. Typical: Planned, Staged, Decommissioning.")
    vcenter_skip_powered_off = forms.BooleanField(
        required=False, label="Don't propose adding powered-off VMs",
        help_text="VMs already in NetBox are still compared.")
    vcenter_cluster_type = DynamicModelChoiceField(
        queryset=ClusterType.objects.all(), required=False, label="Type for new clusters",
        help_text="Suggested when proposing to add a cluster; you can change it before applying. Empty: VMware "
                  "vSphere. A VM's site, tenant, role and platform come from the VM relation rules.")

    # Azure: connection
    azure_tenant_id = forms.CharField(
        required=False, label="Directory (tenant) ID",
        help_text="From the app's Overview page in Entra ID, next to its Application (client) ID. A domain name such as "
                  "example.onmicrosoft.com works too. Not needed when NetBox signs in as itself.")
    azure_subscriptions = forms.MultipleChoiceField(
        required=False, label="Subscriptions",
        help_text="Empty collects every subscription the account can see, including ones added later.")
    # What to collect
    azure_collect_vms = forms.BooleanField(
        required=False, initial=True, label="Virtual machines",
        help_text="With their network interfaces, disks and private IP addresses. Each Azure region is a cluster.")
    azure_collect_public_ips = forms.BooleanField(
        required=False, initial=True, label="Public IP addresses of VMs",
        help_text="Recorded on the VM's adapter as single addresses (/32). A VM's primary IP is always a private one.")
    azure_include_scale_sets = forms.BooleanField(
        required=False, label="VMs in scale sets",
        help_text="Scale sets add and remove VMs by themselves, so each change would be reported. Only for scale sets "
                  "with Flexible orchestration: Azure doesn't list the instances of the others (such as AKS nodes) as "
                  "VMs.")
    azure_collect_vnets = forms.BooleanField(
        required=False, initial=True, label="Virtual networks",
        help_text="Each address space is a prefix with status Container, and each subnet an active prefix.")
    # Filters
    azure_region_include_pick = forms.MultipleChoiceField(
        required=False, label="Regions to collect",
        help_text="Only VMs and virtual networks in these regions are collected. Empty: every region.")
    azure_region_include = LinesField(
        label="Region patterns to collect (advanced)", item_validator=regex,
        help_text="Regular expressions, one per line, found anywhere in the region's name (UK South or uksouth), "
                  "ignoring case. Added to the regions picked above.")
    azure_region_exclude_pick = forms.MultipleChoiceField(
        required=False, label="Regions to skip",
        help_text="Left out. Their NetBox records are never reported as missing.")
    azure_region_exclude = LinesField(label="Region patterns to skip (advanced)", item_validator=regex,
                                      help_text="Regular expressions, as for the patterns to collect.")
    azure_resource_group_include_pick = forms.MultipleChoiceField(
        required=False, label="Resource groups to collect",
        help_text="Listed as Subscription/group. Only VMs and virtual networks in these are collected. A VM's virtual "
                  "network is often in another group. Empty: every group.")
    azure_resource_group_include = LinesField(
        label="Resource group patterns to collect (advanced)", item_validator=regex,
        help_text="Regular expressions, one per line, found in the group's name or in Subscription/group. Added to the "
                  "groups picked above.")
    azure_resource_group_exclude_pick = forms.MultipleChoiceField(
        required=False, label="Resource groups to skip",
        help_text="Left out. Their NetBox records are never reported as missing.")
    azure_resource_group_exclude = LinesField(
        label="Resource group patterns to skip (advanced)", item_validator=regex,
        help_text="Regular expressions, e.g. ^databricks-rg- for groups another service creates, including later ones.")
    azure_vm_include = LinesField(label="VM names to collect", item_validator=regex,
                                  help_text="Regular expressions, one per line. Empty collects all.")
    azure_vm_exclude = LinesField(label="VM names to skip", item_validator=regex,
                                  help_text="Skipped VMs already in NetBox are left alone.")
    # Comparing with NetBox
    azure_size_units = forms.ChoiceField(
        required=False, label="Memory and disk sizes", initial="decimal",
        choices=(("decimal", "As Azure shows them"), ("exact", "Exact")),
        widget=RadioList(option_help={
            "decimal": "A VM Azure shows with 8 GiB is expected as 8000 MB in NetBox, the usual convention.",
            "exact": "Compared in exact MiB: 8 GiB is expected as 8192 MB."}))
    azure_status_preserve = forms.MultipleChoiceField(
        required=False, widget=CheckboxList(grid=True), choices=VirtualMachineStatusChoices,
        label="Statuses Drift leaves alone",
        help_text="No changes are proposed for VMs in these statuses, for power state or for being gone from "
                  "Azure. Typical: Planned, Staged, Decommissioning.")
    azure_skip_powered_off = forms.BooleanField(
        required=False, label="Don't propose adding stopped VMs",
        help_text="Stopped and deallocated VMs already in NetBox are still compared.")
    azure_cluster_type = DynamicModelChoiceField(
        queryset=ClusterType.objects.all(), required=False, label="Type for new clusters",
        help_text="Suggested when proposing to add a region as a cluster; you can change it before applying. Empty: "
                  "Azure. A VM's site, tenant, role and platform come from the VM relation rules.")

    # IP addresses: which addresses, by whole prefixes or by IP ranges (the filter fields come from
    # PrefixFilterFields / RangeFilterFields)
    scope_by = forms.ChoiceField(
        label="Check by", initial=SCOPE_PREFIXES, required=False,
        choices=((SCOPE_PREFIXES, "Whole prefixes"), (SCOPE_RANGES, "IP ranges")),
        widget=RadioList(option_help={
            SCOPE_PREFIXES: "Every address in the chosen prefixes.",
            SCOPE_RANGES: "Only the addresses inside the chosen IP ranges, e.g. the parts of a large /16 in use."}),
        help_text="Either way: anything you pick, plus everything matching all the filters you fill in.")
    prefix_pick = DynamicModelMultipleChoiceField(
        queryset=Prefix.objects.all(), required=False, label="Prefixes",
        help_text="Always covered, as well as every prefix matching the filters below.")
    range_pick = DynamicModelMultipleChoiceField(
        queryset=IPRange.objects.all(), required=False, label="IP ranges",
        help_text="Always included, as well as every range matching the filters below.")
    range_within = DynamicModelMultipleChoiceField(
        queryset=Prefix.objects.all(), required=False, label="Inside these prefixes",
        help_text="Only IP ranges that lie inside one of these prefixes, e.g. 10.61.0.0/16.")
    exclude_prefixes = DynamicModelMultipleChoiceField(
        queryset=Prefix.objects.all(), required=False, label="Prefixes to skip")
    exclude_ranges = DynamicModelMultipleChoiceField(
        queryset=IPRange.objects.all(), required=False, label="IP ranges to skip",
        help_text="E.g. DHCP pools, so clients aren't reported.")
    exclude_range_roles = DynamicModelMultipleChoiceField(
        queryset=Role.objects.all(), required=False, label="Skip IP ranges with these roles",
        help_text="Every IP range with one of these roles is left out, including ones added later (e.g. a "
                  "'DHCP pool' role).")
    # IP addresses: what to do with them
    addresses_check_dns = forms.BooleanField(
        required=False, initial=True, label="DNS records",
        help_text="Look up every documented address in scope and compare its DNS name in NetBox with DNS: missing, "
                  "different or several names.")
    addresses_sweep = forms.BooleanField(
        required=False, initial=False, label="Hosts online but not in NetBox",
        help_text="Probe every address in scope (ping and TCP ports) to find hosts that answer but aren't documented, "
                  "named from DNS. Tell your security team before scheduling sweeps.")
    # DNS
    dns_servers = LinesField(
        label="DNS servers", item_validator=ip_address,
        help_text="IP addresses of the DNS servers to ask, one per line (e.g. your domain controllers). Empty: the "
                  "NetBox worker's own resolver. Zone transfers need at least one. Also used to name the hosts a "
                  "sweep finds.")
    dns_zones = LinesField(
        label="Zones to transfer", item_validator=dns_zone,
        help_text="Forward and reverse zones, one per line (corp.example.com, 20.10.in-addr.arpa). A zone transfer "
                  "lists every record, so names pointing at an address without a PTR record are found too. The DNS "
                  "server must allow transfers to the NetBox worker; refused zones are looked up record by record.")
    dns_use_axfr = forms.BooleanField(required=False, initial=True, label="Use zone transfers")
    dns_default_domain = forms.CharField(
        required=False, label="Domain for short names",
        help_text="Added to a DNS name without a domain when a fix proposes it, e.g. a PTR record holding just app01 "
                  "is proposed as app01.example.com. Different domains for some addresses: add rules on the "
                  "source's DNS domains tab. Empty: names are proposed as DNS has them.")
    dns_domain_skip = forms.CharField(
        required=False, label="Don't add a domain to names matching",
        help_text="Regular expression, found anywhere in the name, ignoring case (e.g. ^printer-).")
    dns_ip_statuses = forms.MultipleChoiceField(
        choices=IPAddressStatusChoices, required=False, widget=CheckboxList(grid=True),
        initial=["active", "reserved"], label="IP address statuses",
        help_text="Only NetBox addresses with these statuses are checked. Empty: Active and Reserved.")
    dns_lookup_timeout = forms.IntegerField(
        required=False, min_value=1, max_value=60, initial=5, label="Lookup timeout",
        help_text="Seconds to wait for each answer.")
    dns_lookup_concurrency = forms.IntegerField(
        required=False, min_value=1, max_value=50, initial=10, label="Lookups at once")
    # Network sweep
    scan_icmp = forms.BooleanField(
        required=False, initial=True, label="Ping",
        help_text="Send ICMP echo to every address. Needs unprivileged ping on the NetBox worker (Docker allows it "
                  "by default); without it the scan uses the TCP ports alone and warns.")
    scan_tcp_ports = LinesField(
        label="TCP ports", item_validator=tcp_port, initial=[22, 80, 443, 445, 3389],
        help_text="Tried on every address, one per line, to find hosts that block ping and to list open ports. "
                  "Empty: ping only. Default: 22, 80, 443, 445, 3389.")
    scan_probe_timeout = forms.FloatField(
        required=False, min_value=0.2, max_value=10, initial=1, label="Probe timeout",
        help_text="Seconds to wait for each ping reply or TCP connection.")
    scan_sweep_concurrency = forms.IntegerField(
        required=False, min_value=1, max_value=500, initial=50, label="Addresses at once",
        help_text="How many addresses are probed in parallel. Lower it to go easy on firewalls and IDS.")
    scan_max_prefix_length = forms.TypedChoiceField(
        required=False, coerce=int, empty_value=None, initial=22, label="Largest block to sweep",
        choices=[(n, f"/{n}: {2 ** (32 - n):,} addresses") for n in range(16, 31)])
    scan_report_missing = forms.BooleanField(
        required=False, initial=False, label="Report documented IPs that stop answering",
        help_text="Raise 'Documented IP not responding' for an active NetBox address in what's swept that misses "
                  "several sweeps in a row. Needs ping on the worker: hosts that only answer ping would otherwise "
                  "all look offline.")
    scan_missed_scans = forms.IntegerField(
        required=False, min_value=1, max_value=50, label="Sweeps before 'not responding'",
        help_text="An active NetBox address must miss this many sweeps in a row before it's reported. Empty: Drift "
                  "settings' missing grace snapshots.")

    fieldsets = (
        FieldSet("name", "type", "description", "enabled", "tags", name="Data source"),
        FieldSet("target_mode", "target_devices", "scope_sites", "scope_regions", "target_roles",
                 "target_manufacturers", "target_platforms", "scope_tags", "target_statuses", "scope_prefixes",
                 "target_extra", name="Devices to collect"),
        FieldSet("coverage_sites", "coverage_regions", "coverage_tags", "coverage_prefixes", name="Coverage"),
        FieldSet("addresses_check_dns", "addresses_sweep", name="What to check"),
        FieldSet("scope_by", "prefix_pick", "prefix_sites", "prefix_roles", "prefix_vrfs", "prefix_tags",
                 "prefix_statuses", "prefix_extra", "range_pick", "range_within", "range_roles", "range_statuses",
                 "range_tags", "range_extra", "exclude_prefixes", "exclude_ranges", "exclude_range_roles",
                 name="Addresses to check"),
        FieldSet("dns_servers", "dns_zones", "dns_use_axfr", "dns_default_domain", "dns_domain_skip",
                 "dns_ip_statuses", "dns_lookup_timeout",
                 "dns_lookup_concurrency", name="DNS"),
        FieldSet("scan_icmp", "scan_tcp_ports", "scan_probe_timeout", "scan_sweep_concurrency",
                 "scan_max_prefix_length", "scan_report_missing", "scan_missed_scans", name="Network sweep"),
        FieldSet("schedule_type", "schedule_interval", "schedule_cron", "concurrency", "login_timeout", "timeout",
                 "credential", name="Collection"),
        FieldSet("authoritative", name="Report what's missing"),
        FieldSet("priority", name="When sources disagree"),
        FieldSet("meraki_organization_id", "meraki_collect_neighbors", "meraki_manufacturers", "meraki_offline_after",
                 "meraki_base_url", name="Meraki"),
        FieldSet(*(f"meraki_role_{kind}" for kind in MERAKI_PRODUCT_TYPES), name="Meraki: device roles"),
        FieldSet("idrac_verify_ssl", name="iDRAC connection"),
        FieldSet("idrac_collect_inventory", "idrac_collect_neighbors", name="iDRAC: what to collect"),
        FieldSet("idrac_esxi_names", "idrac_name_style", name="iDRAC: interfaces named by ESXi"),
        FieldSet("vcenter_host", "vcenter_port", "vcenter_verify_ssl", name="vCenter connection"),
        FieldSet("vcenter_host_nics", "vcenter_collect_ips", "vcenter_include_templates",
                 "vcenter_skip_srm_placeholders", name="vCenter: what to collect"),
        FieldSet("vcenter_cluster_include_pick", "vcenter_cluster_include", "vcenter_cluster_exclude_pick",
                 "vcenter_cluster_exclude", name="vCenter: clusters"),
        FieldSet("vcenter_folder_include_pick", "vcenter_folder_include", "vcenter_folder_exclude_pick",
                 "vcenter_folder_exclude", "vcenter_pool_include_pick", "vcenter_pool_include",
                 "vcenter_pool_exclude_pick", "vcenter_pool_exclude", "vcenter_vm_include", "vcenter_vm_exclude",
                 name="vCenter: virtual machines"),
        FieldSet("vcenter_vm_interface_exclude_pick", "vcenter_vm_interface_exclude", "vcenter_subnets_only",
                 "vcenter_subnets_except", "vcenter_permitted_subnets", name="vCenter: network adapters and addresses"),
        FieldSet("vcenter_size_units", "vcenter_dns_from_guest", name="vCenter: comparing with NetBox"),
        FieldSet("vcenter_status_preserve", "vcenter_skip_powered_off", "vcenter_cluster_type",
                 name="vCenter: proposed changes"),
        FieldSet("azure_tenant_id", "azure_subscriptions", name="Azure connection"),
        FieldSet("azure_collect_vms", "azure_collect_public_ips", "azure_include_scale_sets", "azure_collect_vnets",
                 name="Azure: what to collect"),
        FieldSet("azure_region_include_pick", "azure_region_include", "azure_region_exclude_pick",
                 "azure_region_exclude", "azure_resource_group_include_pick", "azure_resource_group_include",
                 "azure_resource_group_exclude_pick", "azure_resource_group_exclude", "azure_vm_include",
                 "azure_vm_exclude", name="Azure: filters"),
        FieldSet("azure_size_units", name="Azure: comparing with NetBox"),
        FieldSet("azure_status_preserve", "azure_skip_powered_off", "azure_cluster_type",
                 name="Azure: proposed changes"),
        FieldSet("token_allowed_networks", "expect_data_hours", name="External ingestion"),
    )

    class Meta:
        model = DataSource
        fields = ("name", "type", "description", "enabled", "priority", "authoritative", "scope_sites",
                  "scope_regions", "scope_tags", "scope_prefixes", "schedule_type", "schedule_interval",
                  "schedule_cron", "concurrency", "timeout", "login_timeout", "credential", "token_allowed_networks",
                  "expect_data_hours", "tags")

    PARAMETER_FIELDS = {
        "meraki": {"organization_id": "meraki_organization_id", "collect_neighbors": "meraki_collect_neighbors",
                   "manufacturers": "meraki_manufacturers", "base_url": "meraki_base_url",
                   "offline_after_minutes": "meraki_offline_after"},
        "vcenter": {"host": "vcenter_host", "port": "vcenter_port", "verify_ssl": "vcenter_verify_ssl",
                    "include_templates": "vcenter_include_templates", "collect_ips": "vcenter_collect_ips",
                    "cluster_type_id": "vcenter_cluster_type", "size_units": "vcenter_size_units",
                    "host_nics": "vcenter_host_nics",
                    **{key: f"vcenter_{key}" for key in (
                        "cluster_include", "cluster_exclude", "vm_include", "vm_exclude", "folder_include",
                        "folder_exclude", "pool_include", "pool_exclude", "skip_srm_placeholders",
                        "vm_interface_exclude", "permitted_subnets", "skip_powered_off", "status_preserve",
                        "dns_from_guest")}},
        "idrac": {"verify_ssl": "idrac_verify_ssl", "collect_inventory": "idrac_collect_inventory",
                  "collect_neighbors": "idrac_collect_neighbors", "esxi_names": "idrac_esxi_names",
                  "name_style": "idrac_name_style"},
        "azure": {"tenant_id": "azure_tenant_id", "cluster_type_id": "azure_cluster_type",
                  **{key: f"azure_{key}" for key in (
                      "subscriptions", "collect_vms", "collect_public_ips", "include_scale_sets", "collect_vnets",
                      "region_include", "region_exclude", "resource_group_include", "resource_group_exclude",
                      "vm_include", "vm_exclude", "size_units", "status_preserve", "skip_powered_off")}},
        "addresses": {"check_dns": "addresses_check_dns", "sweep": "addresses_sweep",
                      "servers": "dns_servers", "zones": "dns_zones", "use_axfr": "dns_use_axfr",
                      "default_domain": "dns_default_domain", "domain_skip": "dns_domain_skip",
                      "ip_statuses": "dns_ip_statuses", "lookup_timeout": "dns_lookup_timeout",
                      "lookup_concurrency": "dns_lookup_concurrency",
                      "icmp": "scan_icmp", "tcp_ports": "scan_tcp_ports", "probe_timeout": "scan_probe_timeout",
                      "sweep_concurrency": "scan_sweep_concurrency", "max_prefix_length": "scan_max_prefix_length",
                      "missed_scans": "scan_missed_scans"},
    }
    # IP address sources: which addresses (pks of the picked objects). Picks for the mode not chosen in
    # "Check by" aren't kept.
    PREFIX_PARAMETERS = {"exclude_prefixes": "exclude_prefixes", "exclude_ranges": "exclude_ranges",
                         "exclude_range_roles": "exclude_range_roles"}
    SCOPE_PARAMETERS = {SCOPE_PREFIXES: {"prefixes": "prefix_pick"},
                        SCOPE_RANGES: {"ranges": "range_pick", "ranges_within": "range_within"}}
    # Kept even when empty or off, so an emptied list doesn't fall back to the default.
    KEEP_EMPTY = {("addresses", key) for key in ("tcp_ports", "icmp", "use_axfr", "check_dns", "sweep")}
    # IP address fields that only apply when their box under What to check is ticked.
    ADDRESS_FIELDS_WHEN = {"dns_ip_statuses": "addresses_check_dns=on",
                           **{name: "addresses_sweep=on" for name in (
                               "scan_icmp", "scan_tcp_ports", "scan_probe_timeout", "scan_sweep_concurrency",
                               "scan_max_prefix_length", "scan_report_missing")},
                           "scan_missed_scans": "scan_report_missing=on"}
    # Filters with a pick-list: parameter -> (inventory list, a pick covers the sub-folders/pools below it).
    VCENTER_PICKS = {"cluster_include": ("clusters", False), "cluster_exclude": ("clusters", False),
                     "folder_include": ("folders", True), "folder_exclude": ("folders", True),
                     "pool_include": ("pools", True), "pool_exclude": ("pools", True),
                     "vm_interface_exclude": ("portgroups", False)}
    VCENTER_EXTRA_FIELDS = [f"vcenter_{key}_pick" for key in VCENTER_PICKS] + ["vcenter_subnets_only",
                                                                                "vcenter_subnets_except"]
    AZURE_PICKS = {"region_include": "regions", "region_exclude": "regions", "resource_group_include": "groups",
                   "resource_group_exclude": "groups"}  # parameter -> inventory list
    LEGACY_PARAMETERS = {"vcenter": ("cluster_type",)}  # replaced by a field above; dropped when the form saves

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        instance = self.instance
        # Prefixes are stored as networks (e.g. "10.1.0.0/16"); the picker works on NetBox prefix objects.
        stored = [str(p) for p in instance.scope_prefixes or []]
        picked = _as_list(self.initial.get("scope_prefixes"))
        if picked and not all(str(p).isdigit() for p in picked):  # first render: the stored networks
            self.initial["scope_prefixes"] = list(Prefix.objects.filter(prefix__in=stored).values_list("pk", flat=True))
        self.undocumented_prefixes = [p for p in stored if not Prefix.objects.filter(prefix=p).exists()]
        if self.undocumented_prefixes:
            for name in ("scope_prefixes", "coverage_prefixes"):
                self.fields[name].help_text += (
                    " Also kept (not documented in NetBox): " + escape(", ".join(self.undocumented_prefixes)) + ".")
        # External sources edit the same stored sites, regions, tags and prefixes as their Coverage.
        for name in COVERAGE_FIELDS:
            if f"coverage_{name}" not in self.initial and f"scope_{name}" in self.initial and \
                    instance.type == DataSourceTypeChoices.EXTERNAL:
                self.initial[f"coverage_{name}"] = self.initial[f"scope_{name}"]
            show_when(self.fields[f"coverage_{name}"], f"type={DataSourceTypeChoices.EXTERNAL}")
            show_when(self.fields[f"scope_{name}"], "target_mode=filter")
        # Which devices to collect: devices matching filters, or a list of devices.
        targets = dict(instance.targets_filter or {})
        device_ids = _as_list(targets.pop("id", []))
        DeviceFilterFields.build(self, "target_", targets, include=TARGET_FILTERS, show="target_mode=filter")
        self._addresses_to_check(instance)
        show_when(self.fields["target_mode"], "type=" + "|".join(DataSourceTypeChoices.TARGETED))
        show_when(self.fields["target_devices"], "target_mode=devices")
        if device_ids:
            self.fields["target_mode"].initial = TARGET_DEVICES
            self.fields["target_devices"].initial = [int(i) for i in device_ids if str(i).isdigit()]
        self._missing_preview()
        params = instance.parameters or {}
        for source_type, mapping in self.PARAMETER_FIELDS.items():
            for key, field_name in mapping.items():
                show_when(self.fields[field_name], f"type={source_type}")
                if instance.type == source_type and key in params:
                    self.fields[field_name].initial = params[key]
        for field_name, rule in self.ADDRESS_FIELDS_WHEN.items():
            show_when(self.fields[field_name], rule)
        advanced(self.fields["dns_domain_skip"])
        if instance.pk and instance.type == DataSourceTypeChoices.ADDRESSES:
            count = instance.dns_domain_rules.count()
            url = reverse("plugins:netbox_drift:datasource_dnsdomainrules", args=[instance.pk])
            self.fields["dns_default_domain"].help_text += (
                f' <br><strong>As saved:</strong> <a href="{url}">{count} DNS domain rule{"" if count == 1 else "s"}'
                "</a>, tried first.")
        # Meraki roles: stored as {product type: role ID} (IDs survive renames).
        roles = (params.get("roles") or {}) if instance.type == DataSourceTypeChoices.MERAKI else {}
        for kind in MERAKI_PRODUCT_TYPES:
            field = self.fields[f"meraki_role_{kind}"]
            show_when(field, f"type={DataSourceTypeChoices.MERAKI}")
            if roles.get(kind):
                field.initial = roles[kind]
        # Stored as names; older entries may be part of a name ("meraki"), so show every manufacturer they match.
        stored = [str(m).lower() for m in _as_list(self.fields["meraki_manufacturers"].initial)]
        if stored:
            self.fields["meraki_manufacturers"].initial = [
                m.name for m in Manufacturer.objects.all() if any(s in m.name.lower() for s in stored)]
        for name in self.VCENTER_EXTRA_FIELDS:
            show_when(self.fields[name], f"type={DataSourceTypeChoices.VCENTER}")
        show_when(self.fields["vcenter_subnets_only"], "vcenter_collect_ips=on")
        show_when(self.fields["vcenter_subnets_except"], "vcenter_collect_ips=on")
        show_when(self.fields["vcenter_permitted_subnets"], "vcenter_collect_ips=on")
        for name in [f"vcenter_{key}" for key in self.VCENTER_PICKS] + ["vcenter_permitted_subnets"]:
            advanced(self.fields[name])
        if instance.type == DataSourceTypeChoices.VCENTER:
            self._split_vcenter_filters(params)
        for key in self.AZURE_PICKS:
            show_when(self.fields[f"azure_{key}_pick"], f"type={DataSourceTypeChoices.AZURE}")
            advanced(self.fields[f"azure_{key}"])
            if instance.type == DataSourceTypeChoices.AZURE:
                names, patterns = split_patterns(params.get(key))
                self.fields[f"azure_{key}_pick"].initial = names
                self.fields[f"azure_{key}"].initial = patterns
        if instance.type == DataSourceTypeChoices.VCENTER and params.get("cluster_type") and \
                not params.get("cluster_type_id"):  # older sources stored the type's name
            match = ClusterType.objects.filter(name__iexact=params["cluster_type"]).first()
            self.fields["vcenter_cluster_type"].initial = match.pk if match else None
        for name in ("azure_collect_public_ips", "azure_include_scale_sets", "azure_vm_include", "azure_vm_exclude",
                     "azure_size_units", "azure_status_preserve", "azure_skip_powered_off", "azure_cluster_type"):
            show_when(self.fields[name], "azure_collect_vms=on")
        builtin = "|".join(DataSourceTypeChoices.BUILT_IN)
        show_when(self.fields["schedule_type"], f"type={builtin}")
        show_when(self.fields["timeout"], "type=" + "|".join(
            t for t in DataSourceTypeChoices.BUILT_IN if t not in DataSourceTypeChoices.PREFIX_TARGETED))
        concurrency = self.fields["concurrency"]
        concurrency.label = "Devices at once"
        targeted = "type=" + "|".join(DataSourceTypeChoices.TARGETED)
        show_when(concurrency, targeted)  # vCenter and Meraki make one connection
        # Network devices and iDRACs use credential assignments only, so the source-wide credential is vCenter/Meraki.
        show_when(self.fields["credential"], "type=" + "|".join(DataSourceTypeChoices.ACCOUNT_CREDENTIAL))
        show_when(self.fields["login_timeout"], targeted)  # SSH logins and HTTPS connects only
        self._type_help()
        show_when(self.fields["idrac_name_style"], "idrac_esxi_names=rename")
        self.fields["login_timeout"].required = False  # hidden for other types; empty keeps the current value
        show_when(self.fields["schedule_interval"], "schedule_type=interval")
        show_when(self.fields["schedule_cron"], "schedule_type=cron")
        show_when(self.fields["token_allowed_networks"], "type=external")
        show_when(self.fields["expect_data_hours"], "type=external")
        redraw_on_change(self.fields["credential"])  # lists Meraki organisations / vCenter inventory for the account
        redraw_on_change(self.fields["vcenter_host"])
        redraw_on_change(self.fields["azure_tenant_id"])
        self._meraki_organisations()
        self._vcenter_inventory()
        self._azure_inventory()
        keep_cleared_values(self)

    def _type_help(self):
        """Help for fields several source types share, written for each type rather than for all of them at once."""
        T = DataSourceTypeChoices
        help_when(self.fields["tags"], "type", {
            f"{T.DEVICES}|{T.IDRAC}|{T.EXTERNAL}": "Labels this data source in NetBox, like tags on any object. They "
                                                   "don't change which devices it covers: for that, see Device tags "
                                                   "below.",
            f"{T.VCENTER}|{T.MERAKI}|{T.AZURE}": "Labels this data source in NetBox, like tags on any object. They "
                                                 "don't change what's collected.",
            T.ADDRESSES: "Labels this data source in NetBox, like tags on any object. They don't change which "
                         "addresses are checked.",
        })
        help_when(self.fields["target_devices"], "type", {
            T.DEVICES: "A stack is collected once, through its master, so picking any one member covers the stack.",
            T.IDRAC: "Each server's iDRAC is reached at the server's out-of-band IP, or else an IP on one of its "
                     "management-only or iDRAC interfaces.",
        })
        help_when(self.fields["concurrency"], "type", {
            T.DEVICES: "How many devices are collected in parallel, each over its own SSH or SNMP session. Higher "
                       "finishes sooner but puts more load on the Drift worker, the network and your AAA "
                       "(TACACS/RADIUS) servers. A run takes roughly (devices ÷ this) × the time for one device. "
                       "1-200; 20 suits most networks.",
            T.IDRAC: "How many iDRACs are read in parallel, each over its own Redfish (HTTPS) session. Higher finishes "
                     "sooner but puts more load on the Drift worker. A run takes roughly (servers ÷ this) × the time "
                     "for one server. 1-200; 20 suits most estates.",
        })
        help_when(self.fields["login_timeout"], "type", {
            T.DEVICES: "Seconds to wait for each device's SSH connection, banner and login prompt. Raise it for "
                       "switches that are slow to log in.",
            T.IDRAC: "Seconds to wait for each iDRAC to accept the HTTPS connection. Raise it for iDRACs that are slow "
                     "to answer.",
        })
        help_when(self.fields["timeout"], "type", {
            T.DEVICES: "Seconds to wait for each command's complete output (e.g. show running-config) or SNMP reply. "
                       "Raise it for devices that are slow to answer.",
            T.IDRAC: "Seconds to wait for each Redfish API reply, or each SNMP reply on iDRACs read over SNMP. Raise it "
                     "for iDRACs that are slow to answer.",
            T.VCENTER: "Seconds to wait for vCenter to answer when logging in. Reading the inventory is allowed at least "
                       "180 seconds per reply, or this if it's longer.",
            T.MERAKI: "Seconds to wait for each reply from the Meraki dashboard API. Raise it if collecting a large "
                      "organisation times out.",
            T.AZURE: "Seconds to wait for each reply from Azure: at least 60, or this if it's longer.",
        })
        help_when(self.fields["credential"], "type", {
            T.VCENTER: "A vCenter account (user@vsphere.local) with read-only access to the whole inventory.",
            T.MERAKI: "A Meraki API key. Once chosen, the Organisation below lists the organisations it can see.",
            T.AZURE: "An Azure service principal with the Reader role on each subscription. Leave empty to sign in as "
                     "NetBox's own Azure identity (a managed identity or the AZURE_ settings, as for Key Vault).",
        })
        help_when(self.fields["exclude_prefixes"], "scope_by", {
            SCOPE_PREFIXES: "Left out even inside a covered prefix (e.g. a lab or storage block).",
            SCOPE_RANGES: "Left out even where a chosen IP range overlaps them (e.g. a lab or storage block).",
        })
        help_when(self.fields["scan_max_prefix_length"], "scope_by", {
            SCOPE_PREFIXES: "A prefix with more addresses isn't swept (a warning says so): pick smaller prefixes inside "
                            "it instead. DNS records are still checked across all of it. IPv6 is never swept.",
            SCOPE_RANGES: "An IP range with more addresses isn't swept (a warning says so): split it or pick smaller "
                          "ranges instead. DNS records are still checked across all of it. IPv6 is never swept.",
        })

    def _addresses_to_check(self, instance):
        """IP addresses sources: "Check by" whole prefixes or IP ranges, each with its own fields."""
        from ..engine import prefix_scope

        own = instance.type in DataSourceTypeChoices.PREFIX_TARGETED
        params = instance.parameters or {}
        mode = prefix_scope.scope_by(instance) if own else SCOPE_PREFIXES
        show_when(self.fields["scope_by"], "type=" + "|".join(DataSourceTypeChoices.PREFIX_TARGETED))
        self.fields["scope_by"].initial = mode
        targets = instance.targets_filter if own else {}
        PrefixFilterFields.build(self, "prefix_", targets if mode == SCOPE_PREFIXES else {},
                                 f"scope_by={SCOPE_PREFIXES}")
        RangeFilterFields.build(self, "range_", targets if mode == SCOPE_RANGES else {}, f"scope_by={SCOPE_RANGES}")
        fields = [(key, name, "type=" + "|".join(DataSourceTypeChoices.PREFIX_TARGETED))
                  for key, name in self.PREFIX_PARAMETERS.items()]
        for scope, mapping in self.SCOPE_PARAMETERS.items():
            fields += [(key, name, f"scope_by={scope}") for key, name in mapping.items()]
        for key, name, rule in fields:
            show_when(self.fields[name], rule)
            if own:
                self.fields[name].initial = [int(i) for i in _as_list(params.get(key)) if str(i).isdigit()]
        if own and instance.pk and not self.is_bound:  # shown when editing, not worked out again on save
            from django.template.loader import render_to_string

            try:
                html = render_to_string("netbox_drift/inc/address_summary.html",
                                        {"summary": prefix_scope.summary(instance)})
            except Exception:  # never let the summary break the form
                logger.exception("Couldn't describe the addresses %s checks", instance)
            else:
                self.fields["scope_by"].help_text += (
                    '<div class="card card-body bg-transparent mt-2 mb-0 py-2 px-3">'
                    f'<div class="fw-semibold mb-1">As saved</div>{html}</div>')

    def _split_vcenter_filters(self, params):
        """Stored filter patterns -> names for the pick-lists and hand-written patterns for the advanced fields."""
        for key, (_, subtree) in self.VCENTER_PICKS.items():
            names, patterns = split_patterns(params.get(key), subtree)
            self.fields[f"vcenter_{key}_pick"].initial = names
            self.fields[f"vcenter_{key}"].initial = patterns
        only, skip, other = [], [], []
        for entry in params.get("permitted_subnets") or []:
            entry = str(entry).strip()
            network_text = entry[1:].strip() if entry.startswith("!") else entry
            prefix = Prefix.objects.filter(prefix=network_text).order_by("pk").first()
            if prefix is None:
                other.append(entry)
            else:
                (skip if entry.startswith("!") else only).append(prefix.pk)
        self.fields["vcenter_subnets_only"].initial = only
        self.fields["vcenter_subnets_except"].initial = skip
        self.fields["vcenter_permitted_subnets"].initial = other

    def _current_list(self, name):
        if self.is_bound:
            return [v for v in self.data.getlist(self.add_prefix(name)) if v]
        value = self.get_initial_for_field(self.fields[name], name)
        return [v for v in _as_list(value) if v]

    def _pick_list(self, name, options, drawn, gone, also=None):
        """
        Fill a pick-list read from the source: `options` is [(value, label)], or None when it couldn't be read. Then the
        list is disabled and keeps what's picked, whatever the browser sends. `drawn` is "0" when the browser had no
        list to pick from. Picks that aren't in the list are marked as `gone`, or labelled from `also` {lower: label}.
        """
        field = self.fields[name]
        if not self.is_bound and (options is None or drawn == "0"):
            self.initial[name] = field.initial  # the saved picks
        if options is None:
            picked = [v for v in _as_list(self.get_initial_for_field(field, name)) if v]
            field.disabled = True
        else:
            picked = self._current_list(name)
        known = dict(options or [])

        def label(value):
            return value if options is None else (also or {}).get(value.lower()) or f"{value} ({gone})"

        field.choices = [*known.items(), *((p, label(p)) for p in picked if p not in known)]

    def _may_look_up(self, parameters):
        """
        Whether the pick-lists may be read with the chosen credential now, or the HTML to show instead. Reading them
        sends its secret to the address in the form, which can come from a link. So opening or redrawing the form
        (GET) only ever uses what is saved; anything else takes the "Load lists" button (a CSRF-protected POST, see
        DataSourceEditView) and permission to change the credential.
        """
        chosen = DataSource(type=current_value(self, "type"), parameters=parameters,
                            credential_id=int(current_value(self, "credential") or 0) or None)
        if self.instance.pk and source_destination(chosen) == source_destination(self.instance):
            return True, ""
        request = current_request.get()
        if chosen.credential_id and not may_aim(request_user(), chosen.credential_id):
            return False, ("The lists aren't read for a new address or credential: that needs permission to change the "
                           "credential.")
        if request is None or request.method == "POST":
            return True, ""
        why = "The address or credential isn't the saved one" if self.instance.pk else "The source isn't saved yet"
        return False, f"{why}, so the lists are only read when you ask. {LOAD_LISTS}"

    def _vcenter_inventory(self):
        """Fill the pick-lists from vCenter (cached), or explain on the address field why they're unavailable."""
        from ..collectors.base import CollectorError
        from ..collectors.vcenter import list_inventory

        # Whether the pick-lists were usable when the browser drew them. If not it sends no picks, which must not
        # read as "all removed": the saved ones are kept.
        self.fields["vcenter_lists_drawn"] = forms.CharField(required=False, widget=forms.HiddenInput)
        drawn = self.data.get(self.add_prefix("vcenter_lists_drawn")) if self.is_bound else \
            self.sent.get("vcenter_lists_drawn", "0" if self.sent.get("redrawn") else None)
        inventory, reason = None, ""
        if current_value(self, "type") == DataSourceTypeChoices.VCENTER:
            host = str(current_value(self, "vcenter_host") or "").strip()
            credential_id = current_value(self, "credential")
            credentials = Credential.objects.all()
            request = current_request.get()
            if request is not None and getattr(request, "user", None) is not None:
                credentials = credentials.restrict(request.user, "view")
            credential = credentials.filter(pk=credential_id).first() \
                if credential_id and str(credential_id).isdigit() else None
            if host and (error := vcenter_host_error(host)):
                reason = escape(error)
            elif not host or credential is None:
                reason = ("Enter the vCenter address and choose its account under Collection: Credential to pick "
                          "clusters, folders, resource pools and port groups from lists.")
            else:
                try:
                    port = int(current_value(self, "vcenter_port") or 443)
                except (TypeError, ValueError):
                    port = 443
                verify = current_value(self, "vcenter_verify_ssl")
                verify = verify not in (False, None, "", "false", "False") if not self.is_bound else bool(verify)
                allowed, reason = self._may_look_up({"host": host, "port": port, "verify_ssl": verify})
                if allowed and self.is_bound and drawn == "0":
                    # Saving a form drawn without the lists: nothing can have been picked from them.
                    allowed, reason = False, f"The lists aren't loaded. {LOAD_LISTS}"
                if allowed:
                    try:
                        inventory = list_inventory(host, credential, port, verify)
                    except CollectorError as exc:
                        reason = f"Couldn't read vCenter to fill the lists ({escape(exc)}). Patterns still work."
        self.initial["vcenter_lists_drawn"] = "0" if inventory is None else "1"
        if self.is_bound:
            self.data = self.data.copy()  # if the form is shown again, it says what is drawn this time
            self.data[self.add_prefix("vcenter_lists_drawn")] = self.initial["vcenter_lists_drawn"]
        for key, (source, _) in self.VCENTER_PICKS.items():
            name = f"vcenter_{key}_pick"
            self._pick_list(name, None if inventory is None else [(n, n) for n in inventory.get(source, [])], drawn,
                            "not found in vCenter")
            if inventory is None:
                self.fields[name].help_text += " Available once vCenter can be read (see the address above)."
                # The patterns are the only way to filter meanwhile: don't hide them.
                self.fields[f"vcenter_{key}"].widget.attrs["data-advanced-open"] = ""
        host_field = self.fields["vcenter_host"]
        if inventory is not None:
            counts = ", ".join(f"{len(inventory.get(k, []))} {one if len(inventory.get(k, [])) == 1 else many}"
                               for k, one, many in (
                                   ("clusters", "cluster", "clusters"), ("folders", "VM folder", "VM folders"),
                                   ("pools", "resource pool", "resource pools"),
                                   ("portgroups", "port group", "port groups")))
            host_field.help_text += f" Lists below read from vCenter: {counts}."
        elif reason:
            host_field.help_text += f" {reason}"

    def _azure_inventory(self):
        """Fill the pick-lists from Azure (cached), or say on the subscriptions field why they're unavailable."""
        from ..collectors.azure import list_inventory, region_key, tenant_error
        from ..collectors.base import CollectorError

        # As for vCenter: a list the browser never drew sends no picks, which must not read as "all removed".
        marker = "azure_lists_drawn"
        self.fields[marker] = forms.CharField(required=False, widget=forms.HiddenInput)
        drawn = self.data.get(self.add_prefix(marker)) if self.is_bound else \
            self.sent.get(marker, "0" if self.sent.get("redrawn") else None)
        inventory, reason = None, ""
        if current_value(self, "type") == DataSourceTypeChoices.AZURE:
            tenant = str(current_value(self, "azure_tenant_id") or "").strip()
            chosen = str(current_value(self, "credential") or "")
            credentials = Credential.objects.all()
            request = current_request.get()
            if request is not None and getattr(request, "user", None) is not None:
                credentials = credentials.restrict(request.user, "view")
            credential = credentials.filter(pk=chosen).first() if chosen.isdigit() else None
            if chosen and (credential is None or credential.type != CredentialTypeChoices.AZURE):
                reason = "Choose an Azure service principal under Collection: Credential, or leave it empty."
            elif credential is not None and tenant_error(tenant):
                reason = "Enter the tenant to pick subscriptions, regions and resource groups from lists."
            else:
                allowed, reason = self._may_look_up({"tenant_id": tenant})
                if allowed and self.is_bound and drawn == "0":
                    allowed, reason = False, f"The lists aren't loaded. {LOAD_LISTS}"
                if allowed:
                    try:
                        inventory = list_inventory(credential, tenant)
                    except CollectorError as exc:
                        reason = f"Couldn't read Azure to fill the lists: {escape(exc)} Patterns still work."
        self.initial[marker] = "0" if inventory is None else "1"
        if self.is_bound:
            self.data = self.data.copy()
            self.data[self.add_prefix(marker)] = self.initial[marker]
        read = inventory or {}
        subscriptions = [(i, f"{title} ({i})") for i, title in read.get("subscriptions", [])]
        self._pick_list("azure_subscriptions", None if inventory is None else subscriptions, drawn,
                        "not visible with this account")
        # A pattern for a whole name reads as a pick, but may name a region as 'uksouth', or a group in no particular
        # subscription. Neither is in the list, and both still match.
        also = {"regions": {region_key(r): r for r in read.get("regions", [])},
                "groups": {g.lower(): f"{g} (in any subscription)"
                           for g in (path.rpartition("/")[2] for path in read.get("groups", []))}}
        for key, source in self.AZURE_PICKS.items():
            name = f"azure_{key}_pick"
            self._pick_list(name, None if inventory is None else [(n, n) for n in read[source]], drawn,
                            "not found in Azure", also[source])
            if inventory is None:
                self.fields[name].help_text += " Available once Azure can be read (see Subscriptions above)."
                self.fields[f"azure_{key}"].widget.attrs["data-advanced-open"] = ""  # the only way to filter meanwhile
        if inventory is not None and not subscriptions:
            reason = "This account can't see any subscriptions: give it the Reader role on them."
        if reason:
            self.fields["azure_subscriptions"].help_text += f" {reason}"

    def _meraki_organisations(self):
        """Turn the organisation into a dropdown of what the chosen API key can see, or explain why not."""
        from ..collectors.base import CollectorError
        from ..collectors.meraki import list_organisations

        field = self.fields["meraki_organization_id"]
        default_help = ("Choose a Meraki API key credential under Collection to pick from a list, or enter the ID "
                        "from the Meraki dashboard (Organization → Settings).")
        field.help_text = default_help
        if current_value(self, "type") != DataSourceTypeChoices.MERAKI:
            return
        credential_id = current_value(self, "credential")
        if not credential_id or not str(credential_id).isdigit():
            return
        credentials = Credential.objects.all()
        request = current_request.get()
        if request is not None and getattr(request, "user", None) is not None:
            credentials = credentials.restrict(request.user, "view")
        credential = credentials.filter(pk=credential_id).first()
        base_url = current_value(self, "meraki_base_url") or None
        if credential is None or credential.type not in CredentialTypeChoices.FOR_SOURCE[DataSourceTypeChoices.MERAKI]:
            return
        if meraki_url_error(base_url):
            return  # reported on its own field when saving
        allowed, reason = self._may_look_up({"base_url": base_url})
        if not allowed:
            field.help_text = f"{default_help} {reason}"
            return
        try:
            organisations = list_organisations(credential, base_url)
        except CollectorError as exc:
            field.help_text = f"Couldn't list organisations: {escape(exc)} Enter the ID from the Meraki dashboard " \
                              "(Organization → Settings)."
            return
        if not organisations:
            field.help_text = "This API key can't see any organisations. " + default_help
            return
        chosen = str(current_value(self, "meraki_organization_id") or "")
        choices = [(org_id, f"{name} ({org_id})") for org_id, name in organisations]
        if chosen and chosen not in dict(organisations):
            choices.append((chosen, f"{chosen} (not visible with this API key)"))
        dropdown = forms.ChoiceField(choices=[("", "---------")] + choices, required=False, label=field.label,
                                     initial=field.initial, help_text="Organisations this API key can see.")
        dropdown.widget.attrs.update(field.widget.attrs)  # keeps show-when
        self.fields["meraki_organization_id"] = dropdown

    def clean(self):
        super().clean()
        data = self.cleaned_data
        source_type = data.get("type")
        if source_type == DataSourceTypeChoices.VCENTER and not data.get("vcenter_host"):
            self.add_error("vcenter_host", "Enter the vCenter address.")
        elif source_type == DataSourceTypeChoices.VCENTER and (error := vcenter_host_error(data["vcenter_host"])):
            self.add_error("vcenter_host", error)
        if source_type == DataSourceTypeChoices.MERAKI and (error := meraki_url_error(data.get("meraki_base_url"))):
            self.add_error("meraki_base_url", error)
        if source_type == DataSourceTypeChoices.MERAKI and not data.get("meraki_organization_id"):
            self.add_error("meraki_organization_id", "Choose or enter the Meraki organisation.")
        if source_type == DataSourceTypeChoices.AZURE:
            from ..collectors.azure import tenant_error

            credential, tenant = data.get("credential"), data.get("azure_tenant_id")
            if (credential is not None or tenant) and (error := tenant_error(tenant)):
                self.add_error("azure_tenant_id", error)
            if not (data.get("azure_collect_vms") or data.get("azure_collect_vnets")):
                self.add_error("azure_collect_vms", "Tick at least one: virtual machines, virtual networks, or both.")
        if data.get("login_timeout") is None and "login_timeout" not in self.errors:
            data["login_timeout"] = self.instance.login_timeout or 30
        if source_type in DataSourceTypeChoices.TARGETED and data.get("target_mode") == TARGET_DEVICES and \
                not data.get("target_devices"):
            self.add_error("target_devices", "Pick at least one device, or choose another option above.")
        if source_type in DataSourceTypeChoices.PREFIX_TARGETED:
            if data.get("scope_by") == SCOPE_RANGES:
                if not (data.get("range_pick") or data.get("range_within") or RangeFilterFields.collect(data, "range_")):
                    self.add_error("range_pick", "Pick IP ranges, or fill in a filter below to choose them.")
            elif not data.get("prefix_pick") and not PrefixFilterFields.collect(data, "prefix_"):
                self.add_error("prefix_pick", "Pick prefixes, or fill in a filter below to choose them.")
        if source_type == DataSourceTypeChoices.ADDRESSES:
            # Only the sweep can report something missing; the box under Network sweep sets the flag.
            data["authoritative"] = bool(data.get("addresses_sweep") and data.get("scan_report_missing"))
        if source_type == DataSourceTypeChoices.ADDRESSES and not (data.get("addresses_check_dns") or
                                                                   data.get("addresses_sweep")):
            self.add_error("addresses_check_dns", "Tick at least one: DNS records, hosts online, or both.")
        if source_type == DataSourceTypeChoices.ADDRESSES and data.get("addresses_sweep") and \
                data.get("scan_icmp") is False and not data.get("scan_tcp_ports"):
            self.add_error("scan_tcp_ports", "With ping off, list at least one TCP port to try.")
        return data

    def _post_clean(self):
        # Assemble the stored JSON from the fields before model validation runs.
        data = getattr(self, "cleaned_data", {})
        instance = self.instance
        source_type = data.get("type")
        params = {k: v for k, v in (instance.parameters or {}).items()
                  if instance.type == source_type}  # keep settings without a field here (e.g. maximum_retries)
        for key in self.LEGACY_PARAMETERS.get(source_type, ()):
            params.pop(key, None)
        if source_type == DataSourceTypeChoices.VCENTER:
            self._join_vcenter_filters(data)
        if source_type == DataSourceTypeChoices.AZURE:
            for field in (f"azure_{key}" for key in self.AZURE_PICKS):
                if field in data:
                    data[field] = join_patterns(data.get(f"{field}_pick"), data.get(field))
        if source_type == DataSourceTypeChoices.MERAKI:
            roles = {kind: data[f"meraki_role_{kind}"].pk for kind in MERAKI_PRODUCT_TYPES
                     if data.get(f"meraki_role_{kind}")}
            if roles:
                params["roles"] = roles
            elif any(f"meraki_role_{kind}" in data for kind in MERAKI_PRODUCT_TYPES):
                params.pop("roles", None)  # every role emptied
        mapping = dict(self.PARAMETER_FIELDS.get(source_type, {}))
        scope_mode = SCOPE_RANGES if data.get("scope_by") == SCOPE_RANGES else SCOPE_PREFIXES
        if source_type in DataSourceTypeChoices.PREFIX_TARGETED:
            mapping.update(self.PREFIX_PARAMETERS)
            mapping.update(self.SCOPE_PARAMETERS[scope_mode])
            for other, keys in self.SCOPE_PARAMETERS.items():  # the other mode's picks no longer apply
                if other != scope_mode:
                    for key in keys:
                        params.pop(key, None)
            params["scope_by"] = scope_mode
        for key, field_name in mapping.items():
            value = data.get(field_name)
            if isinstance(value, (ClusterType, DataSource)):
                value = value.pk
            elif hasattr(value, "model") and value.model is Manufacturer:  # matched by name by the checks
                value = [m.name for m in value]
            elif hasattr(value, "model"):  # other pickers: stored as primary keys (they survive renames)
                value = [o.pk for o in value]
            if (source_type, key) in self.KEEP_EMPTY and field_name in data:
                params[key] = value if value is not None else []
            elif value in (None, "", []):
                params.pop(key, None)
            else:
                params[key] = value
        instance.parameters = params
        if source_type in DataSourceTypeChoices.TARGETED:
            instance.targets_filter = self._targets(data)
        elif source_type in DataSourceTypeChoices.PREFIX_TARGETED:
            filters = RangeFilterFields if scope_mode == SCOPE_RANGES else PrefixFilterFields
            instance.targets_filter = filters.collect(data, "range_" if scope_mode == SCOPE_RANGES else "prefix_")
        else:
            instance.targets_filter = {}
        self._coverage(data, source_type)
        if "scope_prefixes" in data:
            networks = [str(p.prefix) for p in data["scope_prefixes"] or []]
            data["scope_prefixes"] = networks + [p for p in self.undocumented_prefixes if p not in networks]
        super()._post_clean()
        check_credential_target(self, check_data_source, "credential", data)

    def _join_vcenter_filters(self, data):
        """Pick-lists and advanced patterns -> the one stored pattern list per filter (see _split_vcenter_filters)."""
        for key, (_, subtree) in self.VCENTER_PICKS.items():
            field = f"vcenter_{key}"
            if field in data:
                data[field] = join_patterns(data.get(f"{field}_pick"), data.get(field), subtree)
        if "vcenter_permitted_subnets" in data:
            networks = [str(p.prefix) for p in data.get("vcenter_subnets_only") or []]
            networks += [f"!{p.prefix}" for p in data.get("vcenter_subnets_except") or []]
            data["vcenter_permitted_subnets"] = list(dict.fromkeys(networks + list(
                data.get("vcenter_permitted_subnets") or [])))

    def _targets(self, data):
        if data.get("target_mode") == TARGET_DEVICES:
            return {"id": [device.pk for device in data.get("target_devices") or []]}
        return DeviceFilterFields.collect(data, "target_", include=TARGET_FILTERS)

    def _coverage(self, data, source_type):
        """
        The stored sites, regions, tags and prefixes: filters on the devices to collect (network devices, iDRACs) or
        the Coverage (external). vCenter and Meraki answer for what they collect, so they have none.
        """
        if source_type == DataSourceTypeChoices.EXTERNAL:
            for name in COVERAGE_FIELDS:
                if f"coverage_{name}" in data:
                    data[f"scope_{name}"] = data[f"coverage_{name}"]
            return
        if source_type in DataSourceTypeChoices.TARGETED and data.get("target_mode") != TARGET_DEVICES:
            return
        for name in COVERAGE_FIELDS:  # specific devices: the filters don't apply, so none are kept
            if f"scope_{name}" in data:
                data[f"scope_{name}"] = []
        self.undocumented_prefixes = []

    def _missing_preview(self):
        """Report what's missing: what the saved source can raise as not seen, worked out as the checks do."""
        from ..engine.coverage import preview

        # IP addresses sources: the same flag, asked as "Report documented IPs that stop answering" under Network
        # sweep (it means nothing without a sweep).
        addresses = DataSourceTypeChoices.ADDRESSES
        show_when(self.fields["authoritative"], "type=" + "|".join(
            value for value, *_ in DataSourceTypeChoices.CHOICES if value != addresses))
        if self.instance.type == addresses:
            self.fields["scan_report_missing"].initial = self.instance.authoritative
            if self.instance.pk:
                self._address_missing_preview()
        field = self.fields["authoritative"]
        field.label = "Report what's missing"
        T = DataSourceTypeChoices
        help_when(field, "type", {
            T.DEVICES: "Raise a 'not seen' deviation for a device under Devices to collect that this source no longer "
                       "hears from, after a few complete collections in a row.",
            T.IDRAC: "Raise a 'not seen' deviation for a server under Devices to collect whose iDRAC this source no "
                     "longer hears from, after a few complete collections in a row.",
            T.VCENTER: "Raise a 'not seen' deviation for a NetBox VM or ESXi host in the collected clusters that "
                       "vCenter no longer reports, after a few complete collections in a row.",
            T.MERAKI: "Raise a 'not seen' deviation for a NetBox device of the Meraki hardware manufacturers, at a "
                      "site this organisation's networks are mapped to, that the dashboard no longer lists, after a "
                      "few complete collections in a row.",
            T.AZURE: "Raise a 'not seen' deviation for a NetBox VM in the clusters of the regions collected, or a "
                     "prefix this source matched before, that is no longer in Azure, after a few complete collections "
                     "in a row.",
            T.EXTERNAL: "Raise a 'not seen' deviation for a NetBox device in this source's Coverage that a complete "
                        "snapshot no longer includes, after a few complete snapshots in a row.",
        })
        if not self.instance.pk or self.instance.type == addresses:
            return
        try:
            text = preview(self.instance)["text"]
        except Exception:  # never let the preview break the form
            logger.exception("Couldn't work out the missing-object preview for %s", self.instance)
            return
        field.help_text += f" <br><strong>As saved, it answers for:</strong> {text}"

    def clean_dns_default_domain(self):
        value = self.cleaned_data.get("dns_default_domain") or ""
        if not value.strip():
            return ""
        try:
            return dns_zone(value)
        except ValueError:
            raise ValidationError("Enter a domain such as example.com.")

    def clean_dns_domain_skip(self):
        try:
            return regex(self.cleaned_data.get("dns_domain_skip") or "")
        except ValueError as exc:
            raise ValidationError(str(exc).capitalize())

    def _address_missing_preview(self):
        from ..engine.coverage import address_preview

        try:
            text = address_preview(self.instance)
        except Exception:  # never let the preview break the form
            logger.exception("Couldn't work out the not-responding preview for %s", self.instance)
            return
        self.fields["scan_report_missing"].help_text += f" <br><strong>As saved:</strong> {text}"

    def _update_errors(self, errors):
        # Model validation reports on the stored JSON; show it on the field the user fills in instead.
        target = {"vcenter": "vcenter_host", "meraki": "meraki_organization_id",
                  "azure": "azure_tenant_id"}.get(self.cleaned_data.get("type"))
        mapping = {"parameters": target, "targets_filter": "target_extra"}
        if hasattr(errors, "error_dict"):
            for key, field in mapping.items():
                if key in errors.error_dict:
                    messages = errors.error_dict.pop(key)
                    if field and field not in self.errors:
                        errors.error_dict.setdefault(field, []).extend(messages)
            if not errors.error_dict:
                return
        super()._update_errors(errors)


class SiteMappingForm(NetBoxModelForm):
    data_source = DynamicModelChoiceField(queryset=DataSource.objects.all())
    site = DynamicModelChoiceField(queryset=Site.objects.all(), required=False)

    fieldsets = (FieldSet("data_source", "external_id", "external_name", "site", "tags"),)

    class Meta:
        model = SiteMapping
        fields = ("data_source", "external_id", "external_name", "site", "tags")


class VNetMappingForm(NetBoxModelForm):
    data_source = DynamicModelChoiceField(queryset=DataSource.objects.filter(type=DataSourceTypeChoices.AZURE),
                                          query_params={"type": DataSourceTypeChoices.AZURE})
    vrf = DynamicModelChoiceField(
        queryset=VRF.objects.all(), required=False, label="VRF",
        help_text="Where this virtual network's prefixes and private IP addresses are in NetBox. Only needed when "
                  "virtual networks use the same addresses: give each its own. Empty: the global table.")

    fieldsets = (FieldSet("data_source", "external_id", "vrf", "tags"),)

    class Meta:
        model = VNetMapping
        fields = ("data_source", "external_id", "vrf", "tags")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance.pk:  # found by a run: only its VRF is chosen here
            self.fields["data_source"].disabled = self.fields["external_id"].disabled = True


class RelationRuleForm(NetBoxModelForm):
    """When <match_on> matches <pattern>, set <field> to <the chosen object>."""

    data_source = DynamicModelChoiceField(
        queryset=DataSource.objects.filter(type__in=DataSourceTypeChoices.VIRTUALISATION),
        query_params={"type": list(DataSourceTypeChoices.VIRTUALISATION)}, label="vCenter or Azure data source")
    match_on = forms.ChoiceField(
        choices=RelationMatchChoices, label="When the VM's",
        help_text="Folder and resource pool are matched as a path (Servers/Linux) and by their own name (Linux). For "
                  "Azure, the cluster is the region and the folder is Subscription/resource group.")
    pattern = forms.CharField(
        max_length=200, label="Matches",
        help_text="Regular expression, found anywhere in the value, ignoring case (e.g. ^prod- or Windows Server).")
    field = forms.ChoiceField(choices=RelationFieldChoices, label="Set its")
    site = DynamicModelChoiceField(queryset=Site.objects.all(), required=False, label="Site",
                                   help_text="Ignored for VMs in a cluster scoped to another site: NetBox only "
                                             "accepts the cluster's site. Cluster-name rules also suggest the site "
                                             "of new clusters.")
    tenant = DynamicModelChoiceField(queryset=Tenant.objects.all(), required=False, label="Tenant")
    role = DynamicModelChoiceField(queryset=DeviceRole.objects.filter(vm_role=True), required=False, label="Role",
                                   query_params={"vm_role": "true"},
                                   help_text="Device roles that apply to virtual machines.")
    platform = DynamicModelChoiceField(queryset=Platform.objects.all(), required=False, label="Platform",
                                       help_text="Without a platform rule, a NetBox platform named exactly like the "
                                                 "guest OS is used.")

    fieldsets = (
        FieldSet("data_source", "match_on", "pattern", "field", "site", "tenant", "role", "platform", "weight",
                 "description", "tags", name="Relation rule"),
    )

    class Meta:
        model = RelationRule
        fields = ("data_source", "match_on", "pattern", "field", "site", "tenant", "role", "platform", "weight",
                  "description", "tags")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for name in RelationRule.TARGETS:
            show_when(self.fields[name], f"field={name}")

    def clean_pattern(self):
        try:
            return regex(self.cleaned_data["pattern"])
        except ValueError as exc:
            raise ValidationError(str(exc).capitalize())


class DnsDomainRuleForm(NetBoxModelForm):
    """Short DNS names for addresses in these prefixes, IP ranges or sites are proposed with this domain."""

    data_source = DynamicModelChoiceField(
        queryset=DataSource.objects.filter(type=DataSourceTypeChoices.ADDRESSES),
        query_params={"type": DataSourceTypeChoices.ADDRESSES}, label="IP addresses data source")
    domain = forms.CharField(label="Domain", help_text="Added to short names, e.g. example.local.")
    prefixes = DynamicModelMultipleChoiceField(queryset=Prefix.objects.all(), required=False, label="Prefixes",
                                               help_text="Addresses inside one of these prefixes.")
    ip_ranges = DynamicModelMultipleChoiceField(queryset=IPRange.objects.all(), required=False, label="IP ranges",
                                                help_text="Addresses inside one of these IP ranges.")
    sites = DynamicModelMultipleChoiceField(queryset=Site.objects.all(), required=False, label="Sites",
                                            help_text="Addresses inside a NetBox prefix at one of these sites.")

    fieldsets = (
        FieldSet("data_source", "domain", "description", name="DNS domain rule"),
        FieldSet("prefixes", "ip_ranges", "sites", "weight", name="For addresses in any of"),
        FieldSet("tags", name="Tags"),
    )

    class Meta:
        model = DnsDomainRule
        fields = ("data_source", "domain", "prefixes", "ip_ranges", "sites", "weight", "description", "tags")

    def clean_domain(self):
        try:
            return dns_zone(self.cleaned_data.get("domain") or "")
        except ValueError:
            raise ValidationError("Enter a domain such as example.com.")

    def clean(self):
        super().clean()
        data = self.cleaned_data
        if not (data.get("prefixes") or data.get("ip_ranges") or data.get("sites")):
            self.add_error("prefixes", "Pick at least one prefix, IP range or site.")
        return data


# 1Password Environments: each of these gets its own "which variable?" field.
VARIABLE_FIELDS = ("username", *CredentialTypeChoices.ALL_SECRET_FIELDS)


class CredentialForm(RedrawnForm, NetBoxModelForm):
    """Secrets are accepted but never rendered back. Leaving a secret blank keeps the stored value."""

    option_port = forms.IntegerField(required=False, min_value=1, max_value=65535, label="Port",
                                     help_text="Leave empty for the standard port (SSH 22, SNMP 161, HTTPS 443 for iDRAC "
                                               "Redfish).")
    snmp_auth_protocol = forms.ChoiceField(required=False, label="Authentication protocol", initial="sha",
                                           choices=(("md5", "MD5"), ("sha", "SHA-1"), ("sha256", "SHA-256")))
    snmp_priv_protocol = forms.ChoiceField(required=False, label="Privacy protocol", initial="aes",
                                           choices=(("aes", "AES-128"), ("aes256", "AES-256"), ("des", "DES")))
    clear_secrets = forms.BooleanField(required=False, label="Clear stored secret values")

    OPTION_FIELDS = {"port": "option_port", "auth_protocol": "snmp_auth_protocol",
                     "priv_protocol": "snmp_priv_protocol"}

    fieldsets = (
        FieldSet("name", "type", "description", "username", "rotation_due", "tags", name="Credential"),
        FieldSet("backend", "vault_name", "vault_secret_name", "vault_secret_version",
                 *(f"variable_{name}" for name in VARIABLE_FIELDS), name="Storage"),
        FieldSet(*CredentialTypeChoices.ALL_SECRET_FIELDS, "clear_secrets", name="Secret (write-only)"),
        FieldSet("option_port", "snmp_auth_protocol", "snmp_priv_protocol", name="Connection"),
    )

    class Meta:
        model = Credential
        fields = ("name", "type", "description", "username", "backend", "vault_name", "vault_secret_name",
                  "vault_secret_version", "rotation_due", "tags")
        widgets = {"rotation_due": forms.DateInput(attrs={"type": "date"})}
        labels = {"rotation_due": "Rotation due / expires"}
        help_texts = {"rotation_due": "Reminders are emailed before this date (Drift settings &rarr; System alerts). "
                                      "Move it forward after rotating the secret."}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        current = set(self.instance.secret_fields_set or []) if self.instance.pk else set()
        for name in CredentialTypeChoices.ALL_SECRET_FIELDS:
            widget = forms.Textarea(attrs={"rows": 4, "autocomplete": "off"}) if name == "private_key" else \
                forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password"})
            stored = self.instance.pk and self.instance.backend in SecretBackendChoices.STORED
            state = f"Currently {'set' if name in current else 'not set'}. " if stored else ""
            self.fields[name] = forms.CharField(
                required=False, strip=False, widget=widget, label=SECRET_LABELS[name])
            help_when(self.fields[name], "backend", {
                "|".join(SecretBackendChoices.STORED):
                    f"{state}Leave blank to keep the stored value." if self.instance.pk else "",
                SecretBackendChoices.AZURE_REFERENCE:
                    "Leave blank if it is already in the vault. Anything entered here is written to the vault; "
                    "NetBox keeps no copy."})
            own_labels(self.fields[name], name)
            types = [t for t, fields in CredentialTypeChoices.SECRET_FIELDS.items() if name in fields]
            writable = [b for b in SecretBackendChoices.values() if b not in SecretBackendChoices.READ_ONLY]
            show_when(self.fields[name], f"type={'|'.join(types)};backend={'|'.join(writable)}")
        self.fields["password"].help_text = format_html(
            '<span data-help-when="type={}">From the app\'s Certificates &amp; secrets page: the secret\'s Value, not '
            "its Secret ID. Azure only shows it when you create the secret. </span>{}",
            CredentialTypeChoices.AZURE, mark_safe(self.fields["password"].help_text))
        options = self.instance.options or {}
        for key, field_name in self.OPTION_FIELDS.items():
            if key in options:
                self.fields[field_name].initial = options[key]
        show_when(self.fields["option_port"], "type=ssh_password|ssh_key|snmp_v2c|snmp_v3|http_basic")
        show_when(self.fields["snmp_auth_protocol"], "type=snmp_v3")
        show_when(self.fields["snmp_priv_protocol"], "type=snmp_v3")
        show_when(self.fields["vault_name"], "backend=" + "|".join(SecretBackendChoices.REFERENCE))
        show_when(self.fields["vault_secret_name"], "backend=azure_reference|onepassword_item")
        self._variable_fields()
        show_when(self.fields["vault_secret_version"], "backend=" + SecretBackendChoices.AZURE_REFERENCE)
        show_when(self.fields["clear_secrets"], "backend=" + "|".join(SecretBackendChoices.STORED))
        help_when(self.fields["backend"], "backend", {
            "local": "Encrypted in NetBox's database with this server's own key.",
            "azure_reference": "Kept only in Azure Key Vault and read when needed. Change it in the vault and Drift "
                               "uses the new value on its next run.",
            "azure_keywrap": "Encrypted in NetBox's database with a key that never leaves Azure Key Vault. An "
                             "administrator sets the key in NetBox's configuration.",
            "onepassword_item": "Kept only in a 1Password vault and read when needed. Change it in 1Password.",
            "onepassword_env": "Kept only in a 1Password Environment and read when needed. Change it in 1Password."})
        own_labels(self.fields["username"], "username")
        self.fields["username"].help_text = format_html(
            '<span data-help-when="type={}">From the app\'s Overview page in Entra ID, under App registrations. Not '
            'its Object ID. </span><span data-help-when="backend={}">Leave empty to use the one in 1Password.</span>',
            CredentialTypeChoices.AZURE, "|".join(SecretBackendChoices.READ_ONLY))
        # Choosing a backend redraws the form, so each has its own labels.
        labels = {"onepassword_item": ("Vault", "Item"), "onepassword_env": ("Environment", "Variable")}
        self.fields["vault_name"].label, self.fields["vault_secret_name"].label = labels.get(
            current_value(self, "backend"), ("Vault name", "Secret name"))
        help_when(self.fields["vault_name"], "backend", {
            "azure_reference": "The Key Vault's name, e.g. kv-network (not its URL).",
            "onepassword_item": "The 1Password vault to use.",
            "onepassword_env": "The 1Password Environment to use."})
        help_when(self.fields["vault_secret_name"], "backend", {
            "azure_reference": "The secret's name. It holds one value, or JSON when there are several fields, e.g. "
                               '{"password": "...", "enable_secret": "..."}.',
            "onepassword_item": "The item to use. Drift reads its username and password, and any fields labelled "
                                "enable_secret, key_passphrase, community, auth_key, priv_key or api_key."})
        self.fields["vault_secret_name"].help_text += format_html(
            '<span data-help-when="type={}"> For Azure, the {} is the client secret value.</span>',
            CredentialTypeChoices.AZURE, "item's username is the application (client) ID and its password"
            if current_value(self, "backend") == SecretBackendChoices.ONEPASSWORD_ITEM else "secret in the vault")
        self.fields["vault_secret_version"].label = "Version"
        help_when(self.fields["type"], "type", {
            CredentialTypeChoices.AZURE: "An app registration in Entra ID with the Reader role on your subscriptions. "
                                         "Its Directory (tenant) ID goes on the data source, not here."})
        redraw_on_change(self.fields["backend"], never_send=CredentialTypeChoices.ALL_SECRET_FIELDS)
        self.fields["vault_secret_version"].help_text = "Leave empty to always use the latest version."
        self._onepassword_lists()
        keep_cleared_values(self)

    def _variable_fields(self):
        """1Password Environments: one field per username or secret, naming the variable that holds it."""
        saved = self.instance.vault_variables
        for name in VARIABLE_FIELDS:
            types = [t for t, fields in CredentialTypeChoices.SECRET_FIELDS.items() if name in fields]
            required = [t for t in types if CredentialTypeChoices.SECRET_FIELDS[t][0] == name]
            if name == "username":
                types, label = list(CredentialTypeChoices.NEEDS_USERNAME), "Username"
                help_text = "The variable that holds the username. Not needed if you entered a Username above."
            else:
                label = SECRET_LABELS[name]
                help_text = "Required." if required else "Optional."
            field = self.fields[f"variable_{name}"] = forms.CharField(
                required=False, label=f"{label} variable", help_text=help_text, initial=saved.get(name, ""))
            own_labels(field, name, " variable")
            show_when(field, f"type={'|'.join(types)};backend={SecretBackendChoices.ONEPASSWORD_ENVIRONMENT}")

    def _onepassword_lists(self):
        """
        For 1Password, choose the vault or Environment and what's in it from lists. IDs are stored, so renames don't
        matter. If 1Password can't be reached they stay text boxes, with the reason shown.
        """
        from ..secrets import VaultError
        from ..secrets.onepassword import list_containers, list_entries

        self.vault_titles = {}
        for marker in ("backend_drawn_for", "vault_drawn_for"):
            self.fields[marker] = forms.CharField(required=False, widget=forms.HiddenInput)
        backend = current_value(self, "backend")
        if not self.is_bound:
            # A redraw: drop what was picked for another backend, or in another vault.
            drawn_backend, drawn_vault = self.initial.get("backend_drawn_for"), self.initial.get("vault_drawn_for")
            if drawn_backend and drawn_backend != backend:
                self.initial["vault_name"] = ""
                self._forget_choices()
            elif drawn_backend and (drawn_vault or "") != (self.initial.get("vault_name") or ""):
                self._forget_choices()
        self.initial["backend_drawn_for"] = backend
        if backend not in SecretBackendChoices.READ_ONLY:
            self.initial["vault_drawn_for"] = self.initial.get("vault_name")
            return
        environment = backend == SecretBackendChoices.ONEPASSWORD_ENVIRONMENT
        try:
            containers = list_containers(backend)
            vault = self._onepassword_select("vault_name", containers)
            redraw_on_change(self.fields["vault_name"], never_send=CredentialTypeChoices.ALL_SECRET_FIELDS)
            known = vault in [row[0] for row in containers]
            entries = list_entries(backend, vault) if known else []
            for name in [f"variable_{n}" for n in VARIABLE_FIELDS] if environment else ["vault_secret_name"]:
                self._onepassword_select(name, entries)
        except VaultError as exc:
            self.fields["vault_name"].help_text += format_html('<div class="text-warning">{}</div>', str(exc))
        else:
            if not containers:
                self.fields["vault_name"].help_text += format_html(
                    '<div class="text-warning">{}</div>', "The 1Password service account can't read any "
                    + ("Environments." if environment else "vaults."))
            elif known and not entries:
                self.fields["vault_name"].help_text += format_html(
                    '<div class="text-warning">{}</div>', "This Environment has no variables." if environment else
                    "This vault has no items the service account can read.")
        self.initial["vault_drawn_for"] = self.initial.get("vault_name")

    def _forget_choices(self):
        for name in ("vault_secret_name", *(f"variable_{n}" for n in VARIABLE_FIELDS)):
            self.initial[name] = ""

    def _onepassword_select(self, name, rows):
        """Turn a text field into a list of (value, title, note) rows. Returns the current value."""
        value = current_value(self, name) or ""
        titled = [row[0] for row in rows if row[1] == value]
        if value and value not in [row[0] for row in rows]:
            if len(titled) == 1 and not self.is_bound:  # saved by name, e.g. through the API
                value = self.initial[name] = titled[0]
            else:
                rows = [(value, value, "" if titled else "not found in 1Password"), *rows]
        old = self.fields[name]
        self.fields[name] = forms.ChoiceField(
            required=False, label=old.label, help_text=old.help_text, initial=old.initial,
            choices=[("", "---------")] + [(v, f"{title} ({note})" if note else title) for v, title, note in rows])
        self.fields[name].widget.attrs.update({k: v for k, v in old.widget.attrs.items() if k.startswith("data-")})
        self.vault_titles.update({v: title for v, title, _ in rows if v != title})
        return value

    def _post_clean(self):
        data = getattr(self, "cleaned_data", {})
        cred_type = data.get("type")
        options = dict(self.instance.options or {})
        for key, field_name in self.OPTION_FIELDS.items():
            value = data.get(field_name)
            applies = key == "port" or cred_type == CredentialTypeChoices.SNMP_V3
            if value in (None, "") or not applies:
                options.pop(key, None)
            else:
                options[key] = value
        options.pop("variables", None)
        if data.get("backend") == SecretBackendChoices.ONEPASSWORD_ENVIRONMENT:
            secrets = CredentialTypeChoices.SECRET_FIELDS.get(cred_type, ("",))
            self.main_variable = f"variable_{secrets[0]}"
            data["vault_secret_name"] = data.get(self.main_variable) or ""
            fields = (*(["username"] if cred_type in CredentialTypeChoices.NEEDS_USERNAME else []), *secrets[1:])
            variables = {n: data[f"variable_{n}"] for n in fields if data.get(f"variable_{n}")}
            if variables:
                options["variables"] = variables
        titles = {v: self.vault_titles[v] for v in (data.get("vault_name"), data.get("vault_secret_name"))
                  if v in self.vault_titles}
        options.pop("vault_titles", None)
        if titles:
            options["vault_titles"] = titles
        self.instance.options = options
        super()._post_clean()

    def clean(self):
        super().clean()
        if self.cleaned_data.get("backend") in SecretBackendChoices.READ_ONLY:
            # The secret fields are hidden for these; ignore anything typed before the backend was chosen.
            for name in (*CredentialTypeChoices.ALL_SECRET_FIELDS, "clear_secrets"):
                self.cleaned_data[name] = None
        cred_type = self.cleaned_data.get("type")
        if cred_type == CredentialTypeChoices.AZURE:
            # Azure shows these IDs side by side, so the wrong one is easily copied.
            username, password = self.cleaned_data.get("username"), self.cleaned_data.get("password")
            if username and not GUID.fullmatch(username.strip()):
                self.add_error("username", "The application (client) ID looks like "
                                           "00000000-0000-0000-0000-000000000000. "
                                           "Copy it from the app's Overview page.")
            if password and GUID.fullmatch(password.strip()):
                self.add_error("password", "This looks like the Secret ID. Enter the secret's Value instead. If you no "
                                           "longer have it, create a new client secret in Azure.")
        allowed = set(CredentialTypeChoices.SECRET_FIELDS.get(cred_type, ()))
        supplied = {n for n in CredentialTypeChoices.ALL_SECRET_FIELDS if self.cleaned_data.get(n)}
        extra = supplied - allowed
        if extra:
            raise ValidationError(f"{', '.join(SECRET_LABELS[e] for e in sorted(extra))} does not apply to "
                                  f"{dict(CredentialTypeChoices.CHOICES).get(cred_type)} credentials.")
        if supplied and self.cleaned_data.get("clear_secrets"):
            raise ValidationError("Enter new secrets or clear them, not both.")
        backend = self.cleaned_data.get("backend")
        if backend in SecretBackendChoices.STORED:
            from ..secrets import crypto

            if supplied and backend == SecretBackendChoices.LOCAL:
                try:
                    crypto.current_local_version()
                except crypto.EncryptionError as exc:
                    raise ValidationError(f"Secrets cannot be stored. {exc}")
                if not crypto.is_configured():
                    raise ValidationError("Secrets cannot be stored: the current key-encryption key is not valid.")
        return self.cleaned_data

    def _update_errors(self, errors):
        if getattr(self, "main_variable", None) in self.fields:
            _move_errors(self, errors, {"vault_secret_name": self.main_variable})
        if not hasattr(errors, "error_dict") or errors.error_dict:
            super()._update_errors(errors)

    def save(self, *args, **kwargs):
        from utilities.exceptions import AbortRequest

        from ..secrets import EncryptionError, VaultError, store_secrets, sync_storage

        instance = self.instance
        values = {n: self.cleaned_data.get(n) for n in CredentialTypeChoices.ALL_SECRET_FIELDS
                  if self.cleaned_data.get(n)}
        try:
            if self.cleaned_data.get("clear_secrets") and instance.backend in SecretBackendChoices.STORED:
                instance.ciphertext = instance.wrapped_key = instance.kek_version = ""
                instance.secret_fields_set = []
            elif values:
                store_secrets(instance, values, merge=bool(instance.pk and instance.ciphertext))
            else:
                sync_storage(instance)
        except (EncryptionError, VaultError) as exc:
            raise AbortRequest(str(exc)) from None  # the edit view shows this on the form
        return super().save(*args, **kwargs)


class CredentialAssignmentForm(RedrawnForm, NetBoxModelForm):
    """
    Adding: pick several objects of one type (e.g. a list of devices) and one assignment is saved for each. Editing
    changes a single assignment.
    """

    credential = DynamicModelChoiceField(queryset=Credential.objects.all(),
                                         query_params={"type": list(CredentialTypeChoices.FOR_DEVICES)},
                                         help_text="An SSH, SNMP or HTTP basic (iDRAC Redfish) credential. vCenter, "
                                                   "Meraki and Azure accounts are chosen on their data source.")
    applies_to = forms.ChoiceField(
        label="Applies to", initial=ASSIGN_OBJECTS, required=False,
        choices=((ASSIGN_OBJECTS, "Chosen objects"), (ASSIGN_FILTER, "Devices matching a filter")),
        widget=RadioList(option_help={
            ASSIGN_OBJECTS: "Devices, or a virtual chassis, tag, platform, role, site or region.",
            ASSIGN_FILTER: "Every device that matches all the filters you fill in, e.g. role Server and manufacturer "
                           "Dell. Devices added later are covered too."}),
        help_text="Collectors only try credentials assigned to the device they log in to; a stack is logged in to "
                  "through its master.")
    scope_type = ContentTypeChoiceField(queryset=ContentType.objects.none(), label="Object type", required=False,
                                        widget=HTMXSelect())
    scope = DynamicModelChoiceField(queryset=Site.objects.none(), required=False, disabled=True, label="Object")

    fieldsets = (FieldSet("credential", "applies_to", "scope_type", "scope", *ASSIGN_FILTER_FIELDS, "priority",
                          "tags"),)

    class Meta:
        model = CredentialAssignment
        fields = ("credential", "scope_type", "priority", "tags")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.adding = self.instance.pk is None
        if self.instance.pk and self.instance.is_filter:
            self.initial.setdefault("applies_to", ASSIGN_FILTER)
        DeviceFilterFields.build(self, "filter_", self.instance.device_filter, show=f"applies_to={ASSIGN_FILTER}")
        self.fields["filter_tags"].label = "Device tags"  # not the assignment's own Tags field below
        if self.adding:
            self.fields["scope"] = DynamicModelMultipleChoiceField(queryset=Site.objects.none(), required=False,
                                                                   disabled=True, label="Objects")
            picked = self.initial.get("scope")
            if picked not in (None, "") and not isinstance(picked, (list, tuple)):
                self.initial["scope"] = [picked]
        labels = [v.split(".") for v in AssignmentScopeChoices.values()]
        ids = [ContentType.objects.get_by_natural_key(a, m).pk for a, m in labels]
        self.fields["scope_type"].queryset = ContentType.objects.filter(pk__in=ids)
        object_picker(self, "scope_type", "scope", self.instance.scope_type_id, self.instance.scope_id)
        if self.adding and not self.fields["scope"].disabled:
            plural = str(self.fields["scope"].queryset.model._meta.verbose_name_plural)
            self.fields["scope"].label = plural[:1].upper() + plural[1:]
            self.fields["scope"].help_text = "Pick one or more; each gets its own assignment. Any that already have "                                              "this credential are skipped."
        for name in ("scope_type", "scope"):  # after object_picker, which may replace the scope field
            show_when(self.fields[name], f"applies_to={ASSIGN_OBJECTS}")
        keep_cleared_values(self)

    @property
    def by_filter(self):
        return (self.cleaned_data.get("applies_to") if hasattr(self, "cleaned_data") else None) == ASSIGN_FILTER

    def clean(self):
        super().clean()
        if self.by_filter:
            params = DeviceFilterFields.collect(self.cleaned_data, "filter_")
            if not params:
                raise ValidationError({"filter_roles": "Fill in at least one filter."})
            self.cleaned_data["scope_type"] = None
            self.instance.scope_type, self.instance.scope_id, self.instance.device_filter = None, None, params
            self.scope_objects = []
            return self.cleaned_data
        scope_type, scope = self.cleaned_data.get("scope_type"), self.cleaned_data.get("scope")
        if not scope_type:
            raise ValidationError({"scope_type": "Choose what this credential applies to."})
        objects = list(scope or []) if self.adding else ([scope] if scope is not None else [])
        if not objects:
            raise ValidationError({"scope": f"Choose the {scope_type.name} this credential applies to."})
        self.scope_objects = objects
        self.instance.scope_id = objects[0].pk
        self.instance.device_filter = {}
        return self.cleaned_data

    def _post_clean(self):
        super()._post_clean()
        check_credential_target(self, check_assignment, "credential")
        if self.by_filter and not self.errors:
            same = CredentialAssignment.objects.filter(credential_id=self.instance.credential_id,
                                                       scope_type__isnull=True,
                                                       device_filter=self.instance.device_filter)
            if same.exclude(pk=self.instance.pk).exists():
                self.add_error("filter_roles", "This credential is already assigned with this filter.")
            return
        if not self.adding or self.errors or not getattr(self, "scope_objects", None):
            return
        # Skip objects that already have this credential; the first new one becomes the form's own instance.
        taken = dict(CredentialAssignment.objects.filter(
            credential_id=self.instance.credential_id, scope_type_id=self.instance.scope_type_id,
        ).values_list("scope_id", "pk"))
        self.skipped = [taken[obj.pk] for obj in self.scope_objects if obj.pk in taken]
        self.scope_objects = [obj for obj in self.scope_objects if obj.pk not in taken]
        if not self.scope_objects:
            self.add_error("scope", "This credential is already assigned to everything chosen.")
            return
        self.instance.scope_id = self.scope_objects[0].pk

    def save(self, *args, **kwargs):
        """Saves the first object's assignment as the form's instance, then one more for each other object."""
        instance = super().save(*args, **kwargs)
        if not self.adding:
            return instance
        tags = list(instance.tags.all())
        # For the edit view: what was saved, and the picked objects' existing assignments that were skipped.
        instance._drift_batch = [instance]
        instance._drift_skipped = list(getattr(self, "skipped", []))
        for obj in self.scope_objects[1:]:
            extra = CredentialAssignment(credential=instance.credential, scope_type=instance.scope_type,
                                         scope_id=obj.pk, priority=instance.priority,
                                         custom_field_data=dict(instance.custom_field_data))
            extra.full_clean()
            extra.save()
            if tags:
                extra.tags.set(tags)
            instance._drift_batch.append(extra)
        # NetBox checks only the returned one against the user's permission constraints; this is still inside the edit
        # view's transaction, so raising saves none of them.
        user, pks = request_user(), [a.pk for a in instance._drift_batch]
        if user is not None and CredentialAssignment.objects.restrict(user, "add").filter(
                pk__in=pks).count() != len(pks):
            raise PermissionsViolation()
        return instance

    def _update_errors(self, errors):
        _move_errors(self, errors, {"scope_id": "scope", "device_filter": "filter_extra"})
        if not hasattr(errors, "error_dict") or errors.error_dict:
            super()._update_errors(errors)


SCOPE_FILTERS = ("sites", "regions", "roles", "platforms", "manufacturers", "tags", "statuses")
SCOPE_ERROR_FIELDS = {"fields": "compared_fields", "scope": "scope_sites", "scope_extra": "scope_extra"}


class CheckDefinitionForm(NetBoxModelForm):
    """
    Only what changes how a built-in check runs: on/off, severity, compared fields, extra ignored config lines and the
    devices/VMs it covers. Name, kind and wording come from the catalogue. A change that would close open deviations
    is shown first and needs a second Save (the hidden confirm_closures holds the count that was confirmed).
    """

    enabled = forms.BooleanField(
        required=False, label="Turned on",
        help_text="Turned off, the check doesn't run and its open deviations are closed.")
    compared_fields = forms.MultipleChoiceField(
        required=False, widget=CheckboxList, label="Compare these fields",
        help_text="Untick a field to stop comparing it, for example one NetBox doesn't track for you.")
    ignore_lines = LinesField(
        label="Also ignore lines matching", item_validator=regex, rows=4,
        help_text="One regular expression per line, e.g. ^snmp-server engineID. Matching running-config lines are "
                  "left out of the comparison, on top of the built-in list shown above.")
    confirm_closures = forms.IntegerField(required=False, widget=forms.HiddenInput)

    class Meta:
        model = CheckDefinition
        fields = ("enabled", "default_severity")
        widgets = {"default_severity": RadioList}
        help_texts = {"default_severity": "Given to this check's deviations. Open deviations change at the next run."}
        labels = {"default_severity": "Severity"}

    def __init__(self, *args, **kwargs):
        import copy

        super().__init__(*args, **kwargs)
        instance = self.instance
        self.before = copy.deepcopy(instance) if instance.pk else None
        self.closures = None
        for name in ("tags", "owner", "owner_group"):
            self.fields.pop(name, None)
        self.fields["default_severity"].choices = SeverityChoices
        rows = instance.field_rows()
        if rows:
            field = self.fields["compared_fields"]
            field.choices = [(row["field"], row["label"]) for row in rows]
            field.initial = [row["field"] for row in rows if row["enabled"]]
            field.widget.option_help = {row["field"]: f"{row['how']} {row['fix']}." for row in rows}
        else:
            del self.fields["compared_fields"]
        if instance.object_type == "config":
            self.fields["ignore_lines"].initial = (instance.parameters or {}).get("ignore_regex", [])
        else:
            del self.fields["ignore_lines"]
        sections = [FieldSet("enabled", "default_severity", name="Check")]
        if "compared_fields" in self.fields:
            sections.append(FieldSet("compared_fields", name="What is compared"))
        if "ignore_lines" in self.fields:
            sections.append(FieldSet("ignore_lines", name="Ignored config lines"))
        self.scope_filters = ()
        if instance.scopable:
            kind = instance.scope_kind
            self.scope_filters = tuple(f for f in SCOPE_FILTERS if not (kind == "vm" and f == "manufacturers"))
            names = DeviceFilterFields.build(self, "scope_", instance.scope_filter, include=self.scope_filters)
            what = {"device": "devices", "vm": "VMs", "device_or_vm": "devices and VMs"}[kind]
            if kind == "vm":
                from virtualization.choices import VirtualMachineStatusChoices

                self.fields["scope_statuses"].choices = VirtualMachineStatusChoices
            if "scope_manufacturers" in self.fields and kind == "device_or_vm":
                self.fields["scope_manufacturers"].help_text = "Devices only: VMs have no manufacturer."
            self.fields["scope_extra"].help_text = (
                f"Any other NetBox filter for {what}, written as it appears after '?' in the "
                f"{'VM' if kind == 'vm' else 'device'} list URL, e.g. name__ic=core.")
            self.fields["scope_sites"].help_text = f"Leave every box empty to check all {what}."
            sections.append(FieldSet(*names, name=f"Only check these {what}"))
        self.fieldsets = tuple(sections)

    def _post_clean(self):
        data = getattr(self, "cleaned_data", {})
        instance = self.instance
        if "compared_fields" in self.fields and "compared_fields" in data:
            chosen = set(data.get("compared_fields") or [])
            instance.fields = [{**spec, "enabled": spec.get("field") in chosen} for spec in instance.fields or []]
        if "ignore_lines" in self.fields and "ignore_lines" in data:
            instance.parameters = {**(instance.parameters or {}), "ignore_regex": data.get("ignore_lines") or []}
        if instance.scopable:
            instance.scope_filter = DeviceFilterFields.collect(data, "scope_", include=self.scope_filters)
        super()._post_clean()
        if self._errors:
            return
        from ..engine import check_admin

        try:
            check_admin.validate_change(instance)
        except ValidationError as exc:
            for key, messages in exc.message_dict.items():
                field = SCOPE_ERROR_FIELDS.get(key)
                self.add_error(field if field in self.fields else None, messages)
            return
        if self.before is None:
            return
        self.closures = check_admin.pending_closures(self.before, instance)
        if self.closures.total and data.get("confirm_closures") != self.closures.total:
            # Not an error the user has to fix: the page shows what will be closed and Save confirms it.
            self.add_error("confirm_closures", "Confirm closing the deviations listed above.")
            self.data = self.data.copy()
            self.data[self.add_prefix("confirm_closures")] = self.closures.total

    @property
    def needs_confirmation(self):
        return bool(self.closures and self.closures.total and "confirm_closures" in self.errors)

    def save(self, *args, **kwargs):
        from django.contrib import messages

        from ..engine import check_admin

        instance = super().save(*args, **kwargs)
        if self.closures and self.closures.total:
            request = current_request.get()
            closed = check_admin.close(self.closures, instance, getattr(request, "user", None))
            if request is not None and closed:
                messages.info(request, f"Closed {closed} open deviation{'s' if closed != 1 else ''} this check no "
                                       f"longer detects.")
        return instance


class ComplianceRuleForm(NetBoxModelForm):
    object_type = ContentTypeChoiceField(queryset=ObjectType.objects.public())
    rule = forms.ChoiceField(required=False, label="Library rule")
    filter = QueryStringField(
        label="Objects", help_text="Which objects the rule looks at, written as it appears after '?' in the NetBox "
                                   "list URL for that object type (filter the list in NetBox, then copy). For a "
                                   "filter-set rule, every matching object is a violation.")
    threshold = forms.IntegerField(required=False, min_value=1, max_value=100, initial=90,
                                   label="Utilisation threshold (%)")
    exclude_containers = forms.BooleanField(required=False, initial=True, label="Ignore container prefixes")
    name_pattern = forms.CharField(required=False, label="Names must match",
                                   widget=forms.TextInput(attrs={"class": "font-monospace"}),
                                   help_text="Regular expression, e.g. ^[a-z]{3}-(core|access)-[0-9]{2}$")
    required_custom_fields = forms.MultipleChoiceField(required=False, label="Custom fields that must be filled")

    PARAMETERS = {
        "prefix_utilisation": {"threshold": "threshold", "exclude_containers": "exclude_containers"},
        "name_regex": {"regex": "name_pattern"},
        "required_custom_fields": {"fields": "required_custom_fields"},
    }

    fieldsets = (
        FieldSet("name", "description", "object_type", "severity", "enabled", "tags", name="Rule"),
        FieldSet("condition_type", "rule", "filter", name="Condition"),
        FieldSet("threshold", "exclude_containers", "name_pattern", "required_custom_fields", name="Rule settings"),
        FieldSet("message_template", name="Message"),
    )

    class Meta:
        model = ComplianceRule
        fields = ("name", "description", "object_type", "condition_type", "rule", "filter", "severity",
                  "message_template", "enabled", "tags")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        from extras.models import CustomField

        from ..engine.compliance import RULE_LIBRARY

        instance = self.instance
        self.fields["rule"].choices = [("", "—")] + [(key, desc) for key, (_, _, desc) in RULE_LIBRARY.items()]
        show_when(self.fields["rule"], "condition_type=library")
        self.fields["required_custom_fields"].choices = [
            (cf.name, cf.label or cf.name) for cf in CustomField.objects.order_by("name")]
        params = instance.parameters or {}
        for rule, mapping in self.PARAMETERS.items():
            for key, field_name in mapping.items():
                show_when(self.fields[field_name], f"rule={rule}")
                if instance.rule == rule and key in params:
                    self.fields[field_name].initial = params[key]

    def clean(self):
        super().clean()
        data = self.cleaned_data
        if data.get("condition_type") != "library":
            data["rule"] = ""
        if data.get("rule") == "name_regex":
            try:
                regex(data.get("name_pattern") or "")
            except ValueError as exc:
                self.add_error("name_pattern", str(exc))
        return data

    def _post_clean(self):
        data = getattr(self, "cleaned_data", {})
        instance = self.instance
        rule = data.get("rule") if data.get("condition_type") == "library" else ""
        params = dict(instance.parameters or {}) if instance.rule == rule else {}
        for key, field_name in self.PARAMETERS.get(rule, {}).items():
            value = data.get(field_name)
            if value in (None, "") and not isinstance(value, bool):
                params.pop(key, None)
            else:
                params[key] = list(value) if isinstance(value, (list, tuple)) else value
        instance.parameters = params
        super()._post_clean()

    def _update_errors(self, errors):
        if hasattr(errors, "error_dict") and "parameters" in errors.error_dict:
            messages = errors.error_dict.pop("parameters")
            if "name_pattern" not in self.errors:
                errors.error_dict.setdefault("name_pattern", []).extend(messages)
            if not errors.error_dict:
                return
        super()._update_errors(errors)


class SuppressionForm(RedrawnForm, NetBoxModelForm):
    """
    Two parts: the suppression itself (why, until when), then what it silences. Every criterion that is filled in
    must match; the page previews what that covers as the fields change (suppression_edit.html, SuppressionPreview).
    """

    reason = forms.CharField(widget=forms.Textarea(attrs={"rows": 3}),
                             help_text="Why these differences are expected. Shown on every deviation it silences.")
    expires_at = forms.DateTimeField(
        required=False, widget=DateTimePicker(), label="Expires",
        help_text="Leave empty to suppress forever (not recommended): an expiry brings it back for review.")
    check_definition = DynamicModelChoiceField(queryset=CheckDefinition.objects.all(), required=False, label="Check",
                                               help_text="Only deviations from this check.")
    field = forms.ChoiceField(required=False, label="Compared field",
                              help_text="Only differences in this field, e.g. MTU or description.")
    compliance_rule = DynamicModelChoiceField(queryset=ComplianceRule.objects.all(), required=False,
                                              help_text="Only deviations from this compliance rule.")
    site = DynamicModelChoiceField(queryset=Site.objects.all(), required=False,
                                   help_text="Only deviations at this site.")
    tag = DynamicModelChoiceField(queryset=Tag.objects.all(), required=False, label="Object tag",
                                  help_text="Only deviations on NetBox objects that carry this tag.")
    netbox_object_type = ContentTypeChoiceField(queryset=ObjectType.objects.public(), required=False,
                                                label="Only this object", widget=HTMXSelect(),
                                                help_text="The type of a single NetBox object, then pick it below.")
    netbox_object = DynamicModelChoiceField(queryset=Site.objects.none(), required=False, disabled=True,
                                            label="Object")
    kind = advanced(forms.ChoiceField(choices=add_blank_choice(DeviationKindChoices), required=False,
                                      help_text="Undocumented, missing, mismatch and so on. Usually implied by the "
                                                "check."))
    object_type = advanced(forms.ChoiceField(
        choices=[("", "---------"), *ObservationTypeChoices.CHOICES], required=False, label="Observation type",
        help_text="What the collector saw, e.g. interface. Rarely needed: the check usually decides it."))
    key_regex = advanced(forms.CharField(
        required=False, max_length=300, label="Name or key matches",
        help_text="A regular expression searched in the deviation's object name and key, e.g. "
                  "<code>ethernet1/1/4[0-8]</code>."))

    fieldsets = (
        FieldSet("name", "reason", "expires_at", "enabled", "tags", name="Suppression"),
        FieldSet("check_definition", "field", "compliance_rule", "site", "tag", "netbox_object_type",
                 "netbox_object", "kind", "object_type", "key_regex",
                 name="What to silence: fill in only what you need"),
    )

    class Meta:
        model = Suppression
        fields = ("name", "enabled", "reason", "expires_at", "kind", "check_definition", "compliance_rule",
                  "object_type", "netbox_object_type", "site", "tag", "field", "key_regex", "tags")
        help_texts = {"name": "A short name for the list, e.g. “Lab switches: jumbo MTU”."}

    def __init__(self, *args, **kwargs):
        from django.utils import timezone

        super().__init__(*args, **kwargs)
        instance = self.instance
        fresh = not instance.pk and not self.is_bound and not self.initial.get("redrawn")
        if fresh and self.initial.get("expires_at") is None:
            self.initial["expires_at"] = (timezone.localtime() + timezone.timedelta(days=30)).replace(
                second=0, microsecond=0)
        object_picker(self, "netbox_object_type", "netbox_object", instance.netbox_object_type_id,
                      instance.netbox_object_id)
        self.fields["field"].choices = [("", "---------")] + _deviation_field_choices(instance.field)
        keep_cleared_values(self)

    def clean(self):
        super().clean()
        object_type, obj = self.cleaned_data.get("netbox_object_type"), self.cleaned_data.get("netbox_object")
        if object_type and obj is None:
            self.add_error("netbox_object", f"Choose the {object_type.name} to suppress.")
        self.instance.netbox_object_id = obj.pk if object_type and obj is not None else None
        return self.cleaned_data

    def _update_errors(self, errors):
        _move_errors(self, errors, {"netbox_object_id": "netbox_object"})
        if not hasattr(errors, "error_dict") or errors.error_dict:
            super()._update_errors(errors)


def _move_errors(form, errors, mapping):
    """Model validation names the stored column; show the message on the form field that sets it (once)."""
    if not hasattr(errors, "error_dict"):
        return
    for column, field in mapping.items():
        if column in errors.error_dict:
            messages = errors.error_dict.pop(column)
            if field not in form.errors:
                errors.error_dict.setdefault(field, []).extend(messages)


def _deviation_field_choices(saved=""):
    """Field names deviations can be raised on: every check's compared fields plus any already seen."""
    from ..models import Deviation

    labels = {}
    for specs in CheckDefinition.objects.values_list("fields", flat=True):
        for spec in specs or []:
            if spec.get("field"):
                labels.setdefault(spec["field"], spec.get("label") or spec["field"])
    for name in Deviation.objects.exclude(field="").exclude(field__startswith="rule:").order_by().values_list(
            "field", flat=True).distinct():
        if name not in labels:
            # The label the deviations show ('Forward lookup' for dns_forward) when the check doesn't list one.
            sample = Deviation.objects.filter(field=name).select_related("check_definition").first()
            labels[name] = sample.field_label if sample else name
    if saved:
        labels.setdefault(saved, saved)
    choices = [(name, label.replace("_", " ")[:1].upper() + label.replace("_", " ")[1:]) for name, label in
               labels.items()]
    return sorted(choices, key=lambda c: c[1].lower())


def _email_address(text):
    from django.core.validators import validate_email

    validate_email(text)
    return text.lower()


# Recipient pickers on the rule form: (form field, recipient type, AlertRecipient attribute).
RECIPIENT_FIELDS = (
    ("recipient_users", RecipientTypeChoices.USER, "user"),
    ("recipient_groups", RecipientTypeChoices.GROUP, "group"),
    ("recipient_contacts", RecipientTypeChoices.CONTACT, "contact"),
    ("recipient_contact_roles", RecipientTypeChoices.CONTACT_ROLE, "contact_role"),
)


class AlertRuleForm(NetBoxModelForm):
    """Sections: the rule, which deviations it matches, how alerts are delivered, and who receives them."""

    tags = DynamicModelMultipleChoiceField(
        queryset=Tag.objects.all(), required=False,
        help_text="For organising rules only. To match deviations by tag, use <em>Device and VM tags</em>.")
    kinds = forms.MultipleChoiceField(
        choices=DeviationKindChoices, required=False, widget=CheckboxList, label="Deviation kinds",
        help_text="Leave all unticked to include every kind.")
    checks = DynamicModelMultipleChoiceField(
        queryset=CheckDefinition.objects.all(), required=False,
        help_text="Leave a filter empty to match everything. A deviation must match every filter that is set; "
                  "sites and regions are combined.")
    data_sources = DynamicModelMultipleChoiceField(queryset=DataSource.objects.all(), required=False)
    sites = DynamicModelMultipleChoiceField(queryset=Site.objects.all(), required=False)
    regions = DynamicModelMultipleChoiceField(queryset=Region.objects.all(), required=False,
                                              help_text="Includes every site within the selected regions.")
    tenants = DynamicModelMultipleChoiceField(queryset=Tenant.objects.all(), required=False)
    roles = DynamicModelMultipleChoiceField(queryset=DeviceRole.objects.all(), required=False, label="Device roles")
    match_tags = DynamicModelMultipleChoiceField(
        queryset=Tag.objects.all(), required=False, label="Device and VM tags",
        help_text="Matches deviations on devices or virtual machines carrying any of these tags.")
    mode = forms.ChoiceField(choices=AlertModeChoices, widget=RadioList, label="Delivery mode")
    triggers = forms.MultipleChoiceField(
        choices=AlertTriggerChoices, required=False, widget=CheckboxList,
        help_text="Events that send an alert. Acknowledged and suppressed deviations are skipped, except when "
                  "resolved. Flapping deviations are not sent immediately; use a Digest rule to include them.")
    escalation_hours = forms.IntegerField(
        min_value=1, required=False, label="Escalate after (hours)",
        help_text="Sends one further alert when a deviation is still open this many hours after it was first "
                  "detected.")
    timezone = forms.ChoiceField(choices=lambda: [(z, z.replace("_", " ")) for z in
                                                  sorted(zoneinfo.available_timezones())],
                                 label="Time zone", help_text="Used for the digest schedule and quiet hours.")
    recipient_users = DynamicModelMultipleChoiceField(
        queryset=User.objects.all(), required=False, label="Users",
        help_text="Sent to the email address on each user's NetBox account.")
    recipient_groups = DynamicModelMultipleChoiceField(
        queryset=Group.objects.all(), required=False, label="User groups",
        help_text="All active members of each group, at the email address on their NetBox account.")
    recipient_contacts = DynamicModelMultipleChoiceField(
        queryset=Contact.objects.all(), required=False, label="Contacts",
        help_text="Sent every matching deviation, whatever object it is on.")
    recipient_contact_roles = DynamicModelMultipleChoiceField(
        queryset=ContactRole.objects.all(), required=False, label="Contact roles",
        help_text="Contacts assigned one of these roles on the affected object, or on its device, virtual machine, "
                  "site, region or tenant. Each contact receives only the deviations relevant to them.")
    recipient_emails = LinesField(label="Additional email addresses", item_validator=_email_address, rows=2,
                                  help_text="One address per line.")

    fieldsets = (
        FieldSet("name", "description", "enabled", "tags", name="Alert rule"),
        FieldSet("min_severity", "kinds", name="Matching criteria"),
        FieldSet("checks", "data_sources", "sites", "regions", "tenants", "roles", "match_tags",
                 name="Additional filters"),
        FieldSet("mode", "triggers", "escalation_hours", "throttle_minutes", "quiet_hours_start", "quiet_hours_end",
                 "schedule", "schedule_time", "schedule_weekday", "schedule_cron", "timezone", "skip_if_empty",
                 "item_cap", name="Delivery"),
        FieldSet("recipient_users", "recipient_groups", "recipient_contacts", "recipient_contact_roles",
                 "recipient_emails", name="Recipients"),
    )

    class Meta:
        model = AlertRule
        # Template overrides (subject/text/html_template) are left off on purpose: they are set through the API or
        # CSV import, and a ModelForm without them keeps the stored values.
        fields = ("name", "description", "enabled", "min_severity", "kinds", "checks", "data_sources", "sites",
                  "regions", "tenants", "roles", "match_tags", "triggers", "escalation_hours", "mode",
                  "throttle_minutes", "item_cap", "quiet_hours_start", "quiet_hours_end", "schedule", "schedule_time",
                  "schedule_weekday", "schedule_cron", "timezone", "skip_if_empty", "tags")
        labels = {
            "throttle_minutes": "Batching window (minutes)",
            "item_cap": "Maximum deviations listed",
            "quiet_hours_start": "Quiet hours start",
            "quiet_hours_end": "Quiet hours end",
            "schedule": "Frequency",
            "schedule_time": "Send time",
            "schedule_weekday": "Day of week",
            "schedule_cron": "Cron expression",
            "skip_if_empty": "Skip empty digests",
        }
        help_texts = {
            "enabled": "Disabled rules send no alerts.",
            "min_severity": "Includes this severity and all higher severities.",
            "throttle_minutes": "Each change is held for this many minutes before it is sent. Changes that are due "
                                "at the same time go in one email.",
            "item_cap": "Most deviations listed in each email (in a digest, in each section). Above this the email "
                        "shows counts and links to the full list.",
            "quiet_hours_start": "During quiet hours only Critical deviations are sent; the rest are held until quiet "
                                 "hours end. The window can span midnight. Leave both blank for none.",
            "schedule_time": "In the time zone below.",
            "schedule_cron": "Five fields: minute, hour, day of month, month, day of week. For example, "
                             "<code>30 7 * * 1-5</code> runs at 07:30 on weekdays.",
            "skip_if_empty": "Don't send a digest when nothing is new or resolved since the previous one. Skipped "
                             "digests are recorded in the notification log.",
        }
        widgets = {
            "quiet_hours_start": forms.TimeInput(attrs={"type": "time"}),
            "quiet_hours_end": forms.TimeInput(attrs={"type": "time"}),
            "schedule_time": forms.TimeInput(attrs={"type": "time"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["mode"].widget.option_help = {
            AlertModeChoices.IMMEDIATE: "Sends an email after the batching window when a matching deviation is "
                                        "detected or changes.",
            AlertModeChoices.DIGEST: "Sends a scheduled summary of new, open and resolved deviations.",
        }
        self.fields["kinds"].widget.option_help = {
            "undocumented": "Found on the network but not recorded in NetBox.",
            "missing": "Recorded in NetBox but not found on the network.",
            "mismatch": "A value in NetBox differs from the network.",
            "relationship": "An assignment or connection differs, such as VLANs, LAG membership, IP addresses or "
                            "cables.",
            "compliance": "A compliance rule is not met.",
            "config": "The device configuration differs from its rendered template.",
        }
        # item_cap applies to both modes (digests cut each section to it), so it is always shown.
        for name in ("triggers", "escalation_hours", "throttle_minutes", "quiet_hours_start", "quiet_hours_end"):
            show_when(self.fields[name], "mode=immediate")
        show_when(self.fields["escalation_hours"], "triggers=escalation")
        for name in ("schedule", "schedule_time", "schedule_weekday", "schedule_cron", "skip_if_empty"):
            show_when(self.fields[name], "mode=digest")
        show_when(self.fields["schedule_time"], "schedule=daily|weekdays|weekly")
        show_when(self.fields["schedule_weekday"], "schedule=weekly")
        show_when(self.fields["schedule_cron"], "schedule=cron")
        # Pre-fill the recipient pickers from the rule's AlertRecipient rows.
        if self.instance.pk:
            rows = list(self.instance.recipients.all())
            for field, kind, attr in RECIPIENT_FIELDS:
                self.initial.setdefault(field, [getattr(r, f"{attr}_id") for r in rows if r.type == kind])
            self.initial.setdefault("recipient_emails", [r.email for r in rows
                                                         if r.type == RecipientTypeChoices.EMAIL])

    def clean(self):
        super().clean()
        from ..alerts.recipients import valid_email

        data = self.cleaned_data
        # Hidden unless the escalation trigger is ticked: an emptied box keeps the stored value.
        if data.get("escalation_hours") in (None, ""):
            data["escalation_hours"] = self.instance.escalation_hours or 24
        if data.get("mode") == AlertModeChoices.IMMEDIATE and not data.get("triggers") and "triggers" in data:
            self.add_error("triggers", "Select at least one trigger.")
        inactive = [u for u in data.get("recipient_users") or [] if not u.is_active]
        if inactive:
            self.add_error("recipient_users", f"Inactive NetBox user{'s' if len(inactive) > 1 else ''}: "
                                              f"{', '.join(str(u) for u in inactive)}.")
        for field, noun in (("recipient_users", "NetBox user"), ("recipient_contacts", "Contact")):
            missing = [str(o) for o in data.get(field) or [] if o not in inactive and not valid_email(o.email)]
            if missing:
                self.add_error(field, f"{noun}{'s' if len(missing) > 1 else ''} with no email address: "
                                      f"{', '.join(missing)}.")
        recipient_fields = [f for f, _, _ in RECIPIENT_FIELDS] + ["recipient_emails"]
        if data.get("enabled") and all(f in data for f in recipient_fields) and \
                not any(data.get(f) for f in recipient_fields):
            self.add_error("recipient_users", "Add at least one recipient, or untick Enabled.")
        return data

    def _wanted_recipients(self):
        data = self.cleaned_data
        wanted = {}
        for field, kind, attr in RECIPIENT_FIELDS:
            for obj in data.get(field) or []:
                wanted[(kind, obj.pk)] = {attr: obj}
        for address in data.get("recipient_emails") or []:
            wanted[(RecipientTypeChoices.EMAIL, address)] = {"email": address}
        return wanted

    @staticmethod
    def _recipient_key(row):
        if row.type == RecipientTypeChoices.EMAIL:
            return row.type, (row.email or "").strip().lower()
        attr = dict((kind, attr) for _, kind, attr in RECIPIENT_FIELDS)[row.type]
        return row.type, getattr(row, f"{attr}_id")

    def save(self, commit=True):
        # A changed schedule is recomputed by the scheduler.
        self.instance.next_digest_at = None
        if not commit:  # recipients need a saved rule; the caller saves it and the rows are not synced
            return super().save(commit=False)
        with transaction.atomic():
            rule = super().save()
            # Sync recipients: unchanged rows are kept (with their change history), others added or removed.
            wanted = self._wanted_recipients()
            for row in list(rule.recipients.all()):
                key = self._recipient_key(row)
                if key in wanted:
                    wanted.pop(key)
                else:
                    row.delete()
            for (kind, _), values in wanted.items():
                row = AlertRecipient(rule=rule, type=kind, **values)
                row.full_clean()
                row.save()
        return rule


class AlertRecipientForm(NetBoxModelForm):
    rule = DynamicModelChoiceField(queryset=AlertRule.objects.all())
    user = DynamicModelChoiceField(queryset=User.objects.all(), required=False)
    group = DynamicModelChoiceField(queryset=Group.objects.all(), required=False)
    contact = DynamicModelChoiceField(queryset=Contact.objects.all(), required=False)
    contact_role = DynamicModelChoiceField(queryset=ContactRole.objects.all(), required=False)

    fieldsets = (FieldSet("rule", "type", "user", "group", "contact", "contact_role", "email", "tags"),)

    class Meta:
        model = AlertRecipient
        fields = ("rule", "type", "user", "group", "contact", "contact_role", "email", "tags")


class EmailSettingsForm(NetBoxModelForm):
    password_credential = DynamicModelChoiceField(
        queryset=Credential.objects.all(), required=False,
        query_params={"type": list(CredentialTypeChoices.FOR_EMAIL)},
        help_text="An HTTP basic or API token credential that holds the SMTP password (local or vault).")

    fieldsets = (
        FieldSet("mode", name="Delivery"),
        FieldSet("host", "port", "security", "username", "password_credential", "timeout", name="Custom SMTP"),
        FieldSet("from_address", "from_name", name="Sender"),
    )

    class Meta:
        model = EmailSettings
        fields = ("mode", "host", "port", "security", "username", "password_credential", "from_address",
                  "from_name", "timeout")

    def _post_clean(self):
        super()._post_clean()
        check_credential_target(self, check_email_settings, "password_credential")


__all__ = (
    "AlertRecipientForm", "AlertRuleForm", "CheckDefinitionForm", "ComplianceRuleForm", "CredentialAssignmentForm",
    "CredentialForm", "DataSourceForm", "DnsDomainRuleForm", "EmailSettingsForm", "RelationRuleForm",
    "SiteMappingForm", "VNetMappingForm",
    "SuppressionForm",
)
