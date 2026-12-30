"""Standard NetBox views for plugin models, registered with register_model_view."""
import logging
from urllib.parse import urlencode

from django.contrib import messages
from django.shortcuts import render
from django.urls import reverse

from netbox.object_actions import AddObject, BulkDelete, BulkEdit, BulkExport, BulkImport, DeleteObject
from netbox.views import generic
from utilities.forms import restrict_form_fields
from utilities.querydict import normalize_querydict
from utilities.views import register_model_view

from .. import filtersets, forms, models, tables

logger = logging.getLogger(__name__)


def limited(queryset, count):
    """Tables reorder their data, so pass the first N rows as an unsliced queryset."""
    return queryset.filter(pk__in=list(queryset.values_list("pk", flat=True)[:count]))


class CredentialAssignmentEditView(generic.ObjectEditView):
    """
    Adding one credential to several objects saves several assignments: go to the list of those, not to the first
    one's page, and say how many were made. An explicit return_url (e.g. from a device page) still wins.
    """

    def get_return_url(self, request, obj=None):
        saved = getattr(obj, "_drift_batch", None) or []
        skipped = getattr(obj, "_drift_skipped", None) or []
        if len(saved) + len(skipped) < 2 or request.GET.get("return_url") or request.POST.get("return_url"):
            return super().get_return_url(request, obj)
        # Replace NetBox's "Created credential assignment <first one>" with what actually happened.
        queued = getattr(getattr(request, "_messages", None), "_queued_messages", None)
        if queued:
            queued.pop()
        meta = obj.scope_type.model_class()._meta
        kind = meta.verbose_name if len(saved) == 1 else meta.verbose_name_plural
        message = f"Assigned {obj.credential} to {len(saved)} {kind}."
        if skipped:
            message += f" {len(skipped)} already had it."
        messages.success(request, message)
        ids = sorted([a.pk for a in saved] + skipped)
        return f"{reverse('plugins:netbox_drift:credentialassignment_list')}?" + urlencode([("id", pk) for pk in ids])


class DataSourceEditView(generic.ObjectEditView):
    """
    The form's "Load lists" button posts the form as it is and gets it redrawn with the lists read from vCenter,
    Meraki or Azure; nothing is saved. A POST because it sends the chosen credential to the address in the form:
    a link must
    not be able to (DataSourceForm._may_look_up).
    """

    def post(self, request, *args, **kwargs):
        if "_load_lists" not in request.POST:
            return super().post(request, *args, **kwargs)
        obj = self.alter_object(self.get_object(**kwargs), request, args, kwargs)
        initial = {**normalize_querydict(request.POST), "redrawn": "1"}
        form = self.form(instance=obj, initial=initial)
        restrict_form_fields(form, request.user)
        return render(request, self.htmx_template_name, {"model": self.queryset.model, "object": obj, "form": form})


def register_crud(model, table, filterset, filterset_form, form=None, import_form=None, bulk_edit_form=None,
                  detail_context=None, list_actions=None, queryset=None, detail_template=None,
                  edit_view=generic.ObjectEditView, bulk_delete=True, list_template=None, list_annotations=None):
    """
    Create and register list/detail/edit/delete/bulk views for a model. `list_annotations`: values the list's table
    shows, worked out with the list instead of with a query for each row.
    """
    name = model.__name__
    qs = queryset if queryset is not None else model.objects.all()
    created = {}

    actions = list_actions
    if actions is None:
        actions = [BulkExport]
        if form is not None:
            actions.insert(0, AddObject)
        if import_form is not None:
            actions.insert(1, BulkImport)
        if bulk_edit_form is not None:
            actions.append(BulkEdit)
        actions.append(BulkDelete)

    list_attrs = {"queryset": qs.annotate(**list_annotations) if list_annotations else qs, "table": table, "filterset": filterset, "filterset_form": filterset_form,
                  "actions": tuple(actions)}
    if list_template:
        list_attrs["template_name"] = list_template
    created["list"] = register_model_view(model, "list", path="", detail=False)(type(
        f"{name}ListView", (generic.ObjectListView,), list_attrs))

    attrs = {"queryset": qs}
    if form is None:
        attrs["actions"] = (DeleteObject,)  # NetBox's default Clone/Edit buttons would link to "None"
    if detail_template:
        attrs["template_name"] = detail_template
    if detail_context:
        attrs["get_extra_context"] = lambda self, request, instance: detail_context(request, instance)
    created["detail"] = register_model_view(model)(type(f"{name}View", (generic.ObjectView,), attrs))

    if form is not None:
        edit = type(f"{name}EditView", (edit_view,),
                    {"queryset": qs, "form": form, "template_name": "netbox_drift/generic/object_edit.html"})
        register_model_view(model, "add", detail=False)(edit)
        register_model_view(model, "edit")(edit)
        created["edit"] = edit
    created["delete"] = register_model_view(model, "delete")(type(
        f"{name}DeleteView", (generic.ObjectDeleteView,), {"queryset": qs}))
    if import_form is not None:
        created["import"] = register_model_view(model, "bulk_import", path="import", detail=False)(type(
            f"{name}BulkImportView", (generic.BulkImportView,), {"queryset": qs, "model_form": import_form}))
    if bulk_edit_form is not None:
        created["bulk_edit"] = register_model_view(model, "bulk_edit", path="edit", detail=False)(type(
            f"{name}BulkEditView", (generic.BulkEditView,),
            {"queryset": qs, "filterset": filterset, "table": table, "form": bulk_edit_form}))
    if bulk_delete:
        created["bulk_delete"] = register_model_view(model, "bulk_delete", path="delete", detail=False)(type(
            f"{name}BulkDeleteView", (generic.BulkDeleteView,),
            {"queryset": qs, "filterset": filterset, "table": table}))
    return created


def vcenter_settings(instance):
    """
    A vCenter source's parameters for its page, grouped like the form: [(heading, [(label, value)])]. A value is
    {"text": ...} or a filter {"names": picked names, "patterns": hand-written patterns, "empty": shown if neither}.
    """
    from virtualization.choices import VirtualMachineStatusChoices

    from ..collectors.vcenter import cluster_type_name
    from ..forms.fields import split_patterns
    from ..forms.models import DataSourceForm

    params = dict(instance.parameters or {})

    def text(value):
        return {"text": value}

    def yes(key, default, on="Yes", off="No"):
        return text(on if params.get(key, default) else off)

    def pick(key, subtree=False, empty="All"):
        names, patterns = split_patterns(params.get(key), subtree)
        return {"names": names, "patterns": patterns, "empty": empty}

    networks = [str(n).strip() for n in params.get("permitted_subnets") or []]
    statuses = dict(VirtualMachineStatusChoices)
    known = set(DataSourceForm.PARAMETER_FIELDS["vcenter"]) | set(DataSourceForm.LEGACY_PARAMETERS["vcenter"])
    other = {k: v for k, v in params.items() if k not in known}
    groups = [
        ("Connection", [
            ("Address", text(f"{params.get('host') or '—'}:{params.get('port', 443)}")),
            ("TLS certificate", yes("verify_ssl", True, "Verified", "Not verified (still encrypted)")),
        ]),
        ("What to collect", [
            ("ESXi host network adapters", yes("host_nics", True)),
            ("Guest IP addresses", yes("collect_ips", True)),
            ("VM templates", yes("include_templates", False)),
            ("SRM placeholder VMs", yes("skip_srm_placeholders", True, "Skipped", "Collected")),
        ]),
        ("Filters", [
            ("Clusters to collect", pick("cluster_include")),
            ("Clusters to skip", pick("cluster_exclude", empty="None")),
            ("VM folders to collect", pick("folder_include", True)),
            ("VM folders to skip", pick("folder_exclude", True, "None")),
            ("Resource pools to collect", pick("pool_include", True)),
            ("Resource pools to skip", pick("pool_exclude", True, "None")),
            ("VM names to collect", {"names": [], "patterns": params.get("vm_include") or [], "empty": "All"}),
            ("VM names to skip", {"names": [], "patterns": params.get("vm_exclude") or [], "empty": "None"}),
            ("Adapters / port groups to skip", pick("vm_interface_exclude", empty="None")),
            ("Guest IP networks to collect", {"names": [n for n in networks if not n.startswith("!")],
                                              "patterns": [], "empty": "All"}),
            ("Guest IP networks to skip", {"names": [n[1:].strip() for n in networks if n.startswith("!")],
                                           "patterns": [], "empty": "None"}),
        ]),
        ("Comparing with NetBox", [
            ("Memory and disk sizes", text("Exact MiB" if params.get("size_units") == "exact"
                                           else "As vSphere shows them (8 GB = 8000 MB)")),
            ("DNS name from the guest", yes("dns_from_guest", True)),
        ]),
        ("Proposed changes", [
            ("Statuses Drift leaves alone", text(", ".join(str(statuses.get(s, s)) for s in
                                                           params.get("status_preserve") or []) or "None")),
            ("Powered-off VMs not in NetBox", yes("skip_powered_off", False, "Not reported", "Proposed for adding")),
            ("Type for new clusters", text(cluster_type_name(params))),
        ]),
    ]
    if other:
        groups.append(("Other parameters", [(key, text(str(value))) for key, value in sorted(other.items())]))
    return groups


def azure_settings(instance):
    """An Azure source's parameters for its page, in the same shape as vcenter_settings()."""
    from virtualization.choices import VirtualMachineStatusChoices

    from ..collectors.azure import AzureCollector
    from ..forms.fields import split_patterns
    from ..forms.models import DataSourceForm

    params = dict(instance.parameters or {})
    collector = AzureCollector(instance)

    def yes(key, default, on="Yes", off="No"):
        return {"text": on if params.get(key, default) else off}

    def patterns(key, empty):
        return {"patterns": params.get(key) or [], "empty": empty}

    def pick(key, empty):
        names, written = split_patterns(params.get(key))
        return {"names": names, "patterns": written, "empty": empty}

    # Subscriptions are stored by ID: their names are in the last run's scope.
    names = collector.last_scope().get("subscriptions")
    names = names if isinstance(names, dict) else {}
    statuses = dict(VirtualMachineStatusChoices)
    vms, vnets = collector.collect_vms, collector.collect_vnets
    groups = [
        ("Connection", [
            ("Signs in as", {"text": str(instance.credential) if instance.credential_id
                             else "NetBox's own Azure identity"}),
            ("Directory (tenant) ID", {"text": params.get("tenant_id") or "—"}),
            ("Subscriptions", {"names": [names.get(s, s) for s in params.get("subscriptions") or []],
                               "empty": "All the account can see"}),
        ]),
        ("What to collect", [
            ("Virtual machines", {"text": "Yes" if vms else "No"}),
            *([("Public IP addresses", yes("collect_public_ips", True)),
               ("VMs in scale sets", yes("include_scale_sets", False))] if vms else []),
            ("Virtual networks", {"text": "Yes" if vnets else "No"}),
        ]),
        ("Filters", [
            ("Regions to collect", pick("region_include", "All")),
            ("Regions to skip", pick("region_exclude", "None")),
            ("Resource groups to collect", pick("resource_group_include", "All")),
            ("Resource groups to skip", pick("resource_group_exclude", "None")),
            *([("VM names to collect", patterns("vm_include", "All")),
               ("VM names to skip", patterns("vm_exclude", "None"))] if vms else []),
        ]),
    ]
    if vms:
        groups += [
            ("Comparing with NetBox", [
                ("Memory and disk sizes", {"text": "Exact MiB" if params.get("size_units") == "exact"
                                           else "As Azure shows them (8 GiB = 8000 MB)"}),
            ]),
            ("Proposed changes", [
                ("Statuses Drift leaves alone", {"text": ", ".join(
                    str(statuses.get(s, s)) for s in params.get("status_preserve") or []) or "None"}),
                ("Stopped VMs not in NetBox", yes("skip_powered_off", False, "Not reported", "Proposed for adding")),
                ("Type for new clusters", {"text": collector.cluster_type_name()}),
            ]),
        ]
    known = set(DataSourceForm.PARAMETER_FIELDS["azure"])
    other = {k: v for k, v in params.items() if k not in known}
    if other:
        groups.append(("Other parameters", [(key, {"text": str(value)}) for key, value in sorted(other.items())]))
    return groups


def idrac_settings(instance):
    """A Dell iDRAC source's parameters for its page, in the same shape as vcenter_settings()."""
    from ..collectors.idrac.collector import DEFAULTS
    from ..forms.models import DataSourceForm

    params = {**DEFAULTS, **dict(instance.parameters or {})}
    styles = dict(DataSourceForm.base_fields["idrac_name_style"].choices)
    known = set(DataSourceForm.PARAMETER_FIELDS["idrac"])
    other = {k: v for k, v in (instance.parameters or {}).items() if k not in known}
    groups = [
        ("Connection", [
            ("Address", {"text": "Each device's out-of-band IP, else the IP on its iDRAC interface"}),
            ("Credentials", {"text": "Redfish (HTTP basic) first, then SNMP, from the credential assignments"}),
            ("TLS certificate", {"text": "Verified" if params["verify_ssl"] else "Not verified (still encrypted)"}),
        ]),
        ("What to collect", [
            ("Hardware inventory", {"text": "Yes" if params["collect_inventory"] else "No"}),
            ("LLDP neighbours", {"text": "Yes (Redfish only)" if params["collect_neighbors"] else "No"}),
        ]),
        ("Interfaces named by ESXi", [
            ("vmnicN interfaces", {"text": "Renamed to the iDRAC's names" if params["esxi_names"] == "rename"
                                   else "Keep the vCenter names"}),
        ] + ([("Name style", {"text": styles.get(params["name_style"], params["name_style"])})]
             if params["esxi_names"] == "rename" else [])),
    ]
    if other:
        groups.append(("Other parameters", [(key, {"text": str(value)}) for key, value in sorted(other.items())]))
    return groups


def _filter_text(instance, params):
    """The source's stored sites, regions, tags and prefixes, plus any device filter `params`, in words."""
    from ..engine.check_admin import describe_device_filter

    parts = [describe_device_filter(params)] if params else []
    for label, objects in (("Site", instance.scope_sites.all()), ("Region", instance.scope_regions.all()),
                           ("Device tag", instance.scope_tags.all())):
        if objects:
            parts.append(f"{label}: {', '.join(str(o) for o in objects)}")
    if instance.scope_prefixes:
        parts.append(f"Prefix: {', '.join(str(p) for p in instance.scope_prefixes)}")
    return " · ".join(p for p in parts if p)


def _missing_preview(instance):
    from ..engine.coverage import preview

    try:
        return preview(instance)["text"]
    except Exception:  # never let the preview break the page
        logger.exception("Couldn't work out the missing-object preview for %s", instance)
        return ""


def _addresses_summary(instance):
    """IP addresses sources: what they cover (engine/prefix_scope.summary), or an error to show."""
    from ..choices import DataSourceTypeChoices
    from ..engine import prefix_scope

    if instance.type not in DataSourceTypeChoices.PREFIX_TARGETED:
        return None
    try:
        return prefix_scope.summary(instance)
    except Exception as exc:  # never let the summary break the page
        logger.exception("Couldn't describe the addresses %s checks", instance)
        return {"error": f"Couldn't work this out: {exc}"}


def addresses_settings(instance):
    """An IP addresses source's parameters for its page, in the same shape as vcenter_settings()."""
    from ..collectors.addresses import (
        DEFAULT_LOOKUP_CONCURRENCY, DEFAULT_PORTS, DEFAULT_PROBE_TIMEOUT, DEFAULT_STATUSES,
        DEFAULT_SWEEP_CONCURRENCY,
    )
    from ..engine.prefix_scope import DEFAULT_MAX_PREFIX_LENGTH
    from ..forms.models import DataSourceForm

    params = dict(instance.parameters or {})
    check_dns = params.get("check_dns", True) is not False
    sweep = bool(params.get("sweep"))
    yes_no = {True: "Yes", False: "No"}

    def names(values, empty):
        values = [str(v) for v in values or []]
        return {"names": values} if values else {"empty": empty}

    rules = instance.dns_domain_rules.count()
    dns = [
        ("Servers", names(params.get("servers"), "The NetBox worker's own resolver")),
        ("Zones to transfer", names(params.get("zones"), "None")
         if params.get("use_axfr", True) else {"text": "Zone transfers off"}),
        ("Domain for short names", {"text": (params.get("default_domain") or "None, names are proposed as in DNS")
                                    + (f" ({rules} DNS domain rule{'' if rules == 1 else 's'} first)" if rules else "")}),
    ]
    if params.get("domain_skip"):
        dns.append(("Not for names matching", {"patterns": [params["domain_skip"]]}))
    if check_dns:
        dns.append(("IP statuses checked", names(params.get("ip_statuses") or DEFAULT_STATUSES, "")))
    dns.append(("Lookups", {"text": f"{params.get('lookup_concurrency') or DEFAULT_LOOKUP_CONCURRENCY} at once, "
                                    f"{params.get('lookup_timeout') or 5} s timeout"}))
    groups = [
        ("What to check", [
            ("DNS records", {"text": yes_no[check_dns]}),
            ("Hosts online but not in NetBox", {"text": yes_no[sweep]}),
        ]),
        ("DNS", dns),
    ]
    if sweep:
        ports = params["tcp_ports"] if "tcp_ports" in params else DEFAULT_PORTS
        cap = int(params.get("max_prefix_length") or DEFAULT_MAX_PREFIX_LENGTH)
        groups.append(("Network sweep", [
            ("Ping", {"text": yes_no[params.get("icmp", True) is not False]}),
            ("TCP ports", names(ports, "None (ping only)")),
            ("Largest block", {"text": f"/{cap} ({2 ** (32 - cap):,} addresses)"}),
            ("Probing", {"text": f"{params.get('sweep_concurrency') or DEFAULT_SWEEP_CONCURRENCY} at once, "
                                 f"{params.get('probe_timeout') or DEFAULT_PROBE_TIMEOUT} s timeout"}),
            ("Sweeps before 'not responding'", {"text": str(params.get("missed_scans") or "Drift settings' default")}),
        ]))
    known = set(DataSourceForm.PARAMETER_FIELDS["addresses"]) | {
        "scope_by", "prefixes", "ranges", "ranges_within", "exclude_prefixes", "exclude_ranges", "exclude_range_roles"}
    other = {k: v for k, v in params.items() if k not in known}
    if other:
        groups.append(("Other parameters", [(key, {"text": str(value)}) for key, value in sorted(other.items())]))
    return groups


def _visible(request, queryset):
    """Related records on a page: only those the user may view, whatever let them open the page."""
    return queryset.restrict(request.user, "view")


def _datasource_context(request, instance):
    snapshots = tables.SnapshotTable(limited(_visible(request, instance.snapshots).order_by("-started"), 25))
    unmapped = _visible(request, instance.site_mappings).filter(site__isnull=True).count()
    open_count = _visible(request, instance.deviations).filter(
        status__in=("open", "acknowledged", "stale")).count()
    targets = dict(instance.targets_filter or {})
    target_devices = None
    if "id" in targets:  # "Specific devices" on the form
        from dcim.models import Device

        target_devices = _visible(request, Device.objects).filter(pk__in=targets.pop("id") or [])
    return {"snapshots_table": snapshots, "unmapped": unmapped,
            "open_count": open_count, "target_devices": target_devices,
            "target_filters": _filter_text(instance, targets), "coverage_text": _filter_text(instance, {}),
            "missing_preview": _missing_preview(instance),
            "addresses_summary": _addresses_summary(instance),
            "new_token": request.session.pop(f"drift_token_{instance.pk}", None),
            "type_settings": vcenter_settings(instance) if instance.type == "vcenter" else
            idrac_settings(instance) if instance.type == "idrac" else
            azure_settings(instance) if instance.type == "azure" else
            addresses_settings(instance) if instance.type == "addresses" else None,
            "type_settings_rules": instance.type in ("vcenter", "azure"),
            "type_settings_title": {"vcenter": "vCenter settings", "azure": "Azure settings", "idrac": "iDRAC settings",
                                    "addresses": "IP address settings"}.get(instance.type)}


def _credential_context(request, instance):
    from ..secrets import crypto

    return {"assignments_table": tables.CredentialAssignmentTable(_visible(request, instance.assignments)),
            "data_sources": _visible(request, instance.data_sources), "kek_configured": crypto.is_configured()}


def _snapshot_context(request, instance):
    from ..filtersets import ObservationFilterSet

    qs = _visible(request, instance.observations)
    obs_filter = ObservationFilterSet(request.GET, qs)
    table = tables.ObservationTable(obs_filter.qs.order_by("obs_type", "pk"))
    table.configure(request)
    others = _visible(request, models.Snapshot.objects).filter(
        data_source=instance.data_source, status="completed").exclude(pk=instance.pk).order_by("-started")[:20]
    context = {"scope_rows": _labelled(instance.scope), "count_rows": _labelled(instance.counts),
               "observations_table": table, "type_counts": _type_counts(qs), "other_snapshots": others}
    if request.user.has_perm("netbox_drift.view_sshsession"):
        sessions = models.SSHSession.objects.restrict(request.user, "view").filter(in_snapshot=instance)
        count = sessions.count()
        if count:
            context["ssh_sessions_table"] = tables.SSHSessionTable(
                limited(sessions.select_related("device", "credential", "data_source"), 50), exclude=("snapshot",))
            context["ssh_session_count"] = count
    return context


def _labelled(values):
    """(label, text) for each entry of a stored JSON object, to show it without JSON."""
    def text(value):
        if isinstance(value, bool):
            return "yes" if value else "no"
        if isinstance(value, dict):
            return ", ".join(f"{k}: {text(v)}" for k, v in value.items()) or "none"
        if isinstance(value, (list, tuple)):
            return ", ".join(text(v) for v in value) or "none"
        return "none" if value in (None, "") else str(value)

    return [(key.replace("_", " ").capitalize(), text(value)) for key, value in (values or {}).items()]


def _type_counts(observations):
    from django.db.models import Count, Q

    return list(observations.values("obs_type").annotate(
        total=Count("pk"), matched=Count("pk", filter=Q(matched_id__isnull=False))).order_by("obs_type"))


def _observation_context(request, instance):
    import json

    matched = instance.matched_object
    if matched is not None and hasattr(type(matched).objects, "restrict"):
        matched = _visible(request, type(matched).objects).filter(pk=matched.pk).first()
    parent = _visible(request, models.Observation.objects).filter(pk=instance.parent_id).first()
    return {"matched": matched, "parent": parent, "pretty_data": json.dumps(instance.data, indent=2, sort_keys=True, default=str)[:200_000],
            "pretty_key": json.dumps(instance.natural_key, indent=2, sort_keys=True, default=str),
            "children": _visible(request, instance.children)[:200]}


def _rule_context(request, instance):
    qs = _visible(request, instance.deviations).filter(status__in=("open", "acknowledged", "stale", "suppressed"))
    return {"deviations_table": tables.DeviationTable(limited(qs, 50)), "open_total": qs.count()}


def _suppression_context(request, instance):
    silenced = _visible(request, instance.deviations).filter(status="suppressed")
    return {"deviations_table": tables.DeviationTable(limited(silenced, 50)), "silenced_total": silenced.count(),
            "can_change": request.user.has_perm("netbox_drift.change_suppression")}


def _alertrule_context(request, instance):
    from ..alerts.dispatch import rule_queryset
    from ..alerts.recipients import check as check_recipients

    return {"recipients_table": tables.AlertRecipientTable(_visible(request, instance.recipients)),
            # The problems name recipients.
            "recipient_problems": check_recipients(instance)
            if request.user.has_perm("netbox_drift.view_alertrecipient") else [],
            "log_table": tables.NotificationLogTable(limited(_visible(request, instance.log), 20)),
            "matching": rule_queryset(instance, _visible(request, models.Deviation.objects)).filter(status__in=("open", "acknowledged", "stale")).count()}


def _notification_context(request, instance):
    return {"deviations_table": tables.DeviationTable(limited(_visible(request, instance.deviations), 100))}


def _issue_context(request, instance):
    return {"notifications_table": tables.NotificationLogTable(limited(_visible(request, instance.notifications), 20))}


def _run_context(request, instance):
    deviations = {str(d.pk): d for d in _visible(request, instance.deviations)}
    # Results name the objects and values written: leave out those of deviations the user can't view, and say how many.
    hidden = {str(pk) for pk in instance.deviations.values_list("pk", flat=True)} - set(deviations)
    rows = [{"deviation": deviations.get(pk), "pk": pk, **result} for pk, result in (instance.results or {}).items()
            if pk not in hidden]
    pending = [d for pk, d in deviations.items() if pk not in (instance.results or {})]
    return {"result_rows": rows, "pending": pending, "hidden_count": len(hidden)}


VIEWS = {
    "datasource": register_crud(models.DataSource, tables.DataSourceTable, filtersets.DataSourceFilterSet,
                                forms.DataSourceFilterForm, forms.DataSourceForm, forms.DataSourceImportForm,
                                forms.DataSourceBulkEditForm, detail_context=_datasource_context,
                                edit_view=DataSourceEditView,
                                list_annotations=tables.DataSourceTable.annotations()),
    "sitemapping": register_crud(models.SiteMapping, tables.SiteMappingTable, filtersets.SiteMappingFilterSet,
                                 forms.SiteMappingFilterForm, forms.SiteMappingForm, forms.SiteMappingImportForm),
    # Added by each run: no add button or import.
    "vnetmapping": register_crud(models.VNetMapping, tables.VNetMappingTable, filtersets.VNetMappingFilterSet,
                                 forms.VNetMappingFilterForm, forms.VNetMappingForm,
                                 bulk_edit_form=forms.VNetMappingBulkEditForm,
                                 list_actions=[BulkExport, BulkEdit, BulkDelete],
                                 queryset=models.VNetMapping.objects.select_related("data_source", "vrf")),
    "relationrule": register_crud(models.RelationRule, tables.RelationRuleTable, filtersets.RelationRuleFilterSet,
                                  forms.RelationRuleFilterForm, forms.RelationRuleForm,
                                  queryset=models.RelationRule.objects.select_related(
                                      "data_source", "site", "tenant", "role", "platform")),
    "dnsdomainrule": register_crud(models.DnsDomainRule, tables.DnsDomainRuleTable,
                                   filtersets.DnsDomainRuleFilterSet, forms.DnsDomainRuleFilterForm,
                                   forms.DnsDomainRuleForm,
                                   queryset=models.DnsDomainRule.objects.select_related("data_source")
                                   .prefetch_related("prefixes", "ip_ranges", "sites")),
    # Written only by applied fixes: no add, edit, import or bulk delete. Unlinking is one object at a time.
    "objectidentity": register_crud(models.ObjectIdentity, tables.ObjectIdentityTable,
                                    filtersets.ObjectIdentityFilterSet, forms.ObjectIdentityFilterForm,
                                    list_actions=[BulkExport], bulk_delete=False,
                                    queryset=models.ObjectIdentity.objects.select_related(
                                        "object_type", "data_source", "recorded_by")),
    "credential": register_crud(models.Credential, tables.CredentialTable, filtersets.CredentialFilterSet,
                                forms.CredentialFilterForm, forms.CredentialForm, detail_context=_credential_context,
                                list_actions=[AddObject, BulkDelete],
                                list_template="netbox_drift/credential_list.html"),
    "credentialassignment": register_crud(models.CredentialAssignment, tables.CredentialAssignmentTable,
                                          filtersets.CredentialAssignmentFilterSet,
                                          forms.CredentialAssignmentFilterForm, forms.CredentialAssignmentForm,
                                          edit_view=CredentialAssignmentEditView,
                                          list_template="netbox_drift/credential_list.html"),
    "snapshot": register_crud(models.Snapshot, tables.SnapshotTable, filtersets.SnapshotFilterSet,
                              forms.SnapshotFilterForm, detail_context=_snapshot_context,
                              queryset=models.Snapshot.objects.select_related("data_source")),
    "observation": register_crud(models.Observation, tables.ObservationTable, filtersets.ObservationFilterSet,
                                 forms.ObservationFilterForm, detail_context=_observation_context,
                                 list_actions=[BulkExport]),
    "compliancerule": register_crud(models.ComplianceRule, tables.ComplianceRuleTable,
                                    filtersets.ComplianceRuleFilterSet, forms.ComplianceRuleFilterForm,
                                    forms.ComplianceRuleForm, detail_context=_rule_context),
    "suppression": register_crud(models.Suppression, tables.SuppressionTable, filtersets.SuppressionFilterSet,
                                 forms.SuppressionFilterForm, forms.SuppressionForm, forms.SuppressionImportForm,
                                 forms.SuppressionBulkEditForm, detail_context=_suppression_context,
                                 list_annotations=tables.SuppressionTable.annotations()),
    "alertrule": register_crud(models.AlertRule, tables.AlertRuleTable, filtersets.AlertRuleFilterSet,
                               forms.AlertRuleFilterForm, forms.AlertRuleForm, forms.AlertRuleImportForm,
                               forms.AlertRuleBulkEditForm, detail_context=_alertrule_context,
                               list_annotations=tables.AlertRuleTable.annotations()),
    "alertrecipient": register_crud(models.AlertRecipient, tables.AlertRecipientTable,
                                    filtersets.AlertRecipientFilterSet, forms.AlertRecipientFilterForm,
                                    forms.AlertRecipientForm),
    "notificationlog": register_crud(models.NotificationLog, tables.NotificationLogTable,
                                     filtersets.NotificationLogFilterSet, forms.NotificationLogFilterForm,
                                     detail_context=_notification_context, list_actions=[BulkExport, BulkDelete],
                                     list_annotations=tables.NotificationLogTable.annotations()),
    # Written only by alerts/system.py: no add, edit or import.
    "systemalertissue": register_crud(models.SystemAlertIssue, tables.SystemAlertIssueTable,
                                      filtersets.SystemAlertIssueFilterSet, forms.SystemAlertIssueFilterForm,
                                      detail_context=_issue_context, list_actions=[BulkExport, BulkDelete],
                                      queryset=models.SystemAlertIssue.objects.select_related(
                                          "credential", "data_source")),
    "sshsession": register_crud(models.SSHSession, tables.SSHSessionTable, filtersets.SSHSessionFilterSet,
                                forms.SSHSessionFilterForm, list_actions=[BulkExport, BulkDelete],
                                queryset=models.SSHSession.objects.select_related(
                                    "data_source", "device", "credential", "in_snapshot")),
    "remediationrun": register_crud(models.RemediationRun, tables.RemediationRunTable,
                                    filtersets.RemediationRunFilterSet, forms.RemediationRunFilterForm,
                                    detail_context=_run_context, list_actions=[BulkExport],
                                    list_annotations=tables.RemediationRunTable.annotations()),
}


# Suppression creation records who created it.
def _suppression_alter(self, obj, request, url_args, url_kwargs):
    if not obj.pk:
        obj.created_by = request.user
    return obj


VIEWS["suppression"]["edit"].alter_object = _suppression_alter
VIEWS["suppression"]["edit"].template_name = "netbox_drift/suppression_edit.html"
