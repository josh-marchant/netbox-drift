"""
The Checks pages. Checks are a fixed, built-in catalogue (engine/catalogue.py): they can be turned on or off,
re-graded, given fewer fields to compare and limited to some devices/VMs, but not added, renamed or deleted.
"""
import copy
from urllib.parse import urlencode

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Count
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views import View

from netbox.object_actions import DeleteObject, EditObject
from netbox.views import generic
from utilities.views import ConditionalLoginRequiredMixin, register_model_view

from .. import filtersets, forms, tables
from ..choices import DeviationStatusChoices as S
from ..choices import SeverityChoices
from ..engine import check_admin
from ..engine.catalogue import AREAS, KIND_HELP
from ..models import CheckDefinition, Deviation
from .generic import limited

OPEN = (S.OPEN, S.ACKNOWLEDGED, S.STALE)


def _counts(checks, statuses, user=None):
    """{check pk: deviations in these statuses}: all of them, or those `user` may view."""
    deviations = Deviation.objects.all() if user is None else Deviation.objects.restrict(user, "view")
    rows = (deviations.filter(check_definition__in=checks, status__in=statuses)
            .values("check_definition").annotate(n=Count("pk")))
    return {row["check_definition"]: row["n"] for row in rows}


def check_row(check, open_count=0, closable=0, can_change=False, closed=None):
    """Everything one row of the list (inc/check_row.html) shows."""
    fields = check.fields or []
    return {"check": check, "open": open_count, "closable": closable, "can_change": can_change and check.is_known,
            "fields_on": len(check.enabled_fields()), "fields_total": len(fields),
            "scope": check_admin.describe_scope(check) if check.scopable else "", "closed": closed}


def _row_for(request, check, closed=None):
    open_count = _counts([check], OPEN, request.user).get(check.pk, 0)
    # Everything turning the check off would close, whether or not the user may view it.
    closable = _counts([check], check_admin.CLOSABLE).get(check.pk, 0)
    can_change = request.user.has_perm("netbox_drift.change_checkdefinition")
    return check_row(check, open_count, closable, can_change, closed)


@register_model_view(CheckDefinition, "list", path="", detail=False)
class CheckListView(generic.ObjectListView):
    queryset = CheckDefinition.objects.all()
    table = tables.CheckDefinitionTable
    filterset = filtersets.CheckDefinitionFilterSet
    filterset_form = forms.CheckDefinitionFilterForm
    template_name = "netbox_drift/checkdefinition_list.html"
    actions = ()

    def get_extra_context(self, request):
        from ..engine.catalogue import BUILTIN_CHECKS

        order = {spec["slug"]: index for index, spec in enumerate(BUILTIN_CHECKS)}
        checks = sorted(self.queryset, key=lambda c: (order.get(c.slug, len(order)), c.name))
        open_counts = _counts(checks, OPEN, request.user)
        closable = _counts(checks, check_admin.CLOSABLE)
        can_change = request.user.has_perm("netbox_drift.change_checkdefinition")
        groups = {key: {"key": key, "label": label, "rows": []} for key, label in AREAS}
        unused = {"key": "unused", "label": "Not used", "rows": []}
        for check in checks:
            row = check_row(check, open_counts.get(check.pk, 0), closable.get(check.pk, 0), can_change)
            (groups.get(check.area) or unused)["rows"].append(row)
        ordered = [g for g in groups.values() if g["rows"]] + ([unused] if unused["rows"] else [])
        everything = CheckDefinition.objects.restrict(request.user, "view")
        filters = {key: request.GET.get(key, "") for key in ("q", "enabled", "default_severity", "area")}
        return {
            "groups": ordered,
            "shown": len(checks),
            "total": everything.count(),
            "turned_on": everything.filter(enabled=True).count(),
            "open_total": sum(open_counts.values()),
            "filters": filters,
            "filtered": any(filters.values()),
            "areas": AREAS,
            "severities": SeverityChoices.CHOICES,
            "kind_help": _kind_help(),
        }


def _kind_help():
    from ..choices import DeviationKindChoices

    return [(label, color, KIND_HELP.get(value, "")) for value, label, color in DeviationKindChoices.CHOICES]


@register_model_view(CheckDefinition)
class CheckView(generic.ObjectView):
    queryset = CheckDefinition.objects.all()
    template_name = "netbox_drift/checkdefinition.html"

    def get_permitted_actions(self, user, model=None):
        # Built-in checks can be edited, never deleted; a hand-made check never runs, so it can only be deleted.
        wanted = (EditObject,) if model is None or model.builtin else (DeleteObject,)
        return [a for a in super().get_permitted_actions(user, model=model) if a in wanted]

    def get_extra_context(self, request, instance):
        active = instance.deviations.restrict(request.user, "view").filter(status__in=(*OPEN, S.SUPPRESSED))
        context = {
            "deviations_table": tables.DeviationTable(limited(active, 50)),
            "open_total": active.count(),
            "field_rows": instance.field_rows(),
            "scope_text": check_admin.describe_scope(instance) if instance.scopable else "",
            "scope_counts": check_admin.scope_matches(instance) if instance.scopable else None,
            "scope_links": _scope_links(instance),
            "areas": dict(AREAS),
        }
        if instance.object_type == "config":
            from ..engine.catalogue import DEFAULT_CONFIG_IGNORE

            context["ignore_builtin"] = DEFAULT_CONFIG_IGNORE
            context["ignore_extra"] = (instance.parameters or {}).get("ignore_regex", [])
        return context


def _scope_links(check):
    """Links to the NetBox device/VM lists filtered like the check's scope."""
    if not check.scopable:
        return {}
    query = urlencode(check.scope_filter or {}, doseq=True)
    links = {}
    if check.scope_kind in ("device", "device_or_vm"):
        links["devices"] = reverse("dcim:device_list") + (f"?{query}" if query else "")
    if check.scope_kind in ("vm", "device_or_vm"):
        links["vms"] = reverse("virtualization:virtualmachine_list") + (f"?{query}" if query else "")
    return links


@register_model_view(CheckDefinition, "edit")
class CheckEditView(generic.ObjectEditView):
    queryset = CheckDefinition.objects.filter(builtin=True)
    form = forms.CheckDefinitionForm
    template_name = "netbox_drift/checkdefinition_edit.html"

    def get_extra_context(self, request, instance):
        from ..engine.catalogue import DEFAULT_CONFIG_IGNORE

        return {"ignore_builtin": DEFAULT_CONFIG_IGNORE}


@register_model_view(CheckDefinition, "delete")
class CheckDeleteView(generic.ObjectDeleteView):
    """Only hand-made checks, which the engine never runs, can be deleted."""

    queryset = CheckDefinition.objects.filter(builtin=False)


class CheckToggleView(ConditionalLoginRequiredMixin, View):
    """The on/off switch on the Checks list. Turning a check off closes its open deviations (the switch confirms)."""

    def post(self, request, pk):
        if not request.user.has_perm("netbox_drift.change_checkdefinition"):
            raise PermissionDenied
        check = get_object_or_404(CheckDefinition.objects.restrict(request.user, "change").filter(builtin=True),
                                  pk=pk)
        wanted = "enabled" in request.POST
        closed = None
        if wanted != check.enabled and check.is_known:
            before = copy.deepcopy(check)
            check.snapshot()
            check.enabled = wanted
            closures = check_admin.pending_closures(before, check)
            with transaction.atomic():
                check.save()
                closed = check_admin.close(closures, check, request.user)
        if not request.headers.get("HX-Request"):
            if closed:
                messages.info(request, f"Turned off {check} and closed {closed} open deviations.")
            return redirect(reverse("plugins:netbox_drift:checkdefinition_list"))
        return render(request, "netbox_drift/inc/check_row.html", {"row": _row_for(request, check, closed)})
