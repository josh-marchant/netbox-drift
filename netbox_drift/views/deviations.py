import json
import re
from urllib.parse import urlencode

from django.contrib import messages
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.db.models import Count, Q
from django.http import Http404, HttpResponse, QueryDict
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views import View

from core.signals import clear_events
from netbox.object_actions import BulkExport, ObjectAction
from netbox.views import generic
from utilities.exceptions import PermissionsViolation
from utilities.htmx import htmx_partial
from utilities.request import safe_for_redirect
from utilities.views import ConditionalLoginRequiredMixin, register_model_view

from .. import branching
from .. import events as drift_events
from ..choices import DeviationEventChoices as E
from ..choices import DeviationStatusChoices as S
from ..choices import RemediationStatusChoices, RemediationTargetChoices
from ..engine.discovered import open_fixes
from ..filtersets import DeviationFilterSet
from ..forms import (
    AcknowledgeForm, ApplyForm, BulkActionForm, CommentForm, DeviationFilterForm, DismissForm, SuppressForm,
)
from ..models import Deviation, Suppression
from ..models.deviations import latest_note_annotations
from ..tables import DeviationEventTable, DeviationTable
from .generic import limited

DEVIATION_QS = Deviation.objects.select_related("check_definition", "compliance_rule", "site", "tenant", "device",
                                                 "virtual_machine", "assigned_to", "netbox_object_type")

VIEWS = (("issues", "Issues"), ("devices", "By device"), ("rows", "All rows"))


class DeviationBulkActions(ObjectAction):
    """The list's bulk buttons (review fixes, acknowledge, dismiss, suppress); also shown for 'select all matching'."""

    name = "bulk_actions"
    multi = True
    permissions_required = {"view"}
    template_name = "netbox_drift/inc/deviation_bulk_buttons.html"

    @classmethod
    def get_url(cls, obj):
        return None


def current_view(request):
    """
    issues | devices | rows, from ?view=; Issues without one (the menu link always lands there, nothing is
    remembered). Links to particular deviations, exports and table refreshes always get rows.
    """
    if htmx_partial(request) or any(request.GET.get(key) for key in ("id", "fingerprint", "export")):
        return "rows"
    view = request.GET.get("view")
    return view if view in dict(VIEWS) else "issues"


@register_model_view(Deviation, "list", path="", detail=False)
class DeviationListView(generic.ObjectListView):
    """
    Three views of the same filtered deviations: Issues (one row per kind of problem, the default), By device, and
    All rows (the NetBox table). The filter bar (quick_filters) is shared; the view isn't remembered between visits.
    """

    queryset = DEVIATION_QS.prefetch_related("data_sources")
    table = DeviationTable
    filterset = DeviationFilterSet
    filterset_form = DeviationFilterForm
    template_name = "netbox_drift/deviation_list.html"
    actions = (BulkExport, DeviationBulkActions)

    # Parameters that already choose which statuses to show; without any of them the list shows what needs attention
    # (open and stale: acknowledged ones have their own button).
    STATUS_PARAMS = ("state", "status", "active", "id", "fingerprint")
    # ... and which fixes: without one, fixes that build on another fix (a new device's interfaces) are left out,
    # counted on that fix's row instead.
    DEPENDENT_PARAMS = ("dependents", "depends_on_id", "id", "fingerprint")

    def get(self, request):
        if not any(request.GET.get(key) for key in self.STATUS_PARAMS):
            query = request.GET.copy()
            query["state"] = "attention"
            request.GET = query
        if not any(key in request.GET for key in self.DEPENDENT_PARAMS):
            query = request.GET.copy()
            query["dependents"] = "hide"
            request.GET = query
        view = current_view(request)
        if view == "rows":
            self.queryset = self.queryset.annotate(
                dependent_count=Count("dependents", filter=Q(dependents__status__in=S.OUTSTANDING), distinct=True),
                **latest_note_annotations())
            return super().get(request)
        from .deviation_groups import device_groups, issue_groups, summary

        qs = DeviationFilterSet(request.GET, self.queryset, request=request).qs
        context = {**self.get_extra_context(request, with_quick=False), "view": view,
                   "quick": quick_filters(request, view), "summary": summary(qs)}
        if view == "issues":
            groups = issue_groups(qs)
        else:
            groups, context["truncated"] = device_groups(qs)
            context["device_count"] = sum(1 for g in groups if g["object"] is not None)
            context["unplaced"] = sum(g["count"] for g in groups if g["object"] is None)
        # Each group's links and buttons: the current filters plus the group's own.
        base = _without(request.GET, "view", "sort", "per_page", "return_url")
        for group in groups:
            query = _with(base, **{k: str(v) for k, v in group["filters"].items()})
            group["query"] = query.urlencode()
            group["rows_url"] = _query(_with(query, view="rows"))
            group["acknowledged_url"] = _query(_with(_without(query, "status", "active"), view="rows",
                                                     state="acknowledged"))
        context["groups"] = groups
        return render(request, "netbox_drift/deviation_groups.html", context)

    def get_extra_context(self, request, with_quick=True):
        from ..constants import plugin_setting

        context = {"can_change": request.user.has_perm("netbox_drift.change_deviation"),
                   "can_apply": request.user.has_perm("netbox_drift.apply_deviation"),
                   "can_suppress": request.user.has_perm("netbox_drift.add_suppression"),
                   "apply_limit": int(plugin_setting("bulk_apply_limit") or 200)}
        if with_quick:
            context["quick"] = quick_filters(request, "rows")
        return context


# The filter bar ------------------------------------------------------------------------------------------------------
STATES = (("attention", "Needs attention"), ("acknowledged", "Acknowledged"), ("fixed", "Applied & resolved"),
          ("all", "All"))
# The statuses each Show choice lists ("open", for links whose count includes acknowledged ones, has no button of its
# own: it lights up both Needs attention and Acknowledged).
STATE_STATUSES = {"attention": S.UNHANDLED, "acknowledged": (S.ACKNOWLEDGED,), "open": S.OUTSTANDING,
                  "fixed": S.FIXED}
# Controls in the bar; anything else in the query (field, compliance_rule_id, ... from a group link) is kept hidden.
CONTROL_KEYS = ("min_severity", "kind", "site_id", "device_id", "check_id", "has_fix", "informational", "dependents",
                "q")
# Filters an issue/device link adds, shown as a removable "Showing one issue" chip.
NARROWING_KEYS = ("field", "field__empty", "compliance_rule_id", "virtual_machine_id", "no_parent", "depends_on_id")


def _query(params):
    query = params.urlencode()
    return f"?{query}" if query else "?"


def _without(params, *keys):
    params = params.copy()
    for key in (*keys, "page"):
        params.pop(key, None)
    return params


def quick_filters(request, view):
    from dcim.models import Device, Site

    from ..choices import DeviationKindChoices, SeverityChoices
    from ..models import CheckDefinition

    restricted = Deviation.objects.restrict(request.user, "view")
    params = request.GET
    # View tabs: same filters, another view (sorting and paging only mean something in the table).
    views = [{"key": key, "label": label, "selected": key == view,
              "url": _query(_with(_without(params, "sort", "per_page"), view=key))} for key, label in VIEWS]
    # Show (state) with counts under the other filters.
    others = _without(params, "state", "status", "active")
    base = DeviationFilterSet(others, restricted).qs
    state = params.get("state") if not params.get("status") else ""
    # Info-only and dependent counts follow the chosen Show (open issues when it's a status filter or All).
    shown = Q(status__in=STATE_STATUSES.get(state, S.OUTSTANDING))
    counts = base.aggregate(**{key: Count("pk", filter=Q(status__in=statuses))
                               for key, statuses in STATE_STATUSES.items()},
                            all=Count("pk"), informational=Count("pk", filter=shown & Q(informational=True)))
    dependent_count = DeviationFilterSet(_with(others, dependents="only"), restricted).qs.filter(shown).count()
    lit = ("attention", "acknowledged") if state == "open" else (state,)
    states = [{"key": key, "label": label, "count": counts[key], "selected": key in lit,
               "url": _query(_with(_without(others), state=key))} for key, label in STATES]
    # Choices for the dropdowns: only values that have deviations in the chosen state.
    in_state = DeviationFilterSet(_without(params, *CONTROL_KEYS, *NARROWING_KEYS), restricted).qs
    narrowing = [key for key in NARROWING_KEYS if params.get(key)]
    return {
        "view": view, "views": views, "states": states,
        "values": {key: params.get(key, "") for key in CONTROL_KEYS},
        "severities": [(value, label) for value, label, *_ in SeverityChoices.CHOICES],
        "kinds": [(value, label) for value, label, *_ in DeviationKindChoices.CHOICES],
        "sites": Site.objects.filter(pk__in=in_state.values("site_id")).order_by("name"),
        "devices": Device.objects.filter(pk__in=in_state.values("device_id")).order_by("name"),
        "checks": CheckDefinition.objects.filter(pk__in=in_state.values("check_definition_id")).order_by("name"),
        "show_informational": counts["informational"] > 0 or params.get("informational"),
        "show_dependents": dependent_count > 0 or params.get("dependents") not in (None, "", "hide"),
        "dependent_count": dependent_count,
        # Kept as hidden inputs so the dropdowns don't drop them.
        "hidden": [(k, v) for k in params for v in params.getlist(k)
                   if k not in (*CONTROL_KEYS, "page")],
        "narrowed": bool(narrowing),
        "narrowed_label": _narrowed_label(params, restricted),
        "clear_narrowing_url": _query(_without(params, *NARROWING_KEYS, "check_id")),
        "filtered": any(params.get(key) and (key, params[key]) != ("dependents", "hide")
                        for key in (*CONTROL_KEYS, *NARROWING_KEYS)),
        # Set dropdowns, shown on the "Filters" button that folds them away on narrow screens.
        "filter_count": sum(1 for key in CONTROL_KEYS if params.get(key) and (key, params[key]) != ("dependents", "hide")),
        "clear_url": _query(_with(_without(params, *CONTROL_KEYS, *NARROWING_KEYS), state=state or "attention")),
    }


def _with(params, **values):
    params = params.copy()
    for key, value in values.items():
        params[key] = value
    return params


def _narrowed_label(params, queryset):
    """'Interface settings differ · MTU' when a group link narrowed the list to one issue or device."""
    if not any(params.get(key) for key in NARROWING_KEYS):
        return ""
    sample = DeviationFilterSet(params, queryset).qs.select_related("check_definition", "compliance_rule").first()
    if params.get("no_parent"):
        return "Not on a device or VM"
    if params.get("depends_on_id"):
        parent = queryset.filter(pk__in=params.getlist("depends_on_id")).first()
        return f"Fixes that build on {parent.name} ({parent.issue_name.lower()})" if parent else "Dependent fixes"
    if params.get("virtual_machine_id") and sample is not None:
        return str(sample.virtual_machine or "VM")
    return sample.issue_name if sample is not None else "the selected issue"


@register_model_view(Deviation)
class DeviationView(generic.ObjectView):
    queryset = DEVIATION_QS

    def get_permitted_actions(self, user, model=None):
        # Deviations are detected, not edited, and deleting one is undone by the next snapshot.
        return []

    def get_extra_context(self, request, instance):
        from .deviation_groups import issue_filters

        observation = instance.observation
        evidence = json.dumps({"key": observation.natural_key, "data": observation.data}, indent=2, sort_keys=True,
                              default=str)[:100_000] if observation else None
        proposal = json.dumps(instance.proposed_change, indent=2, sort_keys=True, default=str) \
            if instance.proposed_change else None
        events = DeviationEventTable(limited(instance.events.select_related("user").all(), 100),
                                     exclude=("deviation", "id"))
        edit_url = None
        obj = instance.netbox_object if instance.netbox_object_id else None
        if obj is not None and hasattr(obj, "get_absolute_url"):
            try:
                edit_url = reverse(f"{obj._meta.app_label}:{obj._meta.model_name}_edit", args=[obj.pk]) + \
                    f"?return_url={instance.get_absolute_url()}"
            except Exception:
                edit_url = None
        # Related: the same problem elsewhere, and other problems on the same device/VM.
        list_url = reverse("plugins:netbox_drift:deviation_list")
        open_qs = Deviation.objects.restrict(request.user, "view").filter(status__in=S.OUTSTANDING)
        issue = issue_filters({"check_definition": instance.check_definition_id,
                               "compliance_rule": instance.compliance_rule_id, "field": instance.field})
        same = DeviationFilterSet(QueryDict(urlencode(issue)), open_qs).qs.exclude(pk=instance.pk).count()
        parent = instance.device or instance.virtual_machine
        parent_key = "device_id" if instance.device_id else "virtual_machine_id"
        on_parent = open_qs.filter(**{parent_key: parent.pk}).exclude(pk=instance.pk).count() if parent else 0
        suppressed_by = instance.suppression if instance.status == S.SUPPRESSED else None
        return {
            "evidence": evidence,
            "proposal_json": proposal,
            "events_table": events,
            "latest_note": instance.latest_note_event,
            "can_change": request.user.has_perm("netbox_drift.change_deviation"),
            "can_apply": request.user.has_perm("netbox_drift.apply_deviation") and instance.can_apply,
            "can_suppress": request.user.has_perm("netbox_drift.add_suppression"),
            "can_change_suppression": request.user.has_perm("netbox_drift.change_suppression"),
            "suppressed_by": suppressed_by,
            "suppressed_count": suppressed_by.deviations.filter(status=S.SUPPRESSED).count() if suppressed_by else 0,
            "netbox_object": obj,
            "edit_url": edit_url,
            "no_fix_reason": None if instance.can_apply else not_applicable_reason(instance),
            "explain": instance.check_definition.explain if instance.check_definition_id else
            (instance.compliance_rule.description if instance.compliance_rule_id else ""),
            "same_count": same,
            "same_url": f"{list_url}?view=issues&state=open&{urlencode(issue)}",
            "parent": parent,
            "parent_count": on_parent,
            "parent_url": f"{list_url}?view=issues&state=open&{parent_key}={parent.pk}" if parent else "",
            "runs": instance.remediation_runs.order_by("-created")[:10],
            "related_first": _related_first(request, instance),
        }


def _related_first(request, deviation):
    """The open deviation this one's fix waits on (recorded by the check), e.g. a server adapter to tie first."""
    key = next((d.get("related") for d in (deviation.field_diffs or {}).values()
                if isinstance(d, dict) and d.get("related")), None)
    if not key:
        return None
    return Deviation.objects.restrict(request.user, "view").filter(key_str=key, status__in=S.OUTSTANDING).first()


# Actions ------------------------------------------------------------------------------------------------------------

def _return_url(request, deviation):
    """Back to where the action was started (e.g. the list's row menu), else the deviation."""
    url = request.GET.get("return_url") or request.POST.get("return_url")
    return url if url and safe_for_redirect(url) else deviation.get_absolute_url()


def _get(request, pk, action="change"):
    perm = {"change": "netbox_drift.change_deviation", "apply": "netbox_drift.apply_deviation",
            "view": "netbox_drift.view_deviation"}[action]
    if not request.user.has_perm(perm):
        raise PermissionDenied
    return get_object_or_404(Deviation.objects.restrict(request.user, action), pk=pk)


class DeviationActionView(ConditionalLoginRequiredMixin, View):
    """acknowledge | dismiss | comment | reopen | unassign"""

    FORMS = {"acknowledge": AcknowledgeForm, "dismiss": DismissForm, "comment": CommentForm}

    def _form(self, request, deviation, action, *args, **kwargs):
        form = self.FORMS[action](*args, **kwargs)
        if "assigned_to" in form.fields:
            form.fields["assigned_to"].queryset = assignable_users(request.user, deviation)
        return form

    def get(self, request, pk, action):
        deviation = _get(request, pk)
        if action not in self.FORMS:
            return redirect(deviation.get_absolute_url())
        reason = action_refusal(deviation, action)
        if reason:
            messages.error(request, reason)
            return redirect(_return_url(request, deviation))
        assignee = deviation.assigned_to
        form = self._form(request, deviation, action, initial={
            "assigned_to": assignee.pk if assignee is not None and assignee.is_active else request.user.pk})
        return render(request, "netbox_drift/deviation_action.html",
                      {"object": deviation, "form": form, "action": action,
                       "return_url": _return_url(request, deviation)})

    def post(self, request, pk, action):
        deviation = _get(request, pk)
        form = self._form(request, deviation, action, request.POST) if action in self.FORMS else None
        if form is not None and not form.is_valid():
            return render(request, "netbox_drift/deviation_action.html",
                          {"object": deviation, "form": form, "action": action,
                           "return_url": _return_url(request, deviation)})
        note = form.cleaned_data.get("note", "") if form else ""
        try:
            apply_action(deviation, action, request.user, note,
                         assigned_to=form.cleaned_data.get("assigned_to") if form else None)
        except ActionRefused as exc:
            messages.error(request, str(exc))
            return redirect(_return_url(request, deviation))
        past = {"acknowledge": "acknowledged", "dismiss": "dismissed", "comment": "commented on", "reopen": "reopened",
                "unassign": "unassigned"}.get(action, action)
        messages.success(request, f"Deviation {past}.")
        return redirect(_return_url(request, deviation))


class ActionRefused(Exception):
    """The action doesn't apply to a deviation in its current status."""


# The statuses each action accepts (others: any). A fixed deviation is closed by the next snapshot, not by hand.
ACTION_STATUSES = {
    "acknowledge": S.OUTSTANDING,  # an acknowledged one again: to add a note or change who it's assigned to
    "dismiss": (*S.OUTSTANDING, S.SUPPRESSED),
    "reopen": (S.DISMISSED, S.ACKNOWLEDGED, S.STALE),
}
BULK_ACTIONS = {"acknowledge": "Acknowledged", "dismiss": "Dismissed", "reopen": "Reopened"}


def action_refusal(deviation, action):
    """Why the action can't be used on the deviation as it is now, or ''."""
    if deviation.status in ACTION_STATUSES.get(action, (deviation.status,)):
        return ""
    return f"Can't {action} '{deviation}': its status is {deviation.get_status_display().lower()}."


def assignable_users(user, deviation):
    """Active users the assignee picker lists for this user, themselves, and whoever has it now."""
    users = get_user_model().objects
    return users.filter(is_active=True).filter(
        Q(pk__in=users.restrict(user, "view").values("pk")) | Q(pk=user.pk) | Q(pk=deviation.assigned_to_id))


def apply_action(deviation, action, user, note="", assigned_to=None):
    """Raises ActionRefused when the deviation's status doesn't allow the action."""
    reason = action_refusal(deviation, action)
    if reason:
        raise ActionRefused(reason)
    deviation.snapshot()
    if action == "acknowledge":
        if deviation.status in (S.OPEN, S.STALE):
            deviation.status, deviation.status_changed = S.ACKNOWLEDGED, timezone.now()
        if assigned_to is not None and assigned_to != deviation.assigned_to:
            deviation.assigned_to = assigned_to
            deviation.log_event(E.ASSIGNED, user=user, note=f"Assigned to {assigned_to}.")
        deviation.save()
        deviation.log_event(E.ACKNOWLEDGED, user=user, note=note)
        drift_events.queue(deviation, drift_events.ACKNOWLEDGED)
    elif action == "dismiss":
        deviation.dismissed_hash = deviation.diff_hash()
        deviation.status, deviation.status_changed = S.DISMISSED, timezone.now()
        deviation.save()
        deviation.log_event(E.DISMISSED, user=user, note=note)
    elif action == "reopen":
        deviation.status, deviation.status_changed, deviation.dismissed_hash = S.OPEN, timezone.now(), ""
        deviation.save()
        deviation.log_event(E.REOPENED, user=user, note=note or "Reopened manually.")
    elif action == "comment":
        deviation.log_event(E.COMMENT, user=user, note=note)
    elif action == "unassign":
        deviation.assigned_to = None
        deviation.save()
        deviation.log_event(E.ASSIGNED, user=user, note="Unassigned.")
    else:
        raise PermissionDenied("Unknown action.")


class DeviationSuppressView(ConditionalLoginRequiredMixin, View):
    """Suppress from one deviation: the options name what each covers and how many deviations that is."""

    def _deviation(self, request, pk):
        if not request.user.has_perm("netbox_drift.add_suppression"):
            raise PermissionDenied
        return _get(request, pk, "view")

    def _render(self, request, deviation, form, options):
        return render(request, "netbox_drift/deviation_action.html",
                      {"object": deviation, "form": form, "action": "suppress", "suggested_names": options.names,
                       "return_url": _return_url(request, deviation)})

    def get(self, request, pk):
        deviation = self._deviation(request, pk)
        options = SuppressOptions.for_deviation(request.user, deviation)
        form = SuppressForm(match_choices=options.choices, initial={
            "name": options.names[options.choices[0][0]], "match": options.choices[0][0],
            "expires_at": timezone.now() + timezone.timedelta(days=30)})
        return self._render(request, deviation, form, options)

    def post(self, request, pk):
        deviation = self._deviation(request, pk)
        options = SuppressOptions.for_deviation(request.user, deviation)
        form = SuppressForm(request.POST, match_choices=options.choices)
        if not form.is_valid():
            return self._render(request, deviation, form, options)
        try:
            suppression = create_suppression(deviation, request.user, **form.cleaned_data)
        except PermissionsViolation as exc:
            messages.error(request, exc.message)
            return self._render(request, deviation, form, options)
        messages.success(request, created_message(suppression))
        return redirect(_return_url(request, deviation))


class SuppressOptions:
    """
    What a suppression made from deviations can cover, as radio choices that say it in words with a count:
    "Only this: MTU from the Interface check on sw1 › Gi1/0/2 (1 deviation)", "... at London (12 deviations)",
    "... (37 deviations)", "Everything from the Interface check (52 deviations)". Whole-check options appear only
    when the check compares more than one field (otherwise they are the same as the problem), and nothing is offered
    that isn't named by a check or compliance rule (kind alone is far too broad). names: a suggested name per option.
    """

    ORDER = ("object", "problem_site", "problem", "check_site", "check")

    def __init__(self, user):
        self.candidates = Deviation.objects.restrict(user, "view").filter(
            status__in=(S.OPEN, S.ACKNOWLEDGED, S.SUPPRESSED))
        self.choices, self.names = [], {}

    def add(self, key, deviation, prefix=""):
        """Add the option `key` (see suppression_scope) as built from `deviation`."""
        probe = suppression_scope(Suppression(), deviation, key)
        count = len({d.pk for d in probe.matching(self.candidates)} | {deviation.pk})
        self.choices.append((key, f"{prefix}{probe.summary} ({count} deviation{'s' if count != 1 else ''})"))
        self.names[key] = probe.summary[:100]

    @staticmethod
    def whole_check_differs(deviation):
        """Whether 'everything from its check' covers more than 'this problem' (check and field)."""
        check = deviation.check_definition
        return bool(check and deviation.field and len(check.fields or []) > 1)

    @classmethod
    def for_deviation(cls, user, deviation):
        options = cls(user)
        named = deviation.check_definition_id or deviation.compliance_rule_id
        for key in cls.ORDER:
            if key != "object" and not named:
                continue
            if key.endswith("_site") and not deviation.site_id:
                continue
            if key.startswith("check") and not cls.whole_check_differs(deviation):
                continue
            options.add(key, deviation, prefix="Only this: " if key == "object" else "")
        return options

    @classmethod
    def for_selection(cls, user, selected):
        """
        Bulk: one suppression for one kind of problem (everywhere or at its site), one suppression for everything
        from a single check, else one per object.
        """
        options = cls(user)
        first, count = selected[0], len(selected)
        issues = {(d.check_definition_id, d.compliance_rule_id, d.field) for d in selected}
        one_site = len({d.site_id for d in selected}) == 1 and first.site_id
        named = first.check_definition_id or first.compliance_rule_id
        if len(issues) == 1 and named:
            if one_site:
                options.add("problem_site", first)
            options.add("problem", first)
        options.choices.append(("object", f"Each of these {count} objects on its own "
                                          f"({count} suppression{'s' if count != 1 else ''})"
                                if count > 1 else "Only this object (1 suppression)"))
        options.names["object"] = (first.issue_name if len(issues) == 1 else "Bulk suppression")[:100]
        if len(issues) != 1 and len({d.check_definition_id for d in selected}) == 1 and first.check_definition_id:
            options.add("check", first)
        return options


def _check_suppression(suppression, user, action):
    """After saving, inside the caller's transaction: it must be one the user may add or change, as NetBox checks."""
    if not Suppression.objects.restrict(user, action).filter(pk=suppression.pk).exists():
        clear_events.send(sender=None)
        violation = PermissionsViolation()
        violation.message = f"Object permission constraints do not allow you to {action} suppression '{suppression}'."
        raise violation


def create_suppression(deviation, user, name, match, reason, expires_at=None):
    """Raises PermissionsViolation, creating nothing, when the user's permission doesn't cover it."""
    from ..engine.lifecycle import refresh_suppressions

    with transaction.atomic():
        suppression = Suppression(name=name, reason=reason, expires_at=expires_at, created_by=user)
        suppression_scope(suppression, deviation, match)
        suppression.full_clean()
        suppression.save()
        if user is not None:
            _check_suppression(suppression, user, "add")
        refresh_suppressions()
    return suppression


def suppression_scope(suppression, deviation, match):
    """
    Set the match criteria for one of the suppress options, from a deviation:
      object        this object and field (by NetBox object, else by its key)
      problem       the same problem (check and field, or compliance rule) everywhere; problem_site: at its site
      check         everything from its check or compliance rule; check_site: at its site
    The problem is always named by its check or compliance rule, never by kind alone (kind alone would silence every
    compliance deviation, say).
    """
    suppression.kind = deviation.kind
    if deviation.compliance_rule_id:
        suppression.compliance_rule = deviation.compliance_rule
    else:
        suppression.check_definition = deviation.check_definition
    # A compliance deviation's field is 'rule:<pk>', already covered by the rule.
    field = "" if deviation.compliance_rule_id else deviation.field
    if match == "object":
        suppression.field = field
        if deviation.netbox_object_id:
            suppression.netbox_object_type, suppression.netbox_object_id = (deviation.netbox_object_type,
                                                                             deviation.netbox_object_id)
        else:
            suppression.key_regex = re.escape(deviation.key_str)[:300]
    elif match in ("problem", "problem_site"):
        suppression.field = field
    if match in ("problem_site", "check_site"):
        suppression.site = deviation.site
    return suppression


class SuppressionPreviewView(ConditionalLoginRequiredMixin, View):
    """
    The suppression form's live preview (suppression_edit.html): what the criteria filled in so far would silence.
    Reads the form's fields from the query string; nothing is saved.
    """

    CRITERIA = ("kind", "check_definition", "compliance_rule", "object_type", "netbox_object_type", "netbox_object",
                "site", "tag", "field", "key_regex")
    SHOWN = 10
    BROAD = 100

    def get(self, request):
        from ..forms import SuppressionForm

        if not request.user.has_perm("netbox_drift.view_deviation"):
            raise PermissionDenied
        existing = None
        if (request.GET.get("suppression_pk") or "").isdigit():
            existing = Suppression.objects.restrict(request.user, "view").filter(
                pk=int(request.GET["suppression_pk"])).first()
        form = SuppressionForm(data=request.GET, instance=existing or Suppression())
        values = {}
        for name in self.CRITERIA + ("enabled", "expires_at"):
            field = form.fields[name]
            if field.disabled:
                continue
            try:
                values[name] = field.clean(form[name].value())
            except ValidationError:
                values[name] = None
        probe = Suppression(
            kind=values.get("kind") or "", check_definition=values.get("check_definition"),
            compliance_rule=values.get("compliance_rule"), object_type=values.get("object_type") or "",
            site=values.get("site"), tag=values.get("tag"), field=values.get("field") or "",
            key_regex=values.get("key_regex") or "")
        if values.get("netbox_object_type") and values.get("netbox_object") is not None:
            probe.netbox_object_type_id, probe.netbox_object_id = (values["netbox_object_type"].pk,
                                                                   values["netbox_object"].pk)
        context = {"has_criteria": bool(probe.criteria), "existing": existing}
        if probe.key_regex:
            try:
                re.compile(probe.key_regex)
            except re.error as exc:
                context["error"] = f"“Name or key matches” isn't a valid regular expression: {exc}."
        if context["has_criteria"] and "error" not in context:
            context.update(self._matches(request, probe, existing))
            expires = values.get("expires_at")
            if not values.get("enabled"):
                context["off"] = "It's turned off, so it silences nothing until it's turned on."
            elif expires and expires <= timezone.now():
                context["off"] = "Its expiry is in the past, so it silences nothing."
        return render(request, "netbox_drift/htmx/suppression_preview.html", context)

    def _matches(self, request, probe, existing):
        candidates = Deviation.objects.restrict(request.user, "view").filter(
            status__in=(S.OPEN, S.ACKNOWLEDGED, S.SUPPRESSED)).select_related(
            "check_definition", "compliance_rule", "device", "virtual_machine")
        rows = natural_order_list(probe.matching(candidates))
        would = [d for d in rows if d.status != S.SUPPRESSED]
        now = [d for d in rows if d.status == S.SUPPRESSED and existing and d.suppression_id == existing.pk]
        elsewhere = [d for d in rows if d.status == S.SUPPRESSED and not (existing and d.suppression_id == existing.pk)]
        shown = (now + would)[:self.SHOWN]
        list_url = ""
        if not (probe.tag_id or probe.key_regex):
            params = {"view": "rows", "kind": probe.kind, "check_id": probe.check_definition_id,
                      "compliance_rule_id": probe.compliance_rule_id, "object_type": probe.object_type,
                      "site_id": probe.site_id, "field": probe.field,
                      "netbox_object_type_id": probe.netbox_object_type_id, "netbox_object_id": probe.netbox_object_id}
            list_url = (reverse("plugins:netbox_drift:deviation_list") + "?" +
                        urlencode({k: v for k, v in params.items() if v}))
        return {"summary": probe.summary, "would": len(would), "now": len(now), "elsewhere": len(elsewhere),
                "shown": shown, "more": len(now) + len(would) - len(shown), "list_url": list_url,
                "broad": len(would) + len(now) > self.BROAD}


class SuppressionChangeView(ConditionalLoginRequiredMixin, View):
    """The suppression page's buttons: turn off, turn on, extend by 30 days. Changes apply at once (signals.py)."""

    EXTEND_DAYS = 30

    def post(self, request, pk, action):
        if not request.user.has_perm("netbox_drift.change_suppression"):
            raise PermissionDenied
        suppression = get_object_or_404(Suppression.objects.restrict(request.user, "change"), pk=pk)
        url = request.POST.get("return_url")
        url = url if url and safe_for_redirect(url) else suppression.get_absolute_url()
        before = suppression.deviations.filter(status=S.SUPPRESSED).count()
        suppression.snapshot()
        if action == "disable":
            suppression.enabled = False
        elif action == "enable":
            suppression.enabled = True
        elif action == "extend":
            start = max(suppression.expires_at or timezone.now(), timezone.now())
            suppression.expires_at = start + timezone.timedelta(days=self.EXTEND_DAYS)
        else:
            raise PermissionDenied("Unknown action.")
        try:
            with transaction.atomic():
                suppression.save()
                _check_suppression(suppression, request.user, "change")
        except PermissionsViolation as exc:
            messages.error(request, exc.message)
            return redirect(url)
        if action == "disable":
            messages.success(request, f"Turned off '{suppression}'. {before} deviation{'s' if before != 1 else ''} "
                                      "return to open unless another suppression covers them.")
        elif action == "enable":
            messages.success(request, f"Turned on '{suppression}'.")
        else:
            messages.success(request, f"'{suppression}' now expires {suppression.expires_at:%Y-%m-%d %H:%M}.")
        return redirect(url)


def created_message(suppression):
    count = suppression.deviations.filter(status="suppressed").count()
    return f"Created suppression '{suppression}'. Now silencing {count} deviation{'s' if count != 1 else ''}."


# Bulk actions -----------------------------------------------------------------------------------------------------

class DeviationBulkActionView(ConditionalLoginRequiredMixin, View):
    """
    acknowledge | dismiss | reopen, for ticked rows (pk) or everything matching the list's filters (_all: an issue or
    device group, or NetBox's "select all matching"). The confirm page lists exactly what will change.
    """

    def post(self, request, action):
        if action not in BULK_ACTIONS:
            raise Http404("Unknown action.")
        if not request.user.has_perm("netbox_drift.change_deviation"):
            raise PermissionDenied
        qs = Deviation.objects.restrict(request.user, "change")
        return_url = _bulk_return_url(request)
        if "_confirm" not in request.POST:
            selected = natural_order(_selected(request, qs))
            if not selected:
                messages.warning(request, "No deviations selected.")
                return redirect(return_url)
            form = BulkActionForm(initial={"pk": [d.pk for d in selected]}, queryset=qs)
            return render(request, "netbox_drift/deviation_bulk_action.html",
                          {"form": form, "action": action, "count": len(selected),
                           "table": _confirm_table(request, selected), "shown": min(len(selected), BULK_SHOWN),
                           "return_url": return_url, "require_note": action == "dismiss"})
        form = BulkActionForm(request.POST, queryset=qs)
        if not form.is_valid():
            messages.error(request, "Invalid selection.")
            return redirect(return_url)
        note = form.cleaned_data.get("note", "")
        if action == "dismiss" and not note:
            messages.error(request, "A reason is required to dismiss deviations.")
            return redirect(return_url)
        count, refused = 0, []
        for deviation in form.cleaned_data["pk"]:
            try:
                apply_action(deviation, action, request.user, note)
                count += 1
            except ActionRefused as exc:
                refused.append(str(exc))
        if count:
            messages.success(request, f"{BULK_ACTIONS[action]} {count} deviation{'s' if count != 1 else ''}.")
        if refused:
            messages.warning(request, f"{len(refused)} left as {'they were' if len(refused) > 1 else 'it was'}. "
                                      f"{refused[0]}" + (" …" if len(refused) > 1 else ""))
        return redirect(return_url)


BULK_SHOWN = 50


def _natural(text):
    """'ethernet1/1/2' before 'ethernet1/1/19': digits compared as numbers."""
    return [int(part) if part.isdigit() else part.lower() for part in re.split(r"(\d+)", str(text or ""))]


def natural_order_list(rows):
    """Deviations by device/VM, then object in port order, then field."""
    return sorted(rows, key=lambda d: (_natural(d.device or d.virtual_machine or "~"), _natural(d.name), d.field))


def natural_order(queryset):
    return natural_order_list(queryset.select_related("device", "virtual_machine"))


def _confirm_table(request, selected):
    """The first rows of a bulk confirm page, in the user's column choice, without per-row buttons."""
    table = DeviationTable(selected[:BULK_SHOWN], exclude=("row_actions", "has_fix", "actions"))
    table.configure(request)
    return table


def _selected(request, qs):
    """Ticked rows, or with _all every deviation matching the filters in the query string."""
    if request.POST.get("_all"):
        params = request.GET.copy()
        params.pop("return_url", None)
        return DeviationFilterSet(params, qs).qs
    return qs.filter(pk__in=request.POST.getlist("pk"))


def _bulk_return_url(request):
    url = request.POST.get("return_url") or request.GET.get("return_url")
    return url if url and safe_for_redirect(url) else reverse("plugins:netbox_drift:deviation_list")


class DeviationReviewView(ConditionalLoginRequiredMixin, View):
    """Review fix: before/after diff, required inputs, target choice, dry run, then apply."""

    SKIPPED_SHOWN = 100

    def _deviations(self, request):
        """
        (applicable, not applicable, error). Ticked rows arrive as pk; NetBox's "select all matching" sends _all,
        resolved with the list's filters (passed in the query string) exactly like NetBox's own bulk views.
        """
        from ..constants import plugin_setting

        if not request.user.has_perm("netbox_drift.apply_deviation"):
            raise PermissionDenied("You do not have permission to apply deviation fixes.")
        qs = DEVIATION_QS.restrict(request.user, "apply")
        if request.POST.get("_all") and "_apply" not in request.POST:
            qs = DeviationFilterSet(request.GET, qs).qs
        else:
            qs = qs.filter(pk__in=request.POST.getlist("pk") or request.GET.getlist("pk"))
        # A fix comes with the fixes it builds on and those that build on it (a new device with its interfaces, their
        # IPs and cables): one review, one run.
        qs = DEVIATION_QS.restrict(request.user, "apply").filter(pk__in=with_related_fixes(
            qs.values_list("pk", flat=True), DEVIATION_QS.restrict(request.user, "apply")))
        selected = natural_order(qs.select_related("depends_on"))
        deviations = [d for d in selected if d.can_apply]
        skipped = [d for d in selected if not d.can_apply]
        orphans = needs_missing_parent(deviations)
        deviations = [d for d in deviations if d not in orphans]
        skipped += orphans
        limit = int(plugin_setting("bulk_apply_limit") or 200)
        error = None
        if len(deviations) > limit:
            error = (f"{len(deviations)} matching deviations have a fix; at most {limit} can be applied at once. "
                     "Narrow the filter (for example by site, device or check) and try again.")
        return deviations, skipped, error

    def get(self, request):
        deviations, skipped, error = self._deviations(request)
        return self._render(request, deviations, skipped, ApplyForm(deviations=deviations, user=request.user), error=error)

    def _render(self, request, deviations, skipped, form, run=None, error=None):
        from ..remediation.preview import group_by_object, preview_rows

        if error:
            deviations = []
        rows = preview_rows(deviations)
        results = (run.results or {}) if run else {}
        for row in rows:
            row["input_names"] = form.input_fields.get(row["deviation"].pk, [])
            row["result"] = results.get(str(row["deviation"].pk))
            _place_inputs(row, form)
        return render(request, "netbox_drift/deviation_review.html", {
            "deviations": deviations, "form": form, "rows": rows, "groups": group_by_object(rows), "error": error,
            "has_inputs": any(row.get("input_names") for row in rows),
            "summary": review_summary(deviations),
            "skipped": [(d, not_applicable_reason(d)) for d in skipped[:self.SKIPPED_SHOWN]],
            "skipped_count": len(skipped), "skipped_more": max(0, len(skipped) - self.SKIPPED_SHOWN),
            "branching": branching.enabled(), "run": run,
            "return_url": _bulk_return_url(request), "digests": _digests(deviations),
            "after_apply_url": request.POST.get("after_apply_url") or request.GET.get("after_apply_url") or "",
        })

    def post(self, request):
        deviations, skipped, error = self._deviations(request)
        if "_apply" not in request.POST or error:  # arrived from the list's bulk button
            return self._render(request, deviations, skipped, ApplyForm(deviations=deviations, user=request.user), error=error)
        form = ApplyForm(request.POST, deviations=deviations, user=request.user)
        if not form.is_valid():
            return self._render(request, deviations, skipped, form)
        run, error = start_run(request, deviations, form)
        if error:
            messages.error(request, error)
            return self._render(request, deviations, skipped, form)
        if run.status == RemediationStatusChoices.PENDING:  # queued in the background
            return redirect(run.get_absolute_url())
        if run.status == RemediationStatusChoices.FAILED:
            messages.error(request, f"Nothing was written. {run.error}")
            return self._render(request, deviations, skipped, form, run=run)
        if run.status == RemediationStatusChoices.DRY_RUN:
            messages.info(request, "Dry run complete: nothing was written. Review the results below.")
            return self._render(request, deviations, skipped, form, run=run)
        applied = len([r for r in (run.results or {}).values() if r.get("ok")])
        messages.success(request, f"Applied {applied} fix{'es' if applied != 1 else ''} in run #{run.pk}.")
        if run.error:
            messages.warning(request, run.error)
        landing = after_apply_page(request, run)
        if landing:
            return redirect(landing)
        if len(deviations) == 1:
            return redirect(deviations[0].get_absolute_url())
        return redirect(run.get_absolute_url())


def after_apply_page(request, run):
    """
    Where to go after a live apply: the device or VM it created (its Drift card shows the check of the result), else
    the page the review was opened from for that purpose (after_apply_url, e.g. the device's own page).
    """
    from django.utils.http import url_has_allowed_host_and_scheme

    from ..engine.proposals import get_model

    if run.status != RemediationStatusChoices.COMPLETED:
        return None
    created = [r for r in (run.results or {}).values() if r.get("ok") and r.get("action") == "create"
               and r.get("model") in ("dcim.device", "virtualization.virtualmachine") and r.get("pk")]
    if len(created) == 1 and not run.dry_run and run.target != RemediationTargetChoices.BRANCH:
        obj = get_model(created[0]["model"]).objects.filter(pk=created[0]["pk"]).first()
        if obj is not None:
            return obj.get_absolute_url()
    url = request.POST.get("after_apply_url") or request.GET.get("after_apply_url")
    if url and url_has_allowed_host_and_scheme(url, allowed_hosts={request.get_host()}):
        return url
    return None


def with_related_fixes(pks, queryset):
    """
    The pks plus, transitively, the open fixes they build on (Deviation.depends_on) and the open fixes that build on
    them. Related deviations without a fix (a cable LLDP reports to a port NetBox lacks) aren't added: they'd only be
    listed as "not included".
    """
    chosen = set(pks)
    frontier = set(chosen)
    fixes = open_fixes(queryset)
    while frontier:
        found = set(fixes.filter(Q(depends_on__in=frontier) | Q(dependents__in=frontier))
                    .exclude(pk__in=chosen).values_list("pk", flat=True))
        chosen |= found
        frontier = found
    return chosen


def needs_missing_parent(deviations):
    """
    Fixes that build on an object no fix in this run creates and NetBox doesn't have yet (the creating fix was
    dismissed or suppressed): applying them would fail, so they're left out with the reason.
    """
    included = {d.pk for d in deviations}
    done = (S.APPLIED, S.APPLIED_PENDING, S.RESOLVED)
    orphans, changed = [], True
    while changed:
        changed = False
        for deviation in deviations:
            parent = deviation.depends_on
            if deviation.pk in included and parent is not None and parent.pk not in included and \
                    parent.status not in done:
                included.discard(deviation.pk)
                orphans.append(deviation)
                changed = True
    return orphans


def not_applicable_reason(deviation):
    if deviation.can_apply and deviation.depends_on is not None:
        parent = deviation.depends_on
        return (f"needs {parent.name} created first, and its fix ({parent.issue_name.lower()}) is "
                f"{parent.get_status_display().lower()}")
    if deviation.kind == "config":
        return "config change: use the diff and remediation snippet"
    if deviation.informational:
        return "information only (NetBox-owned field)"
    if deviation.status not in (S.OPEN, S.ACKNOWLEDGED, S.STALE):
        return f"status is {deviation.get_status_display().lower()}"
    if not deviation.proposed_change:
        note = deviation.message.split("no fix:", 1)
        return f"no fix: {note[1].strip()}" if len(note) == 2 else "no deterministic fix"
    return "not applicable"


def _change_kind(deviation):
    proposal = deviation.proposed_change or {}
    action = proposal.get("action")
    if action == "create":
        return "add " + str(proposal.get("model", "object")).split(".")[-1]
    if action == "connect":
        return "cable"
    from ..remediation.preview import field_title

    def lower(title):
        return title if title[:2].isupper() else title[:1].lower() + title[1:]  # 'untagged VLAN', but 'MTU'

    # What the fix is for, once: a VLAN fix that also sets the 802.1Q mode counts as a VLAN fix, so a review of
    # several fixes on one port doesn't list the mode three times (the change list shows each field once).
    if deviation.field and deviation.field != "identity":
        return lower(deviation.field_label)
    names = list(proposal.get("fields") or {}) + list(proposal.get("m2m") or {})
    return " + ".join(lower(field_title(proposal.get("model"), n)) for n in names) or action


def _place_inputs(row, form):
    """Put each input next to the change it decides ('Port → [picker]'); the rest go under the fix."""
    pk = row["deviation"].pk
    by_input = {name.split("__", 1)[1]: form[name] for name in row.get("input_names") or []}
    placed = set()
    for change in row["changes"]:
        field = by_input.get(change.get("input") or "")
        if field is not None:
            change["bound_field"] = field
            placed.add(change["input"])
        if change.get("explain_for") and by_input.get(change["explain_for"]) is not None:
            change["explain_target"] = by_input[change["explain_for"]].html_name
        alternative = by_input.get(change.get("input_after") or "")  # e.g. "or create a new port" under Port
        if alternative is not None:
            change["after_field"] = alternative
            placed.add(change["input_after"])
    row["other_fields"] = [field for key, field in by_input.items() if key not in placed]
    row["pk"] = pk
    # What tells this fix apart in a list of similar ones, e.g. "MAC b4:45:…, 1 Gbps, up, Broadcom BCM5720".
    lines = (row["deviation"].message_parts or {}).get("lines") or []
    detail = next((ln.get("value") for ln in lines if ln.get("label") in ("Adapter", "Seen as")), None)
    if detail is None:  # recorded before message parts: the details are in brackets
        message = row["deviation"].message or ""
        detail = message[message.find("(") + 1:message.rfind(")")] if "(" in message and ")" in message else ""
    row["detail"] = detail


def review_summary(deviations):
    """'38 fixes to 36 objects on 3 devices (36 × untagged VLAN + mode, 2 × MTU)'"""
    from collections import Counter

    if not deviations:
        return ""
    objects = {((d.proposed_change or {}).get("model"), (d.proposed_change or {}).get("pk") or f"new{d.pk}")
               for d in deviations}
    parents = {d.device_id and f"d{d.device_id}" or d.virtual_machine_id and f"v{d.virtual_machine_id}"
               for d in deviations} - {None, 0}
    kinds = Counter(_change_kind(d) for d in deviations)
    fixes = f"{len(deviations)} fix{'es' if len(deviations) != 1 else ''}"
    text = f"{fixes} to {len(objects)} object{'s' if len(objects) != 1 else ''}"
    if parents:
        noun = "VM" if all(p.startswith("v") for p in parents) else "device"
        text += f" on {len(parents)} {noun}{'s' if len(parents) != 1 else ''}"
    return text + " (" + ", ".join(f"{n} × {k}" for k, n in kinds.most_common()) + ")"


def _digests(deviations):
    """Hidden 'digest' values of a review form: which version of each fix it shows (checked by start_run)."""
    from ..remediation.apply import proposal_digest

    return [f"{d.pk}:{proposal_digest(d)}" for d in deviations]


def start_run(request, deviations, form):
    """
    Create and execute (or queue) a remediation run from a valid ApplyForm. Returns (run, error). With check_after
    ticked, each device or VM the run touched is collected again once it has finished, to confirm the result.
    """
    from ..remediation.apply import ApplyError, create_run, execute_run, should_background

    target = form.cleaned_data.get("target") or RemediationTargetChoices.LIVE
    branch_id = form.cleaned_data.get("branch") or None
    try:
        run = create_run(request.user, deviations, target=target, branch_id=int(branch_id) if branch_id else None,
                         branch_name=form.cleaned_data.get("new_branch") or "",
                         dry_run=form.cleaned_data.get("dry_run", False), inputs=form.inputs(),
                         reviewed=dict(v.split(":", 1) for v in request.POST.getlist("digest") if ":" in v))
    except (ApplyError, PermissionDenied) as exc:
        return None, str(exc)
    check_after = bool(form.cleaned_data.get("check_after"))
    if should_background(run):
        from ..jobs import RemediationJob

        job = RemediationJob.enqueue(instance=run, user=request.user, run_id=run.pk, check_after=check_after)
        run.job_id = job.pk
        run.save(update_fields=["job_id"])
        messages.info(request, f"Remediation run #{run.pk} queued as a background job.")
        return run, None
    execute_run(run, request=request)
    if check_after:
        from ..engine.collect_now import after_apply

        jobs = after_apply(run, request.user)
        if jobs:
            names = ", ".join(str(j.object) for j in jobs[:3]) + (" …" if len(jobs) > 3 else "")
            messages.info(request, f"Checking the result: collecting {names} again.")
    return run, None


class DeviationQuickApplyView(ConditionalLoginRequiredMixin, View):
    """
    Per-row fix from the list: a pop-up showing the change, then apply (HTMX). Other open fixes on the same object
    (e.g. an interface's mode, untagged and tagged VLANs) are listed and included by default, so they are applied
    together instead of leaving the rest behind.
    """

    def _deviation(self, request, pk):
        deviation = _get(request, pk, "apply")
        if not deviation.can_apply:
            raise PermissionDenied("This deviation has no applicable fix.")
        return deviation

    @staticmethod
    def _siblings(request, deviation):
        if not deviation.netbox_object_id:
            return []
        qs = Deviation.objects.restrict(request.user, "apply").filter(
            netbox_object_type=deviation.netbox_object_type, netbox_object_id=deviation.netbox_object_id,
            status__in=S.OUTSTANDING).exclude(pk=deviation.pk).order_by("field", "name", "pk")  # stable order
        return [d for d in qs if d.can_apply]

    def _render(self, request, deviation, siblings, included, form, run=None, error=None):
        from ..remediation.preview import group_by_object, preview_rows

        rows = preview_rows([deviation, *siblings])
        results = (run.results or {}) if run else {}
        for row in rows:
            pk = row["deviation"].pk
            row["main"] = pk == deviation.pk
            row["included"] = row["main"] or pk in included
            row["input_names"] = form.input_fields.get(pk, [])
            row["result"] = results.get(str(pk))
            _place_inputs(row, form)
        return render(request, "netbox_drift/htmx/apply_modal.html", {
            "object": deviation, "form": form, "rows": rows, "groups": group_by_object(rows), "run": run,
            "error": error, "digests": _digests([deviation, *siblings]),
            "siblings": siblings, "branching": branching.enabled(),
            "choose_ports": any(r["action"] == "identify_port" and not (r["deviation"].proposed_change or {}).get("port")
                                for r in rows),
        })

    def get(self, request, pk):
        deviation = self._deviation(request, pk)
        siblings = self._siblings(request, deviation)
        included = {d.pk for d in siblings}
        return self._render(request, deviation, siblings, included,
                            ApplyForm(deviations=[deviation, *siblings], user=request.user))

    def post(self, request, pk):
        deviation = self._deviation(request, pk)
        siblings = self._siblings(request, deviation)
        chosen = {int(v) for v in request.POST.getlist("include") if str(v).isdigit()}
        selected = [deviation, *[d for d in siblings if d.pk in chosen]]
        # Every fix keeps its fields (so an unticked one can be ticked again); only the ticked ones count.
        form = ApplyForm(request.POST, deviations=[deviation, *siblings], active={d.pk for d in selected},
                         user=request.user)
        if not form.is_valid():
            return self._render(request, deviation, siblings, chosen, form)
        run, error = start_run(request, selected, form)
        if error:
            return self._render(request, deviation, siblings, chosen, form, error=error)
        if run.status in (RemediationStatusChoices.FAILED, RemediationStatusChoices.DRY_RUN):
            return self._render(request, deviation, siblings, chosen, form, run=run)
        response = HttpResponse(status=204)
        if run.status == RemediationStatusChoices.PENDING:
            response["HX-Redirect"] = run.get_absolute_url()
        else:
            where = f" to branch '{run.branch_name}'" if getattr(run, "branch_name", "") else ""
            count = f" ({len(selected)} fixes)" if len(selected) > 1 else ""
            messages.success(request, f"Applied{where}{count}: {DeviationQuickApplyView._where(deviation)}")
            if run.error:
                messages.warning(request, run.error)
            response["HX-Refresh"] = "true"
        return response

    @staticmethod
    def _where(deviation):
        parent = deviation.device or deviation.virtual_machine
        return f"{parent} {deviation.name}" if parent else deviation.name


class DeviationBulkSuppressView(ConditionalLoginRequiredMixin, View):
    """
    Suppress ticked rows or a whole group (_all). For one kind of problem it creates a single suppression (everywhere
    or at its site) instead of one per deviation.
    """

    def post(self, request):
        if not request.user.has_perm("netbox_drift.add_suppression"):
            raise PermissionDenied
        qs = Deviation.objects.restrict(request.user, "view").select_related("check_definition", "compliance_rule",
                                                                            "site")
        return_url = _bulk_return_url(request)
        selected = natural_order(_selected(request, qs))
        if not selected:
            messages.warning(request, "No deviations selected.")
            return redirect(return_url)
        options = SuppressOptions.for_selection(request.user, selected)
        choices = options.choices
        context = {"action": "suppress", "selected": selected, "count": len(selected),
                   "table": _confirm_table(request, selected), "shown": min(len(selected), BULK_SHOWN),
                   "return_url": return_url, "suggested_names": options.names}
        if "_confirm" not in request.POST:
            form = SuppressForm(match_choices=choices, initial={
                "name": options.names[choices[0][0]], "match": choices[0][0],
                "expires_at": timezone.now() + timezone.timedelta(days=30)})
            return render(request, "netbox_drift/deviation_bulk_action.html", {**context, "form": form})
        form = SuppressForm(request.POST, match_choices=choices)
        if not form.is_valid():
            return render(request, "netbox_drift/deviation_bulk_action.html", {**context, "form": form})
        data = dict(form.cleaned_data)
        try:
            if data["match"] != "object":
                suppression = create_suppression(selected[0], request.user, **data)
                messages.success(request, created_message(suppression))
                return redirect(return_url)
            with transaction.atomic():
                for index, deviation in enumerate(selected):
                    name = f"{data['name']} ({index + 1})" if len(selected) > 1 else data["name"]
                    create_suppression(deviation, request.user, **{**data, "name": name[:100]})
        except PermissionsViolation as exc:
            messages.error(request, exc.message)
            return render(request, "netbox_drift/deviation_bulk_action.html", {**context, "form": form})
        messages.success(request, f"Created {len(selected)} suppression{'s' if len(selected) != 1 else ''}.")
        return redirect(return_url)


class DeviationConfigDiffView(ConditionalLoginRequiredMixin, View):
    def get(self, request, pk):
        from ..engine.configdiff import annotated_lines, config_diff, remediation_snippet, render_intended

        deviation = _get(request, pk, "view")
        device = deviation.device or (deviation.netbox_object if deviation.netbox_object_id else None)
        running = (deviation.observation.data or {}).get("text", "") if deviation.observation else ""
        intended, error = render_intended(device) if device is not None else (None, "No device.")
        ignore = deviation.check_definition.ignore_patterns() if deviation.check_definition else []
        context = {"object": deviation, "device": device, "error": error, "running": bool(running)}
        if intended is not None and running:
            context.update(lines=annotated_lines(intended, running, ignore),
                           summary=config_diff(intended, running, ignore),
                           snippet=remediation_snippet(intended, running, ignore))
        return render(request, "netbox_drift/deviation_configdiff.html", context)
