"""Collect now (the Drift card on device and VM pages): collect one object from its sources, then review its fixes."""
from urllib.parse import urlencode

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.views import View

from dcim.models import Device
from utilities.views import ConditionalLoginRequiredMixin
from virtualization.models import VirtualMachine

from ..engine import collect_now as engine

KINDS = {"device": Device, "vm": VirtualMachine}

# Undocumented interfaces on a device at least this many, and more than half its type's interface templates: the
# device type is probably wrong (NetBox creates a device's interfaces from its type).
DEVICE_TYPE_WARNING_MIN = 4


def review_url(deviations, return_url, after_apply_url=None):
    """The fix review page for these deviations (it adds what they build on and what builds on them)."""
    query = [("pk", d.pk) for d in deviations] + [("return_url", return_url)]
    if after_apply_url:
        query.append(("after_apply_url", after_apply_url))
    return f"{reverse('plugins:netbox_drift:deviation_review')}?{urlencode(query)}"


def device_type_warning(device, fixes):
    """A hint when the device reports many interfaces its device type doesn't define."""
    if device is None or not hasattr(device, "device_type"):
        return ""
    undocumented = [d for d in fixes if d.check_definition_id and d.check_definition.slug == "interface-undocumented"]
    if len(undocumented) < DEVICE_TYPE_WARNING_MIN:
        return ""
    templates = device.device_type.interfacetemplates.count()
    if templates and len(undocumented) <= templates // 2:
        return ""
    defined = f"defines {templates} interface{'s' if templates != 1 else ''}" if templates else "defines no interfaces"
    return (f"{len(undocumented)} interfaces the device reports aren't in NetBox, and its device type "
            f"({device.device_type}) {defined}. If the device type is wrong, correct it first: NetBox creates a "
            f"device's interfaces from its type, which saves adding them one by one.")


def last_collected(obj, sources):
    """{source pk: (snapshot pk, started)} for the latest snapshot of each source that matched the object."""
    from django.contrib.contenttypes.models import ContentType

    from ..models import Observation

    ct = ContentType.objects.get_for_model(obj)
    out = {}
    for source in sources:
        row = (Observation.objects.filter(matched_type=ct, matched_id=obj.pk, in_snapshot__data_source=source)
               .order_by("-in_snapshot__started").values_list("in_snapshot_id", "in_snapshot__started").first())
        if row:
            out[source.pk] = row
    return out


def card_context(request, obj):
    """Everything the Drift card on a device or VM page shows."""
    from ..engine.coverage import sources_for
    from ..models import DataSource, Deviation, Snapshot

    user = request.user
    running = engine.running_job(obj)
    last = engine.last_job(obj) if running is None else None
    extra_ids = engine._extra_source_ids(obj)
    coverage = sources_for(obj, chosen=list(DataSource.objects.filter(pk__in=extra_ids)))
    collected = last_collected(obj, [c.source for c in coverage])
    # Sources, snapshots and deviations the user can't view still decide what's collected, but aren't named or counted.
    visible = set(DataSource.objects.restrict(user, "view").values_list("pk", flat=True))
    snapshots = set(Snapshot.objects.restrict(user, "view").filter(
        pk__in=[pk for pk, _ in collected.values()]).values_list("pk", flat=True))
    rows = [{"coverage": c, "last": collected.get(c.source.pk),
             "snapshot_visible": c.source.pk in collected and collected[c.source.pk][0] in snapshots}
            for c in coverage if c.source.pk in visible]
    hidden = len(coverage) - len(rows)
    sources = engine.collecting_sources(obj, coverage, extra_ids)
    allowed = set(engine.object_deviations(obj).filter(
        pk__in=Deviation.objects.restrict(user, "view")).values_list("pk", flat=True))
    fixes, other = ([d for d in found if d.pk in allowed] for found in engine.fixes_for(obj))
    data = ((running or last).data if (running or last) else {}) or {}
    no_source = "" if sources else engine.why_no_source(coverage)
    if hidden:  # these messages name the sources
        no_source = no_source and "No data source can collect it."
        data = {**data, "results": [r for r in data.get("results") or [] if r.get("source") in visible],
                "error": "It couldn't be collected." if data.get("error") else ""}
    url = obj.get_absolute_url()
    runnable, left_out = engine.split_by_permission(user, sources)
    deviations_url = reverse("plugins:netbox_drift:deviation_list") + "?" + urlencode(
        {"device_id" if obj._meta.model_name == "device" else "virtual_machine_id": obj.pk, "view": "rows",
         "state": "open"})
    return {
        "subject": obj, "kind": "device" if obj._meta.model_name == "device" else "vm",
        "rows": rows, "hidden_sources": hidden, "no_source": no_source,
        "running": running, "checking": bool(running and (running.data or {}).get("after_run")),
        "last": last, "last_data": data if last else {},
        "fix_count": len(fixes), "other_count": len(other),
        "fixes_url": deviations_url + "&has_fix=true", "other_url": deviations_url + "&has_fix=false",
        "review_url": review_url(fixes, url, after_apply_url=url) if fixes else "",
        "type_warning": device_type_warning(obj, fixes),
        "can_collect": user.has_perm("netbox_drift.run_datasource"),
        "none_runnable": bool(sources) and not runnable, "left_out": left_out,
        "can_apply": user.has_perm("netbox_drift.apply_deviation"),
    }


class CollectNowView(ConditionalLoginRequiredMixin, View):
    """Collect a device or VM now, from every source that covers it; its page's Drift card shows the result."""

    def post(self, request, kind, pk):
        if not request.user.has_perm("netbox_drift.run_datasource"):
            raise PermissionDenied("You do not have permission to run data sources.")
        model = KINDS.get(kind)
        if model is None:
            raise PermissionDenied
        obj = get_object_or_404(model.objects.restrict(request.user, "view"), pk=pk)
        try:
            job = engine.collect(obj, request.user)
        except engine.CollectError as exc:
            messages.error(request, str(exc))
        else:
            messages.success(request, f"Collecting {obj} now (job {job.pk}). This page updates when it's done.")
        return redirect(obj.get_absolute_url())
