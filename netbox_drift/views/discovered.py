"""
Discovered: what Drift's sources found that isn't in NetBox, one tab per kind, with Add to NetBox (the create fix and
every fix that builds on it, reviewed and applied together), and Add by address for a device no source lists.
"""
import logging
from urllib.parse import urlencode

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.db.models import Count, Q
from django.http import QueryDict
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.html import format_html
from django.views import View

from netbox.object_actions import BulkExport
from netbox.views import generic
from utilities.views import ConditionalLoginRequiredMixin

from ..choices import DeviationStatusChoices as S
from ..engine.discovered import TABS, breakdown_text, discovered_queryset, fix_breakdown
from ..filtersets import DeviationFilterSet
from ..models import DataSource, Deviation
from ..models.deviations import latest_note_annotations
from ..tables import DiscoveredTable
from .deviations import DeviationBulkActions

logger = logging.getLogger("netbox_drift")
PROBE_TIMEOUT = 5 * 60  # seconds: one login, facts and interfaces


def _list_url():
    return reverse("plugins:netbox_drift:discovered")


def host_prefill(deviation):
    """(address, name) for an answering host: its IP, and the DNS name the scan found for it (first label)."""
    from ..engine import normalise

    proposal = deviation.proposed_change or {}
    address = normalise.ip_host((proposal.get("fields") or {}).get("address") or deviation.name)
    name = ""
    for spec in proposal.get("required_inputs") or []:
        if spec.get("name") == "dns_name":
            value = spec.get("default") or (spec.get("choices") or [""])[0]
            name = str(value or "").split(".")[0]
    return address, name


def by_address_url(address, name=""):
    query = {"address": address}
    if name:
        query["name"] = name
    return f"{reverse('plugins:netbox_drift:by_address')}?{urlencode(query)}"


class DiscoveredBulkActions(DeviationBulkActions):
    """The Deviations bulk buttons, with the review button named after what the tab adds (none on Mismatched)."""
    template_name = "netbox_drift/inc/discovered_bulk_buttons.html"


class DiscoveredView(generic.ObjectListView):
    """
    One tab per kind of thing found. A list of deviations like the Deviations page: the tab and Show are ordinary
    filters, so the bulk buttons and "select all matching" act on exactly what the tab lists.
    """
    queryset = Deviation.objects.select_related("check_definition", "site", "assigned_to") \
        .prefetch_related("data_sources")
    table = DiscoveredTable
    filterset = DeviationFilterSet
    template_name = "netbox_drift/discovered.html"
    actions = (BulkExport, DiscoveredBulkActions)

    STATES = (("attention", "Needs attention", S.UNHANDLED), ("acknowledged", "Acknowledged", (S.ACKNOWLEDGED,)))
    # Filters kept when changing tab.
    SHARED_KEYS = ("site_id", "data_source_id")

    def get(self, request):
        query = request.GET.copy()
        if query.get("state") not in [key for key, *_ in self.STATES]:
            query["state"] = "attention"
        restricted = Deviation.objects.restrict(request.user, "view")
        shared = QueryDict(mutable=True)
        for key in self.SHARED_KEYS:
            if query.getlist(key):
                shared.setlist(key, query.getlist(key))
        base = DeviationFilterSet(shared, restricted).qs
        self.counts = {key: self._counts(discovered_queryset(base, key)) for key in TABS}
        if query.get("discovered") not in TABS:
            query["discovered"] = next((key for key in TABS if self.counts[key]["attention"]), "devices")
        request.GET = query
        self.tab, self.state = TABS[query["discovered"]], query["state"]
        self.queryset = self.queryset.annotate(**latest_note_annotations())
        return super().get(request)

    def _counts(self, queryset):
        return queryset.order_by().aggregate(**{key: Count("pk", filter=Q(status__in=statuses))
                                                for key, _, statuses in self.STATES})

    def get_table(self, data, request, bulk_actions=True):
        from ..engine.by_address import missing_permissions

        table = super().get_table(data, request, bulk_actions)
        table.empty_text = self._empty_text(request)
        if "export" in request.GET:  # no buttons
            return table
        rows = [row.record for row in table.page.object_list]
        can_apply = request.user.has_perm("netbox_drift.apply_deviation")
        can_by_address = self.tab.key == "hosts" and not missing_permissions(request.user)
        carries, address_urls = {}, {}
        if self.tab.key in ("devices", "vms") and can_apply:
            applicable = Deviation.objects.restrict(request.user, "apply")
            carries = {pk: breakdown_text(counts)
                       for pk, counts in fix_breakdown([d.pk for d in rows], applicable).items()}
        if can_by_address:
            for deviation in rows:
                address, name = host_prefill(deviation)
                if address:
                    address_urls[deviation.pk] = by_address_url(address, name)
        table.page_info = {"tab": self.tab.key, "can_apply": can_apply, "carries": carries,
                           "address_urls": address_urls, "back": request.get_full_path()}
        return table

    def _filtered(self, request):
        return any(request.GET.get(key) for key in (*self.SHARED_KEYS, "q"))

    def _empty_text(self, request):
        if self._filtered(request):
            return "Nothing on this tab matches these filters."
        if self.state == "acknowledged":
            return "Nothing acknowledged here."
        types = self.tab.source_types
        if request.user.has_perm("netbox_drift.add_datasource") and \
                not DataSource.objects.filter(type__in=types).exists():
            return format_html('{} <a href="{}">Add a data source</a>', self.tab.empty,
                               f"{reverse('plugins:netbox_drift:datasource_add')}?type={types[0]}")
        return self.tab.empty

    def get_extra_context(self, request):
        from dcim.models import Site

        from ..engine.by_address import missing_permissions

        params = request.GET

        def url(**values):
            query = QueryDict(mutable=True)
            for key in ("discovered", "state", *self.SHARED_KEYS):
                if params.getlist(key):
                    query.setlist(key, params.getlist(key))
            for key, value in values.items():
                query[key] = value
            return f"?{query.urlencode()}"

        shown = discovered_queryset(Deviation.objects.restrict(request.user, "view"), self.tab.key).filter(
            status__in=dict((key, statuses) for key, _, statuses in self.STATES)[self.state])
        return {
            "tab": self.tab, "state": self.state,
            "tabs": [{"tab": tab, "count": self.counts[key]["attention"], "selected": tab is self.tab,
                      "url": url(discovered=key, state="attention")} for key, tab in TABS.items()
                     if tab.always or tab is self.tab or any(self.counts[key].values())],
            "states": [{"label": label, "count": self.counts[self.tab.key][key], "selected": key == self.state,
                        "url": url(state=key)} for key, label, _ in self.STATES],
            "sites": Site.objects.restrict(request.user, "view").filter(pk__in=shown.values("site_id")),
            "sources": DataSource.objects.restrict(request.user, "view").filter(
                pk__in=shown.values("data_sources")),
            "site_id": params.get("site_id", ""), "data_source_id": params.get("data_source_id", ""),
            "search": params.get("q", ""), "filtered": self._filtered(request),
            "clear_url": f"?{urlencode({'discovered': self.tab.key, 'state': self.state})}",
            "can_by_address": not missing_permissions(request.user),
        }


def _require_by_address(request):
    from ..engine.by_address import missing_permissions

    missing = missing_permissions(request.user)
    if missing:
        raise PermissionDenied(f"Add by address needs these permissions: {', '.join(missing)}.")


class AddByAddressView(ConditionalLoginRequiredMixin, View):
    """Step 1: where to log in. Queues the probe."""
    template_name = "netbox_drift/by_address.html"

    def get(self, request):
        from ..forms.by_address import AddressProbeForm

        _require_by_address(request)
        form = AddressProbeForm(initial={"address": request.GET.get("address", "")}, user=request.user)
        request.session["drift_by_address_name"] = request.GET.get("name", "")[:64]
        return render(request, self.template_name, {"form": form, "return_url": _list_url()})

    def post(self, request):
        from ..constants import COLLECT_QUEUE
        from ..forms.by_address import AddressProbeForm
        from ..jobs import ProbeJob

        _require_by_address(request)
        form = AddressProbeForm(request.POST, user=request.user)
        if not form.is_valid():
            return render(request, self.template_name, {"form": form, "return_url": _list_url()})
        data = form.cleaned_data
        inputs = {"source_id": data["source"].pk, "credential_id": data["credential"].pk, "address": data["address"],
                  "platform_id": data["platform"].pk if data["platform"] else None}
        job = ProbeJob.enqueue(user=request.user, queue_name=COLLECT_QUEUE, job_timeout=PROBE_TIMEOUT, **inputs)
        if hasattr(job, "save"):  # what it's doing, for the progress page until the job records its result
            job.data = {"inputs": inputs}
            job.save(update_fields=["data"])
        return redirect("plugins:netbox_drift:by_address_probe", pk=job.pk)


class AddByAddressProbeView(ConditionalLoginRequiredMixin, View):
    """Step 2: the probe's progress, then what the device reported and the device to create."""
    template_name = "netbox_drift/by_address_probe.html"

    def _job(self, request, pk):
        from core.models import Job

        from ..jobs import ProbeJob

        # Only the person who started a probe sees it (and can create from it).
        return get_object_or_404(Job, pk=pk, name=ProbeJob.Meta.name, user=request.user)

    def _context(self, request, job, form=None):
        from dcim.models import Platform

        from ..engine import by_address
        from ..forms.by_address import DeviceFromProbeForm
        from ..models import Credential, DataSource

        data = job.data or {}
        inputs = data.get("inputs") or {}
        result = data.get("result")
        context = {"job": job, "inputs": inputs, "result": result, "error": data.get("error") or job.error,
                   "return_url": _list_url(), "running": job.status in ("pending", "scheduled", "running"),
                   "source": DataSource.objects.filter(pk=inputs.get("source_id")).first(),
                   "credential": Credential.objects.filter(pk=inputs.get("credential_id")).first(),
                   "platform": Platform.objects.filter(pk=inputs.get("platform_id")).first()
                   if inputs.get("platform_id") else None,
                   "retry_url": by_address_url(inputs.get("address", ""))}
        if result:
            name = result["hostname"] or request.session.get("drift_by_address_name", "")
            existing, matched_by = by_address.existing_device(result["serial"], name, inputs.get("address"))
            device_type = by_address.guess_device_type(result["model"])
            if form is None:
                form = DeviceFromProbeForm(initial={
                    "name": name, "serial": result["serial"], "device_type": device_type,
                    "manufacturer": None if device_type else by_address.guess_manufacturer(result["vendor"]),
                    "role": by_address.guess_role(name), "site": by_address.guess_site(inputs.get("address")),
                    "model": "" if device_type else result["model"]})
            context.update(form=form, existing=existing, matched_by=matched_by, device_type=device_type)
        return context

    def get(self, request, pk):
        _require_by_address(request)
        job = self._job(request, pk)
        return render(request, self.template_name, self._context(request, job))

    def post(self, request, pk):
        from django.core.exceptions import ValidationError

        from ..engine import by_address
        from ..engine.collect_now import collect
        from ..forms.by_address import DeviceFromProbeForm
        from ..models import Credential, DataSource

        _require_by_address(request)
        job = self._job(request, pk)
        context = self._context(request, job, form=DeviceFromProbeForm(request.POST))
        form, result = context.get("form"), context["result"]
        if result is None or form is None:
            return redirect(request.path)
        if not form.is_valid():
            return render(request, self.template_name, context)
        source, credential, platform = context["source"], context["credential"], context["platform"]
        # The credential and source are checked again: permissions may have changed since the probe.
        if source is None or not DataSource.objects.restrict(request.user, "view").filter(pk=source.pk).exists() \
                or credential is None \
                or not Credential.objects.restrict(request.user, "change").filter(pk=credential.pk).exists():
            raise PermissionDenied
        data = form.cleaned_data
        existing, matched_by = by_address.existing_device(data["serial"], data["name"], context["inputs"]["address"])
        if existing is not None:
            form.add_error(None, f"{existing} already has this {matched_by}. Use Collect now on its page instead.")
            return render(request, self.template_name, context)
        new_type = None if data["device_type"] else {"manufacturer": data["manufacturer"], "model": data["model"]}
        try:
            device = by_address.create_device(
                source=source, credential=credential, address=context["inputs"]["address"], name=data["name"],
                serial=data["serial"], site=data["site"], role=data["role"], status=data["status"],
                platform=platform, device_type=data["device_type"], new_type=new_type,
                mgmt_interface=result["mgmt_interface"], mgmt_address=result["mgmt_address"],
                assign_credential=data["assign_credential"], tenant=data["tenant"], tags=data["tags"])
        except ValidationError as exc:
            for message in exc.messages:
                form.add_error(None, message)
            return render(request, self.template_name, context)
        request.session.pop("drift_by_address_name", None)
        try:
            collect(device, request.user, extra_sources=[source])
        except Exception as exc:  # the device exists: say so, and let Collect now on its page try again
            logger.exception("Couldn't queue the collection of %s", device)
            messages.warning(request, f"Created {device}, but couldn't start collecting it ({exc}). Use Collect "
                                      f"now on this page.")
            return redirect(device.get_absolute_url())
        messages.success(request, f"Created {device}. Collecting it now: its fixes are listed on this page when "
                                  f"it's done.")
        return redirect(device.get_absolute_url())
