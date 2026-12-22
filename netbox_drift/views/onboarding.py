"""Onboarding pages: the session page, the list with what sources discovered, and the start/collect/close actions."""
from urllib.parse import urlencode

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.utils.dateparse import parse_datetime
from django.views import View

from dcim.models import Device
from utilities.views import ConditionalLoginRequiredMixin
from virtualization.models import VirtualMachine

from ..engine import onboarding as engine
from ..models import Onboarding

KINDS = {"device": Device, "vm": VirtualMachine}

# Undocumented interfaces on a device at least this many, and more than half its type's interface templates: the
# device type is probably wrong (NetBox creates a device's interfaces from its type).
DEVICE_TYPE_WARNING_MIN = 4


def _require(request, perm):
    if not request.user.has_perm(perm):
        raise PermissionDenied


def review_url(deviations, return_url, **params):
    """The fix review page for these deviations, coming back to return_url (and carrying onboarding params)."""
    query = [("pk", d.pk) for d in deviations] + [("return_url", return_url)] + list(params.items())
    return f"{reverse('plugins:netbox_drift:deviation_review')}?{urlencode(query)}"


def _area_groups(deviations):
    """[(area label, [deviation, ...])] in the Checks page's area order; compliance rules last."""
    from ..engine.catalogue import AREAS

    labels = dict(AREAS)
    groups = {}
    for deviation in deviations:
        area = deviation.check_definition.area if deviation.check_definition_id else ""
        groups.setdefault(area, []).append(deviation)
    order = [key for key, _ in AREAS] + [""]
    return [(labels.get(area, "Compliance rules") if area else "Compliance rules", groups[area])
            for area in sorted(groups, key=lambda a: order.index(a) if a in order else len(order))]


def device_type_warning(session, deviations):
    """A hint when the device reports many interfaces its device type doesn't define."""
    device = session.device
    if device is None:
        return ""
    undocumented = [d for d in deviations if d.check_definition_id and
                    d.check_definition.slug == "interface-undocumented"]
    if len(undocumented) < DEVICE_TYPE_WARNING_MIN:
        return ""
    templates = device.device_type.interfacetemplates.count()
    if templates and len(undocumented) <= templates // 2:
        return ""
    defined = f"defines {templates} interface{'s' if templates != 1 else ''}" if templates else "defines no interfaces"
    return (f"{len(undocumented)} interfaces the device reports aren't in NetBox, and its device type "
            f"({device.device_type}) {defined}. If the device type is wrong, correct it first: NetBox creates a "
            f"device's interfaces from its type, which saves adding them one by one.")


def onboarding_context(request, instance):
    from ..engine.coverage import sources_for
    from ..views.deviations import natural_order, not_applicable_reason

    obj = instance.object
    deviations = natural_order(instance.open_deviations().select_related("check_definition", "compliance_rule"))
    fixes = [d for d in deviations if d.can_apply]
    other = [(d, not_applicable_reason(d)) for d in deviations if not d.can_apply]
    coverage = sources_for(obj, chosen=list(instance.extra_sources.all())) \
        if obj is not None and instance.is_active else []
    return {
        "subject": obj,
        "coverage": coverage,
        "applying": applying_run(instance) if instance.is_active else None,
        "fix_groups": _area_groups(fixes),
        "fix_count": len(fixes),
        "other": other,
        "type_warning": device_type_warning(instance, fixes),
        "can_change": request.user.has_perm("netbox_drift.change_onboarding"),
        "can_apply": request.user.has_perm("netbox_drift.apply_deviation"),
        "history": [{**h, "at": parse_datetime(h.get("at") or "")} for h in reversed(instance.history or [])],
    }


def list_context(request):
    from ..engine.by_address import missing_permissions

    discovered = engine.discovered(request.user)
    for row in discovered["hosts"]["rows"]:
        address, name = host_prefill(row["deviation"])
        row["by_address_url"] = by_address_url(address, name) if address else ""
    return {"discovered": discovered, "can_add": request.user.has_perm("netbox_drift.add_onboarding"),
            "can_by_address": not missing_permissions(request.user)}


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


class OnboardingStartView(ConditionalLoginRequiredMixin, View):
    """Start onboarding a device or VM (from its page): collect it now."""

    def post(self, request, kind, pk):
        _require(request, "netbox_drift.add_onboarding")
        model = KINDS.get(kind)
        if model is None:
            raise PermissionDenied
        obj = get_object_or_404(model.objects.restrict(request.user, "view"), pk=pk)
        session = engine.start(obj, request.user)
        messages.success(request, f"Collecting {obj} now. This page updates when it's done.")
        return redirect(session.get_absolute_url())


class OnboardingCollectView(ConditionalLoginRequiredMixin, View):
    """Collect again: the next round."""

    def post(self, request, pk):
        _require(request, "netbox_drift.change_onboarding")
        session = get_object_or_404(Onboarding.objects.restrict(request.user, "change"), pk=pk)
        if session.is_running:
            messages.info(request, "A collection is already running.")
        else:
            if not session.is_active:  # done or closed: picks up again
                session.finished = None
            engine.queue_round(session, request.user)
            messages.success(request, f"Collecting {session.object} again.")
        return redirect(session.get_absolute_url())


class OnboardingCloseView(ConditionalLoginRequiredMixin, View):
    """Stop onboarding: alerts about the object are no longer held."""

    def post(self, request, pk):
        _require(request, "netbox_drift.change_onboarding")
        session = get_object_or_404(Onboarding.objects.restrict(request.user, "change"), pk=pk)
        engine.close(session, request.user)
        messages.success(request, f"Onboarding of {session.object} closed. Its alerts are no longer held.")
        return redirect(session.get_absolute_url())


class OnboardingApplyView(ConditionalLoginRequiredMixin, View):
    """The ticked fixes go to the fix review page (inputs, preview, branch, dry run), which returns here."""

    def post(self, request, pk):
        session = get_object_or_404(Onboarding.objects.restrict(request.user, "view"), pk=pk)
        chosen = {int(v) for v in request.POST.getlist("pk") if str(v).isdigit()}
        deviations = [d for d in session.open_deviations().filter(pk__in=chosen) if d.can_apply]
        if not deviations:
            messages.warning(request, "Tick at least one fix to apply.")
            return redirect(session.get_absolute_url())
        return redirect(review_url(deviations, session.get_absolute_url(), onboarding=session.pk))


def discovered_onboard_url(deviation, return_url):
    """Create a discovered device or VM (its fix, on the review page), then onboard what was created."""
    return review_url([deviation], return_url, onboard=1)


def session_for_request(request):
    """The onboarding session a fix review was opened from (onboarding=<pk>), if the user can see it."""
    session_id = request.POST.get("onboarding") or request.GET.get("onboarding")
    if not session_id or not str(session_id).isdigit():
        return None
    return Onboarding.objects.restrict(request.user, "view").filter(pk=int(session_id)).first()


def applying_run(session):
    """A background fix run still applying this session's fixes, if any (the session page waits for it)."""
    from ..choices import RemediationStatusChoices as R
    from ..models import Deviation, RemediationRun

    deviations = Deviation.objects.filter(session.deviation_filter())
    return (RemediationRun.objects.filter(status__in=(R.PENDING, R.RUNNING), deviations__in=deviations)
            .distinct().order_by("-pk").first())


def after_review_apply(request, run, deviations):
    """
    Called by the fix review page after a run. Returns a redirect to the onboarding session it belongs to, or None.

    - From a session page (onboarding=<pk>): back to the session; a live apply collects again.
    - From the discovered list (onboard=1): the device or VM the fix created is onboarded.
    """
    from ..choices import RemediationStatusChoices
    from ..engine.proposals import get_model

    if run.status != RemediationStatusChoices.COMPLETED:
        return None
    if request.POST.get("onboarding") or request.GET.get("onboarding"):
        session = session_for_request(request)
        if session is None:
            return None
        if engine.after_apply(session, run, request.user) is not None:
            messages.info(request, f"Collecting {session.object} again, to find what hangs off the new objects.")
        elif run.target == "branch":
            messages.info(request, "Applied to a branch: collect again once the branch is merged.")
        return redirect(session.get_absolute_url())
    if request.POST.get("onboard") or request.GET.get("onboard"):
        created = [r for r in (run.results or {}).values() if r.get("ok") and r.get("action") == "create"
                   and r.get("model") in ("dcim.device", "virtualization.virtualmachine")]
        if len(created) != 1 or run.target == "branch":
            return None
        obj = get_model(created[0]["model"]).objects.filter(pk=created[0]["pk"]).first()
        if obj is None or not request.user.has_perm("netbox_drift.add_onboarding"):
            return None
        session = engine.start(obj, request.user)
        messages.info(request, f"Created {obj}. Collecting it now to find the rest.")
        return redirect(session.get_absolute_url())
    return None



# Onboard by address --------------------------------------------------------------------------------------------------
PROBE_TIMEOUT = 5 * 60  # seconds: one login, facts and interfaces


def _require_by_address(request):
    from ..engine.by_address import missing_permissions

    missing = missing_permissions(request.user)
    if missing:
        raise PermissionDenied(f"Onboard by address needs these permissions: {', '.join(missing)}.")


def by_address_url(address, name=""):
    query = {"address": address}
    if name:
        query["name"] = name
    return f"{reverse('plugins:netbox_drift:onboarding_address')}?{urlencode(query)}"


class OnboardByAddressView(ConditionalLoginRequiredMixin, View):
    """Step 1: where to log in. Queues the probe."""
    template_name = "netbox_drift/onboarding_address.html"

    def get(self, request):
        from django.shortcuts import render

        from ..forms.onboarding import AddressProbeForm

        _require_by_address(request)
        form = AddressProbeForm(initial={"address": request.GET.get("address", "")}, user=request.user)
        request.session["drift_onboard_name"] = request.GET.get("name", "")[:64]
        return render(request, self.template_name, {"form": form, "return_url": _list_url()})

    def post(self, request):
        from django.shortcuts import render

        from ..constants import COLLECT_QUEUE
        from ..forms.onboarding import AddressProbeForm
        from ..jobs import ProbeJob

        _require_by_address(request)
        form = AddressProbeForm(request.POST, user=request.user)
        if not form.is_valid():
            return render(request, self.template_name, {"form": form, "return_url": _list_url()})
        data = form.cleaned_data
        job = ProbeJob.enqueue(user=request.user, queue_name=COLLECT_QUEUE, job_timeout=PROBE_TIMEOUT,
                               source_id=data["source"].pk, credential_id=data["credential"].pk,
                               address=data["address"], platform_id=data["platform"].pk if data["platform"] else None)
        if hasattr(job, "save"):  # what it's doing, for the progress page until the job records its result
            job.data = {"inputs": {"source_id": data["source"].pk, "credential_id": data["credential"].pk,
                                   "address": data["address"],
                                   "platform_id": data["platform"].pk if data["platform"] else None}}
            job.save(update_fields=["data"])
        return redirect("plugins:netbox_drift:onboarding_probe", pk=job.pk)


def _list_url():
    return reverse("plugins:netbox_drift:onboarding_list")


class OnboardProbeView(ConditionalLoginRequiredMixin, View):
    """Step 2: the probe's progress, then what the device reported and the device to create."""
    template_name = "netbox_drift/onboarding_probe.html"

    def _job(self, request, pk):
        from core.models import Job

        from ..jobs import ProbeJob

        # Only the person who started a probe sees it (and can create from it).
        return get_object_or_404(Job, pk=pk, name=ProbeJob.Meta.name, user=request.user)

    def _context(self, request, job, form=None):
        from dcim.models import Platform

        from ..engine import by_address
        from ..forms.onboarding import DeviceFromProbeForm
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
            name = result["hostname"] or request.session.get("drift_onboard_name", "")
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
        from django.shortcuts import render

        _require_by_address(request)
        job = self._job(request, pk)
        return render(request, self.template_name, self._context(request, job))

    def post(self, request, pk):
        from django.core.exceptions import ValidationError
        from django.shortcuts import render

        from ..engine import by_address
        from ..forms.onboarding import DeviceFromProbeForm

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
        from ..models import Credential, DataSource

        if source is None or not DataSource.objects.restrict(request.user, "view").filter(pk=source.pk).exists() \
                or credential is None \
                or not Credential.objects.restrict(request.user, "change").filter(pk=credential.pk).exists():
            raise PermissionDenied
        data = form.cleaned_data
        existing, matched_by = by_address.existing_device(data["serial"], data["name"], context["inputs"]["address"])
        if existing is not None:
            form.add_error(None, f"{existing} already has this {matched_by}. Onboard it from its page instead.")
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
        session = engine.start(device, request.user, extra_sources=[source])
        request.session.pop("drift_onboard_name", None)
        messages.success(request, f"Created {device}. Collecting it now to find the rest.")
        return redirect(session.get_absolute_url())
