from django.contrib import messages
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied
from django.db.models import Count, Q, QuerySet
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views import View

from dcim.models import Device
from utilities.forms import restrict_form_fields
from utilities.request import safe_for_redirect
from utilities.views import ConditionalLoginRequiredMixin

from ..choices import (
    DeviationKindChoices, DeviationStatusChoices, NotificationStatusChoices, SeverityChoices, SnapshotStatusChoices,
)
from ..forms import DriftSettingsForm, EmailSettingsForm
from ..models import (
    AlertRule, ComplianceRule, Credential, DataSource, Deviation, DriftSettings, EmailSettings, NotificationLog,
    Observation, Snapshot,
)


def _require(request, perm):
    if not request.user.has_perm(perm):
        raise PermissionDenied


def _pk(value):
    """An object ID from the query string or a form. Anything that isn't one is an object that doesn't exist: 404."""
    try:
        return int(value)
    except (TypeError, ValueError):
        raise Http404("Not an object ID.") from None


class DataSourceRunView(ConditionalLoginRequiredMixin, View):
    def post(self, request, pk):
        _require(request, "netbox_drift.run_datasource")
        source = get_object_or_404(DataSource.objects.restrict(request.user, "view").restrict(request.user, "run"),
                                   pk=pk)
        if not source.is_builtin:
            messages.warning(request, "External sources push snapshots through the ingestion API.")
            return redirect(source.get_absolute_url())
        from ..jobs import CollectJob

        job = CollectJob.enqueue_for(source, user=request.user)
        messages.success(request, f"Collection queued on the collector queue (job {job.pk}).")
        return redirect(source.get_absolute_url())


class DataSourceTestView(ConditionalLoginRequiredMixin, View):
    def post(self, request, pk):
        _require(request, "netbox_drift.run_datasource")
        source = get_object_or_404(DataSource.objects.restrict(request.user, "view").restrict(request.user, "run"),
                                   pk=pk)
        from ..collectors import test_connection

        ok, message = test_connection(source)
        (messages.success if ok else messages.error)(request, f"Test connection: {message}")
        return redirect(source.get_absolute_url())


class DataSourceTokenView(ConditionalLoginRequiredMixin, View):
    """Generate or rotate the ingestion token. It is shown once and only its hash is stored."""

    def post(self, request, pk):
        _require(request, "netbox_drift.change_datasource")
        source = get_object_or_404(DataSource.objects.restrict(request.user, "change"), pk=pk)
        source.snapshot()
        token = source.generate_token()
        source.save()
        request.session[f"drift_token_{source.pk}"] = token
        messages.warning(request, "A new ingestion token was generated. Copy it now: it will not be shown again.")
        return redirect(source.get_absolute_url())


class CredentialTestView(ConditionalLoginRequiredMixin, View):
    def post(self, request, pk):
        _require(request, "netbox_drift.change_credential")
        credential = get_object_or_404(Credential.objects.restrict(request.user, "change"), pk=pk)
        from ..secrets import test_access

        ok, message = test_access(credential)
        (messages.success if ok else messages.error)(request, f"Secret access: {message}")
        return redirect(credential.get_absolute_url())


class SnapshotReprocessView(ConditionalLoginRequiredMixin, View):
    def post(self, request, pk):
        _require(request, "netbox_drift.change_snapshot")
        snapshot = get_object_or_404(Snapshot.objects.restrict(request.user, "change"), pk=pk)
        if snapshot.status in (SnapshotStatusChoices.OPEN,):
            messages.error(request, "The snapshot is still open (chunked upload not committed).")
            return redirect(snapshot.get_absolute_url())
        from ..ingestion.loader import queue_processing

        Snapshot.objects.filter(pk=snapshot.pk).update(status=SnapshotStatusChoices.QUEUED)
        queue_processing(snapshot, request.user)
        messages.success(request, "Snapshot queued for processing.")
        return redirect(snapshot.get_absolute_url())


class SnapshotDiffView(ConditionalLoginRequiredMixin, View):
    """What changed between two snapshots of the same source, optionally for one device."""

    def get(self, request):
        _require(request, "netbox_drift.view_snapshot")
        from ..engine.snapshotdiff import diff_snapshots

        snapshots = Snapshot.objects.restrict(request.user, "view")
        a = get_object_or_404(snapshots, pk=_pk(request.GET.get("a")))
        b = get_object_or_404(snapshots, pk=_pk(request.GET.get("b")))
        device_id = _pk(request.GET["device"]) if request.GET.get("device") else None
        observations = Observation.objects.restrict(request.user, "view")
        result = diff_snapshots(a, b, device_id=device_id, observations=observations)
        matched = observations.filter(in_snapshot__in=(a, b), obs_type="device",
                                      matched_type=ContentType.objects.get_for_model(Device))
        devices = sorted(((d.pk, str(d)) for d in Device.objects.restrict(request.user, "view").filter(
            pk__in=matched.values("matched_id"))), key=lambda x: x[1])
        return render(request, "netbox_drift/snapshot_diff.html",
                      {"a": a, "b": b, "result": result, "devices": devices, "device_id": device_id})


class ComplianceRunView(ConditionalLoginRequiredMixin, View):
    def post(self, request):
        _require(request, "netbox_drift.change_compliancerule")
        from ..jobs import ComplianceJob

        rule_ids = None  # every rule
        if request.POST.get("rule"):
            rules = ComplianceRule.objects.restrict(request.user, "change")
            rule_ids = [get_object_or_404(rules, pk=_pk(request.POST["rule"])).pk]
        job = ComplianceJob.enqueue(user=request.user, rule_ids=rule_ids)
        messages.success(request, f"Compliance evaluation queued (job {job.pk}).")
        url = request.POST.get("return_url")
        return redirect(url if url and safe_for_redirect(url) else
                        reverse("plugins:netbox_drift:compliancerule_list"))


class AlertRuleTestView(ConditionalLoginRequiredMixin, View):
    def post(self, request, pk):
        _require(request, "netbox_drift.test_alertrule")
        rule = get_object_or_404(AlertRule.objects.restrict(request.user, "view").restrict(request.user, "test"),
                                 pk=pk)
        from ..alerts.dispatch import send_rule_test

        try:
            log = send_rule_test(rule, request.user)
        except ValueError as exc:
            messages.error(request, str(exc))
            return redirect(rule.get_absolute_url())
        if log.status == "sent":
            messages.success(request, "Test alert sent to your email address.")
        else:
            messages.error(request, f"Test alert not delivered: {log.error}")
        return redirect(rule.get_absolute_url())


class AlertRuleSendDigestView(ConditionalLoginRequiredMixin, View):
    def post(self, request, pk):
        _require(request, "netbox_drift.change_alertrule")
        rule = get_object_or_404(AlertRule.objects.restrict(request.user, "change"), pk=pk)
        from ..alerts.dispatch import send_digest

        logs = send_digest(rule, force=True)
        messages.success(request, f"Digest sent: {len(logs)} message(s). The next scheduled digest still covers "
                                  f"the same period.")
        return redirect(rule.get_absolute_url())


class NotificationRetryView(ConditionalLoginRequiredMixin, View):
    def post(self, request, pk):
        _require(request, "netbox_drift.change_notificationlog")
        log = get_object_or_404(NotificationLog.objects.restrict(request.user, "change"), pk=pk)
        # The page only shows Retry for these; a sent or skipped message must not go out (again).
        if log.status not in (NotificationStatusChoices.FAILED, NotificationStatusChoices.RETRYING):
            messages.warning(request, f"Not sent: this message is {log.get_status_display().lower()}.")
            return redirect(log.get_absolute_url())
        from ..alerts.delivery import send_message

        log.attempts = 0
        ok = send_message(log)
        (messages.success if ok else messages.error)(request, "Sent." if ok else f"Failed: {log.error}")
        return redirect(log.get_absolute_url())


class SingletonEditView(ConditionalLoginRequiredMixin, View):
    model = None
    form_class = None
    template_name = "netbox_drift/settings_form.html"
    title = ""

    def _perm(self, request, action):
        _require(request, f"netbox_drift.{action}_{self.model._meta.model_name}")

    def get(self, request):
        self._perm(request, "view")
        instance = self.model.load()
        return render(request, self.template_name, self.context(
            request, self.restrict(self.form_class(instance=instance), request.user), instance))

    def post(self, request):
        self._perm(request, "change")
        instance = self.model.load()
        instance.snapshot()
        form = self.restrict(self.form_class(request.POST, instance=instance), request.user)
        if form.is_valid():
            form.save()
            messages.success(request, f"{self.title} saved.")
            return redirect(request.path)
        return render(request, self.template_name, self.context(request, form, instance))

    @staticmethod
    def restrict(form, user):
        """
        Offer only objects the user may view, as NetBox's own edit views do, plus the ones already saved: this page
        always posts every field, so leaving those out would drop them from the settings unnoticed.
        """
        saved = {}
        for name, field in form.fields.items():
            if hasattr(field, "queryset"):
                key, value = field.to_field_name or "pk", form.get_initial_for_field(field, name)
                values = value if isinstance(value, (list, tuple, QuerySet)) else [value]
                saved[name] = field.queryset.filter(
                    **{f"{key}__in": [getattr(v, key, v) for v in values if v not in (None, "")]})
        restrict_form_fields(form, user)
        for name, objects in saved.items():
            field = form.fields[name]
            field.queryset = field.queryset.model.objects.filter(
                Q(pk__in=field.queryset.values("pk")) | Q(pk__in=objects.values("pk")))
        return form

    def context(self, request, form, instance):
        return {"form": form, "object": instance, "title": self.title}


class EmailSettingsView(SingletonEditView):
    model = EmailSettings
    form_class = EmailSettingsForm
    title = "Email settings"

    def context(self, request, form, instance):
        context = super().context(request, form, instance)
        context["test_url"] = reverse("plugins:netbox_drift:emailsettings_test")
        return context


class EmailSettingsTestView(ConditionalLoginRequiredMixin, View):
    def post(self, request):
        _require(request, "netbox_drift.test_emailsettings")
        from ..alerts.delivery import send_test
        from ..alerts.recipients import valid_email

        recipient = request.user.email
        if not valid_email(recipient):
            messages.error(request, "Your NetBox user has no valid email address to send the test to.")
        else:
            try:
                send_test(EmailSettings.load(), recipient)
                messages.success(request, "Test email sent to your address.")
            except Exception as exc:
                messages.error(request, f"Test email failed: {exc}")
        return redirect("plugins:netbox_drift:emailsettings")


class DriftSettingsView(SingletonEditView):
    model = DriftSettings
    form_class = DriftSettingsForm
    title = "Drift settings"
    template_name = "netbox_drift/drift_settings.html"

    def context(self, request, form, instance):
        from ..alerts.system import recipient_problems

        context = super().context(request, form, instance)
        context["credential_alert_problems"] = recipient_problems(instance, "credential")
        context["source_alert_problems"] = recipient_problems(instance, "source")
        return context


class SystemAlertTestView(ConditionalLoginRequiredMixin, View):
    """Send a credential reminder or data source error email, built from current data, to the requesting user."""

    def post(self, request, kind):
        _require(request, "netbox_drift.change_driftsettings")
        from ..alerts.system import send_test

        try:
            log = send_test(kind, request.user)
        except ValueError as exc:
            messages.error(request, str(exc))
        else:
            if log.status == "sent":
                messages.success(request, f"Test email sent to {log.recipient}.")
            else:
                messages.error(request, f"Test email failed: {log.error}")
        return redirect("plugins:netbox_drift:settings")


class OverviewView(ConditionalLoginRequiredMixin, View):
    def get(self, request):
        _require(request, "netbox_drift.view_deviation")
        from ..widgets import trend_points

        qs = Deviation.objects.restrict(request.user, "view")
        active = qs.filter(status__in=(DeviationStatusChoices.OPEN, DeviationStatusChoices.ACKNOWLEDGED,
                                       DeviationStatusChoices.STALE, DeviationStatusChoices.APPLIED_PENDING),
                           informational=False)
        by_severity = dict(active.values_list("severity").annotate(n=Count("pk")))
        by_kind = dict(active.values_list("kind").annotate(n=Count("pk")))
        by_status = dict(qs.values_list("status").annotate(n=Count("pk")))
        sources = DataSource.objects.restrict(request.user, "view").annotate(
            open=Count("deviations", filter=Q(deviations__in=qs), distinct=True))
        top_sites = active.exclude(site=None).values("site__name", "site_id").annotate(n=Count("pk")).order_by("-n")[:5]
        top_devices = active.exclude(device=None).values("device__name", "device_id").annotate(
            n=Count("pk")).order_by("-n")[:5]
        return render(request, "netbox_drift/overview.html", {
            "severity_rows": [(v, label, c, by_severity.get(v, 0)) for v, label, c in reversed(SeverityChoices.CHOICES)],
            "kind_rows": [(v, label, c, by_kind.get(v, 0)) for v, label, c in DeviationKindChoices.CHOICES],
            "status_rows": [(v, label, c, by_status.get(v, 0)) for v, label, c in DeviationStatusChoices.CHOICES],
            "total_active": active.count(), "sources": sources, "top_sites": top_sites, "top_devices": top_devices,
            "points": trend_points(request.user), "rules": ComplianceRule.objects.restrict(request.user, "view").filter(enabled=True).count(),
        })
