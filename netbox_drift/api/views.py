from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.shortcuts import get_object_or_404
from rest_framework import status
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from netbox.api.viewsets import NetBoxModelViewSet, NetBoxReadOnlyModelViewSet

from .. import filtersets
from ..choices import RemediationStatusChoices, RemediationTargetChoices
from ..models import (
    AlertRecipient, AlertRule, CheckDefinition, ComplianceRule, Credential, CredentialAssignment, DataSource,
    Deviation, DeviationEvent, DriftSettings, EmailSettings, NotificationLog, Observation, RemediationRun,
    DnsDomainRule, ObjectIdentity, Onboarding,
    RelationRule, SiteMapping, Snapshot, SourceOfTruth, SSHSession, Suppression,
    SystemAlertIssue,
)
from . import serializers as s


def _require(request, perm, write=True):
    if not request.user.has_perm(perm):
        raise PermissionDenied(f"Missing permission {perm}.")
    if write and getattr(request.auth, "write_enabled", True) is False:
        raise PermissionDenied("This API token is read-only.")


class DataSourceViewSet(NetBoxModelViewSet):
    queryset = DataSource.objects.prefetch_related("scope_sites", "scope_regions", "scope_tags", "tags")
    serializer_class = s.DataSourceSerializer
    filterset_class = filtersets.DataSourceFilterSet

    @action(detail=True, methods=["post"], url_path="rotate-token", permission_classes=[IsAuthenticated])
    def rotate_token(self, request, pk):
        _require(request, "netbox_drift.change_datasource")
        source = get_object_or_404(DataSource.objects.restrict(request.user, "change"), pk=pk)
        if source.is_builtin:
            raise ValidationError("Built-in sources do not use ingestion tokens.")
        source.snapshot()
        token = source.generate_token()
        source.save()
        return Response({"token": token, "note": "Store this token now; it cannot be retrieved again."},
                        status=status.HTTP_201_CREATED)

    @action(detail=True, methods=["post"], permission_classes=[IsAuthenticated])
    def run(self, request, pk):
        _require(request, "netbox_drift.run_datasource")
        source = get_object_or_404(DataSource.objects.restrict(request.user, "view"), pk=pk)
        if not source.is_builtin:
            raise ValidationError("External sources push data through the ingestion API.")
        from ..jobs import CollectJob

        job = CollectJob.enqueue_for(source, user=request.user)
        return Response({"job_id": job.pk, "job_url": job.get_absolute_url()}, status=status.HTTP_202_ACCEPTED)

    @action(detail=True, methods=["post"], url_path="test-connection", permission_classes=[IsAuthenticated])
    def test_connection(self, request, pk):
        _require(request, "netbox_drift.run_datasource")
        source = get_object_or_404(DataSource.objects.restrict(request.user, "view"), pk=pk)
        from ..collectors import test_connection

        ok, message = test_connection(source)
        return Response({"success": ok, "message": message})


class SiteMappingViewSet(NetBoxModelViewSet):
    queryset = SiteMapping.objects.select_related("data_source", "site")
    serializer_class = s.SiteMappingSerializer
    filterset_class = filtersets.SiteMappingFilterSet


class RelationRuleViewSet(NetBoxModelViewSet):
    queryset = RelationRule.objects.select_related("data_source", "site", "tenant", "role", "platform")
    serializer_class = s.RelationRuleSerializer
    filterset_class = filtersets.RelationRuleFilterSet


class DnsDomainRuleViewSet(NetBoxModelViewSet):
    queryset = DnsDomainRule.objects.select_related("data_source").prefetch_related("prefixes", "ip_ranges", "sites")
    serializer_class = s.DnsDomainRuleSerializer
    filterset_class = filtersets.DnsDomainRuleFilterSet


class ObjectIdentityViewSet(NetBoxReadOnlyModelViewSet):
    """Read-only: identities are written by applied fixes and unlinked from the object identity page."""

    queryset = ObjectIdentity.objects.select_related("object_type", "data_source", "recorded_by")
    serializer_class = s.ObjectIdentitySerializer
    filterset_class = filtersets.ObjectIdentityFilterSet


class CredentialViewSet(NetBoxModelViewSet):
    queryset = Credential.objects.all()
    serializer_class = s.CredentialSerializer
    filterset_class = filtersets.CredentialFilterSet

    @action(detail=True, methods=["post"], url_path="test-access", permission_classes=[IsAuthenticated])
    def test_access(self, request, pk):
        _require(request, "netbox_drift.change_credential", write=False)
        credential = get_object_or_404(Credential.objects.restrict(request.user, "change"), pk=pk)
        from ..secrets import test_access

        ok, message = test_access(credential)
        return Response({"success": ok, "message": message})


class CredentialAssignmentViewSet(NetBoxModelViewSet):
    queryset = CredentialAssignment.objects.select_related("credential", "scope_type")
    serializer_class = s.CredentialAssignmentSerializer
    filterset_class = filtersets.CredentialAssignmentFilterSet


class SnapshotViewSet(NetBoxReadOnlyModelViewSet):
    queryset = Snapshot.objects.select_related("data_source")
    serializer_class = s.SnapshotSerializer
    filterset_class = filtersets.SnapshotFilterSet


class ObservationViewSet(NetBoxReadOnlyModelViewSet):
    queryset = Observation.objects.select_related("in_snapshot", "matched_type")
    serializer_class = s.ObservationSerializer
    filterset_class = filtersets.ObservationFilterSet


class CheckDefinitionViewSet(NetBoxModelViewSet):
    """Built-in checks: read and change their settings; they can't be created or deleted."""

    queryset = CheckDefinition.objects.all()
    http_method_names = ["get", "put", "patch", "head", "options"]
    serializer_class = s.CheckDefinitionSerializer
    filterset_class = filtersets.CheckDefinitionFilterSet


class ComplianceRuleViewSet(NetBoxModelViewSet):
    queryset = ComplianceRule.objects.all()
    serializer_class = s.ComplianceRuleSerializer
    filterset_class = filtersets.ComplianceRuleFilterSet


class DeviationViewSet(NetBoxModelViewSet):
    queryset = Deviation.objects.select_related("check_definition", "netbox_object_type").prefetch_related(
        "data_sources", "tags")
    serializer_class = s.DeviationSerializer
    filterset_class = filtersets.DeviationFilterSet
    # No DELETE: the next snapshot would detect the deviation again, without its history. Use dismiss or suppress.
    http_method_names = ["get", "patch", "post", "head", "options"]

    def create(self, request, *args, **kwargs):
        raise ValidationError("Deviations are created by snapshot processing, not directly.")

    def _deviation(self, request, pk, action_name):
        return get_object_or_404(Deviation.objects.restrict(request.user, action_name), pk=pk)

    @action(detail=True, methods=["post"], permission_classes=[IsAuthenticated])
    def acknowledge(self, request, pk):
        _require(request, "netbox_drift.change_deviation")
        deviation = self._deviation(request, pk, "change")
        payload = s.AcknowledgeSerializer(data=request.data)
        payload.is_valid(raise_exception=True)
        assigned = None
        if payload.validated_data.get("assigned_to"):
            assigned = get_object_or_404(get_user_model(), pk=payload.validated_data["assigned_to"])
        from ..views.deviations import apply_action

        apply_action(deviation, "acknowledge", request.user, payload.validated_data.get("note", ""),
                     assigned_to=assigned)
        deviation.refresh_from_db()
        return Response(s.DeviationSerializer(deviation, context={"request": request}).data)

    @action(detail=True, methods=["post"], permission_classes=[IsAuthenticated])
    def dismiss(self, request, pk):
        _require(request, "netbox_drift.change_deviation")
        deviation = self._deviation(request, pk, "change")
        payload = s.DismissSerializer(data=request.data)
        payload.is_valid(raise_exception=True)
        from ..views.deviations import apply_action

        apply_action(deviation, "dismiss", request.user, payload.validated_data["note"])
        deviation.refresh_from_db()
        return Response(s.DeviationSerializer(deviation, context={"request": request}).data)

    def _run(self, request, deviations, payload, inputs):
        from .. import branching
        from ..remediation.apply import ApplyError, create_run, execute_run, should_background

        _require(request, "netbox_drift.apply_deviation")
        target = payload.get("target")
        if branching.enabled() and not target:
            raise ValidationError({"target": "netbox-branching is installed: choose 'live' or 'branch'."})
        try:
            run = create_run(request.user, deviations, target=target or RemediationTargetChoices.LIVE,
                             branch_id=payload.get("branch_id"), branch_name=payload.get("branch_name") or "",
                             dry_run=payload.get("dry_run", False), inputs=inputs)
        except (ApplyError, DjangoPermissionDenied) as exc:
            raise ValidationError(str(exc))
        if should_background(run):
            from ..jobs import RemediationJob

            job = RemediationJob.enqueue(instance=run, user=request.user, run_id=run.pk)
            run.job_id = job.pk
            run.save(update_fields=["job_id"])
            return Response(s.RemediationRunSerializer(run, context={"request": request}).data,
                            status=status.HTTP_202_ACCEPTED)
        execute_run(run, request=request._request)
        code = status.HTTP_200_OK if run.status != RemediationStatusChoices.FAILED else status.HTTP_409_CONFLICT
        return Response(s.RemediationRunSerializer(run, context={"request": request}).data, status=code)

    @action(detail=True, methods=["post"], permission_classes=[IsAuthenticated])
    def apply(self, request, pk):
        payload = s.ApplySerializer(data=request.data)
        payload.is_valid(raise_exception=True)
        _require(request, "netbox_drift.apply_deviation")
        deviation = self._deviation(request, pk, "apply")
        return self._run(request, [deviation], payload.validated_data,
                         {str(deviation.pk): payload.validated_data.get("inputs") or {}})

    @action(detail=False, methods=["post"], url_path="bulk-apply", permission_classes=[IsAuthenticated])
    def bulk_apply(self, request):
        payload = s.BulkApplySerializer(data=request.data)
        payload.is_valid(raise_exception=True)
        _require(request, "netbox_drift.apply_deviation")
        ids = payload.validated_data["deviations"]
        deviations = list(Deviation.objects.restrict(request.user, "apply").filter(pk__in=ids))
        missing = set(ids) - {d.pk for d in deviations}
        if missing:
            raise ValidationError({"deviations": f"Not found or not permitted: {sorted(missing)}"})
        inputs = {str(k): v for k, v in (payload.validated_data.get("inputs") or {}).items()}
        return self._run(request, deviations, payload.validated_data, inputs)


class DeviationEventViewSet(NetBoxReadOnlyModelViewSet):
    queryset = DeviationEvent.objects.select_related("deviation", "user")
    serializer_class = s.DeviationEventSerializer
    filterset_class = filtersets.DeviationEventFilterSet


class SuppressionViewSet(NetBoxModelViewSet):
    queryset = Suppression.objects.all()
    serializer_class = s.SuppressionSerializer
    filterset_class = filtersets.SuppressionFilterSet

    def perform_create(self, serializer):
        super().perform_create(serializer)
        from ..engine.lifecycle import refresh_suppressions

        refresh_suppressions()


class AlertRuleViewSet(NetBoxModelViewSet):
    queryset = AlertRule.objects.prefetch_related("recipients", "tags")
    serializer_class = s.AlertRuleSerializer
    filterset_class = filtersets.AlertRuleFilterSet

    @action(detail=True, methods=["post"], url_path="send-test", permission_classes=[IsAuthenticated])
    def send_test(self, request, pk):
        _require(request, "netbox_drift.test_alertrule", write=False)
        rule = get_object_or_404(AlertRule.objects.restrict(request.user, "view"), pk=pk)
        from ..alerts.dispatch import send_rule_test

        try:
            log = send_rule_test(rule, request.user)
        except ValueError as exc:
            raise ValidationError(str(exc))
        return Response(s.NotificationLogSerializer(log, context={"request": request}).data)


class AlertRecipientViewSet(NetBoxModelViewSet):
    queryset = AlertRecipient.objects.select_related("rule")
    serializer_class = s.AlertRecipientSerializer
    filterset_class = filtersets.AlertRecipientFilterSet


class NotificationLogViewSet(NetBoxReadOnlyModelViewSet):
    queryset = NotificationLog.objects.select_related("rule")
    serializer_class = s.NotificationLogSerializer
    filterset_class = filtersets.NotificationLogFilterSet


class SystemAlertIssueViewSet(NetBoxReadOnlyModelViewSet):
    queryset = SystemAlertIssue.objects.select_related("credential", "data_source")
    serializer_class = s.SystemAlertIssueSerializer
    filterset_class = filtersets.SystemAlertIssueFilterSet


class SourceOfTruthViewSet(NetBoxReadOnlyModelViewSet):
    queryset = SourceOfTruth.objects.select_related("primary", "fallback")
    serializer_class = s.SourceOfTruthSerializer


class SSHSessionViewSet(NetBoxReadOnlyModelViewSet):
    queryset = SSHSession.objects.select_related("data_source", "in_snapshot", "device", "credential")
    serializer_class = s.SSHSessionSerializer
    filterset_class = filtersets.SSHSessionFilterSet


class RemediationRunViewSet(NetBoxReadOnlyModelViewSet):
    queryset = RemediationRun.objects.select_related("user")
    serializer_class = s.RemediationRunSerializer
    filterset_class = filtersets.RemediationRunFilterSet


class OnboardingViewSet(NetBoxReadOnlyModelViewSet):
    """
    Onboarding sessions. Start one for a device or VM with POST start/; collect again or close with the actions.
    Fixes are applied with the deviation endpoints (or remediation runs), as anywhere else.
    """
    queryset = Onboarding.objects.select_related("device", "virtual_machine", "created_by").prefetch_related(
        "extra_sources", "snapshots", "tags")
    serializer_class = s.OnboardingSerializer
    filterset_class = filtersets.OnboardingFilterSet

    def _respond(self, request, session, code=status.HTTP_202_ACCEPTED):
        session.refresh_from_db()
        return Response(s.OnboardingSerializer(session, context={"request": request}).data, status=code)

    @action(detail=False, methods=["post"], permission_classes=[IsAuthenticated])
    def start(self, request):
        from dcim.models import Device
        from virtualization.models import VirtualMachine

        from ..engine import onboarding as engine

        _require(request, "netbox_drift.add_onboarding")
        payload = s.OnboardingStartSerializer(data=request.data)
        payload.is_valid(raise_exception=True)
        model, pk = (Device, payload.validated_data["device"]) if payload.validated_data.get("device") \
            else (VirtualMachine, payload.validated_data["virtual_machine"])
        obj = get_object_or_404(model.objects.restrict(request.user, "view"), pk=pk)
        return self._respond(request, engine.start(obj, request.user))

    @action(detail=True, methods=["post"], permission_classes=[IsAuthenticated])
    def collect(self, request, pk):
        from ..engine import onboarding as engine

        _require(request, "netbox_drift.change_onboarding")
        session = get_object_or_404(Onboarding.objects.restrict(request.user, "change"), pk=pk)
        if session.is_running:
            raise ValidationError("A collection is already running.")
        if not session.is_active:
            session.finished = None
        engine.queue_round(session, request.user)
        return self._respond(request, session)

    @action(detail=True, methods=["post"], permission_classes=[IsAuthenticated])
    def close(self, request, pk):
        from ..engine import onboarding as engine

        _require(request, "netbox_drift.change_onboarding")
        session = get_object_or_404(Onboarding.objects.restrict(request.user, "change"), pk=pk)
        engine.close(session, request.user)
        return self._respond(request, session, status.HTTP_200_OK)


class EmailSettingsViewSet(NetBoxModelViewSet):
    queryset = EmailSettings.objects.order_by("pk")
    serializer_class = s.EmailSettingsSerializer
    http_method_names = ["get", "patch", "head", "options"]


class DriftSettingsViewSet(NetBoxModelViewSet):
    queryset = DriftSettings.objects.order_by("pk")
    serializer_class = s.DriftSettingsSerializer
    http_method_names = ["get", "patch", "head", "options"]
