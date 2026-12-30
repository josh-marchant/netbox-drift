import datetime

import django_filters
from django.contrib.auth import get_user_model
from django.db.models import Q
from django.utils import timezone

from dcim.models import Device, DeviceRole, Region, Site
from ipam.models import VRF
from netbox.filtersets import NetBoxModelFilterSet
from tenancy.models import Tenant
from virtualization.models import VirtualMachine

from .choices import (
    AlertModeChoices, CredentialTypeChoices, DataSourceTypeChoices, DeviationKindChoices, DeviationStatusChoices,
    NotificationStatusChoices, ObservationTypeChoices, RemediationStatusChoices,
    RemediationTargetChoices,
    RelationFieldChoices, RelationMatchChoices, SecretBackendChoices, SeverityChoices, SnapshotStatusChoices,
    SSHSessionPurposeChoices, SSHSessionStatusChoices, SystemAlertCategoryChoices,
)
from .engine.discovered import TABS as DISCOVERED_TABS, discovered_queryset
from .models import (
    AlertRecipient, AlertRule, CheckDefinition, ComplianceRule, Credential, CredentialAssignment, DataSource,
    Deviation, DeviationEvent, DnsDomainRule, NotificationLog, ObjectIdentity, Observation,
    RelationRule, RemediationRun,
    SiteMapping, Snapshot, SSHSession, Suppression, SystemAlertIssue, VNetMapping,
)

User = get_user_model()


def filter_data(params):
    """
    A stored filter ({"role": [3], "has_oob_ip": ["true"]}, as the filter fields and "Other filters" save it) as
    filterset data. A QueryDict, as in a NetBox list URL: multi-value filters get every value and single-value ones
    (booleans, ...) the last, where a plain dict would hand a list to a boolean filter and fail.
    """
    from django.http import QueryDict

    data = QueryDict(mutable=True)
    for key, value in (params or {}).items():
        data.setlist(key, [str(v) for v in value] if isinstance(value, (list, tuple)) else [str(value)])
    return data


class DataSourceFilterSet(NetBoxModelFilterSet):
    type = django_filters.MultipleChoiceFilter(choices=DataSourceTypeChoices)

    class Meta:
        model = DataSource
        fields = ("id", "name", "type", "enabled", "authoritative", "priority", "schedule_type")

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(description__icontains=value))


class SiteMappingFilterSet(NetBoxModelFilterSet):
    data_source_id = django_filters.ModelMultipleChoiceFilter(queryset=DataSource.objects.all())
    site_id = django_filters.ModelMultipleChoiceFilter(queryset=Site.objects.all())
    mapped = django_filters.BooleanFilter(field_name="site", lookup_expr="isnull", exclude=True)

    class Meta:
        model = SiteMapping
        fields = ("id", "external_id", "external_name")

    def search(self, queryset, name, value):
        return queryset.filter(Q(external_name__icontains=value) | Q(external_id__icontains=value))


class VNetMappingFilterSet(NetBoxModelFilterSet):
    data_source_id = django_filters.ModelMultipleChoiceFilter(queryset=DataSource.objects.all())
    vrf_id = django_filters.ModelMultipleChoiceFilter(queryset=VRF.objects.all())
    mapped = django_filters.BooleanFilter(field_name="vrf", lookup_expr="isnull", exclude=True)

    class Meta:
        model = VNetMapping
        fields = ("id", "external_id", "external_name")

    def search(self, queryset, name, value):
        return queryset.filter(Q(external_name__icontains=value) | Q(external_id__icontains=value) |
                               Q(vrf__name__icontains=value))


class DnsDomainRuleFilterSet(NetBoxModelFilterSet):
    data_source_id = django_filters.ModelMultipleChoiceFilter(queryset=DataSource.objects.all())

    class Meta:
        model = DnsDomainRule
        fields = ("id", "domain", "weight")

    def search(self, queryset, name, value):
        return queryset.filter(Q(domain__icontains=value) | Q(description__icontains=value))


class RelationRuleFilterSet(NetBoxModelFilterSet):
    data_source_id = django_filters.ModelMultipleChoiceFilter(queryset=DataSource.objects.all())
    field = django_filters.MultipleChoiceFilter(choices=RelationFieldChoices)
    match_on = django_filters.MultipleChoiceFilter(choices=RelationMatchChoices)

    class Meta:
        model = RelationRule
        fields = ("id", "pattern", "weight")

    def search(self, queryset, name, value):
        return queryset.filter(Q(pattern__icontains=value) | Q(description__icontains=value))


class ObjectIdentityFilterSet(NetBoxModelFilterSet):
    data_source_id = django_filters.ModelMultipleChoiceFilter(queryset=DataSource.objects.all())
    object_type_id = django_filters.NumberFilter(field_name="object_type_id")
    pending = django_filters.BooleanFilter(field_name="branch_id", lookup_expr="isnull", exclude=True)

    class Meta:
        model = ObjectIdentity
        fields = ("id", "object_id", "external_id")

    def search(self, queryset, name, value):
        return queryset.filter(Q(external_id__icontains=value) | Q(branch_name__icontains=value))


class CredentialFilterSet(NetBoxModelFilterSet):
    type = django_filters.MultipleChoiceFilter(choices=CredentialTypeChoices)
    backend = django_filters.MultipleChoiceFilter(choices=SecretBackendChoices)
    rotation_due_before = django_filters.DateFilter(field_name="rotation_due", lookup_expr="lte")
    # The credentials a data source can use, by its type or its ID (credential pickers follow the form's own field).
    for_source_type = django_filters.ChoiceFilter(choices=DataSourceTypeChoices, method="usable_by_type")
    for_source_id = django_filters.ModelChoiceFilter(queryset=DataSource.objects.all(), method="usable_by_source")

    class Meta:
        model = Credential
        fields = ("id", "name", "type", "backend", "username")

    def usable_by_type(self, queryset, name, value):
        return queryset.filter(type__in=CredentialTypeChoices.FOR_SOURCE.get(value, ())) if value else queryset

    def usable_by_source(self, queryset, name, value):
        return self.usable_by_type(queryset, name, value.type) if value else queryset

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(description__icontains=value) |
                               Q(username__icontains=value))


class CredentialAssignmentFilterSet(NetBoxModelFilterSet):
    credential_id = django_filters.ModelMultipleChoiceFilter(queryset=Credential.objects.all())

    class Meta:
        model = CredentialAssignment
        fields = ("id", "scope_type", "scope_id", "priority")

    def search(self, queryset, name, value):
        return queryset.filter(credential__name__icontains=value)


class SnapshotFilterSet(NetBoxModelFilterSet):
    data_source_id = django_filters.ModelMultipleChoiceFilter(queryset=DataSource.objects.all())
    status = django_filters.MultipleChoiceFilter(choices=SnapshotStatusChoices)

    class Meta:
        model = Snapshot
        fields = ("id", "status", "complete", "idempotency_key")

    def search(self, queryset, name, value):
        return queryset.filter(Q(idempotency_key__icontains=value) | Q(data_source__name__icontains=value))


class ObservationFilterSet(NetBoxModelFilterSet):
    snapshot_id = django_filters.ModelMultipleChoiceFilter(queryset=Snapshot.objects.all(), field_name="in_snapshot")
    obs_type = django_filters.MultipleChoiceFilter(choices=ObservationTypeChoices)
    matched = django_filters.BooleanFilter(field_name="matched_id", lookup_expr="isnull", exclude=True)

    class Meta:
        model = Observation
        fields = ("id", "obs_type", "match_method", "matched_type", "matched_id", "ref")

    def search(self, queryset, name, value):
        return queryset.filter(key_str__icontains=value)


class CheckDefinitionFilterSet(NetBoxModelFilterSet):
    object_type = django_filters.MultipleChoiceFilter(choices=ObservationTypeChoices)
    kind = django_filters.MultipleChoiceFilter(choices=DeviationKindChoices)
    default_severity = django_filters.MultipleChoiceFilter(choices=SeverityChoices)
    area = django_filters.MultipleChoiceFilter(choices=lambda: _check_areas(), method="filter_area")

    class Meta:
        model = CheckDefinition
        fields = ("id", "name", "slug", "enabled", "builtin")

    def search(self, queryset, name, value):
        # Also finds a check by its explanation or a compared field ("MTU" finds Interface settings differ).
        from .engine.catalogue import CATALOGUE

        needle = value.strip().lower()
        slugs = [slug for slug, spec in CATALOGUE.items()
                 if needle in spec.get("explain", "").lower()
                 or any(needle in str(f.get("label", "")).lower() for f in spec.get("fields", []))]
        return queryset.filter(Q(name__icontains=value) | Q(description__icontains=value) | Q(slug__in=slugs))

    def filter_area(self, queryset, name, value):
        from .engine.catalogue import CATALOGUE

        return queryset.filter(builtin=True, slug__in=[s for s, spec in CATALOGUE.items() if spec["area"] in value])


def _check_areas():
    from .engine.catalogue import AREAS

    return AREAS


class ComplianceRuleFilterSet(NetBoxModelFilterSet):
    severity = django_filters.MultipleChoiceFilter(choices=SeverityChoices)

    class Meta:
        model = ComplianceRule
        fields = ("id", "name", "enabled", "builtin", "condition_type", "rule", "object_type")

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(description__icontains=value))


STATE_CHOICES = (
    ("attention", "Needs attention (open, stale)"),
    ("acknowledged", "Acknowledged"),
    ("open", "Open issues (open, acknowledged, stale)"),
    ("fixed", "Applied or resolved"),
    ("all", "All"),
)


class DeviationFilterSet(NetBoxModelFilterSet):
    kind = django_filters.MultipleChoiceFilter(choices=DeviationKindChoices)
    status = django_filters.MultipleChoiceFilter(choices=DeviationStatusChoices)
    severity = django_filters.MultipleChoiceFilter(choices=SeverityChoices)
    min_severity = django_filters.ChoiceFilter(choices=SeverityChoices, method="filter_min_severity",
                                               label="Minimum severity")
    active = django_filters.BooleanFilter(method="filter_active", label="Active")
    state = django_filters.ChoiceFilter(choices=STATE_CHOICES, method="filter_state", label="Show")
    check_id = django_filters.ModelMultipleChoiceFilter(field_name="check_definition",
                                                        queryset=CheckDefinition.objects.all(), label="Check")
    compliance_rule_id = django_filters.ModelMultipleChoiceFilter(queryset=ComplianceRule.objects.all())
    data_source_id = django_filters.ModelMultipleChoiceFilter(field_name="data_sources",
                                                              queryset=DataSource.objects.all(), label="Source")
    site_id = django_filters.ModelMultipleChoiceFilter(queryset=Site.objects.all(), label="Site")
    site = django_filters.ModelMultipleChoiceFilter(field_name="site__slug", queryset=Site.objects.all(),
                                                    to_field_name="slug", label="Site (slug)")
    region_id = django_filters.ModelMultipleChoiceFilter(queryset=Region.objects.all(), method="filter_region",
                                                         label="Region")
    tenant_id = django_filters.ModelMultipleChoiceFilter(queryset=Tenant.objects.all(), label="Tenant")
    role_id = django_filters.ModelMultipleChoiceFilter(queryset=DeviceRole.objects.all(), label="Device role")
    device_id = django_filters.ModelMultipleChoiceFilter(queryset=Device.objects.all(), label="Device")
    virtual_machine_id = django_filters.ModelMultipleChoiceFilter(queryset=VirtualMachine.objects.all(),
                                                                  label="Virtual machine")
    assigned_to_id = django_filters.ModelMultipleChoiceFilter(queryset=User.objects.all(), label="Assigned to")
    suppression_id = django_filters.ModelMultipleChoiceFilter(queryset=Suppression.objects.all(),
                                                              label="Suppressed by")
    netbox_object_type_id = django_filters.NumberFilter()
    netbox_object_id = django_filters.NumberFilter()
    min_age_hours = django_filters.NumberFilter(method="filter_min_age", label="Older than (hours)")
    max_age_hours = django_filters.NumberFilter(method="filter_max_age", label="Newer than (hours)")
    first_seen = django_filters.DateTimeFromToRangeFilter()
    last_seen = django_filters.DateTimeFromToRangeFilter()
    status_changed = django_filters.DateTimeFromToRangeFilter()
    alert_rule = django_filters.NumberFilter(method="filter_alert_rule", label="Matched by alert rule")
    has_fix = django_filters.BooleanFilter(field_name="proposed_change", lookup_expr="isnull", exclude=True,
                                           label="Has a fix")
    no_parent = django_filters.BooleanFilter(method="filter_no_parent", label="Not on a device or VM")
    depends_on_id = django_filters.ModelMultipleChoiceFilter(queryset=Deviation.objects.all(),
                                                             label="Builds on the fix of")
    dependents = django_filters.ChoiceFilter(
        choices=(("hide", "Hide dependent fixes"), ("include", "Include dependent fixes"),
                 ("only", "Only dependent fixes")), method="filter_dependents", label="Dependent fixes")
    # A tab of the Discovered page: its bulk buttons' "select all matching" is resolved through this filterset.
    discovered = django_filters.ChoiceFilter(
        choices=[(tab.key, tab.label) for tab in DISCOVERED_TABS.values()], method="filter_discovered",
        label="Discovered, not in NetBox")

    class Meta:
        model = Deviation
        fields = ("id", "kind", "status", "severity", "object_type", "field", "flapping", "informational",
                  "fingerprint", "branch_name")

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(message__icontains=value) | Q(key_str__icontains=value) |
                               Q(field__icontains=value))

    def filter_alert_rule(self, queryset, name, value):
        """Deviations an alert rule's filters match (links in alert emails use this)."""
        from .alerts.dispatch import rule_queryset
        from .models import AlertRule

        rule = AlertRule.objects.filter(pk=value).first()
        if rule is None:
            return queryset.none()
        return queryset.filter(pk__in=rule_queryset(rule).values("pk"))

    def filter_min_severity(self, queryset, name, value):
        floor = SeverityChoices.RANK.get(value, 0)
        return queryset.filter(severity__in=[s for s, r in SeverityChoices.RANK.items() if r >= floor])

    def filter_state(self, queryset, name, value):
        if value == "attention":
            return queryset.filter(status__in=DeviationStatusChoices.UNHANDLED)
        if value == "acknowledged":
            return queryset.filter(status=DeviationStatusChoices.ACKNOWLEDGED)
        if value == "open":
            return queryset.filter(status__in=DeviationStatusChoices.OUTSTANDING)
        if value == "fixed":
            return queryset.filter(status__in=DeviationStatusChoices.FIXED)
        return queryset

    def filter_active(self, queryset, name, value):
        if value is None:
            return queryset
        method = queryset.filter if value else queryset.exclude
        return method(status__in=DeviationStatusChoices.ACTIVE)

    def filter_no_parent(self, queryset, name, value):
        if value is None:
            return queryset
        none = Q(device__isnull=True, virtual_machine__isnull=True)
        return queryset.filter(none) if value else queryset.exclude(none)

    def filter_dependents(self, queryset, name, value):
        """Fixes that build on another fix (a new device's interfaces): listed under it unless asked for."""
        if value == "hide":
            return queryset.filter(depends_on__isnull=True)
        if value == "only":
            return queryset.filter(depends_on__isnull=False)
        return queryset

    def filter_discovered(self, queryset, name, value):
        return discovered_queryset(queryset, value)

    def filter_region(self, queryset, name, value):
        if not value:
            return queryset
        region_ids = set()
        for region in value:
            region_ids.update(region.get_descendants(include_self=True).values_list("pk", flat=True))
        return queryset.filter(site__region__in=region_ids)

    def filter_min_age(self, queryset, name, value):
        return queryset.filter(first_seen__lte=timezone.now() - datetime.timedelta(hours=float(value)))

    def filter_max_age(self, queryset, name, value):
        return queryset.filter(first_seen__gte=timezone.now() - datetime.timedelta(hours=float(value)))


class DeviationEventFilterSet(NetBoxModelFilterSet):
    deviation_id = django_filters.ModelMultipleChoiceFilter(queryset=Deviation.objects.all())

    class Meta:
        model = DeviationEvent
        fields = ("id", "event", "user")

    def search(self, queryset, name, value):
        return queryset.filter(note__icontains=value)


class SuppressionFilterSet(NetBoxModelFilterSet):
    active = django_filters.BooleanFilter(method="filter_active")

    class Meta:
        model = Suppression
        fields = ("id", "name", "enabled", "kind", "check_definition", "compliance_rule", "object_type", "field",
                  "site", "tag")

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(reason__icontains=value))

    def filter_active(self, queryset, name, value):
        live = Q(enabled=True) & (Q(expires_at__isnull=True) | Q(expires_at__gt=timezone.now()))
        return queryset.filter(live) if value else queryset.exclude(live)


class AlertRuleFilterSet(NetBoxModelFilterSet):
    mode = django_filters.MultipleChoiceFilter(choices=AlertModeChoices)

    class Meta:
        model = AlertRule
        fields = ("id", "name", "enabled", "mode", "min_severity", "schedule")

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(description__icontains=value))


class AlertRecipientFilterSet(NetBoxModelFilterSet):
    rule_id = django_filters.ModelMultipleChoiceFilter(queryset=AlertRule.objects.all())

    class Meta:
        model = AlertRecipient
        fields = ("id", "type", "email")

    def search(self, queryset, name, value):
        return queryset.filter(Q(email__icontains=value) | Q(rule__name__icontains=value))


ISSUE_STATUS_CHOICES = (("open", "Open"), ("resolved", "Resolved"))


class SystemAlertIssueFilterSet(NetBoxModelFilterSet):
    category = django_filters.MultipleChoiceFilter(choices=SystemAlertCategoryChoices)
    status = django_filters.ChoiceFilter(choices=ISSUE_STATUS_CHOICES, method="filter_status", label="Status")
    data_source_id = django_filters.ModelMultipleChoiceFilter(queryset=DataSource.objects.all())
    credential_id = django_filters.ModelMultipleChoiceFilter(queryset=Credential.objects.all())

    class Meta:
        model = SystemAlertIssue
        fields = ("id", "category", "target")

    def filter_status(self, queryset, name, value):
        if value == "open":
            return queryset.filter(resolved_at__isnull=True)
        if value == "resolved":
            return queryset.filter(resolved_at__isnull=False)
        return queryset

    def search(self, queryset, name, value):
        return queryset.filter(Q(detail__icontains=value) | Q(target__icontains=value) |
                               Q(data_source__name__icontains=value) | Q(credential__name__icontains=value))


class NotificationLogFilterSet(NetBoxModelFilterSet):
    rule_id = django_filters.ModelMultipleChoiceFilter(queryset=AlertRule.objects.all())
    status = django_filters.MultipleChoiceFilter(choices=NotificationStatusChoices)

    class Meta:
        model = NotificationLog
        fields = ("id", "recipient", "mode", "status")

    def search(self, queryset, name, value):
        return queryset.filter(Q(recipient__icontains=value) | Q(subject__icontains=value))


class SSHSessionFilterSet(NetBoxModelFilterSet):
    data_source_id = django_filters.ModelMultipleChoiceFilter(queryset=DataSource.objects.all())
    device_id = django_filters.ModelMultipleChoiceFilter(queryset=Device.objects.all())
    snapshot_id = django_filters.ModelMultipleChoiceFilter(queryset=Snapshot.objects.all(), field_name="in_snapshot")
    credential_id = django_filters.ModelMultipleChoiceFilter(queryset=Credential.objects.all())
    status = django_filters.MultipleChoiceFilter(choices=SSHSessionStatusChoices)
    purpose = django_filters.MultipleChoiceFilter(choices=SSHSessionPurposeChoices)
    started_after = django_filters.DateTimeFilter(field_name="started", lookup_expr="gte")
    started_before = django_filters.DateTimeFilter(field_name="started", lookup_expr="lte")

    class Meta:
        model = SSHSession
        fields = ("id", "host", "driver", "status", "purpose", "device_name", "credential_name", "username")

    def search(self, queryset, name, value):
        return queryset.filter(Q(host__icontains=value) | Q(device_name__icontains=value) |
                               Q(credential_name__icontains=value) | Q(error__icontains=value))


class RemediationRunFilterSet(NetBoxModelFilterSet):
    status = django_filters.MultipleChoiceFilter(choices=RemediationStatusChoices)
    target = django_filters.MultipleChoiceFilter(choices=RemediationTargetChoices)
    user_id = django_filters.ModelMultipleChoiceFilter(field_name="user", queryset=User.objects.all())

    class Meta:
        model = RemediationRun
        fields = ("id", "status", "target", "dry_run", "branch_name", "request_id")

    def search(self, queryset, name, value):
        return queryset.filter(Q(branch_name__icontains=value) | Q(error__icontains=value))
