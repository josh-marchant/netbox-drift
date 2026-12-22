"""
GraphQL types for every plugin model. Names are prefixed with "Drift" because NetBox core already has DataSource.
Secret columns (credential ciphertext, wrapped keys, source token hashes) are never exposed.
"""
from typing import TYPE_CHECKING, Annotated

import strawberry
import strawberry_django
from strawberry_django import StrFilterLookup

from netbox.graphql.filters import NetBoxModelFilter
from netbox.graphql.types import NetBoxObjectType

from .. import models

if TYPE_CHECKING:
    from dcim.graphql.types import DeviceRoleType, DeviceType, PlatformType, SiteType
    from netbox.graphql.types import ContentTypeType
    from tenancy.graphql.types import ContactRoleType, ContactType, TenantType
    from virtualization.graphql.types import VirtualMachineType

L = "netbox_drift.graphql.types"


def _filter(model, fields):
    annotations = {name: StrFilterLookup[str] | None for name in fields}
    attrs = {"__annotations__": annotations, **{name: strawberry_django.filter_field() for name in fields}}
    cls = type(f"Drift{model.__name__}Filter", (NetBoxModelFilter,), attrs)
    return strawberry_django.filter_type(model, lookups=True)(cls)


@strawberry_django.type(models.DataSource, fields=[
    "id", "name", "type", "description", "enabled", "priority", "authoritative", "scope_prefixes", "targets_filter",
    "parameters", "schedule_type", "schedule_interval", "schedule_cron", "concurrency", "timeout", "token_hint",
    "token_created", "token_allowed_networks", "last_run", "last_success", "last_error", "consecutive_failures",
    "next_run"], filters=_filter(models.DataSource, ["name", "type"]), pagination=True)
class DriftDataSourceType(NetBoxObjectType):
    credential: Annotated["DriftCredentialType", strawberry.lazy(L)] | None
    snapshots: list[Annotated["DriftSnapshotType", strawberry.lazy(L)]]
    site_mappings: list[Annotated["DriftSiteMappingType", strawberry.lazy(L)]]
    relation_rules: list[Annotated["DriftRelationRuleType", strawberry.lazy(L)]]
    dns_domain_rules: list[Annotated["DriftDnsDomainRuleType", strawberry.lazy(L)]]


@strawberry_django.type(models.SiteMapping, fields=["id", "external_id", "external_name"],
                        filters=_filter(models.SiteMapping, ["external_id", "external_name"]), pagination=True)
class DriftSiteMappingType(NetBoxObjectType):
    data_source: Annotated["DriftDataSourceType", strawberry.lazy(L)]
    site: Annotated["SiteType", strawberry.lazy("dcim.graphql.types")] | None


@strawberry_django.type(models.ObjectIdentity,
                        fields=["id", "object_id", "external_id", "branch_id", "branch_name"],
                        filters=_filter(models.ObjectIdentity, ["external_id"]), pagination=True)
class DriftObjectIdentityType(NetBoxObjectType):
    object_type: Annotated["ContentTypeType", strawberry.lazy("netbox.graphql.types")]
    data_source: Annotated["DriftDataSourceType", strawberry.lazy(L)] | None


@strawberry_django.type(models.RelationRule, fields=["id", "field", "match_on", "pattern", "weight", "description"],
                        filters=_filter(models.RelationRule, ["field", "match_on", "pattern"]), pagination=True)
class DriftRelationRuleType(NetBoxObjectType):
    data_source: Annotated["DriftDataSourceType", strawberry.lazy(L)]
    site: Annotated["SiteType", strawberry.lazy("dcim.graphql.types")] | None
    tenant: Annotated["TenantType", strawberry.lazy("tenancy.graphql.types")] | None
    role: Annotated["DeviceRoleType", strawberry.lazy("dcim.graphql.types")] | None
    platform: Annotated["PlatformType", strawberry.lazy("dcim.graphql.types")] | None


@strawberry_django.type(models.DnsDomainRule, fields=["id", "domain", "weight", "description"],
                        filters=_filter(models.DnsDomainRule, ["domain"]), pagination=True)
class DriftDnsDomainRuleType(NetBoxObjectType):
    data_source: Annotated["DriftDataSourceType", strawberry.lazy(L)]
    prefixes: list[Annotated["PrefixType", strawberry.lazy("ipam.graphql.types")]]
    ip_ranges: list[Annotated["IPRangeType", strawberry.lazy("ipam.graphql.types")]]
    sites: list[Annotated["SiteType", strawberry.lazy("dcim.graphql.types")]]


@strawberry_django.type(models.Credential, fields=[
    "id", "name", "type", "description", "username", "backend", "options", "vault_name", "vault_secret_name",
    "vault_secret_version", "rotation_due", "last_used", "last_failure", "last_failure_message", "failure_count",
    "secret_fields_set"], filters=_filter(models.Credential, ["name", "type", "backend"]), pagination=True)
class DriftCredentialType(NetBoxObjectType):
    assignments: list[Annotated["DriftCredentialAssignmentType", strawberry.lazy(L)]]


@strawberry_django.type(models.CredentialAssignment, fields=["id", "scope_id", "priority"],
                        filters=_filter(models.CredentialAssignment, []), pagination=True)
class DriftCredentialAssignmentType(NetBoxObjectType):
    credential: Annotated["DriftCredentialType", strawberry.lazy(L)]
    scope_type: Annotated["ContentTypeType", strawberry.lazy("netbox.graphql.types")]


@strawberry_django.type(models.Snapshot, fields=[
    "id", "status", "started", "finished", "collected_at", "schema_version", "idempotency_key", "scope", "complete",
    "counts", "warnings", "errors"], filters=_filter(models.Snapshot, ["status", "idempotency_key"]), pagination=True)
class DriftSnapshotType(NetBoxObjectType):
    data_source: Annotated["DriftDataSourceType", strawberry.lazy(L)]
    observations: list[Annotated["DriftObservationType", strawberry.lazy(L)]]


@strawberry_django.type(models.Observation, fields=[
    "id", "obs_type", "natural_key", "key_str", "ref", "parent_ref", "parent_key", "data", "matched_id",
    "match_method", "hash"], filters=_filter(models.Observation, ["obs_type", "key_str", "match_method"]),
    pagination=True)
class DriftObservationType(NetBoxObjectType):
    snapshot: Annotated["DriftSnapshotType", strawberry.lazy(L)] = strawberry_django.field(field_name="in_snapshot")
    matched_type: Annotated["ContentTypeType", strawberry.lazy("netbox.graphql.types")] | None


@strawberry_django.type(models.CheckDefinition, fields=[
    "id", "name", "slug", "description", "object_type", "kind", "fields", "default_severity", "enabled", "builtin",
    "scope_filter", "parameters", "fix_description"],
    filters=_filter(models.CheckDefinition, ["name", "slug", "object_type", "kind"]), pagination=True)
class DriftCheckDefinitionType(NetBoxObjectType):
    pass


@strawberry_django.type(models.ComplianceRule, fields=[
    "id", "name", "description", "condition_type", "rule", "filter", "parameters", "severity", "message_template",
    "enabled", "builtin"], filters=_filter(models.ComplianceRule, ["name", "rule", "severity"]), pagination=True)
class DriftComplianceRuleType(NetBoxObjectType):
    object_type: Annotated["ContentTypeType", strawberry.lazy("netbox.graphql.types")]


@strawberry_django.type(models.Deviation, fields=[
    "id", "kind", "status", "severity", "object_type", "netbox_object_id", "observed_key", "key_str", "field", "name",
    "message", "message_parts", "field_diffs", "proposed_change", "conflicts", "informational", "first_seen",
    "last_seen", "status_changed", "resolved_at", "occurrences", "reopen_count", "flapping", "branch_name", "fingerprint"],
    filters=_filter(models.Deviation, ["kind", "status", "severity", "object_type", "field", "name", "fingerprint"]),
    pagination=True)
class DriftDeviationType(NetBoxObjectType):
    check_definition: Annotated["DriftCheckDefinitionType", strawberry.lazy(L)] | None
    compliance_rule: Annotated["DriftComplianceRuleType", strawberry.lazy(L)] | None
    netbox_object_type: Annotated["ContentTypeType", strawberry.lazy("netbox.graphql.types")] | None
    data_sources: list[Annotated["DriftDataSourceType", strawberry.lazy(L)]]
    events: list[Annotated["DriftDeviationEventType", strawberry.lazy(L)]]
    site: Annotated["SiteType", strawberry.lazy("dcim.graphql.types")] | None
    tenant: Annotated["TenantType", strawberry.lazy("tenancy.graphql.types")] | None
    device: Annotated["DeviceType", strawberry.lazy("dcim.graphql.types")] | None
    virtual_machine: Annotated["VirtualMachineType", strawberry.lazy("virtualization.graphql.types")] | None


@strawberry_django.type(models.DeviationEvent, fields=["id", "event", "time", "note", "data"],
                        filters=_filter(models.DeviationEvent, ["event"]), pagination=True)
class DriftDeviationEventType(NetBoxObjectType):
    deviation: Annotated["DriftDeviationType", strawberry.lazy(L)]


@strawberry_django.type(models.Suppression, fields=[
    "id", "name", "enabled", "kind", "object_type", "netbox_object_id", "field", "key_regex", "reason",
    "expires_at"], filters=_filter(models.Suppression, ["name", "kind", "field"]), pagination=True)
class DriftSuppressionType(NetBoxObjectType):
    check_definition: Annotated["DriftCheckDefinitionType", strawberry.lazy(L)] | None
    compliance_rule: Annotated["DriftComplianceRuleType", strawberry.lazy(L)] | None
    site: Annotated["SiteType", strawberry.lazy("dcim.graphql.types")] | None


@strawberry_django.type(models.AlertRule, fields=[
    "id", "name", "description", "enabled", "min_severity", "kinds", "triggers", "escalation_hours", "mode",
    "throttle_minutes", "item_cap", "quiet_hours_start", "quiet_hours_end", "schedule", "schedule_time",
    "schedule_weekday", "schedule_cron", "timezone", "skip_if_empty", "last_digest_at", "next_digest_at"],
    filters=_filter(models.AlertRule, ["name", "mode"]), pagination=True)
class DriftAlertRuleType(NetBoxObjectType):
    recipients: list[Annotated["DriftAlertRecipientType", strawberry.lazy(L)]]


@strawberry_django.type(models.AlertRecipient, fields=["id", "type", "email"],
                        filters=_filter(models.AlertRecipient, ["type", "email"]), pagination=True)
class DriftAlertRecipientType(NetBoxObjectType):
    rule: Annotated["DriftAlertRuleType", strawberry.lazy(L)]
    contact: Annotated["ContactType", strawberry.lazy("tenancy.graphql.types")] | None
    contact_role: Annotated["ContactRoleType", strawberry.lazy("tenancy.graphql.types")] | None


@strawberry_django.type(models.NotificationLog, fields=[
    "id", "recipient", "mode", "subject", "sent_at", "status", "attempts", "next_attempt", "error"],
    filters=_filter(models.NotificationLog, ["recipient", "status", "mode"]), pagination=True)
class DriftNotificationLogType(NetBoxObjectType):
    rule: Annotated["DriftAlertRuleType", strawberry.lazy(L)] | None
    deviations: list[Annotated["DriftDeviationType", strawberry.lazy(L)]]


@strawberry_django.type(models.SystemAlertIssue, fields=[
    "id", "category", "target", "detail", "first_seen", "last_seen", "last_notified", "notify_count", "resolved_at"],
    filters=_filter(models.SystemAlertIssue, ["category", "target"]), pagination=True)
class DriftSystemAlertIssueType(NetBoxObjectType):
    credential: Annotated["DriftCredentialType", strawberry.lazy(L)] | None
    data_source: Annotated["DriftDataSourceType", strawberry.lazy(L)] | None


@strawberry_django.type(models.EmailSettings, fields=[
    "id", "mode", "host", "port", "security", "username", "from_address", "from_name", "timeout"],
    filters=_filter(models.EmailSettings, []), pagination=True)
class DriftEmailSettingsType(NetBoxObjectType):
    pass


@strawberry_django.type(models.DriftSettings, fields=["id", "netbox_owned_fields", "show_owned_as_info",
                                                      "role_patterns"],
                        filters=_filter(models.DriftSettings, []), pagination=True)
class DriftSettingsType(NetBoxObjectType):
    pass


@strawberry_django.type(models.RemediationRun, fields=[
    "id", "target", "branch_id", "branch_name", "dry_run", "status", "inputs", "results", "error", "request_id",
    "started", "finished"], filters=_filter(models.RemediationRun, ["status", "target"]), pagination=True)
class DriftRemediationRunType(NetBoxObjectType):
    deviations: list[Annotated["DriftDeviationType", strawberry.lazy(L)]]


@strawberry_django.type(models.Onboarding, fields=[
    "id", "status", "round", "results", "history", "error", "hold_until", "job_id", "finished"],
    filters=_filter(models.Onboarding, ["status"]), pagination=True)
class DriftOnboardingType(NetBoxObjectType):
    device: Annotated["DeviceType", strawberry.lazy("dcim.graphql.types")] | None
    virtual_machine: Annotated["VirtualMachineType", strawberry.lazy("virtualization.graphql.types")] | None
    extra_sources: list[Annotated["DriftDataSourceType", strawberry.lazy(L)]]
    snapshots: list[Annotated["DriftSnapshotType", strawberry.lazy(L)]]

