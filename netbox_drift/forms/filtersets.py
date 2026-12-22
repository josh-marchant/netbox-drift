from django import forms
from django.contrib.auth import get_user_model

from dcim.models import Device, DeviceRole, Region, Site
from netbox.forms import NetBoxModelFilterSetForm
from tenancy.models import Tenant
from utilities.forms import BOOLEAN_WITH_BLANK_CHOICES
from utilities.forms.fields import DynamicModelMultipleChoiceField, TagFilterField
from utilities.forms.rendering import FieldSet
from utilities.forms.widgets import DateTimePicker
from virtualization.models import VirtualMachine

from ..filtersets import STATE_CHOICES

from ..choices import (
    AlertModeChoices, CredentialTypeChoices, DataSourceTypeChoices, DeviationKindChoices, DeviationStatusChoices,
    NotificationStatusChoices, ObservationTypeChoices, OnboardingStatusChoices, RemediationStatusChoices,
    RemediationTargetChoices,
    RelationFieldChoices, RelationMatchChoices, SecretBackendChoices, SeverityChoices, SnapshotStatusChoices,
    SSHSessionPurposeChoices, SSHSessionStatusChoices, SystemAlertCategoryChoices,
)
from ..models import (
    AlertRecipient, AlertRule, CheckDefinition, ComplianceRule, Credential, CredentialAssignment, DataSource,
    Deviation, DnsDomainRule, NotificationLog, ObjectIdentity, Observation, Onboarding, RelationRule,
    RemediationRun, SiteMapping, Snapshot,
    SSHSession, Suppression, SystemAlertIssue,
)

User = get_user_model()


def _bool():
    return forms.NullBooleanField(required=False, widget=forms.Select(choices=BOOLEAN_WITH_BLANK_CHOICES))


class DataSourceFilterForm(NetBoxModelFilterSetForm):
    model = DataSource
    type = forms.MultipleChoiceField(choices=DataSourceTypeChoices, required=False)
    enabled = _bool()
    authoritative = _bool()
    tag = TagFilterField(model)
    fieldsets = (FieldSet("q", "filter_id", "tag"), FieldSet("type", "enabled", "authoritative", name="Source"))


class SiteMappingFilterForm(NetBoxModelFilterSetForm):
    model = SiteMapping
    data_source_id = DynamicModelMultipleChoiceField(queryset=DataSource.objects.all(), required=False,
                                                     label="Data source")
    site_id = DynamicModelMultipleChoiceField(queryset=Site.objects.all(), required=False, label="Site")
    mapped = _bool()
    fieldsets = (FieldSet("q", "filter_id"), FieldSet("data_source_id", "site_id", "mapped"))


class DnsDomainRuleFilterForm(NetBoxModelFilterSetForm):
    model = DnsDomainRule
    data_source_id = DynamicModelMultipleChoiceField(queryset=DataSource.objects.all(), required=False,
                                                     label="Data source")
    tag = TagFilterField(model)
    fieldsets = (FieldSet("q", "filter_id", "tag"), FieldSet("data_source_id"))


class RelationRuleFilterForm(NetBoxModelFilterSetForm):
    model = RelationRule
    data_source_id = DynamicModelMultipleChoiceField(queryset=DataSource.objects.all(), required=False,
                                                     label="Data source")
    field = forms.MultipleChoiceField(choices=RelationFieldChoices, required=False, label="Sets")
    match_on = forms.MultipleChoiceField(choices=RelationMatchChoices, required=False, label="Matched against")
    tag = TagFilterField(model)
    fieldsets = (FieldSet("q", "filter_id", "tag"), FieldSet("data_source_id", "field", "match_on"))


class ObjectIdentityFilterForm(NetBoxModelFilterSetForm):
    model = ObjectIdentity
    data_source_id = DynamicModelMultipleChoiceField(queryset=DataSource.objects.all(), required=False,
                                                     label="Data source")
    pending = forms.NullBooleanField(required=False, label="Pending a branch merge",
                                     widget=forms.Select(choices=BOOLEAN_WITH_BLANK_CHOICES))
    fieldsets = (FieldSet("q", "filter_id"), FieldSet("data_source_id", "pending"))


class CredentialFilterForm(NetBoxModelFilterSetForm):
    model = Credential
    type = forms.MultipleChoiceField(choices=CredentialTypeChoices, required=False)
    backend = forms.MultipleChoiceField(choices=SecretBackendChoices, required=False)
    tag = TagFilterField(model)
    fieldsets = (FieldSet("q", "filter_id", "tag"), FieldSet("type", "backend"))


class CredentialAssignmentFilterForm(NetBoxModelFilterSetForm):
    model = CredentialAssignment
    credential_id = DynamicModelMultipleChoiceField(queryset=Credential.objects.all(), required=False,
                                                    label="Credential")
    fieldsets = (FieldSet("q", "filter_id"), FieldSet("credential_id"))


class SnapshotFilterForm(NetBoxModelFilterSetForm):
    model = Snapshot
    data_source_id = DynamicModelMultipleChoiceField(queryset=DataSource.objects.all(), required=False,
                                                     label="Data source")
    status = forms.MultipleChoiceField(choices=SnapshotStatusChoices, required=False)
    complete = _bool()
    fieldsets = (FieldSet("q", "filter_id"), FieldSet("data_source_id", "status", "complete"))


class ObservationFilterForm(NetBoxModelFilterSetForm):
    model = Observation
    snapshot_id = DynamicModelMultipleChoiceField(queryset=Snapshot.objects.all(), required=False, label="Snapshot")
    obs_type = forms.MultipleChoiceField(choices=ObservationTypeChoices, required=False, label="Type")
    matched = _bool()
    fieldsets = (FieldSet("q", "filter_id"), FieldSet("snapshot_id", "obs_type", "matched"))


class CheckDefinitionFilterForm(NetBoxModelFilterSetForm):
    model = CheckDefinition
    area = forms.MultipleChoiceField(choices=(), required=False)
    default_severity = forms.MultipleChoiceField(choices=SeverityChoices, required=False, label="Severity")
    enabled = _bool()
    fieldsets = (FieldSet("q", "filter_id"), FieldSet("area", "default_severity", "enabled"))

    def __init__(self, *args, **kwargs):
        from ..engine.catalogue import AREAS

        super().__init__(*args, **kwargs)
        self.fields["area"].choices = AREAS


class ComplianceRuleFilterForm(NetBoxModelFilterSetForm):
    model = ComplianceRule
    severity = forms.MultipleChoiceField(choices=SeverityChoices, required=False)
    enabled = _bool()
    fieldsets = (FieldSet("q", "filter_id"), FieldSet("severity", "enabled"))


class DeviationFilterForm(NetBoxModelFilterSetForm):
    model = Deviation
    kind = forms.MultipleChoiceField(choices=DeviationKindChoices, required=False)
    status = forms.MultipleChoiceField(choices=DeviationStatusChoices, required=False)
    severity = forms.MultipleChoiceField(choices=SeverityChoices, required=False)
    active = _bool()
    state = forms.ChoiceField(choices=(("", "---------"),) + STATE_CHOICES, required=False, label="Show")
    check_id = DynamicModelMultipleChoiceField(queryset=CheckDefinition.objects.all(), required=False, label="Check")
    data_source_id = DynamicModelMultipleChoiceField(queryset=DataSource.objects.all(), required=False,
                                                     label="Source")
    site_id = DynamicModelMultipleChoiceField(queryset=Site.objects.all(), required=False, label="Site")
    region_id = DynamicModelMultipleChoiceField(queryset=Region.objects.all(), required=False, label="Region")
    tenant_id = DynamicModelMultipleChoiceField(queryset=Tenant.objects.all(), required=False, label="Tenant")
    role_id = DynamicModelMultipleChoiceField(queryset=DeviceRole.objects.all(), required=False, label="Role")
    device_id = DynamicModelMultipleChoiceField(queryset=Device.objects.all(), required=False, label="Device")
    virtual_machine_id = DynamicModelMultipleChoiceField(queryset=VirtualMachine.objects.all(), required=False,
                                                         label="Virtual machine")
    assigned_to_id = DynamicModelMultipleChoiceField(queryset=User.objects.all(), required=False,
                                                     label="Assigned to")
    flapping = _bool()
    informational = _bool()
    has_fix = _bool()
    min_age_hours = forms.IntegerField(required=False, min_value=0, label="Older than (hours)")
    max_age_hours = forms.IntegerField(required=False, min_value=0, label="Newer than (hours)")
    tag = TagFilterField(model)
    fieldsets = (
        FieldSet("q", "filter_id", "tag"),
        FieldSet("state", "kind", "status", "severity", "active", "flapping", "informational", "has_fix", name="Deviation"),
        FieldSet("site_id", "region_id", "tenant_id", "role_id", "device_id", "virtual_machine_id", name="Location"),
        FieldSet("data_source_id", "check_id", "assigned_to_id", "min_age_hours", "max_age_hours", name="Origin"),
    )


class SuppressionFilterForm(NetBoxModelFilterSetForm):
    model = Suppression
    enabled = _bool()
    active = _bool()
    kind = forms.MultipleChoiceField(choices=DeviationKindChoices, required=False)
    fieldsets = (FieldSet("q", "filter_id"), FieldSet("enabled", "active", "kind"))


class AlertRuleFilterForm(NetBoxModelFilterSetForm):
    model = AlertRule
    mode = forms.MultipleChoiceField(choices=AlertModeChoices, required=False)
    enabled = _bool()
    fieldsets = (FieldSet("q", "filter_id"), FieldSet("mode", "enabled"))


class AlertRecipientFilterForm(NetBoxModelFilterSetForm):
    model = AlertRecipient
    rule_id = DynamicModelMultipleChoiceField(queryset=AlertRule.objects.all(), required=False, label="Rule")
    fieldsets = (FieldSet("q", "filter_id"), FieldSet("rule_id"))


class NotificationLogFilterForm(NetBoxModelFilterSetForm):
    model = NotificationLog
    rule_id = DynamicModelMultipleChoiceField(queryset=AlertRule.objects.all(), required=False, label="Rule")
    status = forms.MultipleChoiceField(choices=NotificationStatusChoices, required=False)
    fieldsets = (FieldSet("q", "filter_id"), FieldSet("rule_id", "status"))


class SystemAlertIssueFilterForm(NetBoxModelFilterSetForm):
    model = SystemAlertIssue
    status = forms.ChoiceField(choices=[("", "Any"), ("open", "Open"), ("resolved", "Resolved")], required=False)
    category = forms.MultipleChoiceField(choices=SystemAlertCategoryChoices, required=False)
    data_source_id = DynamicModelMultipleChoiceField(queryset=DataSource.objects.all(), required=False,
                                                     label="Data source")
    credential_id = DynamicModelMultipleChoiceField(queryset=Credential.objects.all(), required=False,
                                                    label="Credential")
    fieldsets = (FieldSet("q", "filter_id"), FieldSet("status", "category", "data_source_id", "credential_id"))


class SSHSessionFilterForm(NetBoxModelFilterSetForm):
    model = SSHSession
    data_source_id = DynamicModelMultipleChoiceField(queryset=DataSource.objects.all(), required=False,
                                                     label="Data source")
    device_id = DynamicModelMultipleChoiceField(queryset=Device.objects.all(), required=False, label="Device")
    credential_id = DynamicModelMultipleChoiceField(queryset=Credential.objects.all(), required=False,
                                                    label="Credential")
    status = forms.MultipleChoiceField(choices=SSHSessionStatusChoices, required=False)
    purpose = forms.MultipleChoiceField(choices=SSHSessionPurposeChoices, required=False)
    started_after = forms.DateTimeField(required=False, label="Started after", widget=DateTimePicker())
    started_before = forms.DateTimeField(required=False, label="Started before", widget=DateTimePicker())
    fieldsets = (FieldSet("q", "filter_id"),
                 FieldSet("data_source_id", "device_id", "credential_id", "status", "purpose", name="Session"),
                 FieldSet("started_after", "started_before", name="When"))


class RemediationRunFilterForm(NetBoxModelFilterSetForm):
    model = RemediationRun
    status = forms.MultipleChoiceField(choices=RemediationStatusChoices, required=False)
    target = forms.MultipleChoiceField(choices=RemediationTargetChoices, required=False)
    dry_run = _bool()
    fieldsets = (FieldSet("q", "filter_id"), FieldSet("status", "target", "dry_run"))


class OnboardingFilterForm(NetBoxModelFilterSetForm):
    model = Onboarding
    status = forms.MultipleChoiceField(choices=OnboardingStatusChoices, required=False)
    active = _bool()
    device_id = DynamicModelMultipleChoiceField(queryset=Device.objects.all(), required=False, label="Device")
    virtual_machine_id = DynamicModelMultipleChoiceField(queryset=VirtualMachine.objects.all(), required=False,
                                                         label="Virtual machine")
    fieldsets = (FieldSet("q", "filter_id"), FieldSet("status", "active", "device_id", "virtual_machine_id"))
