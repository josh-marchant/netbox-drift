"""CSV import and bulk-edit forms."""
from django import forms
from django.core.exceptions import NON_FIELD_ERRORS

from dcim.models import Site
from ipam.models import VRF
from netbox.forms import NetBoxModelBulkEditForm, NetBoxModelImportForm
from utilities.forms import add_blank_choice
from utilities.forms.fields import CSVChoiceField, CSVModelChoiceField, DynamicModelChoiceField
from utilities.forms.rendering import FieldSet

from ..choices import (
    AlertModeChoices, DataSourceTypeChoices, DeviationKindChoices, ObservationTypeChoices, ScheduleTypeChoices,
    SeverityChoices,
)
from ..models import AlertRule, CheckDefinition, ComplianceRule, DataSource, SiteMapping, Suppression, VNetMapping
from ..secrets.targets import check_data_source
from .models import check_credential_target


class DataSourceImportForm(NetBoxModelImportForm):
    type = CSVChoiceField(choices=DataSourceTypeChoices)
    schedule_type = CSVChoiceField(choices=ScheduleTypeChoices, required=False)
    vcenter_host = forms.CharField(required=False, label="vCenter address",
                                   help_text="vCenter sources: host name or IP address of the vCenter Server")
    meraki_organization_id = forms.CharField(required=False, label="Meraki organisation ID",
                                             help_text="Meraki sources: the organisation's ID")
    azure_tenant_id = forms.CharField(required=False, label="Azure tenant ID",
                                      help_text="Azure sources: the service principal's tenant")

    class Meta:
        model = DataSource
        fields = ("name", "type", "description", "enabled", "priority", "authoritative", "schedule_type",
                  "schedule_interval", "schedule_cron", "concurrency", "timeout", "login_timeout", "tags")

    # Source type -> (parameter, column): the parameter each needs, stored in DataSource.parameters.
    PARAMETER_COLUMNS = {DataSourceTypeChoices.VCENTER: ("host", "vcenter_host"),
                         DataSourceTypeChoices.MERAKI: ("organization_id", "meraki_organization_id"),
                         DataSourceTypeChoices.AZURE: ("tenant_id", "azure_tenant_id")}

    def _post_clean(self):
        source_type = self.cleaned_data.get("type") or self.instance.type
        parameter, column = self.PARAMETER_COLUMNS.get(source_type, (None, None))
        if self.cleaned_data.get(column):  # an absent or empty column keeps what's stored
            self.instance.parameters = {**(self.instance.parameters or {}), parameter: self.cleaned_data[column]}
        super()._post_clean()
        check_credential_target(self, check_data_source, None)

    def _update_errors(self, errors):
        # Model validation reports on the stored JSON; name the column instead.
        if hasattr(errors, "error_dict") and "parameters" in errors.error_dict:
            column = self.PARAMETER_COLUMNS.get(self.instance.type, (None, None))[1]
            messages = errors.error_dict.pop("parameters")
            if column not in self.fields:  # updating without this column
                column, messages = NON_FIELD_ERRORS, [f"{column}: {m}" for e in messages for m in e.messages]
            errors.error_dict.setdefault(column, []).extend(messages)
        if hasattr(errors, "error_dict") and "credential" in errors.error_dict:  # not a column: changed type
            errors.error_dict.setdefault(NON_FIELD_ERRORS, []).extend(errors.error_dict.pop("credential"))
        super()._update_errors(errors)


class SiteMappingImportForm(NetBoxModelImportForm):
    data_source = CSVModelChoiceField(queryset=DataSource.objects.all(), to_field_name="name")
    site = CSVModelChoiceField(queryset=Site.objects.all(),
                               to_field_name="slug", required=False)

    class Meta:
        model = SiteMapping
        fields = ("data_source", "external_id", "external_name", "site")


class SuppressionImportForm(NetBoxModelImportForm):
    kind = CSVChoiceField(choices=DeviationKindChoices, required=False)
    check_definition = CSVModelChoiceField(queryset=CheckDefinition.objects.all(), to_field_name="slug",
                                           required=False)
    compliance_rule = CSVModelChoiceField(queryset=ComplianceRule.objects.all(), to_field_name="name", required=False)
    object_type = CSVChoiceField(choices=ObservationTypeChoices, required=False)

    class Meta:
        model = Suppression
        fields = ("name", "enabled", "reason", "expires_at", "kind", "check_definition", "compliance_rule",
                  "object_type", "field", "key_regex", "tags")


class AlertRuleImportForm(NetBoxModelImportForm):
    mode = CSVChoiceField(choices=AlertModeChoices)
    min_severity = CSVChoiceField(choices=SeverityChoices, required=False)

    class Meta:
        model = AlertRule
        fields = ("name", "description", "enabled", "min_severity", "mode", "throttle_minutes", "schedule",
                  "schedule_time", "schedule_weekday", "schedule_cron", "timezone", "skip_if_empty", "tags")


class DataSourceBulkEditForm(NetBoxModelBulkEditForm):
    model = DataSource
    enabled = forms.NullBooleanField(required=False, widget=forms.Select(choices=[(None, "---------"),
                                                                                  (True, "Yes"), (False, "No")]))
    priority = forms.IntegerField(required=False, min_value=0)
    authoritative = forms.NullBooleanField(required=False, widget=forms.Select(
        choices=[(None, "---------"), (True, "Yes"), (False, "No")]))
    login_timeout = forms.IntegerField(required=False, min_value=5, max_value=300, label="Login timeout (s)")
    timeout = forms.IntegerField(required=False, min_value=5, max_value=900, label="Command timeout (s)")
    fieldsets = (FieldSet("enabled", "priority", "authoritative"), FieldSet("login_timeout", "timeout", name="Timeouts"))
    nullable_fields = ()


class VNetMappingBulkEditForm(NetBoxModelBulkEditForm):
    model = VNetMapping
    vrf = DynamicModelChoiceField(queryset=VRF.objects.all(), required=False, label="VRF")
    fieldsets = (FieldSet("vrf"),)
    nullable_fields = ("vrf",)


class SuppressionBulkEditForm(NetBoxModelBulkEditForm):
    model = Suppression
    enabled = forms.NullBooleanField(required=False, widget=forms.Select(choices=[(None, "---------"),
                                                                                  (True, "Yes"), (False, "No")]))
    expires_at = forms.DateTimeField(required=False)
    fieldsets = (FieldSet("enabled", "expires_at"),)
    nullable_fields = ("expires_at",)


class AlertRuleBulkEditForm(NetBoxModelBulkEditForm):
    model = AlertRule
    enabled = forms.NullBooleanField(required=False, widget=forms.Select(choices=[(None, "---------"),
                                                                                  (True, "Yes"), (False, "No")]))
    min_severity = forms.ChoiceField(choices=add_blank_choice(SeverityChoices), required=False)
    fieldsets = (FieldSet("enabled", "min_severity"),)
    nullable_fields = ()
