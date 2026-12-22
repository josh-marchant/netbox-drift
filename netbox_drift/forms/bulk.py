"""CSV import and bulk-edit forms."""
from django import forms

from dcim.models import Site
from netbox.forms import NetBoxModelBulkEditForm, NetBoxModelImportForm
from utilities.forms import add_blank_choice
from utilities.forms.fields import CSVChoiceField, CSVModelChoiceField
from utilities.forms.rendering import FieldSet

from ..choices import (
    AlertModeChoices, DataSourceTypeChoices, DeviationKindChoices, ObservationTypeChoices, ScheduleTypeChoices,
    SeverityChoices,
)
from ..models import AlertRule, CheckDefinition, ComplianceRule, DataSource, SiteMapping, Suppression


class DataSourceImportForm(NetBoxModelImportForm):
    type = CSVChoiceField(choices=DataSourceTypeChoices)
    schedule_type = CSVChoiceField(choices=ScheduleTypeChoices, required=False)

    class Meta:
        model = DataSource
        fields = ("name", "type", "description", "enabled", "priority", "authoritative", "schedule_type",
                  "schedule_interval", "schedule_cron", "concurrency", "timeout", "login_timeout", "tags")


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
