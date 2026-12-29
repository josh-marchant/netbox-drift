"""Add by address: where to log in (probe), then the device to create from what it reported."""
from django import forms
from django.core.exceptions import ValidationError

from dcim.choices import DeviceStatusChoices
from dcim.models import DeviceRole, DeviceType, Manufacturer, Platform, Site
from extras.models import Tag
from tenancy.models import Tenant
from utilities.forms.fields import DynamicModelMultipleChoiceField
from utilities.forms.fields import DynamicModelChoiceField

from ..choices import CredentialTypeChoices as C
from ..choices import DataSourceTypeChoices
from ..models import Credential, DataSource
from .fields import ip_address


# Credentials a probe can use: SSH and SNMP (network devices), HTTP basic (iDRAC Redfish) and SNMP.
PROBE_CREDENTIAL_TYPES = [C.SSH_PASSWORD, C.SSH_KEY, C.SNMP_V2C, C.SNMP_V3, C.HTTP_BASIC]


class AddressProbeForm(forms.Form):
    address = forms.CharField(
        label="Management address",
        help_text="The switch's or firewall's management IP, or the server's iDRAC IP. Drift logs in here.")
    source = DynamicModelChoiceField(
        queryset=DataSource.objects.filter(type__in=DataSourceTypeChoices.TARGETED),
        query_params={"type": list(DataSourceTypeChoices.TARGETED), "enabled": "true"}, label="Collect with",
        help_text="A network devices source (SSH/SNMP) for switches, routers and firewalls; a Dell iDRAC source for "
                  "servers. Its settings (timeouts, what to collect) are used, and it collects the device from now on.")
    credential = DynamicModelChoiceField(
        queryset=Credential.objects.filter(type__in=PROBE_CREDENTIAL_TYPES),
        query_params={"type": PROBE_CREDENTIAL_TYPES},
        help_text="Tried only against this address. SSH or SNMP for a network device; HTTP basic (Redfish) or SNMP "
                  "for an iDRAC.")
    platform = DynamicModelChoiceField(
        queryset=Platform.objects.all(), required=False,
        help_text="Network devices over SSH: picks the driver (Drift settings map platforms to drivers). Also set on "
                  "the new device.")

    def __init__(self, *args, user=None, **kwargs):
        super().__init__(*args, **kwargs)
        if user is not None:
            self.fields["source"].queryset = DataSource.objects.restrict(user, "view").restrict(user, "run").filter(
                type__in=DataSourceTypeChoices.TARGETED, enabled=True)
            # Aiming a credential at an address of your choosing is a use of it, like testing it: needs change.
            self.fields["credential"].queryset = Credential.objects.restrict(user, "change").filter(
                type__in=PROBE_CREDENTIAL_TYPES)

    def clean_address(self):
        try:
            return ip_address(self.cleaned_data["address"].split("/")[0])
        except ValueError as exc:
            raise ValidationError(str(exc).capitalize() + ".") from None

    def clean(self):
        from ..engine.by_address import check_probe_inputs

        data = super().clean()
        if data.get("source") and data.get("credential"):
            problem = check_probe_inputs(data["source"], data["credential"], data.get("platform"))
            if problem:
                raise ValidationError(problem)
        return data


class DeviceFromProbeForm(forms.Form):
    name = forms.CharField(max_length=64, required=False,
                           help_text="From the hostname the device reported, when it did.")
    serial = forms.CharField(max_length=50, required=False, label="Serial number")
    device_type = DynamicModelChoiceField(
        queryset=DeviceType.objects.all(), required=False,
        help_text="Matched from the model the device reported. Leave empty to create a basic device type below.")
    manufacturer = DynamicModelChoiceField(queryset=Manufacturer.objects.all(), required=False,
                                           help_text="For a new device type.")
    model = forms.CharField(max_length=100, required=False, help_text="For a new device type.")
    site = DynamicModelChoiceField(queryset=Site.objects.all())
    role = DynamicModelChoiceField(queryset=DeviceRole.objects.all())
    status = forms.ChoiceField(choices=DeviceStatusChoices, initial=DeviceStatusChoices.STATUS_ACTIVE)
    tenant = DynamicModelChoiceField(queryset=Tenant.objects.all(), required=False)
    tags = DynamicModelMultipleChoiceField(
        queryset=Tag.objects.all(), required=False,
        help_text="E.g. the tag a data source collects by, so scheduled runs include it.")
    assign_credential = forms.BooleanField(
        required=False, initial=True, label="Assign the credential to the device",
        help_text="So scheduled collection keeps using it. Leave unticked if a site or tag assignment will cover it.")

    def clean(self):
        data = super().clean()
        if not data.get("device_type") and not (data.get("manufacturer") and data.get("model")):
            raise ValidationError("Choose a device type, or a manufacturer and model to create one.")
        return data
