"""Additions to NetBox's own pages: credential assignment shortcuts on device pages."""
from urllib.parse import urlencode

from django.contrib.contenttypes.models import ContentType
from django.urls import reverse
from netbox.plugins import PluginTemplateExtension

from .choices import CredentialTypeChoices as C

CLI_TYPES = (C.SSH_PASSWORD, C.SSH_KEY)
SNMP_TYPES = (C.SNMP_V2C, C.SNMP_V3)


def assign_url(obj, return_url=None):
    """The add-assignment form with 'Applies to' set to the object's type and the object already picked."""
    params = [("scope_type", ContentType.objects.get_for_model(obj).pk), ("scope", obj.pk)]
    if return_url:
        params.append(("return_url", return_url))
    return f"{reverse('plugins:netbox_drift:credentialassignment_add')}?{urlencode(params)}"


def assign_target(device):
    """What a new assignment from a device page should cover: the whole stack for a stack member, else the device."""
    return device.virtual_chassis if device.virtual_chassis_id else device


class DeviceCredentials(PluginTemplateExtension):
    models = ["dcim.device"]

    def _can(self, action):
        return self.context["request"].user.has_perm(f"netbox_drift.{action}_credentialassignment")

    def buttons(self):
        if not self._can("add"):
            return ""
        device = self.context["object"]
        return self.render("netbox_drift/inc/device_assign_button.html",
                           extra_context={"assign_url": assign_url(assign_target(device),
                                                                   device.get_absolute_url()),
                                          "target_label": "stack" if device.virtual_chassis_id else "device"})

    def right_page(self):
        if not self._can("view"):
            return ""
        from .collectors.base import CredentialResolver
        from .collectors.devices import stack_collection_device

        device = self.context["object"]
        # A stack is logged in to through one member; show that member's credentials, not this one's.
        collected_via, reason = device, ""
        if device.virtual_chassis_id:
            vc = device.virtual_chassis
            members = list(vc.members.select_related("virtual_chassis", "primary_ip4", "primary_ip6", "oob_ip"))
            collected_via = stack_collection_device(members)
            if collected_via.pk == vc.master_id:
                reason = "stack master"
            elif vc.master_id is None:
                reason = "first stack member with a management address; no master is set on the virtual chassis"
            else:
                reason = "first stack member with a management address; the master has none"
        resolver = CredentialResolver(None, CLI_TYPES + SNMP_TYPES)
        rows = [("CLI (SSH)", resolver.assignments_for(collected_via, CLI_TYPES)),
                ("SNMP", resolver.assignments_for(collected_via, SNMP_TYPES))]
        return self.render("netbox_drift/inc/device_credentials.html", extra_context={
            "credential_rows": rows, "can_add": self._can("add"),
            "collected_via": collected_via if collected_via.pk != device.pk else None, "via_reason": reason,
            "assign_url": assign_url(assign_target(device), device.get_absolute_url())})


class ObjectIdentities(PluginTemplateExtension):
    """Drift's identity record for a device, VM or cluster, with an Unlink button for those allowed to remove it."""

    models = ["dcim.device", "virtualization.virtualmachine", "virtualization.cluster"]

    def right_page(self):
        from .models import ObjectIdentity

        user = self.context["request"].user
        if not user.has_perm("netbox_drift.view_objectidentity"):
            return ""
        obj = self.context["object"]
        rows = list(ObjectIdentity.objects.restrict(user, "view").filter(
            object_type=ContentType.objects.get_for_model(obj), object_id=obj.pk).select_related("data_source"))
        if not rows:
            return ""
        return self.render("netbox_drift/inc/object_identities.html", extra_context={
            "identities": rows, "can_unlink": user.has_perm("netbox_drift.delete_objectidentity")})


class ObjectCollection(PluginTemplateExtension):
    """The Drift card: which sources collect this device or VM, Collect now, and Review and apply its fixes."""

    models = ["dcim.device", "virtualization.virtualmachine"]

    def right_page(self):
        user = self.context["request"].user
        if not (user.has_perm("netbox_drift.view_deviation") or user.has_perm("netbox_drift.run_datasource")):
            return ""
        from .views.collect_now import card_context

        return self.render("netbox_drift/inc/object_collection.html",
                           extra_context=card_context(self.context["request"], self.context["object"]))


class OnboardButton(PluginTemplateExtension):
    """Onboard: collect this device or VM now and review its fixes. Links to the session when one is under way."""

    models = ["dcim.device", "virtualization.virtualmachine"]

    def buttons(self):
        from .models import Onboarding

        user = self.context["request"].user
        obj = self.context["object"]
        session = Onboarding.active_for(obj) if user.has_perm("netbox_drift.view_onboarding") else None
        if session is None:
            from .engine.onboarding import is_established

            # Only something not yet onboarded: scheduled runs already collect the rest.
            if not user.has_perm("netbox_drift.add_onboarding") or is_established(obj):
                return ""
        kind = "device" if obj._meta.model_name == "device" else "vm"
        return self.render("netbox_drift/inc/onboard_button.html", extra_context={
            "session": session, "kind": kind, "object_pk": obj.pk})


template_extensions = [ObjectCollection, DeviceCredentials, OnboardButton, ObjectIdentities]
