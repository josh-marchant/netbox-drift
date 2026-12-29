"""A "Drift" tab on device, interface, IP, VLAN, VM and site views, with a badge count of active deviations."""
from django.contrib.contenttypes.models import ContentType
from django.db.models import Q
from django.urls import reverse

from dcim.models import Device, Interface, Site
from ipam.models import VLAN, IPAddress
from netbox.views import generic
from utilities.views import ViewTab, register_model_view
from virtualization.models import VirtualMachine

from ..choices import DeviationStatusChoices
from ..models import Deviation
from ..tables import DeviationTable

ACTIVE = (DeviationStatusChoices.OPEN, DeviationStatusChoices.ACKNOWLEDGED, DeviationStatusChoices.STALE,
          DeviationStatusChoices.APPLIED_PENDING)


def deviations_for(obj):
    ct = ContentType.objects.get_for_model(obj)
    condition = Q(netbox_object_type=ct, netbox_object_id=obj.pk)
    if isinstance(obj, Device):
        condition |= Q(device=obj)
    elif isinstance(obj, VirtualMachine):
        condition |= Q(virtual_machine=obj)
    elif isinstance(obj, Site):
        condition |= Q(site=obj)
    return Deviation.objects.filter(condition)


def badge(obj, user=None):
    """Active deviations. NetBox gives a tab's badge no user, so the badge itself counts all of them."""
    qs = deviations_for(obj)
    if user is not None:
        qs = qs.restrict(user, "view")
    return qs.filter(status__in=ACTIVE, informational=False).count() or None


def _make_tab(model):
    @register_model_view(model, name="drift", path="drift")
    class DriftTabView(generic.ObjectView):
        queryset = model.objects.all()
        template_name = "netbox_drift/object_drift_tab.html"
        tab = ViewTab(label="Drift", badge=badge, permission="netbox_drift.view_deviation", weight=3000)

        def get_extra_context(self, request, instance):
            qs = deviations_for(instance).restrict(request.user, "view")
            show_all = request.GET.get("all") == "1"
            if not show_all:
                qs = qs.filter(status__in=ACTIVE + (DeviationStatusChoices.SUPPRESSED,))
            table = DeviationTable(qs.order_by("-last_seen"))
            table.configure(request)
            context = {"deviations_table": table, "show_all": show_all, "active_count": badge(instance, request.user) or 0,
                       "base_template": f"{instance._meta.app_label}/{instance._meta.model_name}.html"}
            if isinstance(instance, Device) and request.user.has_perm("netbox_drift.view_sshsession"):
                context["ssh_sessions_url"] = reverse("plugins:netbox_drift:sshsession_list") +                     f"?device_id={instance.pk}"
            return context

    DriftTabView.__name__ = f"{model.__name__}DriftView"
    return DriftTabView


TAB_VIEWS = [_make_tab(model) for model in (Device, Interface, IPAddress, VLAN, VirtualMachine, Site)]
