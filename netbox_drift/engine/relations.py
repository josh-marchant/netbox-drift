"""
vCenter relation rules: which NetBox site, tenant, role and platform a VM should have, from its cluster, name,
folder, resource pool or guest OS (see models.RelationRule). Used to pre-fill the fix that adds a VM or a cluster, and
to compare matched VMs.
"""
import re

FIELDS = ("site", "tenant", "role", "platform")


def vm_vlan(vm, vid, portgroup=""):
    """
    The NetBox VLAN a VM adapter's port group stands for: the one VLAN with that VID available to the VM (its site's,
    its cluster's or cluster group's VLAN groups, or global), as NetBox accepts on a VM interface (global or at the
    VM's site). Several: the one named like the port group. None when there is no single answer.
    """
    from django.db.models import Q
    from ipam.models import VLAN

    try:
        vid = int(vid)
    except (TypeError, ValueError):
        return None
    hits = list(VLAN.objects.get_for_virtualmachine(vm).filter(vid=vid)
                .filter(Q(site__isnull=True) | Q(site_id=vm.site_id)).distinct()[:20])
    if len(hits) > 1 and portgroup:
        hits = [v for v in hits if v.name.strip().lower() == str(portgroup).strip().lower()] or hits
    return hits[0] if len(hits) == 1 else None
_VALUE_KEYS = {"cluster": "cluster", "vm_name": "name", "folder": "folder", "resource_pool": "resource_pool",
               "guest_os": "guest_os"}


def _search(pattern, value):
    try:
        return re.search(pattern, value, re.IGNORECASE) is not None
    except re.error:
        return False


class Relations:
    """The rules of one data source, loaded once per snapshot."""

    def __init__(self, source):
        from ..models import RelationRule

        self.rules = list(RelationRule.objects.filter(data_source=source).order_by("weight", "pk")
                          .select_related("site", "tenant", "role", "platform")) if source and source.pk else []
        self._platforms = {}

    def resolve(self, data, cluster_only=False, platform_fallback=True):
        """
        {"site": Site, "tenant": Tenant, "role": DeviceRole, "platform": Platform} for a VM's observed data (only the
        fields something resolves). Without a platform rule, `platform_fallback` uses a NetBox platform named exactly
        like the guest OS. `cluster_only`: only site rules on the cluster name, for a cluster's {"cluster": name}.
        """
        result = {}
        for rule in self.rules:
            if rule.field in result or rule.target is None:
                continue
            if cluster_only and (rule.match_on != "cluster" or rule.field != "site"):
                continue
            value = str(data.get(_VALUE_KEYS.get(rule.match_on, "")) or "")
            if not value:
                continue
            values = [value]
            if rule.match_on in ("folder", "resource_pool"):
                values.append(value.rsplit("/", 1)[-1])  # the path, or the folder's/pool's own name
            if any(_search(rule.pattern, v) for v in values):
                result[rule.field] = rule.target
        if platform_fallback and not cluster_only and "platform" not in result and data.get("guest_os"):
            platform = self.platform_named(data["guest_os"])
            if platform is not None:
                result["platform"] = platform
        return result

    def platform_named(self, name):
        from dcim.models import Platform

        key = str(name).strip().lower()
        if key not in self._platforms:
            hits = list(Platform.objects.filter(name__iexact=key)[:2])
            self._platforms[key] = hits[0] if len(hits) == 1 else None
        return self._platforms[key]

    def compared(self, data, vm):
        """
        Names to compare with the matched NetBox VM: {"site": "London", ...}. The site is left out when the VM's
        cluster is scoped to another site, since NetBox only accepts the cluster's site. A platform named like the
        guest OS only fills an empty platform: vCenter's generic names ("Ubuntu Linux (64-bit)") never replace a
        platform chosen in NetBox ("Ubuntu 24"); a platform rule does.
        """
        resolved = self.resolve(data, platform_fallback=getattr(vm, "platform_id", None) is None)
        site = resolved.get("site")
        cluster_site = getattr(getattr(vm, "cluster", None), "_site_id", None)
        if site is not None and cluster_site and cluster_site != site.pk:
            resolved.pop("site")
        return {name: obj.name for name, obj in resolved.items()}
