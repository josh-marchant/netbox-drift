"""
Tabs on a data source's page for the objects that belong to it: site mappings, VM relation rules and the object
identities it has linked. They used to be menu entries of their own; the list pages still exist (and still filter
across sources) but are only reached from here.
"""
from django.urls import reverse

from netbox.object_actions import BulkDelete
from netbox.views import generic
from utilities.views import ViewTab, register_model_view

from .. import filtersets, models, tables


def _visible_for(types, related):
    """Show the tab for these source types, or for any source that already has some of these objects."""
    def visible(instance):
        return instance.type in types or getattr(instance, related).exists()
    return visible


class _SourceChildrenView(generic.ObjectChildrenView):
    queryset = models.DataSource.objects.all()
    template_name = "netbox_drift/datasource_children.html"
    related = None  # related_name on DataSource
    select = ()
    add_url = None  # URL name of the child add view, or None
    help_text = ""

    def get_children(self, request, parent):
        return self.child_model.objects.restrict(request.user, "view").filter(data_source=parent) \
            .select_related(*self.select)

    def get_table(self, data, request, bulk_actions=True):
        table = super().get_table(data, request, bulk_actions)
        table.columns.hide("data_source")  # always this source
        return table

    def get_extra_context(self, request, instance):
        add = None
        model = self.child_model._meta
        if self.add_url and request.user.has_perm(f"{model.app_label}.add_{model.model_name}"):
            add = f"{reverse(self.add_url)}?data_source={instance.pk}&return_url={request.path}"
        return {"add_url": add, "help_text": self.help_text}


@register_model_view(models.DataSource, name="sitemappings", path="site-mappings")
class DataSourceSiteMappingsView(_SourceChildrenView):
    child_model = models.SiteMapping
    table = tables.SiteMappingTable
    filterset = filtersets.SiteMappingFilterSet
    actions = (BulkDelete,)
    related = "site_mappings"
    select = ("site",)
    add_url = "plugins:netbox_drift:sitemapping_add"
    help_text = "The NetBox site for each of this source's sites, networks or clusters."
    tab = ViewTab(label="Site mappings", permission="netbox_drift.view_sitemapping", weight=500,
                  visible=_visible_for(("meraki", "vcenter"), "site_mappings"),
                  badge=lambda obj: obj.site_mappings.filter(site__isnull=True).count() or None)


@register_model_view(models.DataSource, name="relationrules", path="relation-rules")
class DataSourceRelationRulesView(_SourceChildrenView):
    child_model = models.RelationRule
    table = tables.RelationRuleTable
    filterset = filtersets.RelationRuleFilterSet
    actions = (BulkDelete,)
    related = "relation_rules"
    select = ("site", "tenant", "role", "platform")
    add_url = "plugins:netbox_drift:relationrule_add"
    help_text = ("The site, tenant, role and platform a VM should have in NetBox, from its cluster, name, folder "
                 "(Azure: resource group), resource pool or guest OS. They fill in the fix "
                 "that adds a VM, and VMs are compared with them.")
    tab = ViewTab(label="VM relation rules", permission="netbox_drift.view_relationrule", weight=510,
                  visible=_visible_for(("vcenter", "azure"), "relation_rules"),
                  badge=lambda obj: obj.relation_rules.count() or None)


@register_model_view(models.DataSource, name="dnsdomainrules", path="dns-domains")
class DataSourceDnsDomainRulesView(_SourceChildrenView):
    child_model = models.DnsDomainRule
    table = tables.DnsDomainRuleTable
    filterset = filtersets.DnsDomainRuleFilterSet
    actions = (BulkDelete,)
    related = "dns_domain_rules"
    add_url = "plugins:netbox_drift:dnsdomainrule_add"
    help_text = ("The domain added to a short DNS name (a PTR record holding just app01) when a fix proposes it, for "
                 "addresses in these prefixes, IP ranges or sites. The first matching rule (lowest weight) wins; "
                 "otherwise the source's Domain for short names applies.")
    tab = ViewTab(label="DNS domains", permission="netbox_drift.view_dnsdomainrule", weight=520,
                  visible=_visible_for(("addresses",), "dns_domain_rules"),
                  badge=lambda obj: obj.dns_domain_rules.count() or None)

    def get_children(self, request, parent):
        return super().get_children(request, parent).prefetch_related("prefixes", "ip_ranges", "sites")


@register_model_view(models.DataSource, name="identities", path="identities")
class DataSourceIdentitiesView(_SourceChildrenView):
    child_model = models.ObjectIdentity
    table = tables.ObjectIdentityTable
    filterset = filtersets.ObjectIdentityFilterSet
    actions = ()  # written by applied fixes; unlink one at a time from the identity's page
    related = "identities"
    select = ("object_type", "recorded_by")
    help_text = ("The external IDs this source has linked to NetBox objects, so they are still matched after a "
                 "rename. Applied fixes record them.")
    tab = ViewTab(label="Identities", permission="netbox_drift.view_objectidentity", weight=520,
                  visible=_visible_for((), "identities"),
                  badge=lambda obj: obj.identities.count() or None)
