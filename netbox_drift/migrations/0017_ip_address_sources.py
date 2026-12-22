"""
DNS and Network scan data sources become one type, IP addresses, with what to do ticked on the source (check_dns,
sweep). A scan source's link to a DNS source (dns_source) is replaced by that source's DNS settings, copied in.
"""
from django.db import migrations

DNS_SETTINGS = ("servers", "zones", "use_axfr", "lookup_timeout")


def merge(apps, schema_editor):
    DataSource = apps.get_model("netbox_drift", "DataSource")
    dns_sources = {s.pk: dict(s.parameters or {}) for s in DataSource.objects.filter(type="dns")}
    for source in DataSource.objects.filter(type__in=("dns", "scan")):
        params = dict(source.parameters or {})
        concurrency = params.pop("concurrency", None)
        if source.type == "dns":
            params.update(check_dns=True, sweep=False)
            if concurrency:
                params["lookup_concurrency"] = concurrency
        else:
            params.update(check_dns=False, sweep=True)
            if concurrency:
                params["sweep_concurrency"] = concurrency
            linked = dns_sources.get(params.pop("dns_source", None))
            for key in DNS_SETTINGS:
                if linked and key in linked:
                    params[key] = linked[key]
        source.type = "addresses"
        source.parameters = params
        source.save(update_fields=["type", "parameters"])


def split(apps, schema_editor):
    DataSource = apps.get_model("netbox_drift", "DataSource")
    for source in DataSource.objects.filter(type="addresses"):
        params = dict(source.parameters or {})
        sweep = params.pop("sweep", False)
        params.pop("check_dns", None)
        concurrency = params.pop("sweep_concurrency" if sweep else "lookup_concurrency", None)
        if concurrency:
            params["concurrency"] = concurrency
        source.type = "scan" if sweep else "dns"
        source.parameters = params
        source.save(update_fields=["type", "parameters"])


class Migration(migrations.Migration):
    dependencies = [("netbox_drift", "0016_source_coverage")]
    operations = [migrations.RunPython(merge, split)]
