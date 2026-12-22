from django.db import migrations

UNUSED = {"vcenter": "vCenter answers for its collected clusters", "meraki": "Meraki answers for its mapped sites"}
TARGETED = ("devices", "idrac")


def clear_unused_scopes(apps, schema_editor):
    """
    A source's sites, regions, device tags and prefixes now only mean something where the form shows them: the devices
    to collect (network devices, iDRACs, in filter mode) and an external source's Coverage. Clear them elsewhere, so
    nothing hidden changes what is collected or reported missing:

    - vCenter and Meraki: they answer for what they collect (clusters, mapped sites). A scope used to decide which
      devices could be reported missing, which raised every non-host device at a vCenter scope site.
    - Network devices and iDRACs collecting specific devices: picks had to be inside the scope, so the targets stay
      the same.
    """
    DataSource = apps.get_model("netbox_drift", "DataSource")
    for source in DataSource.objects.all():
        specific = source.type in TARGETED and "id" in (source.targets_filter or {})
        if source.type not in UNUSED and not specific:
            continue
        had = [name for name, present in (
            ("sites", source.scope_sites.exists()), ("regions", source.scope_regions.exists()),
            ("device tags", source.scope_tags.exists()), ("prefixes", bool(source.scope_prefixes))) if present]
        if not had:
            continue
        source.scope_sites.clear()
        source.scope_regions.clear()
        source.scope_tags.clear()
        source.scope_prefixes = []
        source.save(update_fields=["scope_prefixes"])
        why = UNUSED.get(source.type, "it collects specific devices")
        print(f"\n  netbox_drift: cleared the scope ({', '.join(had)}) of data source {source.name!r}: {why}.",
              end="")


class Migration(migrations.Migration):
    """Data sources answer for what they collect; the old Scope only stays as filters or an external Coverage."""

    dependencies = [
        ('netbox_drift', '0015_credential_assignment_filter'),
    ]

    operations = [
        migrations.RunPython(clear_unused_scopes, migrations.RunPython.noop),
    ]
