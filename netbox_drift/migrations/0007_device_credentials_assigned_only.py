"""
Network devices now use only credentials assigned to each device (or its tag, platform, role, site or region).

- Assignments scoped to a data source are no longer supported. One on a vCenter/Meraki source becomes that source's
  credential when it has none and the type fits (those collectors only ever read the source's credential); the rest
  are removed.
- The data source's own credential is cleared on network-device and external sources, where it is no longer used.
"""

from django.db import migrations

ACCOUNT_TYPES = {"vcenter": ("vcenter", "http_basic"), "meraki": ("meraki_api_key", "api_token")}


def forwards(apps, schema_editor):
    ContentType = apps.get_model("contenttypes", "ContentType")
    CredentialAssignment = apps.get_model("netbox_drift", "CredentialAssignment")
    DataSource = apps.get_model("netbox_drift", "DataSource")

    source_type = ContentType.objects.filter(app_label="netbox_drift", model="datasource").first()
    if source_type is not None:
        scoped = CredentialAssignment.objects.filter(scope_type=source_type).select_related("credential")
        for assignment in scoped.order_by("priority", "pk"):
            source = DataSource.objects.filter(pk=assignment.scope_id).first()
            if source is not None and source.credential_id is None and \
                    assignment.credential.type in ACCOUNT_TYPES.get(source.type, ()):
                source.credential_id = assignment.credential_id
                source.save(update_fields=["credential"])
        scoped.delete()

    DataSource.objects.exclude(type__in=ACCOUNT_TYPES).exclude(credential=None).update(credential=None)


class Migration(migrations.Migration):

    dependencies = [
        ("contenttypes", "0002_remove_content_type_name"),
        ("netbox_drift", "0006_source_of_truth"),
    ]

    operations = [
        migrations.RunPython(forwards, migrations.RunPython.noop),
    ]
