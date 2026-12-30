# Removing the Onboarding model (0026) left its change log entries. They protect its content type, so NetBox's upgrade
# failed at remove_stale_contenttypes. The entries describe a model that no longer exists, so they can't be opened.

from django.db import migrations
from django.db.models import Q


def forwards(apps, schema_editor):
    alias = schema_editor.connection.alias
    ContentType = apps.get_model("contenttypes", "ContentType")
    ObjectChange = apps.get_model("core", "ObjectChange")
    stale = list(ContentType.objects.using(alias).filter(app_label="netbox_drift", model="onboarding")
                 .values_list("pk", flat=True))
    if stale:
        ObjectChange.objects.using(alias).filter(
            Q(changed_object_type__in=stale) | Q(related_object_type__in=stale)).delete()


class Migration(migrations.Migration):

    dependencies = [
        ("contenttypes", "0002_remove_content_type_name"),
        ("core", "0011_move_objectchange"),
        ("netbox_drift", "0028_source_stale_days"),
    ]

    operations = [
        migrations.RunPython(forwards, migrations.RunPython.noop),
    ]
