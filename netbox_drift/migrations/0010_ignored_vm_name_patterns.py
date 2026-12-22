from django.db import migrations


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_drift', '0009_detection_exceptions'),
    ]

    operations = [
        migrations.RenameField(
            model_name='driftsettings',
            old_name='ignored_vm_name_prefixes',
            new_name='ignored_vm_name_patterns',
        ),
    ]
