from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_drift', '0008_deviation_retention'),
    ]

    operations = [
        migrations.AddField(
            model_name='driftsettings',
            name='ignored_vm_name_prefixes',
            field=models.JSONField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='driftsettings',
            name='report_lower_speed',
            field=models.BooleanField(blank=True, null=True),
        ),
    ]
