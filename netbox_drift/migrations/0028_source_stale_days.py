import django.core.validators
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_drift', '0027_credential_kek_version_length'),
    ]

    operations = [
        migrations.AddField(
            model_name='driftsettings',
            name='source_stale_days',
            field=models.PositiveSmallIntegerField(blank=True, null=True,
                                                   validators=[django.core.validators.MinValueValidator(1)]),
        ),
    ]
