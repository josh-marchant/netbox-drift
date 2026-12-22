import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_drift', '0023_onboarding'),
    ]

    operations = [
        migrations.AddField(
            model_name='deviation',
            name='depends_on',
            field=models.ForeignKey(blank=True, editable=False, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='dependents', to='netbox_drift.deviation'),
        ),
    ]
