from django.db import migrations, models


class Migration(migrations.Migration):
    """Room for a full Azure Key Vault key ID, which didn't fit and made key-wrap mode fail on save."""

    dependencies = [
        ("netbox_drift", "0026_remove_onboarding"),
    ]

    operations = [
        migrations.AlterField(
            model_name="credential",
            name="kek_version",
            field=models.CharField(blank=True, editable=False, max_length=300),
        ),
    ]
