from django.db import migrations


class Migration(migrations.Migration):
    """Onboarding's alert hold becomes the quiet period for new devices and VMs; a saved value carries over."""

    dependencies = [
        ('netbox_drift', '0024_deviation_depends_on'),
    ]

    operations = [
        migrations.RenameField(
            model_name='driftsettings',
            old_name='onboarding_alert_hold_hours',
            new_name='new_object_quiet_hours',
        ),
    ]
