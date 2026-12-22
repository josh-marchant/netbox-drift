import django.db.models.deletion
from django.db import migrations, models


def rule_field_to_fk(apps, schema_editor):
    """Suppressions made from a compliance deviation stored the rule as field 'rule:<pk>': give them the rule itself."""
    Suppression = apps.get_model("netbox_drift", "Suppression")
    ComplianceRule = apps.get_model("netbox_drift", "ComplianceRule")
    for suppression in Suppression.objects.filter(field__startswith="rule:"):
        pk = suppression.field[5:]
        if pk.isdigit() and ComplianceRule.objects.filter(pk=int(pk)).exists():
            suppression.compliance_rule_id, suppression.field = int(pk), ""
            suppression.save(update_fields=["compliance_rule", "field"])


def fk_to_rule_field(apps, schema_editor):
    Suppression = apps.get_model("netbox_drift", "Suppression")
    for suppression in Suppression.objects.filter(compliance_rule__isnull=False, field=""):
        suppression.field = f"rule:{suppression.compliance_rule_id}"
        suppression.save(update_fields=["field"])


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_drift', '0019_rename_snapshot_fields'),
    ]

    operations = [
        migrations.AddField(
            model_name='suppression',
            name='compliance_rule',
            field=models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.CASCADE, related_name='+', to='netbox_drift.compliancerule'),
        ),
        migrations.RunPython(rule_field_to_fk, fk_to_rule_field),
    ]
