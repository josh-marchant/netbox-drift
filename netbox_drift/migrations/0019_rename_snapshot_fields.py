"""
Observation.snapshot and SSHSession.snapshot become in_snapshot: a field called `snapshot` hides NetBox's snapshot()
method, which its change log and delete views call ("'Snapshot' object is not callable" when deleting a data source).
The database column stays snapshot_id, so this changes Django's model state only.
"""
import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("netbox_drift", "0018_dns_domain_rules"),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            state_operations=[
                migrations.RenameField(model_name="observation", old_name="snapshot", new_name="in_snapshot"),
                migrations.AlterField(
                    model_name="observation",
                    name="in_snapshot",
                    field=models.ForeignKey(db_column="snapshot_id", on_delete=django.db.models.deletion.CASCADE,
                                            related_name="observations", to="netbox_drift.snapshot",
                                            verbose_name="snapshot"),
                ),
                migrations.AlterModelOptions(name="observation", options={"ordering": ("in_snapshot", "pk")}),
                # The same index (name and columns): only its field name changes.
                migrations.RemoveIndex(model_name="observation", name="netbox_drif_snapsho_483a33_idx"),
                migrations.AddIndex(
                    model_name="observation",
                    index=models.Index(fields=["in_snapshot", "obs_type"], name="netbox_drif_snapsho_483a33_idx"),
                ),
                migrations.RenameField(model_name="sshsession", old_name="snapshot", new_name="in_snapshot"),
                migrations.AlterField(
                    model_name="sshsession",
                    name="in_snapshot",
                    field=models.ForeignKey(blank=True, db_column="snapshot_id", null=True,
                                            on_delete=django.db.models.deletion.SET_NULL,
                                            related_name="ssh_sessions", to="netbox_drift.snapshot",
                                            verbose_name="snapshot"),
                ),
            ],
            database_operations=[],
        ),
    ]
