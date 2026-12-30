# Azure virtual networks and the VRF each is in.

import django.db.models.deletion
import netbox.models.deletion
import taggit.managers
import utilities.json
from django.db import migrations, models

import netbox_drift.models.sources


class Migration(migrations.Migration):

    dependencies = [
        ('extras', '0134_owner'),
        ('ipam', '0086_gfk_indexes'),
        ('netbox_drift', '0029_onboarding_change_log'),
    ]

    operations = [
        migrations.CreateModel(
            name='VNetMapping',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ('created', models.DateTimeField(auto_now_add=True, null=True)),
                ('last_updated', models.DateTimeField(auto_now=True, null=True)),
                ('custom_field_data', models.JSONField(blank=True, default=dict, encoder=utilities.json.CustomFieldJSONEncoder)),
                ('external_id', models.CharField(max_length=400)),
                ('external_name', models.CharField(blank=True, max_length=200)),
                ('address_spaces', models.JSONField(blank=True, default=list, editable=False, validators=[netbox_drift.models.sources._validate_networks])),
                ('data_source', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='vnet_mappings', to='netbox_drift.datasource')),
                ('tags', taggit.managers.TaggableManager(through='extras.TaggedItem', to='extras.Tag')),
                ('vrf', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='ipam.vrf')),
            ],
            options={
                'verbose_name': 'virtual network',
                'ordering': ('data_source', 'external_name'),
                'constraints': [models.UniqueConstraint(fields=('data_source', 'external_id'), name='drift_vnetmapping_unique')],
            },
            bases=(netbox.models.deletion.DeleteMixin, models.Model),
        ),
    ]
