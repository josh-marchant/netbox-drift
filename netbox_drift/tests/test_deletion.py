"""Deleting data sources, snapshots, observations and SSH sessions through NetBox's views (change logging on)."""
from django.contrib.contenttypes.models import ContentType
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from core.models import ObjectChange
from utilities.testing import TestCase

from ..models import DataSource, Observation, Snapshot, SSHSession
from .utils import drift_settings


@drift_settings()
@override_settings(EXEMPT_VIEW_PERMISSIONS=["*"])
class DeletionTests(TestCase):
    """
    Observation and SSHSession used to have a `snapshot` field, which hid NetBox's snapshot() method: deleting a data
    source, snapshot, observation or SSH session failed ("'Snapshot' object is not callable").
    """

    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()
        self.source = DataSource.objects.create(name="To delete", type="external")
        self.snapshot = Snapshot.objects.create(data_source=self.source, status="completed")
        parent = Observation.objects.create(in_snapshot=self.snapshot, obs_type="device", natural_key={"name": "a"},
                                            key_str="device||a", hash="x")
        Observation.objects.create(in_snapshot=self.snapshot, obs_type="interface", natural_key={"name": "eth0"},
                                   key_str="interface|a|eth0", parent=parent, hash="y")
        self.session = SSHSession.objects.create(data_source=self.source, in_snapshot=self.snapshot, host="10.0.0.1",
                                                 started=timezone.now())

    def delete(self, name, obj):
        response = self.client.post(reverse(f"plugins:netbox_drift:{name}_delete", args=[obj.pk]), {"confirm": True})
        self.assertIn(response.status_code, (302, 200), response.content[:500])
        self.assertFalse(type(obj).objects.filter(pk=obj.pk).exists())

    def logged(self, model):
        return ObjectChange.objects.filter(changed_object_type=ContentType.objects.get_for_model(model))

    def test_delete_data_source(self):
        self.delete("datasource", self.source)
        self.assertFalse(Snapshot.objects.exists())
        self.assertFalse(Observation.objects.exists())
        self.assertFalse(SSHSession.objects.exists())
        self.assertTrue(self.logged(DataSource).filter(action="delete").exists())  # still in the change log
        self.assertFalse(self.logged(Observation).exists())  # collector data: not one change record per row

    def test_delete_snapshot(self):
        self.delete("snapshot", self.snapshot)
        self.assertFalse(Observation.objects.exists())
        self.session.refresh_from_db()
        self.assertIsNone(self.session.in_snapshot_id)  # the session stays, unlinked

    def test_delete_observation_and_session(self):
        self.delete("observation", Observation.objects.get(parent__isnull=True))
        self.assertFalse(Observation.objects.exists())  # its child goes with it
        self.delete("sshsession", self.session)

    def test_bulk_delete_sessions(self):
        response = self.client.post(reverse("plugins:netbox_drift:sshsession_bulk_delete"),
                                    {"pk": [self.session.pk], "confirm": True, "_confirm": True})
        self.assertIn(response.status_code, (302, 200))
        self.assertFalse(SSHSession.objects.exists())

    def test_api_and_filters_keep_the_snapshot_name(self):
        observation = Observation.objects.get(parent__isnull=True)
        data = self.client.get(reverse("plugins-api:netbox_drift-api:observation-detail", args=[observation.pk])).json()
        self.assertEqual(data["snapshot"], self.snapshot.pk)
        data = self.client.get(reverse("plugins-api:netbox_drift-api:sshsession-detail", args=[self.session.pk])).json()
        self.assertEqual(data["snapshot"], self.snapshot.pk)
        listed = self.client.get(reverse("plugins:netbox_drift:observation_list") + f"?snapshot_id={self.snapshot.pk}")
        self.assertContains(listed, observation.key_str[:5])
