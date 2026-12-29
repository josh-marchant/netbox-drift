"""Stored credentials: who may read them, and who may choose where they are sent."""
from unittest import mock

from django.contrib.contenttypes.models import ContentType
from django.urls import reverse
from jinja2.exceptions import SecurityError
from rest_framework.test import APIClient

from core.models import ObjectType
from dcim.models import Device, Site
from extras.models import Tag
from users.models import ObjectPermission
from utilities.jinja2 import render_jinja2
from utilities.testing import TestCase

from ..collectors.base import CollectorError
from ..models import (
    ComplianceRule, Credential, CredentialAssignment, DataSource, EmailSettings, Suppression,
)
from ..secrets import crypto, store_secrets
from .test_views import form_data
from .utils import TEST_KEK, TEST_KEK_2, Fixtures, drift_settings, ingest_and_process, make_source, device_envelope

API = "plugins-api:netbox_drift-api"
INVENTORY = {"clusters": ["DC1/lab", "DC1/prod"], "folders": ["vm"], "pools": ["Resources"], "portgroups": ["Backup"]}
LIST_INVENTORY = "netbox_drift.collectors.vcenter.list_inventory"
LIST_ORGANISATIONS = "netbox_drift.collectors.meraki.list_organisations"
SOURCE_BASE = {"priority": 100, "schedule_type": "manual", "concurrency": 5, "timeout": 60}


def page(name, *args):
    return reverse(f"plugins:netbox_drift:{name}", args=args)


def browser_data(form, **overrides):
    """form_data() without NetBox's "changed since the form was rendered" marker, so it can be posted again."""
    return form_data(form, **{"_init_time": None, **overrides})


def make_credential(name, type="vcenter", **secrets):
    credential = Credential(name=name, type=type, username="reader")
    store_secrets(credential, secrets or {"password": "stored-pw"})
    credential.save()
    return credential


@drift_settings()
class CredentialTestCase(TestCase):
    """A user who can edit sources, assignments and mail settings and view credentials, but not change them."""

    user_permissions = tuple(f"netbox_drift.{action}_{model}" for model in (
        "datasource", "credentialassignment", "emailsettings") for action in ("view", "add", "change")) + (
        "netbox_drift.view_credential", "dcim.view_site", "dcim.view_devicerole")

    def allow(self, action, model=Credential, **constraints):
        permission = ObjectPermission.objects.create(name=f"{action} {model.__name__} {constraints}", actions=[action],
                                                     constraints=constraints or None)
        permission.users.add(self.user)
        permission.object_types.add(ObjectType.objects.get_for_model(model))
        if hasattr(self.user, "_object_perm_cache"):
            del self.user._object_perm_cache
        return permission

    def api(self):
        client = APIClient()
        client.force_authenticate(self.user)
        client.force_login(self.user)
        return client

    def assertSaved(self, response):
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)

    def assertRefused(self, response):
        self.assertEqual(response.status_code, 200)
        self.assertIn("permission to change this credential", str(response.context["form"].errors))


class SandboxTests(CredentialTestCase):
    def test_templates_cannot_read_or_change_secrets(self):
        credential = make_credential("vc")
        source = DataSource.objects.create(name="vc", type="vcenter", credential=credential,
                                           parameters={"host": "vc.example.com"})
        assignment = CredentialAssignment.objects.create(credential=credential,
                                                         scope=Site.objects.create(name="HQ", slug="hq"))
        for code in ("{{ source.credential.get_secrets() }}", "{{ assignment.credential.get_secrets() }}",
                     "{{ source.credential.set_secrets({'password': 'x'}) }}",
                     "{{ source.credential.record_use(False, 'x') }}", "{{ source.generate_token() }}"):
            with self.subTest(code), self.assertRaises(SecurityError):
                render_jinja2(code, {"source": source, "assignment": assignment})
        self.assertEqual(render_jinja2("{{ source.credential.name }}", {"source": source}), "vc")
        self.assertEqual(credential.get_secrets(), {"password": "stored-pw"})  # Drift itself still can


class CredentialApiTests(CredentialTestCase):
    user_permissions = CredentialTestCase.user_permissions + (
        "netbox_drift.add_credential", "netbox_drift.change_credential")

    def test_bulk_create_keeps_each_items_secret(self):
        response = self.api().post(reverse(f"{API}:credential-list"), [
            {"name": "one", "type": "ssh_password", "password": "pw-one"},
            {"name": "two", "type": "snmp_v2c", "community": "community-two"},
            {"name": "three", "type": "ssh_password"}], format="json")
        self.assertEqual(response.status_code, 201, response.content)
        secrets = {c.name: c.get_secrets() if c.is_set else {} for c in Credential.objects.all()}
        self.assertEqual(secrets, {"one": {"password": "pw-one"}, "two": {"community": "community-two"}, "three": {}})
        self.assertNotIn("pw-one", response.content.decode())

    def test_bulk_patch_keeps_each_items_secret(self):
        one, two, three = (make_credential(n, "ssh_password") for n in ("one", "two", "three"))
        response = self.api().patch(reverse(f"{API}:credential-list"), [
            {"id": one.pk, "password": "new-one"}, {"id": two.pk, "password": "new-two"},
            {"id": three.pk, "description": "no new secret"}], format="json")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual({c.name: c.get_secrets()["password"] for c in Credential.objects.all()},
                         {"one": "new-one", "two": "new-two", "three": "stored-pw"})


class KeyringTests(CredentialTestCase):
    def test_latest_version_is_the_highest_number(self):
        ring = {"9": TEST_KEK, "10": TEST_KEK_2}
        with drift_settings(kek=ring, kek_current=None):
            self.assertEqual(crypto.load_keyring()[1], "10")
        with drift_settings(kek={"2026-02": TEST_KEK, "2026-10": TEST_KEK_2}, kek_current=None):
            self.assertEqual(crypto.load_keyring()[1], "2026-10")

    def test_current_version_missing_from_the_ring(self):
        credential = make_credential("c", "ssh_password")
        with drift_settings(kek={"1": TEST_KEK}, kek_current="3"):
            self.assertFalse(crypto.is_configured())
            with self.assertRaisesMessage(crypto.KEKNotConfigured, "kek_current is '3'"):
                crypto.current_local_version()
            self.assertEqual(credential.get_secrets(), {"password": "stored-pw"})  # the old key still reads

    def test_azure_cache_is_per_credential_type(self):
        from ..secrets.backends import AzureReferenceBackend, clear_cache

        clear_cache()
        self.addCleanup(clear_cache)
        backend, secret = AzureReferenceBackend(), mock.Mock(value="abc")
        where = {"backend": "azure_reference", "vault_name": "kv-one", "vault_secret_name": "shared"}
        with drift_settings(vault_cache_seconds=60), mock.patch.object(backend, "_client") as client:
            client.return_value.get_secret.return_value = secret
            self.assertEqual(backend.get(Credential(type="ssh_password", **where)), {"password": "abc"})
            self.assertEqual(backend.get(Credential(type="snmp_v2c", **where)), {"community": "abc"})
            backend.get(Credential(type="snmp_v2c", **where))
            self.assertEqual(client.return_value.get_secret.call_count, 2)
