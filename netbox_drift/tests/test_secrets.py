"""Credential store: envelope encryption, KEK rotation, vault backends (mocked), write-only handling, masking."""
import io
import json
import logging
from types import SimpleNamespace
from unittest import mock

from django.core.management import call_command
from django.test import TestCase

from ..models import Credential
from ..secrets import crypto, resolve_secrets, sanitise, secret_scope, store_secrets, test_access
from ..secrets.backends import VaultError, clear_cache
from ..secrets.masking import SecretMaskingFilter
from .utils import TEST_KEK, TEST_KEK_2, drift_settings


@drift_settings()
class EnvelopeTests(TestCase):
    def test_round_trip_and_unique_data_keys(self):
        a = crypto.encrypt_values({"password": "s3cret"}, "local:1")
        b = crypto.encrypt_values({"password": "s3cret"}, "local:1")
        self.assertNotEqual(a, b)  # random data key and nonce per secret
        self.assertEqual(crypto.decrypt_values(*a, "local:1"), {"password": "s3cret"})
        self.assertNotIn("s3cret", a[0] + a[1])

    def test_tamper_detected(self):
        ciphertext, wrapped = crypto.encrypt_values({"password": "x"}, "local:1")
        tampered = ciphertext[:-4] + ("AAAA" if not ciphertext.endswith("AAAA") else "BBBB")
        with self.assertRaises(crypto.EncryptionError):
            crypto.decrypt_values(tampered, wrapped, "local:1")

    def test_missing_kek_version(self):
        ciphertext, wrapped = crypto.encrypt_values({"password": "x"}, "local:1")
        with drift_settings(kek={"2": TEST_KEK_2}, kek_current="2"):
            with self.assertRaises(crypto.KEKNotConfigured):
                crypto.decrypt_values(ciphertext, wrapped, "local:1")

    def test_keyring_from_env(self):
        with drift_settings(kek={}), mock.patch.dict("os.environ", {"DRIFT_KEK": f"2={TEST_KEK_2},1={TEST_KEK}"}):
            ring, current = crypto.load_keyring()
            self.assertEqual(current, "2")
            self.assertEqual(set(ring), {"1", "2"})
        self.assertEqual(len(crypto.generate_kek()), 44)

    def test_invalid_kek(self):
        with drift_settings(kek={"1": "not-base64!"}):
            self.assertFalse(crypto.is_configured())


@drift_settings()
class CredentialStoreTests(TestCase):
    def make(self, **kwargs):
        credential = Credential(name=kwargs.pop("name", "sw"), type=kwargs.pop("type", "ssh_password"),
                                username="netops", **kwargs)
        return credential

    def test_store_merge_and_never_serialised(self):
        credential = self.make()
        store_secrets(credential, {"password": "p1", "enable_secret": "e1", "api_key": "ignored"})
        credential.save()
        self.assertEqual(credential.secret_fields_set, ["enable_secret", "password"])
        self.assertEqual(resolve_secrets(credential), {"password": "p1", "enable_secret": "e1"})
        # Blank values keep existing ones (form/API "leave blank to keep").
        store_secrets(credential, {"password": "", "enable_secret": "e2"}, merge=True)
        self.assertEqual(resolve_secrets(credential), {"password": "p1", "enable_secret": "e2"})
        snapshot = credential.serialize_object()
        self.assertNotIn("ciphertext", json.dumps(snapshot))
        self.assertNotIn("wrapped_key", json.dumps(snapshot))
        self.assertTrue(credential.is_set)
        ok, message = test_access(credential)
        self.assertTrue(ok, message)
        self.assertNotIn("p1", message)

    def test_rotation_command(self):
        credential = self.make()
        store_secrets(credential, {"password": "rotate-me"})
        credential.save()
        old_cipher = credential.ciphertext
        with drift_settings(kek={"1": TEST_KEK, "2": TEST_KEK_2}, kek_current="2"):
            out = io.StringIO()
            call_command("drift_rotate_kek", "--dry-run", stdout=out)
            credential.refresh_from_db()
            self.assertEqual(credential.kek_version, "local:1")
            call_command("drift_rotate_kek", stdout=out)
            credential.refresh_from_db()
            self.assertEqual(credential.kek_version, "local:2")
            self.assertEqual(credential.ciphertext, old_cipher)  # secret untouched, only the key re-wrapped
            self.assertEqual(resolve_secrets(credential)["password"], "rotate-me")
        with drift_settings(kek={"2": TEST_KEK_2}, kek_current="2"):
            self.assertEqual(resolve_secrets(credential)["password"], "rotate-me")  # old KEK no longer needed

    def test_secret_scope_masks_logs(self):
        with secret_scope({"password": "hunter2-secret"}):
            self.assertEqual(sanitise("login with hunter2-secret failed"), "login with [redacted] failed")
            record = logging.LogRecord("netbox_drift", logging.ERROR, __file__, 1, "pw=%s", ("hunter2-secret",), None)
            SecretMaskingFilter().filter(record)
            self.assertNotIn("hunter2-secret", record.getMessage())
        self.assertIn("[redacted]", sanitise("password=abc123"))
        self.assertIn("[redacted private key]", sanitise("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE "
                                                         "KEY-----"))


class _FakeSecret(SimpleNamespace):
    pass


@drift_settings(azure_keywrap_key_id="https://vault.example.net/keys/kek/1")
class VaultBackendTests(TestCase):
    def setUp(self):
        clear_cache()

    def test_azure_reference_read_write(self):
        credential = Credential(name="meraki", type="meraki_api_key", backend="azure_reference", vault_name="kv1",
                                vault_secret_name="meraki-key")
        client = mock.Mock()
        client.get_secret.return_value = _FakeSecret(value="api-key-value")
        with mock.patch("netbox_drift.secrets.backends.AzureReferenceBackend._client", return_value=client):
            self.assertEqual(resolve_secrets(credential), {"api_key": "api-key-value"})
            client.get_secret.assert_called_with("meraki-key", None)
            store_secrets(credential, {"api_key": "new-value"})
            client.set_secret.assert_called_with("meraki-key", "new-value")
        self.assertEqual(credential.ciphertext, "")  # reference mode keeps no copy

    def test_azure_reference_json_secret_and_failure(self):
        credential = Credential(name="sw", type="ssh_password", backend="azure_reference", vault_name="kv1",
                                vault_secret_name="sw")
        client = mock.Mock()
        client.get_secret.return_value = _FakeSecret(value=json.dumps({"password": "p", "enable_secret": "e",
                                                                       "junk": "x"}))
        with mock.patch("netbox_drift.secrets.backends.AzureReferenceBackend._client", return_value=client):
            self.assertEqual(resolve_secrets(credential), {"password": "p", "enable_secret": "e"})
        client.get_secret.side_effect = RuntimeError("unreachable")
        with mock.patch("netbox_drift.secrets.backends.AzureReferenceBackend._client", return_value=client):
            with self.assertRaises(VaultError):
                resolve_secrets(credential)
            ok, message = test_access(credential)
            self.assertFalse(ok)

    def test_cache_only_when_enabled(self):
        credential = Credential(name="m", type="meraki_api_key", backend="azure_reference", vault_name="kv1",
                                vault_secret_name="m")
        client = mock.Mock()
        client.get_secret.return_value = _FakeSecret(value="v")
        with mock.patch("netbox_drift.secrets.backends.AzureReferenceBackend._client", return_value=client):
            resolve_secrets(credential)
            resolve_secrets(credential)
            self.assertEqual(client.get_secret.call_count, 2)
            with drift_settings(vault_cache_seconds=300):
                clear_cache()
                resolve_secrets(credential)
                resolve_secrets(credential)
                self.assertEqual(client.get_secret.call_count, 3)

    def test_azure_keywrap(self):
        wrapped_store = {}

        def wrap(key_id, data_key):
            wrapped_store["k"] = data_key
            return b"wrapped-by-vault"

        def unwrap(key_id, wrapped):
            self.assertEqual(wrapped, b"wrapped-by-vault")
            return wrapped_store["k"]

        credential = Credential(name="kw", type="ssh_password", backend="azure_keywrap")
        with mock.patch("netbox_drift.secrets.backends.azure_wrap_key", side_effect=wrap), \
                mock.patch("netbox_drift.secrets.backends.azure_unwrap_key", side_effect=unwrap):
            store_secrets(credential, {"password": "kw-pass"})
            self.assertTrue(credential.kek_version.startswith("azure:"))
            self.assertEqual(resolve_secrets(credential), {"password": "kw-pass"})

    def test_hashicorp_and_aws(self):
        credential = Credential(name="hv", type="ssh_password", backend="hashicorp", vault_secret_name="net/sw")
        response = mock.Mock(status_code=200, content=b"{}")
        response.json.return_value = {"data": {"data": {"password": "hv-pass"}}}
        with drift_settings(hashicorp_vault_url="https://vault.example.net"), \
                mock.patch.dict("os.environ", {"VAULT_TOKEN": "t"}), \
                mock.patch("requests.request", return_value=response) as request:
            self.assertEqual(resolve_secrets(credential), {"password": "hv-pass"})
            self.assertIn("/v1/secret/data/net/sw", request.call_args[0][1])
        aws = Credential(name="aws", type="api_token", backend="aws", vault_name="eu-west-2",
                         vault_secret_name="drift/token")
        client = mock.Mock()
        client.get_secret_value.return_value = {"SecretString": "tok"}
        with mock.patch("netbox_drift.secrets.backends.AWSBackend._client", return_value=client):
            self.assertEqual(resolve_secrets(aws), {"api_key": "tok"})


class ExportTemplateGuardTests(TestCase):
    def test_credentials_cannot_have_export_templates(self):
        from django.core.exceptions import ValidationError

        from core.models import ObjectType
        from extras.models import ExportTemplate

        from django.db import transaction

        template = ExportTemplate.objects.create(name="leak", template_code="{{ object.ciphertext }}")
        with self.assertRaises(ValidationError), transaction.atomic():
            template.object_types.add(ObjectType.objects.get_by_natural_key("netbox_drift", "credential"))
        template.object_types.add(ObjectType.objects.get_by_natural_key("netbox_drift", "deviation"))
