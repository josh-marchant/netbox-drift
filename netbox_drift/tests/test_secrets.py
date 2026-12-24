"""Credential store: envelope encryption, KEK rotation, vault backends (mocked), write-only handling, masking."""
import asyncio
import datetime
import io
import json
import logging
import os
import tempfile
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest import mock

from django.core.exceptions import ValidationError
from django.core.management import CommandError, call_command
from django.test import TestCase

from ..models import Credential
from ..secrets import crypto, onepassword, resolve_secrets, sanitise, secret_scope, store_secrets, sync_storage, test_access
from ..secrets.backends import VaultError, VaultNotFound, clear_cache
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

    def azure(self, **kwargs):
        return Credential(**{"name": "az", "type": "ssh_password", "backend": "azure_reference", "vault_name": "kv-one",
                             "vault_secret_name": "sw", **kwargs})

    def fake_vault(self, value=None, error=None):
        client = mock.Mock()
        client.get_secret.side_effect = error
        client.get_secret.return_value = _FakeSecret(value=value)
        patcher = mock.patch("netbox_drift.secrets.backends.AzureReferenceBackend._client", return_value=client)
        patcher.start()
        self.addCleanup(patcher.stop)
        return client

    def test_partial_vault_update_keeps_other_fields(self):
        client = self.fake_vault(json.dumps({"password": "p", "enable_secret": "old"}))
        credential = self.azure()
        store_secrets(credential, {"enable_secret": "new"})
        self.assertEqual(json.loads(client.set_secret.call_args[0][1]), {"password": "p", "enable_secret": "new"})
        self.assertEqual(credential.secret_fields_set, ["enable_secret", "password"])

    def test_partial_vault_update_refused_when_unreadable(self):
        client = self.fake_vault(error=VaultError("denied"))
        with self.assertRaisesMessage(VaultError, "Nothing was changed"):
            store_secrets(self.azure(), {"enable_secret": "new"})
        client.set_secret.assert_not_called()
        client.get_secret.side_effect = VaultNotFound("none")  # a new secret has nothing to keep
        store_secrets(self.azure(), {"password": "first"})
        client.set_secret.assert_called_once_with("sw", "first")

    def test_moving_to_a_vault_removes_the_stored_copy_once_readable(self):
        credential = Credential(name="move", type="ssh_password", backend="local")
        store_secrets(credential, {"password": "p"})
        credential.backend, credential.vault_name, credential.vault_secret_name = "azure_reference", "kv-one", "sw"
        client = self.fake_vault(error=VaultNotFound("none"))
        with self.assertRaisesMessage(VaultError, "stored copy was kept"):
            sync_storage(credential)
        self.assertTrue(credential.ciphertext)
        client.get_secret.side_effect = None
        client.get_secret.return_value = _FakeSecret(value="p")
        sync_storage(credential)
        self.assertEqual((credential.ciphertext, credential.wrapped_key, credential.kek_version), ("", "", ""))

    def test_moving_between_local_and_keywrap_rewraps(self):
        credential = Credential(name="move", type="ssh_password", backend="local")
        store_secrets(credential, {"password": "p"})
        credential.backend = "azure_keywrap"
        with mock.patch("netbox_drift.secrets.backends.azure_wrap_key", side_effect=lambda k, d: b"w" + d), \
                mock.patch("netbox_drift.secrets.backends.azure_unwrap_key", side_effect=lambda k, d: d[1:]):
            sync_storage(credential)
            self.assertTrue(credential.kek_version.startswith("azure:"))
            credential.backend = "local"
            sync_storage(credential)
        self.assertTrue(credential.kek_version.startswith("local:"))
        self.assertEqual(resolve_secrets(credential), {"password": "p"})

    def test_keywrap_saves_a_full_key_id_and_pins_the_version(self):
        key = "https://kv-one.vault.azure.net/keys/netbox-drift-kek"
        full = f"{key}/{'a' * 32}"
        credential = Credential(name="kw-long", type="ssh_password", backend="azure_keywrap")
        with drift_settings(azure_keywrap_key_id=key), \
                mock.patch("netbox_drift.secrets.backends._azure_credential"), \
                mock.patch("azure.keyvault.keys.KeyClient.get_key", return_value=SimpleNamespace(id=full)), \
                mock.patch("netbox_drift.secrets.backends.azure_wrap_key", return_value=b"w") as wrap:
            store_secrets(credential, {"password": "p"})
        wrap.assert_called_once_with(full, mock.ANY)
        credential.save()
        credential.refresh_from_db()
        self.assertEqual(credential.kek_version, "azure:" + full)

    def test_vault_names_cannot_redirect_netbox(self):
        for name in ("attacker.example.com/#", "https://kv-one.vault.azure.net/", "kv one", "kv--one", "1kv", "a@b"):
            credential = self.azure(vault_name=name)
            with self.assertRaises(ValidationError) as caught:
                credential.clean()
            self.assertIn("vault_name", caught.exception.message_dict)
            with self.assertRaises(VaultError):  # a row saved before the check existed
                resolve_secrets(credential)
        with self.assertRaises(ValidationError):
            self.azure(vault_secret_name="../keys/x").clean()
        self.azure(vault_name="kv-one", vault_secret_name="sw-core-01", vault_secret_version="0a" * 16).clean()

    def test_azure_errors_say_what_to_fix_without_azures_text(self):
        from azure.core import exceptions as az

        def http(cls, status, text):
            error = cls(text + " canary-value")
            error.status_code = status
            return error

        cases = [
            (http(az.HttpResponseError, 403, "ForbiddenByRbac"), "role assignment"),
            (http(az.HttpResponseError, 403, "ForbiddenByFirewall"), "firewall"),
            (http(az.HttpResponseError, 403, "SecretDisabled"), "is disabled"),
            (http(az.ResourceNotFoundError, 404, "SecretNotFound"), "was not found"),
            (az.ClientAuthenticationError("AADSTS700027: canary-value"), "AADSTS700027"),
            (az.ServiceRequestError("canary-value"), "could not be reached"),
            (http(az.HttpResponseError, 429, ""), "limiting requests"),
        ]
        client = self.fake_vault()
        for error, expected in cases:
            client.get_secret.side_effect = error
            ok, message = test_access(self.azure())
            self.assertFalse(ok)
            self.assertIn(expected, message)
            self.assertNotIn("canary-value", message)
            self.assertEqual(sanitise(message), message)  # masking must not garble our own wording

    def test_expired_vault_secret_is_pointed_out(self):
        client = self.fake_vault()
        for expires, noted in ((datetime.datetime(2020, 1, 2, tzinfo=datetime.UTC), True), (None, False)):
            client.get_secret.return_value = _FakeSecret(value="p", properties=SimpleNamespace(expires_on=expires))
            ok, message = test_access(self.azure())
            self.assertTrue(ok)
            self.assertIn("password", message)
            self.assertEqual("2020-01-02" in message, noted)

    def test_server_never_uses_a_developer_sign_in(self):
        from ..secrets.backends import _azure_credential

        _azure_credential.cache_clear()
        self.addCleanup(_azure_credential.cache_clear)
        with mock.patch("azure.identity.DefaultAzureCredential") as default:
            self.assertIs(_azure_credential(), _azure_credential())
        default.assert_called_once()
        self.assertTrue(default.call_args.kwargs["exclude_cli_credential"])

    def test_rotation_command_reports_a_vault_failure(self):
        credential = Credential(name="kw", type="ssh_password", backend="azure_keywrap")
        with mock.patch("netbox_drift.secrets.backends.azure_wrap_key", return_value=b"w"):
            store_secrets(credential, {"password": "p"})
        credential.save()
        with drift_settings(azure_keywrap_key_id="https://vault.example.net/keys/kek/2"), \
                mock.patch("netbox_drift.secrets.backends.azure_unwrap_key", side_effect=VaultError("denied")):
            with self.assertRaisesMessage(CommandError, "nothing changed"):
                call_command("drift_rotate_kek", stdout=io.StringIO())


def op_field(id, value, title=None, kind="Concealed", section=None):
    return SimpleNamespace(id=id, title=title or id, value=value, field_type=kind, section_id=section)


def op_entry(id, title):
    return SimpleNamespace(id=id, title=title)


LOGIN = [op_field("username", "op-user", kind="Text"), op_field("password", "op-pass"),
         op_field("x1", "op-enable", title="Enable secret", section="s1")]


@drift_settings(onepassword_token_file=None)
class OnePasswordTests(TestCase):
    """Both 1Password backends against a fake SDK client. The event loop and threading are real."""

    def setUp(self):
        clear_cache()
        onepassword._after_fork()  # a fresh session: no IDs remembered from another test
        self.client = mock.Mock()
        self.client.vaults.list = mock.AsyncMock(return_value=[op_entry("v1", "Network")])
        self.client.items.list = mock.AsyncMock(return_value=[op_entry("i1", "core switches")])
        self.client.items.get = mock.AsyncMock(return_value=SimpleNamespace(fields=LOGIN))
        self.client.environments.list = mock.AsyncMock(return_value=[SimpleNamespace(id="e1", name="Drift")])
        self.variables = {"CORE_SW_USERNAME": "env-user", "CORE_SW_PASSWORD": "env-pass", "anything-goes": "second-pass"}
        self.client.environments.list_secrets = mock.AsyncMock(
            side_effect=lambda env, reveal: [SimpleNamespace(name=n) for n in self.variables])
        self.client.environments.get_secret = mock.AsyncMock(
            side_effect=lambda env, name, reveal: SimpleNamespace(value=self.variables[name]))
        for patcher in (mock.patch.object(onepassword._Session, "get_client", mock.AsyncMock(return_value=self.client)),
                        mock.patch.dict("os.environ", {"OP_SERVICE_ACCOUNT_TOKEN": "ops_test"})):
            patcher.start()
            self.addCleanup(patcher.stop)

    def item(self, **kwargs):
        return Credential(**{"name": "op", "type": "ssh_password", "backend": "onepassword_item",
                             "vault_name": "Network", "vault_secret_name": "core switches", **kwargs})

    def environment(self, **kwargs):
        return self.item(**{"backend": "onepassword_env", "vault_name": "Drift", "vault_secret_name": "CORE_SW_PASSWORD",
                            "options": {"variables": {"username": "CORE_SW_USERNAME"}}, **kwargs})

    def test_item_by_name_and_by_id(self):
        for vault, name in (("Network", "core switches"), ("v1", "i1")):
            credential = self.item(vault_name=vault, vault_secret_name=name)
            self.assertEqual(resolve_secrets(credential), {"password": "op-pass", "enable_secret": "op-enable"})
            self.assertEqual(credential.login_username, "op-user")
            self.client.items.get.assert_called_with("v1", "i1")

    def test_ids_are_looked_up_once(self):
        for _ in range(3):
            resolve_secrets(self.item())
        self.assertEqual((self.client.vaults.list.call_count, self.client.items.list.call_count), (1, 1))
        self.assertEqual(self.client.items.get.call_count, 3)  # the secret itself is always read again
        with drift_settings(vault_cache_seconds=60):
            resolve_secrets(self.item())
            cached = self.item()
            resolve_secrets(cached)
            self.assertEqual(self.client.items.get.call_count, 4)
            self.assertEqual(cached.login_username, "op-user")

    def test_replaced_item_is_looked_up_again(self):
        resolve_secrets(self.item())
        self.client.items.get.side_effect = Exception("item not found")
        with self.assertRaises(VaultNotFound):
            resolve_secrets(self.item())
        self.client.items.get.side_effect = None
        self.client.items.list.return_value = [op_entry("i2", "core switches")]
        resolve_secrets(self.item())
        self.client.items.get.assert_called_with("v1", "i2")

    def test_netbox_username_wins_and_the_vaults_is_never_saved(self):
        credential = self.item(username="typed")
        resolve_secrets(credential)
        self.assertEqual(credential.login_username, "typed")
        credential = self.item()
        resolve_secrets(credential)
        credential.save()
        credential.refresh_from_db()
        self.assertEqual(credential.username, "")
        self.assertNotIn("op-user", json.dumps(credential.serialize_object(), default=str))

    def test_item_fields_for_each_type(self):
        cases = [
            ("api_token", [op_field("credential", "k1")], {"api_key": "k1"}),
            ("meraki_api_key", [op_field("password", "k2")], {"api_key": "k2"}),
            ("snmp_v2c", [op_field("password", "no"), op_field("a", "c1", title="Community")], {"community": "c1"}),
            ("snmp_v3", [op_field("a", "k", title="auth-key"), op_field("b", "p", title="PRIV KEY")],
             {"auth_key": "k", "priv_key": "p"}),
            ("ssh_key", [op_field("private_key", "pem", kind="SshKey")], {"private_key": "pem"}),
            ("ssh_key", [op_field("zz", "pem", title="my key", kind="SshKey")], {"private_key": "pem"}),
        ]
        for kind, fields, expected in cases:
            self.client.items.get.return_value = SimpleNamespace(fields=fields)
            self.assertEqual(resolve_secrets(self.item(type=kind)), expected, kind)

    def test_never_returns_a_login_without_its_main_secret(self):
        self.client.items.get.return_value = SimpleNamespace(fields=[op_field("username", "u"), op_field("password", "")])
        with self.assertRaisesMessage(VaultError, "has no 'password' value"):
            resolve_secrets(self.item())
        self.variables.pop("CORE_SW_PASSWORD")
        with self.assertRaisesMessage(VaultError, "'CORE_SW_PASSWORD'"):
            resolve_secrets(self.environment())

    def test_ambiguous_names_are_refused(self):
        self.client.items.list.return_value = [op_entry("i1", "core switches"), op_entry("i2", "core switches")]
        with self.assertRaisesMessage(VaultError, "Enter the ID"):
            resolve_secrets(self.item())
        self.client.items.get.return_value = SimpleNamespace(fields=[
            op_field("password", "p"), op_field("a", "e1", title="enable secret"),
            op_field("b", "e2", title="enable_secret")])
        with self.assertRaisesMessage(VaultError, "more than one 'enable_secret' field"):
            resolve_secrets(self.item(vault_secret_name="i1"))

    def test_environment_reads_only_its_own_variables(self):
        credential = self.environment()
        self.assertEqual(resolve_secrets(credential), {"password": "env-pass"})
        self.assertEqual(credential.login_username, "env-user")
        self.client.environments.list_secrets.assert_called_once_with("e1", False)  # names, not values
        self.assertEqual({c.args[1] for c in self.client.environments.get_secret.call_args_list},
                         {"CORE_SW_USERNAME", "CORE_SW_PASSWORD"})
        # Variables can be called anything, and fields share them if told to.
        credential = self.environment(vault_secret_name="anything-goes", options={"variables": {
            "enable_secret": "anything-goes", "community": "not for this type"}})
        self.assertEqual(resolve_secrets(credential), {"password": "second-pass", "enable_secret": "second-pass"})
        self.assertEqual(credential.login_username, "")
        with self.assertRaisesMessage(VaultNotFound, "'GONE' was not found in the Environment 'Drift'"):
            resolve_secrets(self.environment(options={"variables": {"username": "GONE"}}))

    def test_unknown_environment(self):
        ok, message = test_access(self.environment(vault_name="Nope"))
        self.assertIn("The Environment 'Nope' was not found", message)

    def test_netbox_never_writes(self):
        for credential in (self.item(), self.environment()):
            with self.assertRaisesMessage(VaultError, "only reads from 1Password"):
                store_secrets(credential, {"password": "new"})

    def test_moving_from_local_keeps_the_copy_until_readable(self):
        credential = Credential(name="move", type="ssh_password", backend="local")
        store_secrets(credential, {"password": "p"})
        credential.backend, credential.vault_name, credential.vault_secret_name = "onepassword_item", "Network", "gone"
        with self.assertRaisesMessage(VaultError, "stored copy was kept"):
            sync_storage(credential)
        self.assertTrue(credential.ciphertext)
        credential.vault_secret_name = "core switches"
        sync_storage(credential)
        self.assertEqual((credential.ciphertext, credential.username), ("", ""))

    def test_errors_say_what_to_fix_without_the_sdks_text(self):
        limited = type("RateLimitExceededException", (Exception,), {})
        for error, expected in ((limited("canary"), "request limit"),
                                (Exception("invalid service account token canary"), "did not accept"),
                                (Exception("item not found canary"), "was not found"),
                                (Exception("network error canary"), "could not be reached"),
                                (Exception("canary"), "returned an error")):
            self.client.items.get.side_effect = error
            ok, message = test_access(self.item())
            self.assertFalse(ok)
            self.assertIn(expected, message)
            self.assertNotIn("canary", message)
            self.assertEqual(sanitise(message), message)  # masking must not garble our own wording
        self.client.items.get.side_effect = None
        self.variables.pop("CORE_SW_PASSWORD")
        message = test_access(self.environment())[1]
        self.assertEqual(sanitise(message), message)

    def test_slow_reads_time_out(self):
        async def slow(*args):
            await asyncio.sleep(5)

        self.client.items.get.side_effect = slow
        with mock.patch.object(onepassword, "TIMEOUT", 0.1), self.assertRaisesMessage(VaultError, "not be reached"):
            resolve_secrets(self.item())

    def test_many_threads_at_once(self):
        with ThreadPoolExecutor(16) as pool:
            results = list(pool.map(lambda _: resolve_secrets(self.item())["password"], range(64)))
        self.assertEqual(set(results), {"op-pass"})

    def test_token_sources(self):
        self.assertEqual(onepassword.service_account_token(), "ops_test")
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
            handle.write("ops_from_file\n")
        self.addCleanup(os.unlink, handle.name)
        with drift_settings(onepassword_token_file=handle.name):
            self.assertEqual(onepassword.service_account_token(), "ops_from_file")
        with drift_settings(onepassword_token_file="/nowhere/token"), self.assertRaises(VaultError):
            onepassword.service_account_token()
        with mock.patch.dict("os.environ", {"OP_SERVICE_ACCOUNT_TOKEN": ""}), \
                self.assertRaisesMessage(VaultError, "No 1Password service account"):
            resolve_secrets(self.item())
        self.assertNotIn("ops_abc", sanitise("using ops_abcdefghijklmnopqrstuvwxyz0123456789"))

    def test_details_are_checked(self):
        for credential, field in ((self.item(vault_name=""), "vault_name"),
                                  (self.item(vault_secret_name=" "), "vault_secret_name"),
                                  (self.environment(vault_secret_name=""), "vault_secret_name")):
            with self.assertRaises(ValidationError) as caught:
                credential.clean()
            self.assertIn(field, caught.exception.message_dict)
        credential = self.item(vault_secret_version="3")
        credential.clean()
        self.assertEqual(credential.vault_secret_version, "")

    def test_access_says_where_the_username_comes_from(self):
        self.assertIn("comes from 1Password", test_access(self.item())[1])
        self.assertIn("comes from NetBox", test_access(self.item(username="u"))[1])
        self.client.items.get.return_value = SimpleNamespace(fields=[op_field("password", "p")])
        self.assertIn("neither", test_access(self.item())[1])


class PrivateKeyFormatTests(TestCase):
    def test_pkcs8_keys_load(self):
        """1Password returns PKCS#8 keys, which Paramiko can't read."""
        from cryptography.hazmat.primitives import serialization as s
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

        from ..collectors.devices import DeviceCollector

        for key in (ed25519.Ed25519PrivateKey.generate(), ec.generate_private_key(ec.SECP256R1()),
                    rsa.generate_private_key(65537, 2048)):
            for phrase in (None, "pass phrase"):
                protection = s.BestAvailableEncryption(phrase.encode()) if phrase else s.NoEncryption()
                pem = key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, protection).decode()
                credential = Credential(name="k", type="ssh_key")
                credential.vault_username = "op-user"
                params = DeviceCollector._netmiko_params(None, "dell_os10", "192.0.2.1", 22, credential,
                                                         {"private_key": pem, "key_passphrase": phrase}, 10)
                self.assertIsNotNone(params["pkey"])
                self.assertEqual(params["username"], "op-user")

    def test_ed25519_version_2_keys_load(self):
        """1Password's Ed25519 keys include the public key (PKCS#8 version 2) and have Windows line ends."""
        import base64

        from cryptography.hazmat.primitives.asymmetric import ed25519

        from ..collectors.devices import key_login

        key = ed25519.Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes_raw()
        der = bytes.fromhex("3051020101300506032b657004220420") + key.private_bytes_raw() + b"\x81\x21\x00" + public
        body = base64.b64encode(der).decode()
        pem = "\r\n".join(["-----BEGIN PRIVATE KEY-----", body[:64], body[64:], "-----END PRIVATE KEY-----", ""])
        self.assertTrue(key_login({"private_key": pem})["pkey"].asbytes().endswith(public))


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
