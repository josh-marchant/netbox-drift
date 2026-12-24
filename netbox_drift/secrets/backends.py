"""
SecretBackend implementations.

Stored backends keep envelope-encrypted secrets in the NetBox database (local KEK, or an Azure Key Vault KEK in
key-wrap mode). Reference backends keep the secret only in the external vault; NetBox stores where it lives.
"""
import functools
import json
import re
import threading
import time

from ..choices import SecretBackendChoices
from ..constants import plugin_setting
from . import crypto


class VaultError(Exception):
    pass


class VaultDependencyMissing(VaultError):
    pass


class VaultNotFound(VaultError):
    """The vault answered, but holds nothing under that name."""


# Optional in-memory cache, only inside the worker process. Never written to disk, Redis or the database.
_cache = {}
_cache_lock = threading.Lock()


def _cache_get(key):
    ttl = int(plugin_setting("vault_cache_seconds") or 0)
    if ttl <= 0:
        return None
    with _cache_lock:
        entry = _cache.get(key)
        if entry and entry[0] > time.monotonic():
            return entry[1]
        _cache.pop(key, None)
    return None


def _cache_put(key, value):
    ttl = int(plugin_setting("vault_cache_seconds") or 0)
    if ttl > 0:
        with _cache_lock:
            _cache[key] = (time.monotonic() + ttl, value)


def clear_cache():
    with _cache_lock:
        _cache.clear()


def _decode_reference_value(credential, raw):
    """A vault secret is either a JSON object of secret fields or a single value for the main secret field."""
    if raw is None:
        raise VaultError("The vault returned an empty secret.")
    if isinstance(raw, dict):
        return {k: v for k, v in raw.items() if k in credential.secret_field_names}
    text = str(raw)
    if text.startswith("{"):
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                return {k: v for k, v in data.items() if k in credential.secret_field_names}
        except ValueError:
            pass
    fields = credential.secret_field_names
    return {fields[0]: text} if fields else {}


def _encode_reference_value(credential, values):
    fields = [f for f in credential.secret_field_names if values.get(f)]
    if fields == [credential.secret_field_names[0]] and len(values) == 1:
        return values[fields[0]]
    return json.dumps({f: values[f] for f in fields})


class SecretBackend:
    """Interface. Implementations resolve and store the secret fields of a Credential."""

    name = None
    reference = False

    def get(self, credential):
        raise NotImplementedError

    def set(self, credential, values):
        raise NotImplementedError

    def test(self, credential):
        """Confirm the secret can be read without returning it."""
        values = self.get(credential)
        return bool(values)


class LocalBackend(SecretBackend):
    name = SecretBackendChoices.LOCAL

    def kek_version(self):
        return crypto.current_local_version()

    def get(self, credential):
        return crypto.decrypt_values(credential.ciphertext, credential.wrapped_key, credential.kek_version)

    def set(self, credential, values):
        # Always a fresh data key under the current KEK.
        credential.kek_version = self.kek_version()
        credential.ciphertext, credential.wrapped_key = crypto.encrypt_values(values, credential.kek_version)


class AzureKeyWrapBackend(LocalBackend):
    """Secrets stay encrypted in NetBox; the KEK is an Azure Key Vault key used through wrap/unwrap."""

    name = SecretBackendChoices.AZURE_KEYWRAP

    def kek_version(self):
        key_id = plugin_setting("azure_keywrap_key_id")
        if not key_id:
            raise VaultError("Set PLUGINS_CONFIG['netbox_drift']['azure_keywrap_key_id'] to use key-wrap mode.")
        return crypto.AZURE_PREFIX + azure_versioned_key_id(key_id)


@functools.lru_cache(maxsize=1)
def _azure_credential():
    """
    Managed identity or service principal, kept for the life of the process so its token is reused. Developer sign-ins
    (az login, PowerShell...) are left out: a server must never read secrets as whoever last signed in on it.
    """
    try:
        from azure.identity import DefaultAzureCredential
    except ImportError:
        raise VaultDependencyMissing("Install netbox-drift[azure] to use Azure Key Vault.") from None
    return DefaultAzureCredential(
        exclude_interactive_browser_credential=True, exclude_cli_credential=True, exclude_powershell_credential=True,
        exclude_developer_cli_credential=True, exclude_shared_token_cache_credential=True,
        exclude_visual_studio_code_credential=True)


def _azure_error(exc, vault, item):
    """
    A VaultError saying what to fix. Azure's own message is never passed on, only recognised. These texts also go
    through masking.sanitise, which redacts the word after "secret", "token" or "password": avoid those words.
    """
    from azure.core import exceptions as az

    where = f"Azure Key Vault '{vault}'"
    detail = str(exc)
    status = getattr(exc, "status_code", None)
    if isinstance(exc, az.ResourceNotFoundError):
        return VaultNotFound(f"'{item}' was not found in {where}. Check the name and version.")
    if isinstance(exc, az.ClientAuthenticationError) and status != 403:
        code = re.search(r"AADSTS\d+", detail)
        return VaultError("NetBox could not sign in to Azure" + (f" ({code.group()})" if code else "") +
                          ". Check the managed identity, or the AZURE_TENANT_ID, AZURE_CLIENT_ID and certificate "
                          "settings, on the NetBox web and worker services.")
    if status == 403:
        if "ForbiddenByFirewall" in detail or "ForbiddenByConnection" in detail:
            return VaultError(f"{where} refused the connection: its firewall does not allow this NetBox server.")
        if "Disabled" in detail or "disabled" in detail:
            return VaultError(f"'{item}' is disabled in {where}.")
        return VaultError(f"NetBox's Azure identity is not allowed to do this with '{item}' in {where}. "
                          "Check its role assignment; a new one can take a few minutes to apply.")
    if status == 429:
        return VaultError(f"{where} is limiting requests. Try again shortly.")
    if isinstance(exc, (az.ServiceRequestError, az.ServiceResponseError)):
        return VaultError(f"{where} could not be reached. Check the vault name, DNS and outbound HTTPS.")
    return VaultError(f"{where} returned an error for '{item}': {type(exc).__name__}"
                      + (f" (HTTP {status})" if status else ""))


def _split_key_id(key_id):
    """(vault URL, vault name, key name, version or None) of a Key Vault key ID."""
    match = re.fullmatch(r"(https://([A-Za-z0-9-]+)\.[A-Za-z0-9.-]+)/keys/([A-Za-z0-9-]+)(?:/([A-Za-z0-9]+))?/?",
                         str(key_id).strip())
    if not match:
        raise VaultError("azure_keywrap_key_id must look like https://<vault>.vault.azure.net/keys/<key>.")
    return match.groups()


def azure_versioned_key_id(key_id):
    """
    The exact key version to wrap with. An ID without a version means the latest one: it is looked up and stored with
    each credential, so secrets still decrypt after the key is rotated in the vault.
    """
    url, vault, name, version = _split_key_id(key_id)
    if version:
        return f"{url}/keys/{name}/{version}"
    try:
        from azure.keyvault.keys import KeyClient
    except ImportError:
        raise VaultDependencyMissing("Install netbox-drift[azure] to use Azure Key Vault.") from None
    try:
        return KeyClient(url, _azure_credential()).get_key(name).id
    except VaultError:
        raise
    except Exception as exc:
        raise _azure_error(exc, vault, name) from None


def _azure_crypto(operation, key_id, data):
    _url, vault, name, _version = _split_key_id(key_id)
    try:
        from azure.keyvault.keys.crypto import CryptographyClient, KeyWrapAlgorithm
    except ImportError:
        raise VaultDependencyMissing("Install netbox-drift[azure] to use Azure Key Vault.") from None
    try:
        return getattr(CryptographyClient(key_id, _azure_credential()), operation)(KeyWrapAlgorithm.rsa_oaep_256, data)
    except VaultError:
        raise
    except Exception as exc:
        raise _azure_error(exc, vault, name) from None


def azure_wrap_key(key_id, data_key):
    return _azure_crypto("wrap_key", key_id, data_key).encrypted_key


def azure_unwrap_key(key_id, wrapped):
    return _azure_crypto("unwrap_key", key_id, wrapped).key


# Azure's own naming rules. The vault name becomes part of a host name, so anything else could send NetBox elsewhere.
AZURE_VAULT_NAME = re.compile(r"(?!.*--)[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]")
AZURE_SECRET_NAME = re.compile(r"[A-Za-z0-9-]{1,127}")
AZURE_SECRET_VERSION = re.compile(r"[A-Za-z0-9]{1,64}")


def azure_reference_errors(credential):
    """{field: message} for vault details that Azure would never accept."""
    errors = {}
    if not AZURE_VAULT_NAME.fullmatch(credential.vault_name or ""):
        errors["vault_name"] = ("Enter just the vault's name, not its URL: 3 to 24 letters, numbers and single "
                                "hyphens, e.g. kv-network.")
    if not AZURE_SECRET_NAME.fullmatch(credential.vault_secret_name or ""):
        errors["vault_secret_name"] = "Azure secret names only contain letters, numbers and hyphens."
    if credential.vault_secret_version and not AZURE_SECRET_VERSION.fullmatch(credential.vault_secret_version):
        errors["vault_secret_version"] = "Enter the version's ID (letters and numbers), or leave empty for the latest."
    return errors


class AzureReferenceBackend(SecretBackend):
    """The secret lives only in Azure Key Vault. NetBox stores vault name, secret name and optional version."""

    name = SecretBackendChoices.AZURE_REFERENCE
    reference = True

    def _client(self, credential):
        errors = azure_reference_errors(credential)
        if errors:
            raise VaultError(" ".join(errors.values()))
        try:
            from azure.keyvault.secrets import SecretClient
        except ImportError:
            raise VaultDependencyMissing("Install netbox-drift[azure] to use Azure Key Vault.") from None
        url = plugin_setting("azure_vault_url_template").format(vault=credential.vault_name)
        return SecretClient(vault_url=url, credential=_azure_credential())

    def get(self, credential):
        cache_key = ("azure", credential.vault_name, credential.vault_secret_name, credential.vault_secret_version)
        cached = _cache_get(cache_key)
        if cached is not None:
            return dict(cached)
        try:
            secret = self._client(credential).get_secret(credential.vault_secret_name,
                                                         credential.vault_secret_version or None)
        except VaultError:
            raise
        except Exception as exc:
            raise _azure_error(exc, credential.vault_name, credential.vault_secret_name) from None
        # Azure still returns a secret past its expiry date, so test_access mentions it.
        credential.vault_expires_on = getattr(getattr(secret, "properties", None), "expires_on", None)
        values = _decode_reference_value(credential, secret.value)
        _cache_put(cache_key, values)
        return values

    def set(self, credential, values):
        """Write a new value straight to the vault (needs set permission). NetBox keeps no copy."""
        try:
            secret = self._client(credential).set_secret(credential.vault_secret_name,
                                                         _encode_reference_value(credential, values))
        except VaultError:
            raise
        except Exception as exc:
            raise _azure_error(exc, credential.vault_name, credential.vault_secret_name) from None
        credential.vault_secret_version = ""  # follow the latest version
        clear_cache()
        return secret


class HashiCorpBackend(SecretBackend):
    """HashiCorp Vault KV v2. vault_name is the mount (default from settings), vault_secret_name the path."""

    name = SecretBackendChoices.HASHICORP
    reference = True

    def _request(self, method, credential, payload=None):
        import os

        import requests

        url = plugin_setting("hashicorp_vault_url")
        token = os.environ.get(plugin_setting("hashicorp_token_env") or "VAULT_TOKEN", "")
        if not url or not token:
            raise VaultError("Configure hashicorp_vault_url and a Vault token environment variable.")
        mount = credential.vault_name or plugin_setting("hashicorp_mount")
        endpoint = f"{url.rstrip('/')}/v1/{mount}/data/{credential.vault_secret_name}"
        params = {"version": credential.vault_secret_version} if credential.vault_secret_version and method == "GET" \
            else None
        try:
            response = requests.request(method, endpoint, headers={"X-Vault-Token": token}, json=payload,
                                        params=params, timeout=15)
        except requests.RequestException as exc:
            raise VaultError(f"HashiCorp Vault unreachable: {type(exc).__name__}") from None
        if response.status_code == 404:
            raise VaultNotFound(f"HashiCorp Vault has nothing at '{credential.vault_secret_name}'.")
        if response.status_code >= 400:
            raise VaultError(f"HashiCorp Vault returned HTTP {response.status_code}.")
        return response.json() if response.content else {}

    def get(self, credential):
        cache_key = ("hashicorp", credential.vault_name, credential.vault_secret_name, credential.vault_secret_version)
        cached = _cache_get(cache_key)
        if cached is not None:
            return dict(cached)
        data = self._request("GET", credential).get("data", {}).get("data", {})
        values = _decode_reference_value(credential, data)
        _cache_put(cache_key, values)
        return values

    def set(self, credential, values):
        self._request("POST", credential, {"data": {k: v for k, v in values.items() if v}})
        clear_cache()


class AWSBackend(SecretBackend):
    """AWS Secrets Manager. vault_name is the region (or the configured default), vault_secret_name the secret ID."""

    name = SecretBackendChoices.AWS
    reference = True

    def _client(self, credential):
        try:
            import boto3
        except ImportError:
            raise VaultDependencyMissing("Install netbox-drift[aws] to use AWS Secrets Manager.") from None
        return boto3.client("secretsmanager", region_name=credential.vault_name or plugin_setting("aws_region"))

    def get(self, credential):
        cache_key = ("aws", credential.vault_name, credential.vault_secret_name, credential.vault_secret_version)
        cached = _cache_get(cache_key)
        if cached is not None:
            return dict(cached)
        kwargs = {"SecretId": credential.vault_secret_name}
        if credential.vault_secret_version:
            kwargs["VersionId"] = credential.vault_secret_version
        try:
            response = self._client(credential).get_secret_value(**kwargs)
        except VaultError:
            raise
        except Exception as exc:
            kind = VaultNotFound if type(exc).__name__ == "ResourceNotFoundException" else VaultError
            raise kind(f"AWS Secrets Manager read failed: {type(exc).__name__}") from None
        values = _decode_reference_value(credential, response.get("SecretString"))
        _cache_put(cache_key, values)
        return values

    def set(self, credential, values):
        try:
            self._client(credential).put_secret_value(SecretId=credential.vault_secret_name,
                                                      SecretString=_encode_reference_value(credential, values))
        except VaultError:
            raise
        except Exception as exc:
            raise VaultError(f"AWS Secrets Manager write failed: {type(exc).__name__}") from None
        clear_cache()


BACKENDS = {
    SecretBackendChoices.LOCAL: LocalBackend(),
    SecretBackendChoices.AZURE_KEYWRAP: AzureKeyWrapBackend(),
    SecretBackendChoices.AZURE_REFERENCE: AzureReferenceBackend(),
    SecretBackendChoices.HASHICORP: HashiCorpBackend(),
    SecretBackendChoices.AWS: AWSBackend(),
}


def get_backend(name):
    try:
        return BACKENDS[name]
    except KeyError:
        raise VaultError(f"Unknown secret backend {name!r}.") from None
