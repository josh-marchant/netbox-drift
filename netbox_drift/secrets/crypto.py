"""
Envelope encryption for locally stored secrets.

Each secret blob is encrypted with AES-256-GCM under its own random 256-bit data key. The data key is wrapped by a
key-encryption key (KEK) and only the wrapped key and ciphertext are stored. The KEK never touches the database:

* local mode: a versioned AES-256 key from PLUGINS_CONFIG["netbox_drift"]["kek"], the DRIFT_KEK environment variable
  or a root-readable key file, in the form ``"2=<base64 key>,1=<base64 key>"`` (the first entry is current);
* key-wrap mode: an RSA key held in Azure Key Vault and used through its wrap/unwrap operations.
"""
import base64
import json
import os
import re

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..constants import plugin_setting

LOCAL_PREFIX = "local:"
AZURE_PREFIX = "azure:"


class EncryptionError(Exception):
    pass


class KEKNotConfigured(EncryptionError):
    pass


def generate_kek():
    """Return a new base64 KEK suitable for DRIFT_KEK."""
    return base64.b64encode(AESGCM.generate_key(bit_length=256)).decode()


def _parse_keyring(text):
    ring, current = {}, None
    for part in (text or "").replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        version, sep, key = part.partition("=")
        if not sep:
            version, key = "1", part
        version = version.strip()
        ring[version] = key.strip()
        current = current or version
    return ring, current


def _version_order(version):
    """Sorts versions as people number them: 9 before 10, 2026-02 before 2026-10."""
    return [(0, int(part), "") if part.isdecimal() else (1, 0, part) for part in re.split(r"(\d+)", version) if part]


def load_keyring():
    """Return (keys by version, current version). Without kek_current the highest version is current."""
    configured = plugin_setting("kek") or {}
    if configured:
        ring = {str(k): v for k, v in configured.items()}
        current = str(plugin_setting("kek_current") or max(ring, key=_version_order))
        return ring, current
    path = plugin_setting("kek_file")
    if path:
        try:
            with open(path, encoding="utf-8") as handle:
                return _parse_keyring(handle.read())
        except OSError as exc:
            raise KEKNotConfigured(f"The KEK file could not be read: {exc.strerror}") from None
    return _parse_keyring(os.environ.get(plugin_setting("kek_env") or "DRIFT_KEK", ""))


def _key_bytes(encoded):
    try:
        key = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        raise EncryptionError("A configured KEK is not valid base64.") from None
    if len(key) != 32:
        raise EncryptionError("A configured KEK must be 32 bytes (AES-256).")
    return key


def is_configured():
    try:
        ring, _ = load_keyring()
        return bool(_key_bytes(ring[current_local_version()[len(LOCAL_PREFIX):]]))
    except EncryptionError:
        return False


def current_local_version():
    ring, current = load_keyring()
    if not current:
        raise KEKNotConfigured("No key-encryption key is configured. Set DRIFT_KEK or PLUGINS_CONFIG['netbox_drift']"
                               "['kek'].")
    if current not in ring:
        raise KEKNotConfigured(f"kek_current is {current!r}, but 'kek' has no key with that version.")
    return LOCAL_PREFIX + current


# Data-key wrapping -------------------------------------------------------------------------------------------------

def wrap_data_key(data_key, kek_version):
    if kek_version.startswith(LOCAL_PREFIX):
        ring, _ = load_keyring()
        version = kek_version[len(LOCAL_PREFIX):]
        if version not in ring:
            raise KEKNotConfigured(f"KEK version {version} is not configured.")
        nonce = os.urandom(12)
        wrapped = AESGCM(_key_bytes(ring[version])).encrypt(nonce, data_key, b"netbox-drift-dek")
        return base64.b64encode(nonce + wrapped).decode()
    if kek_version.startswith(AZURE_PREFIX):
        from .backends import azure_wrap_key

        return base64.b64encode(azure_wrap_key(kek_version[len(AZURE_PREFIX):], data_key)).decode()
    raise EncryptionError(f"Unknown KEK version {kek_version!r}.")


def unwrap_data_key(wrapped, kek_version):
    raw = base64.b64decode(wrapped)
    if kek_version.startswith(LOCAL_PREFIX):
        ring, _ = load_keyring()
        version = kek_version[len(LOCAL_PREFIX):]
        if version not in ring:
            raise KEKNotConfigured(f"KEK version {version} is not configured; it is needed to decrypt this secret.")
        try:
            return AESGCM(_key_bytes(ring[version])).decrypt(raw[:12], raw[12:], b"netbox-drift-dek")
        except Exception:
            raise EncryptionError("The data key could not be unwrapped with the configured KEK.") from None
    if kek_version.startswith(AZURE_PREFIX):
        from .backends import azure_unwrap_key

        return azure_unwrap_key(kek_version[len(AZURE_PREFIX):], raw)
    raise EncryptionError(f"Unknown KEK version {kek_version!r}.")


# Secret blobs ------------------------------------------------------------------------------------------------------

def encrypt_values(values, kek_version):
    """Encrypt a dict of secret values. Returns (ciphertext, wrapped_key)."""
    data_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    plaintext = json.dumps(values, separators=(",", ":")).encode()
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, b"netbox-drift-secret")
    return base64.b64encode(nonce + ciphertext).decode(), wrap_data_key(data_key, kek_version)


def decrypt_values(ciphertext, wrapped_key, kek_version):
    if not ciphertext:
        return {}
    data_key = unwrap_data_key(wrapped_key, kek_version)
    raw = base64.b64decode(ciphertext)
    try:
        plaintext = AESGCM(data_key).decrypt(raw[:12], raw[12:], b"netbox-drift-secret")
    except Exception:
        raise EncryptionError("The secret could not be decrypted (wrong key or tampered ciphertext).") from None
    return json.loads(plaintext)


def rewrap(wrapped_key, old_version, new_version):
    """Re-wrap a data key under a new KEK without touching the encrypted secret."""
    return wrap_data_key(unwrap_data_key(wrapped_key, old_version), new_version)
