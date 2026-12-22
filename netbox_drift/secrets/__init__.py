"""Credential secret handling. Secrets are decrypted only here, inside the worker, at connection time."""
from .backends import VaultError, get_backend
from .crypto import EncryptionError
from .masking import register_secret, sanitise, secret_scope

__all__ = (
    "EncryptionError", "VaultError", "resolve_secrets", "rewrap_credential", "sanitise", "secret_scope",
    "store_secrets", "test_access",
)


def resolve_secrets(credential):
    """Return the credential's secret fields as a dict. Callers must not persist or log the result."""
    values = get_backend(credential.backend).get(credential)
    register_secret(*[v for v in values.values() if isinstance(v, str)])
    return values


def store_secrets(credential, values, merge=True):
    """
    Store secret fields. Empty values are ignored when merging, so a form that leaves a field blank keeps the existing
    value. For reference backends the value is written straight to the vault and NetBox keeps no copy.
    """
    allowed = set(credential.secret_field_names)
    new = {k: v for k, v in (values or {}).items() if k in allowed and v not in (None, "")}
    backend = get_backend(credential.backend)
    if backend.reference:
        if new:
            backend.set(credential, new)
        credential.ciphertext = credential.wrapped_key = credential.kek_version = ""
        credential.secret_fields_set = sorted(new) or credential.secret_fields_set
        return
    current = {}
    if merge and credential.ciphertext:
        current = backend.get(credential)
    current.update(new)
    current = {k: v for k, v in current.items() if k in allowed}
    if not current:
        credential.ciphertext = credential.wrapped_key = credential.kek_version = ""
        credential.secret_fields_set = []
        return
    credential.kek_version = backend.kek_version()
    from . import crypto

    credential.ciphertext, credential.wrapped_key = crypto.encrypt_values(current, credential.kek_version)
    credential.secret_fields_set = sorted(current)


def clear_secret_fields(credential, fields):
    backend = get_backend(credential.backend)
    if backend.reference or not credential.ciphertext:
        return
    current = {k: v for k, v in backend.get(credential).items() if k not in fields}
    credential.ciphertext = ""
    store_secrets(credential, current, merge=False)


def test_access(credential):
    """Confirm each referenced secret can be read, without returning it. Returns (ok, message)."""
    try:
        values = get_backend(credential.backend).get(credential)
    except (VaultError, EncryptionError) as exc:
        return False, sanitise(str(exc))
    except Exception as exc:  # pragma: no cover - defensive
        return False, f"Unexpected error: {type(exc).__name__}"
    missing = [f for f in credential.secret_field_names[:1] if not values.get(f)]
    if missing:
        return False, f"Secret readable but missing field(s): {', '.join(missing)}"
    return True, f"Secret readable ({len(values)} field(s) present)."


def rewrap_credential(credential, new_version):
    """Re-wrap the data key under a new KEK without touching the encrypted secret."""
    from . import crypto

    if not credential.ciphertext or credential.kek_version == new_version:
        return False
    credential.wrapped_key = crypto.rewrap(credential.wrapped_key, credential.kek_version, new_version)
    credential.kek_version = new_version
    return True
