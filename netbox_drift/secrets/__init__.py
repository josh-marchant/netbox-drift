"""Credential secret handling. Secrets are decrypted only here, inside the worker, at connection time."""
from django.utils import timezone

from ..choices import CredentialTypeChoices, SecretBackendChoices
from .backends import VaultError, VaultNotFound, clear_cache, get_backend
from .crypto import EncryptionError
from .masking import register_secret, sanitise, secret_scope

__all__ = (
    "EncryptionError", "VaultError", "resolve_secrets", "rewrap_credential", "sanitise", "secret_scope",
    "store_secrets", "sync_storage", "test_access",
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
            if backend.read_only:
                backend.set(credential, new)  # says why not
            values = new if allowed == set(new) else {**_values_to_keep(credential, backend), **new}
            backend.set(credential, values)
            credential.secret_fields_set = sorted(values)
        credential.ciphertext = credential.wrapped_key = credential.kek_version = ""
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


def _values_to_keep(credential, backend):
    """
    Fields that a partial update must carry over: a vault write replaces the whole secret, so writing only the enable
    secret would otherwise lose the password. Values still stored in NetBox (moving to a vault) count too.
    """
    from . import crypto

    kept = crypto.decrypt_values(credential.ciphertext, credential.wrapped_key, credential.kek_version)
    clear_cache()
    try:
        kept.update(backend.get(credential))
    except VaultNotFound:
        pass  # a new secret
    except VaultError as exc:
        raise VaultError(f"Nothing was changed. NetBox has to read the current value to keep the fields you left "
                         f"blank: {exc}") from None
    return {k: v for k, v in kept.items() if k in credential.secret_field_names and v}


def sync_storage(credential):
    """
    Bring stored key material in line with the chosen backend when it is saved without new secret values. Moving to a
    vault removes NetBox's copy, but only once the vault's own can be read; moving between the local and Azure KEK
    re-wraps the data key.
    """
    backend = get_backend(credential.backend)
    if not credential.ciphertext:
        if not backend.reference or backend.read_only:
            credential.secret_fields_set = []
        return
    if backend.reference:
        clear_cache()
        try:
            values = backend.get(credential)
        except VaultError as exc:
            hint = "" if backend.read_only else " To write it to the vault from here, enter it below."
            raise VaultError(f"NetBox's stored copy was kept, because the vault's could not be read: {exc}{hint}"
                             ) from None
        if not values.get(credential.secret_field_names[0]):
            raise VaultError("NetBox's stored copy was kept, because the vault's has no "
                             f"'{credential.secret_field_names[0]}' field.")
        credential.ciphertext = credential.wrapped_key = credential.kek_version = ""
        credential.secret_fields_set = sorted(k for k, v in values.items() if v)
        return
    from . import crypto

    is_azure = credential.kek_version.startswith(crypto.AZURE_PREFIX)
    if is_azure != (credential.backend == SecretBackendChoices.AZURE_KEYWRAP):
        rewrap_credential(credential, backend.kek_version())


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
        return False, str(exc)  # our own wording, never the vault's
    except Exception as exc:  # pragma: no cover - defensive
        return False, f"Unexpected error: {type(exc).__name__}"
    def named(field):
        return CredentialTypeChoices.own_label(credential.type, field, field)

    missing = [named(f) for f in credential.secret_field_names[:1] if not values.get(f)]
    if missing:
        return False, f"Secret readable but missing field(s): {', '.join(missing)}"
    message = f"Secret readable. Fields present: {', '.join(sorted(named(k) for k, v in values.items() if v))}."
    expires = getattr(credential, "vault_expires_on", None)
    if expires and expires <= timezone.now():
        message += f" It passed its expiry date in the vault on {expires:%Y-%m-%d}, so it may no longer work."
    if credential.backend in SecretBackendChoices.READ_ONLY:
        if credential.type in CredentialTypeChoices.NEEDS_USERNAME:
            message += f" The {credential.username_label[0].lower()}{credential.username_label[1:]} comes from " + (
                "NetBox." if credential.username else "1Password." if credential.login_username else
                "neither: enter one in NetBox or add it in 1Password.")
    return True, message


def rewrap_credential(credential, new_version):
    """Re-wrap the data key under a new KEK without touching the encrypted secret."""
    from . import crypto

    if not credential.ciphertext or credential.kek_version == new_version:
        return False
    credential.wrapped_key = crypto.rewrap(credential.wrapped_key, credential.kek_version, new_version)
    credential.kek_version = new_version
    return True
