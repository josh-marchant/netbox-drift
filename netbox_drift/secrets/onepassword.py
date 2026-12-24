"""
1Password backends: vault items and Environments, read with a service account through the official SDK.

Both are read only: secrets are changed in 1Password. The SDK is asynchronous while Drift's collectors use threads, so
its calls run on one background event loop per process.
"""
import asyncio
import concurrent.futures
import hashlib
import os
import re
import threading
import time

from django.core.cache import cache

from ..choices import SecretBackendChoices
from ..constants import plugin_setting
from .backends import (
    SecretBackend, VaultDependencyMissing, VaultError, VaultNotFound, _cache_get, _cache_put,
)

TIMEOUT = 30  # seconds for one read, including signing in
ID_CACHE_SECONDS = 600
LIST_CACHE_SECONDS = 60  # names and IDs for the form's lists

# Where each secret field is looked for in an item, in order. Matches a field's ID or its label.
ITEM_FIELDS = {
    "username": ("username",),
    "api_key": ("api_key", "credential", "password"),
    "community": ("community", "password"),
}


def service_account_token():
    """From a file (e.g. a Docker secret) if one is configured, otherwise the environment. Never the database."""
    path = plugin_setting("onepassword_token_file")
    if path:
        try:
            with open(path, encoding="utf-8") as handle:
                token = handle.read().strip()
        except OSError as exc:
            raise VaultError(f"The file set in onepassword_token_file could not be read: {exc.strerror}.") from None
    else:
        token = os.environ.get(plugin_setting("onepassword_token_env") or "OP_SERVICE_ACCOUNT_TOKEN", "").strip()
    if not token:
        raise VaultError("No 1Password service account is configured. Set OP_SERVICE_ACCOUNT_TOKEN, or "
                         "onepassword_token_file, on the NetBox web and worker services.")
    return token


class _Session:
    """The event loop, signed-in client and looked-up IDs of one process."""

    def __init__(self):
        self.pid = os.getpid()
        self.loop = asyncio.new_event_loop()
        self.sign_in = asyncio.Lock()
        self.client = None
        self.client_token = None
        self.ids = {}  # name -> (expiry, ID). IDs only, never secrets.
        threading.Thread(target=self.loop.run_forever, name="netbox-drift-1password", daemon=True).start()

    async def get_client(self, token):
        async with self.sign_in:
            if self.client is None or self.client_token != token:
                try:
                    from onepassword.client import Client
                except ImportError:
                    raise VaultDependencyMissing("Install netbox-drift[onepassword] to use 1Password.") from None
                from .. import __version__

                self.client = await Client.authenticate(auth=token, integration_name="NetBox Drift",
                                                        integration_version=f"v{__version__}")
                self.client_token = token
                self.ids.clear()
            return self.client

    def run(self, read):
        """Run `await read(session, client)` on the loop and wait for it."""
        token = service_account_token()

        async def job():
            return await read(self, await self.get_client(token))

        future = asyncio.run_coroutine_threadsafe(job(), self.loop)
        try:
            return future.result(TIMEOUT)
        except (concurrent.futures.TimeoutError, TimeoutError):
            future.cancel()
            raise VaultError(UNREACHABLE) from None

    async def find_id(self, kind, name, scope, fetch):
        """The ID of the entry with this ID or title. `fetch` lists the entries when it isn't already known."""
        key = (kind, scope, name)
        known = self.ids.get(key)
        if known and known[0] > time.monotonic():
            return known[1]
        entries = await fetch()
        matches = [e.id for e in entries if e.id == name] or [e.id for e in entries if _title(e) == name]
        if not matches:
            raise VaultNotFound(f"The {kind} '{name}' was not found in 1Password. Check its name, and that the service "
                                "account can read it.")
        if len(matches) > 1:
            raise VaultError(f"1Password has {len(matches)} entries of type {kind} named '{name}'. "
                             "Enter the ID of the right one instead.")
        self.ids[key] = (time.monotonic() + ID_CACHE_SECONDS, matches[0])
        return matches[0]


def _title(entry):
    return (getattr(entry, "title", None) or getattr(entry, "name", "")).strip()  # Environments have a name


UNREACHABLE = "1Password could not be reached. Check DNS and outbound HTTPS from the NetBox services."
_session = None
_session_lock = threading.Lock()


def get_session():
    global _session
    with _session_lock:
        # RQ forks a process per job, and threads don't survive a fork.
        if _session is None or _session.pid != os.getpid():
            _session = _Session()
        return _session


def _after_fork():
    global _session, _session_lock
    _session, _session_lock = None, threading.Lock()  # another thread may have held the old lock


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def onepassword_error(exc, where):
    """A VaultError saying what to fix. The SDK's own text is recognised but never passed on."""
    text = str(exc).lower()
    if type(exc).__name__ == "RateLimitExceededException" or "rate limit" in text:
        return VaultError("1Password's request limit has been reached. Try again later; a longer "
                          "vault_cache_seconds means fewer requests.")
    if type(exc).__name__ == "AuthExpiredException" or "service account" in text or "unauthorized" in text \
            or "authenticat" in text:
        return VaultError("1Password did not accept the service account. It may have expired or been deleted, or its "
                          "value was not copied in full.")
    if "more than one" in text or "multiple" in text:
        return VaultError(f"More than one entry matches {where} in 1Password. Enter the ID instead of the name.")
    if "not found" in text or "no item" in text or "no vault" in text or "couldn't find" in text \
            or "doesn't exist" in text:
        return VaultNotFound(f"{_sentence(where)} was not found in 1Password. Check its name, and that the service account can "
                             "read it.")
    if "forbidden" in text or "permission" in text or "not authorized" in text or "access" in text:
        return VaultError(f"The 1Password service account is not allowed to read {where}.")
    if any(word in text for word in ("network", "connect", "dns", "timed out", "timeout", "sending request")):
        return VaultError(UNREACHABLE)
    return VaultError(f"1Password returned an error for {where}: {type(exc).__name__}.")


def _listed(kind, scope, read):
    """[(value, title, note)] for a form's list, kept briefly in NetBox's cache. Names and IDs only, never values."""
    account = hashlib.sha256(service_account_token().encode()).hexdigest()[:16]
    key = f"netbox_drift:1password:{account}:{kind}:{scope}"
    rows = cache.get(key)
    if rows is None:
        try:
            rows = get_session().run(read)
        except VaultError:
            raise
        except Exception as exc:
            raise onepassword_error(exc, f"its {kind}") from None
        cache.set(key, rows, LIST_CACHE_SECONDS)
    return rows


def list_containers(backend):
    """The vaults, or Environments, the service account can read."""
    environments = backend == SecretBackendChoices.ONEPASSWORD_ENVIRONMENT

    async def read(session, client):
        entries = await (client.environments if environments else client.vaults).list()
        return sorted(((e.id, _title(e), "") for e in entries), key=lambda row: row[1].lower())

    return _listed("Environments" if environments else "vaults", "", read)


def list_entries(backend, container_id):
    """A vault's items, or an Environment's variables."""
    async def items(session, client):
        entries = await client.items.list(container_id)
        return sorted(((e.id, _title(e), str(getattr(e.category, "value", e.category))) for e in entries),
                      key=lambda row: row[1].lower())

    async def variables(session, client):
        return [(name, name, "") for name in sorted({s.name for s in
                                                      await client.environments.list_secrets(container_id, False)})]

    if backend == SecretBackendChoices.ONEPASSWORD_ENVIRONMENT:
        return _listed("variables", container_id, variables)
    return _listed("items", container_id, items)


def _sentence(text):
    return text[:1].upper() + text[1:]


def _key(text):
    return re.sub(r"[\s_-]+", "_", (text or "").strip().lower())


def item_value(item, name):
    """The value of a Drift field in an item: a built-in field first, then one with that label."""
    for wanted in ITEM_FIELDS.get(name, (name,)):
        filled = [f for f in item.fields if f.value]
        matches = [f for f in filled if f.id == wanted and not f.section_id] or \
            [f for f in filled if _key(f.title) == wanted]
        if not matches and name == "private_key":
            matches = [f for f in filled if str(getattr(f.field_type, "value", f.field_type)) == "SshKey"]
        if len({f.value for f in matches}) > 1:
            raise VaultError(f"The 1Password item has more than one '{wanted}' field. Rename or remove the others.")
        if matches:
            return matches[0].value
    return None


class OnePasswordBackend(SecretBackend):
    """Shared by both kinds. read() returns a dict of secret fields, plus username when there is one."""

    reference = True
    read_only = True

    async def read(self, session, client, credential, wanted):
        raise NotImplementedError

    def where(self, credential):
        raise NotImplementedError

    def get(self, credential):
        if not credential.vault_name or not credential.vault_secret_name:
            raise VaultError("Enter where the credential is in 1Password.")
        cache_key = (self.name, credential.type, credential.vault_name, credential.vault_secret_name,
                     tuple(sorted(credential.vault_variables.items())))
        found = _cache_get(cache_key)
        if found is None:
            wanted = ("username", *credential.secret_field_names)
            try:
                found = get_session().run(lambda session, client: self.read(session, client, credential, wanted))
            except VaultError:
                raise
            except Exception as exc:
                raise onepassword_error(exc, self.where(credential)) from None
            main = credential.secret_field_names[0]
            if not found.get(main):  # never go on to log in with an empty password
                raise VaultError(self.missing(credential, main))
            _cache_put(cache_key, found)
        values = dict(found)
        # Used by Credential.login_username. In memory only: it is not a model field, so it is never saved.
        credential.vault_username = values.pop("username", None) or ""
        return values

    def missing(self, credential, field):
        return f"{_sentence(self.where(credential))} has no '{field}' value in 1Password."

    def set(self, credential, values):
        raise VaultError("NetBox only reads from 1Password. Change the value there instead.")


class OnePasswordItemBackend(OnePasswordBackend):
    """vault_name is a vault and vault_secret_name an item, each by name or ID."""

    name = SecretBackendChoices.ONEPASSWORD_ITEM

    def where(self, credential):
        return f"the item '{credential.vault_secret_label}'"

    async def read(self, session, client, credential, wanted):
        vault, name = credential.vault_name.strip(), credential.vault_secret_name.strip()
        vault_id = await session.find_id("vault", vault, "", client.vaults.list)
        item_id = await session.find_id("item", name, vault_id, lambda: client.items.list(vault_id))
        try:
            item = await client.items.get(vault_id, item_id)
        except Exception:
            # Perhaps replaced by another item with the same name since its ID was looked up.
            session.ids.pop(("vault", "", vault), None)
            session.ids.pop(("item", vault_id, name), None)
            raise
        found = {field: item_value(item, field) for field in wanted}
        return {k: v for k, v in found.items() if v}


class OnePasswordEnvironmentBackend(OnePasswordBackend):
    """
    vault_name is an Environment, by name or ID. Each field names its own variable (Credential.vault_variables), so
    the variables can be called anything.
    """

    name = SecretBackendChoices.ONEPASSWORD_ENVIRONMENT

    def where(self, credential):
        return f"the Environment '{credential.vault_label}'"

    def missing(self, credential, field):
        return f"'{credential.vault_secret_name}' has no value in {self.where(credential)} in 1Password."

    async def read(self, session, client, credential, wanted):
        environment = await session.find_id("Environment", credential.vault_name.strip(), "", client.environments.list)
        chosen = {field: name for field, name in credential.vault_variables.items() if field in wanted}
        # Names only, then just the values this credential needs: an Environment can hold a whole estate's secrets.
        names = [s.name for s in await client.environments.list_secrets(environment, False)]
        for name in chosen.values():
            if name not in names:
                raise VaultNotFound(f"'{name}' was not found in {self.where(credential)} in 1Password. Choose another "
                                    "variable, or add it there.")
            if names.count(name) > 1:
                raise VaultError(f"{_sentence(self.where(credential))} has '{name}' more than once.")
        secrets = await asyncio.gather(*(client.environments.get_secret(environment, name, True)
                                         for name in chosen.values()))
        return {field: s.value for field, s in zip(chosen, secrets, strict=True) if s.value}


def onepassword_errors(credential):
    """{field: message} for details that can't work."""
    environment = credential.backend == SecretBackendChoices.ONEPASSWORD_ENVIRONMENT
    errors = {}
    if not (credential.vault_name or "").strip():
        errors["vault_name"] = f"Enter the 1Password {'Environment' if environment else 'vault'}'s name or ID."
    name = (credential.vault_secret_name or "").strip()
    if not name:
        errors["vault_secret_name"] = "Choose the variable that holds the main secret." if environment else \
            "Enter the item's name or ID."
    return errors
