"""
Where a stored credential is sent, and who may decide that.

Editing a data source, the mail settings or a credential assignment chooses the host a stored secret goes to. Someone
who may do that but not change the credential could otherwise send its secret to a host of their own. So whenever the
credential or its destination changes, the user needs permission to change that credential (as the "Add by address"
page asks). Forms, imports and the REST API all use the check_*() functions here.
"""
import ipaddress
import re

from django.core.exceptions import ValidationError

from ..choices import DataSourceTypeChoices

MESSAGE = "You need permission to change this credential to use it here or to change where it is sent."

HOST_NAME = re.compile(r"(?=.{1,253}\Z)[A-Z0-9_]([A-Z0-9_-]{0,61}[A-Z0-9_])?(\.[A-Z0-9_]([A-Z0-9_-]{0,61}[A-Z0-9_])?)*\.?",
                       re.IGNORECASE | re.ASCII)
# The Dashboard API's own domains (as in Meraki's SDK): the API key is never sent anywhere else, or unencrypted.
MERAKI_URL = re.compile(r"https://([A-Z0-9-]+\.)*(meraki\.(com|ca|cn|in)|gov-meraki\.com)(:443)?(/[A-Z0-9_./-]*)?",
                        re.IGNORECASE | re.ASCII)


def vcenter_host_error(host):
    """Why `host` can't be a vCenter address, or ""."""
    host = str(host or "")
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        pass
    return "" if HOST_NAME.fullmatch(host) else ("Enter just the vCenter's host name or IP address, without https:// "
                                                 "or a port.")


def meraki_url_error(url):
    """Why `url` can't be the Meraki API's base URL, or "". Empty means the default."""
    if not url or MERAKI_URL.fullmatch(str(url)):
        return ""
    return ("Enter an https:// address of the Meraki API, e.g. https://api.meraki.com/api/v1 (or meraki.ca, meraki.cn, "
            "meraki.in, gov-meraki.com).")


def may_aim(user, credential_id):
    """Whether the user may choose where this credential is sent. No user: not a request (a script, the shell)."""
    from ..models import Credential

    return user is None or Credential.objects.restrict(user, "change").filter(pk=credential_id).exists()


def _require(user, credential_id):
    if not may_aim(user, credential_id):
        raise ValidationError(MESSAGE)


def source_destination(source):
    """What decides where a data source sends its own credential, and how safely."""
    params = source.parameters or {}
    destination = (source.type, source.credential_id)
    if source.type == DataSourceTypeChoices.VCENTER:
        return (*destination, str(params.get("host") or "").strip().lower(), str(params.get("port") or 443),
                bool(params.get("verify_ssl", True)))
    if source.type == DataSourceTypeChoices.AZURE:
        return (*destination, str(params.get("tenant_id") or "").strip().lower())
    if source.type == DataSourceTypeChoices.MERAKI:
        from ..collectors.meraki import DEFAULT_BASE_URL

        return (*destination, str(params.get("base_url") or DEFAULT_BASE_URL).rstrip("/").lower())
    return destination


def _saved(obj):
    return type(obj).objects.filter(pk=obj.pk).first() if obj.pk else None


def check_data_source(user, source, m2m=None):
    """
    `source` holds the values about to be saved, `m2m` its {scope field: objects}. Only sources with a credential of
    their own (vCenter, Meraki): the others log in with credential assignments, which are checked themselves.
    """
    if source.type not in DataSourceTypeChoices.ACCOUNT_CREDENTIAL or source.credential_id is None:
        return
    saved = _saved(source)
    changed = saved is None or source_destination(saved) != source_destination(source)
    if not changed:  # what it covers: emptying a list these types don't use (as the form does) is fine
        changed = any(getattr(source, name) and getattr(source, name) != getattr(saved, name)
                      for name in ("targets_filter", "scope_prefixes"))
    if not changed:
        for name in ("scope_sites", "scope_regions", "scope_tags"):
            wanted = {obj.pk for obj in (m2m or {}).get(name) or []}
            changed = changed or bool(wanted - set(getattr(saved, name).values_list("pk", flat=True)))
    if changed:
        _require(user, source.credential_id)


def check_email_settings(user, config, m2m=None):
    if config.password_credential_id is None:
        return
    saved = _saved(config)
    if saved is None or any(getattr(saved, name) != getattr(config, name) for name in (
            "host", "port", "security", "username", "password_credential_id")):
        _require(user, config.password_credential_id)


def check_assignment(user, assignment, m2m=None):
    def applies_to(obj):
        return (obj.credential_id, obj.scope_type_id, obj.scope_id if obj.scope_type_id else None,
                {} if obj.scope_type_id else obj.device_filter or {})

    if assignment.credential_id is None:
        return
    saved = _saved(assignment)
    if saved is None or applies_to(saved) != applies_to(assignment):
        _require(user, assignment.credential_id)
