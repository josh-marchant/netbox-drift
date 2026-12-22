"""Resolve alert recipients to email addresses, per deviation (contact-role routing is per affected object)."""
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ValidationError
from django.core.validators import validate_email

from ..choices import RecipientTypeChoices


def valid_email(address):
    try:
        validate_email((address or "").strip())
        return True
    except ValidationError:
        return False


def _norm(address):
    return (address or "").strip().lower()


def _plural(count, word):
    return f"{count} {word}{'' if count == 1 else 's'}"


def user_addresses(user, problems):
    if not user.is_active:
        problems.append(f"NetBox user {user} is inactive.")
        return set()
    if not valid_email(user.email):
        problems.append(f"NetBox user {user} has no email address.")
        return set()
    return {_norm(user.email)}


def group_addresses(group, problems):
    users = list(group.users.filter(is_active=True))
    if not users:
        problems.append(f"NetBox group {group} has no active members.")
    missing = [u for u in users if not valid_email(u.email)]
    if missing:
        problems.append(f"NetBox group {group}: {_plural(len(missing), 'member')} with no email "
                        f"address ({', '.join(str(u) for u in missing[:5])}{', ...' if len(missing) > 5 else ''}).")
    return {_norm(u.email) for u in users if valid_email(u.email)}


def email_addresses(address, problems):
    if not valid_email(address):
        problems.append(f"{address!r} is not a valid email address.")
        return set()
    return {_norm(address)}


def addresses_for(users=(), groups=(), emails=(), problems=None):
    """Addresses for fixed lists of NetBox users, groups and email addresses (system alerts)."""
    problems = problems if problems is not None else []
    found = set()
    for user in users:
        found |= user_addresses(user, problems)
    for group in groups:
        found |= group_addresses(group, problems)
    for address in emails:
        found |= email_addresses(address, problems)
    return found


def static_addresses(recipient, problems=None):
    """Addresses that do not depend on the deviation. Anything that cannot be emailed is added to `problems`."""
    problems = problems if problems is not None else []
    t = recipient.type
    if t == RecipientTypeChoices.USER and recipient.user:
        return user_addresses(recipient.user, problems)
    if t == RecipientTypeChoices.GROUP and recipient.group:
        return group_addresses(recipient.group, problems)
    if t == RecipientTypeChoices.CONTACT and recipient.contact:
        if not valid_email(recipient.contact.email):
            problems.append(f"Contact {recipient.contact} has no email address.")
            return set()
        return {_norm(recipient.contact.email)}
    if t == RecipientTypeChoices.EMAIL:
        return email_addresses(recipient.email, problems)
    return set()


def _related_objects(deviation):
    """The affected object and the device/VM, site, region (with ancestors) and tenant it belongs to."""
    objects = []
    obj = deviation.netbox_object if deviation.netbox_object_id else None
    for candidate in (obj, deviation.device, deviation.virtual_machine, deviation.site, deviation.tenant):
        if candidate is not None and candidate not in objects:
            objects.append(candidate)
    site = deviation.site
    if site is not None and site.region_id:
        objects += list(site.region.get_ancestors(include_self=True))
    return objects


def contact_role_addresses(role, deviation, cache=None, missing=None):
    """Addresses of contacts with `role` on the deviation's objects. Contacts without one are added to `missing`."""
    from tenancy.models import ContactAssignment

    cache = cache if cache is not None else {}
    addresses = set()
    for obj in _related_objects(deviation):
        ct = ContentType.objects.get_for_model(obj)
        key = (role.pk, ct.pk, obj.pk)
        if key not in cache:
            contacts = [a.contact for a in ContactAssignment.objects.filter(
                role=role, object_type=ct, object_id=obj.pk).select_related("contact")]
            cache[key] = ({_norm(c.email) for c in contacts if valid_email(c.email)},
                          {str(c) for c in contacts if not valid_email(c.email)})
        found, no_email = cache[key]
        addresses |= found
        if missing is not None:
            missing |= no_email
    return addresses


def resolve(rule, deviations, problems=None):
    """Return {address: [deviations]} for one rule. Addresses are de-duplicated per send.

    Pass a list as `problems` to collect plain-language reasons why someone could not be emailed."""
    problems = problems if problems is not None else []
    recipients = list(rule.recipients.select_related("user", "group", "contact", "contact_role"))
    fixed = set()
    role_recipients = []
    for recipient in recipients:
        if recipient.type == RecipientTypeChoices.CONTACT_ROLE and recipient.contact_role:
            role_recipients.append(recipient.contact_role)
        else:
            fixed |= static_addresses(recipient, problems)
    routed = {address: list(deviations) for address in fixed}
    cache = {}
    for role in role_recipients:
        unreached, no_email = 0, set()
        for deviation in deviations:
            found = contact_role_addresses(role, deviation, cache, no_email)
            if not found:
                unreached += 1
            for address in found:
                bucket = routed.setdefault(address, [])
                if deviation not in bucket:
                    bucket.append(deviation)
        if unreached:
            note = f" ({', '.join(sorted(no_email)[:5])} assigned with no email address)" if no_email else ""
            problems.append(f"Contact role {role}: no contact with an email address for "
                            f"{_plural(unreached, 'deviation')}{note}.")
    return routed


def check(rule):
    """Problems with a rule's recipients from current data, for the rule page (no deviations needed)."""
    from tenancy.models import ContactAssignment

    recipients = list(rule.recipients.select_related("user", "group", "contact", "contact_role"))
    if not recipients:
        return ["This rule has no recipients, so its alerts go to nobody."]
    problems = []
    for recipient in recipients:
        if recipient.type != RecipientTypeChoices.CONTACT_ROLE:
            static_addresses(recipient, problems)
            continue
        role = recipient.contact_role
        if role is None:
            continue
        contacts = {a.contact for a in ContactAssignment.objects.filter(role=role).select_related("contact")}
        if not contacts:
            problems.append(f"Contact role {role}: no contacts are assigned with this role, so it reaches nobody.")
            continue
        missing = sorted(str(c) for c in contacts if not valid_email(c.email))
        if missing:
            problems.append(f"Contact role {role}: {_plural(len(missing), 'assigned contact')} with no email address "
                            f"({', '.join(missing[:5])}{', ...' if len(missing) > 5 else ''}).")
    return problems
