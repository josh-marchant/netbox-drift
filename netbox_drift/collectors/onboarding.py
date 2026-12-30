"""
Onboarding runs: collect one NetBox device or VM instead of a source's whole scope.

Sources that log in to NetBox devices (network devices, iDRAC) simply target that one device (or its stack). Sources
that read a controller (Meraki, vCenter, Azure) still make their usual API calls, then keep only the observations of the
object being onboarded: its own observation, everything under it, and the parents it hangs from (a VM's cluster), so
the envelope stays valid and the object is matched as usual.
"""
from django.contrib.contenttypes.models import ContentType

from .base import CollectorError

ROOT_TYPES = {"device": "device", "virtualmachine": "virtual_machine"}


def object_ref(obj):
    """{"type": "device" | "virtual_machine", "id": pk}: how a snapshot's scope names the onboarded object."""
    kind = ROOT_TYPES.get(obj._meta.model_name)
    if kind is None:
        raise CollectorError(f"Only devices and virtual machines can be onboarded, not {obj._meta.verbose_name}.")
    return {"type": kind, "id": obj.pk}


def _value(obs, name):
    key, data = obs.get("key") or {}, obs.get("data") or {}
    value = key.get(name)
    return value if value not in (None, "") else data.get(name)


def _lower(value):
    return str(value).strip().lower() if value not in (None, "") else ""


def _identities(obj):
    from ..models import ObjectIdentity

    ct = ContentType.objects.get_for_model(obj)
    return {_lower(v) for v in ObjectIdentity.objects.filter(object_type=ct, object_id=obj.pk, branch_id__isnull=True)
            .values_list("external_id", flat=True)}


def _device_addresses(device):
    from ipam.models import IPAddress

    from ..engine import normalise

    hosts = {normalise.ip_host(str(ip.address)) for ip in IPAddress.objects.filter(interface__device=device)}
    for ip in (device.primary_ip4, device.primary_ip6, device.oob_ip):
        if ip is not None:
            hosts.add(normalise.ip_host(str(ip.address)))
    hosts.discard(None)
    hosts.discard("")
    return hosts


def _device_rank(obs, device, identities, addresses):
    """How strongly a device observation points at `device` (lower is stronger); None when it doesn't."""
    from ..engine import normalise

    if identities and _lower(_value(obs, "external_id")) in identities:
        return 0
    serial = _lower(_value(obs, "serial"))
    if serial and device.serial and serial == _lower(device.serial):
        return 1
    mgmt = normalise.ip_host(_value(obs, "management_ip"))
    if mgmt and mgmt in addresses:
        return 2
    host = normalise.hostname(_value(obs, "hostname") or _value(obs, "name"))
    if host and device.name and host == normalise.hostname(device.name):
        return 3
    return None


def _vm_rank(obs, vm, identities):
    for name in ("external_id", "instance_uuid"):
        if identities and _lower(_value(obs, name)) in identities:
            return 0
    serial = _lower(vm.serial)
    if serial and serial in {_lower(_value(obs, "instance_uuid")), _lower(_value(obs, "bios_uuid"))}:
        return 1
    name = _lower(_value(obs, "name"))
    if name and name == _lower(vm.name):
        return 2
    return None


def restrict(observations, obj):
    """
    The observations about `obj`: the observation(s) that best match it, everything under them, and their parents.
    Raises CollectorError when the source reported nothing that matches.
    """
    kind = object_ref(obj)["type"]
    identities = _identities(obj)
    if kind == "device":
        addresses = _device_addresses(obj)
        rank = lambda obs: _device_rank(obs, obj, identities, addresses)  # noqa: E731
    else:
        rank = lambda obs: _vm_rank(obs, obj, identities)  # noqa: E731

    ranked = [(rank(obs), index) for index, obs in enumerate(observations) if obs.get("type") == kind]
    ranked = [(r, index) for r, index in ranked if r is not None]
    if not ranked:
        what = "device" if kind == "device" else "virtual machine"
        how = ("serial, management IP, name or Drift ID" if kind == "device"
               else "instance UUID, serial, name or Drift ID")
        raise CollectorError(f"This source doesn't report {obj}: no {what} it lists matches by {how}.")
    best = min(r for r, _ in ranked)
    roots = [observations[index] for r, index in ranked if r == best]

    by_ref = {obs["ref"]: obs for obs in observations if obs.get("ref")}
    keep_refs = {obs["ref"] for obs in roots if obs.get("ref")}
    keep_ids = {id(obs) for obs in roots}
    # Parents (a VM's cluster, an ESXi host's cluster), so the root is matched as in a full run.
    for obs in roots:
        parent = obs.get("parent")
        while parent and parent in by_ref and parent not in keep_refs:
            keep_refs.add(parent)
            keep_ids.add(id(by_ref[parent]))
            parent = by_ref[parent].get("parent")
    # Everything under the roots, however deep.
    under = {obs["ref"] for obs in roots if obs.get("ref")}
    changed = True
    while changed:
        changed = False
        for obs in observations:
            if id(obs) in keep_ids or obs.get("parent") not in under:
                continue
            keep_ids.add(id(obs))
            if obs.get("ref"):
                under.add(obs["ref"])
            changed = True
    return [obs for obs in observations if id(obs) in keep_ids]
