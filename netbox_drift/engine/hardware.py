"""
Modules reported by kind of bay rather than by NetBox's bay name (the iDRAC collector): which module bay a part sits in,
and which NetBox module type it is.

Bays on servers are named in many ways (PSU1, PSU-1, "PCIe-Gen4 1" at position Slot1, "NUMA 0 - PCIe slot 1 - LP" at
position PCIe-1, Integrated NIC, OCP 3.0, PERC Slot, BOSS-2), so a bay is found by kind and slot number, never by an
exact name. Anything ambiguous resolves to nothing rather than a guess. A bay Drift adds is named as the same model's
other servers name it (else DEFAULT_BAYS); a bay someone picks for a part is renamed the same way, so it's found from
then on.

A source's model names rarely equal NetBox's module types (the iDRAC says "MLNX 25GbE 2P ConnectX5 OCP3 NIC", part
0JGWVY; NetBox has "ConnectX-5 EN 25GbE Dual-port SFP28 Adapter", part MCX512A-ACAT). When someone confirms which module
type a reported part is, it is remembered as an object identity of the module type ("model:<name>", "part:<number>"),
so the same part on any other server resolves by itself.
"""
import re

from . import identity

__all__ = ("BAY_KINDS", "DEFAULT_BAYS", "bay_fits", "bay_kinds", "module_type_for", "normalise_part", "remember_type",
           "resolve_bay", "slot_missing", "standard_bay", "type_keys", "type_matches", "unclaimed_modules")

# Bay kind -> (pattern a candidate bay's name, position or label matches, pattern that rules a bay out).
BAY_KINDS = {
    "psu": (re.compile(r"psu|power|^ps\s*-?\d", re.I), None),
    "pcie": (re.compile(r"pcie|slot|expansion|riser", re.I), re.compile(r"psu|power|ocp|integrated|lom|perc|boss|"
                                                                       r"drive|disk|m\.?2", re.I)),
    "integrated": (re.compile(r"integrated|lom|ocp", re.I), None),
    "raid": (re.compile(r"perc|raid|storage", re.I), re.compile(r"boss|drive|disk", re.I)),
    "boss": (re.compile(r"boss", re.I), None),
}
_NUMBER = re.compile(r"(\d+)")


def _text(bay):
    return " ".join(str(v or "") for v in (bay.name, bay.position, bay.label))


def _slot_number(bay):
    """The bay's slot number: digits in its position (Slot1, PCIe-1, PCIE1, 1), else its label, else its name's last."""
    for value in (bay.position, bay.label):
        numbers = _NUMBER.findall(str(value or ""))
        if numbers:
            return int(numbers[-1])
    numbers = _NUMBER.findall(str(bay.name or ""))
    return int(numbers[-1]) if numbers else None


def bay_candidates(device, bay_kind):
    from dcim.models import ModuleBay

    wanted, unwanted = BAY_KINDS.get(bay_kind, (None, None))
    if wanted is None or device is None:
        return []
    bays = [b for b in ModuleBay.objects.filter(device=device).order_by("name")
            if wanted.search(_text(b)) and not (unwanted and unwanted.search(_text(b)))]
    if bay_kind == "integrated":  # an "Integrated NIC" bay is a closer fit than a generic OCP slot
        integrated = [b for b in bays if re.search(r"integrated|lom", _text(b), re.I)]
        bays = integrated or bays
    return bays


def resolve_bay(device, bay_kind, slot=None):
    """
    The one module bay of `device` a part of this kind (and slot number) sits in, or (None, candidates) when there is
    none or it can't be told apart. Returns (bay, candidates).
    """
    bays = bay_candidates(device, bay_kind)
    if not bays:
        return None, []
    if slot is not None:
        numbered = [b for b in bays if _slot_number(b) == int(slot)]
        if len(numbered) == 1:
            return numbered[0], bays
        if not numbered and bay_kind == "integrated" and len(bays) >= int(slot) >= 1:
            return bays[int(slot) - 1], bays  # "Integrated NIC" / "OCP 3.0" usually carry no number
        return None, bays
    return (bays[0], bays) if len(bays) == 1 else (None, bays)


def slot_missing(bays, slot):
    """Every candidate bay is numbered, and none with this slot: the slot's own bay isn't in NetBox (PSU1 only, PSU 2
    reported)."""
    if slot is None or not bays:
        return not bays
    numbers = [_slot_number(b) for b in bays]
    return None not in numbers and int(slot) not in numbers


def bay_fits(bay, bay_kind, slot=None):
    """Whether Drift finds this bay by itself for a part of this kind and slot."""
    found, _ = resolve_bay(bay.device, bay_kind, slot)
    return found is not None and found.pk == bay.pk


# Bay kind -> (name, position) Drift gives a bay it adds, when the server's model has no convention to copy. Each
# resolves back to its kind and slot (tests/test_idrac.py checks it).
DEFAULT_BAYS = {
    "psu": ("PSU{n}", "{n}"),
    "pcie": ("PCIe Slot {n}", "{n}"),
    "integrated": ("Integrated NIC", "{n}"),
    "raid": ("PERC Slot", "PERC"),
    "boss": ("BOSS Slot", "BOSS"),
}
_FAMILY = {"psu": "power", "pcie": "card", "integrated": "card", "raid": "card", "boss": "card"}


def standard_bay(device, bay_kind, slot=None):
    """
    The (name, position) for this kind and slot's bay on `device`: as other servers of the same device type name it
    (the most common), else Drift's default.
    """
    from collections import Counter

    from dcim.models import Device

    seen = Counter()
    if device is not None and getattr(device, "device_type_id", None):
        peers = Device.objects.filter(device_type_id=device.device_type_id, modulebays__isnull=False) \
            .exclude(pk=device.pk).distinct().order_by("pk")[:25]
        for peer in peers:
            bay, _ = resolve_bay(peer, bay_kind, slot)
            if bay is not None:
                seen[(bay.name, bay.position or "")] += 1
    if seen:
        return seen.most_common(1)[0][0]
    name, position = DEFAULT_BAYS.get(bay_kind, ("{n}", "{n}"))
    n = "" if slot is None else str(slot)
    return name.format(n=n).strip(), position.format(n=n)


def bay_kinds(bay):
    """The kinds of part Drift would look for in this bay (none for a bay it doesn't recognise)."""
    text = _text(bay)
    return {kind for kind, (wanted, unwanted) in BAY_KINDS.items()
            if wanted.search(text) and not (unwanted and unwanted.search(text))}


def unclaimed_modules(device, bay_kind, reported):
    """
    Modules installed in `device` that none of the parts it reports (`reported`: their observation data) resolves to,
    in a bay that could hold this kind of part: what the part may really be, in a bay Drift doesn't recognise.
    """
    from dcim.models import Module

    modules = list(Module.objects.filter(device=device).select_related("module_bay", "module_type"))
    claimed = set()
    for data in reported:
        serial = str(data.get("serial") or "").strip().lower()
        by_serial = [m for m in modules if serial and str(m.serial or "").strip().lower() == serial]
        if len(by_serial) == 1:
            claimed.add(by_serial[0].pk)
            continue
        if data.get("bay_kind"):
            bay, _ = resolve_bay(device, data["bay_kind"], data.get("slot"))
            claimed |= {m.pk for m in modules if bay is not None and m.module_bay_id == bay.pk}
    family = _FAMILY.get(bay_kind)
    out = []
    for module in modules:
        if module.pk in claimed:
            continue
        kinds = bay_kinds(module.module_bay)
        if kinds and family not in {_FAMILY.get(k) for k in kinds}:
            continue  # a power supply bay never holds a NIC card
        out.append(module)
    return out


def normalise_part(part):
    """A Dell part number without country/revision decoration: CN-0JGWVY / MY-0KCT7J / 0MGPPCA03 -> 0JGWVY, 0KCT7J,
    0MGPPC. Other vendors' part numbers come back unchanged."""
    text = re.sub(r"^(?:CN|MY|TW|US|MX|CZ|IN|SG)-", "", str(part or "").strip().upper())
    match = re.match(r"^(0?[0-9A-Z]{5,6}?)A\d\d$", text)
    if match and len(text) == 9:
        return match.group(1)
    return text


def type_keys(data):
    """Identity keys a reported part is remembered by: its model and its (normalised) part number."""
    keys = []
    model = str((data or {}).get("model") or "").strip()
    part = normalise_part((data or {}).get("part_id"))
    if part:
        keys.append(f"part:{part}".lower())
    if model:
        keys.append(f"model:{model}".lower())
    return keys


def module_type_for(data, source=None):
    """
    The NetBox module type a reported part is, or None: a remembered identity first, then the part number (as reported
    or normalised), then the model name. Never a guess between several.
    """
    from dcim.models import ModuleType

    keys = type_keys(data)
    if keys:
        remembered = identity.matches(ModuleType, source, *keys)
        if remembered.count() == 1:
            return remembered.first()
    part = str((data or {}).get("part_id") or "").strip()
    for value in dict.fromkeys(v for v in (part, normalise_part(part)) if v):
        found = ModuleType.objects.filter(part_number__iexact=value)
        if found.count() == 1:
            return found.first()
    model = str((data or {}).get("model") or "").strip()
    if model:
        found = ModuleType.objects.filter(model__iexact=model)
        if found.count() == 1:
            return found.first()
    return None


def type_matches(module_type, data, source=None):
    """Whether a reported part (model / part number) is this module type, as recorded or as remembered."""
    model = str((data or {}).get("model") or "").strip().lower()
    part = str((data or {}).get("part_id") or "").strip().lower()
    if not model and not part:
        return True  # nothing reported to compare (SNMP power supplies)
    names = {str(module_type.model or "").strip().lower(), str(module_type.part_number or "").strip().lower()} - {""}
    if model in names or part in names or normalise_part(part).lower() in names:
        return True
    remembered = identity.external_ids(type(module_type), source).get(module_type.pk, set())
    return bool(set(type_keys(data)) & remembered)


def remember_type(module_type, keys, source_id=None, user=None):
    """Record that parts reported with these keys are this module type (for every source: the part is the same)."""
    for key in keys or []:
        identity.record(module_type, source_id, key, user=user)
