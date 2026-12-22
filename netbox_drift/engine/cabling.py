"""
Cable type for "cable missing" fixes.

The transceiver/module in a port says what kind of cable is plugged into it: OS10 reports it in 'show interface'
("Pluggable media present, SFP28 type is SFP28 25GBASE-CR-5.0M"), IOS in 'show inventory' ("SFP-10GBase-SR"), and
external collectors can send it as the interface's "media". When either end's module identifies the medium the
type is certain and set automatically; otherwise the NetBox port types give a best guess that a person confirms.
Copper category and fibre grade come from Drift settings, since modules don't say them.
"""
import re

from ..constants import plugin_setting

COPPER_ORDER = ["cat3", "cat5", "cat5e", "cat6", "cat6a", "cat7", "cat7a", "cat8"]

_AOC = re.compile(r"\bAOC\b|-AOC|AOC\d")
_DAC = re.compile(r"BASE-?C[RX]\d*\b|BASE-?C[RX]\d*-|\bDAC\b|-DAC|-CU\d|CU\d+(\.\d+)?M\b|TWINAX|-ACU\d")
_ACTIVE = re.compile(r"ACU|ACTIVE")
_COPPER = re.compile(r"BASE-?T\b|BASE-?TX\b|RJ-?45|GLC-TE?\b|SFP-GE-T|-T\b")
_MULTIMODE = re.compile(r"BASE-?(SR|SX|SW|SRBD|SR\d|VR\d?|MMF)|-SR\b|-SR\d|-SX\b|\bMMF?\b|MULTI-?MODE")
_SINGLEMODE = re.compile(r"BASE-?(LR|LX|ER|ZR|BX|LW|EX|ZX|FR|DR|LH|CWDM|DWDM)|-(LR|LX|ER|ZR|BX|LH|EX|ZX)\d*\b|"
                         r"\bSMF?\b|SINGLE-?MODE|[CD]WDM")
_LENGTH = re.compile(r"(?:-|CU)(\d+(?:\.\d+)?)\s?M\b")
_TEN_GIG = re.compile(r"\b10G|10GBASE")


def type_labels():
    """{value: label} for every NetBox cable type (CableTypeChoices is grouped)."""
    from dcim.choices import CableTypeChoices

    labels = {}

    def walk(choices):
        for item in choices:
            if isinstance(item[1], (list, tuple)):
                walk(item[1])
            else:
                labels[item[0]] = str(item[1])

    walk(CableTypeChoices.CHOICES)
    return labels


def _copper(ten_gig):
    copper = plugin_setting("cable_copper_type") or "cat6"
    if ten_gig and copper in COPPER_ORDER and COPPER_ORDER.index(copper) < COPPER_ORDER.index("cat6a"):
        return "cat6a"
    return copper


def from_module(media):
    """(cable type, length in metres or None) for a module description, or None when it doesn't say."""
    text = str(media or "").upper().strip()
    if not text:
        return None
    match = _LENGTH.search(text)
    length = float(match.group(1)) if match else None
    if _AOC.search(text):
        return "aoc", length
    if _DAC.search(text):
        return ("dac-active" if _ACTIVE.search(text) else "dac-passive"), length
    if _COPPER.search(text):
        return _copper(bool(_TEN_GIG.search(text))), None
    if _MULTIMODE.search(text):
        return plugin_setting("cable_multimode_type") or "mmf-om4", None
    if _SINGLEMODE.search(text):
        return plugin_setting("cable_singlemode_type") or "smf-os2", None
    return None


def _is_rj45(interface_type):
    return bool(re.search(r"base-t[x14]?$", str(interface_type or "")))


def _where(interface):
    return f"{getattr(interface, 'device', '')} {interface}".strip()


def guess_cable(end_a, end_b, media_a=None, media_b=None):
    """
    {"type", "length", "certain", "reason"} for a cable between two NetBox interfaces. "type" is None when there is
    nothing to go on.
    """
    labels = type_labels()
    known = []
    for end, media in ((end_a, media_a), (end_b, media_b)):
        found = from_module(media)
        if found:
            known.append((end, media, found))
    if known:
        types = {found[0] for _, _, found in known}
        end, media, (cable_type, length) = known[0]
        length = next((found[1] for _, _, found in known if found[1]), None)
        if len(types) > 1:
            detail = "; ".join(f"{m} on {_where(e)} ({labels.get(f[0], f[0])})" for e, m, f in known)
            return {"type": cable_type, "length": length, "certain": False,
                    "reason": f"The two ends' modules disagree: {detail}."}
        modules = " and ".join(f"{m} on {_where(e)}" for e, m, _ in known)
        return {"type": cable_type, "length": length, "certain": True, "reason": f"From the module: {modules}."}

    types = [getattr(end_a, "type", ""), getattr(end_b, "type", "")]
    if any(_is_rj45(t) for t in types):
        ten_gig = any(str(t).startswith("10gbase-t") for t in types)
        return {"type": _copper(ten_gig), "length": None, "certain": False,
                "reason": f"Best guess from the port types ({types[0] or 'unknown'} / {types[1] or 'unknown'}); "
                          f"neither end reported its module."}
    return {"type": None, "length": None, "certain": False,
            "reason": "Neither end reported its module and the port types don't say the medium."}


def media_for(interface):
    """The module last reported for a NetBox interface, from any data source's observations."""
    from django.contrib.contenttypes.models import ContentType

    from ..models import Observation

    row = (Observation.objects.filter(obs_type="interface", matched_type=ContentType.objects.get_for_model(interface),
                                      matched_id=interface.pk, data__has_key="media")
           .order_by("-in_snapshot__started", "-pk").values_list("data", flat=True).first())
    return (row or {}).get("media") or None


def describe(guess, labels=None):
    """'DAC (passive), 5 m' for messages and the review page."""
    if not guess or not guess.get("type"):
        return "not set"
    labels = labels or type_labels()
    text = labels.get(guess["type"], guess["type"])
    if guess.get("length"):
        text += f", {guess['length']:g} m"
    return text
