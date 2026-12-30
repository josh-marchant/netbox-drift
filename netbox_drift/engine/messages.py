"""
Brief, consistent wording for deviations and fixes.

Changes always read NetBox → network, i.e. what applying the fix would write:  "MTU: 1532 → 9216".

A deviation's problem is built as *parts*, which the page lays out (a headline, `Label: value` lines, then a "No fix"
or "Next" note) and `text()` turns into the plain message kept for email, CSV and the API:

    parts(headline="No cable in NetBox", lines=[line("LLDP sees", "sw2 Gi1/0/1")], note=no_fix("..."))

A line is one of:
    {"label", "before", "after"}                     a change; VLAN lists also carry "added", "removed", "now"
    {"label", "value", "hint"?}                      a fact ("Seen as: 10 Gbps, up"); the hint is shown muted
    {"label", "added", "removed", "counts": True}    counts ("Lines: +12 −3")
    {"text"}                                         a sentence of its own ("Its devices aren't compared.")
A note is {"kind": "no_fix" | "next" | "info", "text"}.
"""
from decimal import Decimal

NOT_SET = "not set"

# How a field's values are formatted, keyed by the observed field name.
FIELD_KINDS = {
    "speed_kbps": "speed",
    "memory_mb": "mb",
    "disk_gb": "mb",       # compared in NetBox MB after conversion
    "size_gb": "mb",
    "enabled": "enabled",
    "untagged_vlan": "vlan",
    "tagged_vlans": "vlans",
    "mode": "mode",
    "power_state": "status",
}

MODE_LABELS = {"access": "access", "tagged": "tagged", "tagged-all": "tagged (all)", "q-in-q": "Q-in-Q"}


def _number(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return int(number) if number == int(number) else number


def format_speed(kbps):
    number = _number(kbps)
    if number is None:
        return str(kbps)
    for unit, size in (("Tbps", 1_000_000_000), ("Gbps", 1_000_000), ("Mbps", 1_000)):
        if number >= size:
            value = number / size
            return f"{value:g} {unit}"
    return f"{number:g} kbps"


def format_mb(mb):
    number = _number(mb)
    if number is None:
        return str(mb)
    if number >= 1000:
        return f"{number / 1000:g} GB"
    return f"{number:g} MB"


def format_value(value, kind=None, vlan_names=None):
    """Human-readable value. vlan_names maps VID -> name for VLAN kinds."""
    if value is None or value == "" or value == []:
        return NOT_SET
    if kind == "enabled" or isinstance(value, bool):
        return "enabled" if value in (True, "true", "True", 1) else "disabled"
    if kind == "speed":
        return format_speed(value)
    if kind == "mb":
        return format_mb(value)
    if kind == "mode":
        return MODE_LABELS.get(str(value), str(value))
    if kind == "vlan":
        name = (vlan_names or {}).get(_vid(value))
        return f"{value} ({name})" if name else str(value)
    if kind == "vlans" or isinstance(value, (list, tuple, set)):
        return ", ".join(str(v) for v in _sorted_vids(value))
    if isinstance(value, Decimal):
        value = _number(value)
    if isinstance(value, float):
        return f"{value:g}"
    return str(value)


def _vid(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _sorted_vids(values):
    return sorted(values, key=lambda v: (_vid(v) is None, _vid(v) or 0, str(v)))


# Parts --------------------------------------------------------------------------------------------------------------
def parts(headline="", lines=(), note=None, emphasis=""):
    """A problem in parts. `emphasis` is a piece of the headline to show in bold (a compliance rule's figure)."""
    built = {"headline": str(headline or ""), "lines": [ln for ln in lines if ln]}
    if note and note.get("text"):
        built["note"] = note
    if emphasis:
        built["emphasis"] = str(emphasis)
    return built


def line(label, value, hint=""):
    """'Seen as: 10 Gbps, up'. Nothing when there's no value, so callers can pass optional facts straight in."""
    if value in (None, "", []):
        return None
    built = {"label": str(label), "value": str(value)}
    if hint:
        built["hint"] = str(hint)
    return built


def sentence(text):
    return {"text": str(text)} if text else None


def change_line(label, documented, observed, kind=None, vlan_names=None):
    """'MTU: 1532 → 9216'. A VLAN list with both sides set also records what's added and removed."""
    built = {"label": str(label), "before": format_value(documented, kind, vlan_names),
             "after": format_value(observed, kind, vlan_names)}
    if kind == "vlans" and isinstance(documented, (list, tuple, set)) and isinstance(observed, (list, tuple, set)) \
            and documented and observed:
        before, after = {str(v) for v in documented}, {str(v) for v in observed}
        built["added"] = [str(v) for v in _sorted_vids(after - before)]
        built["removed"] = [str(v) for v in _sorted_vids(before - after)]
        built["now"] = [str(v) for v in _sorted_vids(after)]
    return built


def counts_line(label, added, removed):
    """'Lines: +12 −3'"""
    return {"label": str(label), "added": int(added or 0), "removed": int(removed or 0), "counts": True}


def _cap(text):
    text = str(text or "").strip()
    return text[:1].upper() + text[1:]


def _lower_first(text):
    """'Add it first' -> 'add it first', but 'VLAN 43 ...' stays."""
    return text if text[1:2].isupper() else text[:1].lower() + text[1:]


def no_fix(text):
    """Why there's no fix. Its first letter changes case with where it's shown, so don't start it with a name."""
    return {"kind": "no_fix", "text": _cap(text)} if text else None


def next_step(text):
    return {"kind": "next", "text": _cap(text)} if text else None


def info(text):
    return {"kind": "info", "text": str(text)} if text else None


def line_text(ln):
    """One line as plain text."""
    if "text" in ln:
        return ln["text"]
    if ln.get("counts"):
        return f"{ln['label']}: +{ln['added']} −{ln['removed']}"
    if "before" in ln:
        if ln.get("now") is not None:
            diff = ", ".join([f"+{v}" for v in ln.get("added") or []] + [f"−{v}" for v in ln.get("removed") or []])
            return f"{ln['label']}: {diff} (now {', '.join(ln['now'])})"
        return f"{ln['label']}: {ln['before']} → {ln['after']}"
    hint = f" ({ln['hint']})" if ln.get("hint") else ""
    return f"{ln['label']}: {ln['value']}{hint}"


def text(built):
    """
    The plain message: 'Tagged VLANs: not set → 10, 20; 802.1Q mode: not set → tagged · no fix: ...'.
    The ' · no fix:' form is what Deviation.problem / no_fix_note split on.
    """
    if not built:
        return ""
    clauses = [built.get("headline") or ""] + [line_text(ln) for ln in built.get("lines") or [] if "text" not in ln]
    message = "; ".join(c for c in clauses if c)
    for ln in built.get("lines") or []:
        if "text" in ln:
            message = f"{message.rstrip('.')}. {ln['text']}" if message else ln["text"]
    note = built.get("note") or {}
    if note.get("kind") == "no_fix":
        message += f" · no fix: {_lower_first(note['text'])}"
    elif note.get("kind") == "next":
        message += f" · next: {_lower_first(note['text'])}"
    elif note.get("kind") == "info":
        message += f" ({note['text']})"
    return message.strip()


def change(label, documented, observed, kind=None, vlan_names=None):
    """'MTU: 1532 → 9216'"""
    return line_text(change_line(label, documented, observed, kind, vlan_names))


def not_in_netbox(what, name, detail="", no_fix_text="", label="Seen as", note=None):
    """
    Headline 'Not in NetBox: interface Gi1/0/9', with what was seen ('Seen as: 10 Gbps, up') and why there's no fix.
    `note` replaces the no-fix reason with another note (info, next step) when there is a fix.
    """
    return parts(f"Not in NetBox: {what} {name}".rstrip(), [line(label, detail)], note or no_fix(no_fix_text))


def not_seen(snapshots, status=None):
    """Headline 'Not seen for 2 snapshots', with 'In NetBox: active'."""
    plural = "" if snapshots == 1 else "s"
    return parts(f"Not seen for {snapshots} snapshot{plural}", [line("In NetBox", status)])


def brief(text, limit=500):
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[:limit - 1] + "…"
