"""
A deviation's problem as HTML, laid out from its message parts (engine/messages.py):

    Tagged VLANs:  +30  +70  −40  now 7 VLANs
    802.1Q mode:   not set → tagged
    No fix: VLAN 43 isn't available to sw1 in NetBox

Colour marks meaning only: old/NetBox values, arrows and notes are muted; green/red only for what's added/removed;
amber only for the words "No fix:", blue only for "Next:". Every value is escaped; only this module adds markup.
Rows without parts (recorded before parts existed) show their plain message.
"""
from django.utils.html import conditional_escape, format_html, format_html_join
from django.utils.safestring import mark_safe

from .engine.messages import NOT_SET

NOTE_LABELS = {"no_fix": ("No fix:", "text-warning"), "next": ("Next:", "text-primary")}


def _value(text, muted=False):
    if text == NOT_SET:
        return format_html('<span class="text-secondary fst-italic">{}</span>', text)
    if muted:
        return format_html('<span class="text-secondary">{}</span>', text)
    return conditional_escape(text)


def _signed(values, sign, colour):
    return format_html_join(" ", '<span class="fw-semibold ' + colour + '">' + sign + "{}</span>",
                            ((v,) for v in values))


def _body(ln):
    """The part of a line after its label."""
    if ln.get("counts"):
        return format_html("{} {}", _signed([ln["added"]], "+", "text-success"),
                           _signed([ln["removed"]], "−", "text-danger"))
    if "before" in ln:
        if ln.get("now") is not None:
            now = ln["now"]
            changes = [x for x in (_signed(ln.get("added") or [], "+", "text-success"),
                                   _signed(ln.get("removed") or [], "−", "text-danger")) if x]
            return format_html('{} <span class="text-secondary ms-1" title="{}">now {} VLAN{}</span>',
                               mark_safe(" ".join(changes)), ", ".join(now), len(now), "" if len(now) == 1 else "s")
        return format_html('{} <span class="text-secondary">→</span> {}', _value(ln["before"], muted=True),
                           _value(ln["after"]))
    if ln.get("hint"):
        return format_html('{} <span class="text-secondary">({})</span>', ln["value"], ln["hint"])
    return conditional_escape(ln.get("value", ""))


def _line(ln):
    if "text" in ln:
        return format_html('<span class="text-secondary">{}</span>', ln["text"])
    return format_html('<span class="fw-medium">{}:</span> {}', ln.get("label", ""), _body(ln))


def _note(note):
    label, colour = NOTE_LABELS.get(note.get("kind"), (None, None))
    if label is None:
        return ""  # 'NetBox-owned: information only' is the table's 'info only' badge
    return format_html('<span class="fw-semibold {}">{}</span> <span class="text-secondary">{}</span>', colour, label,
                       note.get("text", ""))


def _headline(parts, bold):
    headline, emphasis = parts.get("headline") or "", parts.get("emphasis") or ""
    if emphasis and emphasis in headline:
        before, _, after = headline.partition(emphasis)
        text = format_html("{}<strong>{}</strong>{}", before, emphasis, after)
    else:
        text = conditional_escape(headline)
    return format_html('<span class="fw-semibold">{}</span>', text) if bold else text


def render(parts, fallback="", inline=False):
    """The problem as HTML: one row per part, or one run of text (`inline`) for compact places such as samples."""
    if not parts or not (parts.get("headline") or parts.get("lines")):
        return conditional_escape(fallback)
    lines = parts.get("lines") or []
    rows = []
    if parts.get("headline"):
        rows.append(_headline(parts, bold=bool(lines) and not inline))
    rows.extend(_line(ln) for ln in lines)
    note = _note(parts.get("note") or {})
    if inline:
        if note:
            rows.append(note)
        return mark_safe('<span class="text-secondary"> · </span>'.join(conditional_escape(r) for r in rows))
    html = format_html_join("", "<div>{}</div>", ((row,) for row in rows))
    if note:
        html += format_html('<div class="small">{}</div>', note)
    return format_html('<div class="drift-problem">{}</div>', html)
