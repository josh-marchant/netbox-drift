"""Email rendering with sandboxed Jinja2. Emails carry links and summaries only, never credentials or configs."""
from pathlib import Path
from urllib.parse import urlencode

from django.conf import settings
from django.urls import reverse
from jinja2 import FileSystemLoader, StrictUndefined, select_autoescape
from jinja2.sandbox import SandboxedEnvironment

from ..constants import plugin_setting

TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates" / "netbox_drift" / "email"

_file_env = SandboxedEnvironment(loader=FileSystemLoader(str(TEMPLATE_DIR)),
                                 autoescape=select_autoescape(["html"]), trim_blocks=True, lstrip_blocks=True)


def _string_env(html):
    return SandboxedEnvironment(autoescape=html, trim_blocks=True, lstrip_blocks=True, undefined=StrictUndefined)


def validate_template(source):
    _string_env(True).from_string(source)


def base_url():
    url = plugin_setting("public_url") or getattr(settings, "BASE_URL", "") or ""
    return url.rstrip("/")


def absolute(path):
    return f"{base_url()}{path}" if base_url() else path


# Severity text colours for the email (inline styles only, readable on the light card).
SEVERITY_COLOURS = {"critical": "#a3201b", "high": "#b4531a", "medium": "#8a6500", "low": "#3d5a73",
                    "info": "#5d6b75"}
DETAIL_LINES = 3


def age_text(delta):
    """'40 min', '5 h', '15 days'."""
    minutes = int(delta.total_seconds() // 60)
    if minutes < 60:
        return f"{max(minutes, 1)} min"
    hours = minutes // 60
    if hours < 48:
        return f"{hours} h"
    return f"{hours // 24} days"


def event_marker(event, detected=""):
    """What changed, for a row: 'Reopened', 'Severity raised Low → High', ... (`detected` for a new deviation)."""
    from ..choices import DeviationEventChoices as E, SeverityChoices

    if event is None:
        return ""
    if event.event == E.DETECTED:
        return detected
    if event.event == E.SEVERITY_RAISED:
        labels = {c[0]: c[1] for c in SeverityChoices.CHOICES}
        data = event.data or {}
        if data.get("from") and data.get("to"):
            return f"Severity raised {labels.get(data['from'], data['from'])} → {labels.get(data['to'], data['to'])}"
        return f"Severity raised to {event.deviation.get_severity_display()}"
    if event.event == E.ESCALATED:
        return "Still open"
    return event.get_event_display()


def deviation_row(deviation, marker=""):
    from ..engine.messages import line_text

    parts = deviation.message_parts or {}
    lines = [line_text(ln) for ln in parts.get("lines") or [] if ln]
    headline = parts.get("headline") or (deviation.headline if not lines else "")
    if not headline and lines:
        headline = lines.pop(0)  # 'Power state: active → poweredOff' is the issue itself
    field = deviation.field_label
    # Name the field beside the kind unless the issue text already does ('MTU: 1500 → 9000').
    field_note = field if field and field.lower() not in " ".join([headline, *lines]).lower() else ""
    return {
        "id": deviation.pk,
        "name": deviation.object_label,  # the object with its device/VM, without repeating the device name
        "kind": deviation.get_kind_display(),
        "issue": deviation.issue_name,
        "severity": deviation.get_severity_display(),
        "severity_key": deviation.severity,
        "severity_colour": SEVERITY_COLOURS.get(deviation.severity, SEVERITY_COLOURS["info"]),
        "status": deviation.get_status_display(),
        "field": field,
        "field_note": field_note,
        "message": deviation.message,
        "headline": headline,
        "lines": lines[:DETAIL_LINES],
        "more_lines": max(len(lines) - DETAIL_LINES, 0),
        "site": str(deviation.site) if deviation.site else "",
        "first_seen": deviation.first_seen,
        "age_hours": int(deviation.age.total_seconds() // 3600),
        "age": age_text(deviation.age),
        "flapping": deviation.flapping,
        "marker": marker,
        "url": absolute(deviation.get_absolute_url()),
    }


def list_url(**params):
    query = urlencode(params, doseq=True)
    return absolute(reverse("plugins:netbox_drift:deviation_list") + (f"?{query}" if query else ""))


def render(kind, context, rule=None):
    """kind: 'immediate' | 'digest' | 'test'. Returns (subject, text, html)."""
    context = {**context, "base_url": base_url(), "list_url": context.get("list_url") or list_url()}
    subject_source = (rule.subject_template if rule and rule.subject_template else None)
    if subject_source:
        subject = _string_env(False).from_string(subject_source).render(**context)
    else:
        subject = _file_env.get_template(f"{kind}_subject.txt").render(**context)
    text = (_string_env(False).from_string(rule.text_template).render(**context) if rule and rule.text_template
            else _file_env.get_template(f"{kind}.txt").render(**context))
    html = (_string_env(True).from_string(rule.html_template).render(**context) if rule and rule.html_template
            else _file_env.get_template(f"{kind}.html").render(**context))
    return " ".join(subject.split())[:300], text, html
