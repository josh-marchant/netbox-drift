"""Email rendering with sandboxed Jinja2. Emails carry links and summaries only, never credentials or configs."""
import datetime
from pathlib import Path
from types import SimpleNamespace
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


class RuleValues(SimpleNamespace):
    """An alert rule's own settings, as templates see it: no methods and no way to other objects."""

    def __str__(self):
        return self.name


RULE_VALUES = ("pk", "id", "name", "description", "enabled", "min_severity", "mode", "escalation_hours",
               "throttle_minutes", "item_cap", "quiet_hours_start", "quiet_hours_end", "schedule", "schedule_time",
               "schedule_weekday", "schedule_cron", "timezone", "skip_if_empty", "last_digest_at", "next_digest_at",
               "last_immediate_at")


def rule_values(rule):
    return RuleValues(kinds=tuple(rule.kinds or ()), triggers=tuple(rule.triggers or ()),
                      **{name: getattr(rule, name) for name in RULE_VALUES})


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


def sample_context(kind, rule):
    """
    Made-up values with the names immediate_context and digest_context give, to try a rule's templates before they are
    saved. Every list has an entry and every severity and kind a count, so a template that expects one isn't refused.
    """
    from ..choices import DeviationKindChoices, SeverityChoices

    now = datetime.datetime(2026, 1, 5, 8, 0, tzinfo=datetime.timezone.utc)
    url = "https://netbox.example.com/"
    row = {"id": 1, "name": "DC1-CORE-01 › Ethernet1", "kind": "Mismatch", "issue": "Interface MTU",
           "severity": "High", "severity_key": "high", "severity_colour": SEVERITY_COLOURS["high"], "status": "Open",
           "field": "MTU", "field_note": "MTU", "message": "MTU: 1500 → 9000", "headline": "MTU: 1500 → 9000",
           "lines": ["A detail"], "more_lines": 1, "site": "DC1", "first_seen": now, "age_hours": 5, "age": "5 h",
           "flapping": True, "marker": "Reopened", "url": url}
    severities = [label for _, label, _ in SeverityChoices.CHOICES[::-1]]
    kinds = [label for _, label, _ in DeviationKindChoices.CHOICES]
    context = {"rule": rule_values(rule), "rule_url": url, "list_url": url}
    if kind == "immediate":
        return {**context, "count": 1, "summary_only": False, "deviations": [row],
                "severity_summary": [(label, 1) for label in severities],
                "by_severity": dict.fromkeys(severities, 1), "by_kind": dict.fromkeys(kinds, 1)}
    groups = [{"title": title, "total": 1, "url": url, "resolved": title == "Resolved", "rows": [row]}
              for title in ("New and reopened", "Outstanding", "Resolved")]
    return {**context, "since": now - datetime.timedelta(days=1), "now": now, "tz_name": "UTC", "has_previous": True,
            "severity_rows": [{"label": label, "count": 1, "change": 1} for label in severities],
            "kind_rows": [{"label": label, "count": 1, "change": 1} for label in kinds],
            "total_open": 2, "groups": groups, "reopened_count": 1, "raised_count": 1,
            "new": [row], "new_count": 1, "still_open": [row], "still_open_count": 1, "closed": [row],
            "closed_count": 1, "top_devices": [("DC1-CORE-01", 1)], "top_sites": [("DC1", 1)],
            "rotation_due": [{"name": "Example", "rotation_due": now.date()}], "new_url": url}


def _render_source(field, source, context):
    return _string_env(field == "html_template").from_string(source).render(**context)


def check_template(rule, field):
    """Try one of the rule's templates with sample values. Raises when it can't be rendered."""
    _render_source(field, getattr(rule, field), {**sample_context(rule.mode, rule), "base_url": base_url()})


# The rule field that overrides each part of an email, and the ending of the built-in template it replaces.
TEMPLATE_FIELDS = {"subject_template": "_subject.txt", "text_template": ".txt", "html_template": ".html"}


def render(kind, context, rule=None, errors=None):
    """
    kind: 'immediate' | 'digest' | 'test'. Returns (subject, text, html). A rule template that fails raises; pass a
    list as `errors` to use the built-in wording for that part instead, and collect the reason.
    """
    context = {**context, "base_url": base_url(), "list_url": context.get("list_url") or list_url()}
    parts = []
    for field, ending in TEMPLATE_FIELDS.items():
        source = getattr(rule, field) if rule else ""
        if source:
            try:
                parts.append(_render_source(field, source, context))
                continue
            except Exception as exc:
                if errors is None:
                    raise
                errors.append(f"{field}: {exc}")
        parts.append(_file_env.get_template(f"{kind}{ending}").render(**context))
    subject, text, html = parts
    return " ".join(subject.split())[:300], text, html
