import hashlib
import re

from django.conf import settings
from django.contrib.contenttypes.fields import GenericForeignKey
from django.core.exceptions import ValidationError
from django.db import models
from django.urls import reverse
from django.utils import timezone

from netbox.models import NetBoxModel

from ..choices import (
    ComplianceConditionChoices, DeviationEventChoices, DeviationKindChoices, DeviationStatusChoices,
    ObservationTypeChoices, SeverityChoices,
)

__all__ = ("CheckDefinition", "ComplianceRule", "Deviation", "DeviationEvent", "Suppression", "make_fingerprint")


# '... yet. No fix: first record ...' / '... 531 · no fix: VLANs 42, 43 aren't available ...'
NO_FIX_SPLIT = re.compile(r"(?:\s+·)?\s+[Nn]o fix:\s*")
HEADLINE_LIMIT = 120


def make_fingerprint(kind, object_type, key_str, field=""):
    return hashlib.sha256(f"{kind}\x1f{object_type}\x1f{key_str}\x1f{field}".encode()).hexdigest()


class CheckDefinition(NetBoxModel):
    """A built-in or user-defined check comparing observations with NetBox."""

    name = models.CharField(max_length=100, unique=True)
    slug = models.SlugField(max_length=100, unique=True)
    description = models.CharField(max_length=300, blank=True)
    object_type = models.CharField(max_length=20, choices=ObservationTypeChoices)
    kind = models.CharField(max_length=20, choices=DeviationKindChoices)
    fields = models.JSONField(
        default=list, blank=True,
        help_text='Fields compared: [{"field": "serial", "netbox": "serial", "comparator": "iexact", '
                  '"enabled": true, "tolerance": 0}]',
    )
    default_severity = models.CharField(max_length=10, choices=SeverityChoices, default=SeverityChoices.MEDIUM)
    enabled = models.BooleanField(default=True)
    builtin = models.BooleanField(default=False, editable=False)
    scope_filter = models.JSONField(
        default=dict, blank=True,
        help_text='Limit to NetBox objects matching filters, e.g. {"site": ["lon-hq"], "role": ["core"]}',
    )
    parameters = models.JSONField(default=dict, blank=True,
                                  help_text='Extra settings, e.g. {"ignore_regex": ["^ntp clock-period"]}')
    fix_description = models.CharField(max_length=200, blank=True, editable=False)

    class Meta:
        ordering = ("object_type", "name")
        verbose_name = "check"
        verbose_name_plural = "checks"

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:checkdefinition", args=[self.pk])

    def get_default_severity_color(self):
        return SeverityChoices.colors.get(self.default_severity)

    def enabled_fields(self):
        return [f for f in (self.fields or []) if f.get("enabled", True)]

    # Catalogue wording (engine/catalogue.py) ----------------------------------------------------------------------
    @property
    def catalogue(self):
        """The built-in spec for this check; empty for a hand-made check, which the engine never runs."""
        from ..engine.catalogue import CATALOGUE

        return CATALOGUE.get(self.slug, {}) if self.builtin else {}

    @property
    def is_known(self):
        return bool(self.catalogue)

    @property
    def area(self):
        return self.catalogue.get("area", "")

    @property
    def area_label(self):
        from ..engine.catalogue import AREAS

        return dict(AREAS).get(self.area, "Not used")

    @property
    def explain(self):
        return self.catalogue.get("explain", "")

    @property
    def example(self):
        return self.catalogue.get("example", "")

    @property
    def no_fix_reason(self):
        return self.catalogue.get("no_fix", "")

    @property
    def scope_kind(self):
        """'device', 'vm', 'device_or_vm', or None when the check can't be limited to some devices/VMs."""
        return self.catalogue.get("scope")

    @property
    def scopable(self):
        return self.scope_kind is not None

    @property
    def scope_reason(self):
        return self.catalogue.get("scope_reason", "")

    @property
    def kind_help(self):
        from ..engine.catalogue import KIND_HELP

        return KIND_HELP.get(self.kind, "")

    def get_kind_color(self):
        return DeviationKindChoices.colors.get(self.kind)

    def field_rows(self):
        """Compared fields for display: the saved on/off choice with the catalogue's wording."""
        from ..engine.catalogue import describe_field, field_fix

        builtin = {f["field"]: f for f in self.catalogue.get("fields", [])}
        rows = []
        for spec in self.fields or []:
            merged = {**spec, **{k: v for k, v in builtin.get(spec.get("field"), {}).items() if k != "enabled"}}
            rows.append({"field": spec.get("field"), "label": merged.get("label") or spec.get("field"),
                         "enabled": spec.get("enabled", True), "how": describe_field(merged),
                         "fix": field_fix(merged), "fixable": bool(merged.get("apply"))})
        return rows

    def ignore_patterns(self):
        """Config lines left out of the comparison: the built-in list plus the admin's own lines."""
        from ..engine.catalogue import DEFAULT_CONFIG_IGNORE

        extras = (self.parameters or {}).get("ignore_regex", [])
        return list(dict.fromkeys([*DEFAULT_CONFIG_IGNORE, *extras]))

    def delete(self, *args, **kwargs):
        if self.builtin:
            from django.db.models import ProtectedError

            raise ProtectedError("Built-in checks can't be deleted: turn them off instead.", {self})
        return super().delete(*args, **kwargs)

    def clean(self):
        super().clean()
        from ..engine.comparators import COMPARATORS

        if not isinstance(self.fields, list):
            raise ValidationError({"fields": "Enter a list of field definitions."})
        for spec in self.fields:
            if not isinstance(spec, dict) or "field" not in spec:
                raise ValidationError({"fields": "Each field needs at least a 'field' key."})
            if spec.get("comparator", "exact") not in COMPARATORS:
                raise ValidationError({"fields": f"Unknown comparator {spec.get('comparator')!r}."})
        for pattern in (self.parameters or {}).get("ignore_regex", []):
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValidationError({"parameters": f"Invalid ignore regex {pattern!r}: {exc}"})


class ComplianceRule(NetBoxModel):
    """A data quality or policy rule evaluated against NetBox alone."""

    name = models.CharField(max_length=100, unique=True)
    description = models.CharField(max_length=300, blank=True)
    object_type = models.ForeignKey("contenttypes.ContentType", on_delete=models.CASCADE, related_name="+")
    condition_type = models.CharField(max_length=10, choices=ComplianceConditionChoices,
                                      default=ComplianceConditionChoices.LIBRARY)
    rule = models.CharField(max_length=50, blank=True, help_text="Rule library key (library conditions)")
    filter = models.JSONField(default=dict, blank=True,
                              help_text="Filter set parameters. For 'filter' conditions, matching objects are "
                                        "violations; for library rules it limits the objects evaluated.")
    parameters = models.JSONField(default=dict, blank=True)
    severity = models.CharField(max_length=10, choices=SeverityChoices, default=SeverityChoices.LOW)
    message_template = models.CharField(max_length=300, blank=True,
                                        help_text="Message shown on the deviation; {object} and {detail} are "
                                                  "replaced.")
    enabled = models.BooleanField(default=True)
    builtin = models.BooleanField(default=False, editable=False)

    class Meta:
        ordering = ("name",)

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:compliancerule", args=[self.pk])

    def get_severity_color(self):
        return SeverityChoices.colors.get(self.severity)

    def clean(self):
        super().clean()
        from ..engine.compliance import RULE_LIBRARY, validate_rule

        if self.condition_type == ComplianceConditionChoices.LIBRARY:
            if self.rule not in RULE_LIBRARY:
                if not self.rule:
                    raise ValidationError({"rule": "Choose a rule from the library."})
                raise ValidationError({"rule": f"Choose one of: {', '.join(sorted(RULE_LIBRARY))}."})
        elif not self.filter:
            raise ValidationError({"filter": "Filter conditions need at least one filter parameter."})
        validate_rule(self)


class Deviation(NetBoxModel):
    """One detected difference between the network (or a rule) and NetBox."""

    kind = models.CharField(max_length=20, choices=DeviationKindChoices)
    status = models.CharField(max_length=20, choices=DeviationStatusChoices, default=DeviationStatusChoices.OPEN)
    severity = models.CharField(max_length=10, choices=SeverityChoices, default=SeverityChoices.MEDIUM)
    check_definition = models.ForeignKey(CheckDefinition, null=True, blank=True, on_delete=models.SET_NULL,
                                         related_name="deviations", verbose_name="Check")
    compliance_rule = models.ForeignKey(ComplianceRule, null=True, blank=True, on_delete=models.SET_NULL,
                                        related_name="deviations")
    object_type = models.CharField(max_length=40, help_text="Observation type or NetBox model")
    netbox_object_type = models.ForeignKey("contenttypes.ContentType", null=True, blank=True,
                                           on_delete=models.SET_NULL, related_name="+")
    netbox_object_id = models.PositiveBigIntegerField(null=True, blank=True)
    netbox_object = GenericForeignKey("netbox_object_type", "netbox_object_id")
    observed_key = models.JSONField(default=dict, blank=True)
    key_str = models.CharField(max_length=1000, db_index=True)
    field = models.CharField(max_length=100, blank=True)
    name = models.CharField(max_length=300, help_text="Human-readable label for the affected object")
    message = models.CharField(max_length=500, blank=True)
    # The problem laid out for the page (headline, 'Label: value' lines, a 'No fix'/'Next' note): engine/messages.py.
    message_parts = models.JSONField(default=dict, blank=True)
    field_diffs = models.JSONField(default=dict, blank=True)
    proposed_change = models.JSONField(null=True, blank=True)
    conflicts = models.JSONField(default=dict, blank=True)
    informational = models.BooleanField(default=False, help_text="Field is NetBox-owned; shown for information only")
    first_seen = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(default=timezone.now)
    status_changed = models.DateTimeField(default=timezone.now)
    resolved_at = models.DateTimeField(null=True, blank=True)
    occurrences = models.PositiveIntegerField(default=1)
    reopen_count = models.PositiveIntegerField(default=0)
    flapping = models.BooleanField(default=False)
    data_sources = models.ManyToManyField("netbox_drift.DataSource", blank=True, related_name="deviations")
    observation = models.ForeignKey("netbox_drift.Observation", null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="+")
    assigned_to = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="+")
    suppression = models.ForeignKey("netbox_drift.Suppression", null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="deviations")
    dismissed_hash = models.CharField(max_length=64, blank=True, editable=False)
    # The fix that creates the object this one's fix builds on (a new device for its interfaces, a new interface for
    # its IPs): applied together, parent first.
    depends_on = models.ForeignKey("self", null=True, blank=True, on_delete=models.SET_NULL, related_name="dependents",
                                   editable=False)
    branch_name = models.CharField(max_length=100, blank=True)
    branch_id = models.PositiveBigIntegerField(null=True, blank=True)
    fingerprint = models.CharField(max_length=64, unique=True)
    # Denormalised context used for filtering, routing and per-object tabs.
    site = models.ForeignKey("dcim.Site", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    tenant = models.ForeignKey("tenancy.Tenant", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    role = models.ForeignKey("dcim.DeviceRole", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    device = models.ForeignKey("dcim.Device", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    virtual_machine = models.ForeignKey("virtualization.VirtualMachine", null=True, blank=True,
                                        on_delete=models.SET_NULL, related_name="+")

    class Meta:
        ordering = ("-last_seen",)
        permissions = (("apply_deviation", "Can apply proposed deviation fixes"),)
        indexes = [
            models.Index(fields=("status", "severity")),
            models.Index(fields=("netbox_object_type", "netbox_object_id")),
            models.Index(fields=("kind", "status")),
        ]

    @property
    def object_label(self):
        """'DC1-STORAGE-02 › S5224F-ON-FANTRAY-3': the object with the device/VM it belongs to."""
        parent = self.device if self.device_id else (self.virtual_machine if self.virtual_machine_id else None)
        if parent is None or str(parent) == self.name:
            return self.name
        return f"{parent} › {self.name}"

    @property
    def field_label(self):
        """'Untagged VLAN' for field 'untagged_vlan': the label the check gave it, else a readable form."""
        if not self.field:
            return ""
        diff = (self.field_diffs or {}).get(self.field)
        if isinstance(diff, dict) and diff.get("label"):
            return str(diff["label"])
        if self.check_definition_id:
            for spec in self.check_definition.catalogue.get("fields", []):
                if spec.get("field") == self.field and spec.get("label"):
                    return spec["label"]
        if self.compliance_rule_id:
            return self.compliance_rule.name
        return self.field.replace("_", " ").capitalize()

    @property
    def issue_name(self):
        """The kind of problem, shared by every deviation of the same check (and field): for grouping and titles."""
        if self.compliance_rule_id:
            return self.compliance_rule.name
        if self.check_definition_id:
            name = self.check_definition.name
            if self.field and len(self.check_definition.fields or []) > 1:
                return f"{name} · {self.field_label}"
            return name
        return self.field_label or self.get_kind_display()

    @property
    def problem_html(self):
        """The problem laid out: headline, 'Label: value' lines, then any 'No fix' / 'Next' note (problem.py)."""
        from ..problem import render

        return render(self.message_parts, self.message)

    @property
    def problem_inline(self):
        """The same, as one run of text, for compact places (an issue group's example)."""
        from ..problem import render

        return render(self.message_parts, self.message, inline=True)

    @property
    def problem(self):
        """The message without its 'no fix: ...' advice."""
        return NO_FIX_SPLIT.split(self.message or "", maxsplit=1)[0].strip()

    @property
    def no_fix_note(self):
        """The 'no fix' part of the message ('First record which port ... then the cable can be added'), or ''."""
        parts = NO_FIX_SPLIT.split(self.message or "", maxsplit=1)
        if len(parts) < 2 or not parts[1].strip():
            return ""
        note = parts[1].strip()
        return note[:1].upper() + note[1:]

    @property
    def headline(self):
        """A title-length statement of the problem: the problem itself, its first sentence, or issue and object."""
        text = self.problem or self.message or str(self)
        if len(text) <= HEADLINE_LIMIT:
            return text
        first = re.split(r"\.\s+(?=[A-Z])", text, maxsplit=1)[0].rstrip(".") + "."
        return first if len(first) <= HEADLINE_LIMIT else f"{self.issue_name}: {self.name}"

    def __str__(self):
        label = f"{self.get_kind_display()}: {self.object_label}"
        return f"{label} ({self.field_label})" if self.field else label

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:deviation", args=[self.pk])

    def get_status_color(self):
        return DeviationStatusChoices.colors.get(self.status)

    def get_severity_color(self):
        return SeverityChoices.colors.get(self.severity)

    def get_kind_color(self):
        return DeviationKindChoices.colors.get(self.kind)

    @property
    def severity_rank(self):
        return SeverityChoices.RANK.get(self.severity, 0)

    @property
    def is_active(self):
        return self.status in DeviationStatusChoices.ACTIVE

    @property
    def can_apply(self):
        return (bool(self.proposed_change) and not self.informational and self.kind != DeviationKindChoices.CONFIG
                and self.status in (DeviationStatusChoices.OPEN, DeviationStatusChoices.ACKNOWLEDGED,
                                    DeviationStatusChoices.STALE))

    @property
    def age(self):
        return timezone.now() - self.first_seen

    def diff_hash(self):
        from .snapshots import canonical_json

        return hashlib.sha256(canonical_json(self.field_diffs).encode()).hexdigest()

    @property
    def latest_note_event(self):
        """The newest note a user wrote on it (acknowledge, comment, dismiss, reopen), or None."""
        return user_notes(self.events.all()).select_related("user").first()

    def log_event(self, event, user=None, note="", data=None):
        return DeviationEvent.objects.create(deviation=self, event=event, user=user, note=note[:1000],
                                             data=data or {})

    log_event.alters_data = True  # not callable from alert and export templates

    def set_status(self, status, event=None, user=None, note="", save=True):
        from netbox.context import current_request

        if save and self.pk and current_request.get() is not None:
            self.snapshot()  # a change by a user: the change log shows the before state, as for edits in the UI
        self.status = status
        self.status_changed = timezone.now()
        if status == DeviationStatusChoices.RESOLVED:
            self.resolved_at = self.status_changed
        if save:
            self.save()
        if event:
            self.log_event(event, user=user, note=note)

    set_status.alters_data = True


NOTE_EVENTS = (DeviationEventChoices.ACKNOWLEDGED, DeviationEventChoices.COMMENT, DeviationEventChoices.DISMISSED,
               DeviationEventChoices.REOPENED)


def user_notes(events):
    """Events with a note a person wrote, newest first; system notes ('Matched suppression ...') have no user."""
    return events.filter(event__in=NOTE_EVENTS, user__isnull=False).exclude(note="").order_by("-time", "-pk")


def latest_note_annotations():
    """Annotations for a Deviation queryset: latest_note, latest_note_user and latest_note_time (one subquery each)."""
    latest = user_notes(DeviationEvent.objects.filter(deviation=models.OuterRef("pk")))
    return {"latest_note": models.Subquery(latest.values("note")[:1]),
            "latest_note_user": models.Subquery(latest.values("user__username")[:1]),
            "latest_note_time": models.Subquery(latest.values("time")[:1])}


class DeviationEvent(NetBoxModel):
    """Audit trail for a deviation."""

    deviation = models.ForeignKey(Deviation, on_delete=models.CASCADE, related_name="events")
    event = models.CharField(max_length=20, choices=DeviationEventChoices)
    time = models.DateTimeField(default=timezone.now, db_index=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                             related_name="+")
    note = models.TextField(blank=True)
    data = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ("-time", "-pk")
        indexes = [models.Index(fields=("event", "time"))]

    def __str__(self):
        return f"{self.get_event_display()} @ {self.time:%Y-%m-%d %H:%M}"

    def get_absolute_url(self):
        return self.deviation.get_absolute_url()

    def get_event_color(self):
        return DeviationEventChoices.colors.get(self.event)


def _plural(label):
    """'Interface' → 'interfaces', 'IP address' → 'IP addresses', 'ARP entry' → 'ARP entries'."""
    if not label[:2].isupper():
        label = label[:1].lower() + label[1:]
    if label.endswith("y"):
        return label[:-1] + "ies"
    return label + ("es" if label.endswith("s") else "s")


class Suppression(NetBoxModel):
    """Silences matching deviations until it expires."""

    name = models.CharField(max_length=100)
    enabled = models.BooleanField(default=True)
    kind = models.CharField(max_length=20, choices=DeviationKindChoices, blank=True)
    check_definition = models.ForeignKey(CheckDefinition, null=True, blank=True, on_delete=models.CASCADE,
                                         related_name="+", verbose_name="Check")
    compliance_rule = models.ForeignKey(ComplianceRule, null=True, blank=True, on_delete=models.CASCADE,
                                        related_name="+")
    object_type = models.CharField(max_length=40, blank=True, help_text="Observation type, e.g. interface")
    netbox_object_type = models.ForeignKey("contenttypes.ContentType", null=True, blank=True,
                                           on_delete=models.CASCADE, related_name="+")
    netbox_object_id = models.PositiveBigIntegerField(null=True, blank=True)
    netbox_object = GenericForeignKey("netbox_object_type", "netbox_object_id")
    site = models.ForeignKey("dcim.Site", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    tag = models.ForeignKey("extras.Tag", null=True, blank=True, on_delete=models.CASCADE, related_name="+",
                            help_text="Matches deviations whose NetBox object carries this tag")
    field = models.CharField(max_length=100, blank=True)
    key_regex = models.CharField(max_length=300, blank=True, verbose_name="Key regex",
                                 help_text="Regular expression matched against the deviation's object label/key")
    reason = models.TextField()
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+", editable=False)
    expires_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-created",)

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:suppression", args=[self.pk])

    @property
    def is_active(self):
        return self.enabled and (self.expires_at is None or self.expires_at > timezone.now())

    # Days before expiry from which the list and detail page flag a suppression as expiring soon.
    EXPIRING_DAYS = 7

    @property
    def status(self):
        """(label, colour) for a badge: Off, Expired, Expires in 3 days, Active."""
        if not self.enabled:
            return "Off", "gray"
        if self.expires_at is None:
            return "Active", "green"
        left = self.expires_at - timezone.now()
        if left.total_seconds() <= 0:
            return "Expired", "red"
        if left.days < self.EXPIRING_DAYS:
            when = "today" if left.days == 0 else f"in {left.days} day{'s' if left.days != 1 else ''}"
            return f"Expires {when}", "orange"
        return "Active", "green"

    @property
    def summary(self):
        """
        What it silences, in one sentence: "MTU from the Interface fields check at London", "Compliance rule Forward
        lookup on sw-core-1", "All mismatch deviations tagged lab".
        """
        if self.compliance_rule_id:
            subject = f"Compliance rule {self.compliance_rule}"
        elif self.check_definition_id and self.field:
            subject = f"{self.field_label} from the {self.check_definition} check"
        elif self.check_definition_id:
            subject = f"Everything from the {self.check_definition} check"
        elif self.field:
            subject = f"{self.field_label} differences"
        elif self.kind:
            subject = f"All {self.get_kind_display().lower()} deviations"
        else:
            subject = "Deviations"
        # A check or rule implies the kind; a field alone may not.
        if self.kind and self.field and not (self.compliance_rule_id or self.check_definition_id):
            subject += f" ({self.get_kind_display().lower()})"
        parts = [subject]
        if self.object_type:
            parts.append(f"for {_plural(dict(ObservationTypeChoices.CHOICES).get(self.object_type, self.object_type))}")
        if self.netbox_object_type_id:
            parts.append(f"on {self.netbox_object or 'a deleted object'}")
        if self.site_id:
            parts.append(f"at {self.site}")
        if self.tag_id:
            parts.append(f"tagged {self.tag}")
        if self.key_regex:
            parts.append(f"where the name matches {self.key_regex}")
        return " ".join(parts)

    @property
    def criteria(self):
        """The match criteria that are set, as (label, value) pairs, for the detail page."""
        rows = [
            ("Check", self.check_definition), ("Compliance rule", self.compliance_rule),
            ("Field", self.field_label if self.field and not self.field.startswith("rule:") else ""),
            ("Kind", self.get_kind_display() if self.kind else ""),
            ("Observation type", dict(ObservationTypeChoices.CHOICES).get(self.object_type, self.object_type)),
            ("Object", self.netbox_object if self.netbox_object_type_id else None), ("Site", self.site),
            ("Tag", self.tag), ("Name or key matches", self.key_regex),
        ]
        return [(label, value) for label, value in rows if value]

    def matching(self, queryset=None):
        """
        Deviations these criteria cover, whether or not the suppression is active (for previews), from `queryset`
        (default: every deviation). The plain columns are filtered in the database; tag and key regex in Python.
        Returns a list.
        """
        if queryset is None:
            queryset = Deviation.objects.all()
        filters = {"kind": self.kind, "check_definition_id": self.check_definition_id,
                   "compliance_rule_id": self.compliance_rule_id, "object_type": self.object_type,
                   "site_id": self.site_id, "field": self.field}
        queryset = queryset.filter(**{name: value for name, value in filters.items() if value})
        if self.netbox_object_type_id:
            queryset = queryset.filter(netbox_object_type_id=self.netbox_object_type_id,
                                       netbox_object_id=self.netbox_object_id)
        rows = list(queryset)
        if self.tag_id or self.key_regex:
            rows = [d for d in rows if self.criteria_match(d)]
        return rows

    @property
    def field_label(self):
        """The field as the deviations show it: the check's label ('MTU'), or the compliance rule's name."""
        if not self.field:
            return ""
        if self.check_definition_id:
            for spec in self.check_definition.catalogue.get("fields", []):
                if spec.get("field") == self.field and spec.get("label"):
                    return spec["label"]
        if self.field.startswith("rule:") and self.field[5:].isdigit():
            rule = ComplianceRule.objects.filter(pk=int(self.field[5:])).first()
            if rule is not None:
                return rule.name
        # The label the deviations show ('Forward lookup' for dns_forward) when the check doesn't list one.
        sample = Deviation.objects.filter(field=self.field).select_related("check_definition").first()
        if sample is not None:
            return sample.field_label
        return self.field.replace("_", " ").capitalize()

    def clean(self):
        super().clean()
        if self.key_regex:
            try:
                re.compile(self.key_regex)
            except re.error as exc:
                raise ValidationError({"key_regex": f"Invalid regular expression: {exc}"})
        if not any((self.kind, self.check_definition_id, self.compliance_rule_id, self.object_type,
                    self.netbox_object_type_id, self.site_id, self.tag_id, self.field, self.key_regex)):
            raise ValidationError("A suppression needs at least one match criterion.")

    def matches(self, deviation, tag_ids=None):
        return self.is_active and self.criteria_match(deviation, tag_ids)

    def criteria_match(self, deviation, tag_ids=None):
        """Whether the deviation meets every criterion that is set, active or not."""
        if self.kind and deviation.kind != self.kind:
            return False
        if self.check_definition_id and deviation.check_definition_id != self.check_definition_id:
            return False
        if self.compliance_rule_id and deviation.compliance_rule_id != self.compliance_rule_id:
            return False
        if self.object_type and deviation.object_type != self.object_type:
            return False
        if self.netbox_object_type_id and (deviation.netbox_object_type_id != self.netbox_object_type_id
                                           or deviation.netbox_object_id != self.netbox_object_id):
            return False
        if self.site_id and deviation.site_id != self.site_id:
            return False
        if self.field and deviation.field != self.field:
            return False
        if self.tag_id:
            if tag_ids is None:
                obj = deviation.netbox_object
                tag_ids = set(obj.tags.values_list("pk", flat=True)) if obj is not None and hasattr(obj, "tags") \
                    else set()
            if self.tag_id not in tag_ids:
                return False
        if self.key_regex:
            haystack = f"{deviation.name}\n{deviation.key_str}"
            if not re.search(self.key_regex, haystack):
                return False
        return True
