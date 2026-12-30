"""Drift settings: proper fields for every option, no JSON."""
import re

from django import forms
from django.apps import apps
from django.core.exceptions import ValidationError
from django.utils.html import escape

from dcim.models import DeviceRole, Platform
from users.models import Group, User
from utilities.forms.fields import DynamicModelMultipleChoiceField

from ..constants import OBSERVATION_MODELS, configured_setting
from ..models import DataSource, DriftSettings
from .fields import CheckboxList, LinesField, regex

# Object types whose fields can be marked NetBox-owned, in display order.
OWNED_MODELS = [m for m in dict.fromkeys(OBSERVATION_MODELS.values()) if m != "dcim.cable"]
_SKIP_FIELDS = {"id", "created", "last_updated", "custom_field_data", "_path", "_name", "_abs_distance",
                "_abs_depth", "lft", "rght", "tree_id", "level"}

DRIVER_CHOICES = [
    ("napalm:ios", "Cisco IOS / IOS-XE (NAPALM)"),
    ("napalm:nxos_ssh", "Cisco NX-OS (NAPALM)"),
    ("napalm:iosxr", "Cisco IOS-XR (NAPALM)"),
    ("napalm:eos", "Arista EOS (NAPALM)"),
    ("napalm:junos", "Juniper Junos (NAPALM)"),
    ("netmiko:dell_os6", "Dell OS6 / N-series (built-in parser)"),
    ("netmiko:dell_os10", "Dell OS10 / PowerSwitch (built-in parser)"),
]

# Behaviour settings shown on the page: (name, label, help, field factory).
NUMBER_SETTINGS = [
    ("missing_grace_snapshots", "Missing after (snapshots)",
     "How many consecutive complete snapshots must not see a NetBox object before it is reported missing."),
    ("flap_threshold", "Flapping after (reopens)",
     "A deviation that reopens this many times within the window below is marked flapping."),
    ("flap_window_hours", "Flapping window (hours)", "Time window used for the flapping count."),
    ("source_stale_days", "Ignore a source's data after (days)",
     "How long what a data source last reported still outweighs another source's. After this a higher priority no "
     "longer wins, a fallback takes over from its primary, and the source no longer keeps a deviation open. Make it "
     "longer than the gap between runs of your least frequent source."),
    ("bulk_apply_limit", "Bulk apply limit", "Most fixes that can be applied in one run."),
    ("background_apply_threshold", "Background run above",
     "Runs with more fixes than this run as a background job (runs to a new branch always do)."),
    ("immediate_throttle_minutes", "Immediate alert throttle (minutes)",
     "Starting minimum gap between immediate alert emails for new alert rules; existing rules keep their own."),
    ("immediate_item_cap", "Items per immediate alert",
     "Starting most deviations listed in one immediate email for new alert rules; existing rules keep their own."),
    ("new_object_quiet_hours", "Quiet period for new devices and VMs (hours)",
     "No alert emails about a device or VM until this long after Drift first collects it, so its fixes can be "
     "applied before anyone is emailed. A device Drift finds that isn't in NetBox is still reported. 0 sends them "
     "as usual."),
    ("retention_days", "Keep snapshots for (days)",
     "Snapshots and their observations older than this are deleted by the nightly maintenance job."),
    ("deviation_retention_days", "Keep resolved deviations for (days)",
     "Resolved deviations older than this are deleted, with their history, by the nightly maintenance job. Open, "
     "acknowledged, applied, dismissed and suppressed deviations are always kept."),
    ("ssh_log_retention_days", "Keep SSH session logs for (days)",
     "SSH sessions and their command output older than this are deleted by the nightly maintenance job, even "
     "while logging is switched off."),
]


def _model_fields(label):
    model = apps.get_model(label)
    choices = []
    for field in model._meta.get_fields():
        if field.name in _SKIP_FIELDS or field.auto_created or not getattr(field, "editable", False):
            continue
        if not (field.concrete or field.many_to_many):
            continue
        choices.append((field.name, str(getattr(field, "verbose_name", field.name)).capitalize()))
    names = {name for name, _ in choices}
    for name, verbose, present in (("tags", "Tags", hasattr(model, "tags")),
                                   ("contacts", "Contacts", hasattr(model, "contacts")),
                                   ("custom_fields", "Custom fields", hasattr(model, "custom_field_data"))):
        if present and name not in names:
            choices.append((name, verbose))
    return sorted(choices, key=lambda c: c[1].lower())


def _all_object_choices():
    names = {}
    for label in OWNED_MODELS:
        for name, verbose in _model_fields(label):
            names.setdefault(name, verbose)
    return sorted(names.items(), key=lambda c: c[1].lower())


def _with_saved(choices, saved):
    known = {name for name, _ in choices}
    return choices + [(name, name.replace("_", " ").capitalize()) for name in saved or [] if name not in known]


def owned_field_name(label):
    return "owned__" + label.replace(".", "__")


def _model_title(label):
    return str(apps.get_model(label)._meta.verbose_name).capitalize()


def _status_choices():
    from dcim.choices import DeviceStatusChoices
    from virtualization.choices import VirtualMachineStatusChoices

    seen = {}
    for value, label, *_ in (*DeviceStatusChoices.CHOICES, *VirtualMachineStatusChoices.CHOICES):
        seen.setdefault(value, label)
    return list(seen.items())


CABLE_SETTINGS = [
    # setting, label, which NetBox cable types to offer, help
    ("cable_copper_type", "Copper cables", ("cat",),
     "Used for RJ45 and BASE-T modules. 10GBASE-T always gets at least Cat6a."),
    ("cable_multimode_type", "Multimode fibre", ("mmf",), "Used for SR/SX modules."),
    ("cable_singlemode_type", "Single-mode fibre", ("smf",), "Used for LR/LX/ER/ZR/BX modules."),
]


def _cable_choices(prefixes):
    from ..engine.cabling import type_labels

    return [(value, label) for value, label in type_labels().items() if value.startswith(prefixes)]


def _platform_pattern(platform):
    return f"^{re.escape(platform.slug)}$"


def _email_address(text):
    from django.core.validators import validate_email

    validate_email(text)
    return text.lower()


def _recipient_fields(what):
    return (
        DynamicModelMultipleChoiceField(queryset=User.objects.all(), required=False, label="Users",
                                        help_text=f"Sent {what} at the email address on each user's NetBox account."),
        DynamicModelMultipleChoiceField(queryset=Group.objects.all(), required=False, label="User groups",
                                        help_text="All active members of each group."),
        LinesField(label="Other email addresses", item_validator=_email_address, rows=2,
                   help_text="One address per line, e.g. a team mailbox."),
    )


# System alerts: model fields shown on the page, with their labels and help.
SYSTEM_ALERT_FIELDS = (
    "credential_alerts_enabled", "credential_alert_users", "credential_alert_groups", "credential_alert_emails",
    "credential_reminder_days", "credential_overdue_repeat_days", "credential_alert_time",
    "source_alerts_enabled", "source_alert_users", "source_alert_groups", "source_alert_emails",
    "source_alert_ignore", "source_failure_threshold", "source_partial_runs", "source_alert_min_gap_minutes",
    "source_alert_repeat_hours", "source_alert_recovery",
)


class DriftSettingsForm(forms.ModelForm):
    EXTRA_ROWS = 3

    show_owned_as_info = forms.BooleanField(
        required=False, label="Show differences as information",
        help_text="List differences on NetBox-owned fields as informational deviations (no fix offered). Untick to "
                  "ignore them completely.")
    owned_all = forms.MultipleChoiceField(
        required=False, label="All object types",
        help_text="Fields Drift never overwrites from network data, on every object type.")
    missing_excluded_statuses = forms.MultipleChoiceField(
        required=False, widget=CheckboxList, label="Never report missing when status is",
        help_text="Devices and VMs in these statuses are expected to be absent from the network.")
    hostname_regex = forms.CharField(
        required=False, label="Hostname pattern",
        help_text="Regular expression applied to lower-cased hostnames before matching; the part in the group named "
                  "'name' is kept (strips domains, stack suffixes...).",
        widget=forms.TextInput(attrs={"class": "font-monospace"}))
    report_lower_speed = forms.BooleanField(
        required=False, label="Report links slower than NetBox",
        help_text="Report a port that negotiated a lower speed than NetBox documents (e.g. 100 Mbps on a 1 Gbps "
                  "port), with a fix that records the lower speed. Off: only higher speeds are reported, and "
                  "NetBox keeps the intended speed.")
    ignored_vm_name_patterns = LinesField(
        label="Ignore powered-off VMs matching", item_validator=regex,
        help_text="Regular expressions, one per line, matched anywhere in the name and ignoring case (use ^ for the "
                  "start). Undocumented VMs that are powered off and match one aren't reported, e.g. VMs renamed for "
                  "decommissioning. A powered-on VM is always reported. Leave empty to report every VM.")
    ssh_log_enabled = forms.BooleanField(
        required=False, label="Log SSH sessions",
        help_text="Record every SSH connection the device collector makes (collections and Test connection), with "
                  "each command and its response.")
    public_url = forms.URLField(
        required=False, label="NetBox URL for links in emails",
        help_text="e.g. https://netbox.example.com. Empty uses BASE_URL from NetBox's configuration.")

    # System alerts: credential rotation reminders
    credential_alerts_enabled = forms.BooleanField(
        required=False, label="Send rotation reminders",
        help_text="Emails the people below as each credential's <em>Rotation due</em> date approaches.")
    credential_alert_users, credential_alert_groups, credential_alert_emails = _recipient_fields("reminders")
    credential_reminder_days = forms.CharField(
        label="Remind this many days before", initial="30, 14, 7, 1",
        help_text="Comma-separated, e.g. 30, 14, 7, 1: one reminder as each is reached. Credentials due within the "
                  "largest are also listed in deviation digests.")
    credential_overdue_repeat_days = forms.IntegerField(
        min_value=1, max_value=365, label="Once overdue, remind every (days)")
    credential_alert_time = forms.TimeField(
        label="Send at", widget=forms.TimeInput(attrs={"type": "time"}, format="%H:%M"),
        help_text="Reminders go out once a day, at the first check after this time (NetBox's time zone).")
    # System alerts: data source errors
    source_alerts_enabled = forms.BooleanField(
        required=False, label="Send data source error emails",
        help_text="Failed collections, devices that keep failing, sources that stop running or go quiet, and data "
                  "the ingestion API rejects.")
    source_alert_users, source_alert_groups, source_alert_emails = _recipient_fields("error emails")
    source_alert_ignore = DynamicModelMultipleChoiceField(
        queryset=DataSource.objects.all(), required=False, label="Never alert for",
        help_text="Data sources whose problems are only shown in NetBox, never emailed.")
    source_failure_threshold = forms.IntegerField(
        min_value=1, max_value=100, label="Failed runs before alerting",
        help_text="A source alerts once this many runs in a row have failed completely (e.g. login refused, API "
                  "unreachable).")
    source_partial_runs = forms.IntegerField(
        min_value=1, max_value=50, label="Device fails in this many runs",
        help_text="When most devices collect but some don't, a device is only reported once it has failed in this "
                  "many runs in a row. One-off timeouts never send an email.")
    source_alert_min_gap_minutes = forms.IntegerField(
        min_value=5, max_value=7 * 24 * 60, label="At most one email every (minutes)",
        help_text="New problems found sooner wait, and go together in the next email.")
    source_alert_repeat_hours = forms.IntegerField(
        min_value=1, max_value=30 * 24, label="While still failing, remind every (hours)",
        help_text="A reminder listing every problem that hasn't cleared, so a missed email isn't the last word.")
    source_alert_recovery = forms.BooleanField(
        required=False, label="Email when everything has recovered")

    class Meta:
        model = DriftSettings
        fields = ("show_owned_as_info", "missing_grace_snapshots", "flap_threshold", "flap_window_hours",
                  "bulk_apply_limit", "background_apply_threshold", "immediate_throttle_minutes", "immediate_item_cap",
                  "new_object_quiet_hours", "source_stale_days", "retention_days", "deviation_retention_days", "ssh_log_enabled",
                  "ssh_log_retention_days",
                  *SYSTEM_ALERT_FIELDS)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        instance = self.instance

        # NetBox-owned fields.
        owned = instance.netbox_owned_fields or {}
        self.fields["owned_all"].choices = _with_saved(_all_object_choices(), owned.get("*", []))
        self.fields["owned_all"].initial = owned.get("*", [])
        self.owned_model_fields = []
        for label in OWNED_MODELS:
            name = owned_field_name(label)
            self.fields[name] = forms.MultipleChoiceField(required=False, label=_model_title(label),
                                                          choices=_with_saved(_model_fields(label),
                                                                              owned.get(label, [])),
                                                          initial=owned.get(label, []))
            self.owned_model_fields.append(name)

        # Behaviour settings: show the value in effect; saving the configured default stores "use default".
        for name, label, help_text in NUMBER_SETTINGS:
            default = configured_setting(name)
            field = self.fields[name]
            field.label, field.required = label, False
            field.help_text = f"{help_text} Default: {default}."
            field.widget.attrs.update({"min": 1, "placeholder": str(default)})
            if self.initial.get(name) is None:
                self.initial[name] = default
        self.fields["new_object_quiet_hours"].widget.attrs["min"] = 0  # 0: don't hold
        self.fields["missing_excluded_statuses"].choices = _status_choices()
        self.fields["missing_excluded_statuses"].initial = instance.missing_excluded_statuses \
            if instance.missing_excluded_statuses is not None else configured_setting("missing_excluded_statuses")
        default_regex = configured_setting("hostname_regex")
        self.fields["hostname_regex"].initial = instance.hostname_regex or default_regex
        # Help text is rendered as HTML: "(?P<name>...)" would be read as a tag.
        self.fields["hostname_regex"].help_text += f" Default: {escape(default_regex)}"
        self.fields["public_url"].initial = instance.public_url or configured_setting("public_url") or ""
        for name, label, prefixes, help_text in CABLE_SETTINGS:
            default = configured_setting(name)
            choices = _cable_choices(prefixes)
            self.fields[name] = forms.ChoiceField(
                choices=choices, required=False, label=label,
                help_text=f"{help_text} Default: {dict(choices).get(default, default)}.",
                initial=getattr(instance, name) or default)
        default_lower = bool(configured_setting("report_lower_speed"))
        self.fields["report_lower_speed"].help_text += f" Default: {'on' if default_lower else 'off'}."
        self.initial["report_lower_speed"] = instance.report_lower_speed \
            if instance.report_lower_speed is not None else default_lower
        default_prefixes = list(configured_setting("ignored_vm_name_patterns") or [])
        self.fields["ignored_vm_name_patterns"].help_text += \
            f" Default: {escape(', '.join(default_prefixes)) or 'none'}."
        self.initial["ignored_vm_name_patterns"] = instance.ignored_vm_name_patterns \
            if instance.ignored_vm_name_patterns is not None else default_prefixes
        default_logging = bool(configured_setting("ssh_log_enabled"))
        self.fields["ssh_log_enabled"].help_text += f" Default: {'on' if default_logging else 'off'}."
        self.initial["ssh_log_enabled"] = instance.ssh_log_enabled if instance.ssh_log_enabled is not None             else default_logging

        days = instance.credential_reminder_days
        self.initial["credential_reminder_days"] = ", ".join(str(d) for d in days) if days else ""

        # Role guesses for new devices: one row per rule, plus empty rows to add more.
        roles = list(instance.role_patterns or [])
        self.role_rows = []
        for index in range(len(roles) + self.EXTRA_ROWS):
            current = roles[index] if index < len(roles) else {}
            self.fields[f"role_regex_{index}"] = forms.CharField(
                required=False, initial=current.get("regex", ""), label="Hostname contains (pattern)",
                widget=forms.TextInput(attrs={"class": "font-monospace", "placeholder": "e.g. -sw- or ^core-"}))
            self.fields[f"role_{index}"] = forms.ModelChoiceField(
                queryset=DeviceRole.objects.order_by("name"), to_field_name="slug", required=False,
                initial=current.get("role"), label="Role", empty_label="—")
            self.role_rows.append((f"role_regex_{index}", f"role_{index}"))

        # Platform -> collector driver, in order (first match wins).
        stored = instance.driver_map
        rows = list(stored) if stored is not None else [
            {"pattern": p, "driver": d} for p, d in (configured_setting("driver_map") or {}).items()]
        platforms = {_platform_pattern(p): p for p in Platform.objects.all()}
        drivers = list(DRIVER_CHOICES) + [(r["driver"], r["driver"]) for r in rows
                                         if r.get("driver") not in dict(DRIVER_CHOICES)]
        self.driver_rows = []
        for index in range(len(rows) + self.EXTRA_ROWS):
            row = rows[index] if index < len(rows) else {}
            platform = platforms.get(row.get("pattern"))
            self.fields[f"driver_platform_{index}"] = forms.ModelChoiceField(
                queryset=Platform.objects.order_by("name"), required=False, label="NetBox platform",
                initial=platform.pk if platform else None, empty_label="— or use a pattern —")
            self.fields[f"driver_pattern_{index}"] = forms.CharField(
                required=False, label="Platform name/slug pattern",
                initial="" if platform else row.get("pattern", ""),
                widget=forms.TextInput(attrs={"class": "font-monospace", "placeholder": "e.g. ^dell[-_]?os[-_]?10"}))
            self.fields[f"driver_{index}"] = forms.ChoiceField(
                required=False, label="Collect with", choices=[("", "—")] + drivers, initial=row.get("driver", ""))
            self.driver_rows.append((f"driver_platform_{index}", f"driver_pattern_{index}", f"driver_{index}"))

        # Sources of truth: per data area, which data source raises deviations (primary, then fallback).
        from ..domains import AREAS, source_types_for
        from ..models import DataSource, SourceOfTruth

        rules = {r.area: r for r in SourceOfTruth.objects.all()}
        self.truth_rows = []
        for area, label, help_text in AREAS:
            sources = DataSource.objects.filter(type__in=source_types_for(area)).order_by("name")
            rule = rules.get(area)
            self.fields[f"truth_primary_{area}"] = forms.ModelChoiceField(
                queryset=sources, required=False, label=f"{label}: primary", empty_label="Any source",
                initial=rule.primary_id if rule else None)
            self.fields[f"truth_fallback_{area}"] = forms.ModelChoiceField(
                queryset=sources, required=False, label=f"{label}: fallback", empty_label="No fallback",
                initial=rule.fallback_id if rule else None)
            self.truth_rows.append((label, help_text, f"truth_primary_{area}", f"truth_fallback_{area}"))

        # These are laid out in tables, where the column heading isn't tied to the input.
        for name in (n for row in (*self.role_rows, *self.driver_rows, *self.truth_rows) for n in row
                     if n in self.fields):
            self.fields[name].widget.attrs["aria-label"] = self.fields[name].label

        for field in self.fields.values():
            widget = field.widget
            if isinstance(widget, forms.CheckboxSelectMultiple):
                continue
            if isinstance(widget, forms.CheckboxInput):
                widget.attrs.setdefault("class", "form-check-input")
            elif isinstance(widget, forms.Select):
                widget.attrs.setdefault("class", "form-select")
            else:
                widget.attrs["class"] = (widget.attrs.get("class", "") + " form-control").strip()

    # Validation ------------------------------------------------------------------------------------------------
    def clean_hostname_regex(self):
        value = (self.cleaned_data.get("hostname_regex") or "").strip()
        if value:
            try:
                regex(value)
            except ValueError as exc:
                raise ValidationError(str(exc))
        return value

    def clean_credential_reminder_days(self):
        value = self.cleaned_data.get("credential_reminder_days") or ""
        days = set()
        for part in re.split(r"[,\s]+", value.strip()):
            if not part:
                continue
            if not part.isdigit() or not 0 < int(part) <= 365:
                raise ValidationError(f"{part!r} isn't a number of days between 1 and 365.")
            days.add(int(part))
        if not days:
            raise ValidationError("Enter at least one number of days.")
        return sorted(days, reverse=True)

    def clean(self):
        super().clean()
        data = self.cleaned_data
        roles = []
        for regex_name, role_name in self.role_rows:
            pattern, role = (data.get(regex_name) or "").strip(), data.get(role_name)
            if not pattern and not role:
                continue
            if not pattern or not role:
                self.add_error(regex_name if not pattern else role_name, "Enter both a pattern and a role.")
                continue
            try:
                regex(pattern)
            except ValueError as exc:
                self.add_error(regex_name, str(exc))
                continue
            roles.append({"regex": pattern, "role": role.slug})
        data["role_patterns"] = roles

        drivers = []
        for platform_name, pattern_name, driver_name in self.driver_rows:
            platform, pattern, driver = data.get(platform_name), (data.get(pattern_name) or "").strip(), \
                data.get(driver_name)
            if not platform and not pattern and not driver:
                continue
            if platform and pattern:
                self.add_error(pattern_name, "Choose a NetBox platform or enter a pattern, not both.")
                continue
            if not (platform or pattern) or not driver:
                self.add_error(driver_name if (platform or pattern) else platform_name,
                               "Choose a platform (or pattern) and how to collect it.")
                continue
            if pattern:
                try:
                    regex(pattern)
                except ValueError as exc:
                    self.add_error(pattern_name, str(exc))
                    continue
            drivers.append({"pattern": _platform_pattern(platform) if platform else pattern, "driver": driver})
        data["driver_map"] = drivers

        for _, _, primary_name, fallback_name in self.truth_rows:
            primary, fallback = data.get(primary_name), data.get(fallback_name)
            if fallback and not primary:
                self.add_error(fallback_name, "Choose a primary source first.")
            elif fallback and fallback == primary:
                self.add_error(fallback_name, "The fallback must be a different source.")
        return data

    # Saving ----------------------------------------------------------------------------------------------------
    def save(self, commit=True):
        instance = super().save(commit=False)
        data = self.cleaned_data

        owned = {k: v for k, v in (instance.netbox_owned_fields or {}).items()
                 if k != "*" and k not in OWNED_MODELS}  # keep entries for object types not shown here
        if data.get("owned_all"):
            owned["*"] = list(data["owned_all"])
        for label in OWNED_MODELS:
            values = data.get(owned_field_name(label))
            if values:
                owned[label] = list(values)
        instance.netbox_owned_fields = owned
        instance.role_patterns = data.get("role_patterns", [])

        def keep(name, value, default):
            """Store only a value that differs from the configured default; equal means 'use the default'."""
            setattr(instance, name, None if value in (None, "") or value == default else value)

        for name, _, _ in NUMBER_SETTINGS:
            keep(name, data.get(name), configured_setting(name))
        statuses = sorted(data.get("missing_excluded_statuses") or [])
        default_statuses = sorted(configured_setting("missing_excluded_statuses") or [])
        instance.missing_excluded_statuses = None if statuses == default_statuses else statuses  # [] is a choice
        keep("hostname_regex", (data.get("hostname_regex") or "").strip(), configured_setting("hostname_regex"))
        keep("public_url", (data.get("public_url") or "").strip(), configured_setting("public_url") or "")
        for name, _, _, _ in CABLE_SETTINGS:
            keep(name, data.get(name), configured_setting(name))
        lower = bool(data.get("report_lower_speed"))
        instance.report_lower_speed = None if lower == bool(configured_setting("report_lower_speed")) else lower
        prefixes = list(data.get("ignored_vm_name_patterns") or [])
        instance.ignored_vm_name_patterns = None \
            if prefixes == list(configured_setting("ignored_vm_name_patterns") or []) else prefixes  # [] is a choice
        enabled = bool(data.get("ssh_log_enabled"))
        instance.ssh_log_enabled = None if enabled == bool(configured_setting("ssh_log_enabled")) else enabled
        configured_map = [{"pattern": p, "driver": d} for p, d in (configured_setting("driver_map") or {}).items()]
        instance.driver_map = None if data.get("driver_map") == configured_map else data.get("driver_map")
        if commit:
            instance.save()
            self._save_m2m()  # system alert recipients and ignored sources
            self.save_sources_of_truth()
        return instance

    def save_sources_of_truth(self):
        from ..domains import AREAS
        from ..models import SourceOfTruth

        data = self.cleaned_data
        for area, _, _ in AREAS:
            primary, fallback = data.get(f"truth_primary_{area}"), data.get(f"truth_fallback_{area}")
            if primary:
                SourceOfTruth.objects.update_or_create(area=area, defaults={"primary": primary, "fallback": fallback})
            else:
                SourceOfTruth.objects.filter(area=area).delete()

    # Display helpers -------------------------------------------------------------------------------------------
    def platform_preview(self):
        """[(platform, driver label or None)] for every NetBox platform, using the saved mapping."""
        from ..collectors.devices import driver_for

        labels = dict(DRIVER_CHOICES)
        result = []
        for platform in Platform.objects.order_by("name"):
            fake = type("D", (), {"platform": platform})()
            driver = driver_for(fake)
            result.append((platform, labels.get(driver, driver) if driver else None))
        return result
