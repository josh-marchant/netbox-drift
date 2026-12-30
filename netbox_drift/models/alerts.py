import datetime
import zoneinfo

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator, validate_email
from django.db import models
from django.urls import reverse
from django.utils.timezone import now

from netbox.models import NetBoxModel

from ..choices import (
    AlertModeChoices, AlertTriggerChoices, DeviationKindChoices, DigestScheduleChoices, EmailModeChoices,
    EmailSecurityChoices, NotificationModeChoices, NotificationStatusChoices, RecipientTypeChoices, SeverityChoices,
    SystemAlertCategoryChoices, WeekdayChoices,
)

__all__ = ("AlertRecipient", "AlertRule", "EmailSettings", "NotificationLog", "SystemAlertIssue")


def default_timezone():
    return getattr(settings, "TIME_ZONE", "UTC") or "UTC"


def default_throttle_minutes():
    """New rules start from the Drift settings value; each rule keeps its own number after that."""
    from ..constants import plugin_setting

    return int(plugin_setting("immediate_throttle_minutes") or 5)


def default_item_cap():
    from ..constants import plugin_setting

    return int(plugin_setting("immediate_item_cap") or 50)


def default_triggers():
    return [AlertTriggerChoices.NEW, AlertTriggerChoices.REOPENED, AlertTriggerChoices.SEVERITY_RAISED]


def _validate_timezone(value):
    try:
        zoneinfo.ZoneInfo(value)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        raise ValidationError(f"{value!r} is not a known time zone.")


# Changing any of these means the next digest time has to be worked out again.
SCHEDULE_FIELDS = ("enabled", "mode", "schedule", "schedule_time", "schedule_weekday", "schedule_cron", "timezone")


class AlertRule(NetBoxModel):
    """Who is told about which deviations, and when."""

    name = models.CharField(max_length=100, unique=True)
    description = models.CharField(max_length=200, blank=True)
    enabled = models.BooleanField(default=True)
    # Filters; empty means "all".
    min_severity = models.CharField(max_length=10, choices=SeverityChoices, default=SeverityChoices.INFO,
                                    verbose_name="Minimum severity")
    kinds = models.JSONField(default=list, blank=True)
    checks = models.ManyToManyField("netbox_drift.CheckDefinition", blank=True, related_name="+")
    data_sources = models.ManyToManyField("netbox_drift.DataSource", blank=True, related_name="+")
    sites = models.ManyToManyField("dcim.Site", blank=True, related_name="+")
    regions = models.ManyToManyField("dcim.Region", blank=True, related_name="+")
    tenants = models.ManyToManyField("tenancy.Tenant", blank=True, related_name="+")
    roles = models.ManyToManyField("dcim.DeviceRole", blank=True, related_name="+", verbose_name="Device roles")
    match_tags = models.ManyToManyField("extras.Tag", blank=True, related_name="+", verbose_name="Object tags")
    # Triggers
    triggers = models.JSONField(default=default_triggers, blank=True)
    escalation_hours = models.PositiveIntegerField(default=24, validators=[MinValueValidator(1)])
    # Delivery
    mode = models.CharField(max_length=10, choices=AlertModeChoices, default=AlertModeChoices.DIGEST)
    throttle_minutes = models.PositiveSmallIntegerField(default=default_throttle_minutes,
                                                        validators=[MinValueValidator(1), MaxValueValidator(1440)])
    item_cap = models.PositiveSmallIntegerField(default=default_item_cap, validators=[MinValueValidator(1)])
    quiet_hours_start = models.TimeField(null=True, blank=True)
    quiet_hours_end = models.TimeField(null=True, blank=True)
    schedule = models.CharField(max_length=10, choices=DigestScheduleChoices, default=DigestScheduleChoices.WEEKDAYS)
    schedule_time = models.TimeField(default=datetime.time(8, 0))
    schedule_weekday = models.PositiveSmallIntegerField(choices=WeekdayChoices, default=0)
    schedule_cron = models.CharField(max_length=100, blank=True)
    timezone = models.CharField(max_length=64, default=default_timezone, validators=[_validate_timezone])
    skip_if_empty = models.BooleanField(default=True, help_text="Skip a digest when there is nothing new")
    subject_template = models.CharField(max_length=300, blank=True)
    html_template = models.TextField(blank=True, help_text="Jinja2 override for the HTML body")
    text_template = models.TextField(blank=True, help_text="Jinja2 override for the plain-text body")
    # State
    last_digest_at = models.DateTimeField(null=True, blank=True, editable=False)
    next_digest_at = models.DateTimeField(null=True, blank=True, editable=False)
    last_immediate_at = models.DateTimeField(null=True, blank=True, editable=False)
    last_counts = models.JSONField(default=dict, blank=True, editable=False)

    class Meta:
        ordering = ("name",)
        permissions = (("test_alertrule", "Can send a test alert"),)

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:alertrule", args=[self.pk])

    def get_mode_color(self):
        return AlertModeChoices.colors.get(self.mode)

    def save(self, *args, **kwargs):
        """However the rule is changed (form, API, bulk edit), its dispatch state follows."""
        only = kwargs.get("update_fields")
        saving = [f for f in SCHEDULE_FIELDS if only is None or f in only]
        stored = AlertRule.objects.filter(pk=self.pk).values(*SCHEDULE_FIELDS).first() if self.pk and saving else None
        if stored is not None:
            after = {**stored, **{f: getattr(self, f) for f in saving}}
            state = []
            if after != stored:
                self.next_digest_at = None  # worked out by the scheduler
                state.append("next_digest_at")

            def immediate(values):
                return values["enabled"] and values["mode"] == AlertModeChoices.IMMEDIATE

            if immediate(after) and not immediate(stored):
                self.last_immediate_at = now()  # from now on, not everything since it last ran
                state.append("last_immediate_at")
            if only is not None and state:
                kwargs["update_fields"] = {*only, *state}
        super().save(*args, **kwargs)

    @property
    def tz(self):
        return zoneinfo.ZoneInfo(self.timezone or "UTC")

    def clean(self):
        super().clean()
        bad = [k for k in self.kinds or [] if k not in DeviationKindChoices.values()]
        if bad:
            raise ValidationError({"kinds": f"Unknown kinds: {', '.join(bad)}"})
        bad = [t for t in self.triggers or [] if t not in AlertTriggerChoices.values()]
        if bad:
            raise ValidationError({"triggers": f"Unknown triggers: {', '.join(bad)}"})
        if self.mode == AlertModeChoices.DIGEST and self.schedule == DigestScheduleChoices.CRON:
            from croniter import croniter

            if not croniter.is_valid(self.schedule_cron or ""):
                raise ValidationError({"schedule_cron": "Enter a valid cron expression."})
        # Quiet hours only apply to immediate rules (the form hides them for digests).
        if self.mode == AlertModeChoices.IMMEDIATE and bool(self.quiet_hours_start) != bool(self.quiet_hours_end):
            raise ValidationError({"quiet_hours_end" if self.quiet_hours_start else "quiet_hours_start":
                                   "Set both ends of the quiet hours window, or neither."})
        self._check_templates()

    def _check_templates(self):
        """Try new templates, and stored ones when the mode changes: each mode's emails have their own values."""
        from ..alerts.rendering import TEMPLATE_FIELDS, check_template

        if self.mode not in AlertModeChoices.values() or not any(getattr(self, f) for f in TEMPLATE_FIELDS):
            return
        stored = AlertRule.objects.filter(pk=self.pk).values("mode", *TEMPLATE_FIELDS).first() if self.pk else None
        for field in TEMPLATE_FIELDS:
            value = getattr(self, field)
            changed = stored is None or stored[field] != value
            if not value or not (changed or stored["mode"] != self.mode):
                continue
            try:
                check_template(self, field)
            except Exception as exc:
                if changed:
                    raise ValidationError({field: f"Template error: {exc}"})
                # Not tied to the field: the edit form doesn't have it.
                raise ValidationError(f"This rule's {field} (set through the API) doesn't work in "
                                      f"{self.get_mode_display()} mode: {exc}")

    def get_kinds_display(self):
        labels = {c[0]: c[1] for c in DeviationKindChoices.CHOICES}
        return [labels.get(k, k) for k in self.kinds or []]

    def get_triggers_display(self):
        labels = {c[0]: c[1] for c in AlertTriggerChoices.CHOICES}
        return [labels.get(t, t) for t in self.triggers or []]

    def in_quiet_hours(self, when):
        if not (self.quiet_hours_start and self.quiet_hours_end):
            return False
        local = when.astimezone(self.tz).time()
        start, end = self.quiet_hours_start, self.quiet_hours_end
        return start <= local < end if start <= end else (local >= start or local < end)

    def quiet_hours_end_after(self, when):
        local = when.astimezone(self.tz)
        end = local.replace(hour=self.quiet_hours_end.hour, minute=self.quiet_hours_end.minute, second=0,
                            microsecond=0)
        if end <= local:
            end += datetime.timedelta(days=1)
        return end


class AlertRecipient(NetBoxModel):
    rule = models.ForeignKey(AlertRule, on_delete=models.CASCADE, related_name="recipients")
    type = models.CharField(max_length=20, choices=RecipientTypeChoices)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.CASCADE,
                             related_name="+")
    group = models.ForeignKey("users.Group", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    contact = models.ForeignKey("tenancy.Contact", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    contact_role = models.ForeignKey("tenancy.ContactRole", null=True, blank=True, on_delete=models.CASCADE,
                                     related_name="+")
    email = models.CharField(max_length=254, blank=True)

    class Meta:
        ordering = ("rule", "type", "pk")

    def __str__(self):
        target = {
            RecipientTypeChoices.USER: self.user,
            RecipientTypeChoices.GROUP: self.group,
            RecipientTypeChoices.CONTACT: self.contact,
            RecipientTypeChoices.CONTACT_ROLE: self.contact_role,
            RecipientTypeChoices.EMAIL: self.email,
        }.get(self.type)
        return f"{self.get_type_display()}: {target}"

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:alertrecipient", args=[self.pk])

    def clean(self):
        super().clean()
        required = {
            RecipientTypeChoices.USER: "user",
            RecipientTypeChoices.GROUP: "group",
            RecipientTypeChoices.CONTACT: "contact",
            RecipientTypeChoices.CONTACT_ROLE: "contact_role",
            RecipientTypeChoices.EMAIL: "email",
        }.get(self.type)
        if required is None:
            return  # no type, or an unknown one: the type field has the error
        if not getattr(self, required if required == "email" else f"{required}_id"):
            raise ValidationError({required: "Required for this recipient type."})
        if self.type == RecipientTypeChoices.EMAIL:
            validate_email(self.email)
        from ..alerts.recipients import valid_email

        # Groups and contact roles can gain members later; the rule page warns about those instead.
        if self.type == RecipientTypeChoices.USER and not valid_email(self.user.email):
            raise ValidationError({"user": f"NetBox user {self.user} has no email address."})
        if self.type == RecipientTypeChoices.CONTACT and not valid_email(self.contact.email):
            raise ValidationError({"contact": f"Contact {self.contact} has no email address."})


class NotificationLog(NetBoxModel):
    rule = models.ForeignKey(AlertRule, null=True, blank=True, on_delete=models.SET_NULL, related_name="log")
    recipient = models.CharField(max_length=254)
    mode = models.CharField(max_length=20, choices=NotificationModeChoices)
    deviations = models.ManyToManyField("netbox_drift.Deviation", blank=True, related_name="notifications")
    issues = models.ManyToManyField("netbox_drift.SystemAlertIssue", blank=True, related_name="notifications")
    subject = models.CharField(max_length=300, blank=True)
    text_body = models.TextField(blank=True)
    html_body = models.TextField(blank=True)
    sent_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=10, choices=NotificationStatusChoices)
    attempts = models.PositiveSmallIntegerField(default=0)
    next_attempt = models.DateTimeField(null=True, blank=True)
    error = models.CharField(max_length=500, blank=True)

    class Meta:
        ordering = ("-created",)

    def __str__(self):
        return f"{self.recipient} ({self.get_status_display()})"

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:notificationlog", args=[self.pk])

    def get_status_color(self):
        return NotificationStatusChoices.colors.get(self.status)


class SystemAlertIssue(NetBoxModel):
    """
    One thing a system alert is about: a credential nearing its rotation date, or a data source problem. Open while
    `resolved_at` is empty. It records when it was last emailed, so the same problem isn't sent again and again
    (alerts/system.py).
    """

    category = models.CharField(max_length=30, choices=SystemAlertCategoryChoices)
    credential = models.ForeignKey("netbox_drift.Credential", null=True, blank=True, on_delete=models.CASCADE,
                                   related_name="alert_issues")
    data_source = models.ForeignKey("netbox_drift.DataSource", null=True, blank=True, on_delete=models.CASCADE,
                                    related_name="alert_issues")
    target = models.CharField(max_length=200, blank=True, help_text="The device that keeps failing, for partial "
                                                                    "failures.")
    detail = models.TextField(blank=True)
    data = models.JSONField(default=dict, blank=True)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    last_notified = models.DateTimeField(null=True, blank=True)
    notify_count = models.PositiveIntegerField(default=0)
    resolved_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-first_seen",)
        verbose_name = "system alert issue"
        indexes = [models.Index(fields=("category", "resolved_at"))]

    def __str__(self):
        subject = self.credential or self.data_source or "?"
        return f"{self.get_category_display()}: {subject}{f' ({self.target})' if self.target else ''}"

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:systemalertissue", args=[self.pk])

    def get_category_color(self):
        return SystemAlertCategoryChoices.colors.get(self.category)

    @property
    def is_open(self):
        return self.resolved_at is None


class EmailSettings(NetBoxModel):
    """Plugin-wide mail delivery settings (single record)."""

    mode = models.CharField(max_length=10, choices=EmailModeChoices, default=EmailModeChoices.NETBOX)
    host = models.CharField(max_length=255, blank=True)
    port = models.PositiveIntegerField(default=587, validators=[MinValueValidator(1), MaxValueValidator(65535)])
    security = models.CharField(max_length=10, choices=EmailSecurityChoices, default=EmailSecurityChoices.STARTTLS)
    username = models.CharField(max_length=255, blank=True)
    password_credential = models.ForeignKey("netbox_drift.Credential", null=True, blank=True,
                                            on_delete=models.PROTECT, related_name="+",
                                            verbose_name="Password credential")
    from_address = models.CharField(max_length=254, blank=True)
    from_name = models.CharField(max_length=100, blank=True, default="NetBox Drift")
    timeout = models.PositiveSmallIntegerField(default=30, validators=[MinValueValidator(1),
                                                                       MaxValueValidator(300)])

    class Meta:
        verbose_name_plural = "email settings"
        permissions = (("test_emailsettings", "Can send a test email"),)

    def __str__(self):
        return "Email settings"

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:emailsettings")

    @classmethod
    def load(cls):
        obj = cls.objects.order_by("pk").first()
        return obj or cls.objects.create()

    def clean(self):
        super().clean()
        if self.mode == EmailModeChoices.CUSTOM and not self.host:
            raise ValidationError({"host": "Enter the SMTP server."})
        if self.from_address:
            validate_email(self.from_address)
        if self.password_credential and not {"password", "api_key"} & set(self.password_credential.secret_field_names):
            raise ValidationError({"password_credential": "Choose a credential with a password."})
        if self.pk is None and EmailSettings.objects.exists():
            raise ValidationError("Email settings already exist; edit the existing record.")
