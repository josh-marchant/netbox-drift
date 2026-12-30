import django_tables2 as tables
from django.db.models import CharField, Count, Func, OuterRef, Subquery, Value
from django.db.models.functions import Coalesce
from django.urls import reverse
from django.template.loader import render_to_string
from django.utils import timezone
from django.utils.html import format_html, format_html_join
from django.utils.safestring import mark_safe
from django.utils.text import Truncator
from django.utils.timesince import timesince, timeuntil

from netbox.tables import NetBoxTable as BaseNetBoxTable
from netbox.tables import columns
from utilities.query import count_related

from .models import (
    AlertRecipient, AlertRule, CheckDefinition, ComplianceRule, Credential, CredentialAssignment, DataSource,
    Deviation, DeviationEvent, DnsDomainRule, NotificationLog, ObjectIdentity, Observation,
    RelationRule, RemediationRun,
    SiteMapping, Snapshot, SSHSession, Suppression, SystemAlertIssue, VNetMapping,
)

NOTE_PREVIEW = 300  # characters of a deviation's note shown on hover in the list


class NetBoxTable(BaseNetBoxTable):
    """
    NetBox makes the heading of the row menu column a sort link, though no model has an `actions` field to sort by. It
    saves the sort for the user before trying it, so following the link once breaks that list for them until cleared.
    """

    class Meta(BaseNetBoxTable.Meta):
        pass

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if "actions" in self.columns:
            self.columns["actions"].column.orderable = False


class DataSourceTable(NetBoxTable):
    name = tables.Column(linkify=True)
    type = columns.ChoiceFieldColumn()
    enabled = columns.BooleanColumn()
    authoritative = columns.BooleanColumn()
    credential = tables.Column(linkify=True)
    last_snapshot = tables.Column(empty_values=(), orderable=False, verbose_name="Last snapshot")
    tags = columns.TagColumn(url_name="plugins:netbox_drift:datasource_list")

    class Meta(NetBoxTable.Meta):
        model = DataSource
        fields = ("pk", "id", "name", "type", "enabled", "priority", "authoritative", "schedule_type",
                  "schedule_interval", "credential", "last_run", "last_success", "consecutive_failures",
                  "last_snapshot", "description", "tags", "created", "last_updated")
        default_columns = ("name", "type", "enabled", "priority", "authoritative", "schedule_type", "last_success",
                           "consecutive_failures", "last_snapshot")

    @staticmethod
    def annotations():
        latest = Snapshot.objects.filter(data_source=OuterRef("pk"), purpose="full").order_by("-started")
        return {"latest_snapshot_id": Subquery(latest.values("pk")[:1]),
                "latest_snapshot_status": Subquery(latest.values("status")[:1])}

    def render_last_snapshot(self, record):
        if hasattr(record, "latest_snapshot_id"):  # the list's annotations; looked up on its own where missing
            snapshot = Snapshot(pk=record.latest_snapshot_id, status=record.latest_snapshot_status) \
                if record.latest_snapshot_id else None
        else:
            snapshot = record.snapshots.filter(purpose="full").order_by("-started").first()
        if snapshot is None:
            return "—"
        return format_html('<a href="{}">#{}</a> <span class="badge text-bg-{}">{}</span>',
                           snapshot.get_absolute_url(), snapshot.pk, snapshot.get_status_color(),
                           snapshot.get_status_display())


class SiteMappingTable(NetBoxTable):
    external_name = tables.Column(linkify=True)
    data_source = tables.Column(linkify=True)
    site = tables.Column(linkify=True)
    tags = columns.TagColumn(url_name="plugins:netbox_drift:sitemapping_list")

    class Meta(NetBoxTable.Meta):
        model = SiteMapping
        fields = ("pk", "id", "data_source", "external_id", "external_name", "site", "tags")
        default_columns = ("external_name", "external_id", "data_source", "site")


class VNetMappingTable(NetBoxTable):
    subscription = tables.Column(order_by=("external_name",))
    external_name = tables.Column(linkify=True, empty_values=(), verbose_name="Virtual network")
    data_source = tables.Column(linkify=True)
    address_spaces = tables.Column(orderable=False, verbose_name="Address spaces")
    overlaps = tables.Column(empty_values=(), orderable=False, verbose_name="Overlaps, in the same VRF")
    vrf = tables.Column(linkify=True, default="Global")
    tags = columns.TagColumn(url_name="plugins:netbox_drift:vnetmapping_list")

    class Meta(NetBoxTable.Meta):
        model = VNetMapping
        fields = ("pk", "id", "data_source", "subscription", "external_name", "external_id", "address_spaces",
                  "overlaps", "vrf", "tags", "created", "last_updated")
        default_columns = ("subscription", "external_name", "address_spaces", "overlaps", "vrf", "data_source")

    def render_external_name(self, record):
        return record.network_name

    def order_external_name(self, queryset, is_descending):
        name = Func("external_name", Value("^.*/"), Value(""), function="regexp_replace", output_field=CharField())
        queryset = queryset.annotate(network_only=name)
        return queryset.order_by("-network_only" if is_descending else "network_only", "external_name"), True

    def value_address_spaces(self, value):
        return ", ".join(value or [])

    render_address_spaces = value_address_spaces

    def render_overlaps(self, record):
        found = self.__dict__.setdefault("_overlaps", {})
        if record.data_source_id not in found:
            found[record.data_source_id] = VNetMapping.overlaps(record.data_source_id)
        names = found[record.data_source_id].get(record.pk) or []
        return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "") or "—"


class DnsDomainRuleTable(NetBoxTable):
    domain = tables.Column(linkify=True, verbose_name="Domain")
    data_source = tables.Column(linkify=True)
    prefixes = columns.ManyToManyColumn(linkify_item=True, verbose_name="Prefixes")
    ip_ranges = columns.ManyToManyColumn(linkify_item=True, verbose_name="IP ranges")
    sites = columns.ManyToManyColumn(linkify_item=True, verbose_name="Sites")
    tags = columns.TagColumn(url_name="plugins:netbox_drift:dnsdomainrule_list")

    class Meta(NetBoxTable.Meta):
        model = DnsDomainRule
        fields = ("pk", "id", "data_source", "weight", "domain", "prefixes", "ip_ranges", "sites", "description",
                  "tags", "created", "last_updated")
        default_columns = ("weight", "domain", "prefixes", "ip_ranges", "sites", "description", "data_source")


class RelationRuleTable(NetBoxTable):
    pattern = tables.Column(linkify=True, verbose_name="Pattern")
    data_source = tables.Column(linkify=True)
    match_on = columns.ChoiceFieldColumn(verbose_name="Matched against")
    field = columns.ChoiceFieldColumn(verbose_name="Sets")
    target = tables.Column(empty_values=(), orderable=False, verbose_name="To")
    tags = columns.TagColumn(url_name="plugins:netbox_drift:relationrule_list")

    class Meta(NetBoxTable.Meta):
        model = RelationRule
        fields = ("pk", "id", "data_source", "weight", "match_on", "pattern", "field", "target", "description",
                  "tags", "created", "last_updated")
        default_columns = ("weight", "match_on", "pattern", "field", "target", "data_source")

    def render_target(self, record):
        target = record.target
        if target is None:
            return "—"
        return format_html('<a href="{}">{}</a>', target.get_absolute_url(), target)


class ObjectIdentityTable(NetBoxTable):
    external_id = tables.Column(linkify=True, verbose_name="External ID")
    object_type = columns.ContentTypeColumn(verbose_name="Type")
    assigned_object = tables.Column(linkify=True, orderable=False, verbose_name="Object")
    data_source = tables.Column(linkify=True, default="Any source")
    branch_name = tables.Column(verbose_name="Pending merge of branch")
    recorded_by = tables.Column(verbose_name="Recorded by")
    actions = columns.ActionsColumn(actions=())  # no edit; unlink from the identity's own page

    class Meta(NetBoxTable.Meta):
        model = ObjectIdentity
        fields = ("pk", "id", "external_id", "object_type", "assigned_object", "data_source", "branch_name",
                  "recorded_by", "created")
        default_columns = ("external_id", "object_type", "assigned_object", "data_source", "branch_name", "created")


class CredentialTable(NetBoxTable):
    name = tables.Column(linkify=True)
    type = columns.ChoiceFieldColumn()
    backend = columns.ChoiceFieldColumn()
    secret = tables.Column(empty_values=(), orderable=False, verbose_name="Secret")
    tags = columns.TagColumn(url_name="plugins:netbox_drift:credential_list")

    class Meta(NetBoxTable.Meta):
        model = Credential
        # Secret material is never a column (and therefore never exported).
        fields = ("pk", "id", "name", "type", "backend", "username", "secret", "vault_name", "vault_secret_name",
                  "rotation_due", "last_used", "last_failure", "failure_count", "description", "tags", "created",
                  "last_updated")
        default_columns = ("name", "type", "backend", "username", "secret", "rotation_due", "last_used",
                           "failure_count")

    def render_vault_name(self, record):
        return record.vault_label

    def render_vault_secret_name(self, record):
        return record.vault_secret_label

    def render_secret(self, record):
        if record.in_vault:
            return mark_safe('<span class="badge text-bg-blue">in vault</span>')
        if record.is_set:
            return mark_safe('<span class="badge text-bg-green">set</span>')
        return mark_safe('<span class="badge text-bg-gray">not set</span>')


class CredentialAssignmentTable(NetBoxTable):
    credential = tables.Column(linkify=True)
    scope_type = columns.ContentTypeColumn(verbose_name="Scope type", empty_values=())
    scope = tables.Column(orderable=False, empty_values=())

    def render_scope_type(self, value, record):
        return "Device filter" if record.is_filter else self.columns["scope_type"].column.render(value)

    def render_scope(self, value, record):
        if record.is_filter:
            return record.filter_text
        if value is None:
            return "—"
        url = getattr(value, "get_absolute_url", None)
        return format_html('<a href="{}">{}</a>', url(), value) if url else str(value)

    class Meta(NetBoxTable.Meta):
        model = CredentialAssignment
        fields = ("pk", "id", "credential", "scope_type", "scope", "priority")
        default_columns = ("credential", "scope_type", "scope", "priority")


class SnapshotTable(NetBoxTable):
    actions = columns.ActionsColumn(actions=("delete",))
    id = tables.Column(linkify=True, verbose_name="Snapshot")
    data_source = tables.Column(linkify=True)
    status = columns.ChoiceFieldColumn()
    complete = columns.BooleanColumn()
    observations = tables.Column(accessor="counts__observations", verbose_name="Observations", orderable=False)
    created_deviations = tables.Column(accessor="counts__deviations_created", verbose_name="New", orderable=False)
    resolved_deviations = tables.Column(accessor="counts__deviations_resolved", verbose_name="Resolved",
                                        orderable=False)
    error_count = tables.Column(empty_values=(), orderable=False, verbose_name="Errors")

    class Meta(NetBoxTable.Meta):
        model = Snapshot
        fields = ("pk", "id", "data_source", "status", "started", "finished", "collected_at", "complete",
                  "observations", "created_deviations", "resolved_deviations", "error_count", "idempotency_key")
        default_columns = ("id", "data_source", "status", "started", "finished", "complete", "observations",
                           "created_deviations", "resolved_deviations", "error_count")

    def render_error_count(self, record):
        count = len(record.errors or [])
        warnings = len(record.warnings or [])
        return format_html("{} / <span class='text-muted'>{} warn</span>", count, warnings)


class ObservationTable(NetBoxTable):
    actions = columns.ActionsColumn(actions=())
    id = tables.Column(linkify=True)
    obs_type = columns.ChoiceFieldColumn(verbose_name="Type")
    display_key = tables.Column(empty_values=(), orderable=False, verbose_name="Key")
    matched_object = tables.Column(linkify=True, orderable=False, verbose_name="Matched")
    snapshot = tables.Column(linkify=True, accessor="in_snapshot")

    class Meta(NetBoxTable.Meta):
        model = Observation
        fields = ("pk", "id", "snapshot", "obs_type", "display_key", "matched_object", "match_method", "ref",
                  "parent_ref")
        default_columns = ("id", "obs_type", "display_key", "matched_object", "match_method")


class CheckDefinitionTable(NetBoxTable):
    name = tables.Column(linkify=True)
    object_type = columns.ChoiceFieldColumn()
    kind = columns.ChoiceFieldColumn()
    default_severity = columns.ChoiceFieldColumn(verbose_name="Severity")
    enabled = columns.BooleanColumn()
    builtin = columns.BooleanColumn()
    field_count = tables.Column(empty_values=(), orderable=False, verbose_name="Fields")
    open_count = tables.Column(empty_values=(), orderable=False, verbose_name="Open")

    class Meta(NetBoxTable.Meta):
        model = CheckDefinition
        fields = ("pk", "id", "name", "slug", "object_type", "kind", "default_severity", "enabled", "builtin",
                  "field_count", "open_count", "fix_description", "description")
        default_columns = ("name", "object_type", "kind", "default_severity", "enabled", "field_count",
                           "open_count", "fix_description")

    def render_field_count(self, record):
        enabled = len(record.enabled_fields())
        return f"{enabled}/{len(record.fields or [])}" if record.fields else "—"

    def render_open_count(self, record):
        return record.deviations.filter(status__in=("open", "acknowledged", "stale")).count()


class ComplianceRuleTable(NetBoxTable):
    name = tables.Column(linkify=True)
    object_type = columns.ContentTypeColumn()
    severity = columns.ChoiceFieldColumn()
    enabled = columns.BooleanColumn()
    builtin = columns.BooleanColumn()

    class Meta(NetBoxTable.Meta):
        model = ComplianceRule
        fields = ("pk", "id", "name", "object_type", "condition_type", "rule", "severity", "enabled", "builtin",
                  "description")
        default_columns = ("name", "object_type", "condition_type", "rule", "severity", "enabled")


FIX_BUTTON = """
{% if record.kind == 'config' %}
  <a href="{% url 'plugins:netbox_drift:deviation_configdiff' pk=record.pk %}" class="btn btn-sm btn-outline-cyan" title="Config diff and remediation snippet"><i class="mdi mdi-file-compare"></i></a>
{% elif record.can_apply %}
  {% if perms.netbox_drift.apply_deviation %}
    <a href="#" hx-get="{% url 'plugins:netbox_drift:deviation_quick_apply' pk=record.pk %}" hx-target="#htmx-modal-content"
       hx-swap="innerHTML" data-bs-toggle="modal" data-bs-target="#htmx-modal" class="btn btn-sm btn-green"
       title="{{ record.proposed_change.summary }}"><i class="mdi mdi-wrench"></i> Fix</a>
  {% else %}
    <i class="mdi mdi-wrench text-green" title="One-click fix available"></i>
  {% endif %}
{% else %}&mdash;{% endif %}
"""


ROW_MENU = """
{% load helpers %}
{% if perms.netbox_drift.change_deviation or perms.netbox_drift.add_suppression %}
<div class="dropdown">
  <button class="btn btn-sm btn-outline-secondary" type="button" data-bs-toggle="dropdown" aria-expanded="false"
          aria-label="Actions for {{ record }}"><i class="mdi mdi-dots-horizontal"></i></button>
  <ul class="dropdown-menu dropdown-menu-end">
    {% with back=request.get_full_path|urlencode %}
    {% if perms.netbox_drift.change_deviation %}
      {% if record.status == 'open' or record.status == 'stale' %}
        <li><a class="dropdown-item" href="{% url 'plugins:netbox_drift:deviation_action' pk=record.pk action='acknowledge' %}?return_url={{ back }}"><i class="mdi mdi-eye-check-outline"></i> Acknowledge</a></li>
      {% endif %}
      {% if record.is_active and record.status != 'applied' and record.status != 'applied_pending' %}
        <li><a class="dropdown-item" href="{% url 'plugins:netbox_drift:deviation_action' pk=record.pk action='dismiss' %}?return_url={{ back }}"><i class="mdi mdi-close-circle-outline"></i> Dismiss</a></li>
      {% endif %}
    {% endif %}
    {% if perms.netbox_drift.add_suppression and record.is_active %}
      <li><a class="dropdown-item" href="{% url 'plugins:netbox_drift:deviation_suppress' pk=record.pk %}?return_url={{ back }}"><i class="mdi mdi-volume-off"></i> Suppress</a></li>
    {% endif %}
    {% if perms.netbox_drift.change_deviation %}
      <li><a class="dropdown-item" href="{% url 'plugins:netbox_drift:deviation_action' pk=record.pk action='comment' %}?return_url={{ back }}"><i class="mdi mdi-comment-outline"></i> Comment</a></li>
    {% endif %}
    {% endwith %}
  </ul>
</div>
{% endif %}
"""


# Fixes that build on this one (a new device's interfaces, IPs, cables): hidden from the list by default, and included
# whenever this fix is reviewed.
DEPENDENTS = (
    '{% if record.dependent_count %}<a href="{% url \'plugins:netbox_drift:deviation_list\' %}?view=rows&amp;'
    'depends_on_id={{ record.pk }}&amp;state=open" title="Fixes that build on this one: reviewing it includes them">'
    '+{{ record.dependent_count }} dependent</a>{% endif %}'
)


class DeviationTable(NetBoxTable):
    # Deviations are detected, not edited or deleted: the row menu has the actions that make sense.
    actions = columns.ActionsColumn(actions=())
    row_actions = tables.TemplateColumn(template_code=ROW_MENU, orderable=False, verbose_name="",
                                        attrs={"td": {"class": "text-end noprint p-1"}})
    id = tables.Column(linkify=True, verbose_name="ID")
    name = tables.Column(verbose_name="Object", order_by=("name",))
    parent = tables.Column(empty_values=(), verbose_name="Device / VM",
                           order_by=("device__name", "virtual_machine__name"))
    kind = columns.ChoiceFieldColumn()
    status = columns.ChoiceFieldColumn()
    severity = columns.ChoiceFieldColumn()
    field = tables.Column(verbose_name="Field")
    message = tables.Column(verbose_name="Problem")
    check_definition = tables.Column(linkify=True, verbose_name="Check")
    netbox_object = tables.Column(linkify=True, orderable=False, verbose_name="NetBox object")
    site = tables.Column(linkify=True)
    tenant = tables.Column(linkify=True)
    device = tables.Column(linkify=True)
    virtual_machine = tables.Column(linkify=True)
    flapping = columns.BooleanColumn()
    informational = columns.BooleanColumn(verbose_name="Info only")
    has_fix = tables.TemplateColumn(template_code=FIX_BUTTON, orderable=False, verbose_name="Fix")
    dependents = tables.TemplateColumn(template_code=DEPENDENTS, orderable=False, verbose_name="Dependent fixes",
                                       empty_values=())
    age = tables.Column(empty_values=(), order_by=("first_seen",), verbose_name="Age")
    assigned_to = tables.Column()
    # The latest note, on hover only (notes can be long): the deviation page shows it in full.
    note = tables.Column(empty_values=(), orderable=False, verbose_name="Note")
    data_sources = columns.ManyToManyColumn(linkify_item=True, verbose_name="Sources")
    tags = columns.TagColumn(url_name="plugins:netbox_drift:deviation_list")

    class Meta(NetBoxTable.Meta):
        model = Deviation
        fields = ("pk", "id", "severity", "kind", "status", "parent", "name", "field", "message", "check_definition",
                  "netbox_object", "site", "tenant", "device", "virtual_machine", "first_seen", "last_seen", "age",
                  "occurrences", "flapping", "informational", "has_fix", "dependents", "assigned_to", "note",
                  "data_sources", "branch_name", "tags", "row_actions")
        default_columns = ("severity", "parent", "name", "message", "status", "assigned_to", "note",
                           "check_definition", "age", "has_fix", "dependents", "row_actions")
        row_attrs = {"class": lambda record: "text-secondary" if record.informational else ""}

    def render_severity(self, record, value):
        html = format_html('<span class="badge text-bg-{}">{}</span>', record.get_severity_color(),
                           record.get_severity_display())
        if record.flapping:
            html += format_html(' <span class="badge text-bg-purple" title="{}">flapping</span>',
                                "Keeps reopening; immediate alerts are held to the digest")
        return html

    def render_age(self, record):
        return timesince(record.first_seen).split(",")[0]

    def render_parent(self, record):
        parent = record.device or record.virtual_machine
        if parent is None:
            return "—"
        return format_html('<a href="{}">{}</a>', parent.get_absolute_url(), parent)

    def render_name(self, record, value):
        """The affected object, linking to the deviation (the device/VM has its own column)."""
        return format_html('<a href="{}">{}</a>', record.get_absolute_url(), value)

    def render_field(self, record, value):
        return record.field_label or "—"

    def render_message(self, record, value):
        # Shown in full and laid out: the problem, then the reason a fix isn't offered or what to do first.
        if record.informational:
            return format_html('{} <span class="badge text-bg-gray">info only</span>', record.problem_html)
        return record.problem_html

    def value_message(self, record, value):
        return value  # exports keep the plain message

    @staticmethod
    def _latest_note(record):
        """(note, user, time) from the list's annotations; looked up on its own where they're missing."""
        if hasattr(record, "latest_note"):
            return record.latest_note or "", record.latest_note_user or "", record.latest_note_time
        event = record.latest_note_event
        return (event.note, str(event.user or ""), event.time) if event else ("", "", None)

    def render_note(self, record):
        note, user, time = self._latest_note(record)
        if not note:
            return "—"
        when = timezone.localtime(time).strftime("%Y-%m-%d %H:%M") if time else ""
        title = f"{user}, {when}: {Truncator(note).chars(NOTE_PREVIEW)}"
        return format_html('<a href="{}" class="text-reset" data-bs-toggle="tooltip" title="{}" aria-label="Note: {}">'
                           '<i class="mdi mdi-note-text-outline"></i></a>',
                           record.get_absolute_url(), title, title)

    def value_note(self, record, value):
        return self._latest_note(record)[0]


class DiscoveredTable(DeviationTable):
    """
    One tab of the Discovered page. The view sets `page_info` (what its buttons need: the tab, the user's permissions,
    the address links and the fixes each row's review carries) for the rows of the current page.
    """
    name = tables.Column(verbose_name="Name", order_by=("name",))
    seen_as = tables.Column(empty_values=(), orderable=False, verbose_name="Seen as")
    data_sources = columns.ManyToManyColumn(linkify_item=True, verbose_name="Source")
    last_seen = tables.Column(verbose_name="Last seen")
    add = tables.Column(empty_values=(), orderable=False, verbose_name="",
                        attrs={"td": {"class": "text-end noprint"}})

    page_info = None

    class Meta(NetBoxTable.Meta):
        model = Deviation
        fields = ("pk", "id", "name", "seen_as", "data_sources", "site", "first_seen", "last_seen", "status",
                  "severity", "assigned_to", "note", "tags", "add", "row_actions")
        default_columns = ("name", "seen_as", "data_sources", "last_seen", "assigned_to", "note", "add",
                           "row_actions")

    def render_name(self, record, value):
        html = format_html('<a href="{}">{}</a>', record.get_absolute_url(), value)
        if record.site_id:
            html += format_html('<div class="small text-secondary">{}</div>', record.site)
        return html

    def value_name(self, record, value):
        return value

    @staticmethod
    def _seen_lines(record):
        lines = (record.message_parts or {}).get("lines") or []
        return [(line["label"], line["value"]) for line in lines if line.get("label") and line.get("value")]

    def render_seen_as(self, record):
        lines = self._seen_lines(record)
        if not lines:
            return record.problem
        # A "Seen as" line needs no label: it's the column's heading.
        return format_html_join("", '<div class="small">{}{}</div>', (
            ("" if label == "Seen as" else format_html('<span class="text-secondary">{}:</span> ', label), value)
            for label, value in lines))

    def value_seen_as(self, record):
        return "; ".join(f"{label}: {value}" for label, value in self._seen_lines(record)) or record.problem

    def render_last_seen(self, record, value):
        from .engine.discovered import not_reported

        now = timezone.now()
        ago = "Just now" if (now - value).total_seconds() < 60 else f"{timesince(value, now, depth=1)} ago"
        html = format_html('<span class="text-nowrap" title="{}">{}</span>',
                           timezone.localtime(value).strftime("%Y-%m-%d %H:%M"), ago)
        late = not_reported(value, list(record.data_sources.all()), now)
        if late:
            html += format_html('<div><span class="badge text-bg-yellow" title="{}">{}</span></div>',
                                "No data source has reported it recently: it may be gone. Check before adding it.",
                                late)
        return html

    def value_last_seen(self, record, value):
        return value

    def render_add(self, record):
        if self.page_info is None:
            return ""
        info = self.page_info
        return render_to_string("netbox_drift/inc/discovered_add.html", {
            **info, "record": record, "carries": info["carries"].get(record.pk, ""),
            "by_address_url": info["address_urls"].get(record.pk, "")})

    def value_add(self, record):
        return ""


class DeviationEventTable(NetBoxTable):
    actions = columns.ActionsColumn(actions=())
    deviation = tables.Column(linkify=True)
    event = columns.ChoiceFieldColumn()
    time = columns.DateTimeColumn()

    class Meta(NetBoxTable.Meta):
        model = DeviationEvent
        fields = ("pk", "id", "time", "deviation", "event", "user", "note")
        default_columns = ("time", "event", "user", "note")


class SuppressionTable(NetBoxTable):
    name = tables.Column(linkify=True)
    enabled = columns.BooleanColumn()
    summary = tables.Column(empty_values=(), orderable=False, verbose_name="Silences")
    status = tables.Column(empty_values=(), orderable=False)
    active = columns.BooleanColumn(accessor="is_active", orderable=False)
    check_definition = tables.Column(linkify=True, verbose_name="Check")
    compliance_rule = tables.Column(linkify=True)
    site = tables.Column(linkify=True)
    tag = tables.Column(linkify=True)
    matched = tables.Column(empty_values=(), orderable=False, verbose_name="Silencing now")

    class Meta(NetBoxTable.Meta):
        model = Suppression
        fields = ("pk", "id", "name", "summary", "status", "enabled", "active", "kind", "check_definition",
                  "compliance_rule", "object_type", "site", "tag", "field", "key_regex", "reason", "created_by",
                  "expires_at", "matched", "created")
        default_columns = ("name", "summary", "status", "matched", "expires_at", "reason", "created_by")
        empty_text = ("No suppressions. The quickest way to add one: on Deviations, open a deviation or an issue's ⋯ "
                      "menu and choose Suppress.")

    def render_summary(self, record):
        return record.summary

    def render_status(self, record):
        label, colour = record.status
        return format_html('<span class="badge text-bg-{}">{}</span>', colour, label)

    @staticmethod
    def annotations():
        silenced = Deviation.objects.filter(suppression=OuterRef("pk"), status="suppressed").order_by()
        return {"silenced_count": Coalesce(Subquery(
            silenced.values("suppression").annotate(n=Count("pk")).values("n")), 0)}

    def render_matched(self, record):
        count = record.silenced_count if hasattr(record, "silenced_count") else \
            record.deviations.filter(status="suppressed").count()
        if not count:
            return "0"
        url = f"{reverse('plugins:netbox_drift:deviation_list')}?suppression_id={record.pk}&status=suppressed"
        return format_html('<a href="{}">{} deviation{}</a>', url, count, "s" if count != 1 else "")

    def render_expires_at(self, record, value):
        if value is None:
            return mark_safe('<span class="text-warning">Never</span>')
        now = timezone.now()
        when = f"in {timeuntil(value, now, depth=1)}" if value > now else f"{timesince(value, now, depth=1)} ago"
        return format_html('<span title="{}">{}</span>', value.strftime("%Y-%m-%d %H:%M"), when)

    def render_reason(self, value):
        return value if len(value) <= 80 else value[:79] + "…"


class AlertRuleTable(NetBoxTable):
    name = tables.Column(linkify=True)
    enabled = columns.BooleanColumn()
    mode = columns.ChoiceFieldColumn()
    min_severity = columns.ChoiceFieldColumn(verbose_name="Min severity")
    recipient_count = tables.Column(empty_values=(), orderable=False, verbose_name="Recipients")

    class Meta(NetBoxTable.Meta):
        model = AlertRule
        fields = ("pk", "id", "name", "enabled", "mode", "min_severity", "kinds", "triggers", "schedule",
                  "schedule_time", "timezone", "recipient_count", "last_digest_at", "next_digest_at",
                  "description")
        default_columns = ("name", "enabled", "mode", "min_severity", "schedule", "schedule_time",
                           "recipient_count", "next_digest_at")

    @staticmethod
    def annotations():
        return {"recipients_total": count_related(AlertRecipient, "rule")}

    def render_recipient_count(self, record):
        return record.recipients_total if hasattr(record, "recipients_total") else record.recipients.count()


class AlertRecipientTable(NetBoxTable):
    id = tables.Column(linkify=True)
    rule = tables.Column(linkify=True)
    target = tables.Column(empty_values=(), orderable=False, accessor="pk", verbose_name="Recipient")

    class Meta(NetBoxTable.Meta):
        model = AlertRecipient
        fields = ("pk", "id", "rule", "type", "target")
        default_columns = ("id", "rule", "type", "target")

    def render_target(self, record):
        return str(record).split(": ", 1)[-1]


class NotificationLogTable(NetBoxTable):
    actions = columns.ActionsColumn(actions=("delete",))
    id = tables.Column(linkify=True)
    rule = tables.Column(linkify=True)
    status = columns.ChoiceFieldColumn()
    deviation_count = tables.Column(empty_values=(), orderable=False, verbose_name="Deviations")

    class Meta(NetBoxTable.Meta):
        model = NotificationLog
        fields = ("pk", "id", "created", "rule", "mode", "recipient", "subject", "status", "attempts", "sent_at",
                  "error", "deviation_count")
        default_columns = ("id", "created", "rule", "mode", "recipient", "subject", "status", "attempts",
                           "deviation_count")

    @staticmethod
    def annotations():
        return {"deviations_total": count_related(Deviation, "notifications")}

    def render_deviation_count(self, record):
        return record.deviations_total if hasattr(record, "deviations_total") else record.deviations.count()


class SystemAlertIssueTable(NetBoxTable):
    actions = columns.ActionsColumn(actions=("delete",))
    id = tables.Column(linkify=True)
    category = columns.ChoiceFieldColumn(linkify=True)
    subject = tables.Column(empty_values=(), orderable=False, verbose_name="About")
    status = tables.Column(empty_values=(), accessor="resolved_at", verbose_name="Status")

    class Meta(NetBoxTable.Meta):
        model = SystemAlertIssue
        fields = ("pk", "id", "category", "subject", "target", "detail", "status", "first_seen", "last_seen",
                  "last_notified", "notify_count", "resolved_at")
        default_columns = ("id", "category", "subject", "target", "detail", "status", "first_seen",
                           "last_notified", "notify_count")

    def render_subject(self, record):
        subject = record.credential or record.data_source
        if subject is None:
            return "—"
        return format_html('<a href="{}">{}</a>', subject.get_absolute_url(), subject)

    def render_status(self, record):
        if record.resolved_at is None:
            return mark_safe('<span class="badge text-bg-red">Open</span>')
        return mark_safe('<span class="badge text-bg-green">Resolved</span>')

    def render_detail(self, value):
        return value if len(value) <= 160 else value[:157] + "..."


class SSHSessionTable(NetBoxTable):
    actions = columns.ActionsColumn(actions=("delete",))
    started = tables.DateTimeColumn(linkify=True, format="Y-m-d H:i:s")
    data_source = tables.Column(linkify=True)
    device = tables.Column(empty_values=(), order_by=("device_name",))
    credential = tables.Column(empty_values=(), order_by=("credential_name",))
    snapshot = tables.Column(linkify=True, accessor="in_snapshot")
    status = columns.ChoiceFieldColumn()
    purpose = columns.ChoiceFieldColumn()
    command_count = tables.Column(verbose_name="Commands")
    duration = tables.Column(empty_values=(), orderable=False)

    class Meta(NetBoxTable.Meta):
        model = SSHSession
        fields = ("pk", "id", "started", "data_source", "device", "host", "port", "driver", "credential", "username",
                  "purpose", "status", "command_count", "duration", "snapshot", "error")
        default_columns = ("started", "device", "host", "driver", "credential", "purpose", "status", "command_count",
                           "duration", "snapshot")

    def render_device(self, record):
        if record.device_id:
            return format_html('<a href="{}">{}</a>', record.device.get_absolute_url(), record.device)
        return record.device_name or "\u2014"

    def render_credential(self, record):
        if record.credential_id:
            return format_html('<a href="{}">{}</a>', record.credential.get_absolute_url(), record.credential)
        return record.credential_name or "\u2014"

    def render_duration(self, record):
        duration = record.duration
        return f"{duration.total_seconds():.1f} s" if duration is not None else "\u2014"


class RemediationRunTable(NetBoxTable):
    actions = columns.ActionsColumn(actions=())
    id = tables.Column(linkify=True)
    status = columns.ChoiceFieldColumn()
    target = columns.ChoiceFieldColumn()
    dry_run = columns.BooleanColumn()
    deviation_count = tables.Column(empty_values=(), orderable=False, verbose_name="Deviations")

    class Meta(NetBoxTable.Meta):
        model = RemediationRun
        fields = ("pk", "id", "created", "user", "status", "target", "branch_name", "dry_run", "deviation_count",
                  "started", "finished", "error", "request_id")
        default_columns = ("id", "created", "user", "status", "target", "branch_name", "dry_run",
                           "deviation_count", "error")

    @staticmethod
    def annotations():
        return {"deviations_total": count_related(Deviation, "remediation_runs")}

    def render_deviation_count(self, record):
        return record.deviations_total if hasattr(record, "deviations_total") else record.deviations.count()
