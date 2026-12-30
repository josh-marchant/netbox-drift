import hashlib
import ipaddress
import secrets

from django.contrib.contenttypes.fields import GenericForeignKey
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.urls import reverse
from django.utils import timezone

from netbox.models import NetBoxModel
from netbox.models.features import JobsMixin
from taggit.managers import TaggableManager

from ..choices import (
    AssignmentScopeChoices, CredentialTypeChoices, DataSourceTypeChoices, RelationFieldChoices, RelationMatchChoices,
    ScheduleTypeChoices, SecretBackendChoices,
)
from ..constants import TOKEN_PREFIX

__all__ = ("Credential", "CredentialAssignment", "DataSource", "DnsDomainRule", "RelationRule", "SiteMapping",
           "VNetMapping")


def _validate_networks(value):
    if not isinstance(value, list):
        raise ValidationError("Enter a list of networks.")
    for entry in value:
        try:
            ipaddress.ip_network(str(entry), strict=False)
        except ValueError:
            raise ValidationError(f"{entry!r} is not a valid network.")


class DataSource(JobsMixin, NetBoxModel):
    """A built-in collector or external feed that produces snapshots."""

    name = models.CharField(max_length=100, unique=True)
    type = models.CharField(max_length=20, choices=DataSourceTypeChoices)
    description = models.CharField(max_length=200, blank=True)
    enabled = models.BooleanField(default=True)
    priority = models.PositiveSmallIntegerField(
        default=100, help_text="When sources disagree on a field, the higher priority wins."
    )
    authoritative = models.BooleanField(
        default=False, verbose_name="Report what's missing",
        help_text="Complete snapshots may raise 'not seen' deviations for what the source answers for "
                  "(engine/coverage.py).")
    # Network devices and iDRACs: part of the devices to collect. External sources: their Coverage. Unused otherwise.
    scope_sites = models.ManyToManyField("dcim.Site", blank=True, related_name="+", verbose_name="Sites")
    scope_regions = models.ManyToManyField("dcim.Region", blank=True, related_name="+", verbose_name="Regions")
    scope_tags = models.ManyToManyField("extras.Tag", blank=True, related_name="+", verbose_name="Device tags")
    scope_prefixes = models.JSONField(default=list, blank=True, validators=[_validate_networks],
                                      verbose_name="Prefixes")
    # Built-in collectors
    targets_filter = models.JSONField(
        default=dict, blank=True,
        help_text="Device collector targets as NetBox device filter parameters, e.g. "
                  '{"site": ["lon-hq"], "role": ["access-switch"], "status": ["active"]}',
    )
    parameters = models.JSONField(
        default=dict, blank=True,
        help_text="Collector parameters, e.g. vCenter {\"host\": ..., \"verify_ssl\": true} or "
                  "Meraki {\"organization_id\": ...}.",
    )
    schedule_type = models.CharField(max_length=10, choices=ScheduleTypeChoices, default=ScheduleTypeChoices.MANUAL)
    schedule_interval = models.PositiveIntegerField(null=True, blank=True, validators=[MinValueValidator(5)],
                                                    help_text="Minutes between runs")
    schedule_cron = models.CharField(max_length=100, blank=True)
    concurrency = models.PositiveSmallIntegerField(default=20, validators=[MinValueValidator(1),
                                                                           MaxValueValidator(200)])
    timeout = models.PositiveSmallIntegerField(
        default=60, validators=[MinValueValidator(5), MaxValueValidator(900)], verbose_name="Command timeout",
        help_text="Seconds to wait for each command's complete output (e.g. show running-config), API reply or SNMP "
                  "request. Raise it for devices that are slow to answer.")
    login_timeout = models.PositiveSmallIntegerField(
        default=30, validators=[MinValueValidator(5), MaxValueValidator(300)], verbose_name="Login timeout",
        help_text="Seconds to wait for each device's SSH connection, banner and login. Raise it for switches that "
                  "are slow to log in.")
    credential = models.ForeignKey("netbox_drift.Credential", null=True, blank=True, on_delete=models.PROTECT,
                                   related_name="data_sources",
                                   help_text="The vCenter account, Meraki API key or Azure service principal. Network "
                                             "devices use only the credentials assigned to each device.")
    # External sources
    token_hash = models.CharField(max_length=128, blank=True, editable=False)
    token_hint = models.CharField(max_length=16, blank=True, editable=False)
    token_created = models.DateTimeField(null=True, blank=True, editable=False)
    token_allowed_networks = models.JSONField(default=list, blank=True, validators=[_validate_networks],
                                              help_text="Restrict ingestion to these source networks")
    # Health
    last_run = models.DateTimeField(null=True, blank=True, editable=False)
    last_success = models.DateTimeField(null=True, blank=True, editable=False)
    last_error = models.TextField(blank=True, editable=False)
    consecutive_failures = models.PositiveIntegerField(default=0, editable=False)
    next_run = models.DateTimeField(null=True, blank=True, editable=False)
    last_rejected_at = models.DateTimeField(null=True, blank=True, editable=False)
    last_rejected_message = models.CharField(max_length=500, blank=True, editable=False)
    expect_data_hours = models.PositiveIntegerField(
        null=True, blank=True, validators=[MinValueValidator(1)], verbose_name="Alert if no data for (hours)",
        help_text="Emails the data source error recipients (Drift settings) when this source has pushed nothing for "
                  "this long. Leave empty for no check.")
    # NetBox core also has a DataSource model; a distinct reverse accessor avoids the Tag.datasource_set clash.
    tags = TaggableManager(through="extras.TaggedItem", related_name="drift_data_sources", ordering=("weight", "name"))

    clone_fields = ("type", "priority", "authoritative", "schedule_type", "schedule_interval", "concurrency",
                    "timeout", "login_timeout", "credential", "targets_filter", "parameters")

    class Meta:
        ordering = ("name",)
        permissions = (("run_datasource", "Can run a collector and test its connection"),)

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:datasource", args=[self.pk])

    def delete(self, *args, **kwargs):
        """
        Its observations and SSH sessions go first, without change records (thousands of rows of collector data);
        the source and its snapshots are then deleted and logged as usual.
        """
        from .sessions import SSHSession
        from .snapshots import clear_snapshots, no_change_log

        clear_snapshots(self.snapshots.all())
        with no_change_log():
            SSHSession.objects.filter(data_source=self).delete()
        return super().delete(*args, **kwargs)

    def get_type_color(self):
        return DataSourceTypeChoices.colors.get(self.type)

    @property
    def is_builtin(self):
        return self.type in DataSourceTypeChoices.BUILT_IN

    @property
    def uses_assignments(self):
        """Targets are NetBox devices, logged in to with credential assignments (network devices, iDRACs)."""
        return self.type in DataSourceTypeChoices.TARGETED

    def clean(self):
        from ..secrets.targets import meraki_url_error, vcenter_host_error

        super().clean()
        if self.schedule_type == ScheduleTypeChoices.INTERVAL and not self.schedule_interval:
            raise ValidationError({"schedule_interval": "Enter an interval in minutes."})
        if self.schedule_type == ScheduleTypeChoices.CRON:
            from croniter import croniter

            if not self.schedule_cron or not croniter.is_valid(self.schedule_cron):
                raise ValidationError({"schedule_cron": "Enter a valid cron expression."})
        if self.schedule_type != ScheduleTypeChoices.MANUAL and not self.is_builtin:
            raise ValidationError({"schedule_type": "External sources push data and cannot be scheduled."})
        if self.type not in DataSourceTypeChoices.ACCOUNT_CREDENTIAL:
            self.credential = None  # network devices use credential assignments only; never a source-wide login
        elif self.credential_id and self.credential.type not in (usable := CredentialTypeChoices.FOR_SOURCE[self.type]):
            raise ValidationError({"credential": f"{self.get_type_display()} can't use this type of credential. Choose "
                                                 f"one of type {CredentialTypeChoices.names(usable)}."})
        if self.type == DataSourceTypeChoices.VCENTER and not (self.parameters or {}).get("host"):
            raise ValidationError({"parameters": "vCenter sources need the vCenter address (host)."})
        if self.type == DataSourceTypeChoices.VCENTER and (error := vcenter_host_error(self.parameters["host"])):
            raise ValidationError({"parameters": error})
        if self.type == DataSourceTypeChoices.MERAKI and not (self.parameters or {}).get("organization_id"):
            raise ValidationError({"parameters": "Meraki sources need the organisation ID (organization_id)."})
        if self.type == DataSourceTypeChoices.MERAKI and (error := meraki_url_error(self.parameters.get("base_url"))):
            raise ValidationError({"parameters": error})
        if self.type == DataSourceTypeChoices.AZURE:
            from ..collectors.azure import tenant_error

            tenant = (self.parameters or {}).get("tenant_id")
            if self.credential_id and not tenant:
                raise ValidationError({"parameters": "Azure sources with a credential need its tenant (tenant_id)."})
            if tenant and (error := tenant_error(tenant)):
                raise ValidationError({"parameters": error})

    # Token handling: tokens are shown once and only a hash is stored.
    @staticmethod
    def hash_token(token):
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def generate_token(self):
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        self.token_hash = self.hash_token(token)
        self.token_hint = token[-4:]
        self.token_created = timezone.now()
        return token

    generate_token.alters_data = True  # Jinja and Django templates refuse to call it

    def check_token(self, token):
        return bool(self.token_hash) and secrets.compare_digest(self.token_hash, self.hash_token(token))

    def source_ip_allowed(self, address):
        if not self.token_allowed_networks:
            return True
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        return any(ip in ipaddress.ip_network(net, strict=False) for net in self.token_allowed_networks)

    def serialize_object(self, exclude=None):
        return super().serialize_object(exclude=[*(exclude or []), "token_hash"])

    def scope_site_ids(self):
        """All sites in scope (explicit sites plus sites in scoped regions). Empty means unrestricted."""
        return self.site_ids_for(self.scope_sites.all(), self.scope_regions.all())

    @staticmethod
    def site_ids_for(sites, regions):
        from dcim.models import Site

        ids = {site.pk for site in sites}
        region_ids = set()
        for region in regions:
            region_ids.update(region.get_descendants(include_self=True).values_list("pk", flat=True))
        if region_ids:
            ids.update(Site.objects.filter(region__in=region_ids).values_list("pk", flat=True))
        return ids

    def devices_in_scope(self, queryset):
        """Narrow a Device queryset to this source's scope (sites/regions, then tags, then prefixes)."""
        return self.limit_devices(queryset, self.scope_site_ids(), self.scope_tags.values_list("pk", flat=True),
                                  self.scope_prefixes)

    @staticmethod
    def limit_devices(queryset, site_ids, tag_ids, prefixes):
        """
        Sites (including those in the chosen regions) add together; tags and prefixes then narrow the result. A
        device is in a prefix when its primary IPv4, primary IPv6 or out-of-band IP is inside it.
        """
        if site_ids:
            queryset = queryset.filter(site__in=site_ids)
        tag_ids = list(tag_ids or [])
        if tag_ids:
            queryset = queryset.filter(tags__in=tag_ids).distinct()
        if prefixes:
            in_prefix = models.Q()
            for prefix in prefixes:
                for field in ("primary_ip4", "primary_ip6", "oob_ip"):
                    in_prefix |= models.Q(**{f"{field}__address__net_host_contained": str(prefix)})
            queryset = queryset.filter(in_prefix)
        return queryset


class SiteMapping(NetBoxModel):
    """Maps a source's own location (Meraki network, vCenter datacenter) to a NetBox site."""

    data_source = models.ForeignKey(DataSource, on_delete=models.CASCADE, related_name="site_mappings")
    external_id = models.CharField(max_length=200)
    external_name = models.CharField(max_length=200, blank=True)
    site = models.ForeignKey("dcim.Site", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")

    class Meta:
        ordering = ("data_source", "external_name")
        constraints = [models.UniqueConstraint(fields=("data_source", "external_id"), name="drift_sitemapping_unique")]

    def __str__(self):
        return f"{self.external_name or self.external_id} → {self.site or 'unmapped'}"

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:sitemapping", args=[self.pk])


class VNetMapping(NetBoxModel):
    """
    An Azure virtual network and the VRF its prefixes and addresses are in, or none for the global table. Virtual
    networks may use the same ranges, which NetBox can only tell apart by VRF. Each run adds the ones it finds.
    """

    data_source = models.ForeignKey(DataSource, on_delete=models.CASCADE, related_name="vnet_mappings")
    external_id = models.CharField(max_length=400, verbose_name="Resource ID")
    external_name = models.CharField(max_length=200, blank=True, verbose_name="Virtual network")
    address_spaces = models.JSONField(default=list, blank=True, editable=False, validators=[_validate_networks])
    vrf = models.ForeignKey("ipam.VRF", null=True, blank=True, on_delete=models.SET_NULL, related_name="+",
                            verbose_name="VRF")

    class Meta:
        ordering = ("data_source", "external_name")
        verbose_name = "virtual network"
        constraints = [models.UniqueConstraint(fields=("data_source", "external_id"), name="drift_vnetmapping_unique")]

    def __str__(self):
        return self.external_name or self.external_id

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:vnetmapping", args=[self.pk])

    @property
    def subscription(self):
        """The subscription's name, from "Subscription/virtual network" (Azure allows no slash in the latter)."""
        return self.external_name.rpartition("/")[0]

    @property
    def network_name(self):
        return self.external_name.rpartition("/")[2] or self.external_id

    def clean(self):
        super().clean()
        self.external_id = str(self.external_id or "").strip().lower()  # Azure's replies differ in case
        if self.vrf_id and type(self.vrf).objects.filter(name__iexact=self.vrf.name).exclude(pk=self.vrf_id).exists():
            raise ValidationError({"vrf": f"Several VRFs are called {self.vrf.name}. Drift goes by the name, so give "
                                          f"this one its own."})

    @classmethod
    def overlaps(cls, data_source_id):
        """{pk: names of the source's other virtual networks in the same VRF whose address spaces overlap its own}."""
        rows = [(m, [ipaddress.ip_network(n) for n in m.address_spaces or []])
                for m in cls.objects.filter(data_source=data_source_id)]
        return {m.pk: [str(o) for o, others in rows if o.pk != m.pk and o.vrf_id == m.vrf_id and
                       any(a.version == b.version and a.overlaps(b) for a in own for b in others)] for m, own in rows}


class RelationRule(NetBoxModel):
    """
    A vCenter or Azure source rule: VMs whose cluster, name, folder (Azure: resource group), resource pool or guest OS
    matches `pattern` get this site, tenant, role or platform in NetBox. Rules pre-fill the fix that adds a VM, and the
    matched VM is compared with them afterwards. For each of site/tenant/role/platform the first matching rule (lowest
    weight) wins. Site rules on the cluster name also suggest the site of new clusters.
    """

    TARGETS = ("site", "tenant", "role", "platform")

    data_source = models.ForeignKey(DataSource, on_delete=models.CASCADE, related_name="relation_rules")
    field = models.CharField(max_length=20, choices=RelationFieldChoices, verbose_name="sets")
    match_on = models.CharField(max_length=20, choices=RelationMatchChoices, verbose_name="matched against")
    pattern = models.CharField(max_length=200,
                               help_text="Regular expression, found anywhere in the value, ignoring case. Anchor "
                                         "with ^ and $.")
    weight = models.PositiveSmallIntegerField(default=100, help_text="Lower weights are tried first.")
    site = models.ForeignKey("dcim.Site", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    tenant = models.ForeignKey("tenancy.Tenant", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    role = models.ForeignKey("dcim.DeviceRole", null=True, blank=True, on_delete=models.CASCADE, related_name="+",
                             limit_choices_to={"vm_role": True})
    platform = models.ForeignKey("dcim.Platform", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    description = models.CharField(max_length=200, blank=True)

    class Meta:
        ordering = ("data_source", "field", "weight", "pk")
        verbose_name = "relation rule"

    def __str__(self):
        return f"{self.get_match_on_display()} ~ {self.pattern} → {self.get_field_display()} {self.target or '?'}"

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:relationrule", args=[self.pk])

    def get_field_color(self):
        return RelationFieldChoices.colors.get(self.field)

    @property
    def target(self):
        return getattr(self, self.field, None) if self.field in self.TARGETS else None

    def clean(self):
        super().clean()
        import re

        try:
            re.compile(self.pattern or "")
        except re.error as exc:
            raise ValidationError({"pattern": f"Invalid regular expression ({exc})."})
        if self.field in self.TARGETS and getattr(self, f"{self.field}_id") is None:
            raise ValidationError({self.field: f"Choose the {self.get_field_display().lower()} to set."})
        for name in self.TARGETS:  # only the chosen target is kept
            if name != self.field:
                setattr(self, name, None)
        if self.data_source_id and self.data_source.type not in DataSourceTypeChoices.VIRTUALISATION:
            raise ValidationError({"data_source": "Relation rules are for vCenter and Azure data sources."})


class DnsDomainRule(NetBoxModel):
    """
    An IP addresses source rule: a DNS name without a domain (a PTR record holding just 'app01') for an address in
    these prefixes, IP ranges or sites is proposed with this domain ('app01.example.com'). The first matching rule
    (lowest weight) wins; otherwise the source's default domain applies (engine/dns_domains.py).
    """

    data_source = models.ForeignKey(DataSource, on_delete=models.CASCADE, related_name="dns_domain_rules")
    domain = models.CharField(max_length=253, help_text="Added to short names, e.g. example.com.")
    prefixes = models.ManyToManyField("ipam.Prefix", blank=True, related_name="+")
    ip_ranges = models.ManyToManyField("ipam.IPRange", blank=True, related_name="+", verbose_name="IP ranges")
    sites = models.ManyToManyField("dcim.Site", blank=True, related_name="+")
    weight = models.PositiveSmallIntegerField(default=100, help_text="Lower weights are tried first.")
    description = models.CharField(max_length=200, blank=True)

    class Meta:
        ordering = ("data_source", "weight", "pk")
        verbose_name = "DNS domain rule"

    def __str__(self):
        return self.description or f"→ {self.domain}"

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:dnsdomainrule", args=[self.pk])

    def clean(self):
        super().clean()
        from ..engine.normalise import dns_name

        domain = dns_name(self.domain)
        if not domain or "." not in domain:
            raise ValidationError({"domain": "Enter a domain such as example.com."})
        self.domain = domain
        if self.data_source_id and self.data_source.type != DataSourceTypeChoices.ADDRESSES:
            raise ValidationError({"data_source": "DNS domain rules are for IP addresses data sources."})


class Credential(NetBoxModel):
    """A secret used by built-in collectors or for SMTP. Secret values are write-only."""

    name = models.CharField(max_length=100, unique=True)
    type = models.CharField(max_length=20, choices=CredentialTypeChoices)
    description = models.CharField(max_length=200, blank=True)
    username = models.CharField(max_length=200, blank=True)
    backend = models.CharField(max_length=20, choices=SecretBackendChoices, default=SecretBackendChoices.LOCAL)
    # Non-secret SNMPv3 settings live here (auth/priv protocol, security level, port).
    options = models.JSONField(default=dict, blank=True)
    # Stored (local / key-wrap) backends: envelope-encrypted JSON of all secret fields.
    ciphertext = models.TextField(blank=True, editable=False)
    wrapped_key = models.TextField(blank=True, editable=False)
    # "local:<version>", or "azure:<full key ID>" in key-wrap mode.
    kek_version = models.CharField(max_length=300, blank=True, editable=False)
    secret_fields_set = models.JSONField(default=list, blank=True, editable=False)
    # Reference backends: where the secret lives; NetBox never holds a copy.
    vault_name = models.CharField(max_length=200, blank=True,
                                  help_text="Azure Key Vault name, or 1Password vault or Environment")
    vault_secret_name = models.CharField(max_length=200, blank=True)
    vault_secret_version = models.CharField(max_length=100, blank=True)
    rotation_due = models.DateField(null=True, blank=True)
    last_used = models.DateTimeField(null=True, blank=True, editable=False)
    last_failure = models.DateTimeField(null=True, blank=True, editable=False)
    last_failure_message = models.CharField(max_length=500, blank=True, editable=False)
    failure_count = models.PositiveIntegerField(default=0, editable=False)

    # Never serialised into change logs, exports, GraphQL or events.
    SECRET_MODEL_FIELDS = ("ciphertext", "wrapped_key")

    class Meta:
        ordering = ("name",)

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:credential", args=[self.pk])

    def get_backend_color(self):
        return SecretBackendChoices.colors.get(self.backend)

    @property
    def secret_field_names(self):
        return CredentialTypeChoices.SECRET_FIELDS.get(self.type, ())

    @property
    def for_devices(self):
        """Whether it can be assigned to devices."""
        return self.type in CredentialTypeChoices.FOR_DEVICES

    @property
    def username_label(self):
        return CredentialTypeChoices.own_label(self.type, "username", "Username")

    @property
    def secret_labels_set(self):
        return [CredentialTypeChoices.own_label(self.type, name, name) for name in self.secret_fields_set or []]

    @property
    def login_username(self):
        """The username to log in with: NetBox's, or else the one read from the vault with the secret."""
        return self.username or getattr(self, "vault_username", "")

    def _vault_title(self, value):
        """1Password IDs are stored so that renames don't matter; the form keeps the title they had, to show."""
        titles = (self.options or {}).get("vault_titles")
        return titles.get(value, value) if isinstance(titles, dict) else value

    @property
    def vault_label(self):
        return self._vault_title(self.vault_name)

    @property
    def vault_secret_label(self):
        return self._vault_title(self.vault_secret_name)

    @property
    def vault_variables(self):
        """
        1Password Environments: {field: variable name}. vault_secret_name is the main secret's variable; any others
        (username, enable_secret...) are in options["variables"].
        """
        if self.backend != SecretBackendChoices.ONEPASSWORD_ENVIRONMENT or not self.secret_field_names:
            return {}
        others = (self.options or {}).get("variables")
        others = others if isinstance(others, dict) else {}
        names = {**others, self.secret_field_names[0]: self.vault_secret_name.strip()}
        return {field: str(names[field]) for field in ("username", *self.secret_field_names) if names.get(field)}

    @property
    def vault_variable_rows(self):
        return [(CredentialTypeChoices.own_label(self.type, field, field.replace("_", " ").capitalize()), name)
                for field, name in self.vault_variables.items()]

    @property
    def in_vault(self):
        return self.backend in SecretBackendChoices.REFERENCE

    @property
    def is_set(self):
        if self.backend in SecretBackendChoices.REFERENCE:
            return bool(self.vault_secret_name)
        return bool(self.ciphertext)

    def serialize_object(self, exclude=None):
        return super().serialize_object(exclude=[*(exclude or []), *self.SECRET_MODEL_FIELDS])

    def clean(self):
        super().clean()
        if self.backend in SecretBackendChoices.READ_ONLY:
            from ..secrets.onepassword import onepassword_errors

            self.vault_secret_version = ""  # always the current value
            if errors := onepassword_errors(self):
                raise ValidationError(errors)
            return
        if self.backend in SecretBackendChoices.REFERENCE and not self.vault_secret_name:
            raise ValidationError({"vault_secret_name": "Reference backends need the secret's name in the vault."})
        if self.backend == SecretBackendChoices.AZURE_REFERENCE and not self.vault_name:
            raise ValidationError({"vault_name": "Enter the Azure Key Vault name."})
        if self.backend == SecretBackendChoices.AZURE_REFERENCE:
            from ..secrets.backends import azure_reference_errors

            if errors := azure_reference_errors(self):
                raise ValidationError(errors)

    # Runtime helpers (decryption happens only through netbox_drift.secrets in the worker).
    def get_secrets(self):
        from ..secrets import resolve_secrets

        return resolve_secrets(self)

    # Export templates, custom links and alert templates reach credentials through related objects. NetBox's Jinja
    # sandbox (like Django's templates) refuses to call a method marked this way.
    get_secrets.alters_data = True

    def set_secrets(self, values, user=None):
        from ..secrets import store_secrets

        store_secrets(self, values)

    set_secrets.alters_data = True

    @property
    def rotation_status(self):
        """(label, colour) for the rotation date: overdue, due soon (within the reminder window), or None."""
        if self.rotation_due is None:
            return None
        from ..alerts.system import reminder_days
        from .remediation import DriftSettings

        left = (self.rotation_due - timezone.localdate()).days
        if left < 0:
            return f"{-left} day{'' if left == -1 else 's'} overdue", "red"
        if left == 0:
            return "Due today", "red"
        config = DriftSettings.objects.order_by("pk").first()
        window = reminder_days(config)[0] if config else 30
        if left <= window:
            return f"Due in {left} day{'' if left == 1 else 's'}", "orange"
        return None

    def record_use(self, success=True, message=""):
        from ..secrets.masking import sanitise

        now = timezone.now()
        fields = {"last_used": now}
        if success:
            fields["failure_count"] = 0
        else:
            fields.update(last_failure=now, last_failure_message=sanitise(message)[:500],
                          failure_count=models.F("failure_count") + 1)
        Credential.objects.filter(pk=self.pk).update(**fields)

    record_use.alters_data = True


class CredentialAssignment(NetBoxModel):
    """
    Links a credential to devices: one object (a device, or a virtual chassis, tag, platform, role, site or region), or
    every device matching a NetBox device filter (device_filter, e.g. role Server and manufacturer Dell). Collectors
    only ever try credentials assigned to the device they are logging in to: most specific match first, then priority.
    """

    credential = models.ForeignKey(Credential, on_delete=models.CASCADE, related_name="assignments")
    scope_type = models.ForeignKey("contenttypes.ContentType", on_delete=models.CASCADE, related_name="+", null=True,
                                   blank=True)
    scope_id = models.PositiveBigIntegerField(null=True, blank=True)
    scope = GenericForeignKey("scope_type", "scope_id")
    device_filter = models.JSONField(
        default=dict, blank=True,
        help_text="Instead of one object: every device matching these NetBox device filter parameters "
                  "(e.g. {\"role_id\": [3], \"manufacturer_id\": [1]}).")
    priority = models.PositiveSmallIntegerField(default=100, help_text="Lower values are tried first")

    class Meta:
        ordering = ("priority", "pk")
        indexes = [models.Index(fields=("scope_type", "scope_id"))]

    def __str__(self):
        if self.is_filter:
            return f"{self.credential} → devices matching {self.filter_text}"
        return f"{self.credential} → {self.scope}"

    def get_absolute_url(self):
        return reverse("plugins:netbox_drift:credentialassignment", args=[self.pk])

    @property
    def is_filter(self):
        return self.scope_type_id is None

    @property
    def filter_text(self):
        from ..engine.check_admin import describe_device_filter

        return describe_device_filter(self.device_filter) or "any filter"

    @property
    def filter_query(self):
        """The filter as a NetBox device list query string."""
        from urllib.parse import urlencode

        return urlencode(self.device_filter or {}, doseq=True)

    @property
    def scope_label(self):
        if self.is_filter:
            return AssignmentScopeChoices.DEVICE_FILTER
        return f"{self.scope_type.app_label}.{self.scope_type.model}"

    @property
    def specificity(self):
        return AssignmentScopeChoices.SPECIFICITY.get(self.scope_label, 99)

    def matching_devices(self):
        """The devices a filter assignment covers (None for a single-object assignment, or an invalid filter)."""
        from dcim.filtersets import DeviceFilterSet
        from dcim.models import Device

        if not self.is_filter:
            return None
        from ..filtersets import filter_data

        filterset = DeviceFilterSet(filter_data(self.device_filter), Device.objects.all())
        return filterset.qs if filterset.is_valid() else None

    def clean(self):
        super().clean()
        if self.credential_id and self.credential.type not in CredentialTypeChoices.FOR_DEVICES:
            raise ValidationError({"credential": f"Drift doesn't log in to devices with this type of credential "
                                                 f"({self.credential.get_type_display()})."})
        if self.is_filter:
            if not self.device_filter:
                raise ValidationError({"device_filter": "Choose what this credential applies to: an object, or a "
                                                        "device filter."})
            if self.matching_devices() is None:
                raise ValidationError({"device_filter": "Invalid device filter."})
            self.scope_id = None
            return
        if self.scope_label not in AssignmentScopeChoices.values():
            raise ValidationError({"scope_type": "Unsupported scope type."})
        if self.scope_id is None:
            raise ValidationError({"scope_id": f"Choose the {self.scope_type.name} this credential applies to."})
        self.device_filter = {}
