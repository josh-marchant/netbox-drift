import copy

from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework import serializers

from core.models import ObjectType
from netbox.api.fields import ContentTypeField
from netbox.api.serializers import NetBoxModelSerializer
from utilities.permissions import get_permission_for_model

from ..choices import CredentialTypeChoices
from ..models import (
    AlertRecipient, AlertRule, CheckDefinition, ComplianceRule, Credential, CredentialAssignment, DataSource,
    Deviation, DeviationEvent, DriftSettings, EmailSettings, NotificationLog, Observation, RemediationRun,
    DnsDomainRule, ObjectIdentity,
    RelationRule, SiteMapping, Snapshot, SourceOfTruth, SSHCommand, SSHSession, Suppression,
    SystemAlertIssue, VNetMapping,
)
from ..secrets import targets

API = "plugins-api:netbox_drift-api"


def _url(name):
    return serializers.HyperlinkedIdentityField(view_name=f"{API}:{name}-detail")


class GenericObjectField(serializers.Field):
    """Read-only {id, url, display, object_type} for a generic foreign key."""

    def __init__(self, ct_field, id_field, **kwargs):
        self.ct_field, self.id_field = ct_field, id_field
        kwargs.update(read_only=True, source="*")
        super().__init__(**kwargs)

    def to_representation(self, instance):
        ct_id, obj_id = getattr(instance, f"{self.ct_field}_id"), getattr(instance, self.id_field)
        if not ct_id or not obj_id:
            return None
        # Lists often name the same object on many rows: read each once per response.
        cache = self.context.setdefault("_drift_generic_objects", {})
        if (ct_id, obj_id) not in cache:
            cache[ct_id, obj_id] = self._describe(ContentType.objects.get_for_id(ct_id), obj_id)
        return cache[ct_id, obj_id]

    def _describe(self, ct, obj_id):
        request = self.context.get("request")
        obj = self._visible(ct.model_class(), obj_id, getattr(request, "user", None))
        if obj is None:  # deleted, or not something this user may see
            return {"id": obj_id, "object_type": f"{ct.app_label}.{ct.model}", "display": None}
        url = obj.get_absolute_url() if hasattr(obj, "get_absolute_url") else None
        return {"id": obj.pk, "object_type": f"{ct.app_label}.{ct.model}", "display": str(obj),
                "url": request.build_absolute_uri(url) if request and url else url}


    @staticmethod
    def _visible(model, obj_id, user):
        if model is None:
            return None
        queryset = model._default_manager.all()
        if user is not None:  # without a request (event rules) there is no user to restrict to
            if hasattr(queryset, "restrict"):
                queryset = queryset.restrict(user, "view")
            elif not user.has_perm(get_permission_for_model(model, "view")):
                return None
        return queryset.filter(pk=obj_id).first()


class CredentialTargetMixin:
    """Refuse to send a stored credential somewhere new for a user who may not change it (secrets/targets.py)."""

    credential_field = "credential"

    @staticmethod
    def check_target(user, instance, m2m):
        raise NotImplementedError

    def validate(self, data):
        data = super().validate(data)
        if self.nested:
            return data
        columns = {f.name for f in self.Meta.model._meta.concrete_fields}
        after = copy.copy(self.instance) if self.instance is not None else self.Meta.model()
        for name, value in data.items():
            if name in columns:
                setattr(after, name, value)
        try:
            self.check_target(getattr(self.context.get("request"), "user", None), after, data)
        except DjangoValidationError as exc:
            raise serializers.ValidationError({self.credential_field: exc.messages}) from None
        return data


class DataSourceSerializer(CredentialTargetMixin, NetBoxModelSerializer):
    check_target = staticmethod(targets.check_data_source)
    url = _url("datasource")
    token_set = serializers.SerializerMethodField()

    class Meta:
        model = DataSource
        fields = ("id", "url", "display", "name", "type", "description", "enabled", "priority", "authoritative",
                  "scope_sites", "scope_regions", "scope_tags", "scope_prefixes", "targets_filter", "parameters",
                  "schedule_type", "schedule_interval", "schedule_cron", "concurrency", "timeout", "login_timeout",
                  "credential",
                  "token_set", "token_hint", "token_created", "token_allowed_networks", "last_run", "last_success",
                  "last_error", "consecutive_failures", "next_run", "expect_data_hours", "last_rejected_at",
                  "last_rejected_message", "tags", "custom_fields", "created", "last_updated")
        read_only_fields = ("token_hint", "token_created", "last_run", "last_success", "last_error",
                            "consecutive_failures", "next_run", "last_rejected_at", "last_rejected_message")
        brief_fields = ("id", "url", "display", "name", "type")

    def get_token_set(self, obj):
        return bool(obj.token_hash)


class SiteMappingSerializer(NetBoxModelSerializer):
    url = _url("sitemapping")

    class Meta:
        model = SiteMapping
        fields = ("id", "url", "display", "data_source", "external_id", "external_name", "site", "tags",
                  "custom_fields", "created", "last_updated")
        brief_fields = ("id", "url", "display", "external_id", "site")


class VNetMappingSerializer(NetBoxModelSerializer):
    url = _url("vnetmapping")

    class Meta:
        model = VNetMapping
        fields = ("id", "url", "display", "data_source", "external_id", "external_name", "address_spaces", "vrf",
                  "tags", "custom_fields", "created", "last_updated")
        read_only_fields = ("external_name", "address_spaces")  # from Azure
        brief_fields = ("id", "url", "display", "external_id", "vrf")


class RelationRuleSerializer(NetBoxModelSerializer):
    url = _url("relationrule")

    class Meta:
        model = RelationRule
        fields = ("id", "url", "display", "data_source", "match_on", "pattern", "field", "site", "tenant", "role",
                  "platform", "weight", "description", "tags", "custom_fields", "created", "last_updated")
        brief_fields = ("id", "url", "display", "match_on", "pattern", "field")


class DnsDomainRuleSerializer(NetBoxModelSerializer):
    url = _url("dnsdomainrule")

    class Meta:
        model = DnsDomainRule
        fields = ("id", "url", "display", "data_source", "domain", "prefixes", "ip_ranges", "sites", "weight",
                  "description", "tags", "custom_fields", "created", "last_updated")
        brief_fields = ("id", "url", "display", "domain")

    def validate(self, data):
        data = super().validate(data)
        if self.instance is None and not (data.get("prefixes") or data.get("ip_ranges") or data.get("sites")):
            raise serializers.ValidationError("Pick at least one prefix, IP range or site.")
        return data


class ObjectIdentitySerializer(NetBoxModelSerializer):
    url = _url("objectidentity")
    object_type = ContentTypeField(queryset=ObjectType.objects.all())
    pending = serializers.BooleanField(read_only=True)

    class Meta:
        model = ObjectIdentity
        fields = ("id", "url", "display", "object_type", "object_id", "data_source", "external_id", "pending",
                  "branch_id", "branch_name", "recorded_by", "created", "last_updated")
        read_only_fields = fields
        brief_fields = ("id", "url", "display", "object_type", "object_id", "external_id")


class CredentialSerializer(NetBoxModelSerializer):
    """Secret fields are write-only and never returned."""

    url = _url("credential")
    secret_set = serializers.BooleanField(source="is_set", read_only=True)
    password = serializers.CharField(write_only=True, required=False, allow_blank=True, trim_whitespace=False)
    enable_secret = serializers.CharField(write_only=True, required=False, allow_blank=True, trim_whitespace=False)
    private_key = serializers.CharField(write_only=True, required=False, allow_blank=True, trim_whitespace=False)
    key_passphrase = serializers.CharField(write_only=True, required=False, allow_blank=True, trim_whitespace=False)
    community = serializers.CharField(write_only=True, required=False, allow_blank=True, trim_whitespace=False)
    auth_key = serializers.CharField(write_only=True, required=False, allow_blank=True, trim_whitespace=False)
    priv_key = serializers.CharField(write_only=True, required=False, allow_blank=True, trim_whitespace=False)
    api_key = serializers.CharField(write_only=True, required=False, allow_blank=True, trim_whitespace=False)

    class Meta:
        model = Credential
        fields = ("id", "url", "display", "name", "type", "description", "username", "backend", "options",
                  "vault_name", "vault_secret_name", "vault_secret_version", "rotation_due", "secret_set",
                  "secret_fields_set", "last_used", "last_failure", "last_failure_message", "failure_count",
                  *CredentialTypeChoices.ALL_SECRET_FIELDS, "tags", "custom_fields", "created", "last_updated")
        read_only_fields = ("secret_fields_set", "last_used", "last_failure", "last_failure_message",
                            "failure_count")
        brief_fields = ("id", "url", "display", "name", "type")

    def validate(self, data):
        cred_type = data.get("type") or getattr(self.instance, "type", None)
        allowed = set(CredentialTypeChoices.SECRET_FIELDS.get(cred_type, ()))
        extra = [n for n in CredentialTypeChoices.ALL_SECRET_FIELDS if data.get(n) and n not in allowed]
        if extra:
            raise serializers.ValidationError({n: "Not valid for this credential type." for n in extra})
        # Secret values never reach the model constructor or validation (and so never a change log snapshot). They
        # travel with their own item's data: one serializer validates every item of a list.
        secrets = {n: data.pop(n) for n in CredentialTypeChoices.ALL_SECRET_FIELDS if n in data}
        return {**super().validate(data), "_secrets": secrets}

    def _store(self, instance, secrets):
        from ..secrets import EncryptionError, VaultError, store_secrets, sync_storage

        try:
            if any(secrets.values()):
                store_secrets(instance, secrets, merge=bool(instance.ciphertext))
            else:
                sync_storage(instance)
        except (EncryptionError, VaultError) as exc:
            raise serializers.ValidationError({"secret": str(exc)}) from None

    def create(self, validated_data):
        secrets = validated_data.pop("_secrets", {})
        instance = Credential(**{k: v for k, v in validated_data.items() if k not in ("tags", "custom_fields")})
        self._store(instance, secrets)
        validated_data.update(ciphertext=instance.ciphertext, wrapped_key=instance.wrapped_key,
                              kek_version=instance.kek_version, secret_fields_set=instance.secret_fields_set,
                              vault_secret_version=instance.vault_secret_version)
        return super().create(validated_data)

    def update(self, instance, validated_data):
        secrets = validated_data.pop("_secrets", {})
        # Storage details sent in the same request decide where the secret goes, so apply them first.
        for name in ("type", "backend", "vault_name", "vault_secret_name", "vault_secret_version"):
            if name in validated_data:
                setattr(instance, name, validated_data[name])
        self._store(instance, secrets)
        validated_data.pop("vault_secret_version", None)  # a write moves it back to the latest version
        return super().update(instance, validated_data)


class CredentialAssignmentSerializer(CredentialTargetMixin, NetBoxModelSerializer):
    check_target = staticmethod(targets.check_assignment)
    url = _url("credentialassignment")
    scope_type = ContentTypeField(queryset=ObjectType.objects.all(), required=False, allow_null=True)
    scope = GenericObjectField("scope_type", "scope_id")

    class Meta:
        model = CredentialAssignment
        fields = ("id", "url", "display", "credential", "scope_type", "scope_id", "scope", "device_filter", "priority",
                  "tags", "custom_fields", "created", "last_updated")
        brief_fields = ("id", "url", "display", "credential", "priority")


class SnapshotSerializer(NetBoxModelSerializer):
    url = _url("snapshot")
    data_source = DataSourceSerializer(nested=True, read_only=True)

    class Meta:
        model = Snapshot
        fields = ("id", "url", "display", "data_source", "status", "started", "finished", "collected_at",
                  "schema_version", "idempotency_key", "scope", "complete", "counts", "warnings", "errors",
                  "job_id", "tags", "created", "last_updated")
        read_only_fields = fields
        brief_fields = ("id", "url", "display", "status", "started")


class ObservationSerializer(NetBoxModelSerializer):
    url = _url("observation")
    snapshot = serializers.PrimaryKeyRelatedField(source="in_snapshot", read_only=True)
    matched_object = GenericObjectField("matched_type", "matched_id")

    class Meta:
        model = Observation
        fields = ("id", "url", "display", "snapshot", "obs_type", "natural_key", "key_str", "ref", "parent",
                  "parent_ref", "parent_key", "data", "matched_type", "matched_id", "matched_object", "match_method",
                  "hash", "created")
        read_only_fields = fields
        brief_fields = ("id", "url", "display", "obs_type")


class CheckDefinitionSerializer(NetBoxModelSerializer):
    """
    Built-in checks can be changed, not created or deleted. Writable: enabled, default_severity, scope_filter, the
    'enabled' flag of each entry in fields, and parameters.ignore_regex on the config check (extra lines only; the
    built-in ones always apply). Saving closes open deviations the change stops detecting, as the UI does.
    """

    url = _url("checkdefinition")
    area = serializers.CharField(read_only=True)
    explain = serializers.CharField(read_only=True)

    class Meta:
        model = CheckDefinition
        fields = ("id", "url", "display", "name", "slug", "area", "description", "explain", "object_type", "kind",
                  "fields", "default_severity", "enabled", "builtin", "scope_filter", "parameters",
                  "fix_description", "tags", "custom_fields", "created", "last_updated")
        read_only_fields = ("name", "slug", "description", "object_type", "kind", "builtin", "fix_description")
        brief_fields = ("id", "url", "display", "name", "slug")

    def validate_fields(self, value):
        current = (self.instance.fields or []) if self.instance else []
        strip = [{k: v for k, v in spec.items() if k != "enabled"} for spec in current]
        if not isinstance(value, list) or len(value) != len(current) or                 [{k: v for k, v in (spec if isinstance(spec, dict) else {}).items() if k != "enabled"}
                 for spec in value] != strip:
            raise serializers.ValidationError("Only the 'enabled' flag of each field can be changed. Send the "
                                              "list as read, changing just 'enabled'.")
        return value

    def validate_parameters(self, value):
        value = value or {}
        if self.instance is None or self.instance.object_type != "config":
            if value != (self.instance.parameters if self.instance else {}):
                raise serializers.ValidationError("This check has no settings here.")
            return value
        if set(value) - {"ignore_regex"}:
            raise serializers.ValidationError("Only 'ignore_regex' can be set.")
        return value

    def validate(self, data):
        from ..engine import check_admin

        if self.instance is None:
            raise serializers.ValidationError("Checks are built in and can't be created.")
        # NetBox's validate() writes the new values onto self.instance, so keep the saved state first.
        before = copy.deepcopy(self.instance)
        data = super().validate(data)
        after = copy.deepcopy(before)
        for key, value in data.items():
            if key not in ("tags", "custom_fields"):
                setattr(after, key, value)
        try:
            check_admin.validate_change(after)
        except DjangoValidationError as exc:
            errors = {}
            for key, messages in exc.message_dict.items():
                target = {"scope": "scope_filter", "scope_extra": "scope_filter"}.get(key, key)
                errors.setdefault(target, []).extend(messages)
            raise serializers.ValidationError(errors)
        self._closures = check_admin.pending_closures(before, after)
        return data

    def update(self, instance, validated_data):
        from ..engine import check_admin

        closures = getattr(self, "_closures", None)
        instance = super().update(instance, validated_data)
        if closures is not None and closures.total:
            request = self.context.get("request")
            check_admin.close(closures, instance, getattr(request, "user", None))
        return instance


class ComplianceRuleSerializer(NetBoxModelSerializer):
    url = _url("compliancerule")
    object_type = ContentTypeField(queryset=ObjectType.objects.public())

    class Meta:
        model = ComplianceRule
        fields = ("id", "url", "display", "name", "description", "object_type", "condition_type", "rule", "filter",
                  "parameters", "severity", "message_template", "enabled", "builtin", "tags", "custom_fields",
                  "created", "last_updated")
        read_only_fields = ("builtin",)
        brief_fields = ("id", "url", "display", "name")

    def validate_object_type(self, value):
        """As the form offers. NetBox's ContentTypeField accepts any type, whatever its queryset."""
        if not ObjectType.objects.public().filter(pk=value.pk).exists():
            raise serializers.ValidationError("Rules can't check this object type.")
        return value


class DeviationSerializer(NetBoxModelSerializer):
    url = _url("deviation")
    netbox_object = GenericObjectField("netbox_object_type", "netbox_object_id")
    check_definition = CheckDefinitionSerializer(nested=True, read_only=True)
    can_apply = serializers.BooleanField(read_only=True)
    proposal_digest = serializers.SerializerMethodField()

    class Meta:
        model = Deviation
        fields = ("id", "url", "display", "kind", "status", "severity", "check_definition", "compliance_rule",
                  "object_type", "netbox_object_type", "netbox_object_id", "netbox_object", "observed_key",
                  "field", "name", "message", "message_parts", "field_diffs", "proposed_change", "proposal_digest", "can_apply", "conflicts",
                  "informational", "first_seen", "last_seen", "status_changed", "resolved_at", "occurrences",
                  "reopen_count", "flapping", "data_sources", "observation", "assigned_to", "suppression",
                  "branch_name", "branch_id", "fingerprint", "site", "tenant", "role", "device", "virtual_machine",
                  "tags", "custom_fields", "created", "last_updated")
        # Status changes go through the action endpoints so the event trail is kept.
        read_only_fields = tuple(f for f in fields if f not in ("tags", "custom_fields", "severity"))
        brief_fields = ("id", "url", "display", "kind", "status", "severity")

    def get_proposal_digest(self, obj) -> str:
        """Identifies the fix as it is now: send it with apply to be sure that's the one applied."""
        from ..remediation.apply import proposal_digest

        return proposal_digest(obj) if obj.proposed_change else ""


class DeviationEventSerializer(NetBoxModelSerializer):
    url = _url("deviationevent")

    class Meta:
        model = DeviationEvent
        fields = ("id", "url", "display", "deviation", "event", "time", "user", "note", "data")
        read_only_fields = fields
        brief_fields = ("id", "url", "display", "event", "time")


class SuppressionSerializer(NetBoxModelSerializer):
    url = _url("suppression")
    netbox_object_type = ContentTypeField(queryset=ObjectType.objects.all(), required=False, allow_null=True)
    is_active = serializers.BooleanField(read_only=True)

    class Meta:
        model = Suppression
        fields = ("id", "url", "display", "name", "enabled", "is_active", "kind", "check_definition", "compliance_rule",
                  "object_type",
                  "netbox_object_type", "netbox_object_id", "site", "tag", "field", "key_regex", "reason",
                  "created_by", "expires_at", "tags", "custom_fields", "created", "last_updated")
        read_only_fields = ("created_by",)
        brief_fields = ("id", "url", "display", "name", "is_active")

    def create(self, validated_data):
        request = self.context.get("request")
        if request is not None:
            validated_data["created_by"] = request.user
        return super().create(validated_data)


class AlertRuleSerializer(NetBoxModelSerializer):
    url = _url("alertrule")

    class Meta:
        model = AlertRule
        fields = ("id", "url", "display", "name", "description", "enabled", "min_severity", "kinds", "checks",
                  "data_sources", "sites", "regions", "tenants", "roles", "match_tags", "triggers",
                  "escalation_hours", "mode", "throttle_minutes", "item_cap", "quiet_hours_start", "quiet_hours_end",
                  "schedule", "schedule_time", "schedule_weekday", "schedule_cron", "timezone", "skip_if_empty",
                  "subject_template", "html_template", "text_template", "last_digest_at", "next_digest_at",
                  "last_immediate_at", "tags", "custom_fields", "created", "last_updated")
        read_only_fields = ("last_digest_at", "next_digest_at", "last_immediate_at")
        brief_fields = ("id", "url", "display", "name", "mode")


class AlertRecipientSerializer(NetBoxModelSerializer):
    url = _url("alertrecipient")

    class Meta:
        model = AlertRecipient
        fields = ("id", "url", "display", "rule", "type", "user", "group", "contact", "contact_role", "email",
                  "tags", "custom_fields", "created", "last_updated")
        brief_fields = ("id", "url", "display", "type")


class NotificationLogSerializer(NetBoxModelSerializer):
    url = _url("notificationlog")

    class Meta:
        model = NotificationLog
        fields = ("id", "url", "display", "rule", "recipient", "mode", "deviations", "subject", "sent_at", "status",
                  "attempts", "next_attempt", "error", "created")
        read_only_fields = fields
        brief_fields = ("id", "url", "display", "recipient", "status")


class SystemAlertIssueSerializer(NetBoxModelSerializer):
    url = _url("systemalertissue")

    class Meta:
        model = SystemAlertIssue
        fields = ("id", "url", "display", "category", "credential", "data_source", "target", "detail", "first_seen",
                  "last_seen", "last_notified", "notify_count", "resolved_at", "created")
        read_only_fields = fields
        brief_fields = ("id", "url", "display", "category")


class SourceOfTruthSerializer(NetBoxModelSerializer):
    """Which data source is the source of truth for a data area (edited in Drift settings)."""

    url = _url("sourceoftruth")

    class Meta:
        model = SourceOfTruth
        fields = ("id", "url", "display", "area", "primary", "fallback", "created", "last_updated")
        read_only_fields = fields
        brief_fields = ("id", "url", "display", "area")


class SSHCommandSerializer(serializers.ModelSerializer):
    class Meta:
        model = SSHCommand
        fields = ("sequence", "command", "output", "started", "duration_ms", "error", "truncated")
        read_only_fields = fields


class SSHSessionSerializer(NetBoxModelSerializer):
    """Commands (with their masked output) are included on the detail endpoint only."""

    url = _url("sshsession")
    snapshot = serializers.PrimaryKeyRelatedField(source="in_snapshot", read_only=True)
    commands = serializers.SerializerMethodField()

    class Meta:
        model = SSHSession
        fields = ("id", "url", "display", "data_source", "snapshot", "device", "device_name", "host", "port", "driver",
                  "credential", "credential_name", "username", "purpose", "started", "finished", "status", "error",
                  "command_count", "commands")
        read_only_fields = fields
        brief_fields = ("id", "url", "display", "host", "status")

    def get_commands(self, obj):
        view = self.context.get("view")
        if view is None or getattr(view, "action", None) != "retrieve":
            return None
        return SSHCommandSerializer(obj.commands.all(), many=True).data


class EmailSettingsSerializer(CredentialTargetMixin, NetBoxModelSerializer):
    check_target = staticmethod(targets.check_email_settings)
    credential_field = "password_credential"
    url = _url("emailsettings")

    class Meta:
        model = EmailSettings
        fields = ("id", "url", "display", "mode", "host", "port", "security", "username", "password_credential",
                  "from_address", "from_name", "timeout", "last_updated")
        brief_fields = ("id", "url", "display", "mode")


class DriftSettingsSerializer(NetBoxModelSerializer):
    url = _url("driftsettings")

    class Meta:
        model = DriftSettings
        fields = ("id", "url", "display", "netbox_owned_fields", "show_owned_as_info", "role_patterns",
                  "last_updated")
        brief_fields = ("id", "url", "display")


class RemediationRunSerializer(NetBoxModelSerializer):
    url = _url("remediationrun")
    inputs = serializers.SerializerMethodField()

    class Meta:
        model = RemediationRun
        fields = ("id", "url", "display", "user", "deviations", "target", "branch_id", "branch_name", "dry_run",
                  "status", "inputs", "results", "error", "request_id", "job_id", "started", "finished", "created")
        read_only_fields = fields
        brief_fields = ("id", "url", "display", "status")

    def get_inputs(self, obj) -> dict:
        """The per-fix inputs, without the digests Drift keeps beside them."""
        from ..remediation.apply import REVIEWED

        return {k: v for k, v in (obj.inputs or {}).items() if k != REVIEWED}


# Action payloads ----------------------------------------------------------------------------------------------------

class AcknowledgeSerializer(serializers.Serializer):
    note = serializers.CharField(required=False, allow_blank=True, default="")
    assigned_to = serializers.IntegerField(required=False, allow_null=True)


class DismissSerializer(serializers.Serializer):
    note = serializers.CharField()


class ApplySerializer(serializers.Serializer):
    inputs = serializers.DictField(required=False, default=dict)
    target = serializers.ChoiceField(choices=("live", "branch"), required=False)
    branch_id = serializers.IntegerField(required=False, allow_null=True)
    branch_name = serializers.CharField(required=False, allow_blank=True, default="")
    dry_run = serializers.BooleanField(required=False, default=False)
    digest = serializers.CharField(required=False, allow_blank=True, default="",
                                   help_text="The deviation's proposal_digest as reviewed: refused if it has changed")


class BulkApplySerializer(ApplySerializer):
    digest = None
    deviations = serializers.ListField(child=serializers.IntegerField(), min_length=1)
    inputs = serializers.DictField(child=serializers.DictField(), required=False, default=dict,
                                   help_text="Per-deviation inputs keyed by deviation ID")
    digests = serializers.DictField(child=serializers.CharField(), required=False, default=dict,
                                    help_text="Each deviation's proposal_digest as reviewed, keyed by deviation ID: "
                                              "refused if any has changed or is left out")
