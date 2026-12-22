"""Shared collector framework. Built-in collectors produce the same envelope external collectors push."""
import datetime
import logging

from django.contrib.contenttypes.models import ContentType
from django.utils import timezone

from ..constants import SCHEMA_VERSION


class CollectorError(Exception):
    """A failure that should be reported on the snapshot (message must not contain secrets)."""


class AuthenticationFailed(CollectorError):
    pass


class DependencyMissing(CollectorError):
    pass


class Collector:
    """Subclasses implement connect(), collect() and to_observations()."""

    extra = None  # pip extra providing the collector's libraries
    # True when the collector logs in to NetBox devices one by one, so an onboarding run just targets that device.
    # Otherwise (controller sources) the run collects as usual and keeps only the onboarded object's observations.
    TARGETS_DEVICES = False
    # Observation type -> data area (netbox_drift.domains). Decides which "source of truth" choice applies.
    DATA_AREAS = {}

    @classmethod
    def area_for(cls, obs_type, data=None):
        """The data area of an observation. Override when it depends on the object, not only its type."""
        return cls.DATA_AREAS.get(obs_type)

    def __init__(self, data_source, logger=None):
        self.source = data_source
        self.logger = logger or logging.getLogger(f"netbox_drift.collectors.{type(self).__name__}")
        self.errors = []
        self.warnings = []
        self.failed_targets = []
        self.credentials_used = {}  # credential pk -> (ok, message)
        self.only = None  # onboarding: the one NetBox device or VM to collect (collectors/onboarding.py)

    # Interface ----------------------------------------------------------------------------------------------------
    def connect(self):
        raise NotImplementedError

    def collect(self):
        raise NotImplementedError

    def to_observations(self, raw):
        raise NotImplementedError

    def scope(self):
        return {"complete": True}

    def close(self):
        pass

    def test_connection(self):
        """Returns (ok, message). Never includes secrets."""
        try:
            self.connect()
            return True, "Connection succeeded."
        except CollectorError as exc:
            return False, str(exc)
        finally:
            self.close()

    # Driver ---------------------------------------------------------------------------------------------------------
    def run(self):
        started = timezone.now()
        try:
            self.connect()
            raw = self.collect()
            observations = self.to_observations(raw)
        finally:
            self.close()
        scope = self.scope()
        if self.failed_targets:
            scope["failed_targets"] = sorted(set(self.failed_targets))
        prefix = "builtin"
        if self.only is not None:
            from .onboarding import object_ref, restrict

            if not self.TARGETS_DEVICES:
                observations = restrict(observations, self.only)
            # Never complete: see ingestion/loader.create_snapshot.
            scope["complete"] = False
            scope["onboarding"] = object_ref(self.only)
            prefix = "builtin-onboard"
        return {
            "schema_version": SCHEMA_VERSION,
            "idempotency_key": f"{prefix}-{self.source.pk}-{started:%Y%m%dT%H%M%S%f}",
            "collected_at": timezone.now().astimezone(datetime.timezone.utc).isoformat(),
            "scope": scope,
            "observations": observations,
            "collector": {"type": self.source.type, "started": started.isoformat()},
        }

    def note_credential(self, credential, ok, message=""):
        if credential is not None:
            self.credentials_used[credential.pk] = (ok, message)

    @staticmethod
    def require(module, extra):
        import importlib

        try:
            return importlib.import_module(module)
        except ImportError:
            raise DependencyMissing(f"'{module}' is not installed. Install netbox-drift[{extra}].") from None


class DeviceTargetsMixin:
    """Collectors whose targets are NetBox devices, chosen by the source's targets filter and scope."""

    TARGETS_DEVICES = True

    def target_queryset(self):
        from dcim.filtersets import DeviceFilterSet
        from dcim.models import Device

        qs = Device.objects.select_related("platform", "primary_ip4", "primary_ip6", "oob_ip", "site", "role",
                                            "virtual_chassis")
        only = getattr(self, "only", None)
        if only is not None:
            # Onboarding: just this device, or its whole stack (one session covers every member). The targets filter
            # and scope are not applied: onboarding checks coverage first and says when scheduled runs would skip it.
            if not isinstance(only, Device):
                raise CollectorError(f"This source collects devices; {only} is not a device.")
            if only.virtual_chassis_id:
                return qs.filter(virtual_chassis_id=only.virtual_chassis_id)
            return qs.filter(pk=only.pk)
        params = dict(self.source.targets_filter or {})
        if params:
            from ..filtersets import filter_data

            filterset = DeviceFilterSet(filter_data(params), qs)
            if not filterset.is_valid():
                raise CollectorError(f"Invalid targets filter: {filterset.errors.as_text()}")
            qs = filterset.qs
        return self.source.devices_in_scope(qs)


# Credentials ------------------------------------------------------------------------------------------------------

class CredentialResolver:
    """
    Credentials assigned to a device: most specific assignment first (device > virtual chassis > tag > device filter >
    platform > role > site > region), then priority. Only credentials whose assignment covers the device are ever
    returned; there is no fallback.
    """

    def __init__(self, data_source, types):
        from ..models import CredentialAssignment

        self.source = data_source
        self.types = set(types)
        self.assignments = list(
            CredentialAssignment.objects.filter(credential__type__in=self.types)
            .select_related("credential", "scope_type")
        )
        self._filter_devices = {}  # assignment pk -> pks of the devices its filter matches (read once)

    def _filter_matches(self, assignment, device):
        if assignment.pk not in self._filter_devices:
            devices = assignment.matching_devices()
            self._filter_devices[assignment.pk] = set(devices.values_list("pk", flat=True)) \
                if devices is not None else set()
        return device.pk in self._filter_devices[assignment.pk]

    def _matches(self, assignment, device):
        label = assignment.scope_label
        sid = assignment.scope_id
        if assignment.is_filter:
            return device is not None and self._filter_matches(assignment, device)
        if label == "dcim.device":
            return device is not None and device.pk == sid
        if label == "dcim.virtualchassis":
            return device is not None and device.virtual_chassis_id == sid
        if label == "extras.tag":
            return device is not None and sid in self._tag_ids(device)
        if label == "dcim.platform":
            return device is not None and device.platform_id == sid
        if label == "dcim.devicerole":
            return device is not None and device.role_id == sid
        if label == "dcim.site":
            return device is not None and device.site_id == sid
        if label == "dcim.region":
            return device is not None and sid in self._region_ids(device)
        return False

    def _tag_ids(self, device):
        if not hasattr(device, "_drift_tag_ids"):
            device._drift_tag_ids = set(device.tags.values_list("pk", flat=True))
        return device._drift_tag_ids

    def _region_ids(self, device):
        if not hasattr(device, "_drift_region_ids"):
            region = device.site.region if device.site_id and device.site.region_id else None
            device._drift_region_ids = set(region.get_ancestors(include_self=True).values_list("pk", flat=True)) \
                if region else set()
        return device._drift_region_ids

    def assignments_for(self, device, types=None):
        """The assignments that cover the device, in the order their credentials are tried."""
        if device is None:
            return []
        wanted = set(types or self.types)
        matches = [a for a in self.assignments if a.credential.type in wanted and self._matches(a, device)]
        matches.sort(key=lambda a: (a.specificity, a.priority, a.pk))
        return matches

    def for_device(self, device, types=None):
        ordered = []
        for assignment in self.assignments_for(device, types):
            if assignment.credential not in ordered:
                ordered.append(assignment.credential)
        return ordered


def record_credential_health(collector):
    """Update last-used/failure counters and raise a compliance deviation after repeated authentication failures."""
    from ..models import Credential

    for pk, (ok, message) in collector.credentials_used.items():
        credential = Credential.objects.filter(pk=pk).first()
        if credential is None:
            continue
        credential.record_use(ok, message)
        credential.refresh_from_db()
        _credential_deviation(credential)


def _credential_deviation(credential):
    from ..choices import DeviationKindChoices, SeverityChoices
    from ..choices import DeviationStatusChoices as S
    from ..engine import lifecycle
    from ..engine import messages as msg
    from ..engine.checks import Detection
    from ..models import Deviation, make_fingerprint

    key = f"credential|{credential.pk}"
    fingerprint = make_fingerprint(DeviationKindChoices.COMPLIANCE, "credential", key, "auth_failures")
    if credential.failure_count >= 3:
        lifecycle.record(Detection(
            kind=DeviationKindChoices.COMPLIANCE, object_type="credential", key_str=key, field="auth_failures",
            name=f"Credential {credential.name}", severity=SeverityChoices.HIGH,
            field_diffs={"failures": {"label": "Consecutive failures", "observed": credential.failure_count,
                                      "documented": 0}},
            parts=msg.parts(f"Credential '{credential.name}' failed {credential.failure_count} times in a row",
                            [msg.line("Last error", credential.last_failure_message)]),
        ))
    else:
        for deviation in Deviation.objects.filter(fingerprint=fingerprint, status__in=S.ACTIVE):
            lifecycle.resolve(deviation, note="Credential authenticated successfully.")


def content_type_for(label):
    app_label, model = label.split(".")
    return ContentType.objects.get_by_natural_key(app_label, model)
