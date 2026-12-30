"""Built-in collectors. Their output goes through the same snapshot pipeline as external data."""
from django.utils import timezone

from ..choices import DataSourceTypeChoices
from ..secrets.masking import sanitise
from .base import Collector, CollectorError, record_credential_health
from .session_log import save_sessions


# Built-in collector types -> class (imported on first use, so optional libraries stay optional).
_REGISTRY = {
    DataSourceTypeChoices.DEVICES: "netbox_drift.collectors.devices.DeviceCollector",
    DataSourceTypeChoices.VCENTER: "netbox_drift.collectors.vcenter.VCenterCollector",
    DataSourceTypeChoices.MERAKI: "netbox_drift.collectors.meraki.MerakiCollector",
    DataSourceTypeChoices.IDRAC: "netbox_drift.collectors.idrac.IdracCollector",
    DataSourceTypeChoices.AZURE: "netbox_drift.collectors.azure.AzureCollector",
    DataSourceTypeChoices.ADDRESSES: "netbox_drift.collectors.addresses.IpAddressCollector",
}


def register_collector(source_type, dotted_path):
    """Add a collector type: its DATA_AREAS make it a source-of-truth choice."""
    _REGISTRY[source_type] = dotted_path


def collector_class(source_type):
    from django.utils.module_loading import import_string

    path = _REGISTRY.get(source_type)
    if path is None:
        raise CollectorError("External sources push data through the ingestion API; there is nothing to run.")
    return import_string(path)


def run_collector(source, logger=None, only=None):
    """
    Collect, store a snapshot and queue processing. Returns the snapshot (or None on failure).

    With `only` (a NetBox device or VM), this is an onboarding run: just that object is collected, into an incomplete
    onboarding snapshot. It isn't queued for processing (the onboarding job processes it at once) and it leaves the
    source's run history alone: last run, last error and failure count describe its full runs.
    """
    from ..choices import SnapshotPurposeChoices
    from ..ingestion.loader import IngestError, create_snapshot, queue_processing
    from ..models import DataSource, Snapshot

    collector = collector_class(source.type)(source, logger)
    collector.only = only
    onboarding = only is not None
    now = timezone.now()
    if not onboarding:
        DataSource.objects.filter(pk=source.pk).update(last_run=now)
    try:
        envelope = collector.run()
    except Exception as exc:
        message = sanitise(str(exc) if isinstance(exc, CollectorError) else f"{type(exc).__name__}: {exc}")[:500]
        record_credential_health(collector)
        scope = {}
        if onboarding:
            from .onboarding import object_ref

            try:
                scope = {"onboarding": object_ref(only)}
            except CollectorError:
                scope = {}
        snapshot = Snapshot.objects.create(
            data_source=source, status="failed", finished=timezone.now(),
            errors=[{"pointer": "", "message": message}], warnings=collector.warnings[:500], complete=False,
            scope=scope, purpose=SnapshotPurposeChoices.ONBOARDING if onboarding else SnapshotPurposeChoices.FULL,
            idempotency_key=f"builtin-{'onboard-' if onboarding else ''}failed-{source.pk}-{now:%Y%m%dT%H%M%S%f}")
        save_sessions(getattr(collector, "session_logs", []), source, snapshot)
        if not onboarding:
            DataSource.objects.filter(pk=source.pk).update(last_error=message,
                                                           consecutive_failures=source.consecutive_failures + 1)
        if logger:
            logger.error("Collection failed for %s: %s", source, message)
        return snapshot
    record_credential_health(collector)
    try:
        snapshot, _ = create_snapshot(source, envelope)
    except IngestError as exc:
        save_sessions(getattr(collector, "session_logs", []), source)
        message = f"Collector produced invalid data: {exc}"
        if not onboarding:
            DataSource.objects.filter(pk=source.pk).update(last_error=message[:500],
                                                           consecutive_failures=source.consecutive_failures + 1)
        raise CollectorError(message) from None
    if collector.warnings or collector.errors:
        snapshot.warnings = (snapshot.warnings or []) + collector.warnings[:500]
        snapshot.errors = collector.errors[:500]
        snapshot.save(update_fields=["warnings", "errors"])
    save_sessions(getattr(collector, "session_logs", []), source, snapshot)
    if not onboarding:
        DataSource.objects.filter(pk=source.pk).update(last_error="", consecutive_failures=0)
        queue_processing(snapshot)
    if logger:
        logger.info("Collected %d observations from %s into snapshot %s (%d target(s) failed)",
                    len(envelope.get("observations", [])), source, snapshot.pk, len(collector.failed_targets))
    return snapshot


def test_connection(source):
    try:
        return collector_class(source.type)(source).test_connection()
    except CollectorError as exc:
        return False, str(exc)
    except Exception as exc:
        return False, sanitise(f"{type(exc).__name__}: {exc}")[:300]


__all__ = ("Collector", "CollectorError", "collector_class", "register_collector", "run_collector",
           "test_connection")
