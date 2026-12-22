"""Background jobs. Everything heavy runs here, never in a web request."""
import datetime
import logging

from django.db.models import Q
from django.utils import timezone

from netbox.jobs import JobRunner, system_job

from .branching import on_main
from .choices import DataSourceTypeChoices, ScheduleTypeChoices, SnapshotPurposeChoices, SnapshotStatusChoices
from .constants import COLLECT_QUEUE, plugin_setting
from .secrets.masking import SecretMaskingFilter, install_log_filter

logger = logging.getLogger("netbox_drift.jobs")


class FormatMessageFilter(logging.Filter):
    """
    NetBox's job log stores `record.msg` as is, without its arguments, so "%s: %s" would show literally. Merge the
    arguments into the message before the job log handler sees it.
    """

    def filter(self, record):
        if record.args:
            try:
                record.msg, record.args = record.getMessage(), ()
            except Exception:  # a malformed call: keep the template rather than lose the entry
                pass
        return True


class DriftJob(JobRunner):
    """Base: masks secrets in job logs and always runs against main (never inside a branch)."""

    class Meta:
        name = "Drift job"

    def __init__(self, job):
        super().__init__(job)
        install_log_filter()
        self.logger.addFilter(FormatMessageFilter())
        self.logger.addFilter(SecretMaskingFilter())

    @classmethod
    def handle(cls, job, *args, **kwargs):
        with on_main():
            return super().handle(job, *args, **kwargs)


class ProcessSnapshotJob(DriftJob):
    class Meta:
        name = "Drift: process snapshot"

    def run(self, snapshot_id=None, *args, **kwargs):
        from .engine.processing import fail_snapshot, process_snapshot
        from .models import Snapshot

        snapshot = Snapshot.objects.select_related("data_source").get(pk=snapshot_id or self.job.object_id)
        if snapshot.status not in (SnapshotStatusChoices.QUEUED, SnapshotStatusChoices.PROCESSING):
            self.logger.warning("Snapshot %s is %s; nothing to do.", snapshot.pk, snapshot.status)
            return
        try:
            counts = process_snapshot(snapshot, self.logger)
        except Exception as exc:
            fail_snapshot(snapshot, f"Processing failed: {type(exc).__name__}: {exc}")
            raise
        self.job.data = counts


class CollectJob(DriftJob):
    """Runs a built-in collector on the dedicated collect queue, then queues snapshot processing."""

    class Meta:
        name = "Drift: collect"

    @classmethod
    def enqueue_for(cls, data_source, user=None, schedule_at=None):
        extra = {}
        if data_source.type in DataSourceTypeChoices.TARGETED + DataSourceTypeChoices.PREFIX_TARGETED:
            # Collectors that visit many devices or addresses with long timeouts can outlast RQ's default limit: each
            # sizes its own from the source's settings.
            from .collectors import collector_class

            extra["job_timeout"] = collector_class(data_source.type).time_limit(data_source)
        return cls.enqueue(instance=data_source, user=user, schedule_at=schedule_at, queue_name=COLLECT_QUEUE,
                           data_source_id=data_source.pk, **extra)

    def run(self, data_source_id=None, *args, **kwargs):
        from .collectors import run_collector
        from .models import DataSource

        source = DataSource.objects.get(pk=data_source_id or self.job.object_id)
        if not source.enabled:
            self.logger.warning("%s is disabled; skipping.", source)
            return
        if not source.is_builtin:
            # E.g. a job re-run from NetBox's job list, or a source changed to a push type after it was queued.
            self.logger.warning("%s pushes its data through the ingestion API; there is nothing to collect.", source)
            return
        snapshot = run_collector(source, self.logger)
        self.job.data = {"snapshot_id": snapshot.pk if snapshot else None}


class OnboardJob(DriftJob):
    """
    One onboarding round: collect a device or VM now from each source covering it, and process the snapshots. Its
    own name, so the scheduler never mistakes it for a source's full run (see SchedulerJob).
    """

    class Meta:
        name = "Drift: onboard"

    def run(self, onboarding_id=None, *args, **kwargs):
        from .engine.onboarding import run_round
        from .models import Onboarding

        session = Onboarding.objects.filter(pk=onboarding_id).first()
        if session is None or session.object is None:
            self.logger.warning("Onboarding %s no longer exists; nothing to do.", onboarding_id)
            return
        if not session.is_active:
            self.logger.warning("%s is %s; nothing to do.", session, session.get_status_display())
            return
        try:
            run_round(session, self.logger)
        except Exception as exc:
            from .choices import OnboardingStatusChoices

            session.status, session.error = OnboardingStatusChoices.FAILED, f"{type(exc).__name__}: {exc}"[:1000]
            session.save(update_fields=["status", "error"])
            raise
        self.job.data = {"round": session.round, "status": session.status, "results": session.results}


class CollectObjectJob(DriftJob):
    """
    Collect now: one device or VM, from each source covering it, processed at once (engine/collect_now.py). Its own
    name, so the scheduler never mistakes it for a source's full run (see SchedulerJob).
    """

    class Meta:
        name = "Drift: collect one object"

    def run(self, object_type=None, object_id=None, extra_source_ids=(), after_run=None, *args, **kwargs):
        from .engine.collect_now import run_collection
        from .engine.proposals import get_model

        obj = get_model(object_type).objects.filter(pk=object_id).first() if object_type else None
        if obj is None:
            self.logger.warning("%s %s no longer exists; nothing to collect.", object_type, object_id)
            self.job.data = {"error": "It no longer exists.", "results": [], "after_run": after_run}
            return
        self.job.data = run_collection(obj, extra_source_ids or (), self.logger, after_run=after_run)


class ProbeJob(DriftJob):
    """
    Onboard by address: log in to an address with one credential, the way a source collects, and keep what the
    device reports (facts, management interface) for the confirm page. Nothing is written to NetBox.
    """

    class Meta:
        name = "Drift: probe address"

    def run(self, source_id=None, credential_id=None, address="", platform_id=None, *args, **kwargs):
        from dcim.models import Platform

        from .engine.by_address import ProbeError, probe
        from .models import Credential, DataSource

        inputs = {"source_id": source_id, "credential_id": credential_id, "address": address,
                  "platform_id": platform_id}
        source = DataSource.objects.filter(pk=source_id).first()
        credential = Credential.objects.filter(pk=credential_id).first()
        platform = Platform.objects.filter(pk=platform_id).first() if platform_id else None
        try:
            if source is None or credential is None:
                raise ProbeError("The data source or credential no longer exists.")
            self.logger.info("Logging in to %s with %s (%s).", address, credential, source)
            result = probe(source, address, credential, platform)
        except ProbeError as exc:
            self.logger.warning("%s: %s", address, exc)
            self.job.data = {"inputs": inputs, "error": str(exc)}
            return
        self.logger.info("%s answered: %s %s, serial %s.", address, result["vendor"], result["model"] or "?",
                         result["serial"] or "?")
        self.job.data = {"inputs": inputs, "result": result}


class ComplianceJob(DriftJob):
    class Meta:
        name = "Drift: compliance rules"

    def run(self, rule_ids=None, *args, **kwargs):
        from .engine.compliance import evaluate_all

        total = evaluate_all(rule_ids, logger=self.logger)
        self.job.data = total.summary()
        if total.alertable:
            from .alerts.dispatch import schedule_immediate

            schedule_immediate()


def collector_due(source, now):
    if not source.enabled or not source.is_builtin or source.schedule_type == ScheduleTypeChoices.MANUAL:
        return False
    if source.next_run is None:
        return True
    return source.next_run <= now


def next_run_after(source, now):
    if source.schedule_type == ScheduleTypeChoices.INTERVAL and source.schedule_interval:
        return now + datetime.timedelta(minutes=source.schedule_interval)
    if source.schedule_type == ScheduleTypeChoices.CRON and source.schedule_cron:
        from croniter import croniter

        return croniter(source.schedule_cron, now).get_next(datetime.datetime)
    return None


@system_job(interval=5)
class SchedulerJob(DriftJob):
    """Every 5 minutes: start due collectors, dispatch immediate alerts and due digests, retry failed sends."""

    class Meta:
        name = "Drift: scheduler"

    def run(self, *args, **kwargs):
        from core.models import Job

        from .alerts.dispatch import dispatch_due
        from .engine import lifecycle
        from .models import DataSource

        now = timezone.now()
        for source in DataSource.objects.filter(enabled=True).exclude(schedule_type=ScheduleTypeChoices.MANUAL):
            if not collector_due(source, now):
                continue
            running = Job.objects.filter(name=CollectJob.name, object_id=source.pk,
                                         status__in=("pending", "scheduled", "running")).exists()
            if not running:
                CollectJob.enqueue_for(source)
                self.logger.info("Queued collection for %s", source)
            DataSource.objects.filter(pk=source.pk).update(next_run=next_run_after(source, now))
        lifecycle.refresh_suppressions()
        summary = dispatch_due(now, self.logger)
        from .alerts.system import dispatch_system

        summary["system"] = dispatch_system(now, self.logger)  # credential reminders and data source errors
        self.job.data = summary


@system_job(interval=24 * 60)
class MaintenanceJob(DriftJob):
    """Daily: retention pruning, flap flag refresh, compliance rules and branch merge tracking."""

    class Meta:
        name = "Drift: maintenance"

    def run(self, *args, **kwargs):
        from .branching import sync_branch_states
        from .engine import lifecycle
        from .collectors.session_log import prune_sessions
        from .models import NotificationLog, Observation, Snapshot, SystemAlertIssue

        days = int(plugin_setting("retention_days") or 30)
        cutoff = timezone.now() - datetime.timedelta(days=days)
        old = Snapshot.objects.filter(started__lt=cutoff).exclude(
            status__in=(SnapshotStatusChoices.OPEN, SnapshotStatusChoices.QUEUED, SnapshotStatusChoices.PROCESSING))
        # Keep the latest snapshot per source so snapshot diffs and multi-source comparison still work.
        keep = set()
        for source_id in old.values_list("data_source_id", flat=True).distinct():
            latest = Snapshot.objects.filter(data_source_id=source_id, status=SnapshotStatusChoices.COMPLETED,
                                             purpose=SnapshotPurposeChoices.FULL) \
                .order_by("-started").values_list("pk", flat=True).first()
            if latest:
                keep.add(latest)
        old = old.exclude(pk__in=keep)
        observations = Observation.objects.filter(in_snapshot__in=old).count()
        deleted, _ = old.delete()
        deviations_pruned = lifecycle.prune_resolved()
        logs, _ = NotificationLog.objects.filter(created__lt=timezone.now() - datetime.timedelta(days=max(days, 90))) \
            .delete()
        issues, _ = SystemAlertIssue.objects.filter(
            resolved_at__lt=timezone.now() - datetime.timedelta(days=max(days, 90))).delete()
        ssh_pruned = prune_sessions()
        cleared = lifecycle.refresh_flapping()
        branches = sync_branch_states()
        from .engine import identity

        identities = {**identity.sync_pending(), "orphans_removed": identity.sweep()}
        ComplianceJob.enqueue()
        self.job.data = {"snapshots_pruned": deleted, "observations_pruned": observations,
                         "deviations_pruned": deviations_pruned,
                         "notification_logs_pruned": logs, "alert_issues_pruned": issues,
                         "ssh_sessions_pruned": ssh_pruned,
                         "flapping_cleared": cleared, "branches": branches, "identities": identities}
        self.logger.info("Maintenance complete: %s", self.job.data)


class ImmediateAlertJob(DriftJob):
    class Meta:
        name = "Drift: immediate alerts"

    def run(self, *args, **kwargs):
        from .alerts.dispatch import dispatch_immediate

        self.job.data = dispatch_immediate(timezone.now(), self.logger)


class RemediationJob(DriftJob):
    """Large or branch-targeted applies, still started by a user click."""

    class Meta:
        name = "Drift: apply fixes"

    @classmethod
    def handle(cls, job, *args, **kwargs):
        # Branch targets activate their own branch inside the run; do not force main here.
        return JobRunner.handle.__func__(cls, job, *args, **kwargs)

    def run(self, run_id=None, onboarding_id=None, check_after=False, *args, **kwargs):
        from .models import Onboarding, RemediationRun
        from .remediation.apply import execute_run

        run = RemediationRun.objects.get(pk=run_id)
        execute_run(run, logger=self.logger)
        self.job.data = {"status": run.status, "results": len(run.results or {})}
        if check_after:  # collect what it changed again, as the review page does for runs it applies itself
            from .engine.collect_now import after_apply as check_result

            with on_main():
                check_result(run, run.user)
        # Applied from an onboarding session: a live apply collects the object again (as the review page does for
        # runs that don't go to the background).
        session = Onboarding.objects.filter(pk=onboarding_id).first() if onboarding_id else None
        if session is not None and session.is_active:
            from .engine.onboarding import after_apply

            with on_main():
                after_apply(session, run, run.user)


def queue_due_digests_filter(now):
    return Q(next_digest_at__isnull=True) | Q(next_digest_at__lte=now)
