"""How often a data source runs, and when it is past due (system alerts and the Discovered page)."""
import datetime

from ..choices import ScheduleTypeChoices

# A scheduled source is overdue once it has missed two runs, plus this margin.
OVERDUE_MARGIN = datetime.timedelta(minutes=30)


def schedule_period(source, now):
    """The time between two scheduled runs; None without a (valid) schedule."""
    if source.schedule_type == ScheduleTypeChoices.INTERVAL and source.schedule_interval:
        return datetime.timedelta(minutes=source.schedule_interval)
    if source.schedule_type == ScheduleTypeChoices.CRON and source.schedule_cron:
        from croniter import croniter

        try:
            it = croniter(source.schedule_cron, now)
            first = it.get_next(datetime.datetime)
            return it.get_next(datetime.datetime) - first
        except (ValueError, KeyError):
            return None
    return None


def overdue_after(period):
    return 2 * period + OVERDUE_MARGIN
