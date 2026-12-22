"""Dashboard widgets."""
import datetime

from django import forms
from django.db.models import Count, Q
from django.template.loader import render_to_string
from django.utils import timezone

from extras.dashboard.utils import register_widget
from extras.dashboard.widgets import DashboardWidget, WidgetConfigForm

from .choices import DeviationStatusChoices as S, SeverityChoices

OPEN = (S.OPEN, S.ACKNOWLEDGED, S.STALE, S.APPLIED_PENDING)


def _allowed(request, perm="netbox_drift.view_deviation"):
    return request.user.has_perm(perm)


def _no_permission():
    return '<p class="text-muted p-2">You do not have permission to view drift data.</p>'


@register_widget
class OpenDeviationsWidget(DashboardWidget):
    default_title = "Drift: open deviations"
    description = "Open deviations by severity."
    width = 4
    height = 3

    def render(self, request):
        if not _allowed(request):
            return _no_permission()
        from .models import Deviation

        qs = Deviation.objects.restrict(request.user, "view").filter(status__in=OPEN, informational=False)
        counts = dict(qs.values_list("severity").annotate(n=Count("pk")))
        rows = [{"value": value, "label": label, "color": color, "count": counts.get(value, 0)}
                for value, label, color in reversed(SeverityChoices.CHOICES)]
        flapping = qs.filter(flapping=True).count()
        return render_to_string("netbox_drift/widgets/open_deviations.html",
                                {"rows": rows, "total": sum(r["count"] for r in rows), "flapping": flapping})


class NewestConfigForm(WidgetConfigForm):
    limit = forms.IntegerField(min_value=1, max_value=50, initial=10)


@register_widget
class NewestDeviationsWidget(DashboardWidget):
    default_title = "Drift: newest deviations"
    description = "The most recently detected deviations."
    default_config = {"limit": 10}
    width = 6
    height = 4
    ConfigForm = NewestConfigForm

    def render(self, request):
        if not _allowed(request):
            return _no_permission()
        from .models import Deviation

        limit = int((self.config or {}).get("limit") or 10)
        items = Deviation.objects.restrict(request.user, "view").select_related("device", "virtual_machine").filter(status__in=OPEN).order_by("-first_seen")[
            :limit]
        return render_to_string("netbox_drift/widgets/newest_deviations.html", {"items": items})


@register_widget
class SourceHealthWidget(DashboardWidget):
    default_title = "Drift: source health"
    description = "Sources with failed or overdue snapshots, and failed alert emails."
    width = 4
    height = 3

    def render(self, request):
        if not _allowed(request, "netbox_drift.view_datasource"):
            return _no_permission()
        from .models import DataSource, NotificationLog

        now = timezone.now()
        problems = []
        for source in DataSource.objects.restrict(request.user, "view").filter(enabled=True):
            latest = source.snapshots.filter(purpose="full").order_by("-started").first()
            if latest is not None and latest.status == "failed":
                problems.append((source, "Last snapshot failed"))
            elif source.consecutive_failures:
                problems.append((source, f"{source.consecutive_failures} consecutive failure(s)"))
            elif source.is_builtin and source.schedule_type != "manual" and source.next_run and \
                    source.next_run < now - datetime.timedelta(minutes=30):
                problems.append((source, "Overdue"))
            elif not source.is_builtin and latest is not None and latest.started < now - datetime.timedelta(days=2):
                problems.append((source, "No snapshot in 48 hours"))
        failed_mail = NotificationLog.objects.filter(status="failed",
                                                     created__gte=now - datetime.timedelta(days=7)).count()
        return render_to_string("netbox_drift/widgets/source_health.html",
                                {"problems": problems, "failed_mail": failed_mail})


@register_widget
class DriftTrendWidget(DashboardWidget):
    default_title = "Drift: 30-day trend"
    description = "Open deviations per day over the last 30 days."
    width = 8
    height = 3

    def render(self, request):
        if not _allowed(request):
            return _no_permission()
        return render_to_string("netbox_drift/widgets/trend.html", {"points": trend_points(request.user)})


def trend_points(user=None, days=30):
    from .models import Deviation

    qs = Deviation.objects.all() if user is None else Deviation.objects.restrict(user, "view")
    qs = qs.filter(informational=False)
    today = timezone.now().replace(hour=23, minute=59, second=59, microsecond=0)
    points = []
    for offset in range(days - 1, -1, -1):
        day_end = today - datetime.timedelta(days=offset)
        count = qs.filter(first_seen__lte=day_end).filter(
            Q(resolved_at__isnull=True) | Q(resolved_at__gt=day_end)).exclude(
            status__in=(S.DISMISSED, S.SUPPRESSED, S.APPLIED), status_changed__lte=day_end).count()
        points.append({"date": day_end.date(), "count": count})
    peak = max((p["count"] for p in points), default=0) or 1
    for p in points:
        p["height"] = int(p["count"] * 100 / peak)
    return points
