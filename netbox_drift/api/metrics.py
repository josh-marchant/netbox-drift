"""Prometheus text exposition of drift metrics (authenticated with a normal NetBox API token)."""
from django.db.models import Count
from django.http import HttpResponse
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import IsAuthenticated
from rest_framework.views import APIView

from ..models import DataSource, Deviation, NotificationLog, Snapshot


def _escape(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def render_metrics(user=None):
    """Everything, or what `user` may view: each group of metrics follows the view permission on its own model."""
    def visible(model):
        return model.objects.all() if user is None else model.objects.restrict(user, "view")

    deviations, sources = visible(Deviation), visible(DataSource)
    lines = [
        "# HELP netbox_drift_deviations Deviations by status, kind and severity.",
        "# TYPE netbox_drift_deviations gauge",
    ]
    for row in deviations.values("status", "kind", "severity").annotate(n=Count("pk")).order_by():
        lines.append(f'netbox_drift_deviations{{status="{row["status"]}",kind="{row["kind"]}",'
                     f'severity="{row["severity"]}"}} {row["n"]}')
    lines += ["# HELP netbox_drift_deviations_flapping Deviations currently flagged as flapping.",
              "# TYPE netbox_drift_deviations_flapping gauge",
              f"netbox_drift_deviations_flapping {deviations.filter(flapping=True).count()}"]
    lines += ["# HELP netbox_drift_snapshots Snapshots by source and status.", "# TYPE netbox_drift_snapshots gauge"]
    for row in visible(Snapshot).filter(data_source__in=sources).values("data_source__name", "status").annotate(n=Count("pk")).order_by():
        lines.append(f'netbox_drift_snapshots{{source="{_escape(row["data_source__name"])}",'
                     f'status="{row["status"]}"}} {row["n"]}')
    lines += ["# HELP netbox_drift_source_last_success_timestamp_seconds Last successful collection per source.",
              "# TYPE netbox_drift_source_last_success_timestamp_seconds gauge",
              "# HELP netbox_drift_source_consecutive_failures Consecutive failed runs per source.",
              "# TYPE netbox_drift_source_consecutive_failures gauge"]
    for source in sources:
        label = f'source="{_escape(source.name)}",type="{source.type}"'
        if source.last_success:
            lines.append(f"netbox_drift_source_last_success_timestamp_seconds{{{label}}} "
                         f"{int(source.last_success.timestamp())}")
        lines.append(f"netbox_drift_source_consecutive_failures{{{label}}} {source.consecutive_failures}")
    lines += ["# HELP netbox_drift_notifications Alert emails by status.", "# TYPE netbox_drift_notifications gauge"]
    for row in visible(NotificationLog).values("status").annotate(n=Count("pk")).order_by():
        lines.append(f'netbox_drift_notifications{{status="{row["status"]}"}} {row["n"]}')
    return "\n".join(lines) + "\n"


class MetricsView(APIView):
    """Prometheus metrics, limited to what the user may view."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        if not request.user.has_perm("netbox_drift.view_deviation"):
            raise PermissionDenied("Missing permission netbox_drift.view_deviation.")
        return HttpResponse(render_metrics(request.user), content_type="text/plain; version=0.0.4; charset=utf-8")
