from django.urls import path

from netbox.api.routers import NetBoxRouter

from . import ingest, metrics, views

app_name = "netbox_drift-api"

router = NetBoxRouter()
router.register("data-sources", views.DataSourceViewSet)
router.register("site-mappings", views.SiteMappingViewSet)
router.register("virtual-networks", views.VNetMappingViewSet)
router.register("relation-rules", views.RelationRuleViewSet)
router.register("dns-domain-rules", views.DnsDomainRuleViewSet)
router.register("identities", views.ObjectIdentityViewSet)
router.register("credentials", views.CredentialViewSet)
router.register("credential-assignments", views.CredentialAssignmentViewSet)
router.register("snapshots", views.SnapshotViewSet)
router.register("observations", views.ObservationViewSet)
router.register("checks", views.CheckDefinitionViewSet)
router.register("compliance-rules", views.ComplianceRuleViewSet)
router.register("deviations", views.DeviationViewSet)
router.register("deviation-events", views.DeviationEventViewSet)
router.register("suppressions", views.SuppressionViewSet)
router.register("alert-rules", views.AlertRuleViewSet)
router.register("alert-recipients", views.AlertRecipientViewSet)
router.register("notifications", views.NotificationLogViewSet)
router.register("system-alert-issues", views.SystemAlertIssueViewSet)
router.register("ssh-sessions", views.SSHSessionViewSet)
router.register("sources-of-truth", views.SourceOfTruthViewSet)
router.register("remediation-runs", views.RemediationRunViewSet)
router.register("email-settings", views.EmailSettingsViewSet)
router.register("settings", views.DriftSettingsViewSet)

urlpatterns = [
    path("ingest/", ingest.IngestView.as_view(), name="ingest"),
    path("ingest/schema/", ingest.SchemaView.as_view(), name="ingest-schema"),
    path("ingest/snapshots/", ingest.ChunkedOpenView.as_view(), name="ingest-snapshots"),
    path("ingest/snapshots/<int:pk>/", ingest.SnapshotStatusView.as_view(), name="ingest-snapshot"),
    path("ingest/snapshots/<int:pk>/observations/", ingest.ChunkedObservationsView.as_view(),
         name="ingest-observations"),
    path("ingest/snapshots/<int:pk>/commit/", ingest.ChunkedCommitView.as_view(), name="ingest-commit"),
    path("metrics/", metrics.MetricsView.as_view(), name="metrics"),
    *router.urls,
]
