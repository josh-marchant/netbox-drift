from django.urls import include, path

from utilities.urls import get_model_urls

from . import views  # noqa: F401  (registers model views)
from .views import checks, collect_now, deviations, discovered, onboarding, operations

app_name = "netbox_drift"


def model_urls(prefix, model):
    return [
        path(f"{prefix}/", include(get_model_urls(app_name, model, detail=False))),
        path(f"{prefix}/<int:pk>/", include(get_model_urls(app_name, model))),
    ]


urlpatterns = [
    path("", operations.OverviewView.as_view(), name="overview"),
    # Deviations and their actions
    path("deviations/review/", deviations.DeviationReviewView.as_view(), name="deviation_review"),
    path("deviations/bulk-suppress/", deviations.DeviationBulkSuppressView.as_view(), name="deviation_bulk_suppress"),
    path("deviations/bulk/<str:action>/", deviations.DeviationBulkActionView.as_view(), name="deviation_bulk_action"),
    path("deviations/<int:pk>/apply/", deviations.DeviationQuickApplyView.as_view(), name="deviation_quick_apply"),
    path("deviations/<int:pk>/suppress/", deviations.DeviationSuppressView.as_view(), name="deviation_suppress"),
    path("suppressions/preview/", deviations.SuppressionPreviewView.as_view(), name="suppression_preview"),
    path("suppressions/<int:pk>/set/<str:action>/", deviations.SuppressionChangeView.as_view(),
         name="suppression_change"),
    path("deviations/<int:pk>/config-diff/", deviations.DeviationConfigDiffView.as_view(),
         name="deviation_configdiff"),
    path("deviations/<int:pk>/action/<str:action>/", deviations.DeviationActionView.as_view(),
         name="deviation_action"),
    *model_urls("deviations", "deviation"),
    # Sources and collection
    path("data-sources/<int:pk>/run/", operations.DataSourceRunView.as_view(), name="datasource_run"),
    path("data-sources/<int:pk>/test/", operations.DataSourceTestView.as_view(), name="datasource_test"),
    path("data-sources/<int:pk>/token/", operations.DataSourceTokenView.as_view(), name="datasource_token"),
    *model_urls("data-sources", "datasource"),
    *model_urls("site-mappings", "sitemapping"),
    *model_urls("relation-rules", "relationrule"),
    *model_urls("dns-domain-rules", "dnsdomainrule"),
    *model_urls("identities", "objectidentity"),
    path("credentials/<int:pk>/test/", operations.CredentialTestView.as_view(), name="credential_test"),
    *model_urls("credentials", "credential"),
    *model_urls("credential-assignments", "credentialassignment"),
    path("snapshots/diff/", operations.SnapshotDiffView.as_view(), name="snapshot_diff"),
    path("snapshots/<int:pk>/reprocess/", operations.SnapshotReprocessView.as_view(), name="snapshot_reprocess"),
    *model_urls("snapshots", "snapshot"),
    *model_urls("observations", "observation"),
    # Checks and rules
    path("checks/<int:pk>/toggle/", checks.CheckToggleView.as_view(), name="checkdefinition_toggle"),
    *model_urls("checks", "checkdefinition"),
    path("compliance-rules/run/", operations.ComplianceRunView.as_view(), name="compliancerule_run"),
    *model_urls("compliance-rules", "compliancerule"),
    *model_urls("suppressions", "suppression"),
    # Alerting
    path("alert-rules/<int:pk>/test/", operations.AlertRuleTestView.as_view(), name="alertrule_test"),
    path("alert-rules/<int:pk>/send-digest/", operations.AlertRuleSendDigestView.as_view(),
         name="alertrule_send_digest"),
    *model_urls("alert-rules", "alertrule"),
    *model_urls("alert-recipients", "alertrecipient"),
    path("notifications/<int:pk>/retry/", operations.NotificationRetryView.as_view(), name="notificationlog_retry"),
    *model_urls("notifications", "notificationlog"),
    *model_urls("system-alert-issues", "systemalertissue"),
    *model_urls("ssh-sessions", "sshsession"),
    *model_urls("remediation-runs", "remediationrun"),
    # Onboarding
    path("collect/<str:kind>/<int:pk>/", collect_now.CollectNowView.as_view(), name="collect_now"),
    path("discovered/", discovered.DiscoveredView.as_view(), name="discovered"),
    path("discovered/address/", discovered.AddByAddressView.as_view(), name="by_address"),
    path("discovered/address/<int:pk>/", discovered.AddByAddressProbeView.as_view(), name="by_address_probe"),
    path("onboarding/address/", onboarding.OnboardByAddressView.as_view(), name="onboarding_address"),
    path("onboarding/address/<int:pk>/", onboarding.OnboardProbeView.as_view(), name="onboarding_probe"),
    path("onboarding/start/<str:kind>/<int:pk>/", onboarding.OnboardingStartView.as_view(), name="onboarding_start"),
    path("onboarding/<int:pk>/collect/", onboarding.OnboardingCollectView.as_view(), name="onboarding_collect"),
    path("onboarding/<int:pk>/close/", onboarding.OnboardingCloseView.as_view(), name="onboarding_close"),
    path("onboarding/<int:pk>/apply/", onboarding.OnboardingApplyView.as_view(), name="onboarding_apply"),
    *model_urls("onboarding", "onboarding"),
    # Settings
    path("settings/", operations.DriftSettingsView.as_view(), name="settings"),
    path("settings/test-alert/<str:kind>/", operations.SystemAlertTestView.as_view(), name="settings_test_alert"),
    path("settings/email/", operations.EmailSettingsView.as_view(), name="emailsettings"),
    path("settings/email/test/", operations.EmailSettingsTestView.as_view(), name="emailsettings_test"),
]
