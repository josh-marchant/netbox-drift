import strawberry
import strawberry_django

from .types import (
    DriftAlertRecipientType, DriftAlertRuleType, DriftCheckDefinitionType, DriftComplianceRuleType,
    DriftCredentialAssignmentType, DriftCredentialType, DriftDataSourceType, DriftDeviationEventType,
    DriftDeviationType, DriftEmailSettingsType, DriftNotificationLogType, DriftObservationType,
    DriftDnsDomainRuleType, DriftObjectIdentityType, DriftRelationRuleType, DriftRemediationRunType, DriftSettingsType,
    DriftSiteMappingType, DriftSnapshotType,
    DriftSuppressionType, DriftSystemAlertIssueType, DriftVNetMappingType,
)


@strawberry.type(name="Query")
class DriftQuery:
    drift_data_source: DriftDataSourceType = strawberry_django.field()
    drift_data_source_list: list[DriftDataSourceType] = strawberry_django.field()
    drift_site_mapping: DriftSiteMappingType = strawberry_django.field()
    drift_site_mapping_list: list[DriftSiteMappingType] = strawberry_django.field()
    drift_vnet_mapping: DriftVNetMappingType = strawberry_django.field()
    drift_vnet_mapping_list: list[DriftVNetMappingType] = strawberry_django.field()
    drift_relation_rule: DriftRelationRuleType = strawberry_django.field()
    drift_relation_rule_list: list[DriftRelationRuleType] = strawberry_django.field()
    drift_dns_domain_rule: DriftDnsDomainRuleType = strawberry_django.field()
    drift_dns_domain_rule_list: list[DriftDnsDomainRuleType] = strawberry_django.field()
    drift_object_identity: DriftObjectIdentityType = strawberry_django.field()
    drift_object_identity_list: list[DriftObjectIdentityType] = strawberry_django.field()
    drift_credential: DriftCredentialType = strawberry_django.field()
    drift_credential_list: list[DriftCredentialType] = strawberry_django.field()
    drift_credential_assignment: DriftCredentialAssignmentType = strawberry_django.field()
    drift_credential_assignment_list: list[DriftCredentialAssignmentType] = strawberry_django.field()
    drift_snapshot: DriftSnapshotType = strawberry_django.field()
    drift_snapshot_list: list[DriftSnapshotType] = strawberry_django.field()
    drift_observation: DriftObservationType = strawberry_django.field()
    drift_observation_list: list[DriftObservationType] = strawberry_django.field()
    drift_check: DriftCheckDefinitionType = strawberry_django.field()
    drift_check_list: list[DriftCheckDefinitionType] = strawberry_django.field()
    drift_compliance_rule: DriftComplianceRuleType = strawberry_django.field()
    drift_compliance_rule_list: list[DriftComplianceRuleType] = strawberry_django.field()
    drift_deviation: DriftDeviationType = strawberry_django.field()
    drift_deviation_list: list[DriftDeviationType] = strawberry_django.field()
    drift_deviation_event: DriftDeviationEventType = strawberry_django.field()
    drift_deviation_event_list: list[DriftDeviationEventType] = strawberry_django.field()
    drift_suppression: DriftSuppressionType = strawberry_django.field()
    drift_suppression_list: list[DriftSuppressionType] = strawberry_django.field()
    drift_alert_rule: DriftAlertRuleType = strawberry_django.field()
    drift_alert_rule_list: list[DriftAlertRuleType] = strawberry_django.field()
    drift_alert_recipient: DriftAlertRecipientType = strawberry_django.field()
    drift_alert_recipient_list: list[DriftAlertRecipientType] = strawberry_django.field()
    drift_notification: DriftNotificationLogType = strawberry_django.field()
    drift_notification_list: list[DriftNotificationLogType] = strawberry_django.field()
    drift_system_alert_issue: DriftSystemAlertIssueType = strawberry_django.field()
    drift_system_alert_issue_list: list[DriftSystemAlertIssueType] = strawberry_django.field()
    drift_email_settings: DriftEmailSettingsType = strawberry_django.field()
    drift_email_settings_list: list[DriftEmailSettingsType] = strawberry_django.field()
    drift_settings: DriftSettingsType = strawberry_django.field()
    drift_settings_list: list[DriftSettingsType] = strawberry_django.field()
    drift_remediation_run: DriftRemediationRunType = strawberry_django.field()
    drift_remediation_run_list: list[DriftRemediationRunType] = strawberry_django.field()


schema = [DriftQuery]
