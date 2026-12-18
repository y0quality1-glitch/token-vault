/** Every entity of the control plane, registered explicitly in the DataSource (template fix B-04). */
import { OrganizationEntity } from './organizationEntity';
import { UserEntity } from './userEntity';
import { OrganizationMemberEntity } from './organizationMemberEntity';
import { UserLoginsEntity } from './userLoginsEntity';
import { WebhookEntity } from './webhookEntity';
import { IntegrationEntity } from './integrationEntity';
import { AgentEntity } from './agentEntity';
import { GrantEntity } from './grantEntity';
import { PolicyEntity } from './policyEntity';
import { WorkloadIdentityEntity, WorkloadSessionEntity } from './workloadIdentityEntity';
import { DeveloperSessionEntity, DeviceSignInEntity } from './developerSignInEntity';
import { AccessRequestEntity } from './accessRequestEntity';
import { AuditEventEntity } from './auditEventEntity';
import { GrantRequestEntity } from './grantRequestEntity';
import { OperationApprovalEntity } from './operationApprovalEntity';
import { ProviderCatalogStateEntity } from './providerCatalogStateEntity';
import { SecretAccessGrantEntity } from './secretAccessGrantEntity';
import { SecretEntity } from './secretEntity';
import { SecretRetrievalApprovalEntity } from './secretRetrievalApprovalEntity';
import { SecretVersionEntity } from './secretVersionEntity';
import { OauthPendingEntity } from './oauthPendingEntity';
import { UserIssuerEntity } from './userIssuerEntity';
import { UserPasskeyEntity } from './userPasskeyEntity';
import { AdminApprovalEntity } from './adminApprovalEntity';
import { AuditAnchorEntity } from './auditAnchorEntity';
import { AlertEntity, SiemReaderEntity } from './alertEntity';
import { SsoConnectionEntity, SsoIdentityEntity, SsoLoginEntity } from './ssoEntity';
import { DelegationEntity } from './delegationEntity';
import { SlackSettingsEntity } from './slackSettingsEntity';
import { RotationJobEntity } from './rotationJobEntity';
import { SecretPolicyEntity } from './secretPolicyEntity';
import { NotificationChannelEntity, NotificationDeliveryEntity } from './notificationChannelEntity';
import { CustomSecretTypeEntity, SecretExportRequestEntity, SecretLeaseEntity } from './secretLeaseEntity';
import { CertificateRequestEntity } from './certificateRequestEntity';

export const ENTITIES = [OrganizationEntity, UserEntity, OrganizationMemberEntity, UserLoginsEntity, WebhookEntity, IntegrationEntity, AgentEntity, GrantEntity, PolicyEntity, AccessRequestEntity, AuditEventEntity, GrantRequestEntity, OperationApprovalEntity, ProviderCatalogStateEntity, OauthPendingEntity, UserIssuerEntity, DelegationEntity, SlackSettingsEntity, SecretEntity, SecretVersionEntity, SecretAccessGrantEntity, SecretRetrievalApprovalEntity, RotationJobEntity, SecretPolicyEntity, NotificationChannelEntity, NotificationDeliveryEntity, SecretLeaseEntity, CustomSecretTypeEntity, SecretExportRequestEntity, CertificateRequestEntity, WorkloadIdentityEntity, WorkloadSessionEntity, UserPasskeyEntity, AdminApprovalEntity, AuditAnchorEntity, AlertEntity, SiemReaderEntity, SsoConnectionEntity, SsoIdentityEntity, SsoLoginEntity, DeviceSignInEntity, DeveloperSessionEntity];

export { OrganizationEntity, UserEntity, OrganizationMemberEntity, UserLoginsEntity, WebhookEntity, IntegrationEntity, AgentEntity, GrantEntity, PolicyEntity, AccessRequestEntity, AuditEventEntity, GrantRequestEntity, OperationApprovalEntity, ProviderCatalogStateEntity, OauthPendingEntity, UserIssuerEntity, DelegationEntity, SlackSettingsEntity, SecretEntity, SecretVersionEntity, SecretAccessGrantEntity, SecretRetrievalApprovalEntity, RotationJobEntity, SecretPolicyEntity, NotificationChannelEntity, NotificationDeliveryEntity, SecretLeaseEntity, CustomSecretTypeEntity, SecretExportRequestEntity, CertificateRequestEntity, WorkloadIdentityEntity, WorkloadSessionEntity, UserPasskeyEntity, AdminApprovalEntity, AuditAnchorEntity, AlertEntity, SiemReaderEntity, SsoConnectionEntity, SsoIdentityEntity, SsoLoginEntity, DeviceSignInEntity, DeveloperSessionEntity };
