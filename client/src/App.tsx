import { Route, Routes } from 'react-router-dom';
import { PERMISSIONS } from '@token-vault/shared';
import { AppShell } from '@/components/layout/AppShell';
import { RequireAuth, RequirePermission } from '@/components/guards';
import { LoginPage } from '@/pages/LoginPage';
import { SelectOrgPage } from '@/pages/SelectOrgPage';
import { OverviewPage } from '@/pages/OverviewPage';
import { DemoGuidePage } from '@/pages/DemoGuidePage';
import { NotFoundPage } from '@/pages/NotFoundPage';
import { CatalogPage } from '@/pages/integrations/CatalogPage';
import { ConnectedIntegrationsPage } from '@/pages/integrations/ConnectedIntegrationsPage';
import { CredentialStatusPage } from '@/pages/integrations/CredentialStatusPage';
import { ConnectIntegrationPage } from '@/pages/integrations/ConnectIntegrationPage';
import { IntegrationDetailPage } from '@/pages/integrations/IntegrationDetailPage';
import { AgentRegistryPage } from '@/pages/agents/AgentRegistryPage';
import { AgentDetailPage } from '@/pages/agents/AgentDetailPage';
import { GrantsPage } from '@/pages/access/GrantsPage';
import { CreateGrantPage } from '@/pages/access/CreateGrantPage';
import { GrantDetailPage } from '@/pages/access/GrantDetailPage';
import { PoliciesPage } from '@/pages/access/PoliciesPage';
import { AccessRequestsPage } from '@/pages/access/AccessRequestsPage';
import { ApprovalsPage } from '@/pages/access/ApprovalsPage';
import { AccessReviewsPage } from '@/pages/access/AccessReviewsPage';
import { WebhookSetupPage } from '@/pages/webhook/WebhookSetupPage';
import { WebhookHealthPage } from '@/pages/webhook/WebhookHealthPage';
import { PlaygroundPage } from '@/pages/PlaygroundPage';
import { AccessLogsPage } from '@/pages/audit/AccessLogsPage';
import { SecurityEventsPage } from '@/pages/audit/SecurityEventsPage';
import { AlertsPage } from '@/pages/audit/AlertsPage';
import { AlertSettingsPage } from '@/pages/settings/AlertSettingsPage';
import { OrganizationSettingsPage } from '@/pages/settings/OrganizationSettingsPage';
import { MembersPage } from '@/pages/settings/MembersPage';
import { UserIdentityPage } from '@/pages/settings/UserIdentityPage';
import { WorkloadIdentityPage } from '@/pages/settings/WorkloadIdentityPage';
import { SecurityPage } from '@/pages/settings/SecurityPage';
import { DevicePage } from '@/pages/DevicePage';
import { ManagementKeysPage } from '@/pages/settings/ManagementKeysPage';
import { SsoSettingsPage } from '@/pages/settings/SsoSettingsPage';
import { SsoDonePage } from '@/pages/SsoDonePage';
import { AdminApprovalsPage } from '@/pages/settings/AdminApprovalsPage';
import { SessionDetailPage, SessionsPage } from '@/pages/audit/SessionsPage';
import { SlackApprovalsPage } from '@/pages/settings/SlackApprovalsPage';
import { ApiClientsPage } from '@/pages/settings/ApiClientsPage';
import { OAuthCallbackPage } from '@/pages/integrations/OAuthCallbackPage';
import { SecretsPage } from '@/pages/secrets/SecretsPage';
import { CreateSecretPage } from '@/pages/secrets/CreateSecretPage';
import { SecretDetailPage } from '@/pages/secrets/SecretDetailPage';
import { SecretAccessPage } from '@/pages/secrets/SecretAccessPage';
import { SecretApprovalsPage } from '@/pages/secrets/SecretApprovalsPage';
import { SecretRotationsPage } from '@/pages/secrets/SecretRotationsPage';
import { SecretPoliciesPage } from '@/pages/secrets/SecretPoliciesPage';
import { SecretLeasesPage } from '@/pages/secrets/SecretLeasesPage';
import { SecretImportPage } from '@/pages/secrets/SecretImportPage';
import { SecretExportsPage } from '@/pages/secrets/SecretExportsPage';
import { SecretTypesPage } from '@/pages/secrets/SecretTypesPage';
import { NotificationsPage } from '@/pages/settings/NotificationsPage';

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/select-org" element={<SelectOrgPage />} />
      <Route path="/sso/done" element={<SsoDonePage />} />
      <Route
        element={
          <RequireAuth>
            <AppShell />
          </RequireAuth>
        }
      >
        <Route index element={<OverviewPage />} />
        <Route path="guide" element={<DemoGuidePage />} />

        <Route path="integrations/catalog" element={<CatalogPage />} />
        <Route path="integrations/connected" element={<ConnectedIntegrationsPage />} />
        <Route path="integrations/credentials" element={<CredentialStatusPage />} />
        <Route path="integrations/connect/:provider" element={<ConnectIntegrationPage />} />
        <Route path="integrations/:id" element={<IntegrationDetailPage />} />
        <Route path="oauth/callback" element={<OAuthCallbackPage />} />

        <Route
          path="secrets"
          element={
            <RequirePermission permission={PERMISSIONS.SECRET_READ_METADATA}>
              <SecretsPage />
            </RequirePermission>
          }
        />
        <Route
          path="secrets/new"
          element={
            <RequirePermission permission={PERMISSIONS.SECRET_CREATE}>
              <CreateSecretPage />
            </RequirePermission>
          }
        />
        <Route
          path="secrets/access"
          element={
            <RequirePermission permission={PERMISSIONS.SECRET_READ_METADATA}>
              <SecretAccessPage />
            </RequirePermission>
          }
        />
        <Route
          path="secrets/approvals"
          element={
            <RequirePermission permission={PERMISSIONS.SECRET_READ_METADATA}>
              <SecretApprovalsPage />
            </RequirePermission>
          }
        />
        <Route
          path="secrets/rotations"
          element={
            <RequirePermission permission={PERMISSIONS.SECRET_READ_METADATA}>
              <SecretRotationsPage />
            </RequirePermission>
          }
        />
        <Route
          path="secrets/policies"
          element={
            <RequirePermission permission={PERMISSIONS.SECRET_READ_METADATA}>
              <SecretPoliciesPage />
            </RequirePermission>
          }
        />
        <Route
          path="secrets/leases"
          element={
            <RequirePermission permission={PERMISSIONS.SECRET_READ_METADATA}>
              <SecretLeasesPage />
            </RequirePermission>
          }
        />
        <Route
          path="secrets/import"
          element={
            <RequirePermission permission={PERMISSIONS.SECRET_CREATE}>
              <SecretImportPage />
            </RequirePermission>
          }
        />
        <Route
          path="secrets/exports"
          element={
            <RequirePermission permission={PERMISSIONS.SECRET_READ_METADATA}>
              <SecretExportsPage />
            </RequirePermission>
          }
        />
        <Route path="secrets/types" element={<SecretTypesPage />} />
        <Route
          path="secrets/:id"
          element={
            <RequirePermission permission={PERMISSIONS.SECRET_READ_METADATA}>
              <SecretDetailPage />
            </RequirePermission>
          }
        />

        <Route path="agents" element={<AgentRegistryPage />} />
        <Route path="agents/:id" element={<AgentDetailPage />} />
        <Route path="device" element={<DevicePage />} />

        <Route path="access/grants" element={<GrantsPage />} />
        <Route path="access/grants/new" element={<CreateGrantPage />} />
        <Route path="access/grants/:id" element={<GrantDetailPage />} />
        <Route path="access/requests" element={<AccessRequestsPage />} />
        <Route path="access/approvals" element={<ApprovalsPage />} />
        <Route path="access/reviews" element={<AccessReviewsPage />} />
        <Route path="access/policies" element={<PoliciesPage />} />

        <Route path="webhook/setup" element={<WebhookSetupPage />} />
        <Route path="webhook/health" element={<WebhookHealthPage />} />

        <Route path="playground" element={<PlaygroundPage />} />

        <Route
          path="audit/access-logs"
          element={
            <RequirePermission permission={PERMISSIONS.AUDIT_READ}>
              <AccessLogsPage />
            </RequirePermission>
          }
        />
        <Route
          path="audit/sessions"
          element={
            <RequirePermission permission={PERMISSIONS.AUDIT_READ}>
              <SessionsPage />
            </RequirePermission>
          }
        />
        <Route
          path="audit/sessions/:sessionId"
          element={
            <RequirePermission permission={PERMISSIONS.AUDIT_READ}>
              <SessionDetailPage />
            </RequirePermission>
          }
        />
        <Route
          path="audit/security-events"
          element={
            <RequirePermission permission={PERMISSIONS.AUDIT_READ}>
              <SecurityEventsPage />
            </RequirePermission>
          }
        />
        <Route
          path="audit/alerts"
          element={
            <RequirePermission permission={PERMISSIONS.AUDIT_READ}>
              <AlertsPage />
            </RequirePermission>
          }
        />
        <Route
          path="settings/alerts"
          element={
            <RequirePermission permission={PERMISSIONS.AUDIT_READ}>
              <AlertSettingsPage />
            </RequirePermission>
          }
        />

        <Route path="settings/organization" element={<OrganizationSettingsPage />} />
        <Route path="settings/members" element={<MembersPage />} />
        <Route path="settings/api-clients" element={<ApiClientsPage />} />
        <Route path="settings/user-identity" element={<UserIdentityPage />} />
        <Route path="settings/workload-identity" element={<WorkloadIdentityPage />} />
        <Route path="settings/security" element={<SecurityPage />} />
        <Route path="settings/sso" element={<SsoSettingsPage />} />
        <Route path="settings/admin-approvals" element={<AdminApprovalsPage />} />
        <Route path="settings/management-keys" element={<ManagementKeysPage />} />
        <Route path="settings/slack" element={<SlackApprovalsPage />} />
        <Route
          path="settings/notifications"
          element={
            <RequirePermission permission={PERMISSIONS.NOTIFICATION_MANAGE}>
              <NotificationsPage />
            </RequirePermission>
          }
        />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
