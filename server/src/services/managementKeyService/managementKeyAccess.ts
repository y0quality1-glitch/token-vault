/**
 * Which admin API routes a management key may call (path after /api/v1: /<module>/<action>/...).
 *
 * Scope: integrations, secrets, agents and access, policies, audit and alerts. A key never manages
 * people (members, sign-in, single sign-on, sessions), other keys, workload identities, notification
 * channels or organization settings, and never decides anything a person must decide: approvals of
 * operations, grant requests, secret retrievals and held admin actions are the people's.
 *
 * Within an allowed route the key's role (and its permission list) still applies, as for a person.
 */
const ALLOWED: Record<string, readonly string[] | '*'> = {
  // Integrations. OAuth connections need a person in a browser, so only token-based setup.
  integration: ['getCatalog', 'getall', 'getbyid', 'save', 'setAccessMode', 'checkCredentials', 'setRotationPolicy', 'test', 'rotate', 'disable', 'enable', 'delete'],
  provider: '*',
  // Secrets.
  secretType: '*',
  secret: '*',
  secretAccess: ['getall', 'save', 'revoke', 'getApprovals'],
  secretPolicy: '*',
  secretLease: '*',
  // Agents and access.
  agent: '*',
  apiClient: '*',
  grant: ['getall', 'getbyid', 'save', 'savemulti', 'revoke', 'extend', 'newVersion', 'expireNow'],
  grantRequest: ['getall', 'getbyid'],
  approval: ['getall', 'getbyid'],
  accessRequest: '*',
  delegation: '*',
  // Policies.
  policy: '*',
  // Audit and alerts (rules and SIEM readers stay with people).
  auditEvent: '*',
  alert: ['getall', 'getbyid', 'acknowledge', 'resolve', 'getSettings'],
  dashboard: '*',
  // The key's own held actions: to wait for a person's decision (never to decide).
  adminApproval: ['getall', 'getbyid', 'cancel'],
};

/** Whether a management key may call this admin API path (e.g. /secret/save, /agent/getbyid/agt_1). */
export function managementKeyMayCall(path: string): boolean {
  const [, module = '', action = ''] = path.split('/');
  const allowed = ALLOWED[module];
  return allowed === '*' || (!!allowed && allowed.includes(action));
}

/** The allowed routes, for documentation and tests. */
export const MANAGEMENT_KEY_ROUTES = ALLOWED;
