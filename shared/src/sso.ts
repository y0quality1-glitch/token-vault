import type { ISODate, Role } from './types';

/**
 * Hardening H1c: single sign-on to the admin console with OpenID Connect (any provider with
 * discovery: Okta, Microsoft Entra ID, Google Workspace, Keycloak, Auth0, ...). One connection per
 * organization; a sign-in through it opens a session in that organization only.
 */
export interface SsoRoleMapping {
  /** A value of the groups claim (Okta group name, Entra group object id, ...). */
  group: string;
  role: Role;
}

export interface SsoSettings {
  enabled: boolean;
  /** The issuer: discovery is read from <issuer>/.well-known/openid-configuration. */
  issuer: string;
  clientId: string;
  /** Write-only: whether a client secret is stored. */
  clientSecretSet: boolean;
  /** Extra scopes besides "openid email profile" (e.g. "groups" for Okta). */
  extraScopes: string;
  /** Email domains this connection signs in (the ID token's email must be in one of them). */
  emailDomains: string[];
  /** The ID token claim with the user's groups. */
  groupsClaim: string;
  roleMappings: SsoRoleMapping[];
  /** Role for a user none of whose groups is mapped; null: refused. */
  defaultRole: Role | null;
  /** Add members on their first sign-in (otherwise only existing members can sign in). */
  jitProvisioning: boolean;
  /** Sign-in with a password ends for this organization (Owners keep it as a break-glass path). */
  ssoOnly: boolean;
  /** The provider's multi-factor sign-in (amr claim) counts as the second factor. */
  trustIdpMfa: boolean;
  /** Require email_verified: true in the ID token (Entra ID does not send it: turn off for Entra). */
  requireVerifiedEmail: boolean;
  /** Where the provider sends the browser back to (register this with the provider). */
  redirectUri: string;
  updatedAt: ISODate | null;
  updatedBy: { id: string; name: string } | null;
  lastSignInAt: ISODate | null;
}

/** What the console sends to save the connection. `clientSecret` empty or absent: keep the stored one. */
export type SsoSettingsInput = Omit<SsoSettings, 'clientSecretSet' | 'redirectUri' | 'updatedAt' | 'updatedBy' | 'lastSignInAt'> & { clientSecret?: string };

/** The amr values that show a multi-factor sign-in (RFC 8176, plus the "mfa" most providers send). */
export const SSO_MFA_AMR = ['mfa', 'otp', 'hwk', 'swk', 'sms', 'fido', 'face', 'fpt', 'iris', 'retina', 'vbm', 'pop', 'sc'] as const;

/** Most to least privileged: a user in several mapped groups gets the first. */
export const SSO_ROLE_ORDER: Role[] = ['OWNER', 'VAULT_ADMIN', 'SECURITY_ADMIN', 'DEVELOPER', 'AUDITOR'];

/** Errors the callback reports to the sign-in page (`/login?sso_error=<code>`). */
export const SSO_ERRORS: Record<string, string> = {
  expired: 'The single sign-on attempt expired or was started in another browser. Try again.',
  provider: 'The identity provider refused the sign-in or could not be reached.',
  token: 'The identity provider’s answer could not be verified.',
  email: 'The identity provider did not send a verified email address in an allowed domain.',
  identity: 'This email address is linked to a different account at the identity provider.',
  not_member: 'You are not a member of this organization. Ask an administrator to add you.',
  no_role: 'None of your groups gives access to this organization.',
  disabled: 'Your account is disabled.',
  mfa: 'This organization requires a second factor. Sign in with your identity provider’s multi-factor sign-in.',
  step_up: 'The confirmation was for a different account.',
};
