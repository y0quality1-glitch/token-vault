import { setScopeOrganization } from '../databases/scope';
import type { NextFunction, Request, Response } from 'express';
import { MANAGEMENT_KEY_PREFIX, type Organization, type Permission, type Role } from '@token-vault/shared';
import { config } from '../config';
import { forbidden, unauthorized } from '../lib/errors';
import { orgRepo, sessionRepo } from '../store/repos';
import type { UserRecord } from '../store/types';
import type { AdminContext } from '../types/express';
import { managesCredentials, mfaRequiredFor, ssoRequiredFor } from '../services/authService/authService.service';
import { verifyjwt } from '../utils/jwt/jwt';
import { ctxHas } from '../lib/permissions';
import { managementKeyMayCall } from '../services/managementKeyService/managementKeyAccess';
import { authenticateManagementKey, managementKeyContext } from '../services/managementKeyService/managementKeyService.service';

export function readCookie(req: Request, name: string): string | undefined {
  const header = req.headers.cookie;
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return decodeURIComponent(v.join('='));
  }
  return undefined;
}

export function setSessionCookie(res: Response, token: string) {
  res.cookie(config.sessionCookie, token, {
    httpOnly: true, // not readable by browser JavaScript
    sameSite: 'strict',
    secure: config.cookieSecure,
    maxAge: config.sessionTtlMs,
    path: '/',
  });
}

export function clearSessionCookie(res: Response) {
  res.clearCookie(config.sessionCookie, { path: '/' });
}

/** The session token: the httpOnly cookie (the console) or `Authorization: Bearer <jwt>` (API clients). */
export function sessionToken(req: Request): string | undefined {
  const bearer = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? '')?.[1];
  return readCookie(req, config.sessionCookie) ?? (bearer && !bearer.startsWith('tv') ? bearer : undefined);
}

/**
 * Admin console session (template: auth.middleware). The JWT's signature and expiry are checked
 * first, then the session row (hashed token; logout and expiry end it server-side, and it holds
 * the selected organization). Agents never use this path.
 *
 * Hardening H1a, on top:
 *  - idle timeout: a session unused for the organization's idle minutes (default 30) ends;
 *  - a session whose second factor is still pending opens only the MFA routes (401 MFA_REQUIRED);
 *  - in an organization that requires MFA for the member's role, a member without it can only
 *    enroll (403 MFA_ENROLLMENT_REQUIRED).
 * `requireSessionForMfa` is the lenient form for the sign-in and enrollment routes themselves.
 */
async function loadSession(req: Request, lenient: boolean) {
  const bearer = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? '')?.[1];
  if (bearer?.startsWith(MANAGEMENT_KEY_PREFIX) && !readCookie(req, config.sessionCookie)) return loadManagementKey(req, bearer);
  const token = sessionToken(req);
  const claims = token ? verifyjwt(token) : null;
  if (!token) throw unauthorized();
  const session = claims ? await sessionRepo.getSession(token) : null;
  if (!claims || !session || session.userId !== claims.sub || new Date(session.expiresAt).getTime() < Date.now()) {
    if (session) await sessionRepo.deleteSession(token);
    throw unauthorized('Your session has expired. Please sign in again.');
  }
  const user = await orgRepo.getUser(session.userId);
  if (!user || user.status !== 'ACTIVE') throw unauthorized();
  let org: Organization | null = null;
  let role: Role | null = null;
  if (session.organizationId) {
    // Row-level security (H4a): the request acts in the session's organization, if the user is still a member.
    setScopeOrganization(session.organizationId);
    const member = await orgRepo.getMembership(user.id, session.organizationId);
    if (member) {
      org = await orgRepo.getOrganization(member.organizationId);
      role = member.role;
    } else setScopeOrganization(null);
  }
  // Hardening H1c: a session from single sign-on exists only in its organization.
  if (session.ssoConnectionId && !org) {
    await sessionRepo.deleteSession(token);
    throw unauthorized('Your single sign-on session ended. Please sign in again.');
  }
  // A password session does not enter an organization that requires single sign-on (Owners excepted).
  if (ssoRequiredFor(org, role, session)) {
    org = null;
    role = null;
    setScopeOrganization(null);
  }
  const idleMs = (org?.sessionIdleMinutes ?? config.sessionIdleMinutes) * 60_000;
  const lastSeen = Date.parse(session.lastSeenAt ?? session.createdAt);
  if (Date.now() - lastSeen > idleMs) {
    await sessionRepo.deleteSession(token);
    const e = unauthorized('You were signed out after a period of inactivity. Please sign in again.');
    e.code = 'SESSION_IDLE';
    throw e;
  }
  if (Date.now() - lastSeen > 60_000) await sessionRepo.touchSession(session.tokenHash);
  if (!lenient) {
    if (session.mfaPending) {
      const e = unauthorized('Enter the code from your authenticator app to finish signing in.');
      e.code = 'MFA_REQUIRED';
      throw e;
    }
    if (!user.mfaEnabledAt && !session.ssoIdpMfa && mfaRequiredFor(org, role)) {
      const e = forbidden(`${org?.name ?? 'This organization'} requires a second factor for your role. Set up an authenticator app under Account → Security.`);
      e.code = 'MFA_ENROLLMENT_REQUIRED';
      throw e;
    }
  }
  req.ctx = { session, user, org, role };
}

/**
 * Admin SDK: a management key (Bearer tvmk_…) acts like a member with the key's role, on the admin
 * routes a key may call (managementKeyAccess.ts); anything else answers 403 MANAGEMENT_KEY_NOT_ALLOWED.
 */
async function loadManagementKey(req: Request, token: string) {
  const key = await authenticateManagementKey(token);
  const path = req.originalUrl.split('?')[0]!.replace(/^\/api\/v1/, '');
  if (!managementKeyMayCall(path)) {
    const e = forbidden('Management keys cannot call this route: it is for people in the console (members, sign-in, keys, settings, or deciding approvals).');
    e.code = 'MANAGEMENT_KEY_NOT_ALLOWED';
    throw e;
  }
  req.ctx = await managementKeyContext(key);
}

export { ctxHas };

export async function requireSession(req: Request, _res: Response, next: NextFunction) {
  await loadSession(req, false);
  next();
}

/** Signed in with a password, second factor possibly still pending or not yet enrolled: the MFA and session routes only. */
export async function requireSessionForMfa(req: Request, _res: Response, next: NextFunction) {
  await loadSession(req, true);
  next();
}

/** How recent the second factor must be for sensitive actions. */
export const STEP_UP_WINDOW_MS = 5 * 60_000;

/**
 * Step-up for sensitive actions (revealing or exporting values, granting secrets, trusting identities,
 * changing roles and security settings): a user with a second factor must have entered it within the
 * last 5 minutes (403 MFA_STEP_UP_REQUIRED; the console asks for a code and retries). Users without a
 * second factor pass, unless their organization requires one (then they could not get here).
 */
export function requireRecentMfa(req: Request, _res: Response, next: NextFunction) {
  const ctx = req.ctx;
  // A management key has no second factor: its sensitive actions wait for a person instead (dual control).
  if (ctx?.managementKey) return next();
  // A session whose second factor was the identity provider's (H1c) steps up by signing in there again.
  if (ctx?.user.mfaEnabledAt || ctx?.session.ssoIdpMfa) {
    const at = ctx.session.mfaVerifiedAt ? Date.parse(ctx.session.mfaVerifiedAt) : 0;
    if (Date.now() - at > STEP_UP_WINDOW_MS) {
      const e = forbidden(ctx.user.mfaEnabledAt ? 'Confirm it is you: enter the code from your authenticator app.' : 'Confirm it is you: sign in with your identity provider again.');
      e.code = 'MFA_STEP_UP_REQUIRED';
      throw e;
    }
  }
  next();
}

/**
 * Hardening H1c: password and second-factor changes. A session from single sign-on may make them only
 * for an account that connection created (403 SSO_SESSION_CREDENTIALS): a provider an organization
 * controls must not be able to take over an account people also use elsewhere.
 */
export function requireCredentialControl(req: Request, _res: Response, next: NextFunction) {
  const ctx = req.ctx;
  if (ctx && !managesCredentials(ctx.user, ctx.session)) {
    const e = forbidden('This session came from single sign-on: change your password and second factors after signing in with your password.');
    e.code = 'SSO_SESSION_CREDENTIALS';
    throw e;
  }
  next();
}

function forbiddenNoOrg() {
  const e = forbidden('Select an organization first');
  e.code = 'ORGANIZATION_REQUIRED';
  return e;
}

/** Requires an organization to be selected; enforces organization isolation downstream. */
export function requireOrg(req: Request, _res: Response, next: NextFunction) {
  if (!req.ctx?.org || !req.ctx.role) throw forbiddenNoOrg();
  next();
}

export function requirePermission(...permissions: Permission[]) {
  return (req: Request, _res: Response, next: NextFunction) => {
    const role = req.ctx?.role;
    if (!permissions.every((p) => ctxHas(req.ctx, p))) {
      throw forbidden(req.ctx?.managementKey ? `This management key (role ${role}${req.ctx.managementKey.permissions ? `, limited to ${req.ctx.managementKey.permissions.join(', ')}` : ''}) does not allow this action. Required: ${permissions.join(', ')}` : `Your role (${role ?? 'none'}) does not allow this action. Required: ${permissions.join(', ')}`);
    }
    next();
  };
}

/** Narrowed accessor for handlers mounted after requireSession + requireOrg. */
export function orgCtx(req: Request): AdminContext & { org: Organization; role: Role; user: UserRecord } {
  const ctx = req.ctx;
  if (!ctx?.org || !ctx.role) throw forbiddenNoOrg();
  return ctx as AdminContext & { org: Organization; role: Role };
}
