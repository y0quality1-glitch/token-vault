import { timingSafeEqual } from 'node:crypto';
import { LessThan } from 'typeorm';
import { SSO_MFA_AMR, SSO_ROLE_ORDER, type Role } from '@token-vault/shared';
import { config } from '../../config';
import { db, transaction } from '../../databases/client';
import { asSystem, inOrganization } from '../../databases/scope';
import { OrganizationEntity, OrganizationMemberEntity, SsoConnectionEntity, SsoIdentityEntity, SsoLoginEntity, UserEntity } from '../../entities';
import { hashSecret, sha256Hex } from '../../lib/crypto';
import { HttpError } from '../../lib/errors';
import { newId } from '../../lib/ids';
import { OidcError, authorizationUrl, discover, exchangeCode, randomToken, verifyIdToken } from '../../lib/oidc';
import { open, seal } from '../../lib/secret-box';
import { orgRepo, sessionRepo } from '../../store/repos';
import type { AdminContext } from '../../types/express';
import { createjwt } from '../../utils/jwt/jwt';
import { recordEvent } from '../auditService/auditService.service';
import { ssoRedirectUri } from '../ssoService/ssoService.service';
import { mfaRequiredFor, type RequestMeta } from './authService.service';

/**
 * Hardening H1c: console sign-in through an organization's OpenID Connect provider.
 *
 *   start     the email's domain (or the organization's sign-in name) picks the connection; a
 *             pending sign-in is stored (state, nonce and PKCE verifier) and tied to this browser
 *             by a cookie; the browser goes to the provider.
 *   callback  the state must match a pending sign-in started by this browser, used once, within
 *             ten minutes; the code is exchanged and the ID token verified; the email must be
 *             verified and in an allowed domain; the user is found by the provider subject, else
 *             by email (and linked), else added when the connection provisions members.
 *
 * Safeguards against a provider asserting someone else's email (an organization's administrator
 * controls its provider): the session stays in that organization; the account's password and
 * second factors can't be changed from it unless the connection created the account; and once a
 * subject is linked, another subject with the same email is refused.
 */

export const SSO_LOGIN_TTL_MS = 10 * 60_000;
export const SSO_COOKIE = 'tv_sso';
const MAX_GROUPS = 500;
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,253}$/;

/** A sign-in that went wrong: the sign-in page explains `code` (shared SSO_ERRORS). */
export class SsoFailure extends Error {
  constructor(
    public code: string,
    public purpose: 'login' | 'step_up' = 'login',
    detail?: string,
  ) {
    super(detail ?? code);
  }
}

const unavailable = (e: unknown) => {
  if (e instanceof OidcError) return new HttpError(502, 'SSO_PROVIDER_UNAVAILABLE', `The identity provider could not be used: ${e.message}`);
  return e;
};

/** The scopes asked for: the standard ones and the connection's extras. */
const scopeOf = (c: SsoConnectionEntity) => ['openid', 'email', 'profile', ...c.extraScopes.split(/\s+/).filter(Boolean)].join(' ');

async function pendingLogin(c: SsoConnectionEntity, purpose: 'login' | 'step_up', opts: { loginHint?: string; sessionHash?: string }) {
  const meta = await discover(c.issuer).catch((e) => {
    throw unavailable(e);
  });
  const state = randomToken();
  const nonce = randomToken();
  const verifier = randomToken();
  const browser = randomToken();
  const now = Date.now();
  await inOrganization(c.organizationId, () =>
    db.insert(SsoLoginEntity, { stateHash: sha256Hex(state), organizationId: c.organizationId, connectionId: c.id, purpose, browserHash: sha256Hex(browser), nonce, codeVerifier: seal(verifier, c.organizationId), sessionHash: opts.sessionHash ?? null, createdAt: new Date(now).toISOString(), expiresAt: new Date(now + SSO_LOGIN_TTL_MS).toISOString() }),
  );
  const redirectUrl = authorizationUrl(meta, { clientId: c.clientId, redirectUri: ssoRedirectUri(), scope: scopeOf(c), state, nonce, codeVerifier: verifier, loginHint: opts.loginHint, reauthenticate: purpose === 'step_up' });
  return { redirectUrl, browserToken: browser };
}

/** POST /auth/sso/start `{email, organization?}`: where to send the browser. */
export async function startSsoLogin(input: { email?: unknown; organization?: unknown }): Promise<{ redirectUrl: string; browserToken: string }> {
  const email = String(input.email ?? '').trim().toLowerCase();
  const slug = String(input.organization ?? '').trim().toLowerCase();
  if (!EMAIL.test(email)) throw new HttpError(400, 'VALIDATION_ERROR', 'Request validation failed', { fields: { email: 'Enter your work email address' } });
  const domain = email.split('@')[1]!;
  const rows: { id: string }[] = await asSystem('single sign-on: find the connection for an email domain', () =>
    db.query(
      `SELECT c.id FROM sso_connections c JOIN organizations o ON o.id = c.organization_id
        WHERE c.enabled AND o.status = 'ACTIVE' AND c.email_domains ? $1 AND ($2 = '' OR o.slug = $2)`,
      [domain, slug],
    ),
  );
  // Expired sign-ins are removed here, as new ones start.
  await asSystem('single sign-on: purge expired sign-ins', () => db.delete(SsoLoginEntity, { expiresAt: LessThan(new Date().toISOString()) }));
  if (!rows.length) throw new HttpError(404, 'SSO_NOT_CONFIGURED', slug ? 'That organization has no single sign-on for this email address' : 'Single sign-on is not set up for this email address. Sign in with your password.');
  if (rows.length > 1) throw new HttpError(409, 'SSO_ORGANIZATION_REQUIRED', 'Several organizations use single sign-on for this domain: enter your organization’s sign-in name');
  const c = (await asSystem('single sign-on: read the connection', () => db.findOneBy(SsoConnectionEntity, { id: rows[0]!.id })))!;
  return pendingLogin(c, 'login', { loginHint: email });
}

/** POST /auth/sso/stepUp: sign in with the provider again to confirm a sensitive action (sessions from single sign-on). */
export async function startSsoStepUp(ctx: AdminContext): Promise<{ redirectUrl: string; browserToken: string }> {
  const id = ctx.session.ssoConnectionId;
  if (!id) throw new HttpError(409, 'SSO_NOT_USED', 'This session did not come from single sign-on');
  const c = await db.findOneBy(SsoConnectionEntity, { id });
  if (!c?.enabled) throw new HttpError(409, 'SSO_NOT_CONFIGURED', 'Single sign-on is off for this organization');
  return pendingLogin(c, 'step_up', { loginHint: ctx.user.email, sessionHash: ctx.session.tokenHash });
}

const hashesEqual = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

/** The role the provider's groups give, or the default; null: none. */
export function roleFromGroups(c: Pick<SsoConnectionEntity, 'roleMappings' | 'defaultRole'>, groups: string[]): Role | null {
  const mapped = c.roleMappings.filter((m) => groups.includes(m.group)).map((m) => m.role);
  return SSO_ROLE_ORDER.find((r) => mapped.includes(r)) ?? c.defaultRole ?? null;
}

const groupsOf = (claims: Record<string, unknown>, claim: string): string[] | null => {
  const v = claims[claim];
  if (typeof v === 'string') return [v];
  if (Array.isArray(v)) return v.filter((g): g is string => typeof g === 'string').slice(0, MAX_GROUPS);
  return null;
};

export type SsoResult = { purpose: 'login'; token: string; mfaPending: boolean } | { purpose: 'step_up' };

/** GET /auth/sso/callback: completes a sign-in (a new session) or a step-up (the existing session is confirmed). */
export async function completeSso(q: { code?: unknown; state?: unknown; error?: unknown; error_description?: unknown }, browserToken: string | undefined, meta: RequestMeta): Promise<SsoResult> {
  const state = typeof q.state === 'string' ? q.state : '';
  if (!state || state.length > 200) throw new SsoFailure('expired');
  // Single use: the pending sign-in is removed whatever happens next.
  const login = await asSystem('single sign-on: the pending sign-in', async () => {
    const row = await db.findOneBy(SsoLoginEntity, { stateHash: sha256Hex(state) });
    if (row) await db.delete(SsoLoginEntity, { stateHash: row.stateHash });
    return row;
  });
  if (!login || Date.parse(login.expiresAt) < Date.now() || !browserToken || !hashesEqual(sha256Hex(browserToken), login.browserHash)) throw new SsoFailure('expired');
  const purpose = login.purpose;
  return inOrganization(login.organizationId, async () => {
    const org = (await db.findOneBy(OrganizationEntity, { id: login.organizationId }))!;
    const c = await db.findOneBy(SsoConnectionEntity, { id: login.connectionId });
    const fail = async (code: string, reason: string, extra: Record<string, unknown> = {}) => {
      await recordEvent({ orgId: org.id, actor: { type: 'SYSTEM', id: c?.id ?? 'sso', name: 'Single sign-on' }, eventType: 'auth.sso_failed', target: { type: 'organization', id: org.id, name: org.name }, severity: 'warning', outcome: 'DENIED', metadata: { reason, code, purpose, sourceIp: meta.ip, ...extra } });
      return new SsoFailure(code, purpose, reason);
    };
    if (!c?.enabled || org.status !== 'ACTIVE') throw await fail('provider', 'Single sign-on is off');
    if (typeof q.error === 'string') throw await fail('provider', `The provider answered ${q.error.slice(0, 100)}${typeof q.error_description === 'string' ? `: ${q.error_description.slice(0, 300)}` : ''}`);
    const code = typeof q.code === 'string' ? q.code : '';
    if (!code || code.length > 4096) throw await fail('provider', 'No authorization code');

    let claims: Record<string, unknown>;
    let issuer: string;
    try {
      const meta2 = await discover(c.issuer);
      issuer = meta2.issuer;
      const idToken = await exchangeCode(meta2, { clientId: c.clientId, clientSecret: open(c.clientSecret, org.id), code, redirectUri: ssoRedirectUri(), codeVerifier: open(login.codeVerifier, org.id) });
      try {
        claims = await verifyIdToken(idToken, { meta: meta2, clientId: c.clientId, nonce: login.nonce });
      } catch (e) {
        throw await fail('token', (e as Error).message);
      }
    } catch (e) {
      if (e instanceof SsoFailure) throw e;
      throw await fail('provider', e instanceof OidcError ? e.message : 'The provider could not be used');
    }

    const subject = String(claims.sub);
    const verified = claims.email_verified === true || claims.email_verified === 'true';
    const rawEmail = typeof claims.email === 'string' ? claims.email : !c.requireVerifiedEmail && typeof claims.preferred_username === 'string' ? claims.preferred_username : '';
    const email = rawEmail.trim().toLowerCase();
    if (!EMAIL.test(email) || !c.emailDomains.includes(email.split('@')[1]!) || (c.requireVerifiedEmail && !verified)) throw await fail('email', 'The ID token has no verified email address in an allowed domain', { email: email || null, emailVerified: verified, subject });
    const amr = Array.isArray(claims.amr) ? claims.amr.filter((a): a is string => typeof a === 'string') : [];
    const idpMfa = c.trustIdpMfa && amr.some((a) => (SSO_MFA_AMR as readonly string[]).includes(a));
    const identity = await db.findOneBy(SsoIdentityEntity, { connectionId: c.id, issuer, subject });

    if (purpose === 'step_up') {
      const session = login.sessionHash ? await sessionRepo.getSessionByHash(login.sessionHash) : null;
      if (!session || session.ssoConnectionId !== c.id || !identity || identity.userId !== session.userId) throw await fail('step_up', 'The confirmation was for another account', { subject });
      const authTime = typeof claims.auth_time === 'number' ? claims.auth_time : null;
      if (authTime !== null && Date.now() / 1000 - authTime > SSO_LOGIN_TTL_MS / 1000) throw await fail('token', 'The provider did not sign the user in again (auth_time)');
      if (session.ssoIdpMfa && !idpMfa) throw await fail('mfa', 'The provider’s sign-in was not multi-factor (amr)', { amr });
      await sessionRepo.markMfaVerified(session.tokenHash);
      const user = (await orgRepo.getUser(session.userId))!;
      await recordEvent({ orgId: org.id, actor: { type: 'USER', id: user.id, name: user.fullName }, eventType: 'auth.mfa_step_up', target: { type: 'user', id: user.id, name: user.fullName }, metadata: { method: 'sso', amr, sourceIp: meta.ip } });
      return { purpose: 'step_up' };
    }

    // ── sign-in ──
    const groups = groupsOf(claims, c.groupsClaim);
    const idpRole = roleFromGroups(c, groups ?? []);
    const rolesFromIdp = c.roleMappings.length > 0 || c.defaultRole !== null;
    const name = (typeof claims.name === 'string' && claims.name.trim().slice(0, 200)) || email.split('@')[0]!;

    const outcome = await transaction(async (tx) => {
      let user = identity ? await tx.findOneBy(UserEntity, { id: identity.userId }) : await tx.findOneBy(UserEntity, { email });
      if (user && !identity) {
        // The account is linked to another subject of this provider: the email moved, or is asserted for someone else.
        const other = await tx.findOneBy(SsoIdentityEntity, { connectionId: c.id, userId: user.id });
        if (other) return { error: 'identity' as const };
      }
      if (user && user.status !== 'ACTIVE') return { error: 'disabled' as const };
      let member = user ? await tx.findOneBy(OrganizationMemberEntity, { userId: user.id, organizationId: org.id }) : null;
      if (!member) {
        if (!c.jitProvisioning) return { error: 'not_member' as const };
        if (!idpRole) return { error: 'no_role' as const };
      } else if (rolesFromIdp && !idpRole) return { error: 'no_role' as const };
      const now = new Date().toISOString();
      let created = false;
      if (!user) {
        // An account only single sign-on can open: its password is random and never shown.
        user = tx.create(UserEntity, { id: newId('usr'), email, fullName: name, status: 'ACTIVE', createdAt: now, passwordHash: hashSecret(randomToken()), mfaRecoveryCodes: [], ssoConnectionId: c.id });
        await tx.insert(UserEntity, user);
        created = true;
      }
      const actor = { type: 'SYSTEM' as const, id: c.id, name: 'Single sign-on' };
      const target = { type: 'user', id: user.id, name: user.fullName };
      if (!member) {
        member = tx.create(OrganizationMemberEntity, { id: newId('mem'), organizationId: org.id, userId: user.id, role: idpRole!, createdAt: now });
        await tx.insert(OrganizationMemberEntity, member);
        await recordEvent({ orgId: org.id, actor, eventType: 'member.added', target, severity: 'warning', metadata: { role: idpRole, via: 'sso', accountCreated: created, groups: groups ?? [] } }, tx);
      } else if (rolesFromIdp && idpRole && idpRole !== member.role) {
        // Groups decide the role at each sign-in; an organization keeps its last Owner.
        const lastOwner = member.role === 'OWNER' && (await tx.countBy(OrganizationMemberEntity, { organizationId: org.id, role: 'OWNER' })) === 1;
        if (!lastOwner) {
          await tx.update(OrganizationMemberEntity, { id: member.id }, { role: idpRole });
          await recordEvent({ orgId: org.id, actor, eventType: 'member.role_changed', target, severity: 'warning', metadata: { from: member.role, to: idpRole, via: 'sso', groups: groups ?? [] } }, tx);
          member.role = idpRole;
        }
      }
      if (identity) await tx.update(SsoIdentityEntity, { id: identity.id }, { lastSignInAt: now, email });
      else await tx.insert(SsoIdentityEntity, { id: newId('sid'), organizationId: org.id, connectionId: c.id, issuer, subject, userId: user.id, email, createdAt: now, lastSignInAt: now });
      await tx.update(SsoConnectionEntity, { id: c.id }, { lastSignInAt: now });
      return { user, role: member.role };
    });
    if ('error' in outcome) throw await fail(outcome.error!, `Sign-in refused: ${outcome.error}`, { email, subject, groups: groups ?? [] });
    const { user, role } = outcome;

    // The provider's multi-factor sign-in, when trusted, is the second factor; otherwise the account's own applies.
    const managesCredentials = user.ssoConnectionId === c.id;
    if (!user.mfaEnabledAt && !idpMfa && mfaRequiredFor(org, role) && !managesCredentials) throw await fail('mfa', 'The organization requires a second factor; the account has none and the provider’s sign-in was not trusted as multi-factor', { email, amr });
    const mfaPending = !!user.mfaEnabledAt && !idpMfa;
    const token = createjwt(user.id);
    await sessionRepo.createSession(token, user.id, org.id, config.sessionTtlMs, { mfaPending, sourceIp: meta.ip, userAgent: meta.userAgent, ssoConnectionId: c.id, ssoIdpMfa: idpMfa });
    await recordEvent({ orgId: org.id, actor: { type: 'USER', id: user.id, name: user.fullName }, eventType: 'auth.login', target: { type: 'user', id: user.id, name: user.fullName }, metadata: { method: 'sso', issuer, subject, role, secondFactor: idpMfa ? 'identity_provider' : mfaPending ? 'pending' : 'none', amr, sourceIp: meta.ip } });
    return { purpose: 'login', token, mfaPending };
  });
}
