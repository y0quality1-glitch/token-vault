import { inOrganization } from '../../databases/scope';
import { DUAL_CONTROL_KINDS, MFA_ADMIN_ROLES, ROLE_PERMISSIONS, type DualControlKind, type ConsoleSession, type MfaRequirement, type Organization, type Role, type SessionInfo } from '@token-vault/shared';
import { config } from '../../config';
import type { LoginDto } from '../../databases/repository/auth/auth.dto';
import { hashSecret, verifySecret } from '../../lib/crypto';
import { HttpError, badRequest, forbidden, notFound } from '../../lib/errors';
import { open, seal } from '../../lib/secret-box';
import { hashRecoveryCode, newRecoveryCodes, newTotpSecret, otpauthUrl, verifyTotp } from '../../lib/totp';
import { orgRepo, sessionRepo } from '../../store/repos';
import type { SessionRecord, UserRecord } from '../../store/types';
import type { AdminContext } from '../../types/express';
import { createjwt } from '../../utils/jwt/jwt';
import { recordEvent } from '../auditService/auditService.service';
import { ThrottledError, assertNotThrottled, clearFailures, recordFailure } from './throttle';
import * as passkeys from './passkeys';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import type { ConsolePasskey } from '@token-vault/shared';

/** Whether an organization's MFA requirement covers a member with this role. */
export function mfaRequiredFor(org: Pick<Organization, 'mfaRequirement'> | null, role: Role | null): boolean {
  const r = org?.mfaRequirement ?? 'off';
  return r === 'all' || (r === 'admins' && !!role && (MFA_ADMIN_ROLES as readonly string[]).includes(role));
}

export async function sessionInfo(user: UserRecord, organizationId: string | null, session?: SessionRecord | null): Promise<SessionInfo> {
  const memberships = await orgRepo.membershipsForUser(user.id);
  const current = organizationId ? memberships.find((m) => m.organizationId === organizationId) : undefined;
  const { passwordHash: _ph, mfaTotpSecret: _s, mfaTotpPending: _p, mfaLastStep: _l, mfaRecoveryCodes, passwordChangedAt: _c, ...publicUser } = user;
  const org = current ? await inOrganization(current.organizationId, () => orgRepo.getOrganization(current.organizationId)) : null;
  return {
    user: publicUser,
    memberships,
    currentOrganization: org,
    role: current?.role ?? null,
    permissions: current ? ROLE_PERMISSIONS[current.role] : [],
    mfa: {
      enrolled: !!user.mfaEnabledAt,
      pending: !!session?.mfaPending,
      enrollmentRequired: !user.mfaEnabledAt && mfaRequiredFor(org, current?.role ?? null),
      verifiedAt: session?.mfaVerifiedAt ?? null,
      recoveryCodesLeft: (mfaRecoveryCodes ?? []).filter((c) => !c.usedAt).length,
      methods: { totp: !!user.mfaTotpSecret, passkeys: await passkeys.countPasskeys(user.id) },
    },
  };
}

/** A password an administrator may use (hardening H1a). Null when acceptable. */
const COMMON = ['password', 'passw0rd', '123456', 'qwerty', 'letmein', 'welcome', 'admin', 'iloveyou', 'monkey', 'dragon', 'football', 'tokenvault', 'token-vault', 'changeme', 'secret'];
export function passwordProblem(password: string, email: string): string | null {
  if (password.length < 12) return 'Use at least 12 characters';
  if (password.length > 200) return 'Use at most 200 characters';
  if (/^(.)\1*$/.test(password)) return 'Use more than one repeated character';
  const lower = password.toLowerCase();
  const local = email.split('@')[0]!.toLowerCase();
  if (local.length >= 4 && lower.includes(local)) return 'Do not include your email address';
  if (COMMON.some((c) => lower.replace(/[^a-z0-9-]/g, '').includes(c))) return 'Avoid common words such as "password" or "welcome"';
  return null;
}

export interface RequestMeta {
  ip: string;
  userAgent?: string;
}

/**
 * Console sign-in and account security (hardening H1a): password, then a second factor when the user
 * has one (TOTP or a recovery code); sessions the user can list and end; password changes with a
 * policy. Failed attempts are throttled in the database (per email and per address).
 */
export default class AuthService {
  /** Audits an account event in each organization the user belongs to (account events have no single organization). */
  private async audit(user: Pick<UserRecord, 'id' | 'fullName'>, eventType: string, metadata: Record<string, unknown> = {}, severity: 'info' | 'warning' = 'info') {
    // Each event is written in its own organization (row-level security, H4a).
    for (const m of await orgRepo.membershipsForUser(user.id)) {
      await inOrganization(m.organizationId, () => recordEvent({ orgId: m.organizationId, actor: { type: 'USER', id: user.id, name: user.fullName }, eventType, target: { type: 'user', id: user.id, name: user.fullName }, severity, metadata }));
    }
  }

  async login(body: LoginDto, meta: RequestMeta): Promise<{ token: string; info: SessionInfo }> {
    const email = body.email.toLowerCase();
    try {
      await assertNotThrottled(email, meta.ip);
    } catch (e) {
      if (e instanceof ThrottledError) throw new HttpError(429, 'TOO_MANY_ATTEMPTS', e.message);
      throw e;
    }
    const user = await orgRepo.findUserByEmail(email);
    if (!user || user.status !== 'ACTIVE' || !verifySecret(body.password, user.passwordHash)) {
      await recordFailure(email, meta.ip);
      if (user) await this.audit(user, 'auth.login_failed', { reason: 'password', sourceIp: meta.ip }, 'warning');
      throw new HttpError(401, 'INVALID_CREDENTIALS', 'Invalid email or password');
    }
    await clearFailures(email);
    const memberships = await orgRepo.membershipsForUser(user.id);
    const organizationId = memberships.length === 1 ? memberships[0]!.organizationId : null;
    const token = createjwt(user.id);
    // With a second factor, the session stays limited to entering it until it is verified.
    const session = await sessionRepo.createSession(token, user.id, organizationId, config.sessionTtlMs, { mfaPending: !!user.mfaEnabledAt, sourceIp: meta.ip, userAgent: meta.userAgent });
    await this.audit(user, 'auth.login', { method: 'password', secondFactor: user.mfaEnabledAt ? 'pending' : 'none', sourceIp: meta.ip });
    return { token, info: await sessionInfo(user, organizationId, session) };
  }

  /** Checks a TOTP or recovery code, and records its use (a code works once). */
  private async checkSecondFactor(user: UserRecord, code: string): Promise<'totp' | 'recovery_code' | null> {
    if (!user.mfaEnabledAt) return null;
    const c = code.trim();
    if (/^\d{6}$/.test(c.replace(/\s/g, ''))) {
      if (!user.mfaTotpSecret) return null;
      const step = verifyTotp(open(user.mfaTotpSecret, user.id), c, user.mfaLastStep ?? null);
      if (step === null) return null;
      await orgRepo.updateUserSecurity(user.id, { mfaLastStep: step });
      return 'totp';
    }
    const h = hashRecoveryCode(c);
    const codes = user.mfaRecoveryCodes ?? [];
    const hit = codes.find((r) => !r.usedAt && r.hash === h);
    if (!hit) return null;
    await orgRepo.updateUserSecurity(user.id, { mfaRecoveryCodes: codes.map((r) => (r === hit ? { ...r, usedAt: new Date().toISOString() } : r)) });
    return 'recovery_code';
  }

  /** POST /auth/mfa/verify: completes a sign-in, or refreshes the session for a sensitive action (step-up). */
  async verifyMfa(ctx: AdminContext, input: { code?: string; passkey?: AuthenticationResponseJSON }, meta: RequestMeta): Promise<SessionInfo> {
    const user = (await orgRepo.getUser(ctx.user.id))!;
    if (!user.mfaEnabledAt) throw new HttpError(409, 'MFA_NOT_ENROLLED', 'Set up an authenticator app first');
    try {
      await assertNotThrottled(user.email, meta.ip);
    } catch (e) {
      if (e instanceof ThrottledError) throw new HttpError(429, 'TOO_MANY_ATTEMPTS', e.message);
      throw e;
    }
    const method = input.passkey ? ((await passkeys.verifyPasskey(user, ctx.session, input.passkey)) ? 'passkey' : null) : await this.checkSecondFactor(user, input.code ?? '');
    if (!method) {
      await recordFailure(user.email, meta.ip);
      await this.audit(user, 'auth.mfa_failed', { sourceIp: meta.ip }, 'warning');
      throw new HttpError(401, 'MFA_CODE_INVALID', input.passkey ? 'That passkey could not be verified. Try again, or use your authenticator app or a recovery code.' : 'That code is not valid (or was already used). Enter the current code from your authenticator app, or a recovery code.');
    }
    await clearFailures(user.email);
    await sessionRepo.markMfaVerified(ctx.session.tokenHash);
    const wasPending = !!ctx.session.mfaPending;
    await this.audit(user, wasPending ? 'auth.mfa_verified' : 'auth.mfa_step_up', { method, sourceIp: meta.ip }, method === 'recovery_code' ? 'warning' : 'info');
    const session = await sessionRepo.getSessionByHash(ctx.session.tokenHash);
    return sessionInfo((await orgRepo.getUser(user.id))!, session?.organizationId ?? null, session);
  }

  /** POST /auth/mfa/totp/start: a new secret to scan; it takes effect once a code confirms it. */
  async startTotp(ctx: AdminContext): Promise<{ secret: string; otpauthUrl: string }> {
    const secret = newTotpSecret();
    await orgRepo.updateUserSecurity(ctx.user.id, { mfaTotpPending: seal(secret, ctx.user.id) });
    return { secret, otpauthUrl: otpauthUrl(secret, ctx.user.email) };
  }

  /** POST /auth/mfa/totp/confirm: the first code turns MFA on; returns ten recovery codes, shown once. */
  async confirmTotp(ctx: AdminContext, code: string): Promise<{ recoveryCodes: string[]; info: SessionInfo }> {
    const user = (await orgRepo.getUser(ctx.user.id))!;
    if (!user.mfaTotpPending) throw new HttpError(409, 'MFA_NOT_STARTED', 'Start the setup again');
    const secret = open(user.mfaTotpPending, user.id);
    const step = verifyTotp(secret, code, null);
    if (step === null) throw new HttpError(400, 'MFA_CODE_INVALID', 'That code does not match. Check the time on your phone and enter the current code.');
    const replacing = !!user.mfaTotpSecret;
    // Recovery codes are made with the first second factor; adding another keeps them.
    const recoveryCodes = user.mfaEnabledAt ? [] : newRecoveryCodes();
    await orgRepo.updateUserSecurity(user.id, { mfaTotpSecret: user.mfaTotpPending, mfaTotpPending: null, mfaEnabledAt: user.mfaEnabledAt ?? new Date().toISOString(), mfaLastStep: step, ...(recoveryCodes.length ? { mfaRecoveryCodes: recoveryCodes.map((c) => ({ hash: hashRecoveryCode(c), usedAt: null })) } : {}) });
    await sessionRepo.markMfaVerified(ctx.session.tokenHash);
    await this.audit(user, replacing ? 'auth.mfa_replaced' : 'auth.mfa_enabled', { method: 'totp' }, 'warning');
    const session = await sessionRepo.getSessionByHash(ctx.session.tokenHash);
    return { recoveryCodes, info: await sessionInfo((await orgRepo.getUser(user.id))!, session?.organizationId ?? null, session) };
  }

  /** POST /auth/mfa/disable: needs a current code, and no organization requiring MFA for this user. */
  async disableMfa(ctx: AdminContext, code: string): Promise<SessionInfo> {
    const user = (await orgRepo.getUser(ctx.user.id))!;
    for (const m of await orgRepo.membershipsForUser(user.id)) {
      const org = await inOrganization(m.organizationId, () => orgRepo.getOrganization(m.organizationId));
      if (mfaRequiredFor(org, m.role)) throw new HttpError(409, 'MFA_REQUIRED_BY_ORGANIZATION', `${org?.name ?? 'An organization'} requires a second factor for your role`);
    }
    if (!(await this.checkSecondFactor(user, code))) throw new HttpError(401, 'MFA_CODE_INVALID', 'That code is not valid');
    await orgRepo.updateUserSecurity(user.id, { mfaTotpSecret: null, mfaTotpPending: null, mfaEnabledAt: null, mfaLastStep: null, mfaRecoveryCodes: [] });
    await passkeys.deleteAllPasskeys(user.id);
    await this.audit(user, 'auth.mfa_disabled', {}, 'warning');
    return sessionInfo((await orgRepo.getUser(user.id))!, ctx.session.organizationId, ctx.session);
  }

  /** POST /auth/mfa/recoveryCodes: new codes (the old ones stop working); needs a current code. */
  async regenerateRecoveryCodes(ctx: AdminContext, code: string): Promise<{ recoveryCodes: string[] }> {
    const user = (await orgRepo.getUser(ctx.user.id))!;
    if (!(await this.checkSecondFactor(user, code))) throw new HttpError(401, 'MFA_CODE_INVALID', 'That code is not valid');
    const recoveryCodes = newRecoveryCodes();
    await orgRepo.updateUserSecurity(user.id, { mfaRecoveryCodes: recoveryCodes.map((c) => ({ hash: hashRecoveryCode(c), usedAt: null })) });
    await this.audit(user, 'auth.mfa_recovery_codes_replaced', {}, 'warning');
    return { recoveryCodes };
  }

  // ── passkeys (hardening H1b) ───────────────────────────────────

  async passkeys(ctx: AdminContext): Promise<{ items: ConsolePasskey[] }> {
    return { items: (await passkeys.listPasskeys(ctx.user.id)).map(passkeys.passkeyView) };
  }

  /** POST /auth/mfa/passkey/registerOptions: options for the browser to create a passkey. */
  async passkeyRegistrationOptions(ctx: AdminContext) {
    return passkeys.registrationOptions(ctx.user, ctx.session);
  }

  /** POST /auth/mfa/passkey/register: stores the new passkey; the first second factor also gets recovery codes. */
  async registerPasskey(ctx: AdminContext, response: RegistrationResponseJSON, name: string): Promise<{ passkey: ConsolePasskey; recoveryCodes: string[]; info: SessionInfo }> {
    const user = (await orgRepo.getUser(ctx.user.id))!;
    const key = await passkeys.registerPasskey(user, ctx.session, response, name);
    const recoveryCodes = user.mfaEnabledAt ? [] : newRecoveryCodes();
    if (!user.mfaEnabledAt) await orgRepo.updateUserSecurity(user.id, { mfaEnabledAt: new Date().toISOString(), mfaRecoveryCodes: recoveryCodes.map((c) => ({ hash: hashRecoveryCode(c), usedAt: null })) });
    await sessionRepo.markMfaVerified(ctx.session.tokenHash);
    await this.audit(user, 'auth.passkey_added', { passkeyId: key.id, name: key.name, deviceType: key.deviceType }, 'warning');
    const session = await sessionRepo.getSessionByHash(ctx.session.tokenHash);
    return { passkey: passkeys.passkeyView(key), recoveryCodes, info: await sessionInfo((await orgRepo.getUser(user.id))!, session?.organizationId ?? null, session) };
  }

  /** POST /auth/mfa/passkey/options: options for signing in (or stepping up) with a passkey. */
  async passkeyAuthenticationOptions(ctx: AdminContext) {
    return passkeys.authenticationOptions((await orgRepo.getUser(ctx.user.id))!, ctx.session);
  }

  async renamePasskey(ctx: AdminContext, id: string, name: string) {
    await passkeys.renamePasskey(ctx.user.id, id, name);
    return this.passkeys(ctx);
  }

  /** Removes a passkey; the last remaining second factor is removed with "Turn off" instead. */
  async removePasskey(ctx: AdminContext, id: string) {
    const user = (await orgRepo.getUser(ctx.user.id))!;
    if (!user.mfaTotpSecret && (await passkeys.countPasskeys(user.id)) <= 1) throw new HttpError(409, 'MFA_LAST_FACTOR', 'This is your only second factor: add another first, or turn two-step sign-in off');
    await passkeys.deletePasskey(user.id, id);
    await this.audit(user, 'auth.passkey_removed', { passkeyId: id }, 'warning');
    return this.passkeys(ctx);
  }

  /** Removes the authenticator app while a passkey remains. */
  async removeTotp(ctx: AdminContext): Promise<SessionInfo> {
    const user = (await orgRepo.getUser(ctx.user.id))!;
    if (!user.mfaTotpSecret) throw new HttpError(409, 'MFA_NOT_ENROLLED', 'No authenticator app is set up');
    if (!(await passkeys.countPasskeys(user.id))) throw new HttpError(409, 'MFA_LAST_FACTOR', 'The authenticator app is your only second factor: add a passkey first, or turn two-step sign-in off');
    await orgRepo.updateUserSecurity(user.id, { mfaTotpSecret: null, mfaTotpPending: null, mfaLastStep: null });
    await this.audit(user, 'auth.mfa_app_removed', {}, 'warning');
    return sessionInfo((await orgRepo.getUser(user.id))!, ctx.session.organizationId, ctx.session);
  }

  // ── sessions ───────────────────────────────────────────────────

  async listSessions(ctx: AdminContext): Promise<{ items: ConsoleSession[] }> {
    const rows = await sessionRepo.sessionsForUser(ctx.user.id);
    return {
      items: rows
        .filter((s) => Date.parse(s.expiresAt) > Date.now())
        .map((s) => ({ id: s.id ?? s.tokenHash.slice(0, 16), current: s.tokenHash === ctx.session.tokenHash, createdAt: s.createdAt, lastSeenAt: s.lastSeenAt ?? null, expiresAt: s.expiresAt, sourceIp: s.sourceIp ?? null, userAgent: s.userAgent ?? null })),
    };
  }

  async revokeSession(ctx: AdminContext, id: string) {
    if (!(await sessionRepo.deleteUserSession(ctx.user.id, id))) throw notFound('Session');
    await this.audit(ctx.user, 'auth.session_revoked', { sessionId: id });
    return { ok: true };
  }

  async revokeOtherSessions(ctx: AdminContext) {
    const ended = await sessionRepo.deleteOtherSessions(ctx.user.id, ctx.session.tokenHash);
    await this.audit(ctx.user, 'auth.sessions_revoked', { ended });
    return { ended };
  }

  // ── password ───────────────────────────────────────────────────

  /** POST /auth/changePassword: the current password, a new one meeting the policy; other sessions end. */
  async changePassword(ctx: AdminContext, currentPassword: string, newPassword: string) {
    const user = (await orgRepo.getUser(ctx.user.id))!;
    if (!verifySecret(currentPassword, user.passwordHash)) throw badRequest('Request validation failed', { fields: { currentPassword: 'The current password is not correct' } });
    const problem = passwordProblem(newPassword, user.email) ?? (verifySecret(newPassword, user.passwordHash) ? 'Choose a password different from the current one' : null);
    if (problem) throw badRequest('Request validation failed', { fields: { newPassword: problem } });
    await orgRepo.updateUserSecurity(user.id, { passwordHash: hashSecret(newPassword), passwordChangedAt: new Date().toISOString() });
    const ended = await sessionRepo.deleteOtherSessions(user.id, ctx.session.tokenHash);
    await this.audit(user, 'auth.password_changed', { otherSessionsEnded: ended }, 'warning');
    return { ok: true, otherSessionsEnded: ended };
  }

  // ── organization policy ────────────────────────────────────────

  /** POST /organization/security: who must use MFA, and the idle timeout (org:manage, step-up). */
  async setOrganizationSecurity(ctx: AdminContext & { org: Organization }, body: { mfaRequirement?: MfaRequirement; sessionIdleMinutes?: number; dualControl?: string[] }) {
    const fields: Record<string, string> = {};
    if (body.mfaRequirement !== undefined && !['off', 'admins', 'all'].includes(body.mfaRequirement)) fields.mfaRequirement = 'Choose off, admins or all';
    if (body.sessionIdleMinutes !== undefined && (!Number.isInteger(body.sessionIdleMinutes) || body.sessionIdleMinutes < 5 || body.sessionIdleMinutes > 480)) fields.sessionIdleMinutes = 'Between 5 and 480 minutes';
    const kinds = DUAL_CONTROL_KINDS.map((k) => k.kind) as string[];
    if (body.dualControl !== undefined && (!Array.isArray(body.dualControl) || body.dualControl.some((k) => !kinds.includes(k)))) fields.dualControl = `Choose from ${kinds.join(', ')}`;
    if (Object.keys(fields).length) throw badRequest('Request validation failed', { fields });
    // Requiring MFA without having it would lock the person setting it out of everything but enrollment.
    if (body.mfaRequirement && body.mfaRequirement !== 'off' && !ctx.user.mfaEnabledAt) throw new HttpError(409, 'MFA_NOT_ENROLLED', 'Set up your own second factor first (Account → Security)');
    const before = ctx.org;
    const patch = { ...(body.mfaRequirement ? { mfaRequirement: body.mfaRequirement } : {}), ...(body.sessionIdleMinutes ? { sessionIdleMinutes: body.sessionIdleMinutes } : {}), ...(body.dualControl ? { dualControl: [...new Set(body.dualControl)] as DualControlKind[] } : {}), updatedAt: new Date().toISOString() };
    const updated = await orgRepo.updateOrganization(ctx.org.id, patch);
    const weakened = ((before.mfaRequirement ?? 'off') !== 'off' && patch.mfaRequirement === 'off') || (before.dualControl ?? []).some((k) => patch.dualControl && !patch.dualControl.includes(k));
    await recordEvent({ orgId: ctx.org.id, actor: { type: 'USER', id: ctx.user.id, name: ctx.user.fullName }, eventType: 'organization.security_updated', target: { type: 'organization', id: ctx.org.id, name: ctx.org.name }, severity: weakened ? 'warning' : 'info', metadata: { mfaRequirement: { from: before.mfaRequirement ?? 'off', to: updated.mfaRequirement }, sessionIdleMinutes: { from: before.sessionIdleMinutes ?? 30, to: updated.sessionIdleMinutes }, dualControl: { from: before.dualControl ?? [], to: updated.dualControl ?? [] } } });
    return updated;
  }

  // ── existing ───────────────────────────────────────────────────

  async logout(token: string | undefined) {
    if (token) await sessionRepo.deleteSession(token);
    return { ok: true };
  }

  /** POC placeholder: always the same answer, so it can't be used to find accounts. */
  forgotPassword() {
    return { ok: true, message: 'If an account exists, a reset link will be sent. (Placeholder in the POC: no email is sent.)' };
  }

  async selectOrganization(ctx: AdminContext, organizationId: string): Promise<SessionInfo> {
    if (!(await inOrganization(organizationId, () => orgRepo.getMembership(ctx.user.id, organizationId)))) throw forbidden('You are not a member of that organization');
    await sessionRepo.setSessionOrganization(ctx.session.tokenHash, organizationId);
    return sessionInfo(ctx.user, organizationId, await sessionRepo.getSessionByHash(ctx.session.tokenHash));
  }
}

