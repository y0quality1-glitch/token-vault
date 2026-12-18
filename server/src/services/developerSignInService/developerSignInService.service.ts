import { randomBytes, randomInt } from 'node:crypto';
import { In, IsNull, MoreThan } from 'typeorm';
import {
  CONSOLE_ISSUER,
  CONSOLE_ISSUER_ID,
  DEVELOPER_ACCESS_PREFIX,
  DEVELOPER_REFRESH_PREFIX,
  DEVELOPER_SIGN_IN_LIMITS as LIMITS,
  PERMISSIONS,
  USER_CODE_ALPHABET,
  formatUserCode,
  normalizeUserCode,
  roleHas,
  type ActingUser,
  type DeveloperSession,
  type DeveloperTokenResult,
  type DeviceSignInView,
  type DeviceStartResult,
  type Role,
} from '@token-vault/shared';
import { config } from '../../config';
import { db, transaction, type Executor } from '../../databases/client';
import { asSystem, inOrganization, setScopeOrganization } from '../../databases/scope';
import { AgentEntity, DeveloperSessionEntity, DeviceSignInEntity, OrganizationEntity, OrganizationMemberEntity, UserEntity } from '../../entities';
import { hashSecret, verifySecret } from '../../lib/crypto';
import { HttpError, forbidden, notFound } from '../../lib/errors';
import { newId } from '../../lib/ids';
import { hit } from '../../lib/rate-limit';
import { agentRepo } from '../../store/repos';
import type { AgentRecord } from '../../store/types';
import { recordEvent, userActor, type Actor } from '../auditService/auditService.service';
import type { OrgContext } from '../baseService';

/**
 * Hardening H6b: developer sign-in (OAuth 2.0 device authorization grant, RFC 8628).
 *
 *  1. The tool calls POST /agent/v1/auth/device/start and shows the person a code (WDJB-MJHT) and
 *     the console address (/device).
 *  2. The person signs in to the console as usual (single sign-on, second factor), enters or follows
 *     the code, sees the tool's name and address, picks an agent and approves (fresh second factor).
 *  3. The tool polls /device/token with its device code and gets an access token (tvus_, one hour)
 *     and a refresh token (tvur_, until the session ends: the organization's developer session length).
 *
 * The access token acts as the agent on behalf of the person: every request runs the agent's grants
 * and policies with the person as the acting user (a grant that does not allow acting for users
 * refuses it), and the audit shows both. On every use the person must still be an active member who
 * may use the agent (its owner, or a role that manages any agent), and the agent must still be active
 * and allow developer sign-in; otherwise the session ends. Secrets are not read through developer
 * sessions: raw values belong to workloads, not to tools on a laptop.
 */

export class DeviceFlowError extends HttpError {}

const now = () => new Date().toISOString();
const iso = (ms: number) => new Date(ms).toISOString();
/** Record a session's use at most this often from the same address. */
const RECORD_EVERY_MS = 60_000;

function token(prefix: string) {
  const keyId = randomBytes(6).toString('hex');
  return { keyId, secret: `${prefix}${keyId}_${randomBytes(24).toString('base64url')}` };
}
const withKeyId = (prefix: string, keyId: string) => `${prefix}${keyId}_${randomBytes(24).toString('base64url')}`;

function parse(prefix: string, value: string): { keyId: string } | null {
  if (!value.startsWith(prefix)) return null;
  const m = /^([0-9a-f]{12})_[A-Za-z0-9_-]{20,64}$/.exec(value.slice(prefix.length));
  return m ? { keyId: m[1]! } : null;
}

const DEVICE_CODE_PREFIX = 'tvdc_';

function userCode(): string {
  let c = '';
  for (let i = 0; i < 8; i++) c += USER_CODE_ALPHABET[randomInt(USER_CODE_ALPHABET.length)];
  return c;
}

/** A client name as the tool states it: shown to the person approving, so printable and short. */
function clientName(raw: unknown): string {
  const s = typeof raw === 'string' ? raw.replace(/[^\x20-\x7E]/g, '').trim().slice(0, 80) : '';
  return s || 'Token Vault CLI';
}

/** Whether this person may sign in as this agent (and why not). */
function eligibility(agent: Pick<AgentRecord, 'status' | 'developerSignIn' | 'ownerUserId'> | null, userId: string, role: Role | null): string | null {
  if (!agent) return 'The agent no longer exists.';
  if (agent.status !== 'ACTIVE') return 'The agent is disabled.';
  if (!agent.developerSignIn) return 'The agent does not allow developer sign-in (Agents → agent → Allow developer sign-in).';
  if (!role) return 'You are no longer a member of this organization.';
  if (agent.ownerUserId !== userId && !roleHas(role, PERMISSIONS.AGENT_MANAGE_ANY)) return 'Only the agent’s owner, or an administrator who manages every agent, can sign in as it.';
  return null;
}

async function membership(orgId: string, userId: string, ex: Executor = db): Promise<{ role: Role | null; user: UserEntity | null }> {
  const [m, user] = await Promise.all([ex.findOneBy(OrganizationMemberEntity, { organizationId: orgId, userId }), ex.findOneBy(UserEntity, { id: userId })]);
  return { role: user?.status === 'ACTIVE' ? (m?.role ?? null) : null, user };
}

export const actingUserOf = (user: Pick<UserEntity, 'id' | 'email' | 'fullName'>, role: Role): ActingUser => ({
  sub: user.id,
  email: user.email,
  name: user.fullName,
  groups: [role],
  permissions: null,
  issuerId: CONSOLE_ISSUER_ID,
  issuer: CONSOLE_ISSUER,
});

const sessionActor = (user: Pick<UserEntity, 'id' | 'fullName'>): Actor => ({ type: 'USER', id: user.id, name: user.fullName });

// ---------------------------------------------------------------- the tool's side (agent API, no credential)

export async function startDeviceSignIn(input: { body: unknown; sourceIp: string }): Promise<DeviceStartResult> {
  if (!(await hit(`device:ip:${input.sourceIp}`, LIMITS.STARTS_PER_MINUTE)).allowed) throw new DeviceFlowError(429, 'RATE_LIMITED', 'Too many sign-ins started from this address; wait a minute');
  const b = (input.body && typeof input.body === 'object' ? input.body : {}) as Record<string, unknown>;
  const code = token(DEVICE_CODE_PREFIX);
  const created = Date.now();
  let user = '';
  for (let attempt = 0; attempt < 5 && !user; attempt++) {
    const candidate = userCode();
    try {
      await asSystem('device sign-in start', () =>
        db.insert(DeviceSignInEntity, {
          id: newId('dsi'),
          organizationId: null,
          deviceCodeId: code.keyId,
          deviceCodeHash: hashSecret(code.secret),
          userCode: candidate,
          clientName: clientName(b.client_name),
          clientIp: input.sourceIp,
          status: 'PENDING',
          userId: null,
          agentId: null,
          sessionId: null,
          decidedAt: null,
          lastPolledAt: null,
          createdAt: iso(created),
          expiresAt: iso(created + LIMITS.DEVICE_CODE_TTL_S * 1000),
        }),
      );
      user = candidate;
    } catch (e) {
      if (!/device_sign_ins_pending_code|duplicate key/.test((e as Error).message)) throw e;
    }
  }
  if (!user) throw new DeviceFlowError(503, 'TRY_AGAIN', 'Could not start a sign-in; try again');
  const uri = `${config.consolePublicUrl}/device`;
  return { device_code: code.secret, user_code: formatUserCode(user), verification_uri: uri, verification_uri_complete: `${uri}?code=${formatUserCode(user)}`, expires_in: LIMITS.DEVICE_CODE_TTL_S, interval: LIMITS.POLL_INTERVAL_S };
}

/**
 * The tool polls with its device code. RFC 8628 answers: authorization_pending, slow_down,
 * access_denied, expired_token; once approved, the session's tokens (once: the code is then used up).
 */
export async function pollDeviceToken(input: { body: unknown; sourceIp: string }): Promise<DeveloperTokenResult> {
  const b = (input.body && typeof input.body === 'object' ? input.body : {}) as Record<string, unknown>;
  const raw = typeof b.device_code === 'string' ? b.device_code : '';
  const parsed = parse(DEVICE_CODE_PREFIX, raw);
  const row = parsed ? await asSystem('device sign-in poll', () => db.findOneBy(DeviceSignInEntity, { deviceCodeId: parsed.keyId })) : null;
  if (!row || !verifySecret(raw, row.deviceCodeHash)) throw new DeviceFlowError(400, 'invalid_grant', 'Unknown device code; start the sign-in again');
  const t = Date.now();
  if (row.status === 'PENDING' && Date.parse(row.expiresAt) <= t) {
    await asSystem('device sign-in expiry', () => db.update(DeviceSignInEntity, { id: row.id, status: 'PENDING' }, { status: 'EXPIRED' }));
    throw new DeviceFlowError(400, 'expired_token', 'The code expired before anyone approved it; start the sign-in again');
  }
  if (row.status === 'EXPIRED' || row.status === 'USED') throw new DeviceFlowError(400, 'expired_token', 'This sign-in is over; start it again');
  if (row.status === 'DENIED') throw new DeviceFlowError(400, 'access_denied', 'The sign-in was denied in the console');
  if (row.status === 'PENDING') {
    const tooSoon = row.lastPolledAt && t - Date.parse(row.lastPolledAt) < (LIMITS.POLL_INTERVAL_S - 1) * 1000;
    await asSystem('device sign-in poll', () => db.update(DeviceSignInEntity, { id: row.id }, { lastPolledAt: iso(t) }));
    if (tooSoon) throw new DeviceFlowError(400, 'slow_down', `Poll at most every ${LIMITS.POLL_INTERVAL_S} seconds`);
    throw new DeviceFlowError(400, 'authorization_pending', 'Waiting for the person to approve the sign-in in the console');
  }
  // APPROVED: issue the session once.
  const orgId = row.organizationId!;
  setScopeOrganization(orgId);
  return inOrganization(orgId, () =>
    transaction(async (tx) => {
      const used = await tx.createQueryBuilder().update(DeviceSignInEntity).set({ status: 'USED' }).where('id = :id AND status = :s', { id: row.id, s: 'APPROVED' }).execute();
      if (!used.affected) throw new DeviceFlowError(400, 'expired_token', 'This sign-in is over; start it again');
      const [org, agent, who] = await Promise.all([tx.findOneBy(OrganizationEntity, { id: orgId }), agentRepo.getAgent(orgId, row.agentId!, tx), membership(orgId, row.userId!, tx)]);
      const problem = !org ? 'The organization no longer exists.' : eligibility(agent, row.userId!, who.role);
      if (problem) throw new DeviceFlowError(400, 'access_denied', problem);
      const access = token(DEVELOPER_ACCESS_PREFIX);
      const refresh = withKeyId(DEVELOPER_REFRESH_PREFIX, access.keyId);
      const ends = t + (org!.developerSessionHours ?? LIMITS.DEFAULT_SESSION_HOURS) * 3_600_000;
      const accessEnds = Math.min(ends, t + LIMITS.ACCESS_TTL_S * 1000);
      const session: DeveloperSessionEntity = Object.assign(new DeveloperSessionEntity(), {
        id: newId('dses'),
        organizationId: orgId,
        userId: row.userId!,
        agentId: agent!.id,
        keyId: access.keyId,
        accessHash: hashSecret(access.secret),
        accessExpiresAt: iso(accessEnds),
        refreshHash: hashSecret(refresh),
        clientName: row.clientName,
        createdIp: input.sourceIp,
        createdAt: iso(t),
        expiresAt: iso(ends),
        lastUsedAt: null,
        lastUsedIp: null,
        revokedAt: null,
        revokedBy: null,
        revocationReason: null,
      });
      await tx.insert(DeveloperSessionEntity, session);
      await tx.update(DeviceSignInEntity, { id: row.id }, { sessionId: session.id });
      await recordEvent({ orgId, actor: sessionActor(who.user!), eventType: 'developer.session_started', target: { type: 'agent', id: agent!.id, name: agent!.name }, metadata: { sessionId: session.id, clientName: row.clientName, sourceIp: input.sourceIp, approvedFromIp: row.clientIp, expiresAt: session.expiresAt } }, tx);
      return tokenResult(session, access.secret, accessEnds, agent!, who.user!, org!, refresh);
    }),
  );
}

function tokenResult(s: DeveloperSessionEntity, access: string, accessEnds: number, agent: { id: string; name: string }, user: UserEntity, org: OrganizationEntity, refresh?: string): DeveloperTokenResult {
  return {
    access_token: access,
    ...(refresh ? { refresh_token: refresh } : {}),
    token_type: 'Bearer',
    expires_at: iso(accessEnds),
    expires_in: Math.max(0, Math.floor((accessEnds - Date.now()) / 1000)),
    session_id: s.id,
    session_expires_at: s.expiresAt,
    agent: { id: agent.id, name: agent.name },
    user: { id: user.id, email: user.email, name: user.fullName },
    organization: { id: org.id, name: org.name, slug: org.slug },
  };
}

/** Ends a session (sign-out, or a check failed), audited once. */
async function endSession(s: DeveloperSessionEntity, reason: string, by: Actor, ex: Executor = db): Promise<void> {
  const r = await ex.createQueryBuilder().update(DeveloperSessionEntity).set({ revokedAt: now(), revokedBy: by.id, revocationReason: reason }).where('id = :id AND revoked_at IS NULL', { id: s.id }).execute();
  if (!r.affected) return;
  const agent = await ex.findOneBy(AgentEntity, { id: s.agentId });
  await recordEvent({ orgId: s.organizationId, actor: by, eventType: 'developer.session_ended', target: { type: 'agent', id: s.agentId, name: agent?.name ?? s.agentId }, metadata: { sessionId: s.id, userId: s.userId, reason } }, ex);
}

const SYSTEM: Actor = { type: 'SYSTEM', id: 'developer-sign-in', name: 'Developer sign-in' };

/** A new access token for the session (the refresh token stays the same until the session ends). */
export async function refreshDeveloperSession(input: { body: unknown; sourceIp: string }): Promise<DeveloperTokenResult> {
  const b = (input.body && typeof input.body === 'object' ? input.body : {}) as Record<string, unknown>;
  const raw = typeof b.refresh_token === 'string' ? b.refresh_token : '';
  const parsed = parse(DEVELOPER_REFRESH_PREFIX, raw);
  const s = parsed ? await asSystem('developer session refresh', () => db.findOneBy(DeveloperSessionEntity, { keyId: parsed.keyId })) : null;
  const invalid = () => new DeviceFlowError(401, 'SESSION_ENDED', 'The developer session ended; sign in again (token-vault login)');
  if (!s || !verifySecret(raw, s.refreshHash) || s.revokedAt || Date.parse(s.expiresAt) <= Date.now()) throw invalid();
  setScopeOrganization(s.organizationId);
  return inOrganization(s.organizationId, async () => {
    const [org, agent, who] = await Promise.all([db.findOneBy(OrganizationEntity, { id: s.organizationId }), agentRepo.getAgent(s.organizationId, s.agentId), membership(s.organizationId, s.userId)]);
    const problem = !org ? 'The organization no longer exists.' : eligibility(agent, s.userId, who.role);
    if (problem) {
      await endSession(s, problem, SYSTEM);
      throw new DeviceFlowError(401, 'SESSION_ENDED', `${problem} The developer session ended.`);
    }
    const access = withKeyId(DEVELOPER_ACCESS_PREFIX, s.keyId);
    const accessEnds = Math.min(Date.parse(s.expiresAt), Date.now() + LIMITS.ACCESS_TTL_S * 1000);
    const r = await db.createQueryBuilder().update(DeveloperSessionEntity).set({ accessHash: hashSecret(access), accessExpiresAt: iso(accessEnds), lastUsedAt: now(), lastUsedIp: input.sourceIp }).where('id = :id AND revoked_at IS NULL', { id: s.id }).execute();
    if (!r.affected) throw invalid();
    return tokenResult(s, access, accessEnds, agent!, who.user!, org!);
  });
}

/** Signs out: ends the session the access or refresh token belongs to. */
export async function signOutDeveloperSession(input: { authorization?: string; body: unknown }): Promise<{ ended: boolean }> {
  const b = (input.body && typeof input.body === 'object' ? input.body : {}) as Record<string, unknown>;
  const bearer = /^Bearer\s+(\S+)$/i.exec(input.authorization ?? '')?.[1] ?? '';
  const raw = typeof b.refresh_token === 'string' ? b.refresh_token : bearer;
  const kind = raw.startsWith(DEVELOPER_REFRESH_PREFIX) ? DEVELOPER_REFRESH_PREFIX : DEVELOPER_ACCESS_PREFIX;
  const parsed = parse(kind, raw);
  const s = parsed ? await asSystem('developer session sign-out', () => db.findOneBy(DeveloperSessionEntity, { keyId: parsed.keyId })) : null;
  if (!s || !verifySecret(raw, kind === DEVELOPER_REFRESH_PREFIX ? s.refreshHash : s.accessHash)) throw new DeviceFlowError(401, 'SESSION_ENDED', 'Not a current developer session');
  if (s.revokedAt) return { ended: false };
  const user = await asSystem('developer session sign-out', () => db.findOneBy(UserEntity, { id: s.userId }));
  await inOrganization(s.organizationId, () => endSession(s, 'Signed out', user ? sessionActor(user) : SYSTEM));
  return { ended: true };
}

export interface ResolvedDeveloperSession {
  agent: AgentRecord;
  actingUser: ActingUser;
  session: DeveloperSessionEntity;
}

/**
 * The agent and person a developer access token acts as, or null (unknown, wrong, expired, ended).
 * Checks the person's membership and the agent on every use; a failed check ends the session.
 */
export async function resolveDeveloperSession(raw: string, sourceIp: string | null): Promise<ResolvedDeveloperSession | null> {
  const parsed = parse(DEVELOPER_ACCESS_PREFIX, raw);
  if (!parsed) return null;
  // H4a: the key id names the session before its organization is known; from then on the request acts in it.
  const s = await asSystem('developer session lookup', () => db.findOneBy(DeveloperSessionEntity, { keyId: parsed.keyId }));
  const t = Date.now();
  if (!s || s.revokedAt || Date.parse(s.accessExpiresAt) <= t || Date.parse(s.expiresAt) <= t || !verifySecret(raw, s.accessHash)) return null;
  setScopeOrganization(s.organizationId);
  const [agent, who] = await Promise.all([agentRepo.getAgent(s.organizationId, s.agentId), membership(s.organizationId, s.userId)]);
  const problem = eligibility(agent, s.userId, who.role);
  if (problem) {
    await endSession(s, problem, SYSTEM);
    return null;
  }
  if (!s.lastUsedAt || t - Date.parse(s.lastUsedAt) >= RECORD_EVERY_MS || s.lastUsedIp !== sourceIp) {
    await db.update(DeveloperSessionEntity, { id: s.id }, { lastUsedAt: iso(t), lastUsedIp: sourceIp });
  }
  return { agent: agent!, actingUser: actingUserOf(who.user!, who.role!), session: s };
}

// ---------------------------------------------------------------- the console's side

const view = (s: DeveloperSessionEntity, agents: Map<string, string>, users: Map<string, UserEntity>): DeveloperSession => ({
  id: s.id,
  agent: { id: s.agentId, name: agents.get(s.agentId) ?? 'Deleted agent' },
  user: { id: s.userId, name: users.get(s.userId)?.fullName ?? 'Unknown user', email: users.get(s.userId)?.email ?? '' },
  clientName: s.clientName,
  createdIp: s.createdIp,
  createdAt: s.createdAt,
  expiresAt: s.expiresAt,
  lastUsedAt: s.lastUsedAt,
  lastUsedIp: s.lastUsedIp,
  revokedAt: s.revokedAt,
});

export default class DeveloperSignInService {
  private async pending(userCodeInput: unknown): Promise<DeviceSignInEntity> {
    const code = normalizeUserCode(typeof userCodeInput === 'string' ? userCodeInput : '');
    if (!code) throw new HttpError(400, 'VALIDATION_ERROR', 'Enter the 8-character code the tool shows, e.g. WDJB-MJHT', { fields: { userCode: 'Eight letters and digits' } });
    // A pending sign-in has no organization yet: found by its code.
    const row = await asSystem('device sign-in lookup', () => db.findOneBy(DeviceSignInEntity, { userCode: code, status: 'PENDING' }));
    if (!row || Date.parse(row.expiresAt) <= Date.now()) throw notFound('Sign-in for this code (it may have expired; start it again in the tool)');
    return row;
  }

  /** Agents this person may sign in as, in the current organization. */
  private async eligibleAgents(ctx: OrgContext) {
    const agents = await db.find(AgentEntity, { where: { organizationId: ctx.org.id, status: 'ACTIVE', developerSignIn: true }, order: { name: 'ASC' } });
    return agents.filter((a) => !eligibility(a as never, ctx.user.id, ctx.role)).map((a) => ({ id: a.id, name: a.name, environment: a.environment }));
  }

  /** POST /deviceSignIn/lookup: what is asking to sign in, before approving it. */
  async lookup(ctx: OrgContext, body: { userCode?: unknown }): Promise<DeviceSignInView> {
    const row = await this.pending(body.userCode);
    return { userCode: formatUserCode(row.userCode), clientName: row.clientName, clientIp: row.clientIp, createdAt: row.createdAt, expiresAt: row.expiresAt, status: row.status, agents: await this.eligibleAgents(ctx) };
  }

  /** POST /deviceSignIn/approve: the person approves the sign-in as one agent (fresh second factor). */
  async approve(ctx: OrgContext, body: { userCode?: unknown; agentId?: unknown }): Promise<{ approved: true; agent: { id: string; name: string } }> {
    const row = await this.pending(body.userCode);
    const agent = await agentRepo.getAgent(ctx.org.id, String(body.agentId ?? ''));
    const problem = eligibility(agent, ctx.user.id, ctx.role);
    if (problem) throw forbidden(problem);
    // System scope for the whole transaction: the pending row has no organization until this sets it
    // (a transaction's scope is fixed when it starts).
    return asSystem('device sign-in approval', () =>
      transaction(async (tx) => {
        const r = await tx.createQueryBuilder().update(DeviceSignInEntity).set({ status: 'APPROVED', organizationId: ctx.org.id, userId: ctx.user.id, agentId: agent!.id, decidedAt: now() }).where('id = :id AND status = :s', { id: row.id, s: 'PENDING' }).execute();
        if (!r.affected) throw notFound('Sign-in for this code');
        await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'developer.sign_in_approved', target: { type: 'agent', id: agent!.id, name: agent!.name }, severity: 'warning', metadata: { clientName: row.clientName, clientIp: row.clientIp, signInId: row.id } }, tx);
        return { approved: true as const, agent: { id: agent!.id, name: agent!.name } };
      }),
    );
  }

  /** POST /deviceSignIn/deny: not me, or not now. */
  async deny(ctx: OrgContext, body: { userCode?: unknown }): Promise<{ denied: true }> {
    const row = await this.pending(body.userCode);
    await asSystem('device sign-in denial', () =>
      transaction(async (tx) => {
        await tx.createQueryBuilder().update(DeviceSignInEntity).set({ status: 'DENIED', organizationId: ctx.org.id, userId: ctx.user.id, decidedAt: now() }).where('id = :id AND status = :s', { id: row.id, s: 'PENDING' }).execute();
        await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'developer.sign_in_denied', target: { type: 'user', id: ctx.user.id, name: ctx.user.fullName }, severity: 'warning', metadata: { clientName: row.clientName, clientIp: row.clientIp, signInId: row.id } }, tx);
      }),
    );
    return { denied: true };
  }

  /**
   * POST /developerSession/getall: current sessions. Everyone sees their own; people who manage
   * every agent see all, and agent owners see those of their agents. Filter by agent with `agentId`.
   */
  async list(ctx: OrgContext, body: { agentId?: unknown }): Promise<{ items: DeveloperSession[] }> {
    const agentId = typeof body.agentId === 'string' && body.agentId ? body.agentId : undefined;
    const rows = await db.find(DeveloperSessionEntity, { where: { organizationId: ctx.org.id, revokedAt: IsNull(), expiresAt: MoreThan(now()), ...(agentId ? { agentId } : {}) }, order: { createdAt: 'DESC' }, take: 200 });
    const agents = rows.length ? await db.findBy(AgentEntity, { id: In([...new Set(rows.map((r) => r.agentId))]) }) : [];
    const all = roleHas(ctx.role, PERMISSIONS.AGENT_MANAGE_ANY);
    const visible = rows.filter((r) => all || r.userId === ctx.user.id || agents.find((a) => a.id === r.agentId)?.ownerUserId === ctx.user.id);
    const users = visible.length ? await db.findBy(UserEntity, { id: In([...new Set(visible.map((r) => r.userId))]) }) : [];
    return { items: visible.map((r) => view(r, new Map(agents.map((a) => [a.id, a.name])), new Map(users.map((u) => [u.id, u])))) };
  }

  /** POST /developerSession/revoke: ends a session (your own, your agent's, or any with agent:manage:any). */
  async revoke(ctx: OrgContext, body: { id?: unknown }): Promise<{ revoked: boolean }> {
    const s = await db.findOneBy(DeveloperSessionEntity, { id: String(body.id ?? ''), organizationId: ctx.org.id });
    if (!s) throw notFound('Developer session');
    const agent = await db.findOneBy(AgentEntity, { id: s.agentId });
    if (s.userId !== ctx.user.id && agent?.ownerUserId !== ctx.user.id && !roleHas(ctx.role, PERMISSIONS.AGENT_MANAGE_ANY)) throw forbidden('You can end your own sessions and those of agents you own');
    if (s.revokedAt) return { revoked: false };
    await endSession(s, s.userId === ctx.user.id ? 'Ended by the person' : `Ended by ${ctx.user.fullName}`, userActor(ctx));
    return { revoked: true };
  }
}
