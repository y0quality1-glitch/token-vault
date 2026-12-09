import { randomBytes } from 'node:crypto';
import { In, IsNull, MoreThan } from 'typeorm';
import { WORKLOAD_LIMITS, WORKLOAD_SESSION_PREFIX, bindingMatches, workloadBindingProblem, type WorkloadBinding, type WorkloadIdentity, type WorkloadIdentityKind, type WorkloadLoginResult } from '@token-vault/shared';
import { config } from '../../config';
import { hit } from '../../lib/rate-limit';
import { db, transaction } from '../../databases/client';
import { asSystem, setScopeOrganization } from '../../databases/scope';
import { AgentEntity, WorkloadIdentityEntity, WorkloadSessionEntity } from '../../entities';
import { hashSecret, verifySecret } from '../../lib/crypto';
import { HttpError, badRequest, conflict, notFound } from '../../lib/errors';
import { newId } from '../../lib/ids';
import { JwksFetchError, decodeWorkloadToken, jwksFromUrl, jwksUrlProblem, parseJwks, verifyWorkloadToken, type DecodedToken, type JwksKey } from '../../lib/workload-token';
import { agentRepo } from '../../store/repos';
import type { AgentRecord } from '../../store/types';
import { recordEvent, userActor, type Actor } from '../auditService/auditService.service';
import type { OrgContext } from '../baseService';

/**
 * Workload identity (spec 4.9.15): applications sign in with the token their platform gives them
 * (Kubernetes service account, GitHub Actions, cloud OIDC) instead of a stored Token Vault key.
 *
 * Admin side (Settings → Workload identity, policy:manage): register an issuer, its public keys
 * (pasted JWKS or a JWKS address on the operator's allow-list), the audience tokens must carry,
 * and bindings from a token's subject and claims to an agent.
 *
 * Agent side: POST /agent/v1/auth/workload `{token, identity_id?, agent_id?}` verifies the token
 * and returns a short-lived credential (`tvws_…`, at most the identity's session TTL and never past
 * the token's own expiry) that authenticates as the bound agent, with that agent's grants. Every
 * login and refused login is audited. Changing an identity's keys, issuer, audience or bindings,
 * disabling or deleting it, ends its sessions.
 */

export class WorkloadLoginError extends HttpError {}

export interface WorkloadIdentityInput {
  id?: string;
  name: string;
  kind: WorkloadIdentityKind;
  issuer: string;
  audience: string;
  jwks?: string | null;
  jwksUrl?: string | null;
  maxTokenLifetimeSeconds?: number;
  sessionTtlSeconds?: number;
  bindings: WorkloadBinding[];
  enabled?: boolean;
}

const now = () => new Date().toISOString();

const view = (e: WorkloadIdentityEntity): WorkloadIdentity => ({
  id: e.id,
  organizationId: e.organizationId,
  name: e.name,
  kind: e.kind,
  issuer: e.issuer,
  audience: e.audience,
  jwks: e.jwks,
  jwksUrl: e.jwksUrl,
  maxTokenLifetimeSeconds: e.maxTokenLifetimeSeconds,
  sessionTtlSeconds: e.sessionTtlSeconds,
  bindings: e.bindings,
  enabled: e.enabled,
  createdBy: { id: e.createdBy, name: e.createdByName },
  createdAt: e.createdAt,
  updatedAt: e.updatedAt,
  lastUsedAt: e.lastUsedAt,
});

// ---------------------------------------------------------------- sessions

export function generateWorkloadSession() {
  const keyId = randomBytes(6).toString('hex');
  const token = `${WORKLOAD_SESSION_PREFIX}${keyId}_${randomBytes(24).toString('base64url')}`;
  return { keyId, token, hash: hashSecret(token) };
}

export function parseWorkloadSession(token: string): { keyId: string } | null {
  const m = /^tvws_([0-9a-f]{12})_[A-Za-z0-9_-]{20,64}$/.exec(token);
  return m ? { keyId: m[1]! } : null;
}

/** The agent a workload session credential authenticates as, or null (unknown, wrong, expired or revoked). */
export async function resolveWorkloadSession(token: string): Promise<AgentRecord | null> {
  const parsed = parseWorkloadSession(token);
  if (!parsed) return null;
  // H4a: the key id names the session before its organization is known; from then on the request acts in it.
  const s = await asSystem('workload session lookup', () => db.findOneBy(WorkloadSessionEntity, { keyId: parsed.keyId }));
  if (!s || s.revokedAt || Date.parse(s.expiresAt) <= Date.now() || !verifySecret(token, s.credentialHash)) return null;
  setScopeOrganization(s.organizationId);
  return agentRepo.getAgent(s.organizationId, s.agentId);
}

export default class WorkloadIdentityService {
  // ── admin ──────────────────────────────────────────────────────

  async list(orgId: string): Promise<{ items: (WorkloadIdentity & { activeSessions: number })[]; total: number }> {
    const rows = await db.find(WorkloadIdentityEntity, { where: { organizationId: orgId }, order: { createdAt: 'ASC' } });
    const counts = rows.length
      ? await db
          .createQueryBuilder(WorkloadSessionEntity, 's')
          .select('s.identity_id', 'identityId')
          .addSelect('COUNT(*)', 'n')
          .where('s.identity_id IN (:...ids) AND s.revoked_at IS NULL AND s.expires_at > now()', { ids: rows.map((r) => r.id) })
          .groupBy('s.identity_id')
          .getRawMany<{ identityId: string; n: string }>()
      : [];
    const items = rows.map((r) => ({ ...view(r), activeSessions: Number(counts.find((c) => c.identityId === r.id)?.n ?? 0) }));
    return { items, total: items.length };
  }

  /** Active sessions of one identity (newest first). */
  async sessions(orgId: string, identityId: string) {
    const rows = await db.find(WorkloadSessionEntity, { where: { organizationId: orgId, identityId, revokedAt: IsNull(), expiresAt: MoreThan(now()) }, order: { createdAt: 'DESC' }, take: 200 });
    const agents = rows.length ? await db.findBy(AgentEntity, { id: In([...new Set(rows.map((r) => r.agentId))]) }) : [];
    return { items: rows.map((r) => ({ id: r.id, agent: { id: r.agentId, name: agents.find((a) => a.id === r.agentId)?.name ?? 'Deleted agent' }, subject: r.subject, sourceIp: r.sourceIp, createdAt: r.createdAt, expiresAt: r.expiresAt })) };
  }

  private async validate(orgId: string, dto: WorkloadIdentityInput): Promise<Record<string, string>> {
    const fields: Record<string, string> = {};
    if (!dto.name || dto.name.trim().length < 3 || dto.name.length > 80) fields.name = 'Name must be 3–80 characters';
    if (!['kubernetes', 'github_actions', 'oidc'].includes(dto.kind)) fields.kind = 'Choose Kubernetes, GitHub Actions or another OIDC issuer';
    if (!dto.issuer || dto.issuer.length > 300 || /\s/.test(dto.issuer)) fields.issuer = 'The issuer is the token’s iss claim, exactly (1–300 characters, no spaces)';
    if (!dto.audience || dto.audience.length > 300 || /\s/.test(dto.audience)) fields.audience = 'The audience is 1–300 characters, no spaces';
    const jwks = dto.jwks?.trim() || null;
    const jwksUrl = dto.jwksUrl?.trim() || null;
    if (!!jwks === !!jwksUrl) fields.jwks = 'Paste the issuer’s public keys (JWKS), or give the address to fetch them from, not both';
    else if (jwks) {
      const parsed = parseJwks(jwks);
      if (!parsed.ok) fields.jwks = parsed.reason;
    } else {
      const problem = jwksUrlProblem(jwksUrl!);
      if (problem) fields.jwksUrl = problem;
    }
    const life = dto.maxTokenLifetimeSeconds ?? WORKLOAD_LIMITS.DEFAULT_TOKEN_LIFETIME_S;
    if (!Number.isInteger(life) || life < 60 || life > WORKLOAD_LIMITS.MAX_TOKEN_LIFETIME_S) fields.maxTokenLifetimeSeconds = `Between 60 and ${WORKLOAD_LIMITS.MAX_TOKEN_LIFETIME_S} seconds`;
    const ttl = dto.sessionTtlSeconds ?? WORKLOAD_LIMITS.DEFAULT_SESSION_TTL_S;
    if (!Number.isInteger(ttl) || ttl < WORKLOAD_LIMITS.MIN_SESSION_TTL_S || ttl > WORKLOAD_LIMITS.MAX_SESSION_TTL_S) fields.sessionTtlSeconds = `Between ${WORKLOAD_LIMITS.MIN_SESSION_TTL_S} and ${WORKLOAD_LIMITS.MAX_SESSION_TTL_S} seconds`;
    if (!Array.isArray(dto.bindings) || dto.bindings.length > WORKLOAD_LIMITS.MAX_BINDINGS) fields.bindings = `Up to ${WORKLOAD_LIMITS.MAX_BINDINGS} bindings`;
    else {
      for (const [i, b] of dto.bindings.entries()) {
        const problem = !b || typeof b !== 'object' ? 'A binding has an agent and a subject' : workloadBindingProblem({ ...b, claims: b.claims ?? {} });
        if (problem) {
          fields[`bindings.${i}`] = problem;
          break;
        }
        if (!(await agentRepo.getAgent(orgId, b.agentId))) {
          fields[`bindings.${i}`] = 'That agent does not exist in this organization';
          break;
        }
      }
    }
    return fields;
  }

  /** Registers an identity (no `id`, 201) or updates one. A security-relevant change ends its sessions. */
  async save(ctx: OrgContext, dto: WorkloadIdentityInput): Promise<{ identity: WorkloadIdentity; created: boolean }> {
    const fields = await this.validate(ctx.org.id, dto);
    if (Object.keys(fields).length) throw badRequest('Request validation failed', { fields });
    const data = {
      name: dto.name.trim(),
      kind: dto.kind,
      issuer: dto.issuer,
      audience: dto.audience,
      jwks: dto.jwks?.trim() || null,
      jwksUrl: dto.jwksUrl?.trim() || null,
      maxTokenLifetimeSeconds: dto.maxTokenLifetimeSeconds ?? WORKLOAD_LIMITS.DEFAULT_TOKEN_LIFETIME_S,
      sessionTtlSeconds: dto.sessionTtlSeconds ?? WORKLOAD_LIMITS.DEFAULT_SESSION_TTL_S,
      bindings: dto.bindings.map((b) => ({ agentId: b.agentId, subject: b.subject, claims: b.claims ?? {}, ...(b.description ? { description: String(b.description).slice(0, 200) } : {}) })),
      enabled: dto.enabled ?? true,
    };
    const summary = (e: WorkloadIdentityEntity) => ({ kind: e.kind, issuer: e.issuer, audience: e.audience, keys: e.jwksUrl ? { jwksUrl: e.jwksUrl } : 'pasted JWKS', bindings: e.bindings.map((b) => ({ agentId: b.agentId, subject: b.subject, claims: b.claims })), sessionTtlSeconds: e.sessionTtlSeconds, enabled: e.enabled });
    return transaction(async (ex) => {
      const clash = await ex.findOneBy(WorkloadIdentityEntity, { organizationId: ctx.org.id, issuer: data.issuer, audience: data.audience });
      if (clash && clash.id !== dto.id) throw conflict(`"${clash.name}" already trusts tokens from ${data.issuer} for audience ${data.audience}`);
      if (!dto.id) {
        const t = now();
        const e = Object.assign(new WorkloadIdentityEntity(), { id: newId('wid'), organizationId: ctx.org.id, ...data, createdBy: ctx.user.id, createdByName: ctx.user.fullName, createdAt: t, updatedAt: t, lastUsedAt: null });
        await ex.insert(WorkloadIdentityEntity, e);
        // Trusting a new issuer lets its workloads act as the bound agents.
        await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'workload_identity.created', target: { type: 'workload_identity', id: e.id, name: e.name }, severity: 'warning', metadata: summary(e) }, ex);
        return { identity: view(e), created: true };
      }
      const existing = await ex.findOneBy(WorkloadIdentityEntity, { id: dto.id, organizationId: ctx.org.id });
      if (!existing) throw notFound('Workload identity');
      const updated = Object.assign(new WorkloadIdentityEntity(), existing, data, { updatedAt: now() });
      await ex.save(updated);
      const before = summary(existing);
      const after = summary(updated);
      const trustChanged = JSON.stringify({ ...before, enabled: null, sessionTtlSeconds: null }) !== JSON.stringify({ ...after, enabled: null, sessionTtlSeconds: null }) || existing.jwks !== updated.jwks;
      let ended = 0;
      if (trustChanged || (existing.enabled && !updated.enabled)) ended = await this.endSessions(ex, existing.id, updated.enabled ? 'The workload identity changed' : 'The workload identity was disabled');
      await recordEvent(
        {
          orgId: ctx.org.id,
          actor: userActor(ctx),
          eventType: existing.enabled !== updated.enabled ? (updated.enabled ? 'workload_identity.enabled' : 'workload_identity.disabled') : 'workload_identity.updated',
          target: { type: 'workload_identity', id: updated.id, name: updated.name },
          severity: trustChanged || (!existing.enabled && updated.enabled) ? 'warning' : 'info',
          metadata: { ...after, sessionsEnded: ended },
        },
        ex,
      );
      return { identity: view(updated), created: false };
    });
  }

  private async endSessions(ex: typeof db, identityId: string, reason: string): Promise<number> {
    const r = await ex.createQueryBuilder().update(WorkloadSessionEntity).set({ revokedAt: now(), revocationReason: reason }).where('identity_id = :identityId AND revoked_at IS NULL AND expires_at > now()', { identityId }).execute();
    return r.affected ?? 0;
  }

  async revokeSessions(ctx: OrgContext, id: string): Promise<{ ended: number }> {
    return transaction(async (ex) => {
      const e = await ex.findOneBy(WorkloadIdentityEntity, { id, organizationId: ctx.org.id });
      if (!e) throw notFound('Workload identity');
      const ended = await this.endSessions(ex, e.id, `Ended by ${ctx.user.fullName}`);
      await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'workload_identity.sessions_revoked', target: { type: 'workload_identity', id: e.id, name: e.name }, severity: 'warning', metadata: { ended } }, ex);
      return { ended };
    });
  }

  async remove(ctx: OrgContext, id: string): Promise<void> {
    await transaction(async (ex) => {
      const e = await ex.findOneBy(WorkloadIdentityEntity, { id, organizationId: ctx.org.id });
      if (!e) throw notFound('Workload identity');
      await ex.delete(WorkloadSessionEntity, { identityId: e.id });
      await ex.delete(WorkloadIdentityEntity, { id: e.id });
      await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'workload_identity.deleted', target: { type: 'workload_identity', id: e.id, name: e.name }, metadata: { issuer: e.issuer, audience: e.audience } }, ex);
    });
  }

  /** Checks a token against one identity of the organization, without signing in. */
  async testToken(orgId: string, id: string, token: string) {
    const e = await db.findOneBy(WorkloadIdentityEntity, { id, organizationId: orgId });
    if (!e) throw notFound('Workload identity');
    const d = decodeWorkloadToken(token.trim());
    if (!d.ok) return { valid: false, reason: d.reason };
    if (d.token.iss !== e.issuer) return { valid: false, reason: `The token's issuer is "${d.token.iss.slice(0, 200)}", not ${e.issuer}.` };
    if (!d.token.aud.includes(e.audience)) return { valid: false, reason: `The token is for ${d.token.aud.join(', ') || 'no audience'}, not ${e.audience}.` };
    const v = await this.verifyWith(e, d.token).catch((err: Error) => ({ ok: false as const, reason: err.message }));
    if (!v.ok) return { valid: false, reason: v.reason };
    const matches = e.bindings.filter((b) => bindingMatches(b, v.claims));
    const agents = matches.length ? await db.findBy(AgentEntity, { id: In(matches.map((b) => b.agentId)), organizationId: orgId }) : [];
    return { valid: true, subject: v.claims.sub as string, expiresAt: new Date(v.expiresAt).toISOString(), agents: matches.map((b) => ({ id: b.agentId, name: agents.find((a) => a.id === b.agentId)?.name ?? 'Deleted agent', subject: b.subject })), claims: v.claims };
  }

  private async keysOf(e: WorkloadIdentityEntity, refresh = false): Promise<JwksKey[]> {
    if (e.jwks) {
      const parsed = parseJwks(e.jwks);
      if (!parsed.ok) throw new JwksFetchError(parsed.reason);
      return parsed.keys;
    }
    return jwksFromUrl(e.jwksUrl!, { refresh });
  }

  private async verifyWith(e: WorkloadIdentityEntity, t: DecodedToken) {
    let v = verifyWorkloadToken(t, await this.keysOf(e), { maxLifetimeSeconds: e.maxTokenLifetimeSeconds });
    // The issuer may have rotated its keys since they were fetched.
    if (!v.ok && v.unknownKey && e.jwksUrl) v = verifyWorkloadToken(t, await this.keysOf(e, true), { maxLifetimeSeconds: e.maxTokenLifetimeSeconds });
    return v;
  }

  // ── agent API ──────────────────────────────────────────────────

  /** POST /agent/v1/auth/workload. */
  async login(input: { body: unknown; sourceIp: string }): Promise<WorkloadLoginResult> {
    // Shared across instances (hardening H3).
    if (!(await hit(`workload:ip:${input.sourceIp}`, config.workloadLoginRatePerMinute)).allowed) throw new WorkloadLoginError(429, 'RATE_LIMITED', 'Too many workload logins from this address; wait a minute');
    const b = (input.body && typeof input.body === 'object' ? input.body : {}) as Record<string, unknown>;
    const token = typeof b.token === 'string' ? b.token.trim() : '';
    const identityId = typeof b.identity_id === 'string' ? b.identity_id : '';
    const agentId = typeof b.agent_id === 'string' ? b.agent_id : '';
    const d = decodeWorkloadToken(token);
    if (!d.ok) throw new WorkloadLoginError(401, 'WORKLOAD_TOKEN_INVALID', d.reason);
    const t = d.token;

    // The identity: same issuer, an audience the token carries (and the one named, if any).
    // H4a: any organization may trust this issuer, so the lookup crosses organizations; then the request acts in the one found.
    const candidates = (await asSystem('workload identity lookup', () => db.findBy(WorkloadIdentityEntity, { issuer: t.iss, enabled: true }))).filter((e) => t.aud.includes(e.audience) && (!identityId || e.id === identityId));
    if (!candidates.length) throw new WorkloadLoginError(401, 'WORKLOAD_TOKEN_INVALID', `No workload identity trusts tokens from "${t.iss.slice(0, 200)}" for audience ${t.aud.join(', ').slice(0, 200) || '(none)'}.`);
    if (candidates.length > 1) throw new WorkloadLoginError(409, 'WORKLOAD_AMBIGUOUS', 'Several workload identities trust this issuer and audience; give identity_id');
    const e = candidates[0]!;
    setScopeOrganization(e.organizationId);
    const actor: Actor = { type: 'SYSTEM', id: `workload:${e.id}`, name: `Workload (${e.name})` };
    const refuse = async (status: number, code: string, reason: string, extra: Record<string, unknown> = {}): Promise<never> => {
      await recordEvent({ orgId: e.organizationId, actor, eventType: 'workload.login_failed', target: { type: 'workload_identity', id: e.id, name: e.name }, outcome: 'DENIED', severity: 'warning', metadata: { reasonCode: code, reason, sourceIp: input.sourceIp, subject: typeof t.claims.sub === 'string' ? t.claims.sub.slice(0, 300) : null, ...extra } });
      throw new WorkloadLoginError(status, code, reason);
    };

    let v: Awaited<ReturnType<WorkloadIdentityService['verifyWith']>>;
    try {
      v = await this.verifyWith(e, t);
    } catch (err) {
      if (err instanceof JwksFetchError) await refuse(503, 'WORKLOAD_KEYS_UNAVAILABLE', `The issuer's keys could not be loaded: ${err.message}`);
      throw err;
    }
    if (!v!.ok) await refuse(401, 'WORKLOAD_TOKEN_INVALID', v!.reason);
    const verified = v! as Extract<typeof v, { ok: true }>;
    const subject = verified.claims.sub as string;

    const matching = e.bindings.filter((x) => bindingMatches(x, verified.claims) && (!agentId || x.agentId === agentId));
    const agentIds = [...new Set(matching.map((x) => x.agentId))];
    if (!agentIds.length) await refuse(403, 'WORKLOAD_NOT_BOUND', agentId ? `No binding of "${e.name}" maps ${subject} to that agent.` : `No binding of "${e.name}" matches ${subject}.`);
    if (agentIds.length > 1) await refuse(409, 'WORKLOAD_AMBIGUOUS', `Several agents are bound to ${subject}; give agent_id`, { agents: agentIds });
    const binding = matching.find((x) => x.agentId === agentIds[0])!;
    const agent = await agentRepo.getAgent(e.organizationId, binding.agentId);
    if (!agent) await refuse(403, 'WORKLOAD_NOT_BOUND', 'The bound agent no longer exists.');
    if (agent!.status !== 'ACTIVE') await refuse(403, 'AGENT_DISABLED', `Agent ${agent!.name} is disabled.`);

    const ttlMs = Math.min(e.sessionTtlSeconds * 1000, verified.expiresAt - Date.now());
    if (ttlMs < 30_000) await refuse(401, 'WORKLOAD_TOKEN_INVALID', 'The workload token expires in less than 30 seconds; get a fresh one.');
    const cred = generateWorkloadSession();
    const t0 = now();
    const expiresAt = new Date(Date.now() + ttlMs).toISOString();
    await transaction(async (ex) => {
      await ex.insert(WorkloadSessionEntity, Object.assign(new WorkloadSessionEntity(), { id: newId('wss'), organizationId: e.organizationId, identityId: e.id, agentId: agent!.id, keyId: cred.keyId, credentialHash: cred.hash, subject, binding, sourceIp: input.sourceIp, createdAt: t0, expiresAt, revokedAt: null, revocationReason: null }));
      await ex.update(WorkloadIdentityEntity, { id: e.id }, { lastUsedAt: t0 });
      // Old sessions are kept a day for the console, then removed.
      await ex.createQueryBuilder().delete().from(WorkloadSessionEntity).where(`organization_id = :org AND expires_at < now() - interval '1 day'`, { org: e.organizationId }).execute();
      await recordEvent({ orgId: e.organizationId, actor: { type: 'AGENT', id: agent!.id, name: agent!.name }, eventType: 'workload.login', target: { type: 'agent', id: agent!.id, name: agent!.name }, metadata: { identityId: e.id, identityName: e.name, subject, bindingSubject: binding.subject, sourceIp: input.sourceIp, expiresAt } }, ex);
    });
    return { access_token: cred.token, token_type: 'Bearer', expires_at: expiresAt, expires_in: Math.floor(ttlMs / 1000), agent_id: agent!.id, agent_name: agent!.name, identity_id: e.id, subject };
  }
}
