import { createHash } from 'node:crypto';
import { In, type EntityManager } from 'typeorm';
import {
  KEY_OPERATIONS,
  RETRIEVABLE_SECRET_STATUSES,
  SECRET_KEY_CAPABILITIES,
  type AgentKeyOperationResult,
  type AgentSecretInfo,
  type KeyOperation,
  type AgentSecretLease,
  type AgentSecretRetrieval,
  type SecretAccessGrantView,
  type SecretPayload,
  type SecretRetrievalApprovalView,
  type SecretSelector,
} from '@token-vault/shared';
import { db, transaction } from '../../databases/client';
import { AgentEntity, PolicyEntity, SecretAccessGrantEntity, SecretEntity, SecretLeaseEntity, SecretRetrievalApprovalEntity, SecretVersionEntity } from '../../entities';
import { HttpError, badRequest, conflict, forbidden, notFound } from '../../lib/errors';
import { newId, requestId as newRequestId } from '../../lib/ids';
import { ipAllowed } from '../../lib/net';
import { agentRepo, orgRepo, policyRepo, webhookRepo } from '../../store/repos';
import type { AgentRecord } from '../../store/types';
import { recordEvent, userActor, type Actor } from '../auditService/auditService.service';
import type { OrgContext } from '../baseService';
import { authenticateCaller } from '../brokerService/brokerService.service';
import { secretPolicyDecision, type SecretPolicyDecision } from '../policyEngine/engine';
import { effectiveStatus, keyOperationsOf } from '../secretService/secretService.service';
import { getSecretType, loadCustomTypes } from '../secretTypeService/registry';
import SecretLeaseService from '../secretLeaseService/secretLeaseService.service';
import { WebhookUnavailableError, callWebhook } from '../webhookService/webhook.client';

/**
 * Application access to secrets (spec 4.9.6, 4.9.9, 4.9.15).
 *
 * Admins grant an agent (a service account or an AI agent) access to one secret or to every
 * secret matching a selector, optionally limited to some fields, to the active version, to
 * source IP ranges and in time, and optionally held for human approval. Agents retrieve with
 * their own key. Default deny: no matching grant, no value. Every decision is audited (never
 * the value).
 */

const APPROVAL_TTL_MS = 15 * 60_000;
const now = () => new Date().toISOString();

/** Agent API error: the code and message the agent sees; the audit gets the same code. */
export class SecretAccessError extends HttpError {}

const leases = new SecretLeaseService();

type Grant = SecretAccessGrantEntity;

const grantActive = (g: Grant, at = Date.now()) => g.status === 'ACTIVE' && Date.parse(g.validFrom) <= at && (!g.expiresAt || Date.parse(g.expiresAt) > at);
const grantStatus = (g: Grant) => (g.status === 'REVOKED' ? 'REVOKED' : g.expiresAt && Date.parse(g.expiresAt) <= Date.now() ? 'EXPIRED' : 'ACTIVE');

/** Whether a grant covers a secret: by id, or every key of its selector matches. */
export function grantCovers(g: Pick<Grant, 'secretId' | 'selector'>, s: Pick<SecretEntity, 'id' | 'project' | 'workspace' | 'environment' | 'typeKey' | 'tags'>): boolean {
  if (g.secretId) return g.secretId === s.id;
  const sel = g.selector ?? {};
  return (!sel.project || sel.project === s.project) && (!sel.workspace || sel.workspace === s.workspace) && (!sel.environment || sel.environment === s.environment) && (!sel.typeKey || sel.typeKey === s.typeKey) && (!sel.tag || s.tags.includes(sel.tag));
}

/** Fields a grant lets the agent read from a secret of this type (empty: every field). */
const allowedFields = (g: Grant, typeFields: string[]) => (g.fields.length ? g.fields.filter((f) => typeFields.includes(f)) : typeFields);

export default class SecretAccessService {
  // ── admin: grants ──────────────────────────────────────────────

  private async views(orgId: string, rows: Grant[]): Promise<SecretAccessGrantView[]> {
    const agents = rows.length ? await db.findBy(AgentEntity, { id: In([...new Set(rows.map((g) => g.agentId))]) }) : [];
    const secretIds = [...new Set(rows.map((g) => g.secretId).filter((x): x is string => !!x))];
    const secrets = secretIds.length ? await db.findBy(SecretEntity, { id: In(secretIds), organizationId: orgId }) : [];
    return rows.map((g) => ({
      id: g.id,
      organizationId: g.organizationId,
      agent: { id: g.agentId, name: agents.find((a) => a.id === g.agentId)?.name ?? 'Deleted agent' },
      secret: g.secretId ? { id: g.secretId, name: secrets.find((s) => s.id === g.secretId)?.name ?? 'Deleted secret' } : null,
      selector: g.selector,
      description: g.description,
      fields: g.fields,
      versions: g.versions,
      allowedCidrs: g.allowedCidrs,
      requireApproval: g.requireApproval,
      allowRetrieve: g.allowRetrieve,
      keyOperations: g.keyOperations,
      validFrom: g.validFrom,
      expiresAt: g.expiresAt,
      status: grantStatus(g),
      createdBy: { id: g.createdBy, name: g.createdByName },
      createdAt: g.createdAt,
      revokedAt: g.revokedAt,
      revokedBy: g.revokedBy,
      revocationReason: g.revocationReason,
      lastUsedAt: g.lastUsedAt,
      useCount: g.useCount,
    }));
  }

  /** `{ secretId?, agentId?, status? }`. A secret's list includes the selector grants that cover it. */
  async list(orgId: string, body: { secretId?: unknown; agentId?: unknown; status?: unknown } = {}): Promise<{ items: SecretAccessGrantView[]; total: number }> {
    await loadCustomTypes(orgId);
    const q = db.createQueryBuilder(SecretAccessGrantEntity, 'g').where('g.organization_id = :orgId', { orgId }).orderBy('g.created_at', 'DESC');
    if (typeof body.agentId === 'string' && body.agentId) q.andWhere('g.agent_id = :agentId', { agentId: body.agentId });
    let rows = await q.getMany();
    if (typeof body.secretId === 'string' && body.secretId) {
      const s = await db.findOneBy(SecretEntity, { id: body.secretId, organizationId: orgId });
      rows = s ? rows.filter((g) => grantCovers(g, s)) : [];
    }
    let items = await this.views(orgId, rows);
    if (typeof body.status === 'string' && ['ACTIVE', 'REVOKED', 'EXPIRED'].includes(body.status)) items = items.filter((g) => g.status === body.status);
    return { items, total: items.length };
  }

  async create(
    ctx: OrgContext,
    dto: { agentId: string; secretId?: string; selector?: SecretSelector; description?: string; fields?: string[]; versions?: 'ACTIVE' | 'ANY'; allowedCidrs?: string[]; requireApproval?: boolean; validFrom?: string; expiresAt?: string | null; allowRetrieve?: boolean; keyOperations?: KeyOperation[] },
  ): Promise<SecretAccessGrantView> {
    const fields: Record<string, string> = {};
    await loadCustomTypes(ctx.org.id);
    const agent = await agentRepo.getAgent(ctx.org.id, dto.agentId);
    if (!agent) fields.agentId = 'Unknown agent';
    const selector = dto.selector && Object.values(dto.selector).some((v) => v) ? Object.fromEntries(Object.entries(dto.selector).filter(([, v]) => v)) as SecretSelector : null;
    if (!!dto.secretId === !!selector) fields.secretId = 'Choose one secret, or a selector (project, workspace, environment, type or tag), not both';
    let typeFields: string[] | null = null;
    let typeKey: string | null = null;
    if (dto.secretId) {
      const s = await db.findOneBy(SecretEntity, { id: dto.secretId, organizationId: ctx.org.id });
      if (!s || s.status === 'DELETED') fields.secretId = 'Unknown secret';
      else {
        typeFields = Object.keys(getSecretType(s.typeKey, s.organizationId)?.fields ?? {});
        typeKey = s.typeKey;
      }
    } else if (selector?.typeKey) {
      const t = getSecretType(selector.typeKey, ctx.org.id);
      if (!t) fields['selector.typeKey'] = 'Unknown secret type';
      else {
        typeFields = Object.keys(t.fields);
        typeKey = t.key;
      }
    }
    // Key operations (spec 4.9.3 E): what the agent may have the webhook do with a key; without
    // retrieval, the agent uses the key but never reads it.
    const keyOps = [...new Set(dto.keyOperations ?? [])];
    const allowRetrieve = dto.allowRetrieve ?? true;
    if (keyOps.some((o) => !(KEY_OPERATIONS as readonly string[]).includes(o))) fields.keyOperations = `Key operations are ${KEY_OPERATIONS.join(', ')}`;
    else if (keyOps.length && typeKey) {
      const supported = SECRET_KEY_CAPABILITIES[typeKey]?.operations ?? [];
      if (!supported.length) fields.keyOperations = 'That secret is not a key';
      else if (keyOps.some((o) => !supported.includes(o))) fields.keyOperations = `This key can only ${supported.join(', ')}`;
    }
    if (!allowRetrieve && !keyOps.length) fields.allowRetrieve = 'A grant that allows neither reading nor any key operation allows nothing';
    const wanted = [...new Set(dto.fields ?? [])];
    if (wanted.length) {
      if (!typeFields) fields.fields = 'Field limits need one secret, or a selector with a secret type';
      else if (wanted.some((f) => !typeFields!.includes(f))) fields.fields = `Not fields of this secret type: ${wanted.filter((f) => !typeFields!.includes(f)).join(', ')}`;
    }
    if (dto.expiresAt && dto.validFrom && Date.parse(dto.expiresAt) <= Date.parse(dto.validFrom)) fields.expiresAt = 'Must be after the start';
    if (Object.keys(fields).length) throw badRequest('Request validation failed', { fields });

    const t = now();
    const g: Grant = Object.assign(new SecretAccessGrantEntity(), {
      id: newId('sag'),
      organizationId: ctx.org.id,
      agentId: agent!.id,
      secretId: dto.secretId ?? null,
      selector,
      description: dto.description ?? '',
      fields: wanted,
      versions: dto.versions ?? 'ACTIVE',
      allowedCidrs: dto.allowedCidrs ?? [],
      requireApproval: dto.requireApproval ?? false,
      allowRetrieve,
      keyOperations: keyOps,
      validFrom: dto.validFrom ? new Date(dto.validFrom).toISOString() : t,
      expiresAt: dto.expiresAt ? new Date(dto.expiresAt).toISOString() : null,
      status: 'ACTIVE' as const,
      createdBy: ctx.user.id,
      createdByName: ctx.user.fullName,
      createdAt: t,
      revokedAt: null,
      revokedBy: null,
      revocationReason: null,
      lastUsedAt: null,
      useCount: 0,
    });
    await transaction(async (ex) => {
      await ex.insert(SecretAccessGrantEntity, g);
      await recordEvent(
        {
          orgId: ctx.org.id,
          actor: userActor(ctx),
          eventType: 'secret.access_granted',
          target: { type: 'secret_access_grant', id: g.id, name: agent!.name },
          metadata: { agentId: agent!.id, target: g.secretId ?? g.selector, fieldLimit: g.fields, versions: g.versions, requireApproval: g.requireApproval, allowedCidrs: g.allowedCidrs, expiresAt: g.expiresAt, allowRetrieve: g.allowRetrieve, keyOperations: g.keyOperations },
        },
        ex,
      );
    });
    return (await this.views(ctx.org.id, [g]))[0]!;
  }

  async revoke(ctx: OrgContext, dto: { id: string; reason?: string }): Promise<SecretAccessGrantView> {
    const g = await transaction(async (ex) => {
      const row = await ex.createQueryBuilder(SecretAccessGrantEntity, 'g').setLock('pessimistic_write').where('g.id = :id AND g.organization_id = :orgId', { id: dto.id, orgId: ctx.org.id }).getOne();
      if (!row) throw notFound('Grant');
      if (row.status === 'REVOKED') throw conflict('This grant is already revoked');
      const changes = { status: 'REVOKED' as const, revokedAt: now(), revokedBy: ctx.user.fullName, revocationReason: dto.reason || null };
      await ex.update(SecretAccessGrantEntity, { id: row.id }, changes);
      // Held retrievals under this grant can no longer be used.
      await ex.update(SecretRetrievalApprovalEntity, { grantId: row.id, status: In(['PENDING', 'APPROVED']) }, { status: 'EXPIRED' });
      await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'secret.access_revoked', target: { type: 'secret_access_grant', id: row.id, name: row.agentId }, severity: 'warning', metadata: { agentId: row.agentId, reason: dto.reason ?? '' } }, ex);
      return Object.assign(row, changes);
    });
    return (await this.views(ctx.org.id, [g]))[0]!;
  }

  // ── admin: approvals ───────────────────────────────────────────

  private async approvalViews(rows: SecretRetrievalApprovalEntity[]): Promise<SecretRetrievalApprovalView[]> {
    const agents = rows.length ? await db.findBy(AgentEntity, { id: In([...new Set(rows.map((r) => r.agentId))]) }) : [];
    const secrets = rows.length ? await db.findBy(SecretEntity, { id: In([...new Set(rows.map((r) => r.secretId))]) }) : [];
    const policyIds = [...new Set(rows.map((r) => r.policyId).filter((x): x is string => !!x))];
    const policies = policyIds.length ? await db.findBy(PolicyEntity, { id: In(policyIds) }) : [];
    return rows.map((r) => ({
      id: r.id,
      grantId: r.grantId,
      policy: r.policyId ? { id: r.policyId, name: policies.find((p) => p.id === r.policyId)?.name ?? 'Deleted policy' } : null,
      agent: { id: r.agentId, name: agents.find((a) => a.id === r.agentId)?.name ?? 'Deleted agent' },
      secret: { id: r.secretId, name: secrets.find((s) => s.id === r.secretId)?.name ?? 'Deleted secret' },
      version: r.version,
      fields: r.fields,
      operation: r.operation ?? 'retrieve',
      inputDigest: r.inputDigest ?? null,
      reason: r.reason,
      status: r.status === 'PENDING' || r.status === 'APPROVED' ? (Date.parse(r.expiresAt) <= Date.now() ? 'EXPIRED' : r.status) : r.status,
      requestedAt: r.requestedAt,
      expiresAt: r.expiresAt,
      decidedBy: r.decidedBy ? { id: r.decidedBy, name: r.decidedByName ?? '' } : null,
      decidedAt: r.decidedAt,
      note: r.note,
      usedAt: r.usedAt,
    }));
  }

  async listApprovals(orgId: string, body: { status?: unknown } = {}): Promise<{ items: SecretRetrievalApprovalView[]; total: number }> {
    const rows = await db.find(SecretRetrievalApprovalEntity, { where: { organizationId: orgId }, order: { requestedAt: 'DESC' }, take: 500 });
    let items = await this.approvalViews(rows);
    if (typeof body.status === 'string' && body.status) items = items.filter((a) => a.status === body.status);
    return { items, total: items.length };
  }

  /** Approve or reject a held retrieval. The agent's owner may not decide (separation of duties). */
  async decide(ctx: OrgContext, dto: { id: string; note?: string }, decision: 'APPROVED' | 'REJECTED'): Promise<SecretRetrievalApprovalView> {
    const row = await transaction(async (ex) => {
      const a = await ex.createQueryBuilder(SecretRetrievalApprovalEntity, 'a').setLock('pessimistic_write').where('a.id = :id AND a.organization_id = :orgId', { id: dto.id, orgId: ctx.org.id }).getOne();
      if (!a) throw notFound('Approval');
      if (a.status !== 'PENDING') throw new HttpError(409, 'APPROVAL_NOT_PENDING', `This request is ${a.status.toLowerCase()}`);
      if (Date.parse(a.expiresAt) <= Date.now()) throw new HttpError(409, 'APPROVAL_EXPIRED', 'This request expired; the agent must ask again');
      const agent = await agentRepo.getAgent(ctx.org.id, a.agentId, ex);
      if (agent?.ownerUserId === ctx.user.id) throw forbidden('You own this agent; another member must decide (separation of duties)');
      const changes = { status: decision, decidedBy: ctx.user.id, decidedByName: ctx.user.fullName, decidedAt: now(), note: dto.note ?? '' };
      await ex.update(SecretRetrievalApprovalEntity, { id: a.id }, changes);
      const secret = await ex.findOneBy(SecretEntity, { id: a.secretId });
      await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: decision === 'APPROVED' ? 'secret.retrieval_approved' : 'secret.retrieval_rejected', target: { type: 'secret', id: a.secretId, name: secret?.name ?? a.secretId }, metadata: { approvalId: a.id, agentId: a.agentId, version: a.version, fieldsRequested: a.fields, operation: a.operation, note: dto.note ?? '' } }, ex);
      return Object.assign(a, changes);
    });
    return (await this.approvalViews([row]))[0]!;
  }

  // ── agent API ──────────────────────────────────────────────────

  /** Authenticates the agent by its own key. Sub-agents (delegation tokens) cannot read secrets. */
  private async agentOf(authorization: string | undefined, onPreviousKey?: (expiresAt: string) => void): Promise<AgentRecord> {
    const c = await authenticateCaller(authorization, onPreviousKey);
    if (!c) throw new SecretAccessError(401, 'AGENT_UNAUTHENTICATED', 'Invalid agent credential');
    if (c.delegation) throw new SecretAccessError(403, 'DELEGATION_NOT_ALLOWED', 'Sub-agents cannot read secrets; use the agent’s own key');
    // H6b: raw secret values go to workloads (the agent's key or workload identity), not to a person's tools.
    if (c.developer) throw new SecretAccessError(403, 'DEVELOPER_SESSION_NOT_ALLOWED', 'Developer sessions cannot read secrets; the agent reads them with its own key or workload identity');
    return c.agent;
  }

  private async activeGrants(agent: AgentRecord, ex: EntityManager = db): Promise<Grant[]> {
    const rows = await ex.findBy(SecretAccessGrantEntity, { organizationId: agent.organizationId, agentId: agent.id, status: 'ACTIVE' });
    return rows.filter((g) => grantActive(g));
  }

  /** POST /agent/v1/secret/getall: the secrets this agent may read (metadata only). */
  async agentList(authorization: string | undefined, onPreviousKey?: (expiresAt: string) => void): Promise<{ items: AgentSecretInfo[] }> {
    const agent = await this.agentOf(authorization, onPreviousKey);
    if (agent.status !== 'ACTIVE') return { items: [] };
    const grants = await this.activeGrants(agent);
    if (!grants.length) return { items: [] };
    await loadCustomTypes(agent.organizationId);
    const secrets = await db.createQueryBuilder(SecretEntity, 's').where(`s.organization_id = :orgId AND s.status <> 'DELETED'`, { orgId: agent.organizationId }).orderBy('s.name', 'ASC').getMany();
    const items: AgentSecretInfo[] = [];
    for (const s of secrets) {
      const covering = grants.filter((x) => grantCovers(x, s));
      const g = this.bestGrant(covering.filter((x) => x.allowRetrieve)) ?? this.bestGrant(covering);
      if (!g) continue;
      const type = getSecretType(s.typeKey, s.organizationId);
      const typeFields = Object.keys(type?.fields ?? {});
      const keyOps = keyOperationsOf(s).filter((o) => covering.some((x) => x.keyOperations.includes(o)));
      items.push({ secret_id: s.id, name: s.name, type_key: s.typeKey, project: s.project, workspace: s.workspace, environment: s.environment, status: effectiveStatus(s), active_version: s.activeVersion, expires_at: s.expiresAt, grant_id: g.id, fields: allowedFields(g, typeFields), versions: g.versions, requires_approval: g.requireApproval, dynamic: !!type?.lifecycle.dynamic, retrieve: covering.some((x) => x.allowRetrieve), key_operations: keyOps });
    }
    return { items };
  }

  /** Prefers a grant naming the secret over a selector, and one without approval. */
  /**
   * Whether `version` is the one the latest rotation replaced, less than the secret's grace period
   * ago (a plain value update or a rollback opens no grace period).
   */
  private async inRotationGrace(s: SecretEntity, version: number): Promise<boolean> {
    const v = await db.findOneBy(SecretVersionEntity, { secretId: s.id, version });
    return !!v && v.state === 'PREVIOUS' && v.version === (s.activeVersion ?? 0) - 1 && !!v.supersededAt && v.supersededAt === s.lastRotatedAt && Date.parse(v.supersededAt) + s.rotationGraceHours * 3_600_000 > Date.now();
  }

  private bestGrant(grants: Grant[]): Grant | null {
    return [...grants].sort((a, b) => Number(!a.secretId) - Number(!b.secretId) || Number(a.requireApproval) - Number(b.requireApproval))[0] ?? null;
  }

  /** The organization's secret policies applied to this request (spec 4.9.9). */
  private async secretPolicies(agent: AgentRecord, s: SecretEntity, operation: string, request: { reason: string; version: number | null; fields: string[] }, sourceIp: string): Promise<SecretPolicyDecision> {
    const policies = await policyRepo.listPolicies(agent.organizationId, db, 'secret');
    if (!policies.length) return { deny: null, approval: null, allow: [] };
    const category = getSecretType(s.typeKey, s.organizationId)?.category ?? '';
    return secretPolicyDecision(policies, { agent, operation, secret: { name: s.name, project: s.project, workspace: s.workspace, environment: s.environment, typeKey: s.typeKey, category, tags: s.tags }, request, sourceIp, now: Date.now() });
  }

  /**
   * POST /agent/v1/secret/retrieve. Body: `{ secret_id }` or `{ name, project?, workspace?, environment? }`,
   * plus `version?`, `fields?`, `reason?`, `approval_id?`. Checks, in order: the agent's key and
   * status, the organization's emergency stop, the secret, a covering grant (default deny), source
   * IP, the secret's state and expiry, the version and fields the grant allows, and approval.
   *
   * `mode: 'lease'` (POST /agent/v1/secret/lease, dynamic secrets): the same checks, then a
   * short-lived credential is issued instead of a value (`ttl_seconds?`). A grant limited to some
   * fields cannot issue leases. Dynamic secrets are never returned by retrieve: their stored value
   * is the administrative credential that issues leases.
   */
  async agentRetrieve(input: { authorization: string | undefined; sourceIp: string; body: unknown; onPreviousKey?: (expiresAt: string) => void; mode?: 'retrieve' | 'lease' }): Promise<{ status: number; body: AgentSecretRetrieval | AgentSecretLease | { approval_id: string; status: 'PENDING'; expires_at: string; decision_code: 'APPROVAL_REQUIRED'; reason: string } }> {
    const leasing = input.mode === 'lease';
    const requestId = newRequestId();
    const agent = await this.agentOf(input.authorization, input.onPreviousKey);
    const actor: Actor = { type: 'AGENT', id: agent.id, name: agent.name };
    const b = (input.body && typeof input.body === 'object' ? input.body : {}) as Record<string, unknown>;
    const str = (v: unknown, max = 200) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
    const version = !leasing && Number.isInteger(b.version) && (b.version as number) > 0 ? (b.version as number) : null;
    const requested = !leasing && Array.isArray(b.fields) ? [...new Set(b.fields.filter((f): f is string => typeof f === 'string').slice(0, 40))] : null;
    const reason = str(b.reason, 300);

    let secret: SecretEntity | null = null;
    const deny = async (status: number, code: string, message: string, extra: Record<string, unknown> = {}): Promise<never> => {
      await recordEvent({
        orgId: agent.organizationId,
        actor,
        eventType: 'secret.access_denied',
        target: secret ? { type: 'secret', id: secret.id, name: secret.name } : { type: 'secret', id: str(b.secret_id) || 'unknown', name: str(b.name) || 'unknown' },
        outcome: 'DENIED',
        severity: ['AGENT_DISABLED', 'EMERGENCY_STOP', 'SECRET_ACCESS_DENIED'].includes(code) ? 'critical' : 'warning',
        metadata: { reasonCode: code, requestId, sourceIp: input.sourceIp, version, fieldsRequested: requested ?? 'all', ...extra },
      });
      throw new SecretAccessError(status, code, message);
    };

    if (agent.status !== 'ACTIVE') await deny(403, 'AGENT_DISABLED', 'This agent is disabled');
    const org = await orgRepo.getOrganization(agent.organizationId);
    if (org?.emergencyStoppedAt) await deny(403, 'EMERGENCY_STOP', `An administrator stopped all agent access in this organization at ${org.emergencyStoppedAt}`);

    // The secret, by id or by name within a scope; never outside the agent's organization.
    if (str(b.secret_id)) secret = await db.findOneBy(SecretEntity, { id: str(b.secret_id), organizationId: agent.organizationId });
    else if (str(b.name)) {
      const q = db.createQueryBuilder(SecretEntity, 's').where(`s.organization_id = :orgId AND lower(s.name) = lower(:name) AND s.status <> 'DELETED'`, { orgId: agent.organizationId, name: str(b.name) });
      for (const k of ['project', 'workspace', 'environment'] as const) if (str(b[k])) q.andWhere(`s.${k} = :${k}`, { [k]: str(b[k]) });
      const found = await q.getMany();
      if (found.length > 1) throw new SecretAccessError(409, 'SECRET_AMBIGUOUS', `Several secrets are named "${str(b.name)}"; give project, workspace and environment, or secret_id`);
      secret = found[0] ?? null;
    } else throw new SecretAccessError(400, 'INVALID_REQUEST', 'Give secret_id, or name (with project, workspace and environment if needed)');
    // An unknown secret and a secret without a grant look the same to the agent.
    const grants = secret && secret.status !== 'DELETED' ? (await this.activeGrants(agent)).filter((g) => grantCovers(g, secret!)) : [];
    if (!secret || !grants.length) {
      const s = secret;
      secret = s && s.status !== 'DELETED' ? s : null;
      await deny(403, 'SECRET_ACCESS_DENIED', 'This agent has no grant for that secret');
    }
    const s = secret!;
    const ipOk = (g: Grant) => (!g.allowedCidrs.length || ipAllowed(input.sourceIp, g.allowedCidrs)) && (!agent.allowedCidrs.length || ipAllowed(input.sourceIp, agent.allowedCidrs));
    const fromIpAll = grants.filter(ipOk);
    if (!fromIpAll.length) await deny(403, 'IP_NOT_ALLOWED', `Requests from ${input.sourceIp} are not allowed for this secret`);
    // Grants that only allow key operations never reveal the value (spec 4.9.3 E).
    const fromIp = fromIpAll.filter((g) => g.allowRetrieve);
    if (!fromIp.length) await deny(403, 'RETRIEVE_NOT_PERMITTED', 'This agent may use this key through key operations, not read it');

    const status = effectiveStatus(s);
    if (status === 'EXPIRED') await deny(409, 'SECRET_EXPIRED', 'This secret has expired');
    if (!RETRIEVABLE_SECRET_STATUSES.includes(status)) await deny(409, 'SECRET_NOT_ACTIVE', `This secret is ${status.toLowerCase().replace('_', ' ')}`);

    await loadCustomTypes(s.organizationId);
    const secretType = getSecretType(s.typeKey, s.organizationId);
    const dynamic = !!secretType?.lifecycle.dynamic;
    if (!leasing && dynamic) await deny(409, 'SECRET_IS_DYNAMIC', 'This secret issues short-lived credentials: ask for a lease (POST /agent/v1/secret/lease)');
    if (leasing && !dynamic) throw new SecretAccessError(400, 'SECRET_NOT_DYNAMIC', 'This secret is static: retrieve it (POST /agent/v1/secret/retrieve)');
    const typeFields = Object.keys(secretType?.fields ?? {});
    const unknown = (requested ?? []).filter((f) => !typeFields.includes(f));
    if (unknown.length) throw new SecretAccessError(400, 'SECRET_FIELD_UNKNOWN', `Not fields of this secret: ${unknown.join(', ')}`);
    // A grant that allows this version and every requested field (the best one first).
    // Without `fields`, the agent gets the fields its grant allows.
    // During a rotation's grace period the version it replaced stays readable under grants limited to the active version (spec 4.9.11).
    const inGrace = !!version && version !== s.activeVersion && (await this.inRotationGrace(s, version));
    const fits = (g: Grant) => (leasing ? !g.fields.length : (!version || version === s.activeVersion || g.versions === 'ANY' || inGrace) && (requested ?? []).every((f) => allowedFields(g, typeFields).includes(f)));
    const grant = this.bestGrant(fromIp.filter(fits));
    if (!grant && leasing) await deny(403, 'LEASE_NOT_PERMITTED', 'A grant limited to some fields cannot issue leases');
    if (!grant) {
      const versionProblem = version && version !== s.activeVersion && !inGrace && !fromIp.some((g) => g.versions === 'ANY');
      await deny(403, versionProblem ? 'SECRET_VERSION_NOT_PERMITTED' : 'SECRET_FIELDS_NOT_PERMITTED', versionProblem ? 'This agent may read only the active version' : `This agent may read only: ${allowedFields(fromIp[0]!, typeFields).join(', ')}`);
    }
    const g = grant!;
    const fields = leasing ? [] : (requested ?? allowedFields(g, typeFields));
    const versionNo = version ?? s.activeVersion;
    const v = versionNo ? await db.findOneBy(SecretVersionEntity, { secretId: s.id, version: versionNo }) : null;
    if (!v) throw new SecretAccessError(404, 'SECRET_VERSION_NOT_FOUND', `Version ${versionNo} does not exist`);
    if (v.state === 'DESTROYED' || !v.valueRef) await deny(410, 'SECRET_VERSION_DESTROYED', `Version ${v.version} was destroyed`);

    // Secret policies narrow what the grant allows: deny, or hold for a human.
    const policy = await this.secretPolicies(agent, s, leasing ? 'lease' : 'retrieve', { reason, version, fields }, input.sourceIp);
    if (policy.deny) await deny(403, 'POLICY_DENIED', `Policy "${policy.deny.name}" denies this request`, { policyId: policy.deny.id, policyName: policy.deny.name });
    const policyRefs = policy.allow.length ? { allowPolicies: policy.allow } : {};

    // Approval: the exact request (agent, secret, version, fields), once, within 15 minutes.
    let approvalId: string | null = null;
    if (g.requireApproval || policy.approval) {
      const same = (a: SecretRetrievalApprovalEntity) => (a.operation ?? 'retrieve') === (leasing ? 'lease' : 'retrieve') && a.agentId === agent.id && a.secretId === s.id && a.grantId === g.id && (a.version ?? null) === version && JSON.stringify([...a.fields].sort()) === JSON.stringify([...fields].sort());
      const given = str(b.approval_id);
      if (given) {
        const a = await db.findOneBy(SecretRetrievalApprovalEntity, { id: given, organizationId: agent.organizationId });
        if (!a || !same(a)) await deny(403, 'APPROVAL_MISMATCH', 'That approval is for a different request');
        if (a!.status === 'REJECTED') await deny(403, 'APPROVAL_REJECTED', `The request was rejected${a!.note ? `: ${a!.note}` : ''}`);
        if (a!.status === 'USED') await deny(409, 'APPROVAL_USED', 'That approval was already used; ask again');
        if (a!.status === 'EXPIRED' || Date.parse(a!.expiresAt) <= Date.now()) await deny(409, 'APPROVAL_EXPIRED', 'That approval expired; ask again');
        if (a!.status === 'PENDING') return { status: 202, body: { approval_id: a!.id, status: 'PENDING', expires_at: a!.expiresAt, decision_code: 'APPROVAL_REQUIRED', reason: 'Waiting for a human to approve this retrieval' } };
        approvalId = a!.id;
      } else {
        const t = now();
        const pending = Object.assign(new SecretRetrievalApprovalEntity(), { id: newId('sapr'), organizationId: agent.organizationId, grantId: g.id, policyId: g.requireApproval ? null : policy.approval!.id, agentId: agent.id, secretId: s.id, version, fields, operation: leasing ? ('lease' as const) : ('retrieve' as const), inputDigest: null, reason, status: 'PENDING' as const, requestedAt: t, expiresAt: new Date(Date.now() + APPROVAL_TTL_MS).toISOString(), decidedBy: null, decidedByName: null, decidedAt: null, note: '', usedAt: null });
        await transaction(async (ex) => {
          await ex.insert(SecretRetrievalApprovalEntity, pending);
          await recordEvent({ orgId: agent.organizationId, actor, eventType: 'secret.retrieval_held', target: { type: 'secret', id: s.id, name: s.name }, metadata: { approvalId: pending.id, grantId: g.id, ...(pending.policyId ? { policyId: pending.policyId, policyName: policy.approval!.name } : {}), version, fieldsRequested: fields, reason, requestId } }, ex);
        });
        const why = g.requireApproval ? 'This grant requires a human to approve each retrieval' : `Policy "${policy.approval!.name}" requires a human to approve this request`;
        return { status: 202, body: { approval_id: pending.id, status: 'PENDING', expires_at: pending.expiresAt, decision_code: 'APPROVAL_REQUIRED', reason: `${why}; retry with approval_id once approved` } };
      }
    }

    if (leasing) {
      const ttl = Number.isInteger(b.ttl_seconds) && (b.ttl_seconds as number) > 0 ? (b.ttl_seconds as number) : undefined;
      if (approvalId) {
        const used = await db.createQueryBuilder().update(SecretRetrievalApprovalEntity).set({ status: 'USED', usedAt: now() }).where(`id = :id AND status = 'APPROVED'`, { id: approvalId }).execute();
        if (!used.affected) throw new SecretAccessError(409, 'APPROVAL_USED', 'That approval was already used; ask again');
      }
      const issued = await leases.issue(s, { type: 'AGENT', id: agent.id, name: agent.name, actor }, { ttlSeconds: ttl, reason, grantId: g.id, requestId });
      await db.createQueryBuilder().update(SecretAccessGrantEntity).set({ lastUsedAt: issued.createdAt, useCount: () => 'use_count + 1' }).where('id = :id', { id: g.id }).execute();
      return { status: 201, body: { lease_id: issued.id, secret_id: s.id, name: s.name, type_key: s.typeKey, credentials: issued.credentials, expires_at: issued.expiresAt, max_expires_at: issued.maxExpiresAt, renewable: issued.renewable, grant_id: g.id, request_id: requestId } };
    }

    const webhook = await webhookRepo.getWebhook(agent.organizationId, s.webhookId);
    if (!webhook) throw new SecretAccessError(409, 'WEBHOOK_NOT_FOUND', 'The webhook holding this secret no longer exists');
    let res;
    try {
      res = await callWebhook<{ payload: SecretPayload }>(webhook, 'POST', '/internal/v1/secrets/read', { org_id: agent.organizationId, secret_id: s.id, value_ref: v.valueRef, fields }, { decision: { act: { type: 'AGENT', id: agent.id, name: agent.name }, purpose: 'retrieve', requestId } });
    } catch (e) {
      if (e instanceof WebhookUnavailableError) throw new SecretAccessError(503, 'WEBHOOK_UNAVAILABLE', `${e.message}. Nothing was retrieved.`);
      throw e;
    }
    // The customer's webhook refused it with its own rule (hardening H2): a refusal, audited like the others.
    if (res.status === 403 && (res.body as { error?: { code?: string } })?.error?.code === 'DENIED_BY_CUSTOMER') await deny(403, 'DENIED_BY_CUSTOMER', (res.body as unknown as { error: { message?: string } }).error.message ?? "Refused by your organization's webhook");
    if (res.status !== 200) throw new SecretAccessError(res.status === 503 ? 503 : 502, (res.body as { error?: { code?: string } })?.error?.code ?? 'WEBHOOK_REJECTED', 'The customer webhook could not return the value');

    const t = now();
    await transaction(async (ex) => {
      if (approvalId) {
        // Single use: only one retrieval can turn the approval into USED.
        const used = await ex.createQueryBuilder().update(SecretRetrievalApprovalEntity).set({ status: 'USED', usedAt: t }).where(`id = :id AND status = 'APPROVED'`, { id: approvalId }).execute();
        if (!used.affected) throw new SecretAccessError(409, 'APPROVAL_USED', 'That approval was already used; ask again');
      }
      await ex.createQueryBuilder().update(SecretAccessGrantEntity).set({ lastUsedAt: t, useCount: () => 'use_count + 1' }).where('id = :id', { id: g.id }).execute();
      await ex.update(SecretEntity, { id: s.id }, { lastRetrievedAt: t });
      await recordEvent(
        {
          orgId: agent.organizationId,
          actor,
          eventType: v.state === 'ACTIVE' ? 'secret.retrieved' : 'secret.version_retrieved',
          target: { type: 'secret', id: s.id, name: s.name },
          metadata: { version: v.version, fingerprint: v.fingerprint, grantId: g.id, fieldsRequested: fields, reason, requestId, sourceIp: input.sourceIp, ...(approvalId ? { approvalId } : {}), ...policyRefs },
        },
        ex,
      );
    });
    return { status: 200, body: { secret_id: s.id, name: s.name, type_key: s.typeKey, version: v.version, payload: res.body.payload, expires_at: s.expiresAt, retrieved_at: t, grant_id: g.id, request_id: requestId } };
  }

  /**
   * POST /agent/v1/secret/key/{operation} (spec 4.9.3 E): the customer webhook signs, verifies,
   * encrypts, decrypts or computes a MAC with a key the agent never sees. Body: the secret (as for
   * retrieve), `data` (base64), and per operation `signature` / `mac` (verify), `ciphertext`
   * (decrypt), `aad?`, `algorithm?`, `version?` (verify), `reason?`, `approval_id?`.
   *
   * Checks, in order: the agent, the emergency stop, a covering grant, source IP, the secret's
   * state (verify and decrypt still work on an expired key), that it is a key whose type and usage
   * policy allow the operation, a grant allowing it, the key version (it must exist and be
   * enabled; signing, encrypting and MACs use the active one), then approval, which covers that
   * exact input (by SHA-256). Every use is audited (`secret.key_used`), never the input or output.
   */
  async agentKeyOperation(input: { authorization: string | undefined; sourceIp: string; operation: string; body: unknown; onPreviousKey?: (expiresAt: string) => void }): Promise<{ status: number; body: AgentKeyOperationResult | { approval_id: string; status: 'PENDING'; expires_at: string; decision_code: 'APPROVAL_REQUIRED'; reason: string } }> {
    if (!(KEY_OPERATIONS as readonly string[]).includes(input.operation)) throw new SecretAccessError(404, 'KEY_OPERATION_UNKNOWN', `Key operations are ${KEY_OPERATIONS.join(', ')}`);
    const op = input.operation as KeyOperation;
    const requestId = newRequestId();
    const agent = await this.agentOf(input.authorization, input.onPreviousKey);
    const actor: Actor = { type: 'AGENT', id: agent.id, name: agent.name };
    const b = (input.body && typeof input.body === 'object' ? input.body : {}) as Record<string, unknown>;
    const str = (v: unknown, max = 200) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
    const blob = (k: string) => (typeof b[k] === 'string' ? (b[k] as string) : undefined);
    const reason = str(b.reason, 300);
    for (const k of ['data', 'signature', 'mac', 'ciphertext', 'aad']) if ((blob(k)?.length ?? 0) > 120_000) throw new SecretAccessError(413, 'KEY_INPUT_TOO_LARGE', `${k} is too large (at most 64 KiB once decoded)`);

    let secret: SecretEntity | null = null;
    const deny = async (status: number, code: string, message: string, extra: Record<string, unknown> = {}): Promise<never> => {
      await recordEvent({
        orgId: agent.organizationId,
        actor,
        eventType: 'secret.access_denied',
        target: secret ? { type: 'secret', id: secret.id, name: secret.name } : { type: 'secret', id: str(b.secret_id) || 'unknown', name: str(b.name) || 'unknown' },
        outcome: 'DENIED',
        severity: ['AGENT_DISABLED', 'EMERGENCY_STOP', 'SECRET_ACCESS_DENIED'].includes(code) ? 'critical' : 'warning',
        metadata: { reasonCode: code, requestId, sourceIp: input.sourceIp, operation: op, ...extra },
      });
      throw new SecretAccessError(status, code, message);
    };

    if (agent.status !== 'ACTIVE') await deny(403, 'AGENT_DISABLED', 'This agent is disabled');
    const org = await orgRepo.getOrganization(agent.organizationId);
    if (org?.emergencyStoppedAt) await deny(403, 'EMERGENCY_STOP', `An administrator stopped all agent access in this organization at ${org.emergencyStoppedAt}`);
    secret = await this.findSecretFor(agent, b);
    const grants = secret && secret.status !== 'DELETED' ? (await this.activeGrants(agent)).filter((g) => grantCovers(g, secret!)) : [];
    if (!secret || secret.status === 'DELETED' || !grants.length) {
      if (secret?.status === 'DELETED') secret = null;
      await deny(403, 'SECRET_ACCESS_DENIED', 'This agent has no grant for that secret');
    }
    const s = secret!;
    const fromIp = grants.filter((g) => (!g.allowedCidrs.length || ipAllowed(input.sourceIp, g.allowedCidrs)) && (!agent.allowedCidrs.length || ipAllowed(input.sourceIp, agent.allowedCidrs)));
    if (!fromIp.length) await deny(403, 'IP_NOT_ALLOWED', `Requests from ${input.sourceIp} are not allowed for this secret`);

    // Existing signatures and ciphertexts stay checkable after the key expires; nothing new is made with it.
    const status = effectiveStatus(s);
    const readOnly = op === 'verify' || op === 'decrypt';
    if (status === 'EXPIRED' && !readOnly) await deny(409, 'SECRET_EXPIRED', 'This key has expired; it can still verify and decrypt');
    if (status !== 'EXPIRED' && !RETRIEVABLE_SECRET_STATUSES.includes(status)) await deny(409, 'SECRET_NOT_ACTIVE', `This key is ${status.toLowerCase().replace('_', ' ')}`);
    const caps = SECRET_KEY_CAPABILITIES[s.typeKey];
    if (!caps) throw new SecretAccessError(409, 'SECRET_NOT_A_KEY', 'This secret is not a key; retrieve it instead');
    if (!caps.operations.includes(op)) throw new SecretAccessError(409, 'KEY_OPERATION_NOT_SUPPORTED', `This key can ${caps.operations.join(', ')}, not ${op}`);
    if (!keyOperationsOf(s).includes(op)) await deny(403, 'KEY_OPERATION_NOT_ALLOWED', `This key’s usage policy does not allow ${op}`);
    const g = this.bestGrant(fromIp.filter((x) => x.keyOperations.includes(op)));
    if (!g) await deny(403, 'KEY_OPERATION_NOT_PERMITTED', `This agent may not ${op} with this key`);
    const grant = g!;

    // The key version: the active one to make something new; for verify the one named, for decrypt the ciphertext's.
    let versionNo = s.activeVersion;
    if (op === 'verify' && Number.isInteger(b.version) && (b.version as number) > 0) versionNo = b.version as number;
    if (op === 'decrypt' && !caps.external) {
      const m = /^tv:v(\d{1,6}):/.exec(blob('ciphertext') ?? '');
      if (!m) throw new SecretAccessError(400, 'KEY_INPUT_INVALID', 'ciphertext must be "tv:v<version>:<base64>" as encrypt returned it');
      versionNo = Number(m[1]);
    }
    const v = versionNo ? await db.findOneBy(SecretVersionEntity, { secretId: s.id, version: versionNo }) : null;
    if (!v) throw new SecretAccessError(404, 'SECRET_VERSION_NOT_FOUND', `Version ${versionNo} of this key does not exist`);
    if (v.state === 'DESTROYED' || !v.valueRef) await deny(410, 'SECRET_VERSION_DESTROYED', `Version ${v.version} was destroyed`);
    if (v.keyEnabled === false) await deny(409, 'KEY_VERSION_DISABLED', `Version ${v.version} of this key is deactivated`);

    // A JWT signing secret signs with the algorithm in its metadata unless asked otherwise.
    const metaAlg = typeof s.metadata?.algorithm === 'string' && /^HS(256|384|512)$/.test(s.metadata.algorithm) ? s.metadata.algorithm : undefined;
    const algorithm = str(b.algorithm, 20) || (s.typeKey === 'jwt-signing-secret' ? metaAlg : undefined);
    const call = { operation: op, version: v.version, ...(algorithm ? { algorithm } : {}), ...Object.fromEntries(['data', 'signature', 'mac', 'ciphertext', 'aad'].filter((k) => blob(k) !== undefined).map((k) => [k, blob(k)])) };
    const inputDigest = createHash('sha256').update(JSON.stringify(call)).digest('hex');

    const policy = await this.secretPolicies(agent, s, op, { reason, version: v.version, fields: [] }, input.sourceIp);
    if (policy.deny) await deny(403, 'POLICY_DENIED', `Policy "${policy.deny.name}" denies this request`, { policyId: policy.deny.id, policyName: policy.deny.name });

    let approvalId: string | null = null;
    if (grant.requireApproval || policy.approval) {
      const given = str(b.approval_id);
      if (given) {
        const a = await db.findOneBy(SecretRetrievalApprovalEntity, { id: given, organizationId: agent.organizationId });
        if (!a || a.agentId !== agent.id || a.secretId !== s.id || a.grantId !== grant.id || a.operation !== op || a.inputDigest !== inputDigest) await deny(403, 'APPROVAL_MISMATCH', 'That approval is for a different request');
        if (a!.status === 'REJECTED') await deny(403, 'APPROVAL_REJECTED', `The request was rejected${a!.note ? `: ${a!.note}` : ''}`);
        if (a!.status === 'USED') await deny(409, 'APPROVAL_USED', 'That approval was already used; ask again');
        if (a!.status === 'EXPIRED' || Date.parse(a!.expiresAt) <= Date.now()) await deny(409, 'APPROVAL_EXPIRED', 'That approval expired; ask again');
        if (a!.status === 'PENDING') return { status: 202, body: { approval_id: a!.id, status: 'PENDING', expires_at: a!.expiresAt, decision_code: 'APPROVAL_REQUIRED', reason: `Waiting for a human to approve this ${op}` } };
        approvalId = a!.id;
      } else {
        const t = now();
        const pending = Object.assign(new SecretRetrievalApprovalEntity(), { id: newId('sapr'), organizationId: agent.organizationId, grantId: grant.id, policyId: grant.requireApproval ? null : policy.approval!.id, agentId: agent.id, secretId: s.id, version: v.version, fields: [], operation: op, inputDigest, reason, status: 'PENDING' as const, requestedAt: t, expiresAt: new Date(Date.now() + APPROVAL_TTL_MS).toISOString(), decidedBy: null, decidedByName: null, decidedAt: null, note: '', usedAt: null });
        await transaction(async (ex) => {
          await ex.insert(SecretRetrievalApprovalEntity, pending);
          await recordEvent({ orgId: agent.organizationId, actor, eventType: 'secret.retrieval_held', target: { type: 'secret', id: s.id, name: s.name }, metadata: { approvalId: pending.id, grantId: grant.id, version: v.version, operation: op, inputDigest, reason, requestId } }, ex);
        });
        const why = grant.requireApproval ? `This grant requires a human to approve each ${op}` : `Policy "${policy.approval!.name}" requires a human to approve this ${op}`;
        return { status: 202, body: { approval_id: pending.id, status: 'PENDING', expires_at: pending.expiresAt, decision_code: 'APPROVAL_REQUIRED', reason: `${why}; retry the same request with approval_id once approved` } };
      }
    }

    const webhook = await webhookRepo.getWebhook(agent.organizationId, s.webhookId);
    if (!webhook) throw new SecretAccessError(409, 'WEBHOOK_NOT_FOUND', 'The webhook holding this key no longer exists');
    let res;
    try {
      res = await callWebhook<Omit<AgentKeyOperationResult, 'secret_id' | 'name' | 'operation' | 'version' | 'grant_id' | 'request_id'> & { error?: { code?: string; message?: string } }>(webhook, 'POST', '/internal/v1/secrets/key', { org_id: agent.organizationId, secret_id: s.id, value_ref: v.valueRef, ...call }, { decision: { act: { type: 'AGENT', id: agent.id, name: agent.name }, purpose: `key:${op}`, requestId } });
    } catch (e) {
      if (e instanceof WebhookUnavailableError) throw new SecretAccessError(503, 'WEBHOOK_UNAVAILABLE', `${e.message}. Nothing was done.`);
      throw e;
    }
    if (res.status !== 200) {
      const err = res.body?.error ?? {};
      const code = err.code ?? 'WEBHOOK_REJECTED';
      if (res.status === 403 && code === 'DENIED_BY_CUSTOMER') await deny(403, code, err.message ?? "Refused by your organization's webhook");
      if (code === 'DECRYPTION_FAILED') await recordEvent({ orgId: agent.organizationId, actor, eventType: 'secret.key_operation_failed', target: { type: 'secret', id: s.id, name: s.name }, severity: 'warning', outcome: 'FAILURE', metadata: { operation: op, version: v.version, reasonCode: code, grantId: grant.id, requestId } });
      throw new SecretAccessError(res.status === 503 ? 503 : res.status === 400 ? 400 : res.status === 409 ? 409 : 502, code, err.message ?? `The customer webhook could not ${op}`);
    }

    const t = now();
    await transaction(async (ex) => {
      if (approvalId) {
        const used = await ex.createQueryBuilder().update(SecretRetrievalApprovalEntity).set({ status: 'USED', usedAt: t }).where(`id = :id AND status = 'APPROVED'`, { id: approvalId }).execute();
        if (!used.affected) throw new SecretAccessError(409, 'APPROVAL_USED', 'That approval was already used; ask again');
      }
      await ex.createQueryBuilder().update(SecretAccessGrantEntity).set({ lastUsedAt: t, useCount: () => 'use_count + 1' }).where('id = :id', { id: grant.id }).execute();
      await recordEvent(
        {
          orgId: agent.organizationId,
          actor,
          eventType: 'secret.key_used',
          target: { type: 'secret', id: s.id, name: s.name },
          metadata: { operation: op, version: v.version, algorithm: res.body.algorithm, ...(res.body.valid !== undefined ? { valid: res.body.valid } : {}), grantId: grant.id, reason, requestId, sourceIp: input.sourceIp, ...(approvalId ? { approvalId } : {}), ...(policy.allow.length ? { allowPolicies: policy.allow } : {}) },
        },
        ex,
      );
    });
    const { error: _e, ...out } = res.body;
    return { status: 200, body: { secret_id: s.id, name: s.name, operation: op, version: v.version, ...out, grant_id: grant.id, request_id: requestId } };
  }

  /** The secret an agent request names (by id, or by name within a scope); never outside its organization. */
  private async findSecretFor(agent: AgentRecord, b: Record<string, unknown>): Promise<SecretEntity | null> {
    const str = (v: unknown, max = 200) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
    if (str(b.secret_id)) return db.findOneBy(SecretEntity, { id: str(b.secret_id), organizationId: agent.organizationId });
    if (!str(b.name)) throw new SecretAccessError(400, 'INVALID_REQUEST', 'Give secret_id, or name (with project, workspace and environment if needed)');
    const q = db.createQueryBuilder(SecretEntity, 's').where(`s.organization_id = :orgId AND lower(s.name) = lower(:name) AND s.status <> 'DELETED'`, { orgId: agent.organizationId, name: str(b.name) });
    for (const k of ['project', 'workspace', 'environment'] as const) if (str(b[k])) q.andWhere(`s.${k} = :${k}`, { [k]: str(b[k]) });
    const found = await q.getMany();
    if (found.length > 1) throw new SecretAccessError(409, 'SECRET_AMBIGUOUS', `Several secrets are named "${str(b.name)}"; give project, workspace and environment, or secret_id`);
    return found[0] ?? null;
  }

  /**
   * POST /agent/v1/secret/lease/renew `{lease_id, ttl_seconds?}` and /lease/revoke `{lease_id}`:
   * only the agent holding the lease. Renewing needs an active agent and no emergency stop;
   * revoking is always allowed (ending access early is safe).
   */
  async agentLeaseAction(input: { authorization: string | undefined; action: 'renew' | 'revoke'; body: unknown; onPreviousKey?: (expiresAt: string) => void }) {
    const agent = await this.agentOf(input.authorization, input.onPreviousKey);
    const actor: Actor = { type: 'AGENT', id: agent.id, name: agent.name };
    const b = (input.body && typeof input.body === 'object' ? input.body : {}) as Record<string, unknown>;
    const id = typeof b.lease_id === 'string' ? b.lease_id : '';
    const lease = id ? await db.findOneBy(SecretLeaseEntity, { id, organizationId: agent.organizationId }) : null;
    if (!lease || lease.holderType !== 'AGENT' || lease.holderId !== agent.id) throw new SecretAccessError(404, 'LEASE_NOT_FOUND', 'This agent holds no such lease');
    let view;
    if (input.action === 'renew') {
      if (agent.status !== 'ACTIVE') throw new SecretAccessError(403, 'AGENT_DISABLED', 'This agent is disabled');
      const org = await orgRepo.getOrganization(agent.organizationId);
      if (org?.emergencyStoppedAt) throw new SecretAccessError(403, 'EMERGENCY_STOP', 'An administrator stopped all agent access in this organization');
      const ttl = Number.isInteger(b.ttl_seconds) && (b.ttl_seconds as number) > 0 ? (b.ttl_seconds as number) : undefined;
      view = await leases.renew(lease, actor, ttl);
    } else view = await leases.revoke(lease, actor, typeof b.reason === 'string' ? b.reason.slice(0, 300) : 'Ended by the agent');
    return { lease_id: view.id, status: view.status, expires_at: view.expiresAt, max_expires_at: view.maxExpiresAt, renewable: view.renewable, renew_count: view.renewCount };
  }
}
