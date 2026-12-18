import {
  MANAGEMENT_KEY_LIMITS,
  MANAGEMENT_KEY_ROLES,
  ROLE_PERMISSIONS,
  keyHygieneState,
  type IssuedManagementKey,
  type ManagementKey,
  type ManagementKeyRole,
  type Organization,
  type Permission,
} from '@token-vault/shared';
import { db, transaction } from '../../databases/client';
import { asSystem, currentSourceIp, setScopeOrganization } from '../../databases/scope';
import { ManagementKeyEntity } from '../../entities';
import { generateManagementKey, maskManagementKey, parseManagementKey, verifySecret } from '../../lib/crypto';
import { HttpError, badRequest, conflict, notFound } from '../../lib/errors';
import { newId } from '../../lib/ids';
import { orgRepo } from '../../store/repos';
import type { UserRecord } from '../../store/types';
import type { AdminContext, ManagementKeyPrincipal } from '../../types/express';
import { keyPolicyFor } from '../agentService/keyHygiene';
import { recordEvent, userActor } from '../auditService/auditService.service';

type OrgContext = AdminContext & { org: Organization };

/** Record a key's use at most this often from the same address. */
const RECORD_EVERY_MS = 60_000;

const keyError = (message: string, code = 'MANAGEMENT_KEY_INVALID') => new HttpError(401, code, message);

export async function viewOf(k: ManagementKeyEntity, now = Date.now()): Promise<ManagementKey> {
  const policy = await keyPolicyFor(k.organizationId);
  return {
    id: k.id,
    name: k.name,
    description: k.description,
    role: k.role,
    permissions: k.permissions,
    status: k.status,
    maskedKey: maskManagementKey(k.keyId),
    keyId: k.keyId,
    issuedAt: k.issuedAt,
    lastUsedAt: k.lastUsedAt,
    lastUsedIp: k.lastUsedIp,
    previousKeyExpiresAt: k.previousKeyExpiresAt && Date.parse(k.previousKeyExpiresAt) > now ? k.previousKeyExpiresAt : null,
    createdBy: { id: k.createdBy, name: k.createdByName },
    createdAt: k.createdAt,
    revokedAt: k.revokedAt,
    revokedBy: k.revokedBy,
    keyHygiene: keyHygieneState({ issuedAt: k.issuedAt, lastUsedAt: k.lastUsedAt }, policy, now),
  };
}

/** The person-shaped principal a key acts as in the admin API (audit names it as the key). */
export function principalOf(k: ManagementKeyEntity): ManagementKeyPrincipal {
  return { id: k.id, name: k.name, keyId: k.keyId, role: k.role, permissions: k.permissions, createdBy: k.createdBy };
}

/**
 * Resolves a management key (Authorization: Bearer tvmk_…). The key id names the key before its
 * organization is known (looked up as the system); from then on the request acts in that organization.
 * Refuses revoked keys, rotated keys after their grace period, and keys the organization's key rules
 * refuse (too old or unused, when enforced; hardening H6a). Records the use.
 */
export async function authenticateManagementKey(token: string): Promise<ManagementKeyEntity> {
  const parsed = parseManagementKey(token);
  if (!parsed) throw keyError('Not a valid management key');
  const k = await asSystem('management key lookup', () => db.findOne(ManagementKeyEntity, { where: [{ keyId: parsed.keyId }, { previousKeyId: parsed.keyId }] }));
  if (!k) throw keyError('Unknown management key');
  if (k.status !== 'ACTIVE') throw keyError('This management key was revoked', 'MANAGEMENT_KEY_REVOKED');
  setScopeOrganization(k.organizationId);
  if (k.keyId === parsed.keyId) {
    if (!verifySecret(token, k.keyHash)) throw keyError('Unknown management key');
    const state = keyHygieneState({ issuedAt: k.issuedAt, lastUsedAt: k.lastUsedAt }, await keyPolicyFor(k.organizationId));
    if (state.refusedBecause) throw keyError(`${state.refusedBecause} An Owner rotates it under Settings → Management keys.`, 'MANAGEMENT_KEY_REFUSED');
    await recordUse(k, currentSourceIp());
    return k;
  }
  const until = k.previousKeyExpiresAt;
  if (!k.previousKeyHash || !until || Date.parse(until) <= Date.now()) throw keyError(`This management key was rotated${until ? ` and its grace period ended at ${until}` : ''}; use the new key.`, 'MANAGEMENT_KEY_ROTATED');
  if (!verifySecret(token, k.previousKeyHash)) throw keyError('Unknown management key');
  return k;
}

async function recordUse(k: ManagementKeyEntity, ip: string | null, now = Date.now()) {
  const last = k.lastUsedAt ? Date.parse(k.lastUsedAt) : 0;
  if (now - last < RECORD_EVERY_MS && (ip ?? null) === (k.lastUsedIp ?? null)) return;
  const at = new Date(now).toISOString();
  await db.update(ManagementKeyEntity, { id: k.id, keyId: k.keyId }, { lastUsedAt: at, lastUsedIp: ip });
  k.lastUsedAt = at;
  k.lastUsedIp = ip;
}

/** The admin context of a request made with a management key. */
export async function managementKeyContext(k: ManagementKeyEntity): Promise<AdminContext> {
  const org = await orgRepo.getOrganization(k.organizationId);
  if (!org) throw keyError('Unknown management key');
  const now = new Date().toISOString();
  const user: UserRecord = { id: k.id, email: '', fullName: `${k.name} (management key)`, status: 'ACTIVE', createdAt: k.createdAt, mfaEnabledAt: null, passwordHash: '' };
  return {
    session: { tokenHash: `management-key:${k.id}`, userId: k.id, organizationId: org.id, createdAt: now, expiresAt: now },
    user,
    org,
    role: k.role,
    managementKey: principalOf(k),
  };
}

function readInput(body: unknown) {
  const b = (body ?? {}) as Record<string, unknown>;
  const name = typeof b.name === 'string' ? b.name.trim() : '';
  if (!name || name.length > MANAGEMENT_KEY_LIMITS.NAME_MAX) throw badRequest(`name is required (at most ${MANAGEMENT_KEY_LIMITS.NAME_MAX} characters)`);
  const description = typeof b.description === 'string' ? b.description.trim() : '';
  if (description.length > MANAGEMENT_KEY_LIMITS.DESCRIPTION_MAX) throw badRequest(`description: at most ${MANAGEMENT_KEY_LIMITS.DESCRIPTION_MAX} characters`);
  const role = b.role as ManagementKeyRole;
  if (!(MANAGEMENT_KEY_ROLES as readonly string[]).includes(role)) throw badRequest(`role must be one of ${MANAGEMENT_KEY_ROLES.join(', ')}`);
  let permissions: Permission[] | null = null;
  if (b.permissions !== undefined && b.permissions !== null) {
    if (!Array.isArray(b.permissions) || !b.permissions.length) throw badRequest('permissions: a non-empty list, or leave it out for all of the role\'s permissions');
    const roleHasAll = ROLE_PERMISSIONS[role] as string[];
    const outside = b.permissions.filter((p) => typeof p !== 'string' || !roleHasAll.includes(p));
    if (outside.length) throw badRequest(`permissions not in the role ${role}: ${outside.join(', ')}`);
    permissions = [...new Set(b.permissions as Permission[])];
  }
  return { name, description, role, permissions };
}

const graceOf = (v: unknown) => {
  const n = v === undefined || v === null ? 0 : Number(v);
  if (!Number.isInteger(n) || n < 0 || n > MANAGEMENT_KEY_LIMITS.MAX_GRACE_MINUTES) throw badRequest(`graceMinutes: a whole number from 0 to ${MANAGEMENT_KEY_LIMITS.MAX_GRACE_MINUTES}`);
  return n;
};

/**
 * /api/v1/managementKey: management keys for the admin SDK (Owner only; never usable with a key).
 * Creating or rotating a key needs a recent second factor; giving one an administrative role falls
 * under dual control (admin_roles) when the organization turned it on.
 */
export default class ManagementKeyService {
  async list(ctx: OrgContext): Promise<{ items: ManagementKey[]; total: number }> {
    const rows = await db.find(ManagementKeyEntity, { where: { organizationId: ctx.org.id }, order: { createdAt: 'DESC' } });
    const items = await Promise.all(rows.map((r) => viewOf(r)));
    return { items, total: items.length };
  }

  private async get(ctx: OrgContext, id: unknown, ex = db) {
    const k = await ex.findOneBy(ManagementKeyEntity, { id: String(id ?? ''), organizationId: ctx.org.id });
    if (!k) throw notFound('Management key');
    return k;
  }

  async create(ctx: OrgContext, body: unknown): Promise<IssuedManagementKey> {
    const input = readInput(body);
    const issued = generateManagementKey();
    const row = await transaction(async (tx) => {
      const active = await tx.findBy(ManagementKeyEntity, { organizationId: ctx.org.id, status: 'ACTIVE' });
      if (active.length >= MANAGEMENT_KEY_LIMITS.MAX_ACTIVE) throw conflict(`An organization can have at most ${MANAGEMENT_KEY_LIMITS.MAX_ACTIVE} active management keys`);
      if (active.some((k) => k.name.toLowerCase() === input.name.toLowerCase())) throw conflict('An active management key with that name already exists');
      const now = new Date().toISOString();
      const k = Object.assign(new ManagementKeyEntity(), {
        id: newId('mk'),
        organizationId: ctx.org.id,
        ...input,
        status: 'ACTIVE' as const,
        keyId: issued.keyId,
        keyHash: issued.hash,
        issuedAt: now,
        lastUsedAt: null,
        lastUsedIp: null,
        previousKeyId: null,
        previousKeyHash: null,
        previousKeyExpiresAt: null,
        createdBy: ctx.user.id,
        createdByName: ctx.user.fullName,
        createdAt: now,
        revokedAt: null,
        revokedBy: null,
      });
      await tx.save(k);
      await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'management_key.created', target: { type: 'management_key', id: k.id, name: k.name }, severity: 'warning', metadata: { role: k.role, permissions: k.permissions, keyId: k.keyId } }, tx);
      return k;
    });
    return { key: await viewOf(row), managementKey: issued.key };
  }

  /** A new key. With a grace period the replaced key keeps working until then; otherwise it stops at once. */
  async rotate(ctx: OrgContext, body: unknown): Promise<IssuedManagementKey> {
    const b = (body ?? {}) as Record<string, unknown>;
    const graceMinutes = graceOf(b.graceMinutes);
    const issued = generateManagementKey();
    const row = await transaction(async (tx) => {
      const k = await this.get(ctx, b.id, tx);
      if (k.status !== 'ACTIVE') throw conflict('This management key was revoked');
      const now = new Date().toISOString();
      const previous = { keyId: k.keyId };
      Object.assign(k, {
        keyId: issued.keyId,
        keyHash: issued.hash,
        issuedAt: now,
        lastUsedAt: null,
        lastUsedIp: null,
        previousKeyId: graceMinutes ? k.keyId : null,
        previousKeyHash: graceMinutes ? k.keyHash : null,
        previousKeyExpiresAt: graceMinutes ? new Date(Date.parse(now) + graceMinutes * 60_000).toISOString() : null,
      });
      await tx.save(k);
      await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'management_key.rotated', target: { type: 'management_key', id: k.id, name: k.name }, severity: 'warning', metadata: { previousKeyId: previous.keyId, keyId: k.keyId, graceMinutes, previousKeyValidUntil: k.previousKeyExpiresAt } }, tx);
      return k;
    });
    return { key: await viewOf(row), managementKey: issued.key };
  }

  /** Ends a rotation's grace period now. */
  async revokePrevious(ctx: OrgContext, body: unknown): Promise<ManagementKey> {
    const row = await transaction(async (tx) => {
      const k = await this.get(ctx, (body as { id?: unknown })?.id, tx);
      if (!k.previousKeyId || !k.previousKeyExpiresAt || Date.parse(k.previousKeyExpiresAt) <= Date.now()) throw conflict('This key has no previous key in a grace period');
      const was = { keyId: k.previousKeyId, until: k.previousKeyExpiresAt };
      Object.assign(k, { previousKeyId: null, previousKeyHash: null, previousKeyExpiresAt: null });
      await tx.save(k);
      await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'management_key.previous_revoked', target: { type: 'management_key', id: k.id, name: k.name }, metadata: { previousKeyId: was.keyId, wasValidUntil: was.until } }, tx);
      return k;
    });
    return viewOf(row);
  }

  /** Revokes the key (and any previous key in a grace period) at once. */
  async revoke(ctx: OrgContext, body: unknown): Promise<ManagementKey> {
    const row = await transaction(async (tx) => {
      const k = await this.get(ctx, (body as { id?: unknown })?.id, tx);
      if (k.status !== 'ACTIVE') throw conflict('This management key was already revoked');
      Object.assign(k, { status: 'REVOKED', revokedAt: new Date().toISOString(), revokedBy: ctx.user.fullName, previousKeyId: null, previousKeyHash: null, previousKeyExpiresAt: null });
      await tx.save(k);
      await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'management_key.revoked', target: { type: 'management_key', id: k.id, name: k.name }, severity: 'warning', metadata: { keyId: k.keyId } }, tx);
      return k;
    });
    return viewOf(row);
  }
}
