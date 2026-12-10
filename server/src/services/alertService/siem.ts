import { randomBytes } from 'node:crypto';
import { Router, type Request, type Response } from 'express';
import { GenericResponse } from '../../core/GenericResponse';
import { db } from '../../databases/client';
import { asSystem, setScopeOrganization } from '../../databases/scope';
import { SiemReaderEntity } from '../../entities';
import { verifySecret } from '../../lib/crypto';
import { hit } from '../../lib/rate-limit';

/**
 * SIEM export (hardening H4c): a SIEM pulls the audit stream with a reader key, after a cursor.
 *
 *   GET /siem/v1/audit-events?after=<seq>&limit=<1..1000>      security events, in chain order
 *   GET /siem/v1/access-requests?after=<seq>&limit=<1..1000>   agent requests (the access log)
 *
 * Authorization: Bearer tvsr_<keyId>_<secret>. The cursor is the chain position (`seq`), so the
 * stream has no gaps and no repeats; `next_cursor` is the last record's, to pass as `after` next.
 * JSON by default ({records, next_cursor, has_more}); NDJSON with `Accept: application/x-ndjson`
 * or `format=ndjson` (the cursor then comes in the Token-Vault-Next-Cursor header). Records keep
 * their chain hashes, so the SIEM can check the links itself. Records from before the chain
 * existed (no seq) are not exported. Pulls are not audited (that would feed the stream itself);
 * the reader's "last used" shows them.
 */
export const SIEM_PATH = '/siem/v1';
export const SIEM_KEY_PREFIX = 'tvsr_';
const PULLS_PER_MINUTE = 120;

export function generateSiemKey() {
  const keyId = randomBytes(6).toString('hex');
  return { keyId, key: `${SIEM_KEY_PREFIX}${keyId}_${randomBytes(24).toString('base64url')}` };
}

export const maskSiemKey = (keyId: string) => `${SIEM_KEY_PREFIX}${keyId}_••••••••••••`;

const parseSiemKey = (key: string) => /^tvsr_([0-9a-f]{12})_[A-Za-z0-9_-]{20,64}$/.exec(key)?.[1] ?? null;

function fail(res: Response, status: number, code: string, message: string) {
  res.status(status).json(GenericResponse.failure(message, code));
}

/** The reader behind the request's key, or null (unknown, wrong, revoked). */
async function readerOf(req: Request): Promise<SiemReaderEntity | null> {
  const m = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? '');
  const keyId = m ? parseSiemKey(m[1]!) : null;
  if (!keyId) return null;
  // The key names its reader before the organization is known: a lookup across organizations.
  const r = await asSystem('SIEM reader key lookup', () => db.findOneBy(SiemReaderEntity, { keyId }));
  if (!r || r.revokedAt || !verifySecret(m![1]!, r.keyHash)) return null;
  return r;
}

const iso = (v: unknown) => (v instanceof Date ? v.toISOString() : (v as string | null));

const auditRecord = (r: Record<string, unknown>) => ({
  stream: 'audit-events',
  seq: Number(r.seq),
  id: r.id,
  created_at: iso(r.created_at),
  organization_id: r.organization_id,
  actor: { type: r.actor_type, id: r.actor_id, name: r.actor_name },
  event_type: r.event_type,
  target: { type: r.target_type, id: r.target_id, name: r.target_name },
  outcome: r.outcome,
  severity: r.severity,
  metadata: r.metadata,
  correlation_id: r.correlation_id,
  prev_hash: r.prev_hash,
  hash: r.hash,
});

const accessRecord = (r: Record<string, unknown>) => ({
  stream: 'access-requests',
  seq: Number(r.seq),
  id: r.id,
  created_at: iso(r.created_at),
  organization_id: r.organization_id,
  agent: { id: r.agent_id, name: r.agent_name },
  integration: { id: r.integration_id, name: r.integration_name },
  grant: r.grant_id ? { id: r.grant_id, name: r.grant_name } : null,
  operation: r.operation,
  resource: r.resource,
  decision: r.decision,
  decision_code: r.decision_code,
  decision_reason: r.decision_reason,
  execution_status: r.execution_status,
  upstream_status_code: r.upstream_status_code,
  duration_ms: r.duration_ms,
  source_ip: r.source_ip,
  source: r.source,
  on_behalf_of: r.on_behalf_of,
  delegation: r.delegation,
  correlation_id: r.correlation_id,
  prev_hash: r.prev_hash,
  hash: r.hash,
});

const STREAMS = {
  'audit-events': { table: 'audit_events', map: auditRecord },
  'access-requests': { table: 'access_requests', map: accessRecord },
} as const;

export function siemRouter(): Router {
  const router = Router();
  for (const [path, stream] of Object.entries(STREAMS)) {
    router.get(`/${path}`, async (req, res, next) => {
      try {
        const reader = await readerOf(req);
        if (!reader) return fail(res, 401, 'UNAUTHENTICATED', 'A valid SIEM reader key is required (Authorization: Bearer tvsr_…)');
        const limited = await hit(`siem:${reader.keyId}`, PULLS_PER_MINUTE);
        if (!limited.allowed) {
          res.setHeader('Retry-After', String(limited.retryAfterS));
          return fail(res, 429, 'RATE_LIMITED', `At most ${PULLS_PER_MINUTE} pulls a minute per reader`);
        }
        const after = req.query.after === undefined || req.query.after === '' ? 0 : Number(req.query.after);
        const limit = req.query.limit === undefined ? 500 : Number(req.query.limit);
        if (!Number.isSafeInteger(after) || after < 0) return fail(res, 400, 'INVALID_CURSOR', '"after" is a record number (the previous next_cursor), 0 or more');
        if (!Number.isInteger(limit) || limit < 1 || limit > 1000) return fail(res, 400, 'INVALID_LIMIT', '"limit" is 1 to 1000');
        setScopeOrganization(reader.organizationId);
        const rows: Record<string, unknown>[] = await db.query(`SELECT * FROM ${stream.table} WHERE organization_id = $1 AND seq > $2 ORDER BY seq ASC LIMIT $3`, [reader.organizationId, after, limit + 1]);
        const hasMore = rows.length > limit;
        const records = rows.slice(0, limit).map((r) => stream.map(r));
        const nextCursor = String(records.length ? records[records.length - 1]!.seq : after);
        if (!reader.lastUsedAt || Date.now() - Date.parse(reader.lastUsedAt) > 60_000) await db.update(SiemReaderEntity, { id: reader.id }, { lastUsedAt: new Date().toISOString() });
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Token-Vault-Next-Cursor', nextCursor);
        res.setHeader('Token-Vault-Has-More', String(hasMore));
        const ndjson = req.query.format === 'ndjson' || (req.headers.accept ?? '').includes('application/x-ndjson');
        if (ndjson) {
          res.type('application/x-ndjson');
          return void res.send(records.map((r) => JSON.stringify(r)).join('\n') + (records.length ? '\n' : ''));
        }
        res.json({ records, next_cursor: nextCursor, has_more: hasMore });
      } catch (e) {
        next(e);
      }
    });
  }
  return router;
}
