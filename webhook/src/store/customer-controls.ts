import { randomUUID } from 'node:crypto';
import { desc, eq } from 'drizzle-orm';
import { db } from '../db/client';
import { customerDenyRules, decisionLog } from '../db/schema';
import type { Decision } from '../security/decision';

/**
 * Customer controls (hardening H2): deny rules the customer sets on its own webhook, and the webhook's
 * own access log of every request that releases or uses a value. Neither is reachable from the control
 * plane: rules are managed on the customer side (`npm run webhook:controls`).
 */
export type DenyKind = 'agent' | 'secret' | 'organization' | 'all';
export const DENY_KINDS: DenyKind[] = ['agent', 'secret', 'organization', 'all'];

/** Requests that release or use a value: checked against deny rules and written to the access log. */
export const SENSITIVE_PATHS = new Set([
  '/internal/v1/secrets/read',
  '/internal/v1/secrets/key',
  '/internal/v1/secrets/lease',
  '/internal/v1/secrets/certificate/complete',
  '/internal/v1/execute',
  '/internal/v1/credentials/issue',
]);

export interface DenyRule {
  id: string;
  kind: DenyKind;
  value: string;
  reason: string;
  createdBy: string;
  createdAt: string;
}

// Rules are read often (every sensitive request) and changed rarely: cache them briefly.
let cache: { rules: DenyRule[]; at: number } | null = null;
const CACHE_MS = 5_000;

export async function listRules(): Promise<DenyRule[]> {
  if (cache && Date.now() - cache.at < CACHE_MS) return cache.rules;
  const rules = (await db.select().from(customerDenyRules).orderBy(customerDenyRules.createdAt)) as DenyRule[];
  cache = { rules, at: Date.now() };
  return rules;
}

export async function addRule(kind: DenyKind, value: string, reason: string, createdBy: string): Promise<DenyRule> {
  const rule: DenyRule = { id: `dny_${randomUUID().slice(0, 8)}`, kind, value: kind === 'all' ? '*' : value, reason, createdBy, createdAt: new Date().toISOString() };
  await db.insert(customerDenyRules).values(rule);
  cache = null;
  return rule;
}

export async function removeRule(id: string): Promise<boolean> {
  const r = await db.delete(customerDenyRules).where(eq(customerDenyRules.id, id)).returning({ id: customerDenyRules.id });
  cache = null;
  return r.length > 0;
}

/** The first rule that refuses this request, or null. */
export async function denyingRule(d: Decision | null, body: { org_id?: unknown; secret_id?: unknown }): Promise<DenyRule | null> {
  const rules = await listRules();
  if (!rules.length) return null;
  const org = typeof body.org_id === 'string' ? body.org_id : d?.org;
  const secret = typeof body.secret_id === 'string' ? body.secret_id : undefined;
  const agent = d?.act?.type === 'AGENT' ? d.act.id : undefined;
  return (
    rules.find(
      (r) => r.kind === 'all' || (r.kind === 'organization' && r.value === org) || (r.kind === 'secret' && r.value === secret) || (r.kind === 'agent' && r.value === agent),
    ) ?? null
  );
}

export interface LogEntry {
  method: string;
  path: string;
  decision: Decision | null;
  body: { org_id?: unknown; secret_id?: unknown };
  outcome: 'allowed' | 'denied' | 'refused';
  reason?: string;
}

/** Writes one access-log entry. Never throws: a logging failure must not change the answer. */
export async function logDecision(e: LogEntry): Promise<void> {
  try {
    await db.insert(decisionLog).values({
      id: `dlg_${randomUUID()}`,
      at: new Date().toISOString(),
      method: e.method,
      path: e.path.slice(0, 200),
      orgId: typeof e.body.org_id === 'string' ? e.body.org_id : (e.decision?.org ?? null),
      actorType: e.decision?.act?.type ?? null,
      actorId: e.decision?.act?.id ?? null,
      actorName: e.decision?.act?.name?.slice(0, 120) ?? null,
      purpose: e.decision?.purpose ?? null,
      requestId: e.decision?.requestId ?? null,
      secretId: typeof e.body.secret_id === 'string' ? e.body.secret_id : null,
      outcome: e.outcome,
      reason: e.reason?.slice(0, 300) ?? null,
    });
  } catch (err) {
    console.error('[vault] could not write the access log:', (err as Error).message);
  }
}

export async function recentLog(limit = 50) {
  return db.select().from(decisionLog).orderBy(desc(decisionLog.at)).limit(Math.min(Math.max(limit, 1), 1000));
}
