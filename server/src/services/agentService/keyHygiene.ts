import { alertSettingsWithDefaults, keyHygienePolicy, keyHygieneState, type KeyHygienePolicy, type KeyHygieneState } from '@token-vault/shared';
import { db } from '../../databases/client';
import { asSystem } from '../../databases/scope';
import { AgentEntity, OrganizationEntity } from '../../entities';
import type { AgentRecord } from '../../store/types';

/**
 * Hardening H6a: agent API key hygiene. Each organization sets a maximum key age and a number of days
 * after which an unused key counts as stale (Settings → Alerts, rules key_age and key_unused). By
 * default these only raise alerts and show in the console; with enforcement on, such a key is refused
 * when it is used, until someone rotates it. Nothing rewrites keys in the background, so turning
 * enforcement off again restores them at once.
 *
 * Every use of a current key records when and from which address (at most once a minute per address),
 * on every agent API route: that is what "unused" is measured from, and what the console shows.
 */

/** A key's expiry is announced (Token-Vault-Key-Expires) this long before an enforced maximum age. */
export const KEY_EXPIRY_NOTICE_MS = 14 * 86_400_000;
/** Record a key's use at most this often from the same address. */
const RECORD_EVERY_MS = 60_000;
/** The policy is read once per this period per organization (and dropped when settings change). */
const POLICY_TTL_MS = 30_000;

const cache = new Map<string, { policy: KeyHygienePolicy; at: number }>();

/** The organization's key rules (cached briefly: this runs on every agent request). */
export async function keyPolicyFor(orgId: string): Promise<KeyHygienePolicy> {
  const hit = cache.get(orgId);
  if (hit && Date.now() - hit.at < POLICY_TTL_MS) return hit.policy;
  const org = await asSystem('key hygiene policy', () => db.findOneBy(OrganizationEntity, { id: orgId }));
  const policy = keyHygienePolicy(alertSettingsWithDefaults(org?.alertSettings));
  cache.set(orgId, { policy, at: Date.now() });
  return policy;
}

/** Drops the cached policy (alert settings were saved). */
export function invalidateKeyPolicy(orgId?: string): void {
  if (orgId) cache.delete(orgId);
  else cache.clear();
}

/** The agent's current key under a policy. */
export function agentKeyHygiene(agent: Pick<AgentRecord, 'credentialIssuedAt' | 'credentialLastUsedAt'>, policy: KeyHygienePolicy, now = Date.now()): KeyHygieneState {
  return keyHygieneState({ issuedAt: agent.credentialIssuedAt, lastUsedAt: agent.credentialLastUsedAt }, policy, now);
}

/** When an enforced maximum age will refuse this key, if that is within the notice period; else null. */
export function upcomingKeyExpiry(state: KeyHygieneState, policy: KeyHygienePolicy, now = Date.now()): string | null {
  if (!policy.enforceAge || !state.oldAt) return null;
  return Date.parse(state.oldAt) - now <= KEY_EXPIRY_NOTICE_MS ? state.oldAt : null;
}

/** Records a use of the agent's current key (skipped when the same address used it within the last minute). */
export async function recordKeyUse(agent: AgentRecord, ip: string | null, now = Date.now()): Promise<void> {
  const last = agent.credentialLastUsedAt ? Date.parse(agent.credentialLastUsedAt) : 0;
  if (now - last < RECORD_EVERY_MS && (ip ?? null) === (agent.credentialLastUsedIp ?? null)) return;
  const at = new Date(now).toISOString();
  await db.update(AgentEntity, { id: agent.id, credentialKeyId: agent.credentialKeyId }, { credentialLastUsedAt: at, credentialLastUsedIp: ip });
  agent.credentialLastUsedAt = at;
  agent.credentialLastUsedIp = ip;
}
