import { createHash, createPrivateKey, createPublicKey, hkdfSync, sign, verify, type KeyObject } from 'node:crypto';
import type { AuditAnchor, AuditChainTable } from '@token-vault/shared';
import { config } from '../config';
import { canonical } from '../services/auditService/chain';

/**
 * Audit anchors (hardening H4b): a signed statement of an audit chain's head. Ed25519, not the chain's
 * HMAC: anyone can check an anchor with the public key, and holding that key forges nothing.
 *
 * Key: HKDF-SHA256 of AUDIT_ANCHOR_KEY (or, when unset, AUDIT_SIGNING_KEY), label
 * token-vault/audit-anchor/v1. The signature covers the canonical JSON (sorted keys) of every field
 * but `sig`.
 */
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

let cached: { seed: string; privateKey: KeyObject; publicKey: KeyObject; publicKeyText: string; kid: string } | null = null;

function key() {
  const seed = config.auditAnchorKey || config.auditSigningKey;
  if (cached?.seed === seed) return cached;
  const priv = Buffer.from(hkdfSync('sha256', seed, 'token-vault', 'token-vault/audit-anchor/v1', 32));
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, priv]), format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey(privateKey);
  const x = (publicKey.export({ format: 'jwk' }) as { x: string }).x;
  cached = { seed, privateKey, publicKey, publicKeyText: `ed25519:${x}`, kid: `tvaa_${createHash('sha256').update(x).digest('hex').slice(0, 16)}` };
  return cached;
}

/** The public key anchors verify with (published at /.well-known/token-vault-audit-anchor-key). */
export function auditAnchorPublicKey(): { publicKey: string; kid: string; derivedFromAuditKey: boolean } {
  const k = key();
  return { publicKey: k.publicKeyText, kid: k.kid, derivedFromAuditKey: !config.auditAnchorKey };
}

const signedText = (a: Omit<AuditAnchor, 'sig'>) => canonical({ v: a.v, type: a.type, org: a.org, table: a.table, seq: a.seq, hash: a.hash, at: a.at, kid: a.kid });

/**
 * A reset marker: the organization's audit history was deliberately replaced (demo reset, SEED_MODE=reset).
 * Published to the same outside destinations; anchors there from before it no longer describe the
 * chain. Signed like an anchor, so someone with only database access cannot make one.
 */
export interface AuditReset {
  v: 1;
  type: 'token-vault.audit-reset';
  org: string;
  at: string;
  kid: string;
  sig: string;
}

const resetText = (r: Omit<AuditReset, 'sig'>) => canonical({ v: r.v, type: r.type, org: r.org, at: r.at, kid: r.kid });

export function signAuditReset(org: string, at = new Date().toISOString()): AuditReset {
  const k = key();
  const statement = { v: 1 as const, type: 'token-vault.audit-reset' as const, org, at, kid: k.kid };
  return { ...statement, sig: sign(null, Buffer.from(resetText(statement)), k.privateKey).toString('base64url') };
}

/** A valid reset marker parsed from outside, or null (not one, or its signature fails). */
export function parseAuditReset(raw: unknown): AuditReset | null {
  const r = raw as Partial<AuditReset> | null;
  if (!r || typeof r !== 'object' || r.v !== 1 || r.type !== 'token-vault.audit-reset') return null;
  if (typeof r.org !== 'string' || typeof r.at !== 'string' || Number.isNaN(Date.parse(r.at)) || typeof r.kid !== 'string' || typeof r.sig !== 'string') return null;
  const reset: AuditReset = { v: 1, type: 'token-vault.audit-reset', org: r.org, at: r.at, kid: r.kid, sig: r.sig };
  const k = key();
  if (reset.kid !== k.kid) return null;
  try {
    return verify(null, Buffer.from(resetText(reset)), k.publicKey, Buffer.from(reset.sig, 'base64url')) ? reset : null;
  } catch {
    return null;
  }
}

export function signAuditAnchor(org: string, table: AuditChainTable, seq: number, hash: string, at = new Date().toISOString()): AuditAnchor {
  const k = key();
  const statement = { v: 1 as const, type: 'token-vault.audit-anchor' as const, org, table, seq, hash, at, kid: k.kid };
  return { ...statement, sig: sign(null, Buffer.from(signedText(statement)), k.privateKey).toString('base64url') };
}

/** An anchor parsed from outside (a file line, an S3 object, a pasted value), or null when it is not one. */
export function parseAuditAnchor(raw: unknown): AuditAnchor | null {
  const a = raw as Partial<AuditAnchor> | null;
  if (!a || typeof a !== 'object' || a.v !== 1 || a.type !== 'token-vault.audit-anchor') return null;
  if (typeof a.org !== 'string' || (a.table !== 'audit_events' && a.table !== 'access_requests')) return null;
  if (!Number.isSafeInteger(a.seq) || (a.seq as number) < 1 || typeof a.hash !== 'string' || !/^[0-9a-f]{64}$/.test(a.hash)) return null;
  if (typeof a.at !== 'string' || Number.isNaN(Date.parse(a.at)) || typeof a.kid !== 'string' || typeof a.sig !== 'string') return null;
  return { v: 1, type: 'token-vault.audit-anchor', org: a.org, table: a.table, seq: a.seq!, hash: a.hash, at: a.at, kid: a.kid, sig: a.sig };
}

/** Whether the anchor was signed by this control plane's anchor key. */
export function auditAnchorSignatureValid(a: AuditAnchor): boolean {
  const k = key();
  if (a.kid !== k.kid) return false;
  try {
    return verify(null, Buffer.from(signedText(a)), k.publicKey, Buffer.from(a.sig, 'base64url'));
  } catch {
    return false;
  }
}
