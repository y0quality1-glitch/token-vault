import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';

/**
 * Control-plane decisions (hardening H2). Next to the shared-secret HMAC, every request from the
 * control plane carries `x-tv-decision`: a compact JWS signed with the control plane's Ed25519 key,
 * whose private half never leaves the control plane. It binds the exact request (method, path, body
 * SHA-256, the HMAC nonce), lasts 60 seconds, and says who it is for (organization, actor, purpose,
 * request id).
 *
 * With CONTROL_PLANE_DECISION_KEYS set, a request without a valid decision is refused, so the HMAC
 * secret (which is also in this webhook's own configuration) is no longer enough to read a value.
 */
export interface Decision {
  method: string;
  path: string;
  body_sha256: string;
  nonce: string;
  iat: number;
  exp: number;
  org?: string;
  act?: { type: 'AGENT' | 'USER' | 'SYSTEM'; id: string; name?: string };
  purpose?: string;
  requestId?: string;
}

/** Parses "ed25519:<base64url x>" (or a bare x, or an Ed25519 JWK) into a public key. */
export function parseDecisionKey(text: string): KeyObject {
  const t = text.trim();
  if (t.startsWith('{')) return createPublicKey({ key: JSON.parse(t), format: 'jwk' });
  const x = t.startsWith('ed25519:') ? t.slice(8) : t;
  if (!/^[A-Za-z0-9_-]{43}$/.test(x)) throw new Error('not an Ed25519 public key ("ed25519:<43 base64url characters>")');
  return createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x }, format: 'jwk' });
}

const SKEW_S = 30;

export type DecisionResult = { ok: true; decision: Decision } | { ok: false; reason: string };

/** Checks a decision against the request it came with. `nonce` is the HMAC-verified request nonce. */
export function verifyDecision(header: string | undefined, req: { method: string; path: string; body: Buffer; nonce: string }, keys: KeyObject[], now = Date.now()): DecisionResult {
  if (!header) return { ok: false, reason: 'decision_missing' };
  const parts = header.split('.');
  if (parts.length !== 3 || !parts.every((p) => /^[A-Za-z0-9_-]+$/.test(p))) return { ok: false, reason: 'decision_malformed' };
  let head: { alg?: string };
  let d: Decision & { iss?: string; typ?: string };
  try {
    head = JSON.parse(Buffer.from(parts[0]!, 'base64url').toString('utf8'));
    d = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8'));
  } catch {
    return { ok: false, reason: 'decision_malformed' };
  }
  if (head.alg !== 'EdDSA') return { ok: false, reason: 'decision_bad_algorithm' };
  const input = Buffer.from(`${parts[0]}.${parts[1]}`);
  const sig = Buffer.from(parts[2]!, 'base64url');
  if (!keys.some((k) => verify(null, input, k, sig))) return { ok: false, reason: 'decision_bad_signature' };
  if (d.iss !== 'token-vault' || d.typ !== 'webhook-decision') return { ok: false, reason: 'decision_wrong_type' };
  const nowS = Math.floor(now / 1000);
  if (typeof d.exp !== 'number' || d.exp + SKEW_S < nowS) return { ok: false, reason: 'decision_expired' };
  if (typeof d.iat !== 'number' || d.iat - SKEW_S > nowS || d.exp - d.iat > 300) return { ok: false, reason: 'decision_bad_time' };
  if (d.method !== req.method.toUpperCase() || d.path !== req.path) return { ok: false, reason: 'decision_other_request' };
  if (d.nonce !== req.nonce) return { ok: false, reason: 'decision_other_request' };
  if (d.body_sha256 !== createHash('sha256').update(req.body).digest('hex')) return { ok: false, reason: 'decision_other_body' };
  return { ok: true, decision: d };
}
