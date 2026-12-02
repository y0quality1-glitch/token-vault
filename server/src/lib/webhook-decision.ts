import { createHash, createPrivateKey, createPublicKey, hkdfSync, sign, type KeyObject } from 'node:crypto';
import { config } from '../config';

/**
 * Webhook decisions (hardening H2): every request the control plane sends to a customer webhook
 * carries a decision signed with an Ed25519 key (header `x-tv-decision`). It binds the exact request
 * (method, path, SHA-256 of the body, the HMAC nonce) and says who it is for (organization, actor,
 * purpose, request id), valid for 60 seconds.
 *
 * Webhooks pin the public key (CONTROL_PLANE_DECISION_KEYS) and refuse requests without a valid
 * decision. The HMAC secret is shared with every webhook (it is in their configuration too); this key's
 * private half exists only on the control plane, so a leaked webhook configuration no longer lets
 * anyone read values. Keep WEBHOOK_DECISION_KEY apart from other secrets; it can later move to a
 * separate signer or a KMS without changing the format.
 *
 * Key: HKDF-SHA256 of WEBHOOK_DECISION_KEY (or, when unset, AUDIT_SIGNING_KEY), label
 * token-vault/webhook-decision/v1. Same derivation as scripts/lib/webhook-decision-key.mjs.
 */
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
export const DECISION_TTL_S = 60;

let cached: { seed: string; privateKey: KeyObject; publicKey: string; kid: string } | null = null;

function key() {
  const seed = config.webhookDecisionKey || config.auditSigningKey;
  if (cached?.seed === seed) return cached;
  const priv = Buffer.from(hkdfSync('sha256', seed, 'token-vault', 'token-vault/webhook-decision/v1', 32));
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, priv]), format: 'der', type: 'pkcs8' });
  const x = (createPublicKey(privateKey).export({ format: 'jwk' }) as { x: string }).x;
  cached = { seed, privateKey, publicKey: `ed25519:${x}`, kid: `tvwd_${createHash('sha256').update(x).digest('hex').slice(0, 16)}` };
  return cached;
}

/** The public key webhooks pin, and its id. */
export function webhookDecisionPublicKey(): { publicKey: string; kid: string; derivedFromAuditKey: boolean } {
  const k = key();
  return { publicKey: k.publicKey, kid: k.kid, derivedFromAuditKey: !config.webhookDecisionKey };
}

/** Who a request is for: shown in the webhook's own access log, and used by its deny rules. */
export interface DecisionContext {
  /** The organization the request acts in (defaults to the body's org_id). */
  org?: string;
  /** Who caused it: an agent, a person, or Token Vault itself (jobs, health checks). */
  act?: { type: 'AGENT' | 'USER' | 'SYSTEM'; id: string; name?: string };
  /** What for, in a few words: retrieve, key:sign, lease, execute:github.issues.create, reveal, export… */
  purpose?: string;
  /** The control plane's request id, to match the webhook's log with the audit log. */
  requestId?: string;
}

export interface DecisionClaims extends DecisionContext {
  iss: 'token-vault';
  typ: 'webhook-decision';
  method: string;
  path: string;
  body_sha256: string;
  nonce: string;
  iat: number;
  exp: number;
}

/** Signs the decision for one request (compact JWS, EdDSA). */
export function signWebhookDecision(req: { method: string; path: string; body: string; nonce: string }, ctx: DecisionContext = {}): string {
  const k = key();
  const now = Math.floor(Date.now() / 1000);
  let org = ctx.org;
  if (!org && req.body) {
    try {
      const b = JSON.parse(req.body) as { org_id?: unknown };
      if (typeof b.org_id === 'string') org = b.org_id;
    } catch {
      /* not JSON: no organization */
    }
  }
  const claims: DecisionClaims = {
    iss: 'token-vault',
    typ: 'webhook-decision',
    method: req.method,
    path: req.path,
    body_sha256: createHash('sha256').update(req.body).digest('hex'),
    nonce: req.nonce,
    iat: now,
    exp: now + DECISION_TTL_S,
    ...(org ? { org } : {}),
    ...(ctx.act ? { act: ctx.act } : {}),
    ...(ctx.purpose ? { purpose: ctx.purpose.slice(0, 120) } : {}),
    ...(ctx.requestId ? { requestId: ctx.requestId } : {}),
  };
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
  const input = `${enc({ alg: 'EdDSA', typ: 'tv-webhook-decision+jwt', kid: k.kid })}.${enc(claims)}`;
  return `${input}.${sign(null, Buffer.from(input), k.privateKey).toString('base64url')}`;
}
