// The webhook decision key (hardening H2): an Ed25519 key pair derived from a seed. The control plane
// signs a decision for every request it sends to a customer webhook with the private key; each webhook
// pins the public key (CONTROL_PLANE_DECISION_KEYS) and refuses requests without a valid decision.
//
// Same derivation as server/src/lib/webhook-decision.ts: HKDF-SHA256(seed, "token-vault",
// "token-vault/webhook-decision/v1") as the Ed25519 private key. Public keys are written
// "ed25519:<base64url x>".
import { createPrivateKey, createPublicKey, hkdfSync, randomBytes } from 'node:crypto';

const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/** A new random seed (WEBHOOK_DECISION_KEY). */
export function newDecisionSeed() {
  return randomBytes(32).toString('base64url');
}

/** The public key to pin on webhooks, for a seed. */
export function decisionPublicKey(seed) {
  const priv = Buffer.from(hkdfSync('sha256', seed, 'token-vault', 'token-vault/webhook-decision/v1', 32));
  const key = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, priv]), format: 'der', type: 'pkcs8' });
  return `ed25519:${createPublicKey(key).export({ format: 'jwk' }).x}`;
}
