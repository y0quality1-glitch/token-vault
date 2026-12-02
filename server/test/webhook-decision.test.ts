import { describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';

/**
 * Hardening H2, control plane side: the decision the control plane signs for a webhook request is
 * accepted by the webhook's own verifier with the public key the setup scripts write, and only for
 * that exact request. (No database needed.)
 */
describe('webhook decisions (control plane → webhook)', () => {
  const seed = randomBytes(32).toString('base64url');

  async function load() {
    process.env.DATABASE_URL ??= 'postgres://unused:unused@127.0.0.1:1/unused';
    process.env.WEBHOOK_SIGNING_SECRET ??= randomBytes(32).toString('base64url');
    process.env.AUDIT_SIGNING_KEY ??= randomBytes(32).toString('base64url');
    process.env.WEBHOOK_DECISION_KEY = seed;
    return {
      lib: await import('../src/lib/webhook-decision'),
      webhook: await import('../../webhook/src/security/decision'),
      scripts: await import('../../scripts/lib/webhook-decision-key.mjs'),
    };
  }

  it('publishes the same public key the setup scripts pin on webhooks', async () => {
    const { lib, scripts } = await load();
    const k = lib.webhookDecisionPublicKey();
    expect(k.publicKey).toBe(scripts.decisionPublicKey(seed));
    expect(k.kid).toMatch(/^tvwd_[0-9a-f]{16}$/);
    expect(k.derivedFromAuditKey).toBe(false);
  });

  it('signs decisions the webhook accepts for that request only, with the actor and purpose', async () => {
    const { lib, webhook, scripts } = await load();
    const pinned = [webhook.parseDecisionKey(scripts.decisionPublicKey(seed))];
    const body = JSON.stringify({ org_id: 'org_a', secret_id: 'sec_1', value_ref: 'sval_1' });
    const req = { method: 'POST', path: '/internal/v1/secrets/read', body, nonce: 'nonce-' + 'x'.repeat(20) };
    const token = lib.signWebhookDecision(req, { act: { type: 'AGENT', id: 'agt_1', name: 'orders' }, purpose: 'retrieve', requestId: 'req_9' });

    const ok = webhook.verifyDecision(token, { ...req, body: Buffer.from(body) }, pinned);
    expect(ok).toMatchObject({ ok: true, decision: { org: 'org_a', act: { type: 'AGENT', id: 'agt_1' }, purpose: 'retrieve', requestId: 'req_9' } });
    expect(ok.ok && ok.decision.exp - ok.decision.iat).toBe(lib.DECISION_TTL_S);

    expect(webhook.verifyDecision(token, { ...req, path: '/internal/v1/secrets/key', body: Buffer.from(body) }, pinned)).toMatchObject({ ok: false });
    expect(webhook.verifyDecision(token, { ...req, body: Buffer.from(body.replace('sec_1', 'sec_2')) }, pinned)).toMatchObject({ ok: false, reason: 'decision_other_body' });
    const otherKey = [webhook.parseDecisionKey(scripts.decisionPublicKey(randomBytes(32).toString('base64url')))];
    expect(webhook.verifyDecision(token, { ...req, body: Buffer.from(body) }, otherKey)).toMatchObject({ ok: false, reason: 'decision_bad_signature' });
  });
});
