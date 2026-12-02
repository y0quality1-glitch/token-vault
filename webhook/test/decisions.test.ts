import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createHash, createPrivateKey, generateKeyPairSync, hkdfSync, randomBytes, randomUUID, sign, type KeyObject } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { parseDecisionKey, verifyDecision } from '../src/security/decision';
import { decisionPublicKey } from '../../scripts/lib/webhook-decision-key.mjs';

/**
 * Hardening H2: requests from the control plane must carry a decision it signed for exactly that
 * request; the customer's deny rules refuse requests the control plane allowed; every request that
 * releases or uses a value is in the webhook's own access log.
 */

const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
/** The control plane's key for a seed (same derivation as server/src/lib/webhook-decision.ts). */
function controlPlaneKey(seed: string): KeyObject {
  const priv = Buffer.from(hkdfSync('sha256', seed, 'token-vault', 'token-vault/webhook-decision/v1', 32));
  return createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, priv]), format: 'der', type: 'pkcs8' });
}

function decisionFor(key: KeyObject, req: { method: string; path: string; body: string; nonce: string }, extra: Record<string, unknown> = {}) {
  const now = Math.floor(Date.now() / 1000);
  const claims = { iss: 'token-vault', typ: 'webhook-decision', method: req.method, path: req.path, body_sha256: createHash('sha256').update(req.body).digest('hex'), nonce: req.nonce, iat: now, exp: now + 60, ...extra };
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
  const input = `${enc({ alg: 'EdDSA', typ: 'tv-webhook-decision+jwt' })}.${enc(claims)}`;
  return `${input}.${sign(null, Buffer.from(input), key).toString('base64url')}`;
}

describe('decision verification', () => {
  const seed = randomBytes(32).toString('base64url');
  const key = controlPlaneKey(seed);
  const pinned = [parseDecisionKey(decisionPublicKey(seed))];
  const req = { method: 'POST', path: '/internal/v1/secrets/read', body: '{"org_id":"org_a","secret_id":"sec_1"}', nonce: 'n'.repeat(24) };
  const check = (header: string | undefined, over: Partial<typeof req> = {}) => verifyDecision(header, { ...req, ...over, body: Buffer.from(over.body ?? req.body) }, pinned);

  it('accepts a decision for exactly this request, with who it is for', () => {
    const r = check(decisionFor(key, req, { org: 'org_a', act: { type: 'AGENT', id: 'agt_1', name: 'orders' }, purpose: 'retrieve', requestId: 'req_1' }));
    expect(r).toMatchObject({ ok: true, decision: { act: { id: 'agt_1' }, purpose: 'retrieve', requestId: 'req_1' } });
  });

  it('refuses a missing, forged, expired or reused decision, or one for another request', () => {
    expect(check(undefined)).toMatchObject({ ok: false, reason: 'decision_missing' });
    expect(check('a.b')).toMatchObject({ ok: false, reason: 'decision_malformed' });
    const other = generateKeyPairSync('ed25519').privateKey;
    expect(check(decisionFor(other, req))).toMatchObject({ ok: false, reason: 'decision_bad_signature' });
    const past = Math.floor(Date.now() / 1000) - 600;
    expect(check(decisionFor(key, req, { iat: past, exp: past + 60 }))).toMatchObject({ ok: false, reason: 'decision_expired' });
    expect(check(decisionFor(key, req), { path: '/internal/v1/secrets/key' })).toMatchObject({ ok: false, reason: 'decision_other_request' });
    expect(check(decisionFor(key, req), { nonce: 'm'.repeat(24) })).toMatchObject({ ok: false, reason: 'decision_other_request' });
    expect(check(decisionFor(key, req), { body: '{"org_id":"org_a","secret_id":"sec_2"}' })).toMatchObject({ ok: false, reason: 'decision_other_body' });
    // A signed token of another kind (e.g. a decision token for applications) is not a webhook decision.
    expect(check(decisionFor(key, req, { typ: 'decision' }))).toMatchObject({ ok: false, reason: 'decision_wrong_type' });
  });

  it('parses pinned keys in the documented forms, and refuses anything else', () => {
    const pub = decisionPublicKey(seed);
    expect(() => parseDecisionKey(pub)).not.toThrow();
    expect(() => parseDecisionKey(pub.slice(8))).not.toThrow();
    expect(() => parseDecisionKey('ed25519:short')).toThrow();
  });
});

const url = process.env.WEBHOOK_TEST_DATABASE_URL;
const suite = url ? describe : describe.skip;

suite('the webhook with decisions required (PostgreSQL)', () => {
  const signingSecret = randomBytes(32).toString('base64url');
  const seed = randomBytes(32).toString('base64url');
  const key = controlPlaneKey(seed);
  let server: Server;
  let base = '';
  let m: {
    client: typeof import('../src/db/client');
    store: typeof import('../src/store/credential-store');
    sig: typeof import('../src/security/signature');
    controls: typeof import('../src/store/customer-controls');
  };

  /** A request as the control plane sends it: HMAC signature, and (unless told otherwise) a decision. */
  async function call(path: string, body: unknown, opts: { decision?: 'valid' | 'none' | 'other-body'; act?: object } = {}) {
    const raw = JSON.stringify(body);
    const ts = String(Date.now());
    const nonce = randomUUID();
    const headers: Record<string, string> = { 'content-type': 'application/json', 'x-tv-timestamp': ts, 'x-tv-nonce': nonce, 'x-tv-signature': m.sig.hmacHex(signingSecret, m.sig.canonicalString('POST', path, ts, nonce, raw)) };
    const mode = opts.decision ?? 'valid';
    if (mode !== 'none') headers['x-tv-decision'] = decisionFor(key, { method: 'POST', path, body: mode === 'other-body' ? raw + ' ' : raw, nonce }, { act: opts.act ?? { type: 'AGENT', id: 'agt_orders', name: 'orders-api' }, purpose: 'retrieve', requestId: 'req_test' });
    const res = await fetch(base + path, { method: 'POST', headers, body: raw });
    return { status: res.status, body: (await res.json()) as any, signed: !!res.headers.get('x-tv-response-signature') };
  }

  beforeAll(async () => {
    process.env.WEBHOOK_DATABASE_URL = url;
    process.env.VAULT_ENCRYPTION_KEY = randomBytes(32).toString('base64');
    process.env.WEBHOOK_SIGNING_SECRET = signingSecret;
    process.env.CONTROL_PLANE_DECISION_KEYS = decisionPublicKey(seed);
    process.env.SEED_MODE = 'reset';
    process.env.CMS_CATALOG_URL = '';
    m = {
      client: await import('../src/db/client'),
      store: await import('../src/store/credential-store'),
      sig: await import('../src/security/signature'),
      controls: await import('../src/store/customer-controls'),
    };
    await m.client.runMigrations();
    await m.store.initStore();
    await m.client.pool.query('DELETE FROM customer_deny_rules; DELETE FROM decision_log;');
    const express = (await import('express')).default;
    const { buildRouter } = await import('../src/routes');
    const app = express();
    app.use(buildRouter());
    server = app.listen(0);
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }, 60_000);

  afterAll(async () => {
    server?.close();
    await m?.client.closeDatabase();
  });

  let ref = '';
  const read = (opts: Parameters<typeof call>[2] = {}) => call('/internal/v1/secrets/read', { org_id: 'org_a', secret_id: 'sec_h2', value_ref: ref }, opts);
  const waitForRules = () => new Promise((r) => setTimeout(r, 5_100)); // rules are cached for 5 seconds

  it('serves requests that carry a decision; the shared secret alone is no longer enough', async () => {
    const stored = await call('/internal/v1/secrets/store', { org_id: 'org_a', secret_id: 'sec_h2', version: 1, type_key: 'api-key', payload: { apiKey: 'h2-api-key-0123456789abcdef' } });
    expect(stored.status).toBe(201);
    ref = stored.body.value_ref;
    expect(await read()).toMatchObject({ status: 200, body: { payload: { apiKey: 'h2-api-key-0123456789abcdef' } } });

    const noDecision = await read({ decision: 'none' });
    expect(noDecision).toMatchObject({ status: 401, body: { error: { code: 'DECISION_INVALID' } } });
    expect(noDecision.body.error.message).toContain('decision_missing');
    expect(JSON.stringify(noDecision.body)).not.toContain('h2-api-key');
    expect(await read({ decision: 'other-body' })).toMatchObject({ status: 401, body: { error: { code: 'DECISION_INVALID' } } });
  });

  it('the customer refuses an agent, a secret or everything, whatever the control plane decided', async () => {
    const rule = await m.controls.addRule('agent', 'agt_orders', 'investigating', 'test');
    await waitForRules();
    const denied = await read();
    expect(denied).toMatchObject({ status: 403, signed: true, body: { error: { code: 'DENIED_BY_CUSTOMER' } } });
    expect(denied.body.error.message).toContain('investigating');
    expect((await read({ act: { type: 'AGENT', id: 'agt_other' } })).status).toBe(200); // another agent is not affected
    await m.controls.removeRule(rule.id);

    await m.controls.addRule('secret', 'sec_h2', '', 'test');
    const freeze = await m.controls.addRule('all', '*', 'incident', 'test');
    expect((await read({ act: { type: 'AGENT', id: 'agt_other' } })).status).toBe(403);
    for (const r of await m.controls.listRules()) await m.controls.removeRule(r.id);
    expect(freeze.kind).toBe('all');
    expect((await read()).status).toBe(200);
  }, 30_000);

  it('keeps its own access log: who, why, which request, and the outcome; never a value', async () => {
    const log = await m.controls.recentLog(20);
    const reads = log.filter((e) => e.path === '/internal/v1/secrets/read');
    expect(reads.map((e) => e.outcome)).toEqual(expect.arrayContaining(['allowed', 'denied', 'refused']));
    expect(reads.find((e) => e.outcome === 'allowed')).toMatchObject({ actorType: 'AGENT', actorId: expect.any(String), purpose: 'retrieve', requestId: 'req_test', secretId: 'sec_h2', orgId: 'org_a' });
    expect(reads.filter((e) => e.outcome === 'refused').map((e) => e.reason).sort()).toEqual(['decision_missing', 'decision_other_body']);
    expect(JSON.stringify(log)).not.toContain('h2-api-key');
    // Writes that release nothing (storing a value) are not logged.
    expect(log.some((e) => e.path === '/internal/v1/secrets/store')).toBe(false);
  });

  it('reports on its health check that decisions are required', async () => {
    const ts = String(Date.now());
    const nonce = randomUUID();
    const path = '/internal/v1/health?challenge=abc';
    const res = await fetch(base + path, { headers: { 'x-tv-timestamp': ts, 'x-tv-nonce': nonce, 'x-tv-signature': m.sig.hmacHex(signingSecret, m.sig.canonicalString('GET', path, ts, nonce, '')), 'x-tv-decision': decisionFor(key, { method: 'GET', path, body: '', nonce }) } });
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ decisions: { enforced: true, keys: 1 }, deny_rules: 0 });
  });
});
