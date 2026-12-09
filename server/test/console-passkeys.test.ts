import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { useTestDatabase } from './helpers/database';
import { randomBytes } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { SoftAuthenticator } from './helpers/soft-authenticator';

/**
 * Hardening H1b through the real HTTP API: passkeys (WebAuthn) as a second factor. A software
 * authenticator produces the same responses a browser would; the server verifies them with
 * @simplewebauthn/server. Real PostgreSQL; skipped without TEST_DATABASE_URL.
 */
const url = process.env.TEST_DATABASE_URL;
const suite = url ? describe : describe.skip;
const PASSWORD = 'TokenVault-Demo-2026';
const DEMO_ORG = 'org_demo0000000001';

suite('console passkeys', () => {
  let server: Server;
  let base = '';
  let m: { client: typeof import('../src/databases/client'); seed: typeof import('../src/store/seed'); totp: typeof import('../src/lib/totp') };
  const sql = (q: string, p: unknown[] = []) => m.client.db.query(q, p);

  function browser(ip = '10.8.0.1') {
    let cookie = '';
    const call = async (method: string, path: string, body?: unknown) => {
      const res = await fetch(base + '/api/v1' + path, { method, headers: { 'content-type': 'application/json', cookie, 'x-forwarded-for': ip }, body: body === undefined ? undefined : JSON.stringify(body) });
      const set = res.headers.getSetCookie?.() ?? [];
      if (set.length) cookie = set.map((c) => c.split(';')[0]).join('; ');
      const j = (await res.json()) as { details: any; code?: string; error?: string };
      return { status: res.status, code: j.code, error: j.error, details: j.details };
    };
    return { post: (path: string, body: unknown = {}) => call('POST', path, body), get: (path: string) => call('GET', path), login: (email: string) => call('POST', '/auth/login', { email, password: PASSWORD }) };
  }
  type Browser = ReturnType<typeof browser>;

  /** Signs in with the passkey (or steps up), as the console does. */
  async function usePasskey(b: Browser, key: SoftAuthenticator, over: Parameters<SoftAuthenticator['authenticate']>[1] = {}) {
    const options = (await b.post('/auth/mfa/passkey/options')).details;
    return b.post('/auth/mfa/verify', { passkey: key.authenticate(options, over) });
  }

  beforeAll(async () => {
    await useTestDatabase(url!);
    process.env.WEBHOOK_SIGNING_SECRET ??= randomBytes(32).toString('base64url');
    process.env.AUDIT_SIGNING_KEY ??= randomBytes(32).toString('base64url');
    process.env.DB_POOL_MAX = '4';
    process.env.CMS_CATALOG_URL = '';
    m = { client: await import('../src/databases/client'), seed: await import('../src/store/seed'), totp: await import('../src/lib/totp') };
    await m.client.runMigrations();
    await m.seed.resetDatabase();
    await sql('DELETE FROM login_throttle');
    const { App } = await import('../src/app');
    const app = new App().build();
    app.set('trust proxy', true);
    server = app.listen(0);
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }, 60_000);
  afterAll(async () => {
    server?.close();
    await m?.client.closeDatabase();
  });

  const laptop = new SoftAuthenticator();
  const phone = new SoftAuthenticator();
  let recovery: string[] = [];

  it('registers a passkey as the first second factor: recovery codes come with it; only its public key is stored', async () => {
    const b = browser();
    await b.login('vault.admin@demo.test');
    const options = (await b.post('/auth/mfa/passkey/registerOptions')).details;
    expect(options).toMatchObject({ rp: { id: 'localhost', name: 'Token Vault' }, user: { name: 'vault.admin@demo.test' }, attestation: 'none' });
    // A response for a different origin (a phishing site) is refused.
    expect((await b.post('/auth/mfa/passkey/register', { response: laptop.register(options, { origin: 'https://evil.example' }), name: 'Laptop' })).code).toBe('PASSKEY_INVALID');
    const options2 = (await b.post('/auth/mfa/passkey/registerOptions')).details;
    const r = await b.post('/auth/mfa/passkey/register', { response: laptop.register(options2), name: 'Work laptop' });
    expect(r.status).toBe(200);
    recovery = r.details.recoveryCodes;
    expect(recovery).toHaveLength(10);
    expect(r.details.passkey).toMatchObject({ id: laptop.id, name: 'Work laptop' });
    expect(r.details.info.mfa).toMatchObject({ enrolled: true, methods: { totp: false, passkeys: 1 } });
    const [row] = await sql(`SELECT public_key, counter FROM user_passkeys WHERE id = $1`, [laptop.id]);
    expect(row.public_key.length).toBeGreaterThan(40);
    // A challenge works once.
    expect((await b.post('/auth/mfa/passkey/register', { response: phone.register(options2), name: 'x' })).code).toBe('PASSKEY_CHALLENGE_EXPIRED');
  });

  it('signs in with the passkey; a replayed, cloned or foreign response is refused', async () => {
    const b = browser();
    expect((await b.login('vault.admin@demo.test')).details.mfa.pending).toBe(true);
    // Another device's response (not this user's passkey) is refused.
    expect((await usePasskey(b, phone)).code).toBe('MFA_CODE_INVALID');
    const ok = await usePasskey(b, laptop);
    expect(ok.status).toBe(200);
    expect(ok.details.mfa.pending).toBe(false);
    await b.post('/auth/selectOrganization', { organizationId: DEMO_ORG });
    expect((await b.post('/agent/getall')).status).toBe(200);
    const [row] = await sql(`SELECT counter, last_used_at FROM user_passkeys WHERE id = $1`, [laptop.id]);
    expect(Number(row.counter)).toBe(laptop.counter);
    expect(row.last_used_at).not.toBeNull();

    // A counter going backwards means a copied key: refused.
    const c = browser('10.8.0.2');
    await c.login('vault.admin@demo.test');
    expect((await usePasskey(c, laptop, { counter: 1 })).code).toBe('MFA_CODE_INVALID');
    // The right signature over another challenge (replay) is refused too.
    const stale = laptop.authenticate({ challenge: Buffer.from('old challenge').toString('base64url') });
    await c.post('/auth/mfa/passkey/options');
    expect((await c.post('/auth/mfa/verify', { passkey: stale })).code).toBe('MFA_CODE_INVALID');
  });

  it('steps up with a passkey before a sensitive action', async () => {
    const b = browser('10.8.0.3');
    await b.login('vault.admin@demo.test');
    await usePasskey(b, laptop);
    await b.post('/auth/selectOrganization', { organizationId: DEMO_ORG });
    await sql(`UPDATE sessions SET mfa_verified_at = now() - interval '10 minutes'`);
    expect((await b.post('/secretAccess/save', {})).code).toBe('MFA_STEP_UP_REQUIRED');
    expect((await usePasskey(b, laptop)).status).toBe(200);
    expect((await b.post('/secretAccess/save', {})).status).toBe(400); // past step-up, at validation
  });

  it('adds a second passkey and an authenticator app; the last second factor cannot be removed on its own', async () => {
    const b = browser('10.8.0.4');
    await b.login('vault.admin@demo.test');
    await usePasskey(b, laptop);
    const options = (await b.post('/auth/mfa/passkey/registerOptions')).details;
    expect(options.excludeCredentials.map((c: { id: string }) => c.id)).toEqual([laptop.id]);
    const added = await b.post('/auth/mfa/passkey/register', { response: phone.register(options), name: 'Phone' });
    expect(added.details.recoveryCodes).toEqual([]); // the existing codes stay valid
    expect((await b.post('/auth/mfa/passkeys')).details.items.map((p: { name: string }) => p.name)).toEqual(['Work laptop', 'Phone']);
    expect((await b.post('/auth/mfa/passkey/rename', { id: phone.id, name: 'Pixel' })).details.items[1].name).toBe('Pixel');

    await b.post('/auth/mfa/passkey/remove', { id: phone.id });
    expect((await b.post('/auth/mfa/passkey/remove', { id: laptop.id })).code).toBe('MFA_LAST_FACTOR');
    const start = (await b.post('/auth/mfa/totp/start')).details;
    const totp = m.totp.hotp(m.totp.base32Decode(start.secret), m.totp.totpStep());
    const confirmed = await b.post('/auth/mfa/totp/confirm', { code: totp });
    expect(confirmed.details.recoveryCodes).toEqual([]);
    expect(confirmed.details.info.mfa.methods).toEqual({ totp: true, passkeys: 1 });
    expect((await b.post('/auth/mfa/passkey/remove', { id: laptop.id })).status).toBe(200);
    expect((await b.post('/auth/mfa/totp/remove')).code).toBe('MFA_LAST_FACTOR');
    // A recovery code made with the passkey still works with the app.
    const c = browser('10.8.0.5');
    await c.login('vault.admin@demo.test');
    expect((await c.post('/auth/mfa/verify', { code: recovery[0] })).status).toBe(200);
  });
});
