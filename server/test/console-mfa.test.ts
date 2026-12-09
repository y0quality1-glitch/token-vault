import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { useTestDatabase } from './helpers/database';
import { randomBytes } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';

/**
 * Hardening H1a through the real HTTP API: authenticator-app (TOTP) enrollment, sign-in with a second
 * factor, recovery codes, step-up before sensitive actions, organizations requiring MFA, the idle
 * timeout, database-backed sign-in throttling, sessions and password changes. Real PostgreSQL;
 * skipped without TEST_DATABASE_URL (the database is wiped and reseeded).
 */
const url = process.env.TEST_DATABASE_URL;
const suite = url ? describe : describe.skip;
const PASSWORD = 'TokenVault-Demo-2026';
const DEMO_ORG = 'org_demo0000000001';

suite('console MFA, sessions and sign-in throttling', () => {
  let server: Server;
  let base = '';
  let m: {
    client: typeof import('../src/databases/client');
    seed: typeof import('../src/store/seed');
    totp: typeof import('../src/lib/totp');
  };

  /** A browser: keeps the session cookie between calls. */
  function browser(ip = '10.9.0.1') {
    let cookie = '';
    const call = async (method: string, path: string, body?: unknown) => {
      const res = await fetch(base + '/api/v1' + path, { method, headers: { 'content-type': 'application/json', cookie, 'x-forwarded-for': ip }, body: body === undefined ? undefined : JSON.stringify(body) });
      const set = res.headers.getSetCookie?.() ?? [];
      if (set.length) cookie = set.map((c) => c.split(';')[0]).join('; ');
      const j = (await res.json()) as { details: any; code?: string; error?: string };
      return { status: res.status, code: j.code, error: j.error, details: j.details };
    };
    return {
      call,
      post: (path: string, body: unknown = {}) => call('POST', path, body),
      get: (path: string) => call('GET', path),
      login: async (email: string, password = PASSWORD) => {
        const r = await call('POST', '/auth/login', { email, password });
        return r;
      },
    };
  }

  /** The code an authenticator app shows for a secret, `offset` steps from now. */
  const code = (secret: string, offset = 0) => m.totp.hotp(m.totp.base32Decode(secret), m.totp.totpStep() + offset);
  const sql = (q: string, p: unknown[] = []) => m.client.db.query(q, p);

  beforeAll(async () => {
    await useTestDatabase(url!);
    process.env.WEBHOOK_SIGNING_SECRET ??= randomBytes(32).toString('base64url');
    process.env.AUDIT_SIGNING_KEY ??= randomBytes(32).toString('base64url');
    process.env.DB_POOL_MAX = '4';
    process.env.CMS_CATALOG_URL = '';
    m = {
      client: await import('../src/databases/client'),
      seed: await import('../src/store/seed'),
      totp: await import('../src/lib/totp'),
    };
    await m.client.runMigrations();
    await m.seed.resetDatabase();
    await sql('DELETE FROM login_throttle');
    const { App } = await import('../src/app');
    const app = new App().build();
    app.set('trust proxy', true); // the test sends x-forwarded-for to act from different addresses
    server = app.listen(0);
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }, 60_000);
  afterAll(async () => {
    server?.close();
    await m?.client.closeDatabase();
  });

  let secret = '';
  let recovery: string[] = [];

  it('enrolls an authenticator app: the first code turns it on and returns ten recovery codes once', async () => {
    const b = browser();
    expect((await b.login('owner@demo.test')).details.mfa).toMatchObject({ enrolled: false, pending: false });
    await b.post('/auth/selectOrganization', { organizationId: DEMO_ORG });
    const start = await b.post('/auth/mfa/totp/start');
    expect(start.status).toBe(200);
    secret = start.details.secret;
    expect(start.details.otpauthUrl).toMatch(/^otpauth:\/\/totp\/Token%20Vault%3Aowner%40demo\.test\?secret=/);
    expect((await b.post('/auth/mfa/totp/confirm', { code: '000000' })).code).toBe('MFA_CODE_INVALID');
    const ok = await b.post('/auth/mfa/totp/confirm', { code: code(secret) });
    expect(ok.status).toBe(200);
    recovery = ok.details.recoveryCodes;
    expect(recovery).toHaveLength(10);
    expect(ok.details.info.mfa).toMatchObject({ enrolled: true, pending: false, recoveryCodesLeft: 10 });
    // Nothing secret is stored in the clear, and /me never returns it.
    const [row] = await sql(`SELECT mfa_totp_secret, mfa_recovery_codes FROM users WHERE email = 'owner@demo.test'`);
    expect(row.mfa_totp_secret).toMatch(/^v1:/);
    expect(JSON.stringify(row.mfa_recovery_codes)).not.toContain(recovery[0]);
    expect(JSON.stringify((await b.get('/auth/me')).details)).not.toMatch(/mfaTotpSecret|passwordHash/);
  });

  it('signing in then needs the second factor: until then only the MFA routes answer', async () => {
    const b = browser();
    const r = await b.login('owner@demo.test');
    expect(r.details.mfa).toMatchObject({ enrolled: true, pending: true });
    expect(await b.post('/agent/getall')).toMatchObject({ status: 401, code: 'MFA_REQUIRED' });
    expect((await b.get('/auth/me')).status).toBe(200);
    expect((await b.post('/auth/mfa/verify', { code: '123456' })).code).toBe('MFA_CODE_INVALID');
    // The code used to enroll is not accepted again; the next one is.
    const v = await b.post('/auth/mfa/verify', { code: code(secret, 1) });
    expect(v.status).toBe(200);
    expect(v.details.mfa.pending).toBe(false);
    await b.post('/auth/selectOrganization', { organizationId: DEMO_ORG });
    expect((await b.post('/agent/getall')).status).toBe(200);
    expect((await b.post('/auth/mfa/verify', { code: code(secret, 1) })).code).toBe('MFA_CODE_INVALID'); // replayed
  });

  it('sensitive actions need a recent second factor (step-up); a recovery code works once', async () => {
    const b = browser();
    await b.login('owner@demo.test');
    await b.post('/auth/mfa/verify', { code: recovery[0] });
    await b.post('/auth/selectOrganization', { organizationId: DEMO_ORG });
    // Verified moments ago: the request reaches validation (empty body → 400).
    expect((await b.post('/secretAccess/save', {})).status).toBe(400);
    await sql(`UPDATE sessions SET mfa_verified_at = now() - interval '10 minutes'`);
    expect(await b.post('/secretAccess/save', {})).toMatchObject({ status: 403, code: 'MFA_STEP_UP_REQUIRED' });
    expect(await b.post('/secret/retrieve', { id: 'sec_x' })).toMatchObject({ status: 403, code: 'MFA_STEP_UP_REQUIRED' });
    expect((await b.post('/auth/mfa/verify', { code: recovery[0] })).code).toBe('MFA_CODE_INVALID'); // used already
    expect((await b.post('/auth/mfa/verify', { code: recovery[1] })).details.mfa.recoveryCodesLeft).toBe(8);
    expect((await b.post('/secretAccess/save', {})).status).toBe(400);
  });

  it('an organization can require MFA for administrators: they must enroll before anything else', async () => {
    const owner = browser();
    await owner.login('owner@demo.test');
    await owner.post('/auth/mfa/verify', { code: recovery[2] });
    await owner.post('/auth/selectOrganization', { organizationId: DEMO_ORG });
    expect((await owner.post('/organization/security', { mfaRequirement: 'admins', sessionIdleMinutes: 20 })).details).toMatchObject({ mfaRequirement: 'admins', sessionIdleMinutes: 20 });

    const sec = browser('10.9.0.2');
    await sec.login('security@demo.test');
    await sec.post('/auth/selectOrganization', { organizationId: DEMO_ORG });
    expect(await sec.post('/agent/getall')).toMatchObject({ status: 403, code: 'MFA_ENROLLMENT_REQUIRED' });
    expect((await sec.get('/auth/me')).details.mfa).toMatchObject({ enrolled: false, enrollmentRequired: true });
    expect((await sec.post('/auth/mfa/totp/start')).status).toBe(200); // enrollment stays open

    const dev = browser('10.9.0.3');
    await dev.login('developer@demo.test');
    await dev.post('/auth/selectOrganization', { organizationId: DEMO_ORG });
    expect((await dev.post('/agent/getall')).status).toBe(200); // not an administrative role

    // The owner can't remove a second factor the organization requires.
    expect((await owner.post('/auth/mfa/disable', { code: recovery[3] })).code).toBe('MFA_REQUIRED_BY_ORGANIZATION');
    await owner.post('/organization/security', { mfaRequirement: 'off' });
    expect((await sec.post('/agent/getall')).status).toBe(200);
  });

  it('a session unused for the idle timeout ends', async () => {
    const b = browser('10.9.0.4');
    await b.login('developer@demo.test');
    await b.post('/auth/selectOrganization', { organizationId: DEMO_ORG });
    expect((await b.post('/agent/getall')).status).toBe(200);
    await sql(`UPDATE sessions SET last_seen_at = now() - interval '2 hours'`);
    expect(await b.post('/agent/getall')).toMatchObject({ status: 401, code: 'SESSION_IDLE' });
  });

  it('failed sign-ins are throttled in the database, per email and per address', async () => {
    const b = browser('10.9.0.5');
    for (let i = 0; i < 5; i++) expect((await b.login('auditor@demo.test', 'wrong-password')).code).toBe('INVALID_CREDENTIALS');
    expect(await b.login('auditor@demo.test')).toMatchObject({ status: 429, code: 'TOO_MANY_ATTEMPTS' });
    const rows = await sql(`SELECT key, failures, locked_until FROM login_throttle WHERE key = 'email:auditor@demo.test'`);
    expect(rows[0]).toMatchObject({ failures: 5 });
    expect(rows[0].locked_until).not.toBeNull();
    await sql(`DELETE FROM login_throttle`);
    expect((await b.login('auditor@demo.test')).status).toBe(200);
  });

  it('lists and ends sessions; a password change needs a strong password and ends the other sessions', async () => {
    const a = browser('10.9.0.6');
    const c = browser('10.9.0.7');
    await a.login('vault.admin@demo.test');
    await c.login('vault.admin@demo.test');
    const list = (await a.post('/auth/sessions')).details.items as { id: string; current: boolean; sourceIp: string }[];
    expect(list.filter((s) => s.current)).toHaveLength(1);
    expect(list.length).toBeGreaterThanOrEqual(2);

    expect((await a.post('/auth/changePassword', { currentPassword: PASSWORD, newPassword: 'short' })).details.fields.newPassword).toMatch(/12 characters/);
    expect((await a.post('/auth/changePassword', { currentPassword: PASSWORD, newPassword: 'mypassword-is-long' })).details.fields.newPassword).toMatch(/common words/);
    expect((await a.post('/auth/changePassword', { currentPassword: 'nope', newPassword: 'Correct-Horse-Battery-77' })).details.fields.currentPassword).toBeDefined();
    const changed = await a.post('/auth/changePassword', { currentPassword: PASSWORD, newPassword: 'Correct-Horse-Battery-77' });
    expect(changed.details).toMatchObject({ ok: true });
    expect(changed.details.otherSessionsEnded).toBeGreaterThanOrEqual(1);
    expect((await c.get('/auth/me')).status).toBe(401);
    expect((await a.get('/auth/me')).status).toBe(200);
    expect((await browser('10.9.0.8').login('vault.admin@demo.test')).status).toBe(401);
    expect((await browser('10.9.0.8').login('vault.admin@demo.test', 'Correct-Horse-Battery-77')).status).toBe(200);
  });
});
