import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { randomBytes } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { MockOidcProvider, MockOidcUser } from '../../scripts/mock-oidc-provider.mjs';
import { useTestDatabase } from './helpers/database';

/**
 * Hardening H1c: console single sign-on with OpenID Connect, through the real HTTP API and a stand-in
 * provider (scripts/mock-oidc-provider.mjs): settings, the code flow with state, nonce and PKCE,
 * linking and provisioning accounts, roles from groups, the safeguards for sessions from single
 * sign-on, SSO-only organizations, and the provider's MFA. Real PostgreSQL; skipped without
 * TEST_DATABASE_URL (the database is wiped and reseeded).
 */
const url = process.env.TEST_DATABASE_URL;
const suite = url ? describe : describe.skip;
const PASSWORD = 'TokenVault-Demo-2026';
const DEMO = 'org_demo0000000001';
const SANDBOX = 'org_sandbox0000001';

// The provider runs on 127.0.0.1 over http.
process.env.SSO_ALLOW_PRIVATE = 'true';

suite('console single sign-on (H1c)', () => {
  let server: Server;
  let base = '';
  let idp: MockOidcProvider;
  let m: {
    client: typeof import('../src/databases/client');
    seed: typeof import('../src/store/seed');
    svc: typeof import('../src/services/ssoService/ssoService.service');
    sso: typeof import('../src/services/authService/sso');
    oidc: typeof import('../src/lib/oidc');
  };
  const sql = (q: string, p: unknown[] = []) => m.client.db.query(q, p);

  /** A browser: a cookie jar, JSON calls, and the redirects of single sign-on. */
  function browser() {
    const jar = new Map<string, string>();
    const keep = (res: Response) => {
      for (const c of res.headers.getSetCookie?.() ?? []) {
        const [pair] = c.split(';');
        const [k, ...v] = pair!.split('=');
        const value = v.join('=');
        if (!value || /expires=Thu, 01 Jan 1970/i.test(c)) jar.delete(k!);
        else jar.set(k!, value);
      }
    };
    const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
    const call = async (method: string, path: string, body?: unknown) => {
      const res = await fetch(base + '/api/v1' + path, { method, headers: { 'content-type': 'application/json', cookie: cookie() }, body: body === undefined ? undefined : JSON.stringify(body) });
      keep(res);
      const j = (await res.json()) as { details: any; code?: string; error?: string };
      return { status: res.status, code: j.code, error: j.error, details: j.details };
    };
    const b = {
      jar,
      call,
      post: (path: string, body: unknown = {}) => call('POST', path, body),
      get: (path: string) => call('GET', path),
      login: (email: string) => call('POST', '/auth/login', { email, password: PASSWORD }),
      /** Starts single sign-on; the provider answers for `user` without a form. Returns where the console sends the browser at the end. */
      async sso(email: string, user: MockOidcUser | null, opts: { organization?: string; path?: string; dropCookie?: boolean } = {}) {
        const start = opts.path === '/auth/sso/stepUp' ? await b.post(opts.path) : await b.post('/auth/sso/start', { email, organization: opts.organization });
        if (start.status !== 200) return { start, location: null as string | null, callback: '' };
        idp.state.next = user;
        const toIdp = await fetch(start.details.redirectUrl, { redirect: 'manual' });
        const back = new URL(toIdp.headers.get('location')!);
        expect(back.pathname).toBe('/api/v1/auth/sso/callback'); // the console's redirect URI
        if (opts.dropCookie) jar.delete('tv_sso');
        const callback = `${base}${back.pathname}${back.search}`;
        const res = await fetch(callback, { redirect: 'manual', headers: { cookie: cookie() } });
        keep(res);
        return { start, location: res.headers.get('location'), callback };
      },
    };
    return b;
  }

  const settings = (over: Record<string, unknown> = {}) => ({
    enabled: true,
    issuer: idp.issuer,
    clientId: idp.clientId,
    clientSecret: idp.clientSecret,
    extraScopes: 'groups',
    emailDomains: ['demo.test', 'example.test'],
    groupsClaim: 'groups',
    roleMappings: [
      { group: 'tv-owners', role: 'OWNER' },
      { group: 'tv-admins', role: 'VAULT_ADMIN' },
      { group: 'tv-auditors', role: 'AUDITOR' },
      { group: 'tv-devs', role: 'DEVELOPER' },
    ],
    defaultRole: null,
    jitProvisioning: true,
    ssoOnly: false,
    trustIdpMfa: false,
    requireVerifiedEmail: true,
    ...over,
  });
  let owner: ReturnType<typeof browser>;
  const failures = async () => (await sql(`SELECT metadata FROM audit_events WHERE event_type = 'auth.sso_failed' ORDER BY created_at DESC LIMIT 1`))[0]?.metadata;

  beforeAll(async () => {
    await useTestDatabase(url!);
    process.env.WEBHOOK_SIGNING_SECRET ??= randomBytes(32).toString('base64url');
    process.env.AUDIT_SIGNING_KEY ??= randomBytes(32).toString('base64url');
    process.env.DB_POOL_MAX = '4';
    process.env.CMS_CATALOG_URL = '';
    m = {
      client: await import('../src/databases/client'),
      seed: await import('../src/store/seed'),
      svc: await import('../src/services/ssoService/ssoService.service'),
      sso: await import('../src/services/authService/sso'),
      oidc: await import('../src/lib/oidc'),
    };
    await m.client.runMigrations();
    await m.seed.resetDatabase();
    await sql('DELETE FROM login_throttle');
    idp = await (await import('../../scripts/mock-oidc-provider.mjs')).startMockOidc();
    const { App } = await import('../src/app');
    server = new App().build().listen(0);
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    owner = browser();
    await owner.login('owner@demo.test');
    await owner.post('/auth/selectOrganization', { organizationId: DEMO });
  }, 60_000);
  afterAll(async () => {
    server?.close();
    await idp?.close();
    await m?.client.closeDatabase();
  });

  it('settings: checked field by field; the provider must answer; the client secret is sealed and never returned', async () => {
    const bad = await owner.post('/sso/saveSettings', settings({ issuer: 'ftp://idp', clientId: '', emailDomains: ['not a domain'], roleMappings: [{ group: 'x', role: 'KING' }], defaultRole: 'OWNER' }));
    expect(bad.status).toBe(400);
    expect(Object.keys(bad.details.fields).sort()).toEqual(['clientId', 'defaultRole', 'emailDomains', 'issuer', 'roleMappings.0.role']);
    // An issuer that does not answer discovery is refused when single sign-on is on.
    const down = await owner.post('/sso/saveSettings', settings({ issuer: 'http://127.0.0.1:1' }));
    expect(down.details.fields.issuer).toMatch(/could not be reached/);
    const check = await owner.post('/sso/checkIssuer', { issuer: idp.issuer + '/' });
    expect(check.details).toMatchObject({ ok: true, issuer: idp.issuer, tokenEndpoint: `${idp.issuer}/token` });

    // Only an Owner may require single sign-on (they keep a password as the way back).
    const sec = browser();
    await sec.login('security@demo.test');
    expect((await sec.post('/sso/saveSettings', settings())).status).toBe(403); // org:manage

    const saved = await owner.post('/sso/saveSettings', settings());
    expect(saved.status).toBe(200);
    expect(saved.details).toMatchObject({ enabled: true, issuer: idp.issuer, clientSecretSet: true, redirectUri: 'http://localhost:5173/api/v1/auth/sso/callback', updatedBy: { name: 'Avery Chen' } });
    expect(JSON.stringify(saved.details)).not.toContain(idp.clientSecret);
    const [row] = await sql(`SELECT client_secret FROM sso_connections WHERE organization_id = $1`, [DEMO]);
    expect(row.client_secret).toMatch(/^v1:/);
    // Saving again without the secret keeps it.
    const { clientSecret: _s, ...noSecret } = settings();
    expect((await owner.post('/sso/saveSettings', noSecret)).status).toBe(200);
    expect((await sql(`SELECT client_secret FROM sso_connections WHERE organization_id = $1`, [DEMO]))[0].client_secret).toBe(row.client_secret);
    expect((await owner.post('/sso/getSettings')).details.clientSecretSet).toBe(true);
    const [event] = await sql(`SELECT severity, metadata FROM audit_events WHERE event_type = 'sso.settings_updated' ORDER BY created_at ASC LIMIT 1`);
    expect(event.metadata).toMatchObject({ enabled: true, issuer: idp.issuer, relaxed: expect.stringContaining('turn single sign-on on') });
    expect(event.severity).toBe('warning');
  });

  it('starting: the email domain picks the organization; an unknown domain is told to use a password', async () => {
    const b = browser();
    expect((await b.post('/auth/sso/start', { email: 'someone@elsewhere.test' })).code).toBe('SSO_NOT_CONFIGURED');
    expect((await b.post('/auth/sso/start', { email: 'nope' })).status).toBe(400);
    const start = await b.post('/auth/sso/start', { email: 'Developer@Demo.Test' });
    const to = new URL(start.details.redirectUrl);
    expect(to.origin + to.pathname).toBe(`${idp.issuer}/authorize`);
    expect(Object.fromEntries(to.searchParams)).toMatchObject({ response_type: 'code', client_id: idp.clientId, scope: 'openid email profile groups', code_challenge_method: 'S256', login_hint: 'developer@demo.test', redirect_uri: 'http://localhost:5173/api/v1/auth/sso/callback' });
    // The browser that started it carries a cookie for the callback (lax: the provider's redirect is cross-site).
    expect(b.jar.get('tv_sso')).toBeTruthy();
  });

  it('an existing member signs in: linked by email, the role follows the groups, the session stays in that organization', async () => {
    const b = browser();
    const r = await b.sso('owner@demo.test', { sub: 'okta|olivia', email: 'owner@demo.test', name: 'Olivia Owner', groups: ['tv-owners', 'Everyone'] });
    expect(r.location).toBe('/login');
    const me = await b.get('/auth/me');
    expect(me.details).toMatchObject({ currentOrganization: { id: DEMO }, role: 'OWNER', sso: { organizationId: DEMO, manageCredentials: false, idpMfa: false } });
    // Member of two organizations, but this session sees and enters only the one whose provider vouched.
    expect(me.details.memberships.map((x: { organizationId: string }) => x.organizationId)).toEqual([DEMO]);
    expect((await b.post('/auth/selectOrganization', { organizationId: SANDBOX })).code).toBe('SSO_SESSION_PINNED');
    expect((await b.post('/agent/getall')).status).toBe(200);
    // The account's password and second factors are not this provider's to change.
    expect((await b.post('/auth/changePassword', { currentPassword: PASSWORD, newPassword: 'Another-Long-Passphrase-77' })).code).toBe('SSO_SESSION_CREDENTIALS');
    expect((await b.post('/auth/mfa/totp/start')).code).toBe('SSO_SESSION_CREDENTIALS');
    expect((await b.post('/auth/mfa/passkey/registerOptions')).code).toBe('SSO_SESSION_CREDENTIALS');
    // Nor are the account's other sessions (the owner's password session is not listed or ended).
    const sessions = (await b.post('/auth/sessions')).details.items;
    expect(sessions).toHaveLength(1);
    expect((await b.post('/auth/sessions/revokeOthers')).details.ended).toBe(0);
    expect((await owner.get('/auth/me')).status).toBe(200);

    const [identity] = await sql(`SELECT subject, email, issuer FROM sso_identities WHERE user_id = $1`, [m.seed.IDS.owner]);
    expect(identity).toMatchObject({ subject: 'okta|olivia', email: 'owner@demo.test', issuer: idp.issuer });
    const [login] = await sql(`SELECT metadata FROM audit_events WHERE event_type = 'auth.login' AND organization_id = $1 ORDER BY created_at DESC LIMIT 1`, [DEMO]);
    expect(login.metadata).toMatchObject({ method: 'sso', subject: 'okta|olivia', role: 'OWNER', secondFactor: 'none' });
  });

  it('the callback is single use, expires, and only completes in the browser that started it', async () => {
    const b = browser();
    const r = await b.sso('developer@demo.test', { sub: 'okta|dev', email: 'developer@demo.test', groups: ['tv-devs'] }, { dropCookie: true });
    expect(r.location).toBe('/login?sso_error=expired');
    // Replaying a callback: the pending sign-in is gone.
    const c = browser();
    const ok = await c.sso('developer@demo.test', { sub: 'okta|dev', email: 'developer@demo.test', groups: ['tv-devs'] });
    expect(ok.location).toBe('/login');
    const replay = await fetch(ok.callback, { redirect: 'manual', headers: { cookie: `tv_sso=${randomBytes(8).toString('hex')}` } });
    expect(replay.headers.get('location')).toBe('/login?sso_error=expired');
    // A stale pending sign-in.
    const d = browser();
    const start = await d.post('/auth/sso/start', { email: 'developer@demo.test' });
    await sql(`UPDATE sso_logins SET expires_at = now() - interval '1 minute'`);
    idp.state.next = { sub: 'okta|dev', email: 'developer@demo.test', groups: ['tv-devs'] };
    const back = new URL((await fetch(start.details.redirectUrl, { redirect: 'manual' })).headers.get('location')!);
    const res = await fetch(`${base}${back.pathname}${back.search}`, { redirect: 'manual', headers: { cookie: `tv_sso=${d.jar.get('tv_sso')}` } });
    expect(res.headers.get('location')).toBe('/login?sso_error=expired');
  });

  it('a linked account refuses another subject with the same email', async () => {
    const r = await browser().sso('owner@demo.test', { sub: 'okta|impostor', email: 'owner@demo.test', groups: ['tv-owners'] });
    expect(r.location).toBe('/login?sso_error=identity');
    expect(await failures()).toMatchObject({ code: 'identity', subject: 'okta|impostor' });
  });

  it('a new person is added on first sign-in with the role of their groups; that account manages its own second factor', async () => {
    const b = browser();
    const r = await b.sso('newbie@example.test', { sub: 'okta|newbie', email: 'newbie@example.test', name: 'Nia Newbie', groups: ['tv-auditors'] });
    expect(r.location).toBe('/login');
    const me = await b.get('/auth/me');
    expect(me.details).toMatchObject({ user: { email: 'newbie@example.test', fullName: 'Nia Newbie' }, role: 'AUDITOR', sso: { manageCredentials: true } });
    expect(JSON.stringify(me.details)).not.toMatch(/ssoConnectionId|passwordHash/);
    expect((await b.post('/auth/mfa/totp/start')).status).toBe(200);
    // The account has no password anyone knows.
    expect((await browser().login('newbie@example.test')).code).toBe('INVALID_CREDENTIALS');
    const [added] = await sql(`SELECT actor_type, actor_name, metadata FROM audit_events WHERE event_type = 'member.added' ORDER BY created_at DESC LIMIT 1`);
    expect(added).toMatchObject({ actor_type: 'SYSTEM', actor_name: 'Single sign-on' });
    expect(added.metadata).toMatchObject({ role: 'AUDITOR', via: 'sso', accountCreated: true });

    // Next sign-in in another group: the role follows.
    const again = browser();
    await again.sso('newbie@example.test', { sub: 'okta|newbie', email: 'newbie@example.test', groups: ['tv-admins', 'tv-auditors'] });
    expect((await again.get('/auth/me')).details.role).toBe('VAULT_ADMIN');
    // No mapped group and no default role: refused, and the membership stays for an administrator to decide.
    expect((await browser().sso('newbie@example.test', { sub: 'okta|newbie', email: 'newbie@example.test', groups: ['Everyone'] })).location).toBe('/login?sso_error=no_role');
  });

  it('refuses unverified or foreign email addresses and ID tokens that are not for this sign-in', async () => {
    expect((await browser().sso('dev2@demo.test', { sub: 'okta|dev2', email: 'dev2@demo.test', email_verified: false, groups: ['tv-devs'] })).location).toBe('/login?sso_error=email');
    expect((await browser().sso('dev2@demo.test', { sub: 'okta|dev2', email: 'dev2@evil.test', groups: ['tv-devs'] })).location).toBe('/login?sso_error=email');
    for (const overrides of [{ nonce: 'another' }, { aud: 'another-client' }, { iss: 'https://evil.test' }, { exp: Math.floor(Date.now() / 1000) - 3600 }]) {
      idp.state.overrides = overrides;
      expect((await browser().sso('dev2@demo.test', { sub: 'okta|dev2', email: 'dev2@demo.test', groups: ['tv-devs'] })).location).toBe('/login?sso_error=token');
    }
    // The provider rotated its key: an unknown key id refetches the keys (at most once a minute).
    idp.rotateKey();
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      vi.setSystemTime(Date.now() + 2 * 60_000);
      const r = await browser().sso('dev2@demo.test', { sub: 'okta|dev2', email: 'dev2@demo.test', groups: ['tv-devs'] });
      expect(r.location).toBe('/login');
    } finally {
      vi.useRealTimers();
    }
    // Without provisioning, a person who is not a member is refused.
    await owner.post('/sso/saveSettings', settings({ jitProvisioning: false }));
    expect((await browser().sso('dev3@demo.test', { sub: 'okta|dev3', email: 'dev3@demo.test', groups: ['tv-devs'] })).location).toBe('/login?sso_error=not_member');
  });

  it('SSO-only: password sign-in ends for members; an Owner keeps it as a flagged break-glass path', async () => {
    const earlier = browser();
    await earlier.login('security@demo.test');
    expect((await earlier.post('/agent/getall')).status).toBe(200);
    await owner.post('/sso/saveSettings', settings({ ssoOnly: true }));
    const dev = await browser().login('developer@demo.test');
    expect(dev).toMatchObject({ status: 403, code: 'SSO_REQUIRED' });
    // A password session that was already in the organization loses it at its next request.
    expect((await earlier.post('/agent/getall')).code).toBe('ORGANIZATION_REQUIRED');
    expect((await earlier.post('/auth/selectOrganization', { organizationId: DEMO })).code).toBe('SSO_REQUIRED');

    const o = browser();
    const r = await o.login('owner@demo.test');
    expect(r.status).toBe(200);
    expect(r.details.memberships.find((x: { organizationId: string }) => x.organizationId === DEMO).ssoOnly).toBe(true);
    expect((await o.post('/auth/selectOrganization', { organizationId: DEMO })).status).toBe(200);
    const [bypass] = await sql(`SELECT severity FROM audit_events WHERE event_type = 'auth.sso_bypassed' ORDER BY created_at DESC LIMIT 1`);
    expect(bypass.severity).toBe('warning');
    // Single sign-on still works.
    expect((await browser().sso('developer@demo.test', { sub: 'okta|dev', email: 'developer@demo.test', groups: ['tv-devs'] })).location).toBe('/login');
    await owner.post('/sso/saveSettings', settings({ ssoOnly: false }));
    expect((await browser().login('developer@demo.test')).status).toBe(200);
  });

  it('the provider’s MFA: refused when the organization requires a second factor and it is not trusted; trusted, it counts and step-up signs in again', async () => {
    await sql(`UPDATE organizations SET mfa_requirement = 'all' WHERE id = $1`, [DEMO]);
    try {
      expect((await browser().sso('developer@demo.test', { sub: 'okta|dev', email: 'developer@demo.test', groups: ['tv-devs'], amr: ['pwd', 'mfa'] })).location).toBe('/login?sso_error=mfa');
      // (The owner's password session has no second factor, so it can't act here now.)
      await sql(`UPDATE sso_connections SET trust_idp_mfa = true`);
      expect((await browser().sso('developer@demo.test', { sub: 'okta|dev', email: 'developer@demo.test', groups: ['tv-devs'], amr: ['pwd'] })).location).toBe('/login?sso_error=mfa');

      const b = browser();
      expect((await b.sso('owner@demo.test', { sub: 'okta|olivia', email: 'owner@demo.test', groups: ['tv-owners'], amr: ['pwd', 'mfa'] })).location).toBe('/login');
      const me = await b.get('/auth/me');
      expect(me.details.sso).toMatchObject({ idpMfa: true });
      expect(me.details.mfa).toMatchObject({ enrollmentRequired: false, pending: false });
      expect(me.details.mfa.verifiedAt).toBeTruthy();
      // A sensitive action within five minutes of the provider's MFA: allowed. Later: sign in there again.
      expect((await b.post('/sso/saveSettings', settings({ trustIdpMfa: true }))).status).toBe(200);
      await sql(`UPDATE sessions SET mfa_verified_at = now() - interval '10 minutes' WHERE sso_connection_id IS NOT NULL`);
      const held = await b.post('/sso/saveSettings', settings({ trustIdpMfa: true }));
      expect(held).toMatchObject({ status: 403, code: 'MFA_STEP_UP_REQUIRED' });
      expect(held.error).toMatch(/identity provider/);
      // Step-up for another account does not count; for the same one it does.
      expect((await b.sso('', { sub: 'okta|dev', email: 'developer@demo.test', groups: ['tv-devs'], amr: ['mfa'] }, { path: '/auth/sso/stepUp' })).location).toBe('/sso/done?sso_error=step_up');
      const up = await b.sso('', { sub: 'okta|olivia', email: 'owner@demo.test', groups: ['tv-owners'], amr: ['pwd', 'mfa'] }, { path: '/auth/sso/stepUp' });
      expect(idp.state.lastAuthorize).toMatchObject({ prompt: 'login', max_age: '0', login_hint: 'owner@demo.test' });
      expect(up.location).toBe('/sso/done');
      expect((await b.post('/sso/saveSettings', settings({ trustIdpMfa: true }))).status).toBe(200);
    } finally {
      await sql(`UPDATE organizations SET mfa_requirement = 'off' WHERE id = $1`, [DEMO]);
    }
  });

  it('turning single sign-on off ends its sessions; a password session elsewhere is untouched', async () => {
    const b = browser();
    await b.sso('owner@demo.test', { sub: 'okta|olivia', email: 'owner@demo.test', groups: ['tv-owners'] });
    expect((await b.get('/auth/me')).status).toBe(200);
    const saved = await owner.post('/sso/saveSettings', settings({ enabled: false }));
    expect(saved.status).toBe(200);
    expect((await b.get('/auth/me')).status).toBe(401);
    expect((await owner.get('/auth/me')).status).toBe(200);
    expect((await browser().post('/auth/sso/start', { email: 'owner@demo.test' })).code).toBe('SSO_NOT_CONFIGURED');
    const removed = await owner.post('/sso/remove');
    expect(removed.details).toMatchObject({ enabled: false, issuer: '' });
    expect(await sql(`SELECT count(*)::int AS n FROM sso_identities`)).toEqual([{ n: 0 }]);
  });

  it('dual control: opening single sign-on up needs a second person; narrowing it does not', () => {
    const before = m.svc.settingsView(null, { ssoOnly: false });
    expect(m.svc.ssoSettingsRelaxed(before, m.svc.parseSsoSettings(settings(), false))).toMatch(/turn single sign-on on/);
    const on = { ...m.svc.settingsView(null, { ssoOnly: true }), ...settings({ ssoOnly: true }), clientSecretSet: true } as never;
    expect(m.svc.ssoSettingsRelaxed(on, m.svc.parseSsoSettings(settings({ ssoOnly: true, clientSecret: undefined, roleMappings: [], jitProvisioning: false }), true))).toBeNull();
    expect(m.svc.ssoSettingsRelaxed(on, m.svc.parseSsoSettings(settings({ ssoOnly: false, clientSecret: undefined }), true))).toMatch(/allow password sign-in again/);
    expect(m.svc.ssoSettingsRelaxed(on, m.svc.parseSsoSettings(settings({ ssoOnly: true, clientSecret: undefined, defaultRole: 'DEVELOPER', trustIdpMfa: true }), true))).toMatch(/give everyone else Agent Developer; trust the provider/);
    const plain = { ...m.svc.settingsView(null, { ssoOnly: false }), ...settings(), clientSecretSet: true } as never;
    expect(m.svc.ssoSettingsRelaxed(plain, m.svc.parseSsoSettings(settings({ enabled: false }), true))).toBeNull();
    expect(m.sso.roleFromGroups({ roleMappings: [{ group: 'a', role: 'AUDITOR' }, { group: 'b', role: 'VAULT_ADMIN' }], defaultRole: null }, ['a', 'b'])).toBe('VAULT_ADMIN');
    expect(m.sso.roleFromGroups({ roleMappings: [], defaultRole: 'AUDITOR' }, ['x'])).toBe('AUDITOR');
  });
});
