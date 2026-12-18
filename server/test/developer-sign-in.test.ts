import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { useTestDatabase } from './helpers/database';

/**
 * Hardening H6b: developer sign-in with the device authorization grant, through the HTTP agent API
 * (the console's side is called on the service, as the console would after its own checks). A
 * session acts as the agent on behalf of the person: the person is the acting user on every
 * request, checks run on every use, and some things stay with the agent's own key. No webhook
 * runs, so allowed requests end in WEBHOOK_UNAVAILABLE (still decided ALLOW).
 */
const url = process.env.TEST_DATABASE_URL;
const suite = url ? describe : describe.skip;

type Env = { details?: Record<string, any>; code?: string; error?: string };

suite('developer sign-in (H6b)', () => {
  let m: {
    client: typeof import('../src/databases/client');
    seed: typeof import('../src/store/seed');
    repos: typeof import('../src/store/repos');
    broker: typeof import('../src/services/brokerService/brokerService.service');
    svc: typeof import('../src/services/developerSignInService/developerSignInService.service');
    entities: typeof import('../src/entities');
  };
  let service: InstanceType<typeof import('../src/services/developerSignInService/developerSignInService.service').default>;
  let server: Server;
  let base = '';
  let DEMO = '';
  let AGENT = '';

  const post = async (path: string, body: unknown = {}, token?: string) => {
    const r = await fetch(`${base}/agent/v1${path}`, { method: 'POST', headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: JSON.stringify(body) });
    return { status: r.status, env: (await r.json()) as Env };
  };
  const ctx = (userId: string, role: string, fullName = 'Riley Morgan') => ({ org: { id: DEMO, name: 'Demo Organization' }, user: { id: userId, fullName, email: 'x@demo.test' }, role }) as never;
  const developer = () => ctx(m.seed.IDS.developer, 'DEVELOPER');
  const exec = (token: string, extra: Record<string, unknown> = {}) =>
    m.broker.executeAgentRequest({ authorization: `Bearer ${token}`, orgHint: undefined, sourceIp: '127.0.0.1', source: 'agent-api', body: { integration_id: m.seed.IDS.intDemo, operation: 'github.issues.create', resource: { repository: 'demo-org/demo-repo' }, input: { title: 'From my laptop' }, ...extra } });

  /** Starts a sign-in, has `who` approve it as `agentId`, and polls the tokens. */
  async function signIn(who = developer(), agentId = AGENT) {
    const start = await post('/auth/device/start', { client_name: 'token-vault CLI on test-laptop' });
    expect(start.status).toBe(200);
    const s = start.env.details!;
    await service.approve(who, { userCode: s.user_code, agentId });
    const t = await post('/auth/device/token', { device_code: s.device_code });
    expect(t.status, JSON.stringify(t.env)).toBe(200);
    return t.env.details as { access_token: string; refresh_token: string; session_id: string; session_expires_at: string; agent: { id: string }; user: { id: string } };
  }

  beforeAll(async () => {
    await useTestDatabase(url!);
    process.env.WEBHOOK_SIGNING_SECRET ??= randomBytes(32).toString('base64url');
    process.env.AUDIT_SIGNING_KEY ??= randomBytes(32).toString('base64url');
    process.env.DB_POOL_MAX = '4';
    m = {
      client: await import('../src/databases/client'),
      seed: await import('../src/store/seed'),
      repos: await import('../src/store/repos'),
      broker: await import('../src/services/brokerService/brokerService.service'),
      svc: await import('../src/services/developerSignInService/developerSignInService.service'),
      entities: await import('../src/entities'),
    };
    service = new m.svc.default();
    await m.client.runMigrations();
    await m.seed.resetDatabase();
    m.broker.resetBrokerState();
    DEMO = m.seed.IDS.demoOrg;
    AGENT = m.seed.IDS.agtAssistant; // owned by the developer
    await m.repos.agentRepo.updateAgent(AGENT, { developerSignIn: true });
    await m.repos.grantRepo.updateGrant(m.seed.IDS.grtIssue, { rateLimitPerMinute: 100, maxWritesPerHour: null, maxRequestsPerDay: null });
    const { App } = await import('../src/app');
    server = new App().build().listen(0);
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }, 60_000);

  afterAll(async () => {
    server?.close();
    await m?.client.closeDatabase();
  });

  it('a tool gets a code; polling waits, then slows down, until the person approves', async () => {
    const start = await post('/auth/device/start', { client_name: 'token-vault CLI' });
    const s = start.env.details!;
    expect(s.user_code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    expect(s.verification_uri).toMatch(/\/device$/);
    expect(s.verification_uri_complete).toContain(`code=${s.user_code}`);
    expect(s.device_code).toMatch(/^tvdc_/);
    expect((await post('/auth/device/token', { device_code: s.device_code })).env.code).toBe('authorization_pending');
    expect((await post('/auth/device/token', { device_code: s.device_code })).env.code).toBe('slow_down');
    expect((await post('/auth/device/token', { device_code: 'tvdc_000000000000_' + 'x'.repeat(32) })).env.code).toBe('invalid_grant');

    // The console shows what is asking, and only agents the person may use.
    const view = await service.lookup(developer(), { userCode: s.user_code.toLowerCase().replace('-', ' ') });
    expect(view).toMatchObject({ clientName: 'token-vault CLI', clientIp: '127.0.0.1', status: 'PENDING' });
    expect(view.agents.map((a) => a.id)).toEqual([AGENT]);
    // The auditor may not use the agent; nobody may use an agent that does not allow developer sign-in.
    await expect(service.approve(ctx(m.seed.IDS.auditor, 'AUDITOR'), { userCode: s.user_code, agentId: AGENT })).rejects.toMatchObject({ status: 403 });
    await expect(service.approve(developer(), { userCode: s.user_code, agentId: m.seed.IDS.agtRelease })).rejects.toMatchObject({ status: 403 });

    await service.deny(developer(), { userCode: s.user_code });
    expect((await post('/auth/device/token', { device_code: s.device_code })).env.code).toBe('access_denied');
  });

  it('an approved sign-in issues tokens once; the session acts as the agent for the person', async () => {
    const t = await signIn();
    expect(t.access_token).toMatch(/^tvus_/);
    expect(t.refresh_token).toMatch(/^tvur_/);
    expect(t.agent.id).toBe(AGENT);
    expect(t.user.id).toBe(m.seed.IDS.developer);
    expect(Date.parse(t.session_expires_at) - Date.now()).toBeGreaterThan(11 * 3_600_000);

    const who = await post('/auth/developer/session', {}, t.access_token);
    expect(who.env.details).toMatchObject({ agent: { id: AGENT }, user: { id: m.seed.IDS.developer, role: 'DEVELOPER' }, client_name: 'token-vault CLI on test-laptop' });
    expect((await post('/capability/getdata', {}, t.access_token)).status).toBe(200);

    const r = await exec(t.access_token);
    expect(r.body).toMatchObject({ decision: 'ALLOW', acting_for: { sub: m.seed.IDS.developer, issuer: 'token-vault-console' } });
    const record = (await m.repos.auditRepo.getAccessRequest(DEMO, r.body.request_id))!;
    expect(record.onBehalfOf).toMatchObject({ sub: m.seed.IDS.developer, name: 'Riley Morgan', groups: ['DEVELOPER'], issuerId: 'console' });
    expect(record.checks[0]!.detail).toContain('developer session');

    // It does not also send a user token; a grant that refuses acting for users refuses it.
    expect((await exec(t.access_token, { on_behalf_of: 'x.y.z' })).body).toMatchObject({ decision: 'DENY', decision_code: 'USER_TOKEN_INVALID' });
    await m.repos.grantRepo.updateGrant(m.seed.IDS.grtIssue, { onBehalfOf: 'NOT_ALLOWED' });
    expect((await exec(t.access_token)).body.decision).toBe('DENY');
    await m.repos.grantRepo.updateGrant(m.seed.IDS.grtIssue, { onBehalfOf: 'ALLOWED' });
  });

  it('secrets and delegation stay with the agent’s own key', async () => {
    const t = await signIn();
    const secrets = await post('/secret/getall', {}, t.access_token);
    expect(secrets.status).toBe(403);
    expect(secrets.env.code).toBe('DEVELOPER_SESSION_NOT_ALLOWED');
    const delegate = await post('/delegation/save', { grant_id: m.seed.IDS.grtIssue, label: 'sub' }, t.access_token);
    expect(delegate.status).toBe(403);
    expect(delegate.env.code).toBe('DEVELOPER_SESSION_NOT_ALLOWED');
  });

  it('refresh replaces the access token; sign-out ends the session', async () => {
    const t = await signIn();
    const r = await post('/auth/developer/refresh', { refresh_token: t.refresh_token });
    expect(r.status).toBe(200);
    const next = r.env.details!.access_token as string;
    expect(next).not.toBe(t.access_token);
    expect(r.env.details!.refresh_token).toBeUndefined();
    expect((await post('/capability/getdata', {}, t.access_token)).status).toBe(401);
    expect((await post('/capability/getdata', {}, next)).status).toBe(200);

    expect((await post('/auth/developer/logout', {}, next)).env.details).toMatchObject({ ended: true });
    expect((await post('/capability/getdata', {}, next)).status).toBe(401);
    expect((await post('/auth/developer/refresh', { refresh_token: t.refresh_token })).env.code).toBe('SESSION_ENDED');
  });

  it('a session ends when the person may no longer use the agent', async () => {
    const t = await signIn();
    await m.repos.agentRepo.updateAgent(AGENT, { developerSignIn: false });
    expect((await post('/capability/getdata', {}, t.access_token)).status).toBe(401);
    await m.repos.agentRepo.updateAgent(AGENT, { developerSignIn: true });
    // Ended for good, not just refused while the agent was closed.
    expect((await post('/capability/getdata', {}, t.access_token)).status).toBe(401);
    const s = await m.client.db.findOneBy(m.entities.DeveloperSessionEntity, { id: t.session_id });
    expect(s?.revocationReason).toMatch(/does not allow developer sign-in/);

    // Removed from the organization: the next use ends the session.
    const u = await signIn();
    await m.client.db.query(`UPDATE organization_members SET role = 'AUDITOR' WHERE user_id = $1 AND organization_id = $2`, [m.seed.IDS.developer, DEMO]);
    await m.repos.agentRepo.updateAgent(AGENT, { ownerUserId: m.seed.IDS.owner });
    expect((await post('/capability/getdata', {}, u.access_token)).status).toBe(401);
    await m.client.db.query(`UPDATE organization_members SET role = 'DEVELOPER' WHERE user_id = $1 AND organization_id = $2`, [m.seed.IDS.developer, DEMO]);
    await m.repos.agentRepo.updateAgent(AGENT, { ownerUserId: m.seed.IDS.developer });
  });

  it('the console lists and ends sessions; an Owner sees everyone’s', async () => {
    const t = await signIn();
    const mine = await service.list(developer(), { agentId: AGENT });
    expect(mine.items.map((s) => s.id)).toContain(t.session_id);
    const owner = ctx(m.seed.IDS.owner, 'OWNER', 'Avery Chen');
    expect((await service.list(owner, {})).items.map((s) => s.id)).toContain(t.session_id);
    expect((await service.list(ctx(m.seed.IDS.auditor, 'AUDITOR'), {})).items).toEqual([]);
    await expect(service.revoke(ctx(m.seed.IDS.auditor, 'AUDITOR'), { id: t.session_id })).rejects.toMatchObject({ status: 403 });
    expect(await service.revoke(owner, { id: t.session_id })).toEqual({ revoked: true });
    expect((await post('/capability/getdata', {}, t.access_token)).status).toBe(401);
    const ended: { metadata: Record<string, unknown> }[] = await m.client.db.query(`SELECT metadata FROM audit_events WHERE event_type = 'developer.session_ended' AND metadata->>'sessionId' = $1`, [t.session_id]);
    expect(ended).toHaveLength(1);
  });

  it('a code expires, and an approved code issues tokens only once', async () => {
    const start = await post('/auth/device/start', {});
    const s = start.env.details!;
    await m.client.db.query(`UPDATE device_sign_ins SET expires_at = now() - interval '1 second' WHERE user_code = $1`, [s.user_code.replace('-', '')]);
    expect((await post('/auth/device/token', { device_code: s.device_code })).env.code).toBe('expired_token');
    await expect(service.lookup(developer(), { userCode: s.user_code })).rejects.toMatchObject({ status: 404 });

    const again = (await post('/auth/device/start', {})).env.details!;
    await service.approve(developer(), { userCode: again.user_code, agentId: AGENT });
    expect((await post('/auth/device/token', { device_code: again.device_code })).status).toBe(200);
    expect((await post('/auth/device/token', { device_code: again.device_code })).env.code).toBe('expired_token');
  });
});
