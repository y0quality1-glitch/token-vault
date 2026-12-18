import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { useTestDatabase } from './helpers/database';

/**
 * Admin SDK: management keys (tvmk_) call the admin API as a member with the key's role, only on the
 * routes a key may call; production-sensitive actions wait for a person, and the audit names the key.
 * Everything goes through HTTP, people with console sessions (cookies) and the platform with its key.
 */
const url = process.env.TEST_DATABASE_URL;
const suite = url ? describe : describe.skip;

type Env = { details?: any; code?: string; error?: string };
type Res = { status: number; env: Env };

suite('management keys (admin SDK)', () => {
  let m: {
    client: typeof import('../src/databases/client');
    seed: typeof import('../src/store/seed');
    repos: typeof import('../src/store/repos');
    entities: typeof import('../src/entities');
    alerting: typeof import('../src/services/alertService/alerting');
    alerts: typeof import('../src/services/alertService/alertService.service');
  };
  let server: Server;
  let base = '';
  let DEMO = '';

  const call = async (method: string, path: string, auth: { cookie?: string; key?: string }, body?: unknown, headers: Record<string, string> = {}): Promise<Res> => {
    const r = await fetch(`${base}/api/v1${path}`, {
      method,
      headers: { 'content-type': 'application/json', ...(auth.cookie ? { cookie: auth.cookie } : {}), ...(auth.key ? { authorization: `Bearer ${auth.key}` } : {}), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: r.status, env: (await r.json()) as Env };
  };
  const signIn = async (email: string) => {
    const r = await fetch(`${base}/api/v1/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password: m.seed.DEMO_PASSWORD }) });
    let cookie = r.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');
    const s = await fetch(`${base}/api/v1/auth/selectOrganization`, { method: 'POST', headers: { 'content-type': 'application/json', cookie }, body: JSON.stringify({ organizationId: DEMO }) });
    const set = s.headers.getSetCookie();
    if (set.length) cookie = set.map((c) => c.split(';')[0]).join('; ');
    return { cookie };
  };
  let owner: { cookie: string };
  let security: { cookie: string };
  const createKey = async (body: Record<string, unknown>, who = owner) => {
    const r = await call('POST', '/managementKey/create', who, body);
    expect(r.status, JSON.stringify(r.env)).toBe(201);
    return r.env.details as { key: { id: string; keyId: string; maskedKey: string; role: string; createdBy: { id: string } }; managementKey: string };
  };

  beforeAll(async () => {
    await useTestDatabase(url!);
    process.env.WEBHOOK_SIGNING_SECRET ??= randomBytes(32).toString('base64url');
    process.env.AUDIT_SIGNING_KEY ??= randomBytes(32).toString('base64url');
    process.env.DB_POOL_MAX = '4';
    m = {
      client: await import('../src/databases/client'),
      seed: await import('../src/store/seed'),
      repos: await import('../src/store/repos'),
      entities: await import('../src/entities'),
      alerting: await import('../src/services/alertService/alerting'),
      alerts: await import('../src/services/alertService/alertService.service'),
    };
    await m.client.runMigrations();
    await m.seed.resetDatabase();
    DEMO = m.seed.IDS.demoOrg;
    const { App } = await import('../src/app');
    server = new App().build().listen(0);
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    owner = await signIn('owner@demo.test');
    security = await signIn('security@demo.test');
  }, 60_000);

  afterAll(async () => {
    server?.close();
    await m?.client.closeDatabase();
  });

  it('an Owner creates a key, shown once; only a hash is stored and others cannot manage keys', async () => {
    const { key, managementKey } = await createKey({ name: 'Platform sync', description: 'Our automation platform', role: 'VAULT_ADMIN' });
    expect(managementKey).toMatch(/^tvmk_[0-9a-f]{12}_[A-Za-z0-9_-]+$/);
    expect(key.maskedKey).toBe(`tvmk_${key.keyId}_••••••••••••`);
    expect(key.createdBy.id).toBe(m.seed.IDS.owner);
    const row = await m.client.db.findOneByOrFail(m.entities.ManagementKeyEntity, { id: key.id });
    expect(row.keyHash).toMatch(/^scrypt\$/);
    expect(JSON.stringify(row)).not.toContain(managementKey);
    const list = await call('POST', '/managementKey/getall', owner, {});
    expect(JSON.stringify(list.env)).not.toContain(managementKey);
    expect(list.env.details.items.some((k: { id: string }) => k.id === key.id)).toBe(true);
    // Owner only; names unique among active keys; roles limited; permissions within the role.
    expect((await call('POST', '/managementKey/create', security, { name: 'x', role: 'AUDITOR' })).status).toBe(403);
    expect((await call('POST', '/managementKey/create', owner, { name: 'platform SYNC', role: 'AUDITOR' })).status).toBe(409);
    expect((await call('POST', '/managementKey/create', owner, { name: 'owner key', role: 'OWNER' })).status).toBe(400);
    const outside = await call('POST', '/managementKey/create', owner, { name: 'narrow', role: 'AUDITOR', permissions: ['policy:manage'] });
    expect(outside.status).toBe(400);
    expect(outside.env.error).toContain('policy:manage');
  });

  it('a key works on the routes in scope as its role, and is refused on people’s routes', async () => {
    const { managementKey: key } = await createKey({ name: 'Auditor feed', role: 'AUDITOR' });
    const auth = { key };
    for (const path of ['/integration/getall', '/agent/getall', '/policy/getall', '/auditEvent/getall', '/grant/getall']) {
      const r = await call('POST', path, auth, {});
      expect(r.status, `${path}: ${JSON.stringify(r.env)}`).toBe(200);
    }
    expect((await call('GET', `/agent/getbyid/${m.seed.IDS.agtAssistant}`, auth)).status).toBe(200);
    for (const path of ['/member/getall', '/managementKey/getall', '/organization/security', '/sso/getSettings', '/approval/approve', '/grant/approve', '/adminApproval/approve']) {
      const r = await call('POST', path, auth, {});
      expect(r.status, path).toBe(403);
      expect(r.env.code).toBe('MANAGEMENT_KEY_NOT_ALLOWED');
    }
    expect((await call('GET', '/auth/me', auth)).env.code).toBe('MANAGEMENT_KEY_NOT_ALLOWED');
    // The role still applies: an auditor cannot change policies.
    const denied = await call('POST', '/policy/save', auth, { name: 'nope', effect: 'DENY' });
    expect(denied.status).toBe(403);
    expect(denied.env.error).toContain('management key');
    // Nonsense and unknown keys.
    expect((await call('POST', '/agent/getall', { key: 'tvmk_000000000000_notarealkeyatallnotarealkey' }, {})).status).toBe(401);
    expect((await call('POST', '/agent/getall', { key: `${key.slice(0, -2)}xx` }, {})).status).toBe(401);
  });

  it('a permission list narrows the role', async () => {
    const { managementKey: key } = await createKey({ name: 'Read-only vault', role: 'VAULT_ADMIN', permissions: ['audit:read'] });
    expect((await call('POST', '/auditEvent/getall', { key }, {})).status).toBe(200);
    const r = await call('POST', '/grant/revoke', { key }, { id: m.seed.IDS.grtRelease, reason: 'test' });
    expect(r.status).toBe(403);
    expect(r.env.error).toContain('limited to audit:read');
  });

  it('weakening a policy waits for a person; the key replays it once approved, and the audit names the key', async () => {
    const { key: info, managementKey: key } = await createKey({ name: 'Policy bot', role: 'SECURITY_ADMIN' });
    const policies = (await call('POST', '/policy/getall', { key }, {})).env.details;
    const deny = (policies.items ?? policies).find((p: { effect: string; enabled: boolean }) => p.effect === 'DENY' && p.enabled);
    const body = { ...deny, enabled: false };
    const held = await call('POST', '/policy/save', { key }, body);
    expect(held.status, JSON.stringify(held.env)).toBe(202);
    expect(held.env.details.decision_code).toBe('DUAL_CONTROL_REQUIRED');
    expect(held.env.details.reason).toContain('management key');
    const approvalId = held.env.details.approval_id as string;
    // Sending it again answers with the same held request; it has not run.
    expect((await call('POST', '/policy/save', { key }, body)).env.details.approval_id).toBe(approvalId);
    const pending = await call('GET', `/adminApproval/getbyid/${approvalId}`, { key });
    expect(pending.env.details).toMatchObject({ status: 'PENDING', requestedBy: { id: info.id, name: 'Policy bot (management key)' } });
    expect((await call('POST', '/policy/save', { key }, body, { 'x-tv-approval-id': approvalId })).env.code).toBe('APPROVAL_PENDING');
    // The key cannot decide; a person can (the organization has no dual control for people here, so its creator may).
    expect((await call('POST', '/adminApproval/approve', { key }, { id: approvalId })).status).toBe(403);
    expect((await call('POST', '/adminApproval/approve', owner, { id: approvalId })).status).toBe(200);
    const ran = await call('POST', '/policy/save', { key }, body, { 'x-tv-approval-id': approvalId });
    expect(ran.status, JSON.stringify(ran.env)).toBe(200);
    expect(ran.env.details.enabled).toBe(false);
    // Single use: the approval is spent.
    expect((await call('GET', `/adminApproval/getbyid/${approvalId}`, { key })).env.details.status).toBe('USED');
    const events = await m.client.db.find(m.entities.AuditEventEntity, { where: { organizationId: DEMO, actorId: info.id }, order: { createdAt: 'ASC' } });
    expect(events.map((e) => e.eventType)).toEqual(expect.arrayContaining(['admin_approval.requested', 'admin_approval.used', 'policy.disabled']));
    expect(events.every((e) => e.actorType === 'MANAGEMENT_KEY' && e.actorName === 'Policy bot (management key)')).toBe(true);
    // Put it back (as a person).
    expect((await call('POST', '/policy/save', security, { ...deny, enabled: true })).status).toBe(200);
  });

  it('with dual control on for the kind, the key’s creator cannot approve its request alone', async () => {
    const { managementKey: key } = await createKey({ name: 'Policy bot 2', role: 'SECURITY_ADMIN' });
    await m.repos.orgRepo.updateOrganization(DEMO, { dualControl: ['weaken_policy'] });
    try {
      const policies = (await call('POST', '/policy/getall', { key }, {})).env.details;
      const deny = (policies.items ?? policies).find((p: { effect: string; enabled: boolean }) => p.effect === 'DENY' && p.enabled);
      const held = await call('POST', '/policy/save', { key }, { ...deny, enabled: false });
      expect(held.status).toBe(202);
      const id = held.env.details.approval_id;
      const mine = await call('POST', '/adminApproval/approve', owner, { id });
      expect(mine.status).toBe(403);
      expect(mine.env.error).toContain('You created the management key');
      expect((await call('POST', '/adminApproval/approve', security, { id })).status).toBe(200);
      // Only its own held requests are visible to the key.
      const all = await call('POST', '/adminApproval/getall', { key }, {});
      expect(all.env.details.canApprove).toBe(false);
      expect(all.env.details.items.every((a: { id: string }) => a.id === id)).toBe(true);
      await call('POST', '/adminApproval/cancel', { key }, { id });
    } finally {
      await m.repos.orgRepo.updateOrganization(DEMO, { dualControl: [] });
    }
  });

  it('an agent a key registers is owned by the person who created the key', async () => {
    const { managementKey: key } = await createKey({ name: 'Agent provisioner', role: 'DEVELOPER' });
    const r = await call('POST', '/agent/save', { key }, { name: 'Provisioned by key', description: 'test', agentType: 'SERVICE', environment: 'development', ownerTeam: 'Platform', allowedCidrs: [] });
    expect(r.status, JSON.stringify(r.env)).toBe(201);
    expect(r.env.details.credential.apiKey).toMatch(/^tvak_/);
    const agent = await m.repos.agentRepo.getAgent(DEMO, r.env.details.agent.id);
    expect(agent?.ownerUserId).toBe(m.seed.IDS.owner);
    // A developer key manages what its creator owns: the owner's new agent, not someone else's.
    expect((await call('POST', '/agent/disable', { key }, { id: agent!.id })).status).toBe(200);
    expect((await call('POST', '/agent/disable', { key }, { id: m.seed.IDS.agtTriage })).status).toBe(403);
  });

  it('rotation keeps the old key for the grace period; revoking stops the key at once', async () => {
    const { key: info, managementKey: first } = await createKey({ name: 'Rotating', role: 'AUDITOR' });
    expect((await call('POST', '/policy/getall', { key: first }, {})).status).toBe(200);
    const rotated = await call('POST', '/managementKey/rotate', owner, { id: info.id, graceMinutes: 60 });
    expect(rotated.status).toBe(200);
    const second = rotated.env.details.managementKey as string;
    expect(second).not.toBe(first);
    expect(rotated.env.details.key.previousKeyExpiresAt).toBeTruthy();
    expect((await call('POST', '/policy/getall', { key: first }, {})).status).toBe(200);
    expect((await call('POST', '/policy/getall', { key: second }, {})).status).toBe(200);
    expect((await call('POST', '/managementKey/revokePrevious', owner, { id: info.id })).status).toBe(200);
    const old = await call('POST', '/policy/getall', { key: first }, {});
    expect(old.status).toBe(401);
    expect(old.env.code).toBe('MANAGEMENT_KEY_INVALID');
    expect((await call('POST', '/managementKey/revoke', owner, { id: info.id })).status).toBe(200);
    const revoked = await call('POST', '/policy/getall', { key: second }, {});
    expect(revoked.status).toBe(401);
    expect(revoked.env.code).toBe('MANAGEMENT_KEY_REVOKED');
  });

  it('key rules (H6a) apply: an old key raises an alert, and is refused when enforced', async () => {
    const { key: info, managementKey: key } = await createKey({ name: 'Old key', role: 'AUDITOR' });
    const service = new m.alerts.default();
    const ctx = { org: { id: DEMO, name: 'Demo Organization' }, user: { id: m.seed.IDS.owner, fullName: 'Avery Chen' }, role: 'OWNER' } as never;
    await m.client.db.update(m.entities.ManagementKeyEntity, { id: info.id }, { issuedAt: new Date(Date.now() - 200 * 86_400_000).toISOString() });
    await service.saveSettings(ctx, { rules: { key_age: { enabled: true, threshold: 90, enforce: false } } });
    await m.alerting.evaluateOrganization(DEMO);
    const alert = await m.client.db.findOneBy(m.entities.AlertEntity, { organizationId: DEMO, rule: 'key_age', subjectId: info.id });
    expect(alert).toMatchObject({ subjectType: 'management_key', subjectName: 'Old key (management key)' });
    expect((await call('POST', '/policy/getall', { key }, {})).status).toBe(200);
    await service.saveSettings(ctx, { rules: { key_age: { enabled: true, threshold: 90, enforce: true } } });
    const refused = await call('POST', '/policy/getall', { key }, {});
    expect(refused.status).toBe(401);
    expect(refused.env.code).toBe('MANAGEMENT_KEY_REFUSED');
    await service.saveSettings(ctx, { rules: { key_age: { enabled: false, threshold: 90, enforce: false } } });
  });
});
