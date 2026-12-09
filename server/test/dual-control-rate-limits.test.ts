import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { useTestDatabase } from './helpers/database';
import { randomBytes } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';

/**
 * Hardening H3 through the real HTTP API: dual control (a held admin action runs only after another
 * member approves that exact request, once) and rate limits shared by two control-plane instances on
 * one database. Real PostgreSQL; skipped without TEST_DATABASE_URL.
 */
const url = process.env.TEST_DATABASE_URL;
const suite = url ? describe : describe.skip;
const PASSWORD = 'TokenVault-Demo-2026';
const DEMO_ORG = 'org_demo0000000001';

suite('dual control and shared rate limits', () => {
  const servers: Server[] = [];
  const bases: string[] = [];
  let m: { client: typeof import('../src/databases/client'); seed: typeof import('../src/store/seed') };

  function browser(ip: string, instance = 0) {
    let cookie = '';
    const call = async (method: string, path: string, body?: unknown, headers: Record<string, string> = {}) => {
      const res = await fetch(bases[instance] + '/api/v1' + path, { method, headers: { 'content-type': 'application/json', cookie, 'x-forwarded-for': ip, ...headers }, body: body === undefined ? undefined : JSON.stringify(body) });
      const set = res.headers.getSetCookie?.() ?? [];
      if (set.length) cookie = set.map((c) => c.split(';')[0]).join('; ');
      const j = (await res.json()) as { details: any; code?: string; error?: string };
      return { status: res.status, code: j.code, error: j.error, details: j.details, retryAfter: res.headers.get('retry-after') };
    };
    return {
      post: (path: string, body: unknown = {}, headers?: Record<string, string>) => call('POST', path, body, headers),
      signIn: async (email: string) => {
        await call('POST', '/auth/login', { email, password: PASSWORD });
        await call('POST', '/auth/selectOrganization', { organizationId: DEMO_ORG });
      },
    };
  }

  beforeAll(async () => {
    await useTestDatabase(url!);
    process.env.WEBHOOK_SIGNING_SECRET ??= randomBytes(32).toString('base64url');
    process.env.AUDIT_SIGNING_KEY ??= randomBytes(32).toString('base64url');
    process.env.DB_POOL_MAX = '6';
    process.env.CMS_CATALOG_URL = '';
    process.env.ADMIN_RATE_LIMIT_PER_MINUTE = '60';
    process.env.AGENT_AUTH_FAILURES_PER_MINUTE = '6';
    m = { client: await import('../src/databases/client'), seed: await import('../src/store/seed') };
    await m.client.runMigrations();
    await m.seed.resetDatabase();
    await m.client.db.query('DELETE FROM login_throttle; DELETE FROM rate_limits');
    const { App } = await import('../src/app');
    // Two control-plane instances sharing the database, as behind a load balancer.
    for (let i = 0; i < 2; i++) {
      const app = new App().build();
      app.set('trust proxy', true);
      const s = app.listen(0);
      servers.push(s);
      bases.push(`http://127.0.0.1:${(s.address() as AddressInfo).port}`);
    }
  }, 60_000);
  afterAll(async () => {
    for (const s of servers) s.close();
    await m?.client.closeDatabase();
  });

  it('a held admin action runs only after another member approves that exact request, and only once', async () => {
    const owner = browser('10.7.0.1');
    const sec = browser('10.7.0.2', 1); // on the other instance
    await owner.signIn('owner@demo.test');
    await sec.signIn('security@demo.test');
    expect((await owner.post('/organization/security', { dualControl: ['admin_roles', 'security_settings'] })).details.dualControl).toEqual(['admin_roles', 'security_settings']);

    // Giving someone an administrative role is held.
    const held = await owner.post('/member/save', { id: 'mem_0004', role: 'VAULT_ADMIN' });
    expect(held).toMatchObject({ status: 202, details: { decision_code: 'DUAL_CONTROL_REQUIRED', status: 'PENDING', kind: 'admin_roles' } });
    const id = held.details.approval_id;
    // Asking again returns the same request; a non-administrative role is not held.
    expect((await owner.post('/member/save', { id: 'mem_0004', role: 'VAULT_ADMIN' })).details.approval_id).toBe(id);
    expect((await owner.post('/member/save', { id: 'mem_0005', role: 'DEVELOPER' })).status).toBe(200);

    expect((await owner.post('/member/save', { id: 'mem_0004', role: 'VAULT_ADMIN' }, { 'x-tv-approval-id': id })).code).toBe('APPROVAL_PENDING');
    expect((await owner.post('/adminApproval/approve', { id })).status).toBe(403); // not the requester
    expect((await browser('10.7.0.3').post('/adminApproval/approve', { id })).status).toBe(401);
    const approved = await sec.post('/adminApproval/approve', { id, note: 'agreed in the change meeting' });
    expect(approved.details).toMatchObject({ status: 'APPROVED', decidedBy: { name: 'Sam Okafor' } });

    // Another request can't use this approval.
    expect((await owner.post('/member/save', { id: 'mem_0004', role: 'OWNER' }, { 'x-tv-approval-id': id })).code).toBe('APPROVAL_INVALID');
    const ran = await owner.post('/member/save', { id: 'mem_0004', role: 'VAULT_ADMIN' }, { 'x-tv-approval-id': id });
    expect(ran.status).toBe(200);
    expect(ran.details.role).toBe('VAULT_ADMIN');
    expect((await owner.post('/member/save', { id: 'mem_0004', role: 'VAULT_ADMIN' }, { 'x-tv-approval-id': id })).code).toBe('APPROVAL_INVALID'); // used once

    const list = (await sec.post('/adminApproval/getall')).details;
    expect(list.canApprove).toBe(true);
    expect(list.items.find((a: { id: string }) => a.id === id)).toMatchObject({ status: 'USED', summary: expect.stringContaining('VAULT_ADMIN') });
    const events = await m.client.db.query(`SELECT event_type FROM audit_events WHERE target_id = $1 ORDER BY created_at`, [id]);
    expect(events.map((e: { event_type: string }) => e.event_type)).toEqual(['admin_approval.requested', 'admin_approval.approved', 'admin_approval.used']);
  });

  it('turning dual control off is itself held; a rejection ends the request', async () => {
    const owner = browser('10.7.0.4');
    const sec = browser('10.7.0.5', 1);
    await owner.signIn('owner@demo.test');
    await sec.signIn('security@demo.test');
    const held = await owner.post('/organization/security', { dualControl: [] });
    expect(held.details.kind).toBe('security_settings');
    expect(held.details.summary).toMatch(/dual control off for admin_roles, security_settings/);
    expect((await sec.post('/adminApproval/reject', { id: held.details.approval_id, note: 'not now' })).details.status).toBe('REJECTED');
    expect((await owner.post('/organization/security', { dualControl: [] }, { 'x-tv-approval-id': held.details.approval_id })).error).toMatch(/rejected: not now/);
    const again = await owner.post('/organization/security', { dualControl: [] });
    await sec.post('/adminApproval/approve', { id: again.details.approval_id });
    expect((await owner.post('/organization/security', { dualControl: [] }, { 'x-tv-approval-id': again.details.approval_id })).details.dualControl).toEqual([]);
  });

  /** Waits until the current minute has at least 15 seconds left, so a test stays in one rate window. */
  const freshWindow = async () => {
    const left = 60_000 - (Date.now() % 60_000);
    if (left < 15_000) await new Promise((r) => setTimeout(r, left + 200));
  };

  it('failed agent authentications are counted across both instances; the address is then refused', async () => {
    await freshWindow();
    const call = (i: number) => fetch(bases[i % 2] + '/agent/v1/secret/getall', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer tvak_000000000000_wrongwrongwrongwrongwrong000', 'x-forwarded-for': '10.7.1.1' }, body: '{}' });
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) statuses.push((await call(i)).status);
    expect(statuses).toEqual([401, 401, 401, 401, 401, 401]);
    await new Promise((r) => setTimeout(r, 200)); // failures are counted when each response finishes
    const refused = await call(7);
    expect(refused.status).toBe(429);
    expect(Number(refused.headers.get('retry-after'))).toBeGreaterThan(0);
    // Another address is not affected.
    expect((await fetch(bases[0] + '/agent/v1/secret/getall', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer tvak_000000000000_wrongwrongwrongwrongwrong000', 'x-forwarded-for': '10.7.1.2' }, body: '{}' })).status).toBe(401);
   }, 40_000);

  it('admin API requests per address are limited across both instances', async () => {
    await freshWindow();
    const b0 = browser('10.7.2.1', 0);
    const b1 = browser('10.7.2.1', 1);
    let last = { status: 0, code: undefined as string | undefined, retryAfter: null as string | null };
    for (let i = 0; i < 61; i++) {
      last = await (i % 2 ? b1 : b0).post('/auth/me');
      if (last.status === 429) break;
    }
    expect(last).toMatchObject({ status: 429, code: 'RATE_LIMITED' });
    expect(Number(last.retryAfter)).toBeGreaterThan(0);
    expect((await browser('10.7.2.2').post('/auth/forgotPassword', { email: 'x@example.com' })).status).toBe(200);
   }, 40_000);
});
