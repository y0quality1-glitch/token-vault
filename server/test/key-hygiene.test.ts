import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { useTestDatabase } from './helpers/database';

/**
 * Hardening H6a: agent API key hygiene. Each use of a key records when and from where; old and unused
 * keys raise alerts; with enforcement on they are refused until rotated, and a key nearing an enforced
 * maximum age says so (Token-Vault-Key-Expires). Skipped unless TEST_DATABASE_URL is set (reseeded).
 */
const url = process.env.TEST_DATABASE_URL;
const suite = url ? describe : describe.skip;
const DAY = 86_400_000;

suite('agent API key hygiene (H6a)', () => {
  let m: {
    client: typeof import('../src/databases/client');
    seed: typeof import('../src/store/seed');
    crypto: typeof import('../src/lib/crypto');
    broker: typeof import('../src/services/brokerService/brokerService.service');
    alerting: typeof import('../src/services/alertService/alerting');
    svc: typeof import('../src/services/alertService/alertService.service');
    views: typeof import('../src/store/views');
    repos: typeof import('../src/store/repos');
    hygiene: typeof import('../src/services/agentService/keyHygiene');
    entities: typeof import('../src/entities');
    shared: typeof import('@token-vault/shared');
  };
  let service: InstanceType<typeof import('../src/services/alertService/alertService.service').default>;
  let DEMO = '';
  let AGENT = '';
  let server: Server;
  let base = '';
  const ctx = () => ({ org: { id: DEMO, name: 'Demo Organization' }, user: { id: m.seed.IDS.securityAdmin, fullName: 'Sam Security' } }) as never;
  const save = (rules: Record<string, unknown>) => service.saveSettings(ctx(), { rules });
  const iso = (ms: number) => new Date(ms).toISOString();

  /** Gives the agent a new key, issued `issuedDaysAgo` days ago and last used `usedDaysAgo` days ago (null: never). */
  async function freshKey(issuedDaysAgo = 0, usedDaysAgo: number | null = null): Promise<string> {
    const cred = m.crypto.generateAgentCredential();
    await m.repos.agentRepo.updateAgent(AGENT, {
      credentialKeyId: cred.keyId,
      credentialHash: cred.hash,
      credentialIssuedAt: iso(Date.now() - issuedDaysAgo * DAY),
      credentialLastUsedAt: usedDaysAgo === null ? null : iso(Date.now() - usedDaysAgo * DAY),
      credentialLastUsedIp: null,
      previousCredentialKeyId: null,
      previousCredentialHash: null,
      previousCredentialExpiresAt: null,
      previousCredentialLastUsedAt: null,
      status: 'ACTIVE',
    });
    return cred.apiKey;
  }
  const capabilities = (key: string) => fetch(`${base}/agent/v1/capability/getdata`, { method: 'POST', headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' }, body: '{}' });
  const execute = (key: string) =>
    m.broker.executeAgentRequest({ authorization: `Bearer ${key}`, orgHint: undefined, sourceIp: '127.0.0.1', source: 'agent-api', body: { integration_id: m.seed.IDS.intDemo, operation: 'github.issues.list', resource: { repository: 'demo-org/demo-repo' }, input: {} } } as never);
  const agentRow = async () => (await m.repos.agentRepo.getAgent(DEMO, AGENT))!;
  const keyAlerts = async (rule: string) => (await service.list(DEMO, { agentId: AGENT, rule })).items;

  beforeAll(async () => {
    await useTestDatabase(url!);
    process.env.WEBHOOK_SIGNING_SECRET ??= randomBytes(32).toString('base64url');
    process.env.AUDIT_SIGNING_KEY ??= randomBytes(32).toString('base64url');
    process.env.DB_POOL_MAX = '4';
    process.env.ALERT_INTERVAL_MS = '0';
    const Svc = (await import('../src/services/alertService/alertService.service')).default;
    m = {
      client: await import('../src/databases/client'),
      seed: await import('../src/store/seed'),
      crypto: await import('../src/lib/crypto'),
      broker: await import('../src/services/brokerService/brokerService.service'),
      alerting: await import('../src/services/alertService/alerting'),
      svc: await import('../src/services/alertService/alertService.service'),
      views: await import('../src/store/views'),
      repos: await import('../src/store/repos'),
      hygiene: await import('../src/services/agentService/keyHygiene'),
      entities: await import('../src/entities'),
      shared: await import('@token-vault/shared'),
    };
    service = new Svc();
    await m.client.runMigrations();
    await m.seed.resetDatabase();
    DEMO = m.seed.IDS.demoOrg;
    AGENT = m.seed.IDS.agtAssistant;
    await m.alerting.evaluateOrganization(DEMO);
    await m.client.db.query(`DELETE FROM alerts`);
    const { App } = await import('../src/app');
    server = new App().build().listen(0);
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }, 60_000);

  afterAll(async () => {
    server?.close();
    await m?.client.closeDatabase();
  });

  it('records when and from where the current key was used, at most once a minute per address', async () => {
    const key = await freshKey();
    expect((await agentRow()).credentialLastUsedAt).toBeNull();
    expect((await capabilities(key)).status).toBe(200);
    const first = await agentRow();
    expect(first.credentialLastUsedAt).not.toBeNull();
    expect(first.credentialLastUsedIp).toBe('127.0.0.1');

    // Within the minute, from the same address: not written again.
    await m.client.db.query(`UPDATE agents SET credential_last_used_at = $2 WHERE id = $1`, [AGENT, iso(Date.now() - 30_000)]);
    expect((await capabilities(key)).status).toBe(200);
    expect(Date.parse((await agentRow()).credentialLastUsedAt!)).toBeLessThan(Date.now() - 20_000);
    // After the minute: written.
    await m.client.db.query(`UPDATE agents SET credential_last_used_at = $2 WHERE id = $1`, [AGENT, iso(Date.now() - 90_000)]);
    expect((await capabilities(key)).status).toBe(200);
    expect(Date.parse((await agentRow()).credentialLastUsedAt!)).toBeGreaterThan(Date.now() - 20_000);

    // The agent view and the API client list carry the key's state.
    const view = await m.views.agentView(await agentRow());
    expect(view.keyHygiene).toMatchObject({ ageDays: 0, old: false, unused: false, refusedBecause: null });
    expect(view.credentialLastUsedIp).toBe('127.0.0.1');
  });

  it('warns by default: an old key keeps working, raises one alert, and never pauses the agent', async () => {
    await save({ key_age: { enabled: true, threshold: 90, pauseAgent: true } }); // pausing is ignored for key rules
    expect((await service.settings(DEMO)).rules.key_age).toMatchObject({ enabled: true, threshold: 90, pauseAgent: false, enforce: false });
    const key = await freshKey(120, 1);
    expect((await capabilities(key)).status).toBe(200);

    await m.alerting.evaluateOrganization(DEMO);
    await m.alerting.evaluateOrganization(DEMO);
    const alerts = await keyAlerts('key_age');
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toMatchObject({ severity: 'warning', agentPaused: false });
    expect(alerts[0]!.title).toContain('120 days old');
    expect((await agentRow()).status).toBe('ACTIVE');
    // Key rules do not make an emergency-stop candidate.
    expect(await keyAlerts('emergency_stop_candidate')).toHaveLength(0);
  });

  it('enforced: an old key is refused with the reason until it is rotated; turning enforcement off restores it', async () => {
    const key = await freshKey(120, 1);
    await save({ key_age: { enabled: true, threshold: 90, enforce: true } });

    const res = await capabilities(key);
    expect(res.status).toBe(401);
    expect(JSON.stringify(await res.json())).toMatch(/older than 90 days/);
    // /execute refuses too, with the reason in the decision (and the audit record).
    const r = await execute(key);
    expect(r.status).toBe(401);
    expect(JSON.stringify(r.body)).toMatch(/older than 90 days/);
    // A refused attempt does not count as a use.
    expect(Date.parse((await agentRow()).credentialLastUsedAt!)).toBeLessThan(Date.now() - DAY / 2);

    // Off again: the same key works at once (the cached rules are dropped on save).
    await save({ key_age: { enabled: true, threshold: 90, enforce: false } });
    expect((await capabilities(key)).status).toBe(200);
    // On again; a rotated (new) key works.
    await save({ key_age: { enabled: true, threshold: 90, enforce: true } });
    expect((await capabilities(key)).status).toBe(401);
    expect((await capabilities(await freshKey())).status).toBe(200);
  });

  it('a key nearing an enforced maximum age says when it stops working', async () => {
    await save({ key_age: { enabled: true, threshold: 90, enforce: true } });
    const key = await freshKey(80, 1);
    const issued = Date.parse((await agentRow()).credentialIssuedAt);
    const res = await capabilities(key);
    expect(res.status).toBe(200);
    expect(res.headers.get('token-vault-key-expires')).toBe(iso(issued + 90 * DAY));
    // Far from the maximum: no header.
    const young = await capabilities(await freshKey(10, 1));
    expect(young.headers.get('token-vault-key-expires')).toBeNull();
  });

  it('an unused key raises an alert per quiet spell, and is refused when that rule is enforced', async () => {
    await save({ key_age: { enabled: true }, key_unused: { enabled: true, threshold: 30 } });
    const key = await freshKey(50, 40);
    await m.alerting.evaluateOrganization(DEMO);
    await m.alerting.evaluateOrganization(DEMO);
    expect(await keyAlerts('key_unused')).toHaveLength(1);
    expect((await capabilities(key)).status).toBe(200); // warn only; and this use resets the count

    // Quiet again later: a new alert for the new quiet spell.
    await m.client.db.query(`UPDATE agents SET credential_last_used_at = $2 WHERE id = $1`, [AGENT, iso(Date.now() - 35 * DAY)]);
    await m.alerting.evaluateOrganization(DEMO);
    expect(await keyAlerts('key_unused')).toHaveLength(2);

    await save({ key_unused: { enabled: true, threshold: 30, enforce: true } });
    const res = await capabilities(key);
    expect(res.status).toBe(401);
    expect(JSON.stringify(await res.json())).toMatch(/not used for 30 days/);
    const view = await m.views.agentView(await agentRow());
    expect(view.keyHygiene?.refusedBecause).toMatch(/not used for 30 days/);
    await save({});
  });

  it('validates the settings, and counts turning enforcement off as relaxing', async () => {
    await expect(save({ read_burst: { enabled: true, enforce: true } })).rejects.toMatchObject({ status: 400 });
    const on = m.svc.parseAlertSettings({ rules: { key_age: { enabled: true, enforce: true } } });
    const off = m.svc.parseAlertSettings({ rules: { key_age: { enabled: true, enforce: false } } });
    expect(m.svc.alertSettingsRelaxed(on, off)).toMatch(/stop enforcing "An old API key"/);
    expect(m.svc.alertSettingsRelaxed(off, on)).toBeNull();
    const longer = m.svc.parseAlertSettings({ rules: { key_age: { enabled: true, threshold: 180 } } });
    expect(m.svc.alertSettingsRelaxed(off, longer)).toMatch(/raise "An old API key" from 90 to 180/);
  });

  it('the shared helpers measure from the last use, or the issue date when never used', () => {
    const policy = { maxAgeDays: 90, unusedDays: 30, enforceAge: false, enforceUnused: true };
    const now = Date.parse('2026-06-01T00:00:00Z');
    const never = m.shared.keyHygieneState({ issuedAt: iso(now - 31 * DAY), lastUsedAt: null }, policy, now);
    expect(never).toMatchObject({ unusedDays: 31, unused: true, old: false });
    expect(never.refusedBecause).toMatch(/not used for 30 days/);
    const used = m.shared.keyHygieneState({ issuedAt: iso(now - 100 * DAY), lastUsedAt: iso(now - DAY) }, policy, now);
    expect(used).toMatchObject({ ageDays: 100, old: true, unused: false, refusedBecause: null });
    expect(m.hygiene.upcomingKeyExpiry(used, policy, now)).toBeNull(); // age not enforced
  });
});
