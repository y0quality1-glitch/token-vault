import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { useTestDatabase } from './helpers/database';

/**
 * Hardening H4c: alerts on unusual agent activity, and the SIEM pull API. Agent activity is written
 * the way the agent API writes it (security events with the caller's address); the job then reads
 * it. Skipped unless TEST_DATABASE_URL is set (the database is reseeded).
 */
const url = process.env.TEST_DATABASE_URL;
const suite = url ? describe : describe.skip;

suite('alerts and SIEM export (H4c)', () => {
  let m: {
    client: typeof import('../src/databases/client');
    seed: typeof import('../src/store/seed');
    audit: typeof import('../src/services/auditService/auditService.service');
    alerting: typeof import('../src/services/alertService/alerting');
    svc: typeof import('../src/services/alertService/alertService.service');
    entities: typeof import('../src/entities');
    shared: typeof import('@token-vault/shared');
  };
  let service: InstanceType<typeof import('../src/services/alertService/alertService.service').default>;
  let DEMO = '';
  let server: Server;
  let base = '';
  const agents = { a: { id: '', name: '' }, b: { id: '', name: '' }, c: { id: '', name: '' } };
  const ctx = () => ({ org: { id: DEMO, name: 'Demo Organization' }, user: { id: m.seed.IDS.securityAdmin, fullName: 'Sam Security' } }) as never;

  const act = (agent: { id: string; name: string }, eventType: string, secret: string, ip: string) =>
    m.audit.recordEvent({ orgId: DEMO, actor: { type: 'AGENT', id: agent.id, name: agent.name }, eventType, target: { type: 'secret', id: `sec_probe_${secret}`, name: `probe/${secret}` }, ...(eventType === 'secret.access_denied' ? { outcome: 'DENIED' as const, severity: 'warning' as const } : {}), metadata: { sourceIp: ip } });
  /** The seeded agents' usual address (their access log history). */
  const USUAL = '10.20.4.17';
  const read = (agent: { id: string; name: string }, secret: string, ip = USUAL) => act(agent, 'secret.retrieved', secret, ip);
  const refuse = (agent: { id: string; name: string }, secret: string, ip = USUAL) => act(agent, 'secret.access_denied', secret, ip);
  const alertsOf = async (agentId: string, rule?: string) => (await service.list(DEMO, { agentId, ...(rule ? { rule } : {}) })).items;
  const save = (patch: Record<string, unknown>) => service.saveSettings(ctx(), patch);
  const evaluate = () => m.alerting.evaluateOrganization(DEMO);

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
      audit: await import('../src/services/auditService/auditService.service'),
      alerting: await import('../src/services/alertService/alerting'),
      svc: await import('../src/services/alertService/alertService.service'),
      entities: await import('../src/entities'),
      shared: await import('@token-vault/shared'),
    };
    service = new Svc();
    await m.client.runMigrations();
    await m.seed.resetDatabase();
    DEMO = m.seed.IDS.demoOrg;
    const named = async (id: string) => ({ id, name: (await m.client.db.findOneBy(m.entities.AgentEntity, { id }))!.name });
    agents.a = await named(m.seed.IDS.agtAssistant);
    agents.b = await named(m.seed.IDS.agtRelease);
    agents.c = await named(m.seed.IDS.agtTriage);
    // Read past the seeded history, so each test sees only its own activity.
    await evaluate();
    await m.client.db.query(`DELETE FROM alerts`);
    const { App } = await import('../src/app');
    server = new App().build().listen(0);
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }, 60_000);

  afterAll(async () => {
    server?.close();
    await m?.client.closeDatabase();
  });

  it('many secrets read in a short time raise one alert, audited and sent to the channels that chose it', async () => {
    await m.client.db.insert(m.entities.NotificationChannelEntity, { id: 'nch_alerts_test', organizationId: DEMO, name: 'Security on-call', kind: 'EMAIL', enabled: true, events: ['alert.raised'], scope: {}, recipients: ['oncall@example.test'], url: null, signingSecretSealed: null, signingSecretHint: null, slackChannelId: null, createdBy: m.seed.IDS.owner, createdByName: 'Owner', createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() });
    await save({ rules: { read_burst: { threshold: 3, windowMinutes: 5 } } });
    await read(agents.a, 'one');
    await read(agents.a, 'two');
    expect((await evaluate()).filter((a) => a.rule === 'read_burst')).toHaveLength(0);
    await read(agents.a, 'two'); // the same secret again: still two different secrets
    expect((await evaluate()).filter((a) => a.rule === 'read_burst')).toHaveLength(0);
    await read(agents.a, 'three');
    const raised = (await evaluate()).filter((a) => a.rule === 'read_burst');
    expect(raised).toHaveLength(1);
    expect(raised[0]).toMatchObject({ subjectId: agents.a.id, severity: 'warning', status: 'OPEN', agentPaused: false });
    expect(raised[0]!.evidence).toMatchObject({ count: 3, threshold: 3, addresses: [USUAL] });

    // More reads in the same window, and a second run over the same records: no second alert.
    await read(agents.a, 'four');
    expect((await evaluate()).filter((a) => a.rule === 'read_burst')).toHaveLength(0);
    expect(await alertsOf(agents.a.id, 'read_burst')).toHaveLength(1);

    const event = await m.client.db.findOneBy(m.entities.AuditEventEntity, { eventType: 'alert.raised', targetId: raised[0]!.id });
    expect(event).toMatchObject({ actorType: 'SYSTEM', actorId: 'alerting', severity: 'warning' });
    expect(event!.seq).toBeGreaterThan(0); // chained like every security event
    const delivery = (await m.client.db.findBy(m.entities.NotificationDeliveryEntity, { channelId: 'nch_alerts_test', event: 'alert.raised' })).find((d) => d.payload.details.alertId === raised[0]!.id);
    expect(delivery?.payload.details).toMatchObject({ alertId: raised[0]!.id, agent: agents.a.name, rule: 'Many secrets read in a short time' });
    expect(delivery?.payload.consoleUrl).toContain(`/audit/alerts?alert=${raised[0]!.id}`);
  });

  it('an address the agent has not used before raises an alert; with a second rule, an emergency-stop candidate', async () => {
    await read(agents.a, 'five', '203.0.113.9');
    const raised = await evaluate();
    const fresh = raised.find((a) => a.rule === 'new_source_address');
    expect(fresh).toMatchObject({ subjectId: agents.a.id });
    expect(fresh!.evidence).toMatchObject({ address: '203.0.113.9', knownAddresses: [USUAL] });
    const candidate = raised.find((a) => a.rule === 'emergency_stop_candidate');
    expect(candidate).toMatchObject({ subjectId: agents.a.id, severity: 'critical' });
    expect((candidate!.evidence as { rules: string[] }).rules.sort()).toEqual(['new_source_address', 'read_burst']);

    // The same address again, and another run: nothing new.
    await read(agents.a, 'one', '203.0.113.9');
    expect(await evaluate()).toEqual([]);
  });

  it('repeated refusals raise an alert, and pause the agent when the rule says so', async () => {
    await save({ rules: { repeated_refusals: { threshold: 3, windowMinutes: 10, pauseAgent: true } } });
    for (const s of ['x', 'y', 'z']) await refuse(agents.b, s);
    const [alert] = (await evaluate()).filter((a) => a.rule === 'repeated_refusals');
    expect(alert).toMatchObject({ subjectId: agents.b.id, agentPaused: true });
    expect((await m.client.db.findOneBy(m.entities.AgentEntity, { id: agents.b.id }))!.status).toBe('DISABLED');
    const disabled = await m.client.db.findOneBy(m.entities.AuditEventEntity, { eventType: 'agent.disabled', targetId: agents.b.id, actorId: 'alerting' });
    expect(disabled?.metadata).toMatchObject({ alertId: alert!.id, rule: 'repeated_refusals' });
    await m.client.db.update(m.entities.AgentEntity, { id: agents.b.id }, { status: 'ACTIVE' });
  });

  it('activity outside working hours raises one alert per agent and day', async () => {
    const today = m.alerting.localTime(Date.now(), 'UTC').day;
    const days = [1, 2, 3, 4, 5, 6, 7].filter((d) => d !== today);
    await save({ rules: { repeated_refusals: { threshold: 3, windowMinutes: 10, pauseAgent: true } }, workingHours: { days, start: '08:00', end: '18:00', timeZone: 'UTC' } });
    await read(agents.c, 'night');
    // Agent A's reads from the previous test are re-read too (the run overlaps the last one): only agent C is new here.
    const raised = (await evaluate()).filter((a) => a.rule === 'off_hours' && a.subjectId === agents.c.id);
    expect(raised).toHaveLength(1);
    expect(raised[0]!.evidence).toMatchObject({ timeZone: 'UTC', localDate: m.alerting.localTime(Date.now(), 'UTC').date });
    await read(agents.c, 'night-again');
    expect((await evaluate()).filter((a) => a.rule === 'off_hours' && a.subjectId === agents.c.id)).toHaveLength(0);

    expect(m.alerting.withinWorkingHours(Date.parse('2026-12-07T09:30:00Z'), { days: [1], start: '09:00', end: '17:00', timeZone: 'UTC' })).toBe(true); // a Monday
    expect(m.alerting.withinWorkingHours(Date.parse('2026-12-07T09:30:00Z'), { days: [1], start: '09:00', end: '17:00', timeZone: 'America/New_York' })).toBe(false); // 04:30 there
  });

  it('a rule that is off raises nothing', async () => {
    await save({ rules: { read_burst: { enabled: false } } });
    for (const s of ['p', 'q', 'r', 's', 't']) await read(agents.c, s);
    expect((await evaluate()).filter((a) => a.rule === 'read_burst')).toHaveLength(0);
  });

  it('people acknowledge and resolve alerts; both are audited', async () => {
    const [alert] = await alertsOf(agents.a.id, 'read_burst');
    const acked = await service.setStatus(ctx(), alert!.id, 'ACKNOWLEDGED', 'Looking into it');
    expect(acked).toMatchObject({ status: 'ACKNOWLEDGED', acknowledgedBy: { id: m.seed.IDS.securityAdmin }, note: 'Looking into it' });
    await expect(service.setStatus(ctx(), alert!.id, 'ACKNOWLEDGED')).rejects.toMatchObject({ status: 409 });
    const resolved = await service.setStatus(ctx(), alert!.id, 'RESOLVED', 'Batch job, expected');
    expect(resolved).toMatchObject({ status: 'RESOLVED', resolvedBy: { name: 'Sam Security' } });
    await expect(service.setStatus(ctx(), alert!.id, 'RESOLVED')).rejects.toMatchObject({ status: 409 });
    const events = await m.client.db.findBy(m.entities.AuditEventEntity, { targetId: alert!.id });
    expect(events.map((e) => e.eventType).sort()).toEqual(['alert.acknowledged', 'alert.raised', 'alert.resolved']);
  });

  it('settings are checked, and relaxing them is told apart from tightening them', () => {
    const { parseAlertSettings, alertSettingsRelaxed } = m.svc;
    expect(() => parseAlertSettings({ rules: { read_burst: { threshold: 0 } }, workingHours: { days: [], start: '18:00', end: '09:00', timeZone: 'Mars/Olympus' } })).toThrow();
    try {
      parseAlertSettings({ rules: { read_burst: { threshold: 0 }, nope: {} }, workingHours: { days: [], start: '18:00', end: '09:00', timeZone: 'Mars/Olympus' } });
    } catch (e) {
      expect(Object.keys((e as { details: { fields: Record<string, string> } }).details.fields).sort()).toEqual(['rules.nope', 'rules.read_burst.threshold', 'workingHours.days', 'workingHours.end', 'workingHours.timeZone']);
    }
    const base = m.shared.alertSettingsWithDefaults(null);
    const tighter = parseAlertSettings({ rules: { read_burst: { threshold: 5 }, repeated_refusals: { pauseAgent: true } } });
    expect(alertSettingsRelaxed(base, tighter)).toBeNull();
    const looser = parseAlertSettings({ rules: { read_burst: { threshold: 50 }, off_hours: { enabled: false } } });
    expect(alertSettingsRelaxed(base, looser)).toMatch(/raise "Many secrets read in a short time" from 20 to 50; turn off "Reads outside working hours"/);
    expect(alertSettingsRelaxed(tighter, base)).toMatch(/stop pausing agents on "Repeated refusals"/);
  });

  it('a SIEM reader pulls the audit stream after a cursor, without gaps; a revoked or wrong key is refused', async () => {
    const { reader, key } = await service.createReader(ctx(), 'Splunk');
    expect(key).toMatch(/^tvsr_[0-9a-f]{12}_/);
    expect(reader.maskedKey).not.toContain(key.slice(-10));
    const pull = (path: string, k = key, accept = 'application/json') => fetch(`${base}/siem/v1/${path}`, { headers: { authorization: `Bearer ${k}`, accept } });

    const first = await pull('audit-events?limit=5');
    expect(first.status).toBe(200);
    const page = (await first.json()) as { records: { seq: number; stream: string; organization_id: string; hash: string; prev_hash: string | null }[]; next_cursor: string; has_more: boolean };
    expect(page.records.map((r) => r.seq)).toEqual([1, 2, 3, 4, 5]);
    expect(page).toMatchObject({ next_cursor: '5', has_more: true });
    expect(page.records.every((r) => r.organization_id === DEMO && r.stream === 'audit-events')).toBe(true);
    expect(page.records[1]!.prev_hash).toBe(page.records[0]!.hash); // the SIEM can check the links

    const nd = await pull('audit-events?after=5&limit=3', key, 'application/x-ndjson');
    expect(nd.headers.get('content-type')).toContain('application/x-ndjson');
    expect(nd.headers.get('token-vault-next-cursor')).toBe('8');
    expect((await nd.text()).trim().split('\n').map((l) => (JSON.parse(l) as { seq: number }).seq)).toEqual([6, 7, 8]);

    const access = (await (await pull('access-requests?limit=2')).json()) as { records: { stream: string; agent: { id: string } }[] };
    expect(access.records[0]).toMatchObject({ stream: 'access-requests' });

    // Everything to the end: the newest record is the alert resolution above.
    let after = 0;
    let last: { event_type: string } | undefined;
    for (;;) {
      const p = (await (await pull(`audit-events?after=${after}&limit=1000`)).json()) as { records: { event_type: string; seq: number }[]; next_cursor: string; has_more: boolean };
      last = p.records.at(-1) ?? last;
      after = Number(p.next_cursor);
      if (!p.has_more) break;
    }
    expect(last?.event_type).toBe('siem_reader.created');

    expect((await pull('audit-events?after=-1')).status).toBe(400);
    expect((await pull('audit-events', key.slice(0, -2) + 'xx')).status).toBe(401);
    expect((await pull('audit-events', 'tvak_000000000000_notasiemkeyatallnotasiem')).status).toBe(401);
    await service.revokeReader(ctx(), reader.id);
    expect((await pull('audit-events')).status).toBe(401);
    const listed = (await service.readers(DEMO)).items.find((r) => r.id === reader.id);
    expect(listed?.revokedAt).toBeTruthy();
    expect(listed?.lastUsedAt).toBeTruthy();
  });
});
