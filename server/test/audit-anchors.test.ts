import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { useTestDatabase } from './helpers/database';

/**
 * Hardening H4b: audit anchors. The job signs each chain's head and publishes it outside the
 * database; verification catches what the chain alone cannot: the newest records deleted, even when
 * the database's own anchors are removed too. Skipped unless TEST_DATABASE_URL is set (the database
 * is reseeded). With AUDIT_ANCHOR_S3_TEST_ENDPOINT (LocalStack in CI), anchors also go to an S3
 * bucket with Object Lock.
 */
const url = process.env.TEST_DATABASE_URL;
const s3Endpoint = process.env.AUDIT_ANCHOR_S3_TEST_ENDPOINT;
const suite = url ? describe : describe.skip;

suite('audit anchors (H4b)', () => {
  let m: {
    client: typeof import('../src/databases/client');
    seed: typeof import('../src/store/seed');
    anchoring: typeof import('../src/services/auditService/anchoring');
    audit: typeof import('../src/services/auditService/auditService.service');
    log: InstanceType<typeof import('../src/services/auditService/auditLogService.service').default>;
    lib: typeof import('../src/lib/audit-anchor');
    entities: typeof import('../src/entities');
  };
  const anchorFile = join(mkdtempSync(join(tmpdir(), 'tv-anchors-')), 'anchors.jsonl');
  const bucket = `tv-anchors-${randomBytes(4).toString('hex')}`;
  let DEMO = '';
  let SANDBOX = '';

  /** What someone with the tables' owner role can do: switch the protecting triggers off. */
  const asDbAttacker = (table: 'audit_events' | 'audit_anchors', statement: string, params: unknown[] = []) =>
    m.client.ownerTransaction(async (tx) => {
      const trigger = table === 'audit_events' ? 'audit_events_append_only' : 'audit_anchors_immutable';
      await tx.query(`ALTER TABLE ${table} DISABLE TRIGGER ${trigger}`);
      await tx.query(statement, params);
      await tx.query(`ALTER TABLE ${table} ENABLE TRIGGER ${trigger}`);
    });
  const addEvents = async (org: string, n: number) => {
    for (let i = 0; i < n; i++) await m.audit.recordEvent({ orgId: org, actor: m.audit.SYSTEM_ACTOR, eventType: 'test.anchor_probe', target: { type: 'organization', id: org, name: 'test' } });
  };
  const events = (r: Awaited<ReturnType<typeof m.log.verifyIntegrity>>) => r.chains.find((c) => c.table === 'audit_events')!;

  beforeAll(async () => {
    await useTestDatabase(url!);
    process.env.WEBHOOK_SIGNING_SECRET ??= randomBytes(32).toString('base64url');
    process.env.AUDIT_SIGNING_KEY ??= randomBytes(32).toString('base64url');
    process.env.DB_POOL_MAX = '4';
    process.env.AUDIT_ANCHOR_FILE = anchorFile;
    if (s3Endpoint) {
      Object.assign(process.env, { AUDIT_ANCHOR_S3_BUCKET: bucket, AUDIT_ANCHOR_S3_ENDPOINT: s3Endpoint, AUDIT_ANCHOR_S3_REGION: 'us-east-1', AUDIT_ANCHOR_S3_RETENTION_DAYS: '1' });
      const { S3Client, CreateBucketCommand } = await import('@aws-sdk/client-s3');
      await new S3Client({ region: 'us-east-1', endpoint: s3Endpoint, forcePathStyle: true }).send(new CreateBucketCommand({ Bucket: bucket, ObjectLockEnabledForBucket: true }));
    }
    const Log = (await import('../src/services/auditService/auditLogService.service')).default;
    m = {
      client: await import('../src/databases/client'),
      seed: await import('../src/store/seed'),
      anchoring: await import('../src/services/auditService/anchoring'),
      audit: await import('../src/services/auditService/auditService.service'),
      log: new Log(),
      lib: await import('../src/lib/audit-anchor'),
      entities: await import('../src/entities'),
    };
    await m.client.runMigrations();
    await m.seed.resetDatabase();
    DEMO = m.seed.IDS.demoOrg;
    SANDBOX = m.seed.IDS.sandboxOrg;
  }, 60_000);

  afterAll(async () => {
    await m?.client.closeDatabase();
  });

  it('anchors each chain once, signed, and publishes it to the file (and S3)', async () => {
    const first = await m.anchoring.anchorChains();
    expect(first.length).toBeGreaterThanOrEqual(2);
    expect(first.every((a) => m.lib.auditAnchorSignatureValid(a))).toBe(true);
    expect(await m.anchoring.anchorChains()).toEqual([]); // nothing grew

    const lines = readFileSync(anchorFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    expect(lines.map((a) => `${a.org}/${a.table}/${a.seq}`).sort()).toEqual(first.map((a) => `${a.org}/${a.table}/${a.seq}`).sort());
    const rows = await m.client.db.find(m.entities.AuditAnchorEntity);
    expect(rows.every((r) => r.published.file && (!s3Endpoint || r.published.s3))).toBe(true);

    await addEvents(DEMO, 1);
    const next = await m.anchoring.anchorChains();
    expect(next.map((a) => `${a.org}/${a.table}`)).toEqual([`${DEMO}/audit_events`]);

    const report = await m.log.verifyIntegrity(DEMO);
    expect(report.ok).toBe(true);
    expect(events(report).anchor).toMatchObject({ seq: events(report).headSeq, source: expect.any(String) });
    expect(events(report).anchorSourcesUnavailable).toEqual([]);
  });

  it('a channel that chose "Audit anchor" gets each new anchor, signed, whatever its scope', async () => {
    const { NotificationChannelEntity, NotificationDeliveryEntity } = m.entities;
    const t = new Date().toISOString();
    await m.client.db.insert(NotificationChannelEntity, { id: 'nch_anchor_test', organizationId: DEMO, name: 'Anchors', kind: 'EMAIL', enabled: true, events: ['audit.anchored'], scope: { project: 'payments' }, recipients: ['audit@example.test'], url: null, signingSecretSealed: null, signingSecretHint: null, slackChannelId: null, createdBy: 'usr_test', createdByName: 'Test', createdAt: t, updatedAt: t });
    await addEvents(DEMO, 1);
    const [a] = await m.anchoring.anchorChains();
    const deliveries = await m.client.db.findBy(NotificationDeliveryEntity, { channelId: 'nch_anchor_test' });
    expect(deliveries).toHaveLength(1);
    const kept = m.lib.parseAuditAnchor(JSON.parse(String(deliveries[0]!.payload.details.anchor)));
    expect(kept).toEqual(a);
    expect(m.lib.auditAnchorSignatureValid(kept!)).toBe(true);
  });

  it('the app role cannot delete an anchor or change one; it can only record where it was published', async () => {
    const [row] = await m.client.db.find(m.entities.AuditAnchorEntity, { take: 1 });
    const cause = (p: Promise<unknown>) => p.then(() => 'no error', (e: Error & { cause?: Error }) => e.cause?.message ?? e.message);
    expect(await cause(m.client.db.query('DELETE FROM audit_anchors WHERE id = $1', [row!.id]))).toMatch(/permission denied/);
    expect(await cause(m.client.db.query('TRUNCATE audit_anchors'))).toMatch(/permission denied/);
    expect(await cause(m.client.db.query(`UPDATE audit_anchors SET hash = repeat('0', 64) WHERE id = $1`, [row!.id]))).toMatch(/never change/);
    expect(await cause(m.client.db.query(`UPDATE audit_anchors SET published = published || '{"note":"x"}' WHERE id = $1`, [row!.id]))).toBe('no error');
  });

  it('an anchor kept elsewhere is checked against the chain: valid, other organization, or changed', async () => {
    await addEvents(SANDBOX, 2); // the seeded sandbox has no chained events yet
    await m.anchoring.anchorChains(SANDBOX);
    const kept = readFileSync(anchorFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l)).find((a) => a.org === SANDBOX && a.table === 'audit_events');
    expect(kept).toBeTruthy();
    const checked = await m.log.verifyAnchor(SANDBOX, JSON.stringify(kept));
    expect(checked).toMatchObject({ ok: true, table: 'audit_events' });
    await expect(m.log.verifyAnchor(DEMO, kept)).rejects.toMatchObject({ code: 'ANCHOR_OTHER_ORGANIZATION' });
    await expect(m.log.verifyAnchor(SANDBOX, { ...kept, seq: kept.seq + 5 })).rejects.toMatchObject({ code: 'ANCHOR_SIGNATURE_INVALID' });
    await expect(m.log.verifyAnchor(SANDBOX, 'not json')).rejects.toMatchObject({ code: 'INVALID_ANCHOR' });
  });

  it('deleting the newest records is detected; the job refuses to anchor over it, also after the chain grows past the old head', async () => {
    await addEvents(DEMO, 1);
    const [anchor] = await m.anchoring.anchorChains(DEMO);
    expect(anchor).toMatchObject({ table: 'audit_events' });
    // Without anchors, a chain with its newest three records deleted still verifies.
    await asDbAttacker('audit_events', 'DELETE FROM audit_events WHERE organization_id = $1 AND seq > $2', [DEMO, anchor!.seq - 3]);
    const report = await m.log.verifyIntegrity(DEMO);
    expect(report.ok).toBe(false);
    expect(events(report).problems.map((p) => p.kind)).toEqual(['truncated']);
    expect(events(report).problems[0]!.detail).toContain(`record #${anchor!.seq}`);

    await addEvents(DEMO, 5); // the chain grows past the anchored position again
    expect(await m.anchoring.anchorChains(DEMO)).toEqual([]); // a new anchor would cover it up
    const later = events(await m.log.verifyIntegrity(DEMO));
    expect(later.problems.map((p) => p.kind)).toContain('anchor_mismatch');
  });

  it('with the database anchors removed too, the outside copies still show the deletion', async () => {
    await asDbAttacker('audit_anchors', 'DELETE FROM audit_anchors WHERE organization_id = $1', [DEMO]);
    const report = events(await m.log.verifyIntegrity(DEMO));
    expect(report.ok).toBe(false);
    expect(new Set(report.problems.map((p) => p.kind))).toEqual(new Set(['anchor_mismatch']));
    expect(report.anchor?.source).toBe('file');

    if (s3Endpoint) {
      // Only S3 left (another organization, so no earlier copy decides it): anchor, delete the newest
      // records, the database anchors and the file; the S3 copy beyond the head proves the deletion.
      await addEvents(SANDBOX, 4);
      await m.anchoring.anchorChains(SANDBOX);
      await asDbAttacker('audit_events', 'DELETE FROM audit_events WHERE organization_id = $1 AND seq > (SELECT max(seq) - 3 FROM audit_events WHERE organization_id = $1)', [SANDBOX]);
      await asDbAttacker('audit_anchors', "DELETE FROM audit_anchors WHERE organization_id = $1 AND table_name = 'audit_events'", [SANDBOX]);
      writeFileSync(anchorFile, '');
      const onlyS3 = events(await m.log.verifyIntegrity(SANDBOX));
      expect(onlyS3.problems.map((p) => p.kind)).toEqual(['truncated']);
      expect(onlyS3.anchor?.source).toBe('s3');
    }
  });

  it('a forged anchor in the database is reported, not trusted', async () => {
    const forged = { ...m.lib.signAuditAnchor(SANDBOX, 'access_requests', 999_999, 'a'.repeat(64)), sig: 'AAAA' };
    await m.client.db.query(`INSERT INTO audit_anchors (id, organization_id, table_name, seq, hash, anchored_at, kid, signature) VALUES ('anc_forged', $1, 'access_requests', $2, $3, $4, $5, $6)`, [SANDBOX, forged.seq, forged.hash, forged.at, forged.kid, forged.sig]);
    const report = (await m.log.verifyIntegrity(SANDBOX)).chains.find((c) => c.table === 'access_requests')!;
    expect(report.problems.map((p) => p.kind)).toEqual(['anchor_invalid']); // not "truncated": an unsigned claim proves nothing
  });

  it('after a deliberate reset, a signed reset marker retires the older outside anchors (a database-only attacker cannot make one)', async () => {
    await addEvents(DEMO, 30); // anchors far beyond what the reseeded chain will reach
    await m.anchoring.anchorChains(DEMO);
    await m.seed.resetDatabase();
    // Without a marker, the outside anchors say records were deleted.
    expect(events(await m.log.verifyIntegrity(DEMO)).problems.map((p) => p.kind)).toContain('truncated');
    // A marker that is not signed with the anchor key changes nothing.
    writeFileSync(anchorFile, `${JSON.stringify({ v: 1, type: 'token-vault.audit-reset', org: DEMO, at: new Date().toISOString(), kid: 'tvaa_forged', sig: 'AAAA' })}
`, { flag: 'a' });
    expect(events(await m.log.verifyIntegrity(DEMO)).ok).toBe(false);
    await m.anchoring.publishAuditResets();
    const report = await m.log.verifyIntegrity(DEMO);
    expect(report.ok).toBe(true);
    await m.anchoring.anchorChains();
    expect((await m.log.verifyIntegrity(DEMO)).ok).toBe(true);
  }, 30_000); // reseeds the whole database mid-test: 4–5 s alone, more under load
});
