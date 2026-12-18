import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { useTestDatabase } from './helpers/database';

/**
 * Hardening H4a: row-level security. A query that forgets its organization filter returns only the
 * request's organization's rows, or nothing before one is known; writes into another organization
 * are refused by the database. Skipped unless TEST_DATABASE_URL is set. The database is reseeded.
 */
const url = process.env.TEST_DATABASE_URL;
const suite = url ? describe : describe.skip;

suite('row-level security (H4a)', () => {
  let m: {
    client: typeof import('../src/databases/client');
    scope: typeof import('../src/databases/scope');
    seed: typeof import('../src/store/seed');
    entities: typeof import('../src/entities');
    migration: typeof import('../src/databases/migrations/1795900000000-RowLevelSecurity');
    anchors: typeof import('../src/databases/migrations/1796000000000-AuditAnchors');
    alerts: typeof import('../src/databases/migrations/1796100000000-Alerts');
    sso: typeof import('../src/databases/migrations/1796200000000-Sso');
    developer: typeof import('../src/databases/migrations/1796400000000-DeveloperSignIn');
    managementKeys: typeof import('../src/databases/migrations/1796500000000-ManagementKeys');
  };

  beforeAll(async () => {
    await useTestDatabase(url!);
    process.env.WEBHOOK_SIGNING_SECRET ??= randomBytes(32).toString('base64url');
    process.env.AUDIT_SIGNING_KEY ??= randomBytes(32).toString('base64url');
    process.env.DB_POOL_MAX = '4';
    m = {
      client: await import('../src/databases/client'),
      scope: await import('../src/databases/scope'),
      seed: await import('../src/store/seed'),
      entities: await import('../src/entities'),
      migration: await import('../src/databases/migrations/1795900000000-RowLevelSecurity'),
      anchors: await import('../src/databases/migrations/1796000000000-AuditAnchors'),
      alerts: await import('../src/databases/migrations/1796100000000-Alerts'),
      sso: await import('../src/databases/migrations/1796200000000-Sso'),
      developer: await import('../src/databases/migrations/1796400000000-DeveloperSignIn'),
      managementKeys: await import('../src/databases/migrations/1796500000000-ManagementKeys'),
    };
    await m.client.runMigrations();
    await m.seed.resetDatabase();
  }, 60_000);

  afterAll(async () => {
    await m?.client.closeDatabase();
  });

  /** Runs `fn` as an HTTP request would: no organization until `orgId` is set. */
  const inRequest = <T>(orgId: string | null, fn: () => Promise<T>) =>
    m.scope.requestScope(async () => {
      m.scope.setScopeOrganization(orgId);
      return fn();
    });

  it('the app connects as a role that row-level security applies to', () => {
    expect(m.client.rlsStatus()).toMatchObject({ mode: 'enforced' });
  });

  it('every table with an organization column has the policy, forced (sign-in sessions belong to a person)', async () => {
    const rows: { table: string; rls: boolean; forced: boolean; policy: boolean }[] = await m.client.db.query(`
      SELECT c.relname AS table, c.relrowsecurity AS rls, c.relforcerowsecurity AS forced,
             EXISTS (SELECT 1 FROM pg_policies p WHERE p.tablename = c.relname AND p.policyname = 'tv_organization') AS policy
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = 'public' AND c.relkind = 'r'
         AND EXISTS (SELECT 1 FROM information_schema.columns k WHERE k.table_schema = 'public' AND k.table_name = c.relname AND k.column_name = 'organization_id')
       ORDER BY 1`);
    const unprotected = rows.filter((r) => !(r.rls && r.forced && r.policy)).map((r) => r.table);
    expect(unprotected).toEqual(['sessions']);
    expect(rows.map((r) => r.table).filter((t) => t !== 'sessions')).toEqual([...m.migration.RLS_TABLES, ...m.anchors.AUDIT_ANCHOR_RLS_TABLES, ...m.alerts.ALERT_RLS_TABLES, ...m.sso.SSO_RLS_TABLES, ...m.developer.DEVELOPER_SIGN_IN_RLS_TABLES, ...m.managementKeys.MANAGEMENT_KEY_RLS_TABLES].sort());
  });

  it('a query without an organization filter returns only the request organization’s rows', async () => {
    // Memberships: both seeded organizations have some (the sandbox has no agents yet).
    const { OrganizationMemberEntity } = m.entities;
    const { IDS } = m.seed;
    const all = await m.client.db.find(OrganizationMemberEntity); // outside a request: the system sees every organization
    const count = (org: string) => all.filter((r) => r.organizationId === org).length;
    expect(count(IDS.demoOrg)).toBeGreaterThan(0);
    expect(count(IDS.sandboxOrg)).toBeGreaterThan(0);

    const demo = await inRequest(IDS.demoOrg, () => m.client.db.find(OrganizationMemberEntity)); // no where clause
    expect(new Set(demo.map((r) => r.organizationId))).toEqual(new Set([IDS.demoOrg]));
    expect(demo.length).toBe(count(IDS.demoOrg));

    // Raw SQL and query builders are filtered the same way.
    const raw: { n: string }[] = await inRequest(IDS.sandboxOrg, () => m.client.db.query('SELECT count(*) AS n FROM organization_members'));
    expect(Number(raw[0]!.n)).toBe(count(IDS.sandboxOrg));
    const viaBuilder = await inRequest(IDS.sandboxOrg, () => m.client.db.createQueryBuilder(OrganizationMemberEntity, 'm').getMany());
    expect(new Set(viaBuilder.map((r) => r.organizationId))).toEqual(new Set([IDS.sandboxOrg]));
  });

  it('before authentication sets an organization, a request sees nothing', async () => {
    const { AgentEntity, OrganizationEntity, AuditEventEntity } = m.entities;
    expect(await inRequest(null, () => m.client.db.find(AgentEntity))).toEqual([]);
    expect(await inRequest(null, () => m.client.db.find(OrganizationEntity))).toEqual([]);
    expect(await inRequest(null, () => m.client.db.count(AuditEventEntity))).toBe(0);
  });

  it('a request cannot write into another organization, nor move a row there', async () => {
    const { IDS } = m.seed;
    const cause = (p: Promise<unknown>) => p.then(() => 'no error', (e: Error & { cause?: Error }) => e.cause?.message ?? e.message);
    expect(await cause(inRequest(IDS.demoOrg, () => m.client.db.query(`UPDATE agents SET description = 'moved' WHERE organization_id = $1`, [IDS.sandboxOrg])))).toBe('no error');
    expect(await inRequest(IDS.demoOrg, () => m.client.db.query(`SELECT count(*)::int AS n FROM agents WHERE description = 'moved'`))).toEqual([{ n: 0 }]); // matched nothing
    expect(await cause(inRequest(IDS.demoOrg, () => m.client.db.query(`UPDATE agents SET organization_id = $1 WHERE organization_id = $2`, [IDS.sandboxOrg, IDS.demoOrg])))).toMatch(/row-level security/);
    const { WebhookEntity } = m.entities;
    const template = (await m.client.db.findOneBy(WebhookEntity, { organizationId: IDS.demoOrg }))!;
    expect(await cause(inRequest(IDS.demoOrg, () => m.client.db.insert(WebhookEntity, { ...template, id: 'wh_rls_probe', organizationId: IDS.sandboxOrg })))).toMatch(/row-level security/);
    expect(await m.client.db.findOneBy(WebhookEntity, { id: 'wh_rls_probe' })).toBeNull();
  });

  it('asSystem crosses organizations, and its settings never outlive the transaction', async () => {
    const { AgentEntity } = m.entities;
    const { IDS } = m.seed;
    const total = (await m.client.db.find(AgentEntity)).length;
    const seen = await inRequest(IDS.demoOrg, async () => {
      const crossing = await m.scope.asSystem('test', () => m.client.db.find(AgentEntity));
      const after = await m.client.db.find(AgentEntity); // back in the request's organization
      const settings: { org: string | null; system: string | null }[] = await m.client.db.query(`SELECT current_setting('tv.org_id', true) AS org, current_setting('tv.system', true) AS system`);
      return { crossing: crossing.length, after: new Set(after.map((a) => a.organizationId)), settings: settings[0] };
    });
    expect(seen.crossing).toBe(total);
    expect(seen.after).toEqual(new Set([IDS.demoOrg]));
    expect(seen.settings).toEqual({ org: IDS.demoOrg, system: '' });
    // Pooled connections carry nothing over: asked directly (not through the scoped runner), every
    // connection in the pool has empty settings outside a transaction.
    const pool = (m.client.db.connection.driver as unknown as { master: { query(sql: string): Promise<{ rows: { org: string | null; system: string | null }[] }> } }).master;
    const direct = await Promise.all([1, 2, 3, 4].map(() => pool.query(`SELECT current_setting('tv.org_id', true) AS org, current_setting('tv.system', true) AS system`)));
    for (const r of direct) expect([null, '']).toContain(r.rows[0]!.org), expect([null, '']).toContain(r.rows[0]!.system);
  });
});
