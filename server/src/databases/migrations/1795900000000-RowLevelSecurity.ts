import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Hardening H4a: row-level security on every table that belongs to an organization. A row is
 * visible and writable only in a transaction that states its organization (tv.org_id) or a system
 * reason (tv.system); see src/databases/scope.ts. FORCE applies the policies to the tables' owner
 * too, so a deployment with one database role is covered; superusers and BYPASSRLS roles are not.
 *
 * Left out on purpose: users, their passkeys and their sign-in sessions (they belong to a person and
 * are looked up before any organization is known), login throttling, rate-limit counters and the
 * provider catalog state (not organization data).
 * A test fails when a table with an organization_id column is missing from this list.
 */
export const RLS_TABLES = [
  'access_requests',
  'admin_approvals',
  'agents',
  'audit_events',
  'certificate_requests',
  'custom_secret_types',
  'delegations',
  'grant_requests',
  'grants',
  'integrations',
  'notification_channels',
  'notification_deliveries',
  'oauth_pending',
  'operation_approvals',
  'organization_members',
  'policies',
  'rotation_jobs',
  'secret_access_grants',
  'secret_export_requests',
  'secret_leases',
  'secret_policies',
  'secret_retrieval_approvals',
  'secret_versions',
  'secrets',
  'slack_settings',
  'user_issuers',
  'webhooks',
  'workload_identities',
  'workload_sessions',
] as const;

const allowed = (column: string) => `current_setting('tv.system', true) <> '' OR ${column} = current_setting('tv.org_id', true)`;

/** The organization policy on one table (later migrations use it for their new tables). */
export async function protectTable(qr: QueryRunner, table: string, column = 'organization_id'): Promise<void> {
  await qr.query(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`);
  await qr.query(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`);
  await qr.query(`CREATE POLICY tv_organization ON ${table} USING (${allowed(column)}) WITH CHECK (${allowed(column)})`);
}

export class RowLevelSecurity1795900000000 implements MigrationInterface {
  name = 'RowLevelSecurity1795900000000';

  async up(qr: QueryRunner): Promise<void> {
    for (const [table, column] of [...RLS_TABLES.map((t) => [t, 'organization_id']), ['organizations', 'id']]) await protectTable(qr, table!, column);
  }

  async down(qr: QueryRunner): Promise<void> {
    for (const table of [...RLS_TABLES, 'organizations']) {
      await qr.query(`DROP POLICY IF EXISTS tv_organization ON ${table}`);
      await qr.query(`ALTER TABLE ${table} NO FORCE ROW LEVEL SECURITY`);
      await qr.query(`ALTER TABLE ${table} DISABLE ROW LEVEL SECURITY`);
    }
  }
}
