import { Client } from 'pg';

/**
 * Hardening H4a: database tests run the app as a role that doesn't own the tables, so row-level
 * security applies to everything they do, as in a deployment with DATABASE_MIGRATION_URL.
 * Migrations (and the reset) use TEST_DATABASE_URL's own role. TEST_DATABASE_APP_URL overrides the
 * app's connection; otherwise a local role `token_vault_app` (password the same) is created once.
 */
export async function useTestDatabase(url: string): Promise<void> {
  process.env.DATABASE_MIGRATION_URL = url;
  process.env.DATABASE_URL = process.env.TEST_DATABASE_APP_URL ?? (await ensureAppRole(url));
}

export const TEST_APP_ROLE = 'token_vault_app';

async function ensureAppRole(url: string): Promise<string> {
  const c = new Client({ connectionString: url });
  await c.connect();
  try {
    const { rows } = await c.query<{ d: string }>('SELECT current_database() AS d');
    await c.query(`DO $$ BEGIN
      IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '${TEST_APP_ROLE}') THEN
        CREATE ROLE ${TEST_APP_ROLE} LOGIN PASSWORD '${TEST_APP_ROLE}' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
      END IF;
    END $$`);
    await c.query(`GRANT CONNECT ON DATABASE "${rows[0]!.d.replace(/"/g, '""')}" TO ${TEST_APP_ROLE}`);
  } finally {
    await c.end();
  }
  const u = new URL(url);
  u.username = TEST_APP_ROLE;
  u.password = TEST_APP_ROLE;
  return u.toString();
}
