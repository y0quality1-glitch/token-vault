import type { DataSource, EntityManager } from 'typeorm';
import { databaseError } from '@token-vault/shared';
import { config } from '../config';
import { getPostgresConnection } from './dataSource';
import { installScopedQueries } from './scope';

/** Tables the app may read and append to, but never change (append-only triggers back this up). */
const APPEND_ONLY = ['audit_events', 'access_requests'];
/** Rows the app may update (a column at a time, the trigger allows which) but never delete (H4b). */
const NEVER_DELETED = ['audit_anchors'];

/** Whether row-level security applies to the app's database role (hardening H4a). */
export interface RlsStatus {
  role: string;
  /** enforced: a role that doesn't own the tables; owner: the owner (FORCE applies, but it could turn RLS off); bypassed: superuser or BYPASSRLS. */
  mode: 'enforced' | 'owner' | 'bypassed';
}

/**
 * Database singleton (template: databases/database.ts): connect once, run migrations, raw
 * queries and transactions. Connecting and migrating are awaited before the server listens
 * (template fix B-06). With DATABASE_MIGRATION_URL set, migrations and the demo reset use that
 * (owner) connection, and the app's role is granted only what it needs (H4a).
 */
class AppDatabase {
  private static instance: AppDatabase;
  private postgresConnection: DataSource | null = null;
  private ownerConnection: DataSource | null = null;
  rls: RlsStatus | null = null;

  static getInstance(): AppDatabase {
    if (!AppDatabase.instance) AppDatabase.instance = new AppDatabase();
    return AppDatabase.instance;
  }

  async connectToDB(): Promise<void> {
    if (this.postgresConnection?.isInitialized) return;
    installScopedQueries();
    const ds = getPostgresConnection();
    try {
      await ds.initialize();
    } catch (e) {
      throw databaseError(e, config.databaseUrl);
    }
    this.postgresConnection = ds;
  }

  /** The owner connection (DATABASE_MIGRATION_URL), or the app's own when there is one role. */
  async owner(): Promise<DataSource> {
    if (!config.databaseMigrationUrl) return this.dataSource;
    if (!this.ownerConnection?.isInitialized) {
      const ds = getPostgresConnection(true);
      try {
        await ds.initialize();
      } catch (e) {
        throw databaseError(e, config.databaseMigrationUrl);
      }
      this.ownerConnection = ds;
    }
    return this.ownerConnection;
  }

  /** Applies pending migrations, each in its own transaction, then the app role's grants. Returns their names. */
  async runMigrations(): Promise<string[]> {
    const owner = await this.owner();
    const ran = await owner.runMigrations({ transaction: 'each' });
    if (owner !== this.dataSource) await this.grantAppRole(owner);
    this.rls = await this.checkRls();
    return ran.map((m) => m.name);
  }

  /** The app's role: read and write rows, append to the audit tables; no TRUNCATE, no DDL, no migrations table. */
  private async grantAppRole(owner: DataSource): Promise<void> {
    const [{ role }]: { role: string }[] = await this.dataSource.query('SELECT current_user AS role');
    const [{ me }]: { me: string }[] = await owner.query('SELECT current_user AS me');
    if (role === me) return;
    const r = `"${role.replace(/"/g, '""')}"`;
    await owner.transaction(async (tx) => {
      await tx.query(`GRANT USAGE ON SCHEMA public TO ${r}`);
      await tx.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${r}`);
      await tx.query(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${r}`);
      await tx.query(`REVOKE UPDATE, DELETE, TRUNCATE ON ${APPEND_ONLY.join(', ')} FROM ${r}`);
      await tx.query(`REVOKE DELETE, TRUNCATE ON ${NEVER_DELETED.join(', ')} FROM ${r}`);
      await tx.query(`REVOKE ALL ON tv_migrations FROM ${r}`);
    });
  }

  private async checkRls(): Promise<RlsStatus> {
    const [row]: { role: string; bypass: boolean; owns: boolean }[] = await this.dataSource.query(
      `SELECT current_user AS role, (r.rolsuper OR r.rolbypassrls) AS bypass,
              EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 'agents' AND tableowner = current_user) AS owns
       FROM pg_roles r WHERE r.rolname = current_user`,
    );
    const status: RlsStatus = { role: row.role, mode: row.bypass ? 'bypassed' : row.owns ? 'owner' : 'enforced' };
    if (status.mode === 'bypassed') {
      const msg = `[api] row-level security is NOT enforced: database role "${status.role}" is a superuser or has BYPASSRLS. Connect as a role without them (DATABASE_URL), and run migrations as the owner (DATABASE_MIGRATION_URL); see docs/DEPLOYMENT.md.`;
      if (config.isProduction && !config.allowRlsBypass) throw new Error(`${msg} (ALLOW_DATABASE_RLS_BYPASS=true starts anyway.)`);
      console.warn(msg);
    } else if (status.mode === 'owner') {
      console.warn(`[api] row-level security applies, but database role "${status.role}" owns the tables and could turn it off. Use a separate role for the app (DATABASE_URL) and the owner for migrations (DATABASE_MIGRATION_URL).`);
    }
    return status;
  }

  get dataSource(): DataSource {
    if (!this.postgresConnection?.isInitialized) throw new Error('Database connection not established');
    return this.postgresConnection;
  }

  get manager(): EntityManager {
    return this.dataSource.manager;
  }

  async executeExternalQuery<T = unknown>(query: string, params: unknown[] = []): Promise<T> {
    return this.manager.query(query, params);
  }

  async executeInTransaction<T>(callback: (manager: EntityManager) => Promise<T>): Promise<T> {
    return this.dataSource.transaction(callback);
  }

  /** A transaction as the tables' owner (demo reset and tamper demonstration only). */
  async executeAsOwner<T>(callback: (manager: EntityManager) => Promise<T>): Promise<T> {
    return (await this.owner()).transaction(callback);
  }

  async close(): Promise<void> {
    if (this.ownerConnection?.isInitialized) await this.ownerConnection.destroy();
    if (this.postgresConnection?.isInitialized) await this.postgresConnection.destroy();
    this.ownerConnection = null;
    this.postgresConnection = null;
  }
}

export default AppDatabase;
