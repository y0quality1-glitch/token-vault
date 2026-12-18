import { DataSource } from 'typeorm';
import { config } from '../config';
import { ENTITIES } from '../entities';
import { Baseline1730000000000 } from './migrations/1730000000000-Baseline';
import { Secrets1795000000000 } from './migrations/1795000000000-Secrets';
import { SecretAccess1795100000000 } from './migrations/1795100000000-SecretAccess';
import { SecretLifecycle1795200000000 } from './migrations/1795200000000-SecretLifecycle';
import { SecretProviders1795300000000 } from './migrations/1795300000000-SecretProviders';
import { SecretKeysCertificates1795400000000 } from './migrations/1795400000000-SecretKeysCertificates';
import { SecretPoliciesWorkloadIdentity1795500000000 } from './migrations/1795500000000-SecretPoliciesWorkloadIdentity';
import { ConsoleMfaSessions1795600000000 } from './migrations/1795600000000-ConsoleMfaSessions';
import { ConsolePasskeys1795700000000 } from './migrations/1795700000000-ConsolePasskeys';
import { DualControlRateLimits1795800000000 } from './migrations/1795800000000-DualControlRateLimits';
import { RowLevelSecurity1795900000000 } from './migrations/1795900000000-RowLevelSecurity';
import { AuditAnchors1796000000000 } from './migrations/1796000000000-AuditAnchors';
import { Alerts1796100000000 } from './migrations/1796100000000-Alerts';
import { Sso1796200000000 } from './migrations/1796200000000-Sso';
import { KeyHygiene1796300000000 } from './migrations/1796300000000-KeyHygiene';
import { DeveloperSignIn1796400000000 } from './migrations/1796400000000-DeveloperSignIn';
import { ManagementKeys1796500000000 } from './migrations/1796500000000-ManagementKeys';

/**
 * TypeORM DataSource (template: databases/dataSource.ts). Every entity and migration is listed
 * explicitly (template fix B-04), so the esbuild bundle needs no file globbing. With
 * DATABASE_READ_URL set, plain reads go to that replica; writes and transactions to DATABASE_URL.
 * TLS validates certificates when DATABASE_SSL=require (template fix B-19).
 * `owner` connects as DATABASE_MIGRATION_URL instead (migrations, demo reset; small pool, no replica).
 */
export const getPostgresConnection = (owner = false) =>
  new DataSource({
    name: owner ? 'owner' : 'default',
    type: 'postgres',
    ...(owner ? { url: config.databaseMigrationUrl! } : config.databaseReadUrl ? { replication: { master: { url: config.databaseUrl }, slaves: [{ url: config.databaseReadUrl }] } } : { url: config.databaseUrl }),
    ssl: config.databaseSsl ? { rejectUnauthorized: true } : false,
    entities: ENTITIES,
    migrations: [Baseline1730000000000, Secrets1795000000000, SecretAccess1795100000000, SecretLifecycle1795200000000, SecretProviders1795300000000, SecretKeysCertificates1795400000000, SecretPoliciesWorkloadIdentity1795500000000, ConsoleMfaSessions1795600000000, ConsolePasskeys1795700000000, DualControlRateLimits1795800000000, RowLevelSecurity1795900000000, AuditAnchors1796000000000, Alerts1796100000000, Sso1796200000000, KeyHygiene1796300000000, DeveloperSignIn1796400000000, ManagementKeys1796500000000],
    migrationsTableName: 'tv_migrations',
    synchronize: false,
    logging: false,
    extra: { max: owner ? 2 : config.dbPoolMax, idleTimeoutMillis: 30_000, connectionTimeoutMillis: 10_000, keepAlive: true },
  });
