import type { MigrationInterface, QueryRunner } from 'typeorm';
import { protectTable } from './1795900000000-RowLevelSecurity';

/** Organization tables created for management keys; row-level security applies to them the same way. */
export const MANAGEMENT_KEY_RLS_TABLES = ['management_keys'] as const;

/**
 * Management keys (admin SDK): an organization's own platform calls the admin API with a key
 * (tvmk_<keyId>_<secret>) instead of a person's session. The key is stored as a scrypt hash; a rotated
 * key can stay valid for a grace period. The key id is looked up before the organization is known,
 * so that lookup runs as the system, like agent keys.
 */
export class ManagementKeys1796500000000 implements MigrationInterface {
  name = 'ManagementKeys1796500000000';

  async up(qr: QueryRunner): Promise<void> {
    await qr.query(`
      CREATE TABLE management_keys (
        id text PRIMARY KEY NOT NULL,
        organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        name text NOT NULL,
        description text NOT NULL DEFAULT '',
        role text NOT NULL CHECK (role IN ('VAULT_ADMIN', 'SECURITY_ADMIN', 'DEVELOPER', 'AUDITOR')),
        permissions jsonb,
        status text NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED')),
        key_id text NOT NULL UNIQUE,
        key_hash text NOT NULL,
        issued_at timestamp(3) with time zone NOT NULL,
        last_used_at timestamp(3) with time zone,
        last_used_ip text,
        previous_key_id text UNIQUE,
        previous_key_hash text,
        previous_key_expires_at timestamp(3) with time zone,
        created_by text NOT NULL,
        created_by_name text NOT NULL,
        created_at timestamp(3) with time zone NOT NULL,
        revoked_at timestamp(3) with time zone,
        revoked_by text
      )`);
    // Names are unique among an organization's active keys.
    await qr.query(`CREATE UNIQUE INDEX management_keys_active_name ON management_keys (organization_id, lower(name)) WHERE status = 'ACTIVE'`);
    for (const table of MANAGEMENT_KEY_RLS_TABLES) await protectTable(qr, table);
  }

  async down(qr: QueryRunner): Promise<void> {
    await qr.query(`DROP TABLE management_keys`);
  }
}
