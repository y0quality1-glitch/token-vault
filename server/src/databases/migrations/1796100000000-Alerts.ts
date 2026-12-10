import type { MigrationInterface, QueryRunner } from 'typeorm';
import { protectTable } from './1795900000000-RowLevelSecurity';

/** Organization tables created by H4c; row-level security applies to them the same way. */
export const ALERT_RLS_TABLES = ['alerts', 'siem_readers'] as const;

/**
 * Hardening H4c: alerts on unusual agent activity, and SIEM readers.
 *  - organizations.alert_settings: the rules' settings and working hours (defaults fill the gaps).
 *  - organizations.alerts_scanned_until: how far the alert job has read the audit stream.
 *  - alerts: one row per alert. `dedupe_key` makes raising idempotent across instances and runs.
 *  - siem_readers: credentials a SIEM pulls the audit stream with (scrypt hash; key id for lookup).
 */
export class Alerts1796100000000 implements MigrationInterface {
  name = 'Alerts1796100000000';

  async up(qr: QueryRunner): Promise<void> {
    await qr.query(`ALTER TABLE organizations ADD COLUMN alert_settings jsonb NOT NULL DEFAULT '{}'::jsonb`);
    await qr.query(`ALTER TABLE organizations ADD COLUMN alerts_scanned_until timestamp(3) with time zone`);
    await qr.query(`
      CREATE TABLE alerts (
        id text PRIMARY KEY NOT NULL,
        organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        rule text NOT NULL,
        severity text NOT NULL CHECK (severity IN ('warning', 'critical')),
        status text NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED')),
        subject_type text NOT NULL,
        subject_id text NOT NULL,
        subject_name text NOT NULL,
        title text NOT NULL,
        detail text NOT NULL,
        evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
        window_start timestamp(3) with time zone NOT NULL,
        window_end timestamp(3) with time zone NOT NULL,
        dedupe_key text NOT NULL,
        agent_paused boolean NOT NULL DEFAULT false,
        created_at timestamp(3) with time zone NOT NULL,
        acknowledged_by text,
        acknowledged_by_name text,
        acknowledged_at timestamp(3) with time zone,
        resolved_by text,
        resolved_by_name text,
        resolved_at timestamp(3) with time zone,
        note text NOT NULL DEFAULT '',
        UNIQUE (organization_id, dedupe_key)
      )`);
    await qr.query(`CREATE INDEX alerts_org_created_idx ON alerts (organization_id, created_at)`);
    await qr.query(`CREATE INDEX alerts_org_subject_idx ON alerts (organization_id, subject_id, rule, created_at)`);
    await qr.query(`
      CREATE TABLE siem_readers (
        id text PRIMARY KEY NOT NULL,
        organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        name text NOT NULL,
        key_id text NOT NULL UNIQUE,
        key_hash text NOT NULL,
        created_by text NOT NULL,
        created_by_name text NOT NULL,
        created_at timestamp(3) with time zone NOT NULL,
        last_used_at timestamp(3) with time zone,
        revoked_at timestamp(3) with time zone,
        revoked_by text
      )`);
    for (const table of ALERT_RLS_TABLES) await protectTable(qr, table);
  }

  async down(qr: QueryRunner): Promise<void> {
    await qr.query(`DROP TABLE siem_readers`);
    await qr.query(`DROP TABLE alerts`);
    await qr.query(`ALTER TABLE organizations DROP COLUMN alerts_scanned_until`);
    await qr.query(`ALTER TABLE organizations DROP COLUMN alert_settings`);
  }
}
