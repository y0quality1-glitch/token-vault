import type { MigrationInterface, QueryRunner } from 'typeorm';
import { protectTable } from './1795900000000-RowLevelSecurity';

/** Organization tables created after H4a; row-level security applies to them the same way. */
export const AUDIT_ANCHOR_RLS_TABLES = ['audit_anchors'] as const;

/**
 * Hardening H4b: audit anchors. One row per anchor: an audit chain's head (seq, hash), signed with the
 * anchor key, and where it has been published outside the database (`published`).
 *  - An anchor never changes and is never deleted: a trigger rejects any UPDATE that touches
 *    anything but `published`, and every DELETE (TRUNCATE, the demo reset's, fires no row trigger);
 *    the app's role also has no DELETE or TRUNCATE on the table (src/databases/database.ts).
 *  - One anchor per chain position: several control-plane instances anchoring at once insert one row.
 */
export class AuditAnchors1796000000000 implements MigrationInterface {
  name = 'AuditAnchors1796000000000';

  async up(qr: QueryRunner): Promise<void> {
    await qr.query(`
      CREATE TABLE audit_anchors (
        id text PRIMARY KEY NOT NULL,
        organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        table_name text NOT NULL CHECK (table_name IN ('audit_events', 'access_requests')),
        seq bigint NOT NULL CHECK (seq >= 1),
        hash text NOT NULL,
        anchored_at timestamp(3) with time zone NOT NULL,
        kid text NOT NULL,
        signature text NOT NULL,
        published jsonb NOT NULL DEFAULT '{}'::jsonb,
        UNIQUE (organization_id, table_name, seq)
      )`);
    await qr.query(`
      CREATE OR REPLACE FUNCTION token_vault_audit_anchor_immutable() RETURNS trigger AS $$
      BEGIN
        IF TG_OP = 'DELETE' OR (NEW.id, NEW.organization_id, NEW.table_name, NEW.seq, NEW.hash, NEW.anchored_at, NEW.kid, NEW.signature)
             IS DISTINCT FROM (OLD.id, OLD.organization_id, OLD.table_name, OLD.seq, OLD.hash, OLD.anchored_at, OLD.kid, OLD.signature) THEN
          RAISE EXCEPTION 'audit anchors never change (% rejected)', TG_OP USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
      END;
      $$ LANGUAGE plpgsql`);
    await qr.query(`CREATE TRIGGER audit_anchors_immutable BEFORE UPDATE OR DELETE ON audit_anchors FOR EACH ROW EXECUTE FUNCTION token_vault_audit_anchor_immutable()`);
    for (const table of AUDIT_ANCHOR_RLS_TABLES) await protectTable(qr, table);
  }

  async down(qr: QueryRunner): Promise<void> {
    await qr.query(`DROP TABLE audit_anchors`);
    await qr.query(`DROP FUNCTION token_vault_audit_anchor_immutable()`);
  }
}
