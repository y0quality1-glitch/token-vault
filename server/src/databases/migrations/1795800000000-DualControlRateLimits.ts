import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Hardening H3:
 *  - organizations.dual_control: the sensitive admin actions that need a second person's approval;
 *  - admin_approvals: one held admin action (the exact request, who asked, who decided), usable once;
 *  - rate_limits: fixed-window counters shared by every control-plane instance (admin API per address,
 *    agent authentication failures per address, workload sign-ins per address).
 */
export class DualControlRateLimits1795800000000 implements MigrationInterface {
  name = 'DualControlRateLimits1795800000000';

  async up(qr: QueryRunner): Promise<void> {
    await qr.query(`ALTER TABLE organizations ADD COLUMN dual_control jsonb NOT NULL DEFAULT '[]'::jsonb`);
    await qr.query(`
      CREATE TABLE admin_approvals (
        id text PRIMARY KEY NOT NULL,
        organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        kind text NOT NULL,
        method text NOT NULL,
        path text NOT NULL,
        body jsonb NOT NULL,
        body_digest text NOT NULL,
        summary text NOT NULL,
        status text NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'USED', 'CANCELLED')),
        requested_by text NOT NULL,
        requested_by_name text NOT NULL,
        requested_at timestamp(3) with time zone NOT NULL,
        expires_at timestamp(3) with time zone NOT NULL,
        decided_by text,
        decided_by_name text,
        decided_at timestamp(3) with time zone,
        note text NOT NULL DEFAULT '',
        used_at timestamp(3) with time zone
      )`);
    await qr.query(`CREATE INDEX admin_approvals_org_idx ON admin_approvals (organization_id, requested_at DESC)`);
    await qr.query(`
      CREATE TABLE rate_limits (
        key text NOT NULL,
        window_start timestamp(3) with time zone NOT NULL,
        count integer NOT NULL,
        PRIMARY KEY (key, window_start)
      )`);
    await qr.query(`CREATE INDEX rate_limits_window_idx ON rate_limits (window_start)`);
  }

  async down(qr: QueryRunner): Promise<void> {
    await qr.query(`DROP TABLE rate_limits`);
    await qr.query(`DROP TABLE admin_approvals`);
    await qr.query(`ALTER TABLE organizations DROP COLUMN dual_control`);
  }
}
