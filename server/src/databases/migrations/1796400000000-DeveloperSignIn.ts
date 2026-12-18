import type { MigrationInterface, QueryRunner } from 'typeorm';
import { protectTable } from './1795900000000-RowLevelSecurity';

/** Organization tables created by H6b; row-level security applies to them the same way. */
export const DEVELOPER_SIGN_IN_RLS_TABLES = ['developer_sessions', 'device_sign_ins'] as const;

/**
 * Hardening H6b: developer sign-in (device authorization grant).
 *  - agents.developer_sign_in: people who may use the agent can sign in as it from their own tools.
 *  - organizations.developer_session_hours: how long a developer session lasts after sign-in.
 *  - device_sign_ins: sign-ins in progress. No organization until someone approves one, so only
 *    system lookups (by device code or user code) see a pending row.
 *  - developer_sessions: one per approved sign-in; hashed access and refresh tokens.
 */
export class DeveloperSignIn1796400000000 implements MigrationInterface {
  name = 'DeveloperSignIn1796400000000';

  async up(qr: QueryRunner): Promise<void> {
    await qr.query(`ALTER TABLE agents ADD COLUMN developer_sign_in boolean NOT NULL DEFAULT false`);
    await qr.query(`ALTER TABLE organizations ADD COLUMN developer_session_hours integer NOT NULL DEFAULT 12`);
    await qr.query(`
      CREATE TABLE device_sign_ins (
        id text PRIMARY KEY NOT NULL,
        organization_id text REFERENCES organizations(id) ON DELETE CASCADE,
        device_code_id text NOT NULL UNIQUE,
        device_code_hash text NOT NULL,
        user_code text NOT NULL,
        client_name text NOT NULL,
        client_ip text NOT NULL,
        status text NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'USED', 'EXPIRED')),
        user_id text REFERENCES users(id),
        agent_id text REFERENCES agents(id),
        session_id text,
        decided_at timestamp(3) with time zone,
        last_polled_at timestamp(3) with time zone,
        created_at timestamp(3) with time zone NOT NULL,
        expires_at timestamp(3) with time zone NOT NULL
      )`);
    // A user code names one pending sign-in at a time.
    await qr.query(`CREATE UNIQUE INDEX device_sign_ins_pending_code ON device_sign_ins (user_code) WHERE status = 'PENDING'`);
    await qr.query(`
      CREATE TABLE developer_sessions (
        id text PRIMARY KEY NOT NULL,
        organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        user_id text NOT NULL REFERENCES users(id),
        agent_id text NOT NULL REFERENCES agents(id),
        key_id text NOT NULL UNIQUE,
        access_hash text NOT NULL,
        access_expires_at timestamp(3) with time zone NOT NULL,
        refresh_hash text NOT NULL,
        client_name text NOT NULL,
        created_ip text NOT NULL,
        created_at timestamp(3) with time zone NOT NULL,
        expires_at timestamp(3) with time zone NOT NULL,
        last_used_at timestamp(3) with time zone,
        last_used_ip text,
        revoked_at timestamp(3) with time zone,
        revoked_by text,
        revocation_reason text
      )`);
    await qr.query(`CREATE INDEX developer_sessions_agent ON developer_sessions (organization_id, agent_id) WHERE revoked_at IS NULL`);
    await qr.query(`CREATE INDEX developer_sessions_user ON developer_sessions (organization_id, user_id) WHERE revoked_at IS NULL`);
    for (const table of DEVELOPER_SIGN_IN_RLS_TABLES) await protectTable(qr, table);
  }

  async down(qr: QueryRunner): Promise<void> {
    await qr.query(`DROP TABLE developer_sessions`);
    await qr.query(`DROP TABLE device_sign_ins`);
    await qr.query(`ALTER TABLE organizations DROP COLUMN developer_session_hours`);
    await qr.query(`ALTER TABLE agents DROP COLUMN developer_sign_in`);
  }
}
