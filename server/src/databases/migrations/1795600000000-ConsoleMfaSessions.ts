import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Hardening H1a: multi-factor sign-in for console users, stricter sessions, shared sign-in throttling.
 *  - users: a TOTP secret (sealed with the settings key, bound to the user), when MFA was enabled, the
 *    last accepted time step (no code is accepted twice), hashed one-time recovery codes, and when the
 *    password last changed;
 *  - sessions: a public id, whether the second factor is still pending, when it was last verified
 *    (step-up for sensitive actions), last activity (idle timeout), and where the session came from;
 *  - organizations: who must use MFA (off, admins, all) and the idle timeout;
 *  - login_throttle: failed sign-ins per email and per address, shared by every instance.
 */
export class ConsoleMfaSessions1795600000000 implements MigrationInterface {
  name = 'ConsoleMfaSessions1795600000000';

  async up(qr: QueryRunner): Promise<void> {
    await qr.query(`
      ALTER TABLE users
        ADD COLUMN mfa_totp_secret text,
        ADD COLUMN mfa_totp_pending text,
        ADD COLUMN mfa_enabled_at timestamp(3) with time zone,
        ADD COLUMN mfa_last_step bigint,
        ADD COLUMN mfa_recovery_codes jsonb NOT NULL DEFAULT '[]'::jsonb,
        ADD COLUMN password_changed_at timestamp(3) with time zone`);
    await qr.query(`
      ALTER TABLE sessions
        ADD COLUMN id text,
        ADD COLUMN mfa_pending boolean NOT NULL DEFAULT false,
        ADD COLUMN mfa_verified_at timestamp(3) with time zone,
        ADD COLUMN last_seen_at timestamp(3) with time zone,
        ADD COLUMN source_ip text,
        ADD COLUMN user_agent text`);
    await qr.query(`UPDATE sessions SET id = substr(token_hash, 1, 16), last_seen_at = created_at WHERE id IS NULL`);
    await qr.query(`CREATE INDEX sessions_user_idx ON sessions (user_id)`);
    await qr.query(`
      ALTER TABLE organizations
        ADD COLUMN mfa_requirement text NOT NULL DEFAULT 'off' CONSTRAINT organizations_mfa_requirement_check CHECK (mfa_requirement IN ('off', 'admins', 'all')),
        ADD COLUMN session_idle_minutes integer NOT NULL DEFAULT 30 CONSTRAINT organizations_session_idle_check CHECK (session_idle_minutes BETWEEN 5 AND 480)`);
    await qr.query(`
      CREATE TABLE login_throttle (
        key text PRIMARY KEY NOT NULL,
        failures integer NOT NULL DEFAULT 0,
        locked_until timestamp(3) with time zone,
        updated_at timestamp(3) with time zone NOT NULL
      )`);
  }

  async down(qr: QueryRunner): Promise<void> {
    await qr.query(`DROP TABLE login_throttle`);
    await qr.query(`ALTER TABLE organizations DROP COLUMN session_idle_minutes, DROP COLUMN mfa_requirement`);
    await qr.query(`DROP INDEX sessions_user_idx`);
    await qr.query(`ALTER TABLE sessions DROP COLUMN user_agent, DROP COLUMN source_ip, DROP COLUMN last_seen_at, DROP COLUMN mfa_verified_at, DROP COLUMN mfa_pending, DROP COLUMN id`);
    await qr.query(`ALTER TABLE users DROP COLUMN password_changed_at, DROP COLUMN mfa_recovery_codes, DROP COLUMN mfa_last_step, DROP COLUMN mfa_enabled_at, DROP COLUMN mfa_totp_pending, DROP COLUMN mfa_totp_secret`);
  }
}
