import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Hardening H1b: passkeys (WebAuthn) as a second factor for console users, next to authenticator
 * apps. A passkey is a key pair held by the user's device or password manager; Token Vault stores only
 * its public key, a signature counter, and a name. Sessions keep the one pending WebAuthn challenge.
 */
export class ConsolePasskeys1795700000000 implements MigrationInterface {
  name = 'ConsolePasskeys1795700000000';

  async up(qr: QueryRunner): Promise<void> {
    await qr.query(`
      CREATE TABLE user_passkeys (
        id text PRIMARY KEY NOT NULL,
        user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name text NOT NULL,
        public_key text NOT NULL,
        counter bigint NOT NULL DEFAULT 0,
        transports jsonb NOT NULL DEFAULT '[]'::jsonb,
        device_type text NOT NULL,
        backed_up boolean NOT NULL DEFAULT false,
        aaguid text,
        created_at timestamp(3) with time zone NOT NULL,
        last_used_at timestamp(3) with time zone
      )`);
    await qr.query(`CREATE INDEX user_passkeys_user_idx ON user_passkeys (user_id)`);
    await qr.query(`
      ALTER TABLE sessions
        ADD COLUMN webauthn_challenge text,
        ADD COLUMN webauthn_challenge_expires_at timestamp(3) with time zone`);
  }

  async down(qr: QueryRunner): Promise<void> {
    await qr.query(`ALTER TABLE sessions DROP COLUMN webauthn_challenge_expires_at, DROP COLUMN webauthn_challenge`);
    await qr.query(`DROP TABLE user_passkeys`);
  }
}
