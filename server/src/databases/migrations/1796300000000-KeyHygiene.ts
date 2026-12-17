import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Hardening H6a: agent API key hygiene.
 *  - agents.credential_last_used_at / credential_last_used_ip: the last use of the current key, and
 *    the address it came from. Backfilled from last_access_at where that falls after the key was issued
 *    (the best record there is of the current key's use).
 * The rules themselves (maximum age, unused days, enforcement) live in organizations.alert_settings.
 */
export class KeyHygiene1796300000000 implements MigrationInterface {
  name = 'KeyHygiene1796300000000';

  async up(qr: QueryRunner): Promise<void> {
    await qr.query(`ALTER TABLE agents ADD COLUMN credential_last_used_at timestamp(3) with time zone`);
    await qr.query(`ALTER TABLE agents ADD COLUMN credential_last_used_ip text`);
    await qr.query(`UPDATE agents SET credential_last_used_at = last_access_at WHERE last_access_at IS NOT NULL AND last_access_at >= credential_issued_at`);
  }

  async down(qr: QueryRunner): Promise<void> {
    await qr.query(`ALTER TABLE agents DROP COLUMN credential_last_used_ip`);
    await qr.query(`ALTER TABLE agents DROP COLUMN credential_last_used_at`);
  }
}
