import type { MigrationInterface, QueryRunner } from 'typeorm';
import { protectTable } from './1795900000000-RowLevelSecurity';

/** Organization tables created by H1c; row-level security applies to them the same way. */
export const SSO_RLS_TABLES = ['sso_connections', 'sso_identities', 'sso_logins'] as const;

/**
 * Hardening H1c: single sign-on to the console with OpenID Connect.
 *  - sso_connections: one per organization (issuer, client, domains, group to role mappings). The
 *    client secret is sealed (lib/secret-box), bound to the organization.
 *  - sso_identities: which provider subject (sub) is which user, so a later sign-in with the same
 *    email but another subject is refused.
 *  - sso_logins: sign-ins in progress (state, nonce, PKCE verifier; the hash of a cookie that ties
 *    them to the browser that started them). Single use, ten minutes.
 *  - organizations.sso_only: password sign-in ends for the organization (Owners excepted).
 *  - users.sso_connection_id: the connection that created the account (it has no usable password).
 *  - sessions.sso_connection_id / sso_idp_mfa: the session came from that connection, and whether
 *    the provider's multi-factor sign-in counted as the second factor.
 */
export class Sso1796200000000 implements MigrationInterface {
  name = 'Sso1796200000000';

  async up(qr: QueryRunner): Promise<void> {
    await qr.query(`ALTER TABLE organizations ADD COLUMN sso_only boolean NOT NULL DEFAULT false`);
    await qr.query(`ALTER TABLE users ADD COLUMN sso_connection_id text`);
    await qr.query(`ALTER TABLE sessions ADD COLUMN sso_connection_id text`);
    await qr.query(`ALTER TABLE sessions ADD COLUMN sso_idp_mfa boolean NOT NULL DEFAULT false`);
    await qr.query(`CREATE INDEX sessions_sso_connection_idx ON sessions (sso_connection_id) WHERE sso_connection_id IS NOT NULL`);
    await qr.query(`
      CREATE TABLE sso_connections (
        id text PRIMARY KEY NOT NULL,
        organization_id text NOT NULL UNIQUE REFERENCES organizations(id) ON DELETE CASCADE,
        enabled boolean NOT NULL DEFAULT false,
        issuer text NOT NULL,
        client_id text NOT NULL,
        client_secret text NOT NULL,
        extra_scopes text NOT NULL DEFAULT '',
        email_domains jsonb NOT NULL DEFAULT '[]'::jsonb,
        groups_claim text NOT NULL DEFAULT 'groups',
        role_mappings jsonb NOT NULL DEFAULT '[]'::jsonb,
        default_role text CHECK (default_role IN ('OWNER', 'VAULT_ADMIN', 'SECURITY_ADMIN', 'DEVELOPER', 'AUDITOR')),
        jit_provisioning boolean NOT NULL DEFAULT false,
        trust_idp_mfa boolean NOT NULL DEFAULT false,
        require_verified_email boolean NOT NULL DEFAULT true,
        updated_by text,
        updated_by_name text,
        created_at timestamp(3) with time zone NOT NULL,
        updated_at timestamp(3) with time zone NOT NULL,
        last_sign_in_at timestamp(3) with time zone
      )`);
    await qr.query(`
      CREATE TABLE sso_identities (
        id text PRIMARY KEY NOT NULL,
        organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        connection_id text NOT NULL REFERENCES sso_connections(id) ON DELETE CASCADE,
        issuer text NOT NULL,
        subject text NOT NULL,
        user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        email text NOT NULL,
        created_at timestamp(3) with time zone NOT NULL,
        last_sign_in_at timestamp(3) with time zone NOT NULL,
        UNIQUE (connection_id, issuer, subject),
        UNIQUE (connection_id, user_id)
      )`);
    await qr.query(`
      CREATE TABLE sso_logins (
        state_hash text PRIMARY KEY NOT NULL,
        organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        connection_id text NOT NULL REFERENCES sso_connections(id) ON DELETE CASCADE,
        purpose text NOT NULL CHECK (purpose IN ('login', 'step_up')),
        browser_hash text NOT NULL,
        nonce text NOT NULL,
        code_verifier text NOT NULL,
        session_hash text,
        created_at timestamp(3) with time zone NOT NULL,
        expires_at timestamp(3) with time zone NOT NULL
      )`);
    await qr.query(`CREATE INDEX sso_logins_expires_idx ON sso_logins (expires_at)`);
    for (const table of SSO_RLS_TABLES) await protectTable(qr, table);
  }

  async down(qr: QueryRunner): Promise<void> {
    await qr.query(`DROP TABLE sso_logins`);
    await qr.query(`DROP TABLE sso_identities`);
    await qr.query(`DROP TABLE sso_connections`);
    await qr.query(`DROP INDEX sessions_sso_connection_idx`);
    await qr.query(`ALTER TABLE sessions DROP COLUMN sso_idp_mfa`);
    await qr.query(`ALTER TABLE sessions DROP COLUMN sso_connection_id`);
    await qr.query(`ALTER TABLE users DROP COLUMN sso_connection_id`);
    await qr.query(`ALTER TABLE organizations DROP COLUMN sso_only`);
  }
}
