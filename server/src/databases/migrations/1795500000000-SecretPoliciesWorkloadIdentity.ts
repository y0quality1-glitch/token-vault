import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Secret Management, phase 8 (spec 4.9.9, 4.9.15):
 *  - policies.target: a policy applies to integration requests (as before) or to agent requests
 *    for secrets (retrieve, lease, key operations), with conditions on the secret and request;
 *  - secret_retrieval_approvals.policy_id: the secret policy that held a request (null: the grant);
 *  - workload_identities: issuers of workload tokens (Kubernetes service accounts, GitHub Actions,
 *    cloud OIDC) the organization trusts, with the bindings that map a token to an agent;
 *  - workload_sessions: short-lived agent credentials issued for a verified workload token.
 */
export class SecretPoliciesWorkloadIdentity1795500000000 implements MigrationInterface {
  name = 'SecretPoliciesWorkloadIdentity1795500000000';

  async up(qr: QueryRunner): Promise<void> {
    await qr.query(`ALTER TABLE policies ADD COLUMN target text NOT NULL DEFAULT 'integration' CONSTRAINT policies_target_check CHECK (target IN ('integration', 'secret'))`);
    await qr.query(`CREATE INDEX policies_org_target_idx ON policies (organization_id, target)`);
    await qr.query(`ALTER TABLE secret_retrieval_approvals ADD COLUMN policy_id text`);
    await qr.query(`
      CREATE TABLE workload_identities (
        id text PRIMARY KEY NOT NULL,
        organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        name text NOT NULL,
        kind text NOT NULL CHECK (kind IN ('kubernetes', 'github_actions', 'oidc')),
        issuer text NOT NULL,
        audience text NOT NULL,
        jwks text,
        jwks_url text,
        max_token_lifetime_seconds integer NOT NULL DEFAULT 86400,
        session_ttl_seconds integer NOT NULL DEFAULT 900,
        bindings jsonb NOT NULL DEFAULT '[]'::jsonb,
        enabled boolean NOT NULL DEFAULT true,
        created_by text NOT NULL,
        created_by_name text NOT NULL,
        created_at timestamp(3) with time zone NOT NULL,
        updated_at timestamp(3) with time zone NOT NULL,
        last_used_at timestamp(3) with time zone,
        CONSTRAINT workload_identities_keys_check CHECK (jwks IS NOT NULL OR jwks_url IS NOT NULL)
      )`);
    await qr.query(`CREATE UNIQUE INDEX workload_identities_org_issuer_aud_uq ON workload_identities (organization_id, issuer, audience)`);
    await qr.query(`CREATE INDEX workload_identities_issuer_idx ON workload_identities (issuer)`);
    await qr.query(`
      CREATE TABLE workload_sessions (
        id text PRIMARY KEY NOT NULL,
        organization_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        identity_id text NOT NULL REFERENCES workload_identities(id) ON DELETE CASCADE,
        agent_id text NOT NULL REFERENCES agents(id),
        key_id text NOT NULL UNIQUE,
        credential_hash text NOT NULL,
        subject text NOT NULL,
        binding jsonb NOT NULL,
        source_ip text NOT NULL,
        created_at timestamp(3) with time zone NOT NULL,
        expires_at timestamp(3) with time zone NOT NULL,
        revoked_at timestamp(3) with time zone,
        revocation_reason text
      )`);
    await qr.query(`CREATE INDEX workload_sessions_identity_idx ON workload_sessions (identity_id, created_at DESC)`);
    await qr.query(`CREATE INDEX workload_sessions_agent_idx ON workload_sessions (agent_id)`);
    await qr.query(`CREATE INDEX workload_sessions_expiry_idx ON workload_sessions (expires_at)`);
  }

  async down(qr: QueryRunner): Promise<void> {
    await qr.query(`DROP TABLE workload_sessions`);
    await qr.query(`DROP TABLE workload_identities`);
    await qr.query(`ALTER TABLE secret_retrieval_approvals DROP COLUMN policy_id`);
    await qr.query(`DROP INDEX policies_org_target_idx`);
    await qr.query(`ALTER TABLE policies DROP COLUMN target`);
  }
}
