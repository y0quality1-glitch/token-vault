import { BaseEntity, Column, Entity, PrimaryColumn } from 'typeorm';
import type { WorkloadBinding, WorkloadIdentityKind } from '@token-vault/shared';
import { tsColumn } from './columns';

/**
 * Table `workload_identities` (spec 4.9.15): an issuer of workload tokens the organization trusts
 * (Kubernetes service accounts, GitHub Actions, cloud OIDC), its public keys (a pasted JWKS or a
 * JWKS address), and the bindings that map a verified token to an agent.
 */
@Entity('workload_identities')
export class WorkloadIdentityEntity extends BaseEntity {
  @PrimaryColumn({ name: 'id', type: 'text' })
  id!: string;

  @Column({ name: 'organization_id', type: 'text' })
  organizationId!: string;

  @Column({ name: 'name', type: 'text' })
  name!: string;

  @Column({ name: 'kind', type: 'text' })
  kind!: WorkloadIdentityKind;

  @Column({ name: 'issuer', type: 'text' })
  issuer!: string;

  @Column({ name: 'audience', type: 'text' })
  audience!: string;

  @Column({ name: 'jwks', type: 'text', nullable: true })
  jwks!: string | null;

  @Column({ name: 'jwks_url', type: 'text', nullable: true })
  jwksUrl!: string | null;

  @Column({ name: 'max_token_lifetime_seconds', type: 'integer' })
  maxTokenLifetimeSeconds!: number;

  @Column({ name: 'session_ttl_seconds', type: 'integer' })
  sessionTtlSeconds!: number;

  @Column({ name: 'bindings', type: 'jsonb' })
  bindings!: WorkloadBinding[];

  @Column({ name: 'enabled', type: 'boolean' })
  enabled!: boolean;

  @Column({ name: 'created_by', type: 'text' })
  createdBy!: string;

  @Column({ name: 'created_by_name', type: 'text' })
  createdByName!: string;

  @tsColumn('created_at')
  createdAt!: string;

  @tsColumn('updated_at')
  updatedAt!: string;

  @tsColumn('last_used_at', true)
  lastUsedAt!: string | null;
}

/**
 * Table `workload_sessions`: a short-lived agent credential (`tvws_<key id>_<secret>`, scrypt hash
 * stored) issued for a verified workload token. Revoked with its identity or binding.
 */
@Entity('workload_sessions')
export class WorkloadSessionEntity extends BaseEntity {
  @PrimaryColumn({ name: 'id', type: 'text' })
  id!: string;

  @Column({ name: 'organization_id', type: 'text' })
  organizationId!: string;

  @Column({ name: 'identity_id', type: 'text' })
  identityId!: string;

  @Column({ name: 'agent_id', type: 'text' })
  agentId!: string;

  @Column({ name: 'key_id', type: 'text' })
  keyId!: string;

  @Column({ name: 'credential_hash', type: 'text' })
  credentialHash!: string;

  @Column({ name: 'subject', type: 'text' })
  subject!: string;

  @Column({ name: 'binding', type: 'jsonb' })
  binding!: WorkloadBinding;

  @Column({ name: 'source_ip', type: 'text' })
  sourceIp!: string;

  @tsColumn('created_at')
  createdAt!: string;

  @tsColumn('expires_at')
  expiresAt!: string;

  @tsColumn('revoked_at', true)
  revokedAt!: string | null;

  @Column({ name: 'revocation_reason', type: 'text', nullable: true })
  revocationReason!: string | null;
}
