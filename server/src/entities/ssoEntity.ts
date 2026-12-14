import { BaseEntity, Column, Entity, PrimaryColumn } from 'typeorm';
import type { Role, SsoRoleMapping } from '@token-vault/shared';
import { tsColumn } from './columns';

/** Table `sso_connections` (hardening H1c): an organization's OpenID Connect sign-in. */
@Entity('sso_connections')
export class SsoConnectionEntity extends BaseEntity {
  @PrimaryColumn({ name: 'id', type: 'text' })
  id!: string;

  @Column({ name: 'organization_id', type: 'text' })
  organizationId!: string;

  @Column({ name: 'enabled', type: 'boolean' })
  enabled!: boolean;

  @Column({ name: 'issuer', type: 'text' })
  issuer!: string;

  @Column({ name: 'client_id', type: 'text' })
  clientId!: string;

  /** Sealed with lib/secret-box, bound to the organization. */
  @Column({ name: 'client_secret', type: 'text' })
  clientSecret!: string;

  @Column({ name: 'extra_scopes', type: 'text' })
  extraScopes!: string;

  @Column({ name: 'email_domains', type: 'jsonb' })
  emailDomains!: string[];

  @Column({ name: 'groups_claim', type: 'text' })
  groupsClaim!: string;

  @Column({ name: 'role_mappings', type: 'jsonb' })
  roleMappings!: SsoRoleMapping[];

  @Column({ name: 'default_role', type: 'text', nullable: true })
  defaultRole!: Role | null;

  @Column({ name: 'jit_provisioning', type: 'boolean' })
  jitProvisioning!: boolean;

  @Column({ name: 'trust_idp_mfa', type: 'boolean' })
  trustIdpMfa!: boolean;

  @Column({ name: 'require_verified_email', type: 'boolean' })
  requireVerifiedEmail!: boolean;

  @Column({ name: 'updated_by', type: 'text', nullable: true })
  updatedBy!: string | null;

  @Column({ name: 'updated_by_name', type: 'text', nullable: true })
  updatedByName!: string | null;

  @tsColumn('created_at')
  createdAt!: string;

  @tsColumn('updated_at')
  updatedAt!: string;

  @tsColumn('last_sign_in_at', true)
  lastSignInAt!: string | null;
}

/** Table `sso_identities` (hardening H1c): the provider subject behind a user. */
@Entity('sso_identities')
export class SsoIdentityEntity extends BaseEntity {
  @PrimaryColumn({ name: 'id', type: 'text' })
  id!: string;

  @Column({ name: 'organization_id', type: 'text' })
  organizationId!: string;

  @Column({ name: 'connection_id', type: 'text' })
  connectionId!: string;

  @Column({ name: 'issuer', type: 'text' })
  issuer!: string;

  @Column({ name: 'subject', type: 'text' })
  subject!: string;

  @Column({ name: 'user_id', type: 'text' })
  userId!: string;

  @Column({ name: 'email', type: 'text' })
  email!: string;

  @tsColumn('created_at')
  createdAt!: string;

  @tsColumn('last_sign_in_at')
  lastSignInAt!: string;
}

/** Table `sso_logins` (hardening H1c): a sign-in in progress, single use. */
@Entity('sso_logins')
export class SsoLoginEntity extends BaseEntity {
  @PrimaryColumn({ name: 'state_hash', type: 'text' })
  stateHash!: string;

  @Column({ name: 'organization_id', type: 'text' })
  organizationId!: string;

  @Column({ name: 'connection_id', type: 'text' })
  connectionId!: string;

  @Column({ name: 'purpose', type: 'text' })
  purpose!: 'login' | 'step_up';

  @Column({ name: 'browser_hash', type: 'text' })
  browserHash!: string;

  @Column({ name: 'nonce', type: 'text' })
  nonce!: string;

  /** Sealed with lib/secret-box. */
  @Column({ name: 'code_verifier', type: 'text' })
  codeVerifier!: string;

  /** Step-up: the session it confirms (token hash). */
  @Column({ name: 'session_hash', type: 'text', nullable: true })
  sessionHash!: string | null;

  @tsColumn('created_at')
  createdAt!: string;

  @tsColumn('expires_at')
  expiresAt!: string;
}
