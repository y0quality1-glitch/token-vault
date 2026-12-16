import { BaseEntity, Column, Entity, PrimaryColumn } from 'typeorm';
import { tsColumn } from './columns';

/** Table `sessions` (see the baseline migration for constraints, indexes and triggers). */
@Entity('sessions')
export class UserLoginsEntity extends BaseEntity {
  @PrimaryColumn({ name: 'token_hash', type: 'text' })
  tokenHash!: string;

  @Column({ name: 'user_id', type: 'text' })
  userId!: string;

  @Column({ name: 'organization_id', type: 'text', nullable: true })
  organizationId!: string | null;

  @tsColumn('created_at')
  createdAt!: string;

  @tsColumn('expires_at')
  expiresAt!: string;

  /** Public id (a prefix of the token hash): lists and revocation, never the token. */
  @Column({ name: 'id', type: 'text', nullable: true })
  id!: string | null;

  /** Password accepted, second factor not yet entered: only MFA routes are open. */
  @Column({ name: 'mfa_pending', type: 'boolean', default: false })
  mfaPending!: boolean;

  /** When the second factor was last entered in this session (step-up for sensitive actions). */
  @tsColumn('mfa_verified_at', true)
  mfaVerifiedAt!: string | null;

  @tsColumn('last_seen_at', true)
  lastSeenAt!: string | null;

  @Column({ name: 'source_ip', type: 'text', nullable: true })
  sourceIp!: string | null;

  @Column({ name: 'user_agent', type: 'text', nullable: true })
  userAgent!: string | null;

  /** The pending WebAuthn challenge (passkey registration or sign-in), single use. */
  @Column({ name: 'webauthn_challenge', type: 'text', nullable: true })
  webauthnChallenge!: string | null;

  @tsColumn('webauthn_challenge_expires_at', true)
  webauthnChallengeExpiresAt!: string | null;

  /** Hardening H1c: the session came from this single sign-on connection; it stays in its organization. */
  @Column({ name: 'sso_connection_id', type: 'text', nullable: true })
  ssoConnectionId!: string | null;

  /** The provider's multi-factor sign-in counted as the second factor. */
  @Column({ name: 'sso_idp_mfa', type: 'boolean', default: false })
  ssoIdpMfa!: boolean;
}
