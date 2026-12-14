import { BaseEntity, Column, Entity, PrimaryColumn } from 'typeorm';
import { tsColumn } from './columns';

/** Table `users` (see the baseline migration for constraints, indexes and triggers). */
@Entity('users')
export class UserEntity extends BaseEntity {
  @PrimaryColumn({ name: 'id', type: 'text' })
  id!: string;

  @Column({ name: 'email', type: 'text', unique: true })
  email!: string;

  @Column({ name: 'password_hash', type: 'text' })
  passwordHash!: string;

  @Column({ name: 'full_name', type: 'text' })
  fullName!: string;

  @Column({ name: 'status', type: 'text' })
  status!: 'ACTIVE' | 'DISABLED';

  @tsColumn('created_at')
  createdAt!: string;

  /** Hardening H1a: TOTP secret, sealed with the settings key and bound to this user (never returned). */
  @Column({ name: 'mfa_totp_secret', type: 'text', nullable: true })
  mfaTotpSecret!: string | null;

  /** A secret being enrolled, until the first code confirms it. */
  @Column({ name: 'mfa_totp_pending', type: 'text', nullable: true })
  mfaTotpPending!: string | null;

  @tsColumn('mfa_enabled_at', true)
  mfaEnabledAt!: string | null;

  /** The last accepted TOTP time step: a code is accepted once. */
  @Column({ name: 'mfa_last_step', type: 'bigint', nullable: true, transformer: { to: (v: number | null) => v, from: (v: string | null) => (v == null ? null : Number(v)) } })
  mfaLastStep!: number | null;

  /** One-time recovery codes: SHA-256 hashes, with when each was used. */
  @Column({ name: 'mfa_recovery_codes', type: 'jsonb', default: () => "'[]'::jsonb" })
  mfaRecoveryCodes!: { hash: string; usedAt: string | null }[];

  /** Hardening H1c: the single sign-on connection that created this account (no usable password). */
  @Column({ name: 'sso_connection_id', type: 'text', nullable: true })
  ssoConnectionId!: string | null;

  @tsColumn('password_changed_at', true)
  passwordChangedAt!: string | null;
}
