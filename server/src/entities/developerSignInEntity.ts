import { BaseEntity, Column, Entity, PrimaryColumn } from 'typeorm';
import type { DeviceSignInStatus } from '@token-vault/shared';
import { tsColumn } from './columns';

/**
 * Hardening H6b: a device sign-in in progress (RFC 8628). Started by a tool with no organization;
 * the person who approves it in the console sets the organization, themselves and the agent.
 * The device code is stored as a hash; the user code is short and typed by hand, so it is valid
 * only while PENDING and for ten minutes.
 */
@Entity('device_sign_ins')
export class DeviceSignInEntity extends BaseEntity {
  @PrimaryColumn({ name: 'id', type: 'text' })
  id!: string;

  /** Null until approved. */
  @Column({ name: 'organization_id', type: 'text', nullable: true })
  organizationId!: string | null;

  /** Public part of the device code (lookup); the whole code is checked against device_code_hash. */
  @Column({ name: 'device_code_id', type: 'text', unique: true })
  deviceCodeId!: string;

  @Column({ name: 'device_code_hash', type: 'text' })
  deviceCodeHash!: string;

  @Column({ name: 'user_code', type: 'text' })
  userCode!: string;

  @Column({ name: 'client_name', type: 'text' })
  clientName!: string;

  @Column({ name: 'client_ip', type: 'text' })
  clientIp!: string;

  @Column({ name: 'status', type: 'text' })
  status!: DeviceSignInStatus;

  @Column({ name: 'user_id', type: 'text', nullable: true })
  userId!: string | null;

  @Column({ name: 'agent_id', type: 'text', nullable: true })
  agentId!: string | null;

  @Column({ name: 'session_id', type: 'text', nullable: true })
  sessionId!: string | null;

  @tsColumn('decided_at', true)
  decidedAt!: string | null;

  @tsColumn('last_polled_at', true)
  lastPolledAt!: string | null;

  @tsColumn('created_at')
  createdAt!: string;

  @tsColumn('expires_at')
  expiresAt!: string;
}

/**
 * A developer session: a tool acting as an agent on behalf of a person. One row per sign-in; the
 * access token (tvus_) is replaced on each refresh, the refresh token (tvur_) lasts for the session.
 * Both share the key id; only their hashes are stored.
 */
@Entity('developer_sessions')
export class DeveloperSessionEntity extends BaseEntity {
  @PrimaryColumn({ name: 'id', type: 'text' })
  id!: string;

  @Column({ name: 'organization_id', type: 'text' })
  organizationId!: string;

  @Column({ name: 'user_id', type: 'text' })
  userId!: string;

  @Column({ name: 'agent_id', type: 'text' })
  agentId!: string;

  @Column({ name: 'key_id', type: 'text', unique: true })
  keyId!: string;

  @Column({ name: 'access_hash', type: 'text' })
  accessHash!: string;

  @tsColumn('access_expires_at')
  accessExpiresAt!: string;

  @Column({ name: 'refresh_hash', type: 'text' })
  refreshHash!: string;

  @Column({ name: 'client_name', type: 'text' })
  clientName!: string;

  @Column({ name: 'created_ip', type: 'text' })
  createdIp!: string;

  @tsColumn('created_at')
  createdAt!: string;

  /** The session's absolute end (the organization's developer session length after sign-in). */
  @tsColumn('expires_at')
  expiresAt!: string;

  @tsColumn('last_used_at', true)
  lastUsedAt!: string | null;

  @Column({ name: 'last_used_ip', type: 'text', nullable: true })
  lastUsedIp!: string | null;

  @tsColumn('revoked_at', true)
  revokedAt!: string | null;

  @Column({ name: 'revoked_by', type: 'text', nullable: true })
  revokedBy!: string | null;

  @Column({ name: 'revocation_reason', type: 'text', nullable: true })
  revocationReason!: string | null;
}
