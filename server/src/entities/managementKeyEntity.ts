import { BaseEntity, Column, Entity, PrimaryColumn } from 'typeorm';
import type { ManagementKeyRole, ManagementKeyStatus, Permission } from '@token-vault/shared';
import { tsColumn } from './columns';

/**
 * A management key (admin SDK): lets an organization's own platform call the admin API. Only a scrypt
 * hash of the key is stored. After a rotation the previous key may stay valid for a grace period.
 */
@Entity('management_keys')
export class ManagementKeyEntity extends BaseEntity {
  @PrimaryColumn({ name: 'id', type: 'text' })
  id!: string;

  @Column({ name: 'organization_id', type: 'text' })
  organizationId!: string;

  @Column({ name: 'name', type: 'text' })
  name!: string;

  @Column({ name: 'description', type: 'text', default: '' })
  description!: string;

  @Column({ name: 'role', type: 'text' })
  role!: ManagementKeyRole;

  /** Narrows the role to these permissions; null: all of the role's. */
  @Column({ name: 'permissions', type: 'jsonb', nullable: true })
  permissions!: Permission[] | null;

  @Column({ name: 'status', type: 'text' })
  status!: ManagementKeyStatus;

  @Column({ name: 'key_id', type: 'text', unique: true })
  keyId!: string;

  @Column({ name: 'key_hash', type: 'text' })
  keyHash!: string;

  @tsColumn('issued_at')
  issuedAt!: string;

  @tsColumn('last_used_at', true)
  lastUsedAt!: string | null;

  @Column({ name: 'last_used_ip', type: 'text', nullable: true })
  lastUsedIp!: string | null;

  @Column({ name: 'previous_key_id', type: 'text', nullable: true, unique: true })
  previousKeyId!: string | null;

  @Column({ name: 'previous_key_hash', type: 'text', nullable: true })
  previousKeyHash!: string | null;

  @tsColumn('previous_key_expires_at', true)
  previousKeyExpiresAt!: string | null;

  /** The person who created the key (user id); the owner of agents the key registers. */
  @Column({ name: 'created_by', type: 'text' })
  createdBy!: string;

  @Column({ name: 'created_by_name', type: 'text' })
  createdByName!: string;

  @tsColumn('created_at')
  createdAt!: string;

  @tsColumn('revoked_at', true)
  revokedAt!: string | null;

  @Column({ name: 'revoked_by', type: 'text', nullable: true })
  revokedBy!: string | null;
}
