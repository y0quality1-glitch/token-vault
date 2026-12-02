import { BaseEntity, Column, Entity, PrimaryColumn } from 'typeorm';
import { bigintNumber, tsColumn } from './columns';

/**
 * Table `user_passkeys` (hardening H1b): a console user's passkey (WebAuthn credential). Only the
 * public key, the authenticator's signature counter and descriptive fields are stored.
 */
@Entity('user_passkeys')
export class UserPasskeyEntity extends BaseEntity {
  /** The credential id (base64url), as the browser reports it. */
  @PrimaryColumn({ name: 'id', type: 'text' })
  id!: string;

  @Column({ name: 'user_id', type: 'text' })
  userId!: string;

  @Column({ name: 'name', type: 'text' })
  name!: string;

  /** COSE public key, base64url. */
  @Column({ name: 'public_key', type: 'text' })
  publicKey!: string;

  @Column({ name: 'counter', type: 'bigint', transformer: bigintNumber })
  counter!: number;

  @Column({ name: 'transports', type: 'jsonb', default: () => "'[]'::jsonb" })
  transports!: string[];

  /** singleDevice (a security key) or multiDevice (synced by a password manager or platform). */
  @Column({ name: 'device_type', type: 'text' })
  deviceType!: string;

  @Column({ name: 'backed_up', type: 'boolean', default: false })
  backedUp!: boolean;

  @Column({ name: 'aaguid', type: 'text', nullable: true })
  aaguid!: string | null;

  @tsColumn('created_at')
  createdAt!: string;

  @tsColumn('last_used_at', true)
  lastUsedAt!: string | null;
}
