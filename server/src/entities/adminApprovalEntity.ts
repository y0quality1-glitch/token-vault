import { BaseEntity, Column, Entity, PrimaryColumn } from 'typeorm';
import type { DualControlKind } from '@token-vault/shared';
import { tsColumn } from './columns';

/** Table `admin_approvals` (hardening H3): a sensitive admin action held for a second person. */
@Entity('admin_approvals')
export class AdminApprovalEntity extends BaseEntity {
  @PrimaryColumn({ name: 'id', type: 'text' })
  id!: string;

  @Column({ name: 'organization_id', type: 'text' })
  organizationId!: string;

  @Column({ name: 'kind', type: 'text' })
  kind!: DualControlKind;

  @Column({ name: 'method', type: 'text' })
  method!: string;

  @Column({ name: 'path', type: 'text' })
  path!: string;

  /** The exact request body (validated; never secret values), replayed when the requester runs it. */
  @Column({ name: 'body', type: 'jsonb' })
  body!: unknown;

  @Column({ name: 'body_digest', type: 'text' })
  bodyDigest!: string;

  @Column({ name: 'summary', type: 'text' })
  summary!: string;

  @Column({ name: 'status', type: 'text' })
  status!: 'PENDING' | 'APPROVED' | 'REJECTED' | 'USED' | 'CANCELLED';

  @Column({ name: 'requested_by', type: 'text' })
  requestedBy!: string;

  @Column({ name: 'requested_by_name', type: 'text' })
  requestedByName!: string;

  @tsColumn('requested_at')
  requestedAt!: string;

  @tsColumn('expires_at')
  expiresAt!: string;

  @Column({ name: 'decided_by', type: 'text', nullable: true })
  decidedBy!: string | null;

  @Column({ name: 'decided_by_name', type: 'text', nullable: true })
  decidedByName!: string | null;

  @tsColumn('decided_at', true)
  decidedAt!: string | null;

  @Column({ name: 'note', type: 'text', default: '' })
  note!: string;

  @tsColumn('used_at', true)
  usedAt!: string | null;
}
