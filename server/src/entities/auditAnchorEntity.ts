import { BaseEntity, Column, Entity, PrimaryColumn } from 'typeorm';
import type { AnchorSource, AuditChainTable } from '@token-vault/shared';
import { bigintNumber, tsColumn } from './columns';

/** Where an anchor has been published outside the database: when, per destination. */
export type AnchorPublications = Partial<Record<Exclude<AnchorSource, 'database' | 'provided'>, string>>;

/** Table `audit_anchors` (hardening H4b): a signed audit chain head. Never changes except `published`. */
@Entity('audit_anchors')
export class AuditAnchorEntity extends BaseEntity {
  @PrimaryColumn({ name: 'id', type: 'text' })
  id!: string;

  @Column({ name: 'organization_id', type: 'text' })
  organizationId!: string;

  @Column({ name: 'table_name', type: 'text' })
  tableName!: AuditChainTable;

  @Column({ name: 'seq', type: 'bigint', transformer: bigintNumber })
  seq!: number;

  @Column({ name: 'hash', type: 'text' })
  hash!: string;

  @tsColumn('anchored_at')
  anchoredAt!: string;

  @Column({ name: 'kid', type: 'text' })
  kid!: string;

  @Column({ name: 'signature', type: 'text' })
  signature!: string;

  @Column({ name: 'published', type: 'jsonb' })
  published!: AnchorPublications;
}
