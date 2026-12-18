import { BaseEntity, Column, Entity, PrimaryColumn } from 'typeorm';
import type { AlertRule, AlertSeverity, AlertStatus } from '@token-vault/shared';
import { tsColumn } from './columns';

/** Table `alerts` (hardening H4c): unusual agent activity the alert job found. */
@Entity('alerts')
export class AlertEntity extends BaseEntity {
  @PrimaryColumn({ name: 'id', type: 'text' })
  id!: string;

  @Column({ name: 'organization_id', type: 'text' })
  organizationId!: string;

  @Column({ name: 'rule', type: 'text' })
  rule!: AlertRule;

  @Column({ name: 'severity', type: 'text' })
  severity!: AlertSeverity;

  @Column({ name: 'status', type: 'text' })
  status!: AlertStatus;

  @Column({ name: 'subject_type', type: 'text' })
  subjectType!: 'agent' | 'management_key';

  @Column({ name: 'subject_id', type: 'text' })
  subjectId!: string;

  @Column({ name: 'subject_name', type: 'text' })
  subjectName!: string;

  @Column({ name: 'title', type: 'text' })
  title!: string;

  @Column({ name: 'detail', type: 'text' })
  detail!: string;

  @Column({ name: 'evidence', type: 'jsonb' })
  evidence!: Record<string, unknown>;

  @tsColumn('window_start')
  windowStart!: string;

  @tsColumn('window_end')
  windowEnd!: string;

  @Column({ name: 'dedupe_key', type: 'text' })
  dedupeKey!: string;

  @Column({ name: 'agent_paused', type: 'boolean' })
  agentPaused!: boolean;

  @tsColumn('created_at')
  createdAt!: string;

  @Column({ name: 'acknowledged_by', type: 'text', nullable: true })
  acknowledgedBy!: string | null;

  @Column({ name: 'acknowledged_by_name', type: 'text', nullable: true })
  acknowledgedByName!: string | null;

  @tsColumn('acknowledged_at', true)
  acknowledgedAt!: string | null;

  @Column({ name: 'resolved_by', type: 'text', nullable: true })
  resolvedBy!: string | null;

  @Column({ name: 'resolved_by_name', type: 'text', nullable: true })
  resolvedByName!: string | null;

  @tsColumn('resolved_at', true)
  resolvedAt!: string | null;

  @Column({ name: 'note', type: 'text' })
  note!: string;
}

/** Table `siem_readers` (hardening H4c): a credential a SIEM pulls the audit stream with. */
@Entity('siem_readers')
export class SiemReaderEntity extends BaseEntity {
  @PrimaryColumn({ name: 'id', type: 'text' })
  id!: string;

  @Column({ name: 'organization_id', type: 'text' })
  organizationId!: string;

  @Column({ name: 'name', type: 'text' })
  name!: string;

  @Column({ name: 'key_id', type: 'text' })
  keyId!: string;

  @Column({ name: 'key_hash', type: 'text' })
  keyHash!: string;

  @Column({ name: 'created_by', type: 'text' })
  createdBy!: string;

  @Column({ name: 'created_by_name', type: 'text' })
  createdByName!: string;

  @tsColumn('created_at')
  createdAt!: string;

  @tsColumn('last_used_at', true)
  lastUsedAt!: string | null;

  @tsColumn('revoked_at', true)
  revokedAt!: string | null;

  @Column({ name: 'revoked_by', type: 'text', nullable: true })
  revokedBy!: string | null;
}
