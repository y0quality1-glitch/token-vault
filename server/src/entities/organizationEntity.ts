import { BaseEntity, Column, Entity, PrimaryColumn } from 'typeorm';
import type { AlertSettings, DualControlKind, Environment, MfaRequirement } from '@token-vault/shared';
import { tsColumn } from './columns';

/** Table `organizations` (see the baseline migration for constraints, indexes and triggers). */
@Entity('organizations')
export class OrganizationEntity extends BaseEntity {
  @PrimaryColumn({ name: 'id', type: 'text' })
  id!: string;

  @Column({ name: 'name', type: 'text' })
  name!: string;

  @Column({ name: 'slug', type: 'text', unique: true })
  slug!: string;

  @Column({ name: 'status', type: 'text' })
  status!: 'ACTIVE' | 'SUSPENDED';

  @Column({ name: 'environment', type: 'text' })
  environment!: Environment;

  @tsColumn('created_at')
  createdAt!: string;

  @tsColumn('updated_at')
  updatedAt!: string;

  /** Emergency stop: while set, every agent request in the organization is denied. */
  @tsColumn('emergency_stopped_at', true)
  emergencyStoppedAt!: string | null;

  @Column({ name: 'emergency_stopped_by', type: 'text', nullable: true })
  emergencyStoppedBy!: string | null;

  @Column({ name: 'emergency_stop_reason', type: 'text', nullable: true })
  emergencyStopReason!: string | null;

  /** Hardening H1a: who must use a second factor (off, admins, all). */
  @Column({ name: 'mfa_requirement', type: 'text', default: 'off' })
  mfaRequirement!: MfaRequirement;

  @Column({ name: 'session_idle_minutes', type: 'integer', default: 30 })
  sessionIdleMinutes!: number;

  /** Hardening H6b: developer sessions end this many hours after sign-in. */
  @Column({ name: 'developer_session_hours', type: 'integer', default: 12 })
  developerSessionHours!: number;

  /** Hardening H3: admin actions that need a second person's approval. */
  @Column({ name: 'dual_control', type: 'jsonb', default: () => "'[]'::jsonb" })
  dualControl!: DualControlKind[];

  /** Hardening H4c: alert rules and working hours as saved (possibly partial; see alertSettingsWithDefaults). */
  @Column({ name: 'alert_settings', type: 'jsonb', default: () => "'{}'::jsonb" })
  alertSettings!: Partial<AlertSettings>;

  /** How far the alert job has read this organization's audit stream. */
  @tsColumn('alerts_scanned_until', true)
  alertsScannedUntil!: string | null;

  /** Hardening H1c: members sign in with single sign-on (Owners keep a password as a break-glass path). */
  @Column({ name: 'sso_only', type: 'boolean', default: false })
  ssoOnly!: boolean;
}
