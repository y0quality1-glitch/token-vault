import type { ISODate } from './types';

/**
 * Hardening H4c: alerts on unusual agent activity, raised by a job that reads the audit stream
 * (secret reads and refusals in the security events, agent requests in the access log).
 */
export const ALERT_RULES = [
  {
    rule: 'read_burst',
    label: 'Many secrets read in a short time',
    description: 'One agent reads this many different secrets within the window.',
    threshold: { min: 2, max: 1000, default: 20, unit: 'secrets' },
    window: { min: 1, max: 1440, default: 5 },
  },
  {
    rule: 'new_source_address',
    label: 'A new source address',
    description: 'An agent calls from an address it has not used in the window, after using others.',
    threshold: null,
    window: { min: 1440, max: 129600, default: 43200 },
  },
  {
    rule: 'off_hours',
    label: 'Reads outside working hours',
    description: 'An agent reads a secret or calls an integration outside the working hours below. Off until working hours are set.',
    threshold: null,
    window: null,
  },
  {
    rule: 'repeated_refusals',
    label: 'Repeated refusals',
    description: 'One agent is refused this many times within the window (secrets and integrations).',
    threshold: { min: 2, max: 1000, default: 5, unit: 'refusals' },
    window: { min: 1, max: 1440, default: 10 },
  },
  {
    rule: 'emergency_stop_candidate',
    label: 'Emergency-stop candidate',
    description: 'One agent sets off two or more of the rules above within the window. The alert suggests pausing the agent or the emergency stop.',
    threshold: null,
    window: { min: 5, max: 1440, default: 60 },
  },
] as const;

export type AlertRule = (typeof ALERT_RULES)[number]['rule'];
export const ALERT_RULE_KEYS = ALERT_RULES.map((r) => r.rule) as AlertRule[];
export const ALERT_RULE_LABELS = Object.fromEntries(ALERT_RULES.map((r) => [r.rule, r.label])) as Record<AlertRule, string>;

export interface AlertRuleSetting {
  enabled: boolean;
  /** Count that sets the rule off (read_burst, repeated_refusals). */
  threshold?: number;
  /** Minutes (new_source_address: how far back an address counts as known). */
  windowMinutes?: number;
  /** Also disable the agent when the rule fires (off by default; people re-enable it). */
  pauseAgent: boolean;
}

/** Working hours for the off_hours rule, in the organization's time zone. */
export interface WorkingHours {
  /** ISO weekdays: 1 = Monday … 7 = Sunday. */
  days: number[];
  /** "HH:MM", 24-hour; end after start. */
  start: string;
  end: string;
  /** IANA time zone, e.g. Europe/Berlin. */
  timeZone: string;
}

export interface AlertSettings {
  rules: Record<AlertRule, AlertRuleSetting>;
  workingHours: WorkingHours | null;
}

/** Settings as stored can be partial (older rows, new rules): fill in the defaults. */
export function alertSettingsWithDefaults(stored: Partial<{ rules: Partial<Record<string, Partial<AlertRuleSetting>>>; workingHours: WorkingHours | null }> | null | undefined): AlertSettings {
  const rules = {} as Record<AlertRule, AlertRuleSetting>;
  for (const r of ALERT_RULES) {
    const s = stored?.rules?.[r.rule] ?? {};
    rules[r.rule] = {
      enabled: s.enabled ?? true,
      ...(r.threshold ? { threshold: s.threshold ?? r.threshold.default } : {}),
      ...(r.window ? { windowMinutes: s.windowMinutes ?? r.window.default } : {}),
      pauseAgent: s.pauseAgent ?? false,
    };
  }
  return { rules, workingHours: stored?.workingHours ?? null };
}

export type AlertSeverity = 'warning' | 'critical';
export type AlertStatus = 'OPEN' | 'ACKNOWLEDGED' | 'RESOLVED';

export interface Alert {
  id: string;
  rule: AlertRule;
  severity: AlertSeverity;
  status: AlertStatus;
  subject: { type: 'agent'; id: string; name: string };
  title: string;
  detail: string;
  /** What set it off: counts, addresses, secret names, record ids. Never a value. */
  evidence: Record<string, unknown>;
  windowStart: ISODate;
  windowEnd: ISODate;
  /** The agent was disabled because the rule has "pause the agent" on. */
  agentPaused: boolean;
  createdAt: ISODate;
  acknowledgedBy: { id: string; name: string } | null;
  acknowledgedAt: ISODate | null;
  resolvedBy: { id: string; name: string } | null;
  resolvedAt: ISODate | null;
  note: string;
}

/** A credential a SIEM uses to pull the audit stream (GET /siem/v1/events). */
export interface SiemReader {
  id: string;
  name: string;
  maskedKey: string;
  createdBy: { id: string; name: string };
  createdAt: ISODate;
  lastUsedAt: ISODate | null;
  revokedAt: ISODate | null;
}
