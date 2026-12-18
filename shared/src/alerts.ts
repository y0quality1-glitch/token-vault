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
    rule: 'key_age',
    label: 'An old API key',
    description: "An agent's API key was issued this many days ago or more: rotate it. With enforcement on, keys this old stop working until they are rotated.",
    threshold: { min: 7, max: 730, default: 90, unit: 'days' },
    window: null,
  },
  {
    rule: 'key_unused',
    label: 'An unused API key',
    description: "An agent's API key has not been used for this many days (since its last use, or since it was issued). Agents that sign in with workload identity don't need theirs. With enforcement on, such keys stop working until they are rotated.",
    threshold: { min: 7, max: 365, default: 30, unit: 'days' },
    window: null,
  },
  {
    rule: 'emergency_stop_candidate',
    label: 'Emergency-stop candidate',
    description: 'One agent sets off two or more of the activity rules above (not the API key rules) within the window. The alert suggests pausing the agent or the emergency stop.',
    threshold: null,
    window: { min: 5, max: 1440, default: 60 },
  },
] as const;

export type AlertRule = (typeof ALERT_RULES)[number]['rule'];
/** Hardening H6a: rules about agent API keys themselves, not their activity. They can be enforced, and never pause the agent. */
export const KEY_HYGIENE_RULES = ['key_age', 'key_unused'] as const satisfies readonly AlertRule[];
export type KeyHygieneRule = (typeof KEY_HYGIENE_RULES)[number];
export const isKeyHygieneRule = (r: string): r is KeyHygieneRule => (KEY_HYGIENE_RULES as readonly string[]).includes(r);
export const ALERT_RULE_KEYS = ALERT_RULES.map((r) => r.rule) as AlertRule[];
export const ALERT_RULE_LABELS = Object.fromEntries(ALERT_RULES.map((r) => [r.rule, r.label])) as Record<AlertRule, string>;

export interface AlertRuleSetting {
  enabled: boolean;
  /** Count that sets the rule off (read_burst, repeated_refusals). */
  threshold?: number;
  /** Minutes (new_source_address: how far back an address counts as known). */
  windowMinutes?: number;
  /** Also disable the agent when the rule fires (off by default; people re-enable it). Always off for the API key rules. */
  pauseAgent: boolean;
  /** API key rules only: refuse keys the rule covers (too old, or unused), until they are rotated. Off by default: warn first. */
  enforce?: boolean;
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
      pauseAgent: isKeyHygieneRule(r.rule) ? false : (s.pauseAgent ?? false),
      ...(isKeyHygieneRule(r.rule) ? { enforce: s.enforce ?? false } : {}),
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
  /** The agent, or for key hygiene rules a management key (admin SDK). */
  subject: { type: 'agent' | 'management_key'; id: string; name: string };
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

/** What an organization's settings say about agent API keys (from the key_age and key_unused rules). */
export interface KeyHygienePolicy {
  /** Days after which a key counts as old; null when the rule is off. */
  maxAgeDays: number | null;
  /** Days without use after which a key counts as unused; null when the rule is off. */
  unusedDays: number | null;
  enforceAge: boolean;
  enforceUnused: boolean;
}

export function keyHygienePolicy(settings: AlertSettings): KeyHygienePolicy {
  const age = settings.rules.key_age;
  const unused = settings.rules.key_unused;
  return {
    maxAgeDays: age.enabled ? age.threshold! : null,
    unusedDays: unused.enabled ? unused.threshold! : null,
    enforceAge: age.enabled && age.enforce === true,
    enforceUnused: unused.enabled && unused.enforce === true,
  };
}

/** The state of one agent's current API key under a policy. */
export interface KeyHygieneState {
  /** Whole days since the key was issued. */
  ageDays: number;
  /** Whole days since the key was last used (or issued, if never used). */
  unusedDays: number;
  /** When the key reaches the maximum age; null when the rule is off. */
  oldAt: string | null;
  /** When the key counts as unused unless it is used before then; null when the rule is off. */
  unusedAt: string | null;
  old: boolean;
  unused: boolean;
  /** Set when an enforced rule refuses this key: why, in a sentence. */
  refusedBecause: string | null;
}

const DAY_MS = 86_400_000;

export function keyHygieneState(key: { issuedAt: string; lastUsedAt: string | null }, policy: KeyHygienePolicy, now = Date.now()): KeyHygieneState {
  const issued = Date.parse(key.issuedAt);
  const lastUse = Math.max(issued, key.lastUsedAt ? Date.parse(key.lastUsedAt) : issued);
  const oldAt = policy.maxAgeDays === null ? null : issued + policy.maxAgeDays * DAY_MS;
  const unusedAt = policy.unusedDays === null ? null : lastUse + policy.unusedDays * DAY_MS;
  const old = oldAt !== null && now >= oldAt;
  const unused = unusedAt !== null && now >= unusedAt;
  const refusedBecause =
    old && policy.enforceAge
      ? `This API key is older than ${policy.maxAgeDays} days, the organization's maximum; rotate it (Agents → agent → Rotate).`
      : unused && policy.enforceUnused
        ? `This API key was not used for ${policy.unusedDays} days, so the organization turned it off; rotate it to get a new one (Agents → agent → Rotate).`
        : null;
  return {
    ageDays: Math.floor((now - issued) / DAY_MS),
    unusedDays: Math.floor((now - lastUse) / DAY_MS),
    oldAt: oldAt === null ? null : new Date(oldAt).toISOString(),
    unusedAt: unusedAt === null ? null : new Date(unusedAt).toISOString(),
    old,
    unused,
    refusedBecause,
  };
}
