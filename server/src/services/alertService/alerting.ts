import { ALERT_RULE_LABELS, alertSettingsWithDefaults, isKeyHygieneRule, keyHygienePolicy, keyHygieneState, type AlertRule, type AlertSettings, type AlertSeverity, type WorkingHours } from '@token-vault/shared';
import { config } from '../../config';
import { db, transaction, type Executor } from '../../databases/client';
import { AgentEntity, AlertEntity, ManagementKeyEntity, OrganizationEntity } from '../../entities';
import { newId } from '../../lib/ids';
import { recordEvent, type Actor } from '../auditService/auditService.service';
import { enqueueAlertNotifications } from '../notificationService/notificationService.service';

/**
 * Alerts on unusual agent activity (hardening H4c). A job reads each organization's audit stream
 * since its last run: secret reads and refusals (security events) and agent requests (access log).
 * Rules: many secrets read in a short time, a new source address, activity outside working hours,
 * repeated refusals, and an agent that sets off two of those (an emergency-stop candidate).
 * Hardening H6a adds two rules about the API keys themselves (an old key, an unused key); they look at
 * the agents table on every run, not at activity, and never pause the agent.
 *
 * An alert is a row in `alerts`, a chained `alert.raised` security event, and a notification to the
 * channels that chose "Alert". A rule can also pause (disable) the agent. Each run re-reads the last
 * two minutes, so records committed late are not missed; a per-organization lock and a unique key
 * per alert keep runs and instances from raising the same alert twice.
 */
export const ALERTING_ACTOR: Actor = { type: 'SYSTEM', id: 'alerting', name: 'Token Vault alerts' };

/** Secret reads by an agent (security events). */
export const READ_EVENTS = ['secret.retrieved', 'secret.version_retrieved', 'secret.key_used', 'secret.lease_created'];
/** Refusals of an agent's secret requests (security events); refused integration calls come from the access log. */
export const REFUSAL_EVENTS = ['secret.access_denied'];

const MINUTE = 60_000;
/** Re-read this much of the previous run: rows whose transaction committed after it ran. */
const OVERLAP_MS = 2 * MINUTE;
/** A first run (or one after the job was off) reads at most this far back. */
const FIRST_RUN_MS = 60 * MINUTE;
const MAX_CATCH_UP_MS = 24 * 60 * MINUTE;

export interface Activity {
  id: string;
  at: number;
  agentId: string;
  agentName: string;
  /** read: a secret read; call: an allowed integration request; refusal: either, refused. */
  kind: 'read' | 'call' | 'refusal';
  target: string;
  targetName: string;
  ip: string;
}

/** Agent activity in (from, to], optionally for one agent. */
async function activity(ex: Executor, org: string, from: number, to: number, agentId?: string): Promise<Activity[]> {
  const rows: { id: string; at: Date | string; agent_id: string; agent_name: string; kind: Activity['kind']; target: string; target_name: string; ip: string | null }[] = await ex.query(
    `SELECT id, created_at AS at, actor_id AS agent_id, actor_name AS agent_name,
            CASE WHEN event_type = ANY($5) THEN 'refusal' ELSE 'read' END AS kind,
            target_id AS target, target_name, COALESCE(metadata->>'sourceIp', '') AS ip
       FROM audit_events
      WHERE organization_id = $1 AND actor_type = 'AGENT' AND event_type = ANY($4) AND created_at > $2 AND created_at <= $3
        AND ($6::text IS NULL OR actor_id = $6)
     UNION ALL
     SELECT id, created_at, agent_id, agent_name, CASE WHEN decision = 'DENY' THEN 'refusal' ELSE 'call' END,
            COALESCE(integration_id, ''), integration_name, source_ip
       FROM access_requests
      WHERE organization_id = $1 AND agent_id IS NOT NULL AND created_at > $2 AND created_at <= $3
        AND ($6::text IS NULL OR agent_id = $6)`,
    [org, new Date(from).toISOString(), new Date(to).toISOString(), [...READ_EVENTS, ...REFUSAL_EVENTS], REFUSAL_EVENTS, agentId ?? null],
  );
  return rows
    .map((r) => ({ id: r.id, at: new Date(r.at).getTime(), agentId: r.agent_id, agentName: r.agent_name, kind: r.kind, target: r.target, targetName: r.target_name, ip: normalizeIp(r.ip ?? '') }))
    .sort((a, b) => a.at - b.at || a.id.localeCompare(b.id));
}

const normalizeIp = (ip: string) => ip.replace(/^::ffff:/, '').trim();
const iso = (ms: number) => new Date(ms).toISOString();
const byAgent = (acts: Activity[]) => {
  const m = new Map<string, Activity[]>();
  for (const a of acts) m.set(a.agentId, [...(m.get(a.agentId) ?? []), a]);
  return m;
};

// ── working hours ──────────────────────────────────────────────

const WEEKDAYS: Record<string, number> = { Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6, Sun: 7 };

/** The weekday (ISO), time and date of an instant in a time zone. */
export function localTime(ms: number, timeZone: string): { day: number; time: string; date: string } {
  const parts = Object.fromEntries(
    new Intl.DateTimeFormat('en-US', { timeZone, weekday: 'short', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })
      .formatToParts(new Date(ms))
      .map((p) => [p.type, p.value]),
  );
  return { day: WEEKDAYS[parts.weekday!] ?? 0, time: `${parts.hour}:${parts.minute}`, date: `${parts.year}-${parts.month}-${parts.day}` };
}

export function withinWorkingHours(ms: number, wh: WorkingHours): boolean {
  const t = localTime(ms, wh.timeZone);
  return wh.days.includes(t.day) && t.time >= wh.start && t.time < wh.end;
}

// ── raising ─────────────────────────────────────────────────────

interface Run {
  tx: Executor;
  org: OrganizationEntity;
  settings: AlertSettings;
  now: number;
  raised: AlertEntity[];
}

interface NewAlert {
  rule: AlertRule;
  severity: AlertSeverity;
  agent: { id: string; name: string };
  /** What `agent` names: an agent (default), or a management key (key hygiene rules only). */
  subjectType?: 'agent' | 'management_key';
  title: string;
  detail: string;
  evidence: Record<string, unknown>;
  windowStart: number;
  windowEnd: number;
  dedupeKey: string;
}

/** Inserts the alert (once per dedupe key), pauses the agent if the rule says so, audits and notifies. */
async function raise(run: Run, a: NewAlert): Promise<AlertEntity | null> {
  const { tx, org } = run;
  const id = newId('alrt');
  const createdAt = iso(run.now);
  const inserted: { id: string }[] = await tx.query(
    `INSERT INTO alerts (id, organization_id, rule, severity, status, subject_type, subject_id, subject_name, title, detail, evidence, window_start, window_end, dedupe_key, agent_paused, created_at)
     VALUES ($1, $2, $3, $4, 'OPEN', $14, $5, $6, $7, $8, $9, $10, $11, $12, false, $13)
     ON CONFLICT (organization_id, dedupe_key) DO NOTHING RETURNING id`,
    [id, org.id, a.rule, a.severity, a.agent.id, a.agent.name, a.title, a.detail, JSON.stringify(a.evidence), iso(a.windowStart), iso(a.windowEnd), a.dedupeKey, createdAt, a.subjectType ?? 'agent'],
  );
  if (!inserted.length) return null;

  let paused = false;
  if (run.settings.rules[a.rule].pauseAgent && !isKeyHygieneRule(a.rule)) {
    const r = await tx.createQueryBuilder().update(AgentEntity).set({ status: 'DISABLED' }).where('id = :id AND organization_id = :org AND status = :active', { id: a.agent.id, org: org.id, active: 'ACTIVE' }).execute();
    paused = !!r.affected;
    if (paused) {
      await tx.update(AlertEntity, { id }, { agentPaused: true });
      await recordEvent({ orgId: org.id, actor: ALERTING_ACTOR, eventType: 'agent.disabled', target: { type: 'agent', id: a.agent.id, name: a.agent.name }, severity: 'critical', metadata: { alertId: id, rule: a.rule, reason: `Paused by the alert "${ALERT_RULE_LABELS[a.rule]}"` } }, tx);
    }
  }
  await recordEvent(
    {
      orgId: org.id,
      actor: ALERTING_ACTOR,
      eventType: 'alert.raised',
      target: { type: 'alert', id, name: a.title },
      severity: a.severity,
      metadata: { rule: a.rule, agentId: a.agent.id, agentName: a.agent.name, agentPaused: paused, windowStart: iso(a.windowStart), windowEnd: iso(a.windowEnd), detail: a.detail },
    },
    tx,
  );
  const alert = (await tx.findOneBy(AlertEntity, { id }))!;
  await enqueueAlertNotifications(alert, org.name, tx);
  run.raised.push(alert);
  return alert;
}

/** The end of the newest alert's window for this rule and agent (suppresses overlapping alerts), or -Infinity. */
async function lastWindowEnd(run: Run, rule: AlertRule, agentId: string): Promise<number> {
  const rows: { end: Date | null }[] = await run.tx.query(`SELECT max(window_end) AS end FROM alerts WHERE organization_id = $1 AND rule = $2 AND subject_id = $3`, [run.org.id, rule, agentId]);
  return rows[0]?.end ? new Date(rows[0].end).getTime() : -Infinity;
}

// ── rules ───────────────────────────────────────────────────────

/**
 * A count over a sliding window ending at each new event: read_burst counts different secrets read,
 * repeated_refusals counts refusals. One alert per window: a new one only once the windows no longer overlap.
 */
async function slidingCount(run: Run, rule: 'read_burst' | 'repeated_refusals', acts: Activity[], from: number) {
  const s = run.settings.rules[rule];
  const w = s.windowMinutes! * MINUTE;
  const kinds: Activity['kind'][] = rule === 'read_burst' ? ['read'] : ['refusal'];
  for (const [agentId, all] of byAgent(acts.filter((a) => kinds.includes(a.kind)))) {
    let last = await lastWindowEnd(run, rule, agentId);
    for (const e of all) {
      if (e.at <= from || e.at - w < last) continue;
      const inWindow = all.filter((x) => x.at > e.at - w && x.at <= e.at);
      const count = rule === 'read_burst' ? new Set(inWindow.map((x) => x.target)).size : inWindow.length;
      if (count < s.threshold!) continue;
      const minutes = s.windowMinutes!;
      const names = [...new Set(inWindow.map((x) => x.targetName))].slice(0, 10);
      const alert =
        rule === 'read_burst'
          ? {
              title: `${e.agentName} read ${count} secrets in ${minutes} minute${minutes === 1 ? '' : 's'}`,
              detail: `${e.agentName} read ${count} different secrets between ${iso(inWindow[0]!.at)} and ${iso(e.at)}, at or above the limit of ${s.threshold}. Check that this is expected; if not, pause the agent and rotate what it read.`,
              evidence: { count, threshold: s.threshold, windowMinutes: minutes, secrets: names, addresses: [...new Set(inWindow.map((x) => x.ip).filter(Boolean))], recordIds: inWindow.slice(-20).map((x) => x.id) },
            }
          : {
              title: `${e.agentName} was refused ${count} times in ${minutes} minute${minutes === 1 ? '' : 's'}`,
              detail: `${e.agentName} was refused ${count} times between ${iso(inWindow[0]!.at)} and ${iso(e.at)} (limit ${s.threshold}). An agent probing for what it can reach looks like this; so does a broken configuration.`,
              evidence: { count, threshold: s.threshold, windowMinutes: minutes, targets: names, addresses: [...new Set(inWindow.map((x) => x.ip).filter(Boolean))], recordIds: inWindow.slice(-20).map((x) => x.id) },
            };
      const raised = await raise(run, { rule, severity: 'warning', agent: { id: agentId, name: e.agentName }, ...alert, windowStart: inWindow[0]!.at, windowEnd: e.at, dedupeKey: `${rule}:${agentId}:${e.id}` });
      if (raised) last = e.at;
    }
  }
}

/** An address the agent has not used within the window, when it used others in it (a brand-new agent's first address is not news). */
async function newSourceAddress(run: Run, fresh: Activity[]) {
  const s = run.settings.rules.new_source_address;
  const w = s.windowMinutes! * MINUTE;
  const firsts = new Map<string, Activity>();
  for (const a of fresh) if (a.ip && a.ip !== 'unknown' && !firsts.has(`${a.agentId} ${a.ip}`)) firsts.set(`${a.agentId} ${a.ip}`, a);
  for (const f of firsts.values()) {
    const before = await activity(run.tx, run.org.id, f.at - w, f.at - 1, f.agentId);
    if (before.some((b) => b.ip === f.ip) || !before.some((b) => b.ip)) continue;
    const known = [...new Set(before.map((b) => b.ip).filter(Boolean))];
    const days = Math.round(s.windowMinutes! / 1440);
    await raise(run, {
      rule: 'new_source_address',
      severity: 'warning',
      agent: { id: f.agentId, name: f.agentName },
      title: `${f.agentName} called from a new address, ${f.ip}`,
      detail: `${f.agentName} made a request from ${f.ip} at ${iso(f.at)}. In the ${days} day${days === 1 ? '' : 's'} before, it used only ${known.slice(0, 5).join(', ')}${known.length > 5 ? ' and others' : ''}. A stolen key used elsewhere looks like this; so does a move to new infrastructure.`,
      evidence: { address: f.ip, knownAddresses: known.slice(0, 20), windowMinutes: s.windowMinutes, firstRecordId: f.id, target: f.targetName },
      windowStart: f.at - w,
      windowEnd: f.at,
      dedupeKey: `new_source_address:${f.agentId}:${f.ip}:${f.id}`,
    });
  }
}

/** Reads and calls outside the organization's working hours: one alert per agent and local day. */
async function offHours(run: Run, fresh: Activity[]) {
  const wh = run.settings.workingHours;
  if (!wh) return;
  const outside = fresh.filter((a) => (a.kind === 'read' || a.kind === 'call') && !withinWorkingHours(a.at, wh));
  const groups = new Map<string, Activity[]>();
  for (const a of outside) {
    const key = `${a.agentId} ${localTime(a.at, wh.timeZone).date}`;
    groups.set(key, [...(groups.get(key) ?? []), a]);
  }
  for (const [key, acts] of groups) {
    const date = key.split(' ')[1]!;
    const first = acts[0]!;
    const last = acts[acts.length - 1]!;
    const when = localTime(first.at, wh.timeZone);
    await raise(run, {
      rule: 'off_hours',
      severity: 'warning',
      agent: { id: first.agentId, name: first.agentName },
      title: `${first.agentName} was active outside working hours`,
      detail: `${first.agentName} ${first.kind === 'read' ? `read ${first.targetName}` : `called ${first.targetName}`} at ${when.time} on ${date} (${wh.timeZone}), outside working hours (${wh.start}–${wh.end}). Later activity that day raises no further alert.`,
      evidence: { localDate: date, localTime: when.time, timeZone: wh.timeZone, workingHours: wh, count: acts.length, targets: [...new Set(acts.map((a) => a.targetName))].slice(0, 10), recordIds: acts.slice(0, 20).map((a) => a.id) },
      windowStart: first.at,
      windowEnd: last.at,
      dedupeKey: `off_hours:${first.agentId}:${date}`,
    });
  }
}

/** An agent that set off two or more different rules within the window: suggest pausing it or the emergency stop. */
async function emergencyStopCandidates(run: Run) {
  const s = run.settings.rules.emergency_stop_candidate;
  const w = s.windowMinutes! * MINUTE;
  const counts = (a: AlertEntity) => a.rule !== 'emergency_stop_candidate' && !isKeyHygieneRule(a.rule);
  const agents = new Map(run.raised.filter(counts).map((a) => [a.subjectId, a.subjectName]));
  for (const [agentId, agentName] of agents) {
    const recent = await run.tx.getRepository(AlertEntity).createQueryBuilder('a').where('a.organization_id = :org AND a.subject_id = :agent AND a.created_at > :since', { org: run.org.id, agent: agentId, since: iso(run.now - w) }).orderBy('a.created_at', 'ASC').getMany();
    if (recent.some((a) => a.rule === 'emergency_stop_candidate')) continue;
    const rules = [...new Set(recent.filter(counts).map((a) => a.rule))];
    if (rules.length < 2) continue;
    await raise(run, {
      rule: 'emergency_stop_candidate',
      severity: 'critical',
      agent: { id: agentId, name: agentName },
      title: `${agentName} set off ${rules.length} alert rules: consider pausing it`,
      detail: `Within ${s.windowMinutes} minutes, ${agentName} set off: ${rules.map((r) => ALERT_RULE_LABELS[r]).join('; ')}. Together these suggest a compromised agent. Pause the agent (Agents → Disable) or, if more than one agent is affected, use the emergency stop.`,
      evidence: { rules, alertIds: recent.map((a) => a.id), windowMinutes: s.windowMinutes },
      windowStart: Date.parse(recent[0]!.createdAt),
      windowEnd: run.now,
      dedupeKey: `emergency_stop_candidate:${agentId}:${recent[recent.length - 1]!.id}`,
    });
  }
}

/**
 * Old and unused API keys (hardening H6a): one alert per key for its age, and one per key and last use
 * for going unused (so a key that is used again and then goes quiet again alerts again).
 */
async function keyHygiene(run: Run) {
  const policy = keyHygienePolicy(run.settings);
  if (policy.maxAgeDays === null && policy.unusedDays === null) return;
  const agents = await run.tx.findBy(AgentEntity, { organizationId: run.org.id, status: 'ACTIVE' });
  for (const agent of agents) {
    const state = keyHygieneState({ issuedAt: agent.credentialIssuedAt, lastUsedAt: agent.credentialLastUsedAt }, policy, run.now);
    const who = { id: agent.id, name: agent.name };
    if (state.old) {
      await raise(run, {
        rule: 'key_age',
        severity: policy.enforceAge ? 'critical' : 'warning',
        agent: who,
        title: `${agent.name}'s API key is ${state.ageDays} days old`,
        detail: `The key tvak_${agent.credentialKeyId}_… was issued ${state.ageDays} days ago; the maximum is ${policy.maxAgeDays} days. ${policy.enforceAge ? 'It is refused until the agent owner rotates it' : 'Rotate it (Agents → agent → Rotate API credential)'}.`,
        evidence: { keyId: agent.credentialKeyId, issuedAt: agent.credentialIssuedAt, ageDays: state.ageDays, maxAgeDays: policy.maxAgeDays, enforced: policy.enforceAge },
        windowStart: Date.parse(agent.credentialIssuedAt),
        windowEnd: run.now,
        dedupeKey: `key_age:${agent.id}:${agent.credentialKeyId}`,
      });
    }
    if (state.unused) {
      const since = agent.credentialLastUsedAt ?? agent.credentialIssuedAt;
      await raise(run, {
        rule: 'key_unused',
        severity: 'warning',
        agent: who,
        title: `${agent.name}'s API key has not been used for ${state.unusedDays} days`,
        detail: `The key tvak_${agent.credentialKeyId}_… was ${agent.credentialLastUsedAt ? `last used ${state.unusedDays} days ago` : `issued ${state.unusedDays} days ago and never used`}. An unused key is one nobody watches: ${policy.enforceUnused ? 'it is refused until the agent owner rotates it' : 'rotate it, or disable the agent if it is no longer needed'}.`,
        evidence: { keyId: agent.credentialKeyId, lastUsedAt: agent.credentialLastUsedAt, lastUsedIp: agent.credentialLastUsedIp, unusedDays: state.unusedDays, thresholdDays: policy.unusedDays, enforced: policy.enforceUnused },
        windowStart: Date.parse(since),
        windowEnd: run.now,
        dedupeKey: `key_unused:${agent.id}:${agent.credentialKeyId}:${since}`,
      });
    }
  }
  // Management keys (admin SDK) follow the same rules.
  for (const key of await run.tx.findBy(ManagementKeyEntity, { organizationId: run.org.id, status: 'ACTIVE' })) {
    const state = keyHygieneState({ issuedAt: key.issuedAt, lastUsedAt: key.lastUsedAt }, policy, run.now);
    const who = { id: key.id, name: `${key.name} (management key)` };
    if (state.old) {
      await raise(run, {
        rule: 'key_age',
        severity: policy.enforceAge ? 'critical' : 'warning',
        agent: who,
        subjectType: 'management_key',
        title: `Management key ${key.name} is ${state.ageDays} days old`,
        detail: `The key tvmk_${key.keyId}_… was issued ${state.ageDays} days ago; the maximum is ${policy.maxAgeDays} days. ${policy.enforceAge ? 'It is refused until an Owner rotates it' : 'Rotate it (Settings → Management keys)'}.`,
        evidence: { keyId: key.keyId, issuedAt: key.issuedAt, ageDays: state.ageDays, maxAgeDays: policy.maxAgeDays, enforced: policy.enforceAge },
        windowStart: Date.parse(key.issuedAt),
        windowEnd: run.now,
        dedupeKey: `key_age:${key.id}:${key.keyId}`,
      });
    }
    if (state.unused) {
      const since = key.lastUsedAt ?? key.issuedAt;
      await raise(run, {
        rule: 'key_unused',
        severity: 'warning',
        agent: who,
        subjectType: 'management_key',
        title: `Management key ${key.name} has not been used for ${state.unusedDays} days`,
        detail: `The key tvmk_${key.keyId}_… was ${key.lastUsedAt ? `last used ${state.unusedDays} days ago` : `issued ${state.unusedDays} days ago and never used`}. ${policy.enforceUnused ? 'It is refused until an Owner rotates it' : 'Revoke it if nothing uses it any more, or rotate it'}.`,
        evidence: { keyId: key.keyId, lastUsedAt: key.lastUsedAt, lastUsedIp: key.lastUsedIp, unusedDays: state.unusedDays, thresholdDays: policy.unusedDays, enforced: policy.enforceUnused },
        windowStart: Date.parse(since),
        windowEnd: run.now,
        dedupeKey: `key_unused:${key.id}:${key.keyId}:${since}`,
      });
    }
  }
}

// ── the job ─────────────────────────────────────────────────────

/** Evaluates one organization's activity since its last run; returns the alerts raised. */
export async function evaluateOrganization(orgId: string, now = Date.now()): Promise<AlertEntity[]> {
  return transaction(async (tx) => {
    // One run per organization at a time, across instances; the transaction holds the lock.
    await tx.query(`SELECT pg_advisory_xact_lock(hashtext('token-vault/alerts/' || $1))`, [orgId]);
    const org = await tx.findOneBy(OrganizationEntity, { id: orgId });
    if (!org) return [];
    const settings = alertSettingsWithDefaults(org.alertSettings);
    const scanned = org.alertsScannedUntil ? Date.parse(org.alertsScannedUntil) : now - FIRST_RUN_MS;
    const from = Math.max(scanned - OVERLAP_MS, now - MAX_CATCH_UP_MS);
    const run: Run = { tx, org, settings, now, raised: [] };
    const on = (r: AlertRule) => settings.rules[r].enabled;
    const lookback = Math.max(on('read_burst') ? settings.rules.read_burst.windowMinutes! : 0, on('repeated_refusals') ? settings.rules.repeated_refusals.windowMinutes! : 0) * MINUTE;
    const acts = await activity(tx, orgId, from - lookback, now);
    const fresh = acts.filter((a) => a.at > from);
    if (fresh.length) {
      if (on('read_burst')) await slidingCount(run, 'read_burst', acts, from);
      if (on('repeated_refusals')) await slidingCount(run, 'repeated_refusals', acts, from);
      if (on('new_source_address')) await newSourceAddress(run, fresh);
      if (on('off_hours')) await offHours(run, fresh);
      if (on('emergency_stop_candidate') && run.raised.length) await emergencyStopCandidates(run);
    }
    await keyHygiene(run);
    await tx.update(OrganizationEntity, { id: orgId }, { alertsScannedUntil: iso(now) });
    return run.raised;
  });
}

/** One run over every organization. */
export async function evaluateAlerts(now = Date.now()): Promise<AlertEntity[]> {
  const orgs = (await db.query(`SELECT id FROM organizations WHERE status = 'ACTIVE' ORDER BY id`)) as { id: string }[];
  const raised: AlertEntity[] = [];
  for (const { id } of orgs) {
    try {
      raised.push(...(await evaluateOrganization(id, now)));
    } catch (e) {
      console.warn(`[alerts] evaluating ${id} failed: ${(e as Error).message}`);
    }
  }
  return raised;
}

let running = false;
/** Starts the alert job (ALERT_INTERVAL_MS; 0 turns it off). */
export function startAlerting(): NodeJS.Timeout | null {
  if (!config.alertIntervalMs) return null;
  const tick = () => {
    if (running) return;
    running = true;
    void evaluateAlerts()
      .catch((e) => console.warn(`[alerts] run failed: ${(e as Error).message}`))
      .finally(() => (running = false));
  };
  return setInterval(tick, config.alertIntervalMs);
}
