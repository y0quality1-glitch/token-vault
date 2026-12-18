import { ALERT_RULES, ALERT_RULE_KEYS, ALERT_RULE_LABELS, alertSettingsWithDefaults, isKeyHygieneRule, type Alert, type AlertSettings, type AlertStatus, type SiemReader, type WorkingHours } from '@token-vault/shared';
import { db, transaction } from '../../databases/client';
import { AlertEntity, OrganizationEntity, SiemReaderEntity } from '../../entities';
import { hashSecret } from '../../lib/crypto';
import { HttpError, badRequest, notFound } from '../../lib/errors';
import { newId } from '../../lib/ids';
import { recordEvent, userActor } from '../auditService/auditService.service';
import type { OrgContext } from '../baseService';
import { invalidateKeyPolicy } from '../agentService/keyHygiene';
import { evaluateOrganization } from './alerting';
import { generateSiemKey, maskSiemKey } from './siem';

export const alertView = (a: AlertEntity): Alert => ({
  id: a.id,
  rule: a.rule,
  severity: a.severity,
  status: a.status,
  subject: { type: a.subjectType ?? 'agent', id: a.subjectId, name: a.subjectName },
  title: a.title,
  detail: a.detail,
  evidence: a.evidence,
  windowStart: a.windowStart,
  windowEnd: a.windowEnd,
  agentPaused: a.agentPaused,
  createdAt: a.createdAt,
  acknowledgedBy: a.acknowledgedBy ? { id: a.acknowledgedBy, name: a.acknowledgedByName ?? '' } : null,
  acknowledgedAt: a.acknowledgedAt,
  resolvedBy: a.resolvedBy ? { id: a.resolvedBy, name: a.resolvedByName ?? '' } : null,
  resolvedAt: a.resolvedAt,
  note: a.note,
});

const readerView = (r: SiemReaderEntity): SiemReader => ({ id: r.id, name: r.name, maskedKey: maskSiemKey(r.keyId), createdBy: { id: r.createdBy, name: r.createdByName }, createdAt: r.createdAt, lastUsedAt: r.lastUsedAt, revokedAt: r.revokedAt });

const STATUSES: AlertStatus[] = ['OPEN', 'ACKNOWLEDGED', 'RESOLVED'];
const TIME = /^([01]\d|2[0-3]):[0-5]\d$/;

/** Checks and normalizes settings sent by the console; throws a 400 naming each bad field. */
export function parseAlertSettings(body: unknown): AlertSettings {
  const b = (body && typeof body === 'object' ? body : {}) as { rules?: Record<string, Record<string, unknown>>; workingHours?: unknown };
  const fields: Record<string, string> = {};
  const current = alertSettingsWithDefaults(null);
  const rules = {} as AlertSettings['rules'];
  for (const def of ALERT_RULES) {
    const r = (b.rules?.[def.rule] ?? {}) as Record<string, unknown>;
    const base = current.rules[def.rule];
    const keyRule = isKeyHygieneRule(def.rule);
    // The API key rules never pause the agent; instead they can refuse the key (enforce).
    const out = { ...base, enabled: r.enabled === undefined ? base.enabled : r.enabled === true, pauseAgent: keyRule ? false : r.pauseAgent === true };
    if (keyRule) out.enforce = r.enforce === true;
    else if (r.enforce !== undefined) fields[`rules.${def.rule}.enforce`] = 'Only the API key rules can be enforced';
    if (def.threshold) {
      const v = r.threshold === undefined ? base.threshold : Number(r.threshold);
      if (!Number.isInteger(v) || v! < def.threshold.min || v! > def.threshold.max) fields[`rules.${def.rule}.threshold`] = `A whole number from ${def.threshold.min} to ${def.threshold.max}`;
      else out.threshold = v;
    }
    if (def.window) {
      const v = r.windowMinutes === undefined ? base.windowMinutes : Number(r.windowMinutes);
      if (!Number.isInteger(v) || v! < def.window.min || v! > def.window.max) fields[`rules.${def.rule}.windowMinutes`] = `Minutes, from ${def.window.min} to ${def.window.max}`;
      else out.windowMinutes = v;
    }
    rules[def.rule] = out;
  }
  for (const k of Object.keys(b.rules ?? {})) if (!(ALERT_RULE_KEYS as string[]).includes(k)) fields[`rules.${k}`] = 'Unknown rule';

  let workingHours: WorkingHours | null = null;
  if (b.workingHours) {
    const w = b.workingHours as Partial<WorkingHours>;
    const days = Array.isArray(w.days) ? [...new Set(w.days)].sort() : [];
    if (!days.length || days.some((d) => !Number.isInteger(d) || d < 1 || d > 7)) fields['workingHours.days'] = 'Choose at least one day';
    if (typeof w.start !== 'string' || !TIME.test(w.start)) fields['workingHours.start'] = 'A time, HH:MM';
    if (typeof w.end !== 'string' || !TIME.test(w.end)) fields['workingHours.end'] = 'A time, HH:MM';
    else if (typeof w.start === 'string' && w.end <= w.start) fields['workingHours.end'] = 'After the start (hours that cross midnight are not supported)';
    let zoneOk = typeof w.timeZone === 'string' && w.timeZone.length > 0;
    try {
      if (zoneOk) new Intl.DateTimeFormat('en-US', { timeZone: w.timeZone });
    } catch {
      zoneOk = false;
    }
    if (!zoneOk) fields['workingHours.timeZone'] = 'An IANA time zone, e.g. Europe/Berlin';
    workingHours = { days, start: w.start as string, end: w.end as string, timeZone: w.timeZone as string };
  }
  if (Object.keys(fields).length) throw new HttpError(400, 'VALIDATION_ERROR', 'Check the alert settings', { fields });
  return { rules, workingHours };
}

/**
 * What a settings change relaxes (for dual control): a rule turned off, a higher threshold, a shorter
 * counting window, pausing or key enforcement turned off, working hours removed or widened. Null when
 * it relaxes nothing.
 */
export function alertSettingsRelaxed(before: AlertSettings, after: AlertSettings): string | null {
  const parts: string[] = [];
  for (const rule of ALERT_RULE_KEYS) {
    const b = before.rules[rule];
    const a = after.rules[rule];
    const label = ALERT_RULE_LABELS[rule];
    if (b.enabled && !a.enabled) parts.push(`turn off "${label}"`);
    if (b.threshold !== undefined && a.threshold !== undefined && a.threshold > b.threshold) parts.push(`raise "${label}" from ${b.threshold} to ${a.threshold}`);
    if ((rule === 'read_burst' || rule === 'repeated_refusals') && a.windowMinutes! < b.windowMinutes!) parts.push(`shorten the window of "${label}" to ${a.windowMinutes} minutes`);
    if (b.pauseAgent && !a.pauseAgent) parts.push(`stop pausing agents on "${label}"`);
    if (b.enforce && !a.enforce) parts.push(`stop enforcing "${label}"`);
  }
  if (before.workingHours && !after.workingHours) parts.push('remove the working hours');
  else if (before.workingHours && after.workingHours) {
    const bw = before.workingHours;
    const aw = after.workingHours;
    if (aw.days.some((d) => !bw.days.includes(d)) || aw.start < bw.start || aw.end > bw.end || aw.timeZone !== bw.timeZone) parts.push(`change working hours to ${aw.start}–${aw.end}`);
  }
  return parts.length ? `Relax alert rules: ${parts.join('; ')}` : null;
}

/** Alerts (Audit → Alerts), their rules (Settings → Alerts) and SIEM readers (hardening H4c). */
export default class AlertService {
  async list(orgId: string, q: { status?: string; rule?: string; agentId?: string; limit?: number }) {
    const qb = db.getRepository(AlertEntity).createQueryBuilder('a').where('a.organization_id = :org', { org: orgId });
    if (q.status && (STATUSES as string[]).includes(q.status)) qb.andWhere('a.status = :status', { status: q.status });
    if (q.rule && (ALERT_RULE_KEYS as string[]).includes(q.rule)) qb.andWhere('a.rule = :rule', { rule: q.rule });
    if (q.agentId) qb.andWhere('a.subject_id = :agent', { agent: String(q.agentId) });
    const limit = Math.min(Math.max(Number(q.limit) || 100, 1), 500);
    const rows = await qb.orderBy('a.created_at', 'DESC').addOrderBy('a.id', 'DESC').limit(limit).getMany();
    const counts: { status: AlertStatus; n: string }[] = await db.query(`SELECT status, count(*) AS n FROM alerts WHERE organization_id = $1 AND status <> 'RESOLVED' GROUP BY status`, [orgId]);
    return { items: rows.map(alertView), open: Number(counts.find((c) => c.status === 'OPEN')?.n ?? 0), acknowledged: Number(counts.find((c) => c.status === 'ACKNOWLEDGED')?.n ?? 0) };
  }

  async get(orgId: string, id: string): Promise<Alert> {
    const a = await db.findOneBy(AlertEntity, { id, organizationId: orgId });
    if (!a) throw notFound('Alert');
    return alertView(a);
  }

  /** Acknowledge (someone is looking) or resolve (done, with what was found). */
  async setStatus(ctx: OrgContext, id: string, status: 'ACKNOWLEDGED' | 'RESOLVED', note?: string): Promise<Alert> {
    const text = typeof note === 'string' ? note.trim().slice(0, 1000) : '';
    return transaction(async (tx) => {
      const a = await tx.findOneBy(AlertEntity, { id, organizationId: ctx.org.id });
      if (!a) throw notFound('Alert');
      if (a.status === 'RESOLVED') throw new HttpError(409, 'ALERT_RESOLVED', 'This alert is already resolved');
      if (status === 'ACKNOWLEDGED' && a.status !== 'OPEN') throw new HttpError(409, 'ALERT_ACKNOWLEDGED', 'This alert is already acknowledged');
      const t = new Date().toISOString();
      const who = { by: ctx.user.id, name: ctx.user.fullName };
      await tx.update(
        AlertEntity,
        { id },
        status === 'ACKNOWLEDGED'
          ? { status, acknowledgedBy: who.by, acknowledgedByName: who.name, acknowledgedAt: t, ...(text ? { note: text } : {}) }
          : { status, resolvedBy: who.by, resolvedByName: who.name, resolvedAt: t, ...(a.acknowledgedAt ? {} : { acknowledgedBy: who.by, acknowledgedByName: who.name, acknowledgedAt: t }), ...(text ? { note: text } : {}) },
      );
      await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: status === 'ACKNOWLEDGED' ? 'alert.acknowledged' : 'alert.resolved', target: { type: 'alert', id, name: a.title }, metadata: { rule: a.rule, agentId: a.subjectId, note: text } }, tx);
      return alertView((await tx.findOneBy(AlertEntity, { id }))!);
    });
  }

  /** Runs the rules for this organization now (the job runs every ALERT_INTERVAL_MS anyway). */
  async checkNow(ctx: OrgContext) {
    const raised = await evaluateOrganization(ctx.org.id);
    return { raised: raised.map(alertView) };
  }

  async settings(orgId: string): Promise<AlertSettings> {
    const org = await db.findOneBy(OrganizationEntity, { id: orgId });
    return alertSettingsWithDefaults(org?.alertSettings);
  }

  async saveSettings(ctx: OrgContext, body: unknown): Promise<AlertSettings> {
    const next = parseAlertSettings(body);
    const saved = await transaction(async (tx) => {
      const org = await tx.findOneBy(OrganizationEntity, { id: ctx.org.id });
      if (!org) throw notFound('Organization');
      const before = alertSettingsWithDefaults(org.alertSettings);
      await tx.update(OrganizationEntity, { id: org.id }, { alertSettings: next, updatedAt: new Date().toISOString() });
      const relaxed = alertSettingsRelaxed(before, next);
      const changed = ALERT_RULE_KEYS.filter((r) => JSON.stringify(before.rules[r]) !== JSON.stringify(next.rules[r]));
      await recordEvent({ orgId: org.id, actor: userActor(ctx), eventType: 'organization.alert_settings_updated', target: { type: 'organization', id: org.id, name: org.name }, severity: relaxed ? 'warning' : 'info', metadata: { changedRules: changed, ...(relaxed ? { relaxed } : {}), workingHours: next.workingHours ? `${next.workingHours.start}–${next.workingHours.end} ${next.workingHours.timeZone}, days ${next.workingHours.days.join(',')}` : 'none' } }, tx);
      return next;
    });
    invalidateKeyPolicy(ctx.org.id); // after the commit, so no request caches the old rules
    return saved;
  }

  // ── SIEM readers ──────────────────────────────────────────────

  async readers(orgId: string): Promise<{ items: SiemReader[] }> {
    const rows = await db.find(SiemReaderEntity, { where: { organizationId: orgId }, order: { createdAt: 'DESC' } });
    return { items: rows.map(readerView) };
  }

  /** A new reader; the key is returned once. */
  async createReader(ctx: OrgContext, name: unknown): Promise<{ reader: SiemReader; key: string }> {
    const n = typeof name === 'string' ? name.trim() : '';
    if (!n || n.length > 80) throw badRequest('Name the reader (1 to 80 characters), e.g. "Splunk"', { fields: { name: 'Required, at most 80 characters' } });
    const { keyId, key } = generateSiemKey();
    const row: SiemReaderEntity = Object.assign(new SiemReaderEntity(), { id: newId('siem'), organizationId: ctx.org.id, name: n, keyId, keyHash: hashSecret(key), createdBy: ctx.user.id, createdByName: ctx.user.fullName, createdAt: new Date().toISOString(), lastUsedAt: null, revokedAt: null, revokedBy: null });
    await transaction(async (tx) => {
      await tx.insert(SiemReaderEntity, row);
      await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'siem_reader.created', target: { type: 'siem_reader', id: row.id, name: n }, severity: 'warning', metadata: { keyId } }, tx);
    });
    return { reader: readerView(row), key };
  }

  async revokeReader(ctx: OrgContext, id: string): Promise<SiemReader> {
    return transaction(async (tx) => {
      const r = await tx.findOneBy(SiemReaderEntity, { id, organizationId: ctx.org.id });
      if (!r) throw notFound('SIEM reader');
      if (r.revokedAt) return readerView(r);
      const t = new Date().toISOString();
      await tx.update(SiemReaderEntity, { id }, { revokedAt: t, revokedBy: ctx.user.id });
      await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'siem_reader.revoked', target: { type: 'siem_reader', id, name: r.name } }, tx);
      return readerView({ ...r, revokedAt: t, revokedBy: ctx.user.id } as SiemReaderEntity);
    });
  }
}

