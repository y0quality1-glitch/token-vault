import { createHash } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { MANAGEMENT_KEY_APPROVAL_KINDS, MFA_ADMIN_ROLES, alertSettingsWithDefaults, canonicalJson, type DualControlKind } from '@token-vault/shared';
import { GenericResponse } from '../core/GenericResponse';
import { db } from '../databases/client';
import { AdminApprovalEntity, OrganizationEntity, PolicyEntity, SecretEntity } from '../entities';
import { newId } from '../lib/ids';
import { recordEvent, userActor } from '../services/auditService/auditService.service';
import { alertSettingsRelaxed, parseAlertSettings } from '../services/alertService/alertService.service';

/**
 * Dual control (hardening H3). When the organization puts an action kind under dual control, the
 * request is held: an `admin_approvals` row records the exact request (method, path, validated body)
 * and answers 202 DUAL_CONTROL_REQUIRED. Another member with `grant:approve` approves it (never the
 * requester); the requester then sends the same request again with `x-tv-approval-id`, and it runs
 * once. Pending requests expire after 24 hours; an approval must be used within 1 hour.
 *
 * Place after permission, step-up and validation checks, so only requests that would otherwise run
 * are held. `applies` returns a one-line summary when this request falls under the kind, else null.
 *
 * A management key (admin SDK) is always held for the kinds in MANAGEMENT_KEY_APPROVAL_KINDS (revealing
 * production secrets, granting them, weakening policies), whatever the organization chose for people:
 * it has no second factor to step up with. The key replays the request the same way once approved.
 */
export const PENDING_TTL_MS = 24 * 3_600_000;
export const APPROVED_TTL_MS = 3_600_000;

export const digestOf = (method: string, path: string, body: unknown) => createHash('sha256').update(canonicalJson({ method, path, body: body ?? {} })).digest('hex');
/** The admin API path of a request (what the console replays), without the /api/v1 prefix or a query. */
const pathOf = (req: Request) => req.originalUrl.split('?')[0]!.replace(/^\/api\/v1/, '');

export function dualControl(kind: DualControlKind, applies: (req: Request) => Promise<string | null>) {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const ctx = req.ctx!;
      const forKey = !!ctx.managementKey && (MANAGEMENT_KEY_APPROVAL_KINDS as readonly string[]).includes(kind);
      if (!ctx.org || (!ctx.org.dualControl?.includes(kind) && !forKey)) return next();
      const summary = await applies(req);
      if (!summary) return next();
      const path = pathOf(req);
      const body = JSON.parse(JSON.stringify(req.body ?? {}));
      const digest = digestOf(req.method, path, body);
      const actor = userActor(ctx);
      const given = req.headers['x-tv-approval-id'];
      if (typeof given === 'string' && given) {
        // Single use: only one request can turn the approval into USED.
        const used = await db.query(
          `UPDATE admin_approvals SET status = 'USED', used_at = now()
           WHERE id = $1 AND organization_id = $2 AND requested_by = $3 AND kind = $4 AND body_digest = $5 AND status = 'APPROVED' AND expires_at > now()
           RETURNING id`,
          [given, ctx.org.id, ctx.user.id, kind, digest],
        );
        if (!(Array.isArray(used[0]) ? used[0] : used).length) {
          const row = await db.findOneBy(AdminApprovalEntity, { id: given, organizationId: ctx.org.id });
          const why = !row || row.requestedBy !== ctx.user.id || row.bodyDigest !== digest ? 'That approval is for a different request' : row.status === 'PENDING' ? 'It has not been approved yet' : row.status === 'USED' ? 'It was already used; ask again' : row.status === 'REJECTED' ? `It was rejected${row.note ? `: ${row.note}` : ''}` : 'It expired; ask again';
          res.status(409).json(GenericResponse.failure(why, row?.status === 'PENDING' ? 'APPROVAL_PENDING' : 'APPROVAL_INVALID'));
          return;
        }
        await recordEvent({ orgId: ctx.org.id, actor, eventType: 'admin_approval.used', target: { type: 'admin_approval', id: given, name: summary }, metadata: { kind, path } });
        return next();
      }
      // The same request already waiting: answer with it instead of a new one.
      let row = await db.findOne(AdminApprovalEntity, { where: { organizationId: ctx.org.id, requestedBy: ctx.user.id, bodyDigest: digest, status: 'PENDING' }, order: { requestedAt: 'DESC' } });
      if (row && Date.parse(row.expiresAt) <= Date.now()) row = null;
      if (!row) {
        row = Object.assign(new AdminApprovalEntity(), {
          id: newId('aap'),
          organizationId: ctx.org.id,
          kind,
          method: req.method,
          path,
          body,
          bodyDigest: digest,
          summary: summary.slice(0, 300),
          status: 'PENDING' as const,
          requestedBy: ctx.user.id,
          requestedByName: ctx.user.fullName,
          requestedAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + PENDING_TTL_MS).toISOString(),
          decidedBy: null,
          decidedByName: null,
          decidedAt: null,
          note: '',
          usedAt: null,
        });
        await db.save(row);
        await recordEvent({ orgId: ctx.org.id, actor, eventType: 'admin_approval.requested', target: { type: 'admin_approval', id: row.id, name: row.summary }, severity: 'warning', metadata: { kind, path } });
      }
      res.status(202).json(
        GenericResponse.success('Approval Required', {
          approval_id: row.id,
          status: 'PENDING',
          decision_code: 'DUAL_CONTROL_REQUIRED',
          kind,
          summary: row.summary,
          expires_at: row.expiresAt,
          reason: ctx.managementKey
            ? `A person must approve this before a management key can do it: ${row.summary}. A member who can approve (Owner or Security Admin) decides under Settings → Admin approvals; then send the same request again with x-tv-approval-id.`
            : `${ctx.org.name} requires a second person to approve this: ${row.summary}. Another member who can approve (Owner or Security Admin) decides under Settings → Admin approvals.`,
        }),
      );
    } catch (e) {
      next(e);
    }
  };
}

// ---------------------------------------------------------------- which requests each kind covers

/** /secret/retrieve: revealing a production secret's value. */
export const revealsProduction = async (req: Request) => {
  const s = await db.findOneBy(SecretEntity, { id: String(req.body?.id ?? ''), organizationId: req.ctx!.org!.id });
  return s?.environment === 'production' ? `Reveal the value of ${s.name} (production)${Array.isArray(req.body?.fields) && req.body.fields.length ? `, fields ${req.body.fields.join(', ')}` : ''}` : null;
};

/** /secretAccess/save: a grant on a production secret, or a selector that can match production secrets. */
export const grantsProduction = async (req: Request) => {
  const b = req.body ?? {};
  if (b.secretId) {
    const s = await db.findOneBy(SecretEntity, { id: String(b.secretId), organizationId: req.ctx!.org!.id });
    return s?.environment === 'production' ? `Grant agent ${b.agentId} access to ${s.name} (production)` : null;
  }
  const env = b.selector?.environment;
  return !env || env === 'production' ? `Grant agent ${b.agentId} access to every secret matching ${JSON.stringify(b.selector ?? {})}${env ? '' : ' (production included)'}` : null;
};

/** /workloadIdentity/save and /delete: changing which platforms may sign in as agents. */
export const changesWorkloadIdentity = async (req: Request) => (req.method === 'DELETE' ? `Delete workload identity ${req.params.id}` : `${req.body?.id ? 'Change' : 'Add'} workload identity "${req.body?.name ?? ''}" (issuer ${req.body?.issuer ?? ''})`);

/** /policy/save: disabling a deny or approval policy, or changing it to a weaker decision. */
export const weakensPolicy = async (req: Request) => {
  const b = req.body ?? {};
  if (!b.id) return null;
  const p = await db.findOneBy(PolicyEntity, { id: String(b.id), organizationId: req.ctx!.org!.id });
  if (!p || !p.enabled || !['DENY', 'REQUIRE_APPROVAL'].includes(p.effect)) return null;
  if (b.enabled === false) return `Disable ${p.effect === 'DENY' ? 'deny' : 'approval'} policy "${p.name}"`;
  if (b.effect && b.effect !== p.effect && !(p.effect === 'REQUIRE_APPROVAL' && b.effect === 'DENY')) return `Change policy "${p.name}" from ${p.effect} to ${b.effect}`;
  return null;
};

/** /member/save: giving a member an administrative role. */
export const grantsAdminRole = async (req: Request) => ((MFA_ADMIN_ROLES as readonly string[]).includes(String(req.body?.role)) ? `Give member ${req.body.id} the role ${req.body.role}` : null);

/** /alert/saveSettings: turning a rule off, raising a threshold, no longer pausing agents (hardening H4c). */
export const relaxesAlerting = async (req: Request) => {
  const org = await db.findOneBy(OrganizationEntity, { id: req.ctx!.org!.id });
  let next;
  try {
    next = parseAlertSettings(req.body);
  } catch {
    return null; // invalid: the service answers 400
  }
  return alertSettingsRelaxed(alertSettingsWithDefaults(org?.alertSettings), next);
};

/** /alert/createReader: a SIEM reader can read the whole audit stream. */
export const addsSiemReader = async (req: Request) => `Add SIEM reader "${String(req.body?.name ?? '').trim().slice(0, 80)}", which can read every audit record`;

/** /organization/security: relaxing the MFA requirement, or removing actions from dual control. */
export const relaxesSecurity = async (req: Request) => {
  const org = req.ctx!.org!;
  const b = req.body ?? {};
  const rank = { off: 0, admins: 1, all: 2 } as const;
  const parts: string[] = [];
  if (b.mfaRequirement && rank[b.mfaRequirement as keyof typeof rank] < rank[(org.mfaRequirement ?? 'off') as keyof typeof rank]) parts.push(`two-step sign-in from "${org.mfaRequirement}" to "${b.mfaRequirement}"`);
  if (Array.isArray(b.dualControl)) {
    const removed = (org.dualControl ?? []).filter((k) => !b.dualControl.includes(k));
    if (removed.length) parts.push(`dual control off for ${removed.join(', ')}`);
  }
  if (Number.isInteger(b.developerSessionHours) && b.developerSessionHours > (org.developerSessionHours ?? 12)) parts.push(`developer sessions from ${org.developerSessionHours ?? 12} to ${b.developerSessionHours} hours`);
  return parts.length ? `Relax sign-in rules: ${parts.join('; ')}` : null;
};
