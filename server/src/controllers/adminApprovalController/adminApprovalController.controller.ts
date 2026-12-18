import { In } from 'typeorm';
import { PERMISSIONS, type AdminApproval } from '@token-vault/shared';
import { APP_ROUTES } from '../../core/AppRoutes';
import { db } from '../../databases/client';
import { AdminApprovalEntity, ManagementKeyEntity } from '../../entities';
import { HttpError, forbidden, notFound } from '../../lib/errors';
import { ctxHas, orgCtx, requirePermission, requireRecentMfa } from '../../middlewares/auth.middleware';
import { APPROVED_TTL_MS } from '../../middlewares/dual-control.middleware';
import { recordEvent, userActor } from '../../services/auditService/auditService.service';
import { BaseController, bodyId } from '../baseController';
import { adminGuards } from '../guards';

const view = (r: AdminApprovalEntity): AdminApproval => ({
  id: r.id,
  kind: r.kind,
  method: r.method,
  path: r.path,
  body: r.body,
  summary: r.summary,
  status: (r.status === 'PENDING' || r.status === 'APPROVED') && Date.parse(r.expiresAt) <= Date.now() ? 'EXPIRED' : r.status,
  requestedBy: { id: r.requestedBy, name: r.requestedByName },
  requestedAt: r.requestedAt,
  expiresAt: r.expiresAt,
  decidedBy: r.decidedBy ? { id: r.decidedBy, name: r.decidedByName ?? '' } : null,
  decidedAt: r.decidedAt,
  note: r.note,
  usedAt: r.usedAt,
});

/**
 * /api/v1/adminApproval: admin actions held under dual control (hardening H3)
 *   POST /getall         `{status?}` members who can approve see all; others see their own
 *   GET  /getbyid/:id    the requester or an approver
 *   POST /approve        `{id, note?}` grant:approve + recent MFA, never the requester; usable for 1 hour
 *   POST /reject         `{id, note?}` grant:approve
 *   POST /cancel         `{id}` the requester
 *
 * A management key sees only its own held requests and never decides. When the organization has dual
 * control on for the kind, the person who created the key may not approve its request alone either.
 */
export class AdminApprovalController extends BaseController {
  constructor() {
    super(APP_ROUTES.ADMIN_APPROVAL, 'Admin approval', adminGuards);
  }

  protected _initialiseRoutes(): void {
    this.route('post', '/getall', [], async (req) => {
      const ctx = orgCtx(req);
      const approver = !ctx.managementKey && ctxHas(ctx, PERMISSIONS.GRANT_APPROVE);
      const rows = await db.find(AdminApprovalEntity, { where: { organizationId: ctx.org.id, ...(approver ? {} : { requestedBy: ctx.user.id }) }, order: { requestedAt: 'DESC' }, take: 200 });
      let items = rows.map(view);
      const status = (req.body ?? {}).status;
      if (typeof status === 'string' && status) items = items.filter((a) => a.status === status);
      return { items, total: items.length, canApprove: approver };
    });
    this.route('get', '/getbyid/:id', [], async (req) => {
      const ctx = orgCtx(req);
      const r = await db.findOneBy(AdminApprovalEntity, { id: String(req.params.id), organizationId: ctx.org.id });
      if (!r || (r.requestedBy !== ctx.user.id && (ctx.managementKey || !ctxHas(ctx, PERMISSIONS.GRANT_APPROVE)))) throw notFound('Approval');
      return view(r);
    });
    const decide = (decision: 'APPROVED' | 'REJECTED') => async (req: Parameters<typeof orgCtx>[0]) => {
      const ctx = orgCtx(req);
      const r = await db.findOneBy(AdminApprovalEntity, { id: bodyId(req), organizationId: ctx.org.id });
      if (!r) throw notFound('Approval');
      if (r.requestedBy === ctx.user.id) throw forbidden('You asked for this: another member must decide (dual control)');
      if (decision === 'APPROVED' && ctx.org.dualControl?.includes(r.kind)) {
        const key = r.requestedBy.startsWith('mk_') ? await db.findOneBy(ManagementKeyEntity, { id: r.requestedBy, organizationId: ctx.org.id }) : null;
        if (key?.createdBy === ctx.user.id) throw forbidden('You created the management key that asked for this, and this action is under dual control: another member must approve it');
      }
      if (r.status !== 'PENDING') throw new HttpError(409, 'APPROVAL_NOT_PENDING', `This request is ${r.status.toLowerCase()}`);
      if (Date.parse(r.expiresAt) <= Date.now()) throw new HttpError(409, 'APPROVAL_EXPIRED', 'This request expired; it must be asked again');
      const note = typeof req.body?.note === 'string' ? req.body.note.slice(0, 300) : '';
      const changes = { status: decision, decidedBy: ctx.user.id, decidedByName: ctx.user.fullName, decidedAt: new Date().toISOString(), note, ...(decision === 'APPROVED' ? { expiresAt: new Date(Date.now() + APPROVED_TTL_MS).toISOString() } : {}) };
      const done = await db.createQueryBuilder().update(AdminApprovalEntity).set(changes).where(`id = :id AND status = 'PENDING'`, { id: r.id }).execute();
      if (!done.affected) throw new HttpError(409, 'APPROVAL_NOT_PENDING', 'Someone else decided first');
      await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: decision === 'APPROVED' ? 'admin_approval.approved' : 'admin_approval.rejected', target: { type: 'admin_approval', id: r.id, name: r.summary }, severity: 'warning', metadata: { kind: r.kind, requestedBy: r.requestedByName, note } });
      return view(Object.assign(r, changes));
    };
    this.route('post', '/approve', [requirePermission(PERMISSIONS.GRANT_APPROVE), requireRecentMfa], decide('APPROVED'));
    this.route('post', '/reject', [requirePermission(PERMISSIONS.GRANT_APPROVE)], decide('REJECTED'));
    this.route('post', '/cancel', [], async (req) => {
      const ctx = orgCtx(req);
      const r = await db.findOneBy(AdminApprovalEntity, { id: bodyId(req), organizationId: ctx.org.id, requestedBy: ctx.user.id, status: In(['PENDING', 'APPROVED']) });
      if (!r) throw notFound('Approval');
      await db.update(AdminApprovalEntity, { id: r.id }, { status: 'CANCELLED' });
      await recordEvent({ orgId: ctx.org.id, actor: userActor(ctx), eventType: 'admin_approval.cancelled', target: { type: 'admin_approval', id: r.id, name: r.summary }, metadata: { kind: r.kind } });
      return view(Object.assign(r, { status: 'CANCELLED' as const }));
    });
  }
}
