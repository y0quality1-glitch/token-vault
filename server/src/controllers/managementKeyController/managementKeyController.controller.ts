import { MFA_ADMIN_ROLES, PERMISSIONS } from '@token-vault/shared';
import type { Request } from 'express';
import { APP_ROUTES } from '../../core/AppRoutes';
import { orgCtx, requirePermission, requireRecentMfa } from '../../middlewares/auth.middleware';
import { dualControl } from '../../middlewares/dual-control.middleware';
import ManagementKeyService from '../../services/managementKeyService/managementKeyService.service';
import { BaseController, created } from '../baseController';
import { adminGuards } from '../guards';

/** A new key with an administrative role is like giving someone one (dual control: admin_roles). */
const issuesAdminKey = async (req: Request) => ((MFA_ADMIN_ROLES as readonly string[]).includes(String(req.body?.role)) ? `Create management key "${String(req.body?.name ?? '').trim().slice(0, 80)}" with the role ${req.body.role}` : null);

/**
 * /api/v1/managementKey: keys for the admin SDK. Owner only (org:manage); a management key cannot call these.
 *   POST /getall           every key, active and revoked (never the key itself)
 *   POST /create           `{name, description?, role, permissions?}` → `{key, managementKey}` (shown once); recent MFA
 *   POST /rotate           `{id, graceMinutes?}` → `{key, managementKey}`; the old key stays valid for the grace period; recent MFA
 *   POST /revokePrevious   `{id}` ends a rotation's grace period now
 *   POST /revoke           `{id}` revokes the key at once
 */
export class ManagementKeyController extends BaseController {
  constructor(private readonly service = new ManagementKeyService()) {
    super(APP_ROUTES.MANAGEMENT_KEY, 'Management key', adminGuards);
  }

  protected _initialiseRoutes(): void {
    const owner = requirePermission(PERMISSIONS.ORG_MANAGE);
    this.route('post', '/getall', [owner], (req) => this.service.list(orgCtx(req)));
    this.route('post', '/create', [owner, requireRecentMfa, dualControl('admin_roles', issuesAdminKey)], async (req) => created(await this.service.create(orgCtx(req), req.body), 'Management key created: copy it now, it is not shown again'));
    this.route('post', '/rotate', [owner, requireRecentMfa], async (req) => this.service.rotate(orgCtx(req), req.body));
    this.route('post', '/revokePrevious', [owner], (req) => this.service.revokePrevious(orgCtx(req), req.body));
    this.route('post', '/revoke', [owner], (req) => this.service.revoke(orgCtx(req), req.body));
  }
}
