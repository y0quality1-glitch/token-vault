import { dualControl, changesWorkloadIdentity } from '../../middlewares/dual-control.middleware';
import type { Request } from 'express';
import { PERMISSIONS } from '@token-vault/shared';
import { AGENT_ROUTES, APP_ROUTES } from '../../core/AppRoutes';
import { TestWorkloadTokenDto, WorkloadIdentityDto } from '../../databases/repository/workloadIdentity/workloadIdentity.dto';
import { normalizeIp } from '../../lib/net';
import { orgCtx, requirePermission, requireRecentMfa } from '../../middlewares/auth.middleware';
import { validationMiddleware } from '../../middlewares/validation.middleware';
import WorkloadIdentityService from '../../services/workloadIdentityService/workloadIdentityService.service';
import { BaseController, Reply } from '../baseController';
import { adminGuards } from '../guards';
import { developerAuthRoutes } from '../developerSignInController/developerSignInController.controller';

/**
 * /api/v1/workloadIdentity: issuers of workload tokens the organization trusts (spec 4.9.15)
 *   POST   /getall          identities, with their active session counts          any role
 *   POST   /save            create (no id, 201) or update (id)                     policy:manage
 *   DELETE /delete/:id      remove an identity and end its sessions                policy:manage
 *   POST   /sessions        `{id}` active sessions of an identity                  any role
 *   POST   /revokeSessions  `{id}` end every session of an identity                policy:manage
 *   POST   /testToken       `{id, token}` check a token without signing in         policy:manage
 */
export class WorkloadIdentityController extends BaseController {
  constructor(private readonly service = new WorkloadIdentityService()) {
    super(APP_ROUTES.WORKLOAD_IDENTITY, 'Workload identity', adminGuards);
  }

  protected _initialiseRoutes(): void {
    this.route('post', '/getall', [], (req) => this.service.list(orgCtx(req).org.id));
    this.route('post', '/save', [requirePermission(PERMISSIONS.POLICY_MANAGE), requireRecentMfa, validationMiddleware(WorkloadIdentityDto), dualControl('workload_identity', changesWorkloadIdentity)], async (req) => {
      const { identity, created } = await this.service.save(orgCtx(req), req.body as WorkloadIdentityDto);
      return new Reply(identity, created ? 201 : 200);
    });
    this.route('delete', '/delete/:id', [requirePermission(PERMISSIONS.POLICY_MANAGE), requireRecentMfa, dualControl('workload_identity', changesWorkloadIdentity)], async (req) => {
      await this.service.remove(orgCtx(req), String(req.params.id));
      return null;
    });
    this.route('post', '/sessions', [], (req) => this.service.sessions(orgCtx(req).org.id, String(req.body?.id ?? '')));
    this.route('post', '/revokeSessions', [requirePermission(PERMISSIONS.POLICY_MANAGE)], (req) => this.service.revokeSessions(orgCtx(req), String(req.body?.id ?? '')));
    this.route('post', '/testToken', [requirePermission(PERMISSIONS.POLICY_MANAGE), validationMiddleware(TestWorkloadTokenDto)], (req) => {
      const b = req.body as TestWorkloadTokenDto;
      return this.service.testToken(orgCtx(req).org.id, b.id, b.token);
    });
  }
}

/**
 * /agent/v1/auth: how a workload gets an agent credential without a stored key.
 *   POST /workload   `{token, identity_id?, agent_id?}` → `{access_token, expires_at, …}` (no Authorization header)
 */
export class AgentAuthController extends BaseController {
  constructor(private readonly service = new WorkloadIdentityService()) {
    super(AGENT_ROUTES.AUTH, 'Agent sign-in');
  }

  protected _initialiseRoutes(): void {
    this.route('post', '/workload', [], async (req: Request) => new Reply(await this.service.login({ body: req.body, sourceIp: normalizeIp(req.ip) }), 200, 'Signed In'));
    // Hardening H6b: developer sign-in (device authorization grant) and developer sessions.
    developerAuthRoutes((method, sub, middlewares, handler) => this.route(method, sub, middlewares, handler));
  }
}
