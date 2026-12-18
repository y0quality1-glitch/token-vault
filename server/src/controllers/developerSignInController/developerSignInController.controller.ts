import type { Request } from 'express';
import { APP_ROUTES } from '../../core/AppRoutes';
import { normalizeIp } from '../../lib/net';
import { HttpError } from '../../lib/errors';
import { orgCtx, requireRecentMfa } from '../../middlewares/auth.middleware';
import DeveloperSignInService, { pollDeviceToken, refreshDeveloperSession, resolveDeveloperSession, signOutDeveloperSession, startDeviceSignIn } from '../../services/developerSignInService/developerSignInService.service';
import { BaseController, Reply } from '../baseController';
import { adminGuards } from '../guards';

/**
 * Hardening H6b, console side (session cookie):
 *   POST /deviceSignIn/lookup    `{userCode}` → the tool's name and address, and the agents you may pick   any member
 *   POST /deviceSignIn/approve   `{userCode, agentId}`                                                       recent MFA
 *   POST /deviceSignIn/deny      `{userCode}`                                                                any member
 *   POST /developerSession/getall `{agentId?}` current developer sessions (yours; your agents'; all with agent:manage:any)
 *   POST /developerSession/revoke `{id}`
 */
export class DeviceSignInController extends BaseController {
  constructor(private readonly service = new DeveloperSignInService()) {
    super(APP_ROUTES.DEVICE_SIGN_IN, 'Device sign-in', adminGuards);
  }

  protected _initialiseRoutes(): void {
    this.route('post', '/lookup', [], (req) => this.service.lookup(orgCtx(req), req.body ?? {}));
    this.route('post', '/approve', [requireRecentMfa], (req) => this.service.approve(orgCtx(req), req.body ?? {}));
    this.route('post', '/deny', [], (req) => this.service.deny(orgCtx(req), req.body ?? {}));
  }
}

export class DeveloperSessionController extends BaseController {
  constructor(private readonly service = new DeveloperSignInService()) {
    super(APP_ROUTES.DEVELOPER_SESSION, 'Developer session', adminGuards);
  }

  protected _initialiseRoutes(): void {
    this.route('post', '/getall', [], (req) => this.service.list(orgCtx(req), req.body ?? {}));
    this.route('post', '/revoke', [], (req) => this.service.revoke(orgCtx(req), req.body ?? {}));
  }
}

/**
 * Agent API side, under /agent/v1/auth (no agent credential; mounted by AgentAuthController):
 *   POST /device/start       `{client_name?}` → `{device_code, user_code, verification_uri, …}`
 *   POST /device/token       `{device_code}` → 400 authorization_pending | slow_down | access_denied | expired_token, or the tokens
 *   POST /developer/refresh  `{refresh_token}` → a new access token
 *   POST /developer/logout   Bearer access token, or `{refresh_token}`: ends the session
 *   POST /developer/session  Bearer access token → who and what the session acts as
 */
type AddRoute = (method: 'post', sub: string, middlewares: [], handler: (req: Request) => Promise<unknown>) => void;

export function developerAuthRoutes(route: AddRoute) {
  route('post', '/device/start', [], async (req: Request) => new Reply(await startDeviceSignIn({ body: req.body, sourceIp: normalizeIp(req.ip) }), 200, 'Sign-in started'));
  route('post', '/device/token', [], async (req: Request) => new Reply(await pollDeviceToken({ body: req.body, sourceIp: normalizeIp(req.ip) }), 200, 'Signed In'));
  route('post', '/developer/refresh', [], async (req: Request) => new Reply(await refreshDeveloperSession({ body: req.body, sourceIp: normalizeIp(req.ip) }), 200, 'Refreshed'));
  route('post', '/developer/logout', [], async (req: Request) => new Reply(await signOutDeveloperSession({ authorization: req.headers.authorization, body: req.body }), 200, 'Signed Out'));
  route('post', '/developer/session', [], async (req: Request) => {
    const token = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? '')?.[1] ?? '';
    const s = await resolveDeveloperSession(token, normalizeIp(req.ip));
    if (!s) throw new HttpError(401, 'SESSION_ENDED', 'The developer session ended; sign in again (token-vault login)');
    return {
      session_id: s.session.id,
      agent: { id: s.agent.id, name: s.agent.name },
      user: { id: s.actingUser.sub, email: s.actingUser.email, name: s.actingUser.name, role: s.actingUser.groups[0] },
      organization_id: s.session.organizationId,
      client_name: s.session.clientName,
      access_expires_at: s.session.accessExpiresAt,
      session_expires_at: s.session.expiresAt,
    };
  });
}
