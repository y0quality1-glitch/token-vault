import type { Request } from 'express';
import { PERMISSIONS } from '@token-vault/shared';
import { APP_ROUTES } from '../../core/AppRoutes';
import { HttpError } from '../../lib/errors';
import { OidcError, discover, issuerProblem } from '../../lib/oidc';
import { dualControl } from '../../middlewares/dual-control.middleware';
import { orgCtx, requirePermission, requireRecentMfa } from '../../middlewares/auth.middleware';
import SsoService from '../../services/ssoService/ssoService.service';
import { BaseController } from '../baseController';
import { adminGuards } from '../guards';

/**
 * /api/v1/sso: the organization's single sign-on connection (hardening H1c).
 *   POST /getSettings     the connection (never the client secret) and the redirect URI     org:read
 *   POST /checkIssuer     `{issuer}` reads the provider's discovery document                org:manage
 *   POST /saveSettings    the connection; opening it up can need a second person           org:manage + recent MFA
 *   POST /remove          removes it; sessions from it end                                  org:manage + recent MFA
 */
export class SsoController extends BaseController {
  constructor(private readonly service = new SsoService()) {
    super(APP_ROUTES.SSO, 'Single sign-on', adminGuards);
  }

  protected _initialiseRoutes(): void {
    const read = requirePermission(PERMISSIONS.ORG_READ);
    const manage = requirePermission(PERMISSIONS.ORG_MANAGE);
    const relaxes = (req: Request) => this.service.relaxation(req.ctx!.org!.id, req.body);
    const removesSsoOnly = async (req: Request) => (req.ctx!.org!.ssoOnly ? 'Single sign-on: remove it, so members sign in with passwords again' : null);
    this.route('post', '/getSettings', [read], (req) => this.service.settings(orgCtx(req).org.id));
    this.route('post', '/checkIssuer', [manage], async (req) => {
      const issuer = String(req.body?.issuer ?? '').trim().replace(/\/+$/, '');
      const problem = issuerProblem(issuer);
      if (problem) throw new HttpError(400, 'VALIDATION_ERROR', 'Check the issuer', { fields: { issuer: problem } });
      try {
        const meta = await discover(issuer, { refresh: true });
        return { ok: true, issuer: meta.issuer, authorizationEndpoint: meta.authorizationEndpoint, tokenEndpoint: meta.tokenEndpoint, jwksUri: meta.jwksUri };
      } catch (e) {
        if (e instanceof OidcError) throw new HttpError(400, 'VALIDATION_ERROR', 'Check the issuer', { fields: { issuer: e.message } });
        throw e;
      }
    });
    this.route('post', '/saveSettings', [manage, requireRecentMfa, dualControl('security_settings', relaxes)], (req) => this.service.save(orgCtx(req), req.body));
    this.route('post', '/remove', [manage, requireRecentMfa, dualControl('security_settings', removesSsoOnly)], (req) => this.service.remove(orgCtx(req)));
  }
}
