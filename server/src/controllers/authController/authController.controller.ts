import type { Request } from 'express';
import { APP_ROUTES } from '../../core/AppRoutes';
import { ChangePasswordDto, ForgotPasswordDto, LoginDto, MfaCodeDto, SelectOrganizationDto, SessionIdDto } from '../../databases/repository/auth/auth.dto';
import { HttpError } from '../../lib/errors';
import { normalizeIp } from '../../lib/net';
import { clearSessionCookie, requireSession, requireSessionForMfa, sessionToken, setSessionCookie } from '../../middlewares/auth.middleware';
import { validationMiddleware } from '../../middlewares/validation.middleware';
import AuthService, { sessionInfo } from '../../services/authService/authService.service';
import { BaseController } from '../baseController';

const meta = (req: Request) => ({ ip: normalizeIp(req.ip), userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined });

/**
 * /api/v1/auth
 *   POST /login                  email + password: session (httpOnly cookie; never in the body). With a
 *                                second factor, `mfa.pending` is true until POST /mfa/verify
 *   POST /logout                 ends the session
 *   POST /forgotPassword         placeholder
 *   GET  /me                     the signed-in user, memberships, current organization, permissions, MFA state
 *   POST /selectOrganization     switch the session's organization
 *   POST /mfa/verify             `{code}` TOTP or recovery code: completes sign-in, or refreshes for step-up
 *   POST /mfa/totp/start         a new authenticator secret (otpauth URL for the QR code)
 *   POST /mfa/totp/confirm       `{code}` turns MFA on; returns ten recovery codes, once
 *   POST /mfa/disable            `{code}` (refused when an organization requires MFA for the user)
 *   POST /mfa/recoveryCodes      `{code}` new recovery codes
 *   POST /sessions               the user's console sessions
 *   POST /sessions/revoke        `{id}` · POST /sessions/revokeOthers
 *   POST /changePassword         `{currentPassword, newPassword}`; other sessions end
 */
export class AuthController extends BaseController {
  constructor(private readonly service = new AuthService()) {
    super(APP_ROUTES.AUTH, 'Session');
  }

  protected _initialiseRoutes(): void {
    this.route('post', '/login', [validationMiddleware(LoginDto)], async (req, res) => {
      const { token, info } = await this.service.login(req.body as LoginDto, meta(req));
      setSessionCookie(res, token);
      return info;
    });
    this.route('post', '/logout', [], async (req, res) => {
      const out = await this.service.logout(sessionToken(req));
      clearSessionCookie(res);
      return out;
    });
    this.route('post', '/forgotPassword', [validationMiddleware(ForgotPasswordDto)], () => this.service.forgotPassword());
    // The lenient form: the console reads /me to learn that a second factor or enrollment is needed.
    this.route('get', '/me', [requireSessionForMfa], (req) => sessionInfo(req.ctx!.user, req.ctx!.org?.id ?? null, req.ctx!.session));
    this.route('post', '/selectOrganization', [requireSessionForMfa, validationMiddleware(SelectOrganizationDto)], (req) => this.service.selectOrganization(req.ctx!, (req.body as SelectOrganizationDto).organizationId));

    this.route('post', '/mfa/verify', [requireSessionForMfa, validationMiddleware(MfaCodeDto)], (req) => this.service.verifyMfa(req.ctx!, (req.body as MfaCodeDto).code, meta(req)));
    this.route('post', '/mfa/totp/start', [requireSessionForMfa], (req) => {
      // A pending sign-in can't replace an existing factor: only enrollment, or a complete session.
      if (req.ctx!.session.mfaPending) throw new HttpError(401, 'MFA_REQUIRED', 'Enter your current code first');
      return this.service.startTotp(req.ctx!);
    });
    this.route('post', '/mfa/totp/confirm', [requireSessionForMfa, validationMiddleware(MfaCodeDto)], (req) => {
      if (req.ctx!.session.mfaPending) throw new HttpError(401, 'MFA_REQUIRED', 'Enter your current code first');
      return this.service.confirmTotp(req.ctx!, (req.body as MfaCodeDto).code);
    });
    this.route('post', '/mfa/disable', [requireSession, validationMiddleware(MfaCodeDto)], (req) => this.service.disableMfa(req.ctx!, (req.body as MfaCodeDto).code));
    this.route('post', '/mfa/recoveryCodes', [requireSession, validationMiddleware(MfaCodeDto)], (req) => this.service.regenerateRecoveryCodes(req.ctx!, (req.body as MfaCodeDto).code));

    this.route('post', '/sessions', [requireSessionForMfa], (req) => this.service.listSessions(req.ctx!));
    this.route('post', '/sessions/revoke', [requireSession, validationMiddleware(SessionIdDto)], (req) => this.service.revokeSession(req.ctx!, (req.body as SessionIdDto).id));
    this.route('post', '/sessions/revokeOthers', [requireSession], (req) => this.service.revokeOtherSessions(req.ctx!));
    this.route('post', '/changePassword', [requireSession, validationMiddleware(ChangePasswordDto)], (req) => {
      const b = req.body as ChangePasswordDto;
      return this.service.changePassword(req.ctx!, b.currentPassword, b.newPassword);
    });
  }
}
