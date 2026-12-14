import type { Request, Response } from 'express';
import { APP_ROUTES } from '../../core/AppRoutes';
import { ChangePasswordDto, ForgotPasswordDto, LoginDto, MfaCodeDto, MfaVerifyDto, PasskeyIdDto, PasskeyRegisterDto, PasskeyRenameDto, SelectOrganizationDto, SessionIdDto } from '../../databases/repository/auth/auth.dto';
import { HttpError } from '../../lib/errors';
import { normalizeIp } from '../../lib/net';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import { config } from '../../config';
import { clearSessionCookie, readCookie, requireCredentialControl, requireRecentMfa, requireSession, requireSessionForMfa, sessionToken, setSessionCookie } from '../../middlewares/auth.middleware';
import { SSO_COOKIE, SSO_LOGIN_TTL_MS, SsoFailure, completeSso, startSsoLogin, startSsoStepUp } from '../../services/authService/sso';
import { validationMiddleware } from '../../middlewares/validation.middleware';
import AuthService, { sessionInfo } from '../../services/authService/authService.service';
import { BaseController } from '../baseController';

const SSO_COOKIE_PATH = '/api/v1/auth/sso';
/** Ties a pending single sign-on to this browser. Lax: the provider's redirect back is a cross-site navigation. */
const setSsoCookie = (res: Response, token: string) => res.cookie(SSO_COOKIE, token, { httpOnly: true, sameSite: 'lax', secure: config.cookieSecure, maxAge: SSO_LOGIN_TTL_MS, path: SSO_COOKIE_PATH });

const meta = (req: Request) => ({ ip: normalizeIp(req.ip), userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined });

/**
 * /api/v1/auth
 *   POST /login                  email + password: session (httpOnly cookie; never in the body). With a
 *                                second factor, `mfa.pending` is true until POST /mfa/verify
 *   POST /logout                 ends the session
 *   POST /forgotPassword         placeholder
 *   GET  /me                     the signed-in user, memberships, current organization, permissions, MFA state
 *   POST /selectOrganization     switch the session's organization
 *   POST /mfa/verify             `{code}` TOTP or recovery code, or `{passkey}`: completes sign-in, or refreshes for step-up
 *   POST /mfa/passkey/options    options for signing in (or stepping up) with a passkey
 *   POST /mfa/passkey/registerOptions · /mfa/passkey/register `{response, name?}`   add a passkey
 *   POST /mfa/passkeys · /mfa/passkey/rename `{id, name}` · /mfa/passkey/remove `{id}`
 *   POST /mfa/totp/remove        remove the authenticator app (while a passkey remains)
 *   POST /mfa/totp/start         a new authenticator secret (otpauth URL for the QR code)
 *   POST /mfa/totp/confirm       `{code}` turns MFA on; returns ten recovery codes, once
 *   POST /mfa/disable            `{code}` (refused when an organization requires MFA for the user)
 *   POST /mfa/recoveryCodes      `{code}` new recovery codes
 *   POST /sessions               the user's console sessions
 *   POST /sessions/revoke        `{id}` · POST /sessions/revokeOthers
 *   POST /changePassword         `{currentPassword, newPassword}`; other sessions end
 *   POST /sso/start              `{email, organization?}` single sign-on (H1c): `{redirectUrl}` to the provider
 *   GET  /sso/callback           the provider sends the browser back here; redirects to the console
 *   POST /sso/stepUp             confirm a sensitive action by signing in with the provider again (`{redirectUrl}`)
 *
 * Password and second-factor changes are refused for a session from single sign-on, unless that
 * connection created the account (403 SSO_SESSION_CREDENTIALS).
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

    this.route('post', '/mfa/verify', [requireSessionForMfa, validationMiddleware(MfaVerifyDto)], (req) => {
      const b = req.body as MfaVerifyDto;
      return this.service.verifyMfa(req.ctx!, { code: b.code, passkey: b.passkey as unknown as AuthenticationResponseJSON | undefined }, meta(req));
    });
    // Passkeys (hardening H1b). Adding a second factor when one exists needs a recent one (step-up).
    const complete = (req: Request) => {
      if (req.ctx!.session.mfaPending) throw new HttpError(401, 'MFA_REQUIRED', 'Enter your current code first');
    };
    this.route('post', '/mfa/passkey/options', [requireSessionForMfa], (req) => this.service.passkeyAuthenticationOptions(req.ctx!));
    this.route('post', '/mfa/passkeys', [requireSessionForMfa], (req) => this.service.passkeys(req.ctx!));
    this.route('post', '/mfa/passkey/registerOptions', [requireSessionForMfa, requireCredentialControl, requireRecentMfa], (req) => {
      complete(req);
      return this.service.passkeyRegistrationOptions(req.ctx!);
    });
    this.route('post', '/mfa/passkey/register', [requireSessionForMfa, requireCredentialControl, requireRecentMfa, validationMiddleware(PasskeyRegisterDto)], (req) => {
      complete(req);
      const b = req.body as PasskeyRegisterDto;
      return this.service.registerPasskey(req.ctx!, b.response as unknown as RegistrationResponseJSON, b.name ?? '');
    });
    this.route('post', '/mfa/passkey/rename', [requireSession, validationMiddleware(PasskeyRenameDto)], (req) => this.service.renamePasskey(req.ctx!, (req.body as PasskeyRenameDto).id, (req.body as PasskeyRenameDto).name));
    this.route('post', '/mfa/passkey/remove', [requireSession, requireCredentialControl, requireRecentMfa, validationMiddleware(PasskeyIdDto)], (req) => this.service.removePasskey(req.ctx!, (req.body as PasskeyIdDto).id));
    this.route('post', '/mfa/totp/remove', [requireSession, requireCredentialControl, requireRecentMfa], (req) => this.service.removeTotp(req.ctx!));
    this.route('post', '/mfa/totp/start', [requireSessionForMfa, requireCredentialControl, requireRecentMfa], (req) => {
      // A pending sign-in can't replace an existing factor: only enrollment, or a complete session.
      if (req.ctx!.session.mfaPending) throw new HttpError(401, 'MFA_REQUIRED', 'Enter your current code first');
      return this.service.startTotp(req.ctx!);
    });
    this.route('post', '/mfa/totp/confirm', [requireSessionForMfa, requireCredentialControl, requireRecentMfa, validationMiddleware(MfaCodeDto)], (req) => {
      if (req.ctx!.session.mfaPending) throw new HttpError(401, 'MFA_REQUIRED', 'Enter your current code first');
      return this.service.confirmTotp(req.ctx!, (req.body as MfaCodeDto).code);
    });
    this.route('post', '/mfa/disable', [requireSession, requireCredentialControl, validationMiddleware(MfaCodeDto)], (req) => this.service.disableMfa(req.ctx!, (req.body as MfaCodeDto).code));
    this.route('post', '/mfa/recoveryCodes', [requireSession, requireCredentialControl, validationMiddleware(MfaCodeDto)], (req) => this.service.regenerateRecoveryCodes(req.ctx!, (req.body as MfaCodeDto).code));

    this.route('post', '/sessions', [requireSessionForMfa], (req) => this.service.listSessions(req.ctx!));
    this.route('post', '/sessions/revoke', [requireSession, validationMiddleware(SessionIdDto)], (req) => this.service.revokeSession(req.ctx!, (req.body as SessionIdDto).id));
    this.route('post', '/sessions/revokeOthers', [requireSession], (req) => this.service.revokeOtherSessions(req.ctx!));
    this.route('post', '/sso/start', [], async (req, res) => {
      const { redirectUrl, browserToken } = await startSsoLogin(req.body ?? {});
      setSsoCookie(res, browserToken);
      return { redirectUrl };
    });
    this.route('post', '/sso/stepUp', [requireSession], async (req, res) => {
      const { redirectUrl, browserToken } = await startSsoStepUp(req.ctx!);
      setSsoCookie(res, browserToken);
      return { redirectUrl };
    });
    // The browser arrives from the provider: always a redirect to the console, never JSON.
    this.route('get', '/sso/callback', [], async (req, res) => {
      res.clearCookie(SSO_COOKIE, { path: SSO_COOKIE_PATH });
      res.setHeader('cache-control', 'no-store');
      res.setHeader('referrer-policy', 'no-referrer');
      try {
        const out = await completeSso(req.query as Record<string, unknown>, readCookie(req, SSO_COOKIE), meta(req));
        if (out.purpose === 'step_up') return res.redirect(302, '/sso/done');
        setSessionCookie(res, out.token);
        return res.redirect(302, '/login');
      } catch (e) {
        if (e instanceof SsoFailure) return res.redirect(302, `${e.purpose === 'step_up' ? '/sso/done' : '/login'}?sso_error=${encodeURIComponent(e.code)}`);
        console.error('[api] single sign-on callback failed', e);
        return res.redirect(302, '/login?sso_error=provider');
      }
    });
    this.route('post', '/changePassword', [requireSession, requireCredentialControl, validationMiddleware(ChangePasswordDto)], (req) => {
      const b = req.body as ChangePasswordDto;
      return this.service.changePassword(req.ctx!, b.currentPassword, b.newPassword);
    });
  }
}
