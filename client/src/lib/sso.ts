import { SSO_ERRORS } from '@token-vault/shared';
import { api } from '@/lib/api';

export const SSO_STEP_UP_MESSAGE = 'tv:sso-step-up';

/**
 * Hardening H1c: starts single sign-on in this window (the provider sends the browser back to the
 * console, signed in). `organization`: the sign-in name, when several organizations share the domain.
 */
export async function startSso(email: string, organization?: string): Promise<void> {
  const { redirectUrl } = await api.post<{ redirectUrl: string }>('/auth/sso/start', { email, ...(organization ? { organization } : {}) });
  window.location.assign(redirectUrl);
}

/**
 * Step-up for a session whose second factor is the identity provider's: signs in there again in a
 * pop-up (so the action waiting for it is not lost). Resolves once the provider confirmed.
 */
export async function ssoStepUp(): Promise<void> {
  // Opened before any await, so the browser counts it as the user's click.
  const popup = window.open('about:blank', 'tv-sso-step-up', 'width=520,height=700');
  if (!popup) throw new Error('Allow pop-ups for this site to confirm with your identity provider.');
  try {
    const { redirectUrl } = await api.post<{ redirectUrl: string }>('/auth/sso/stepUp');
    popup.location.href = redirectUrl;
  } catch (e) {
    popup.close();
    throw e;
  }
  await new Promise<void>((resolve, reject) => {
    const done = (fn: () => void) => {
      window.removeEventListener('message', onMessage);
      window.clearInterval(timer);
      fn();
    };
    const onMessage = (e: MessageEvent) => {
      if (e.origin !== window.location.origin || e.data?.type !== SSO_STEP_UP_MESSAGE) return;
      const code = typeof e.data.error === 'string' ? e.data.error : null;
      done(() => (code ? reject(new Error(SSO_ERRORS[code] ?? 'The identity provider did not confirm.')) : resolve()));
    };
    const timer = window.setInterval(() => {
      if (popup.closed) done(() => reject(new Error('The sign-in window was closed.')));
    }, 500);
    window.addEventListener('message', onMessage);
  });
}
