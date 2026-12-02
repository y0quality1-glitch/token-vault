import { browserSupportsWebAuthn, startAuthentication, startRegistration } from '@simplewebauthn/browser';
import type { ConsolePasskey, SessionInfo } from '@token-vault/shared';
import { ApiError, api } from '@/lib/api';

/**
 * Passkeys in the console (hardening H1b): the browser asks the device, security key or password
 * manager to sign a challenge from Token Vault. Only public keys ever reach the server.
 */
export const passkeysSupported = () => browserSupportsWebAuthn();

/** Signs the session's challenge with one of the user's passkeys and returns the response to verify. */
export async function passkeyAssertion() {
  const optionsJSON = await api.post<Parameters<typeof startAuthentication>[0]['optionsJSON']>('/auth/mfa/passkey/options');
  try {
    return await startAuthentication({ optionsJSON });
  } catch (e) {
    throw new ApiError(400, 'PASSKEY_CANCELLED', (e as Error).name === 'NotAllowedError' ? 'The passkey prompt was closed or timed out' : (e as Error).message);
  }
}

/** Creates a new passkey on this device and registers it. */
export async function registerPasskey(name: string) {
  const optionsJSON = await api.post<Parameters<typeof startRegistration>[0]['optionsJSON']>('/auth/mfa/passkey/registerOptions');
  let response;
  try {
    response = await startRegistration({ optionsJSON });
  } catch (e) {
    throw new ApiError(400, 'PASSKEY_CANCELLED', (e as Error).name === 'InvalidStateError' ? 'This device already has a passkey for your account' : (e as Error).name === 'NotAllowedError' ? 'The passkey prompt was closed or timed out' : (e as Error).message);
  }
  return api.post<{ passkey: ConsolePasskey; recoveryCodes: string[]; info: SessionInfo }>('/auth/mfa/passkey/register', { response, name });
}
