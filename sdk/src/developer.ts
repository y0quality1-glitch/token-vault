import type { DeveloperTokenResult, DeviceStartResult } from '@token-vault/shared';
import { AuthenticationError, TokenVaultError } from './errors';
import { defaultCredentialStore, type CredentialStore } from './credential-store';

/**
 * Hardening H6b: developer sign-in for tools on a person's machine (the token-vault CLI, the MCP
 * server). The person approves the tool in the console; the tool then acts as an agent on their
 * behalf, with short-lived tokens kept in the operating system's credential store.
 */

/** A developer session as kept in the credential store (one per control plane address). */
export interface StoredDeveloperSession {
  baseUrl: string;
  access_token: string;
  refresh_token: string;
  expires_at: string;
  session_id: string;
  session_expires_at: string;
  agent: { id: string; name: string };
  user: { id: string; email: string; name: string };
  organization: { id: string; name: string; slug: string };
}

interface Envelope {
  details?: unknown;
  error?: string;
  code?: string;
}

async function call<T>(fetchFn: typeof fetch, baseUrl: string, path: string, body: unknown, timeoutMs: number, token?: string): Promise<{ status: number; env: Envelope; value: T | null }> {
  let res: Response;
  try {
    res = await fetchFn(`${baseUrl}/agent/v1${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (e) {
    const timeout = (e as Error).name === 'TimeoutError';
    throw new TokenVaultError(timeout ? `Token Vault did not respond within ${timeoutMs} ms` : `Cannot reach Token Vault at ${baseUrl}`, { code: timeout ? 'TIMEOUT' : 'NETWORK_ERROR' });
  }
  const env = ((await res.json().catch(() => null)) ?? {}) as Envelope;
  return { status: res.status, env, value: res.ok ? (env.details as T) : null };
}

export interface DeviceSignInOptions {
  baseUrl?: string;
  /** Shown to the person approving, e.g. "token-vault CLI on ada-laptop". */
  clientName?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
}

const baseOf = (u?: string) => (u ?? process.env.TOKEN_VAULT_URL ?? 'http://localhost:4000').replace(/\/+$/, '');

/** Starts a sign-in: show `user_code` and `verification_uri_complete` to the person. */
export async function startDeviceSignIn(options: DeviceSignInOptions = {}): Promise<DeviceStartResult> {
  const r = await call<DeviceStartResult>(options.fetch ?? fetch, baseOf(options.baseUrl), '/auth/device/start', { client_name: options.clientName }, options.timeoutMs ?? 30_000);
  if (!r.value) throw new TokenVaultError(r.env.error || `Could not start the sign-in (HTTP ${r.status})`, { code: r.env.code ?? 'SIGN_IN_FAILED', httpStatus: r.status });
  return r.value;
}

/**
 * Waits for the person to approve the sign-in (polling at the interval the server asks for), and
 * returns the session. Throws AuthenticationError when it is denied or expires.
 */
export async function completeDeviceSignIn(start: DeviceStartResult, options: DeviceSignInOptions & { signal?: AbortSignal; sleep?: (ms: number) => Promise<void> } = {}): Promise<StoredDeveloperSession> {
  const baseUrl = baseOf(options.baseUrl);
  const sleep = options.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  let interval = Math.max(1, start.interval) * 1000;
  const until = Date.now() + start.expires_in * 1000;
  while (Date.now() < until) {
    if (options.signal?.aborted) throw new TokenVaultError('Sign-in cancelled', { code: 'CANCELLED' });
    await sleep(interval);
    const r = await call<DeveloperTokenResult>(options.fetch ?? fetch, baseUrl, '/auth/device/token', { device_code: start.device_code }, options.timeoutMs ?? 30_000);
    if (r.value) return toStored(baseUrl, r.value);
    if (r.env.code === 'authorization_pending') continue;
    if (r.env.code === 'slow_down') {
      interval += 5000;
      continue;
    }
    throw new AuthenticationError(r.env.error || `Sign-in failed (HTTP ${r.status})`, { code: r.env.code ?? 'SIGN_IN_FAILED', httpStatus: r.status });
  }
  throw new AuthenticationError('The code expired before anyone approved it; sign in again', { code: 'expired_token' });
}

function toStored(baseUrl: string, t: DeveloperTokenResult, refreshToken?: string): StoredDeveloperSession {
  return {
    baseUrl,
    access_token: t.access_token,
    refresh_token: t.refresh_token ?? refreshToken ?? '',
    expires_at: t.expires_at,
    session_id: t.session_id,
    session_expires_at: t.session_expires_at,
    agent: t.agent,
    user: t.user,
    organization: t.organization,
  };
}

/** A new access token for a stored session. Throws AuthenticationError (code SESSION_ENDED) when the session is over. */
export async function refreshDeveloperSession(s: StoredDeveloperSession, options: { fetch?: typeof fetch; timeoutMs?: number } = {}): Promise<StoredDeveloperSession> {
  const r = await call<DeveloperTokenResult>(options.fetch ?? fetch, s.baseUrl, '/auth/developer/refresh', { refresh_token: s.refresh_token }, options.timeoutMs ?? 30_000);
  if (r.value) return toStored(s.baseUrl, r.value, s.refresh_token);
  if (r.status === 401) throw new AuthenticationError(r.env.error || 'The developer session ended; sign in again (token-vault login)', { code: r.env.code ?? 'SESSION_ENDED', httpStatus: 401 });
  throw new TokenVaultError(r.env.error || `Could not refresh the session (HTTP ${r.status})`, { code: r.env.code ?? 'REFRESH_FAILED', httpStatus: r.status });
}

/** Ends the session on the server (best effort). */
export async function signOutDeveloperSession(s: StoredDeveloperSession, options: { fetch?: typeof fetch; timeoutMs?: number } = {}): Promise<boolean> {
  const r = await call<{ ended: boolean }>(options.fetch ?? fetch, s.baseUrl, '/auth/developer/logout', { refresh_token: s.refresh_token }, options.timeoutMs ?? 30_000);
  return r.value?.ended ?? false;
}

/** Reads and writes the stored session for one control plane address. */
export class DeveloperSessionStore {
  constructor(
    readonly baseUrl: string,
    readonly store: CredentialStore = defaultCredentialStore(),
  ) {}

  async load(): Promise<StoredDeveloperSession | null> {
    const raw = await this.store.load(this.baseUrl);
    if (!raw) return null;
    try {
      const s = JSON.parse(raw) as StoredDeveloperSession;
      return s.access_token && s.refresh_token ? s : null;
    } catch {
      return null;
    }
  }

  save(s: StoredDeveloperSession): Promise<void> {
    return this.store.save(this.baseUrl, JSON.stringify(s));
  }

  clear(): Promise<void> {
    return this.store.clear(this.baseUrl);
  }
}
