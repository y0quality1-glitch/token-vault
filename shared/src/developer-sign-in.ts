import type { ISODate } from './types';

/**
 * Hardening H6b: developer sign-in. A tool on a person's machine (the token-vault CLI, the MCP server
 * in an editor) signs in as that person instead of holding an agent API key, with the OAuth device
 * authorization grant (RFC 8628): the tool shows a short code, the person opens the console, signs in
 * (single sign-on, second factor), checks the code and the tool's name and address, and picks an
 * agent they may use. The tool then gets a short-lived access token that acts as that agent on behalf
 * of that person: the agent's grants and policies apply, the person must still be a member who may
 * use the agent, and the audit shows both.
 */

/** Access token of a developer session (sent as Bearer, like an agent key). */
export const DEVELOPER_ACCESS_PREFIX = 'tvus_';
/** Refresh token of a developer session (only to /agent/v1/auth/developer/refresh). */
export const DEVELOPER_REFRESH_PREFIX = 'tvur_';

export const DEVELOPER_SIGN_IN_LIMITS = {
  /** A device code is valid this long (seconds). */
  DEVICE_CODE_TTL_S: 600,
  /** Poll at most this often (seconds); faster polls are answered slow_down. */
  POLL_INTERVAL_S: 5,
  /** An access token is valid this long (seconds); the refresh token gets a new one. */
  ACCESS_TTL_S: 3600,
  /** A session (the refresh token) ends this many hours after sign-in, per organization. */
  DEFAULT_SESSION_HOURS: 12,
  MIN_SESSION_HOURS: 1,
  MAX_SESSION_HOURS: 168,
  /** Device sign-ins started per address and minute. */
  STARTS_PER_MINUTE: 10,
} as const;

/** The issuer recorded for a person a developer session acts for (not a registered user issuer). */
export const CONSOLE_ISSUER = 'token-vault-console';
export const CONSOLE_ISSUER_ID = 'console';

/** Letters without look-alikes (no 0/O, 1/I/L, 5/S, 8/B): the code is typed by hand. */
export const USER_CODE_ALPHABET = 'ACDEFGHJKMNPQRTUVWXYZ2345679';

/** "wdjb mjht", "WDJB-MJHT" → "WDJBMJHT"; null when it cannot be a code. */
export function normalizeUserCode(input: string): string | null {
  const c = input.toUpperCase().replace(/[\s-]/g, '');
  if (c.length !== 8) return null;
  for (const ch of c) if (!USER_CODE_ALPHABET.includes(ch)) return null;
  return c;
}

/** "WDJBMJHT" → "WDJB-MJHT". */
export const formatUserCode = (c: string) => `${c.slice(0, 4)}-${c.slice(4)}`;

/** POST /agent/v1/auth/device/start → */
export interface DeviceStartResult {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
}

/** POST /agent/v1/auth/device/token (approved) and /agent/v1/auth/developer/refresh → */
export interface DeveloperTokenResult {
  access_token: string;
  /** Only from /device/token: the refresh token is issued once and kept for the session. */
  refresh_token?: string;
  token_type: 'Bearer';
  expires_at: ISODate;
  expires_in: number;
  session_id: string;
  session_expires_at: ISODate;
  agent: { id: string; name: string };
  user: { id: string; email: string; name: string };
  organization: { id: string; name: string; slug: string };
}

export type DeviceSignInStatus = 'PENDING' | 'APPROVED' | 'DENIED' | 'USED' | 'EXPIRED';

/** What the console shows for a code before approving it. */
export interface DeviceSignInView {
  userCode: string;
  clientName: string;
  clientIp: string;
  createdAt: ISODate;
  expiresAt: ISODate;
  status: DeviceSignInStatus;
  /** Agents in the current organization the person may sign in as (owner, or agent:manage:any; developer sign-in allowed; active). */
  agents: { id: string; name: string; environment: string }[];
}

export interface DeveloperSession {
  id: string;
  agent: { id: string; name: string };
  user: { id: string; name: string; email: string };
  clientName: string;
  createdIp: string;
  createdAt: ISODate;
  expiresAt: ISODate;
  lastUsedAt: ISODate | null;
  lastUsedIp: string | null;
  revokedAt: ISODate | null;
}
