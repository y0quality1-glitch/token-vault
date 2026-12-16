import { createHash, randomBytes } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { config } from '../config';
import { decodeWorkloadToken, isPrivateAddress, parseJwks, verifyWorkloadToken, type JwksKey } from './workload-token';

/**
 * Hardening H1c: the OpenID Connect relying party for console single sign-on. Authorization code
 * flow with PKCE (S256), state and nonce; the client authenticates with its secret at the token
 * endpoint; the ID token is verified with the provider's published keys (asymmetric algorithms
 * only), and its issuer, audience, nonce and times are checked.
 *
 * Every address comes from an administrator (the issuer) or from the issuer's discovery document,
 * so each fetch is https only, refuses private and loopback addresses (SSO_ALLOW_PRIVATE=true for
 * development, tests and providers on the internal network), never follows redirects, and is
 * limited in time and size.
 */

export class OidcError extends Error {}

const MAX_BYTES = 256 * 1024;
const TIMEOUT_MS = 10_000;
const CACHE_MS = 10 * 60_000;
const REFETCH_MIN_MS = 60_000;
/** ID tokens are short-lived (Okta, Entra and Google: one hour). */
const MAX_ID_TOKEN_LIFETIME_S = 24 * 3600;

/** Problem with an address the server would fetch or send a browser to, or null. */
export function oidcUrlProblem(raw: string): string | null {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return 'Not a valid address';
  }
  if (u.protocol !== 'https:' && !(config.ssoAllowPrivate && u.protocol === 'http:')) return 'Use an https:// address';
  if (u.username || u.password) return 'The address may not contain credentials';
  return null;
}

/** Problem with an issuer an administrator entered, or null. */
export function issuerProblem(raw: string): string | null {
  const p = oidcUrlProblem(raw);
  if (p) return p;
  const u = new URL(raw);
  if (u.search || u.hash) return 'The issuer has no query or fragment (e.g. https://login.example.com/oauth2/default)';
  return null;
}

async function assertPublicHost(url: string) {
  const problem = oidcUrlProblem(url);
  if (problem) throw new OidcError(`${url}: ${problem}`);
  if (config.ssoAllowPrivate) return;
  const { hostname } = new URL(url);
  const host = hostname.replace(/^\[|\]$/g, '');
  const addresses = isIP(host) ? [{ address: host }] : await lookup(host, { all: true }).catch(() => []);
  if (!addresses.length) throw new OidcError(`${host} does not resolve`);
  if (addresses.some((a) => isPrivateAddress(a.address))) throw new OidcError(`${host} resolves to a private address (set SSO_ALLOW_PRIVATE=true for a provider on the internal network)`);
}

async function fetchText(url: string, init: RequestInit = {}): Promise<{ status: number; text: string }> {
  await assertPublicHost(url);
  let res: Response;
  try {
    res = await fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS) });
  } catch (e) {
    throw new OidcError(`${new URL(url).host} could not be reached (${(e as Error).message})`);
  }
  const buf = await res.arrayBuffer();
  if (buf.byteLength > MAX_BYTES) throw new OidcError(`${new URL(url).host} answered with more than ${MAX_BYTES} bytes`);
  return { status: res.status, text: Buffer.from(buf).toString('utf8') };
}

const json = (text: string): Record<string, unknown> | null => {
  try {
    const v = JSON.parse(text);
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
};

// ---------------------------------------------------------------- discovery

export interface ProviderMetadata {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
  /** client_secret_basic unless the provider supports only client_secret_post. */
  tokenAuth: 'client_secret_basic' | 'client_secret_post';
}

const discoveryCache = new Map<string, { meta: ProviderMetadata; fetchedAt: number }>();

const trimSlash = (s: string) => s.replace(/\/+$/, '');

/** Reads <issuer>/.well-known/openid-configuration (cached for ten minutes). */
export async function discover(issuer: string, opts: { refresh?: boolean } = {}): Promise<ProviderMetadata> {
  const hit = discoveryCache.get(issuer);
  if (hit && !opts.refresh && Date.now() - hit.fetchedAt < CACHE_MS) return hit.meta;
  const problem = issuerProblem(issuer);
  if (problem) throw new OidcError(problem);
  const url = `${trimSlash(issuer)}/.well-known/openid-configuration`;
  const { status, text } = await fetchText(url, { headers: { accept: 'application/json' } });
  if (status !== 200) throw new OidcError(`The discovery document (${url}) answered ${status}`);
  const doc = json(text);
  if (!doc) throw new OidcError('The discovery document is not JSON');
  const str = (k: string) => (typeof doc[k] === 'string' ? (doc[k] as string) : '');
  // The issuer in the document is the one ID tokens carry; it must be the one configured (RFC 8414, OIDC Discovery 4.3).
  if (trimSlash(str('issuer')) !== trimSlash(issuer)) throw new OidcError(`The discovery document names issuer "${str('issuer')}", not "${issuer}"`);
  for (const k of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) {
    if (!str(k)) throw new OidcError(`The discovery document has no ${k}`);
    const p = oidcUrlProblem(str(k));
    if (p) throw new OidcError(`${k}: ${p}`);
  }
  const methods = Array.isArray(doc.token_endpoint_auth_methods_supported) ? (doc.token_endpoint_auth_methods_supported as unknown[]) : ['client_secret_basic'];
  const tokenAuth = !methods.includes('client_secret_basic') && methods.includes('client_secret_post') ? 'client_secret_post' : 'client_secret_basic';
  const meta: ProviderMetadata = { issuer: str('issuer'), authorizationEndpoint: str('authorization_endpoint'), tokenEndpoint: str('token_endpoint'), jwksUri: str('jwks_uri'), tokenAuth };
  discoveryCache.set(issuer, { meta, fetchedAt: Date.now() });
  return meta;
}

const keyCache = new Map<string, { keys: JwksKey[]; fetchedAt: number }>();

async function providerKeys(jwksUri: string, refresh: boolean): Promise<JwksKey[]> {
  const hit = keyCache.get(jwksUri);
  const age = hit ? Date.now() - hit.fetchedAt : Infinity;
  if (hit && age < CACHE_MS && !(refresh && age >= REFETCH_MIN_MS)) return hit.keys;
  try {
    const { status, text } = await fetchText(jwksUri, { headers: { accept: 'application/json' } });
    if (status !== 200) throw new OidcError(`The provider's keys (${jwksUri}) answered ${status}`);
    const parsed = parseJwks(text);
    if (!parsed.ok) throw new OidcError(`The provider's keys: ${parsed.reason}`);
    keyCache.set(jwksUri, { keys: parsed.keys, fetchedAt: Date.now() });
    return parsed.keys;
  } catch (e) {
    if (hit) return hit.keys; // keep the last good keys while the provider is unreachable
    throw e;
  }
}

/** Tests: forget discovery documents and keys. */
export function clearOidcCache() {
  discoveryCache.clear();
  keyCache.clear();
}

// ---------------------------------------------------------------- the flow

export const randomToken = () => randomBytes(32).toString('base64url');
export const pkceChallenge = (verifier: string) => createHash('sha256').update(verifier).digest('base64url');

export function authorizationUrl(meta: ProviderMetadata, p: { clientId: string; redirectUri: string; scope: string; state: string; nonce: string; codeVerifier: string; loginHint?: string; reauthenticate?: boolean }): string {
  const u = new URL(meta.authorizationEndpoint);
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('client_id', p.clientId);
  u.searchParams.set('redirect_uri', p.redirectUri);
  u.searchParams.set('scope', p.scope);
  u.searchParams.set('state', p.state);
  u.searchParams.set('nonce', p.nonce);
  u.searchParams.set('code_challenge', pkceChallenge(p.codeVerifier));
  u.searchParams.set('code_challenge_method', 'S256');
  if (p.loginHint) u.searchParams.set('login_hint', p.loginHint);
  if (p.reauthenticate) {
    // Step-up: sign in again now, not with the provider's existing session.
    u.searchParams.set('prompt', 'login');
    u.searchParams.set('max_age', '0');
  }
  return u.toString();
}

/** Exchanges the authorization code for the ID token (the access token is not used). */
export async function exchangeCode(meta: ProviderMetadata, p: { clientId: string; clientSecret: string; code: string; redirectUri: string; codeVerifier: string }): Promise<string> {
  const form = new URLSearchParams({ grant_type: 'authorization_code', code: p.code, redirect_uri: p.redirectUri, code_verifier: p.codeVerifier });
  const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' };
  if (meta.tokenAuth === 'client_secret_basic') {
    // RFC 6749 2.3.1: both parts form-encoded before base64.
    const enc = (s: string) => encodeURIComponent(s).replace(/%20/g, '+');
    headers.authorization = `Basic ${Buffer.from(`${enc(p.clientId)}:${enc(p.clientSecret)}`).toString('base64')}`;
  } else {
    form.set('client_id', p.clientId);
    form.set('client_secret', p.clientSecret);
  }
  const { status, text } = await fetchText(meta.tokenEndpoint, { method: 'POST', headers, body: form.toString() });
  const doc = json(text);
  if (status !== 200 || !doc) {
    const err = doc && typeof doc.error === 'string' ? `${doc.error}${typeof doc.error_description === 'string' ? `: ${doc.error_description}` : ''}` : `status ${status}`;
    throw new OidcError(`The token endpoint refused the code (${err.slice(0, 300)})`);
  }
  if (typeof doc.id_token !== 'string') throw new OidcError('The token endpoint returned no ID token (is "openid" among the scopes?)');
  return doc.id_token;
}

/** Verifies an ID token: signature, issuer, audience (and azp), nonce, times. Returns its claims. */
export async function verifyIdToken(idToken: string, p: { meta: ProviderMetadata; clientId: string; nonce: string; now?: number }): Promise<Record<string, unknown>> {
  const decoded = decodeWorkloadToken(idToken);
  if (!decoded.ok) throw new OidcError(decoded.reason.replace('workload token', 'ID token'));
  const t = decoded.token;
  if (t.iss !== p.meta.issuer) throw new OidcError(`The ID token was issued by "${t.iss}", not "${p.meta.issuer}"`);
  if (!t.aud.includes(p.clientId)) throw new OidcError('The ID token is for another client (aud)');
  const azp = t.claims.azp;
  if ((t.aud.length > 1 || azp !== undefined) && azp !== p.clientId) throw new OidcError('The ID token was issued to another client (azp)');
  let keys = await providerKeys(p.meta.jwksUri, false);
  let v = verifyWorkloadToken(t, keys, { maxLifetimeSeconds: MAX_ID_TOKEN_LIFETIME_S, now: p.now });
  if (!v.ok && v.unknownKey) {
    // The provider rotated its keys since they were cached.
    keys = await providerKeys(p.meta.jwksUri, true);
    v = verifyWorkloadToken(t, keys, { maxLifetimeSeconds: MAX_ID_TOKEN_LIFETIME_S, now: p.now });
  }
  if (!v.ok) throw new OidcError(v.reason.replace(/workload token/g, 'ID token'));
  if (typeof v.claims.nonce !== 'string' || v.claims.nonce !== p.nonce) throw new OidcError('The ID token does not carry this sign-in’s nonce');
  return v.claims;
}
