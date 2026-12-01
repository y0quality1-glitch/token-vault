import { createPublicKey, verify as verifySignature, type KeyObject } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { WORKLOAD_LIMITS } from '@token-vault/shared';
import { config } from '../config';
import { ipInCidr } from './net';
import { ALGORITHMS, USER_TOKEN_ALGORITHMS } from './user-token';

/**
 * Workload tokens (spec 4.9.15): JWTs issued by a platform for a workload (Kubernetes projected
 * service account tokens, GitHub Actions OIDC tokens, cloud managed identities). Verified with the
 * issuer's PUBLIC keys (a JWKS): only asymmetric algorithms, so nothing Token Vault stores can mint
 * one. Required claims: iss, aud, sub, exp; iat and nbf are checked when present.
 */

export interface JwksKey {
  kid: string | null;
  alg: string | null;
  key: KeyObject;
}

const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'oth'];

/** Parses a JWKS document (`{"keys": [...]}`) or a single JWK. Private or symmetric keys are refused. */
export function parseJwks(text: string): { ok: true; keys: JwksKey[] } | { ok: false; reason: string } {
  if (text.length > WORKLOAD_LIMITS.MAX_JWKS_BYTES) return { ok: false, reason: `The JWKS is larger than ${WORKLOAD_LIMITS.MAX_JWKS_BYTES} bytes.` };
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return { ok: false, reason: 'Not JSON: paste the issuer’s JWKS document ({"keys": [...]}).' };
  }
  const list = doc && typeof doc === 'object' && Array.isArray((doc as { keys?: unknown }).keys) ? (doc as { keys: unknown[] }).keys : doc && typeof doc === 'object' && 'kty' in (doc as object) ? [doc] : null;
  if (!list) return { ok: false, reason: 'A JWKS document has a "keys" list.' };
  if (!list.length) return { ok: false, reason: 'The JWKS has no keys.' };
  if (list.length > WORKLOAD_LIMITS.MAX_JWKS_KEYS) return { ok: false, reason: `At most ${WORKLOAD_LIMITS.MAX_JWKS_KEYS} keys.` };
  const keys: JwksKey[] = [];
  for (const raw of list) {
    if (!raw || typeof raw !== 'object') return { ok: false, reason: 'Each key is a JSON object.' };
    const jwk = raw as Record<string, unknown>;
    if (PRIVATE_MEMBERS.some((m) => m in jwk)) return { ok: false, reason: 'The JWKS contains private or secret key material. Use only the public keys.' };
    // Keys for encryption only are skipped, as are kinds this verifier never uses.
    if (jwk.use === 'enc' || !['RSA', 'EC', 'OKP'].includes(String(jwk.kty))) continue;
    let key: KeyObject;
    try {
      key = createPublicKey({ key: jwk as never, format: 'jwk' });
    } catch {
      return { ok: false, reason: `Key ${typeof jwk.kid === 'string' ? `"${jwk.kid}" ` : ''}is not a valid public JWK.` };
    }
    if (key.asymmetricKeyType === 'rsa' && (key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) return { ok: false, reason: 'RSA keys must be at least 2048 bits.' };
    keys.push({ kid: typeof jwk.kid === 'string' ? jwk.kid : null, alg: typeof jwk.alg === 'string' ? jwk.alg : null, key });
  }
  if (!keys.length) return { ok: false, reason: 'The JWKS has no signing keys (RSA, EC or Ed25519).' };
  return { ok: true, keys };
}

const b64urlJson = (part: string): Record<string, unknown> | null => {
  if (!/^[A-Za-z0-9_-]+$/.test(part)) return null;
  try {
    const v = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
};

export interface DecodedToken {
  header: Record<string, unknown>;
  claims: Record<string, unknown>;
  signingInput: string;
  signature: string;
  iss: string;
  aud: string[];
}

export const WORKLOAD_TOKEN_MAX_LENGTH = 16_384;

/** Splits a JWT without trusting it (to find which issuer to verify it with). */
export function decodeWorkloadToken(token: string): { ok: true; token: DecodedToken } | { ok: false; reason: string } {
  if (!token || token.length > WORKLOAD_TOKEN_MAX_LENGTH) return { ok: false, reason: 'The workload token is missing or too long.' };
  const parts = token.split('.');
  if (parts.length !== 3) return { ok: false, reason: 'The workload token is not a JWT (header.payload.signature).' };
  const [h, p, sig] = parts as [string, string, string];
  const header = b64urlJson(h);
  const claims = b64urlJson(p);
  if (!header || !claims || !/^[A-Za-z0-9_-]+$/.test(sig)) return { ok: false, reason: 'The workload token is not a valid JWT.' };
  const aud = (Array.isArray(claims.aud) ? claims.aud : [claims.aud]).filter((a): a is string => typeof a === 'string');
  return { ok: true, token: { header, claims, signingInput: `${h}.${p}`, signature: sig, iss: typeof claims.iss === 'string' ? claims.iss : '', aud } };
}

export const CLOCK_SKEW_S = 60;

/**
 * Checks the signature with one of the keys (by kid when the token names one), then the time
 * claims. Issuer and audience were matched by the caller when it chose the identity.
 */
export function verifyWorkloadToken(t: DecodedToken, keys: JwksKey[], opts: { maxLifetimeSeconds: number; now?: number }): { ok: true; claims: Record<string, unknown>; expiresAt: number } | { ok: false; reason: string; unknownKey?: boolean } {
  const alg = typeof t.header.alg === 'string' ? t.header.alg : '';
  const spec = ALGORITHMS[alg];
  if (!spec) return { ok: false, reason: `Workload tokens must be signed with ${USER_TOKEN_ALGORITHMS.join(', ')} (got "${alg || 'none'}").` };
  const kid = typeof t.header.kid === 'string' ? t.header.kid : null;
  const fits = (k: JwksKey) => (!k.alg || k.alg === alg) && k.key.asymmetricKeyType === spec.keyType && (!spec.curve || k.key.asymmetricKeyDetails?.namedCurve === spec.curve);
  const candidates = keys.filter((k) => fits(k) && (kid === null || k.kid === kid));
  if (!candidates.length) return { ok: false, reason: kid ? `No key "${kid}" for ${alg} in the issuer's JWKS.` : `No ${alg} key in the issuer's JWKS.`, unknownKey: true };
  const sig = Buffer.from(t.signature, 'base64url');
  const valid = candidates.some((k) => verifySignature(spec.hash, Buffer.from(t.signingInput), spec.ieee ? { key: k.key, dsaEncoding: 'ieee-p1363' } : k.key, sig));
  if (!valid) return { ok: false, reason: 'The workload token signature is invalid.' };

  const c = t.claims;
  const nowS = Math.floor((opts.now ?? Date.now()) / 1000);
  if (typeof c.exp !== 'number') return { ok: false, reason: 'The workload token has no expiry (exp). Use a projected or OIDC token, not a legacy service account secret.' };
  if (c.exp + CLOCK_SKEW_S <= nowS) return { ok: false, reason: `The workload token expired at ${new Date(c.exp * 1000).toISOString()}.` };
  if (typeof c.nbf === 'number' && c.nbf - CLOCK_SKEW_S > nowS) return { ok: false, reason: 'The workload token is not valid yet (nbf).' };
  if (c.iat !== undefined && (typeof c.iat !== 'number' || c.iat - CLOCK_SKEW_S > nowS)) return { ok: false, reason: 'The workload token was issued in the future (iat).' };
  const lifetime = c.exp - (typeof c.iat === 'number' ? c.iat : nowS);
  if (lifetime > opts.maxLifetimeSeconds) return { ok: false, reason: `The workload token is valid for ${lifetime} seconds; this identity accepts at most ${opts.maxLifetimeSeconds}.` };
  if (typeof c.sub !== 'string' || !c.sub || c.sub.length > 512) return { ok: false, reason: 'The workload token has no subject (sub).' };
  return { ok: true, claims: c, expiresAt: c.exp * 1000 };
}

// ---------------------------------------------------------------- JWKS addresses

const PRIVATE_V4 = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '198.18.0.0/15', '224.0.0.0/4', '240.0.0.0/4'];

export function isPrivateAddress(ip: string): boolean {
  if (isIP(ip) === 4) return PRIVATE_V4.some((c) => ipInCidr(ip, c));
  const v6 = ip.toLowerCase();
  if (v6.startsWith('::ffff:')) return isPrivateAddress(v6.slice(7));
  return v6 === '::' || v6 === '::1' || /^f[cd]/.test(v6) || /^fe[89ab]/.test(v6) || v6.startsWith('ff');
}

export function hostAllowed(host: string, allowed: string[]): boolean {
  const h = host.toLowerCase();
  return allowed.some((a) => (a.startsWith('*.') ? h.endsWith(a.slice(1)) && h.length > a.length - 1 : h === a));
}

/** Problem with a JWKS address an administrator entered, or null (checked again on every fetch). */
export function jwksUrlProblem(raw: string): string | null {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return 'Not a valid address';
  }
  if (u.protocol !== 'https:' && !(config.workloadJwksAllowPrivate && u.protocol === 'http:')) return 'Use an https:// address';
  if (u.username || u.password) return 'The address may not contain credentials';
  if (!hostAllowed(u.hostname, config.workloadJwksAllowedHosts)) return `${u.hostname} is not on this Token Vault's list of JWKS hosts (WORKLOAD_JWKS_ALLOWED_HOSTS); paste the keys instead, or ask the operator to add it`;
  return null;
}

const cache = new Map<string, { keys: JwksKey[]; fetchedAt: number }>();
const CACHE_MS = 10 * 60_000;
/** An unknown kid refetches (the issuer rotated its keys), at most this often. */
const REFETCH_MIN_MS = 60_000;

export class JwksFetchError extends Error {}

/** Fetches (or serves from cache) the keys at a JWKS address. `refresh`: the cached keys did not have the token's key. */
export async function jwksFromUrl(url: string, opts: { refresh?: boolean } = {}): Promise<JwksKey[]> {
  const hit = cache.get(url);
  const age = hit ? Date.now() - hit.fetchedAt : Infinity;
  if (hit && (age < CACHE_MS && !(opts.refresh && age >= REFETCH_MIN_MS))) return hit.keys;
  const problem = jwksUrlProblem(url);
  if (problem) throw new JwksFetchError(problem);
  const u = new URL(url);
  if (!config.workloadJwksAllowPrivate) {
    const addresses = isIP(u.hostname) ? [{ address: u.hostname }] : await lookup(u.hostname, { all: true }).catch(() => []);
    if (!addresses.length) throw new JwksFetchError(`${u.hostname} does not resolve`);
    if (addresses.some((a) => isPrivateAddress(a.address))) throw new JwksFetchError(`${u.hostname} resolves to a private address`);
  }
  let text: string;
  try {
    const res = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(5_000), headers: { accept: 'application/json' } });
    if (!res.ok) throw new JwksFetchError(`The JWKS address answered ${res.status}`);
    const buf = await res.arrayBuffer();
    if (buf.byteLength > WORKLOAD_LIMITS.MAX_JWKS_BYTES) throw new JwksFetchError('The JWKS document is too large');
    text = Buffer.from(buf).toString('utf8');
  } catch (e) {
    if (hit) return hit.keys; // keep using the last good keys while the issuer is unreachable
    throw e instanceof JwksFetchError ? e : new JwksFetchError(`The JWKS address could not be read (${(e as Error).message})`);
  }
  const parsed = parseJwks(text);
  if (!parsed.ok) {
    if (hit) return hit.keys;
    throw new JwksFetchError(parsed.reason);
  }
  cache.set(url, { keys: parsed.keys, fetchedAt: Date.now() });
  return parsed.keys;
}

/** Tests: forget cached keys. */
export function clearJwksCache() {
  cache.clear();
}
