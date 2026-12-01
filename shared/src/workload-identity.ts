/**
 * Workload identity (spec 4.9.15): applications sign in with the identity their platform already
 * gives them instead of a stored Token Vault key. A Kubernetes pod presents its projected service
 * account token, a GitHub Actions job its OIDC token, a cloud workload the OIDC token of its
 * managed identity. Token Vault verifies the token against an issuer the organization registered
 * (signature, issuer, audience, lifetime), maps it to an agent through a binding (subject and
 * claims), and returns a short-lived agent credential (`tvws_…`) that works like the agent's key.
 */

export const WORKLOAD_IDENTITY_KINDS = [
  { kind: 'kubernetes', label: 'Kubernetes service accounts', subjectHint: 'system:serviceaccount:<namespace>:<service account>' },
  { kind: 'github_actions', label: 'GitHub Actions', subjectHint: 'repo:<owner>/<repo>:ref:refs/heads/main' },
  { kind: 'oidc', label: 'Other OIDC issuer (GCP, Azure, GitLab…)', subjectHint: 'The token’s sub claim' },
] as const;
export type WorkloadIdentityKind = (typeof WORKLOAD_IDENTITY_KINDS)[number]['kind'];

export const WORKLOAD_LIMITS = {
  /** Longest workload token accepted (exp − iat), and the default. */
  MAX_TOKEN_LIFETIME_S: 7 * 86_400,
  DEFAULT_TOKEN_LIFETIME_S: 86_400,
  /** Agent session issued for a token: never past the token's own expiry. */
  MIN_SESSION_TTL_S: 60,
  MAX_SESSION_TTL_S: 3_600,
  DEFAULT_SESSION_TTL_S: 900,
  MAX_BINDINGS: 50,
  MAX_CLAIM_CONDITIONS: 10,
  MAX_JWKS_KEYS: 20,
  MAX_JWKS_BYTES: 65_536,
} as const;

/**
 * Maps tokens to an agent. `subject` matches the token's `sub` exactly, or as a pattern where `*`
 * stands for any characters. `claims`: further claims that must match the same way (a claim may
 * be a nested path such as `kubernetes.io.namespace`; for a list claim, one item must match).
 */
export interface WorkloadBinding {
  agentId: string;
  subject: string;
  claims: Record<string, string>;
  description?: string;
}

export interface WorkloadIdentity {
  id: string;
  organizationId: string;
  name: string;
  kind: WorkloadIdentityKind;
  /** The token's `iss`, exactly. */
  issuer: string;
  /** Must be one of the token's `aud` values. */
  audience: string;
  /** The issuer's public keys as a JWKS document (pasted), or null when fetched from jwksUrl. */
  jwks: string | null;
  /** HTTPS address of the issuer's JWKS, fetched by the control plane (host on its allow-list). */
  jwksUrl: string | null;
  maxTokenLifetimeSeconds: number;
  sessionTtlSeconds: number;
  bindings: WorkloadBinding[];
  enabled: boolean;
  createdBy: { id: string; name: string };
  createdAt: string;
  updatedAt: string;
  lastUsedAt: string | null;
}

/** POST /agent/v1/auth/workload → the agent credential to use as `Authorization: Bearer …`. */
export interface WorkloadLoginResult {
  access_token: string;
  token_type: 'Bearer';
  expires_at: string;
  expires_in: number;
  agent_id: string;
  agent_name: string;
  identity_id: string;
  subject: string;
}

export const WORKLOAD_SESSION_PREFIX = 'tvws_';

/** `*` in a binding pattern: any characters (case-sensitive, whole value). */
export function workloadPatternMatches(pattern: string, value: string): boolean {
  if (!pattern.includes('*')) return pattern === value;
  const re = new RegExp(`^${pattern.split('*').map((p) => p.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`, 's');
  return re.test(value);
}

/**
 * The value of a claim by path. Keys may themselves contain dots (Kubernetes puts pod details
 * under "kubernetes.io"), so each level tries the longest key that matches first.
 */
export function claimAt(claims: unknown, path: string): unknown {
  if (claims === null || typeof claims !== 'object' || Array.isArray(claims)) return undefined;
  const obj = claims as Record<string, unknown>;
  if (Object.prototype.hasOwnProperty.call(obj, path)) return obj[path];
  const dots = [...path.matchAll(/\./g)].map((m) => m.index!).reverse();
  for (const i of dots) {
    const head = path.slice(0, i);
    if (Object.prototype.hasOwnProperty.call(obj, head)) {
      const found = claimAt(obj[head], path.slice(i + 1));
      if (found !== undefined) return found;
    }
  }
  return undefined;
}

/** Whether a binding applies to verified claims. */
export function bindingMatches(b: Pick<WorkloadBinding, 'subject' | 'claims'>, claims: Record<string, unknown>): boolean {
  const sub = typeof claims.sub === 'string' ? claims.sub : '';
  if (!workloadPatternMatches(b.subject, sub)) return false;
  return Object.entries(b.claims ?? {}).every(([path, pattern]) => {
    const v = claimAt(claims, path);
    const values = Array.isArray(v) ? v : [v];
    return values.some((x) => (typeof x === 'string' || typeof x === 'number' || typeof x === 'boolean') && workloadPatternMatches(pattern, String(x)));
  });
}

/** Problem with a binding as an administrator wrote it, or null. */
export function workloadBindingProblem(b: WorkloadBinding): string | null {
  if (!b.subject || b.subject.length > 300) return 'The subject is 1–300 characters';
  // A bare "*" would admit every token of the issuer; ask for at least a claim alongside.
  if (/^\**$/.test(b.subject) && !Object.keys(b.claims ?? {}).length) return 'A subject of only "*" matches every token of this issuer: narrow it, or add a claim condition';
  const entries = Object.entries(b.claims ?? {});
  if (entries.length > WORKLOAD_LIMITS.MAX_CLAIM_CONDITIONS) return `At most ${WORKLOAD_LIMITS.MAX_CLAIM_CONDITIONS} claim conditions`;
  for (const [k, v] of entries) {
    if (!/^[A-Za-z0-9_.:/-]{1,100}$/.test(k)) return `"${k}" is not a claim name (letters, digits, _ . : / -)`;
    if (['iss', 'aud', 'exp', 'iat', 'nbf', 'sub'].includes(k)) return `"${k}" is checked already; use the subject for sub`;
    if (typeof v !== 'string' || !v || v.length > 300) return `${k}: the value is 1–300 characters`;
  }
  return null;
}
