import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import type { WorkloadLoginResult } from '@token-vault/shared';
import type { AgentAccessRequestBody, AgentApprovalBody, AgentCapabilitiesBody, AgentDelegationBody, AgentKeyOperationResult, AgentOperationsBody, AgentSecretInfo, AgentSecretLease, AgentSecretRetrieval, ExecuteRequestBody, ExecuteResponseBody } from '@token-vault/shared';
import { AccessDeniedError, ApprovalRequiredError, AuthenticationError, ExecutionFailedError, ResponseWithheldError, TokenVaultError } from './errors';
import { DeveloperSessionStore, refreshDeveloperSession, type StoredDeveloperSession } from './developer';

export type GitHubOperation = 'github.repositories.read' | 'github.contents.read' | 'github.issues.list' | 'github.issues.create';

export interface TokenVaultOptions {
  /** Control plane base URL. Default: $TOKEN_VAULT_URL, then http://localhost:4000. */
  baseUrl?: string;
  /**
   * This agent's Token Vault API credential (tvak_…), or a sub-agent's delegation token
   * (tvdt_…, from delegate()). Default: $TOKEN_VAULT_API_KEY. Leave it out to sign in with a
   * workload token instead (workloadToken or workloadTokenFile).
   */
  apiKey?: string;
  /**
   * Sign in with the identity the platform gives this workload instead of a stored key: a JWT from
   * an issuer registered under Settings → Workload identity (a GitHub Actions OIDC token, a cloud
   * identity token), or a function returning a fresh one. The client signs in on first use, signs
   * in again shortly before its session ends, and once more if Token Vault answers 401.
   */
  workloadToken?: UserTokenSource;
  /**
   * A file holding the workload token, read again at every sign-in: a Kubernetes projected service
   * account token (the kubelet refreshes it). Default: $TOKEN_VAULT_WORKLOAD_TOKEN_FILE.
   */
  workloadTokenFile?: string;
  /** When several workload identities trust the same issuer and audience: which one. */
  workloadIdentityId?: string;
  /** When the workload is bound to several agents: which one to sign in as. */
  workloadAgentId?: string;
  /**
   * Hardening H6b: use the developer session a person signed in with (`token-vault login`), kept in
   * the operating system's credential store: the client acts as the agent they picked, on their
   * behalf, and refreshes the short-lived access token itself. `true` uses the default store; pass a
   * DeveloperSessionStore to choose another. Used when there is no apiKey or workload token.
   */
  developerSession?: boolean | DeveloperSessionStore;
  /** Request timeout in milliseconds (default 30 000). */
  timeoutMs?: number;
  /** Optional organization slug, used only to attribute failed authentication in the audit log. */
  organization?: string;
  /** Custom fetch (tests, proxies). Default: global fetch. */
  fetch?: typeof fetch;
  /**
   * Called (once per expiry) when Token Vault says this key stops working at `expiresAt`: it was
   * rotated (grace period), or it nears the organization's enforced maximum key age. Switch to a new
   * key before then.
   */
  onKeyExpiry?: (expiresAt: string) => void;
  /**
   * Act on behalf of a user on every request: a signed user token (JWT) from an issuer
   * registered in Token Vault, or a function returning a fresh one. See forUser().
   */
  userToken?: UserTokenSource;
  /**
   * The session (conversation, task, job) every request belongs to; requests with the same id
   * are shown together under Audit → Sessions. See session().
   */
  sessionId?: string;
  /** A short name for the session, e.g. the task the agent works on. */
  sessionLabel?: string;
  /**
   * W3C trace context to send as the traceparent header, or a function returning the current
   * one (e.g. from OpenTelemetry's active span), so Token Vault's records join your traces.
   */
  traceparent?: string | (() => string | undefined);
}

/** A user token, or a function that returns a fresh one (called before each request). */
export type UserTokenSource = string | (() => string | Promise<string>);

export interface ExecuteOptions {
  integrationId: string;
  operation: GitHubOperation | (string & {});
  /** Resource fields named by the provider definition (GitHub: repository, path; Slack: channel; …). */
  resource?: Record<string, string>;
  input?: Record<string, unknown>;
  /** Makes retries of creating operations safe. Generated automatically when omitted. */
  idempotencyKey?: string;
  /**
   * An approval of exactly this request (REQUIRE_APPROVAL policies). Optional: re-sending
   * the identical request after approval works without it.
   */
  approvalId?: string;
  /** Act on behalf of this user for this request (a signed user token). Overrides the client's userToken. */
  onBehalfOf?: string;
  /** Session for this request (overrides the client's sessionId). */
  sessionId?: string;
}

export interface DelegateOptions {
  /** The grant to delegate from (omit when a sub-agent delegates further: it can only use its own). */
  grantId?: string;
  /** What the sub-agent is for; shown to administrators and in the audit log. */
  label: string;
  /** Operations to delegate: within the grant (or this delegation), never destructive. */
  operations: string[];
  /** Primary resources (repositories, channels, …) to delegate. Empty: as the grant (or this delegation) allows. */
  resources?: string[];
  /** Lifetime in seconds (60 to 86 400, default 3600); never beyond the grant, the parent delegation or the user token. */
  expiresInSeconds?: number;
  /** Cap on authorized requests over the delegation's life. */
  maxRequests?: number;
  /** Delegate on behalf of this user (a signed user token): every request of the sub-agent is made for them. Defaults to the client's user (forUser). */
  onBehalfOf?: string;
}

/** A new delegation, with its token: give the token to the sub-agent; it is not shown again. */
export type DelegationResult = AgentDelegationBody & { token: string };

export interface WaitForApprovalOptions {
  /** Give up after this long (default 10 minutes). Throws a TokenVaultError with code APPROVAL_WAIT_TIMEOUT. */
  timeoutMs?: number;
  /** Polling interval (default 5 seconds, at least 1 second). */
  intervalMs?: number;
  signal?: AbortSignal;
}

export interface RequestAccessOptions {
  integrationId: string;
  operations: (GitHubOperation | (string & {}))[];
  repositories?: string[];
  /** Why the agent needs access. Shown to the approving human (10–500 characters). */
  justification: string;
  /** Requested grant lifetime, 15–480 minutes (default 60). Approvers may shorten it. */
  durationMinutes?: number;
  /** Request ID of the denial that prompted this request, for the approver's context. */
  deniedRequestId?: string;
}

export type AccessRequestResult = AgentAccessRequestBody & { duplicate?: boolean; message?: string };

export interface ExecuteResult<T = unknown> {
  /** Sanitized upstream response (never contains the provider credential). */
  data: T;
  requestId: string;
  upstreamStatus: number | null;
  simulated: boolean;
  durationMs: number;
  idempotentReplay: boolean;
  /** The session and trace Token Vault recorded the request under (null when none was sent). */
  trace: ExecuteResponseBody['trace'] | null;
  /** Set when a Filter responses policy masked, removed or flagged something in `data`. */
  filtering: ExecuteResponseBody['filtering'] | null;
  /**
   * Set when the integration is not brokered (decision only, short-lived credential): Token Vault
   * allowed the request but did not run it; `data` is null and you make the call yourself, with
   * your own credentials or with `authorization.credential`. Null in brokered mode.
   */
  authorization: ExecuteResponseBody['authorization'] | null;
  response: ExecuteResponseBody;
}

/**
 * Every agent API route answers with this envelope; `details` holds the route's payload (for
 * /request/execute the full decision, also for denials). Failures that are not a decision carry
 * a stable `code` and a human message in `error`.
 */
interface Envelope {
  status: '10000' | '10001';
  msg: string;
  error: string | null;
  code?: string;
  details: unknown;
  totalRecords: number;
}

const KEY_PATTERN = /^tv(ak|dt|ws)_[0-9a-f]{12}_[A-Za-z0-9_-]{20,64}$/;

/** How the client authenticates: a key, or a workload token exchanged for short-lived sessions (shared by derived clients). */
type AuthState =
  | { mode: 'key'; key: string }
  | { mode: 'workload'; token: () => Promise<string>; identityId?: string; agentId?: string; session: (WorkloadLoginResult & { renewAt: number }) | null; pending: Promise<string> | null }
  | { mode: 'developer'; store: DeveloperSessionStore; session: StoredDeveloperSession | null; loaded: boolean; stale: string | null; pending: Promise<string> | null };

const AUTH = Symbol('tokenVaultAuth');

/**
 * Client for the Token Vault agent API. The agent authenticates with its own API key;
 * it never sees the provider credential, which the customer webhook injects upstream.
 *
 * The API key is held in a private field, so it does not appear in logs,
 * JSON.stringify(client) or util.inspect(client).
 */
/** Which secret to read: its id (sec_…), its name, or a name within a scope. */
export type SecretRef = string | { secretId?: string; name?: string; project?: string; workspace?: string; environment?: 'development' | 'staging' | 'production' };

export interface GetSecretOptions {
  /** Only these fields (default: every field the grant allows). */
  fields?: string[];
  /** A specific version (default: the active one); needs a grant allowing any version. */
  version?: number;
  /** Recorded in the audit log with the retrieval. */
  reason?: string;
  /** For a grant that requires approval: the approval this retrieval was granted under. */
  approvalId?: string;
  /**
   * For a grant that requires approval: wait for a human to decide, then retrieve. Without it,
   * a held retrieval throws ApprovalRequiredError with the approval id.
   */
  waitForApproval?: boolean | { timeoutMs?: number; intervalMs?: number; signal?: AbortSignal };
  /**
   * Keep the value in this client's memory for this long and answer repeated calls from it
   * (never written anywhere). Default: no caching.
   */
  cacheTtlMs?: number;
}

export type SecretValue = AgentSecretRetrieval;

export interface LeaseOptions {
  /** Requested length in seconds (default: the secret's default lease; never past its longest). */
  ttlSeconds?: number;
  /** Recorded in the audit log with the lease. */
  reason?: string;
  approvalId?: string;
  /** As for get(): wait for a human to approve a held lease. */
  waitForApproval?: GetSecretOptions['waitForApproval'];
}

/**
 * Short-lived credentials from a dynamic secret (a database role, cloud session credentials).
 * They end on their own at `expires_at`; renew() lengthens them (up to `max_expires_at`), revoke()
 * ends them at once. Never cached by the SDK.
 */
export interface SecretLease extends AgentSecretLease {
  renew(ttlSeconds?: number): Promise<{ lease_id: string; status: string; expires_at: string; max_expires_at: string; renew_count: number }>;
  revoke(reason?: string): Promise<void>;
}

/** Options of a key operation (tv.keys.*). */
export interface KeyOperationOptions {
  /** JOSE name, e.g. PS256, ES384, EdDSA, HS512, RSA-OAEP-256 (default: what the key uses). */
  algorithm?: string;
  /** Associated data for encrypt/decrypt (must be the same for both). */
  aad?: string | Uint8Array;
  /** Recorded in the audit log. */
  reason?: string;
  approvalId?: string;
  /** As for secrets.get(): wait for a human to approve a held operation. */
  waitForApproval?: GetSecretOptions['waitForApproval'];
}

export type KeyResult = AgentKeyOperationResult;

/** Text is encoded as UTF-8; bytes as they are. */
const toBase64 = (v: string | Uint8Array) => Buffer.from(typeof v === 'string' ? Buffer.from(v, 'utf8') : v).toString('base64');

/** The URL without trailing slashes (a loop: /\/+$/ takes quadratic time on many slashes). */
function withoutTrailingSlashes(url: string): string {
  let end = url.length;
  while (end > 0 && url[end - 1] === '/') end--;
  return url.slice(0, end);
}

export class TokenVault {
  readonly baseUrl: string;
  readonly #auth: AuthState;
  readonly #timeoutMs: number;
  readonly #organization: string | undefined;
  readonly #fetch: typeof fetch;
  readonly #onKeyExpiry: ((expiresAt: string) => void) | undefined;
  readonly #userToken: UserTokenSource | undefined;
  readonly #sessionId: string | undefined;
  readonly #sessionLabel: string | undefined;
  readonly #traceparent: string | (() => string | undefined) | undefined;
  readonly #options: TokenVaultOptions;
  #keyExpiresAt: string | null = null;

  constructor(options: TokenVaultOptions = {}) {
    const shared = (options as { [AUTH]?: AuthState })[AUTH];
    this.baseUrl = withoutTrailingSlashes(options.baseUrl ?? process.env.TOKEN_VAULT_URL ?? 'http://localhost:4000');
    const apiKey = options.apiKey ?? process.env.TOKEN_VAULT_API_KEY ?? '';
    const tokenFile = options.workloadTokenFile ?? process.env.TOKEN_VAULT_WORKLOAD_TOKEN_FILE ?? '';
    if (shared) this.#auth = shared;
    else if (apiKey) {
      if (!KEY_PATTERN.test(apiKey)) throw new AuthenticationError('Not a Token Vault agent API key (tvak_…), delegation token (tvdt_…) or workload session (tvws_…)', { code: 'MISSING_API_KEY' });
      this.#auth = { mode: 'key', key: apiKey };
    } else if (options.workloadToken || tokenFile) {
      const source = options.workloadToken;
      const token = source ? async () => (typeof source === 'function' ? await source() : source) : async () => (await readFile(tokenFile, 'utf8')).trim();
      this.#auth = { mode: 'workload', token, identityId: options.workloadIdentityId, agentId: options.workloadAgentId, session: null, pending: null };
    } else if (options.developerSession) {
      const store = options.developerSession === true ? new DeveloperSessionStore(this.baseUrl) : options.developerSession;
      this.#auth = { mode: 'developer', store, session: null, loaded: false, stale: null, pending: null };
    } else {
      throw new AuthenticationError('A Token Vault agent API key (tvak_…) or delegation token (tvdt_…) is required: pass apiKey or set TOKEN_VAULT_API_KEY (or sign in as a workload: workloadToken, workloadTokenFile or TOKEN_VAULT_WORKLOAD_TOKEN_FILE; or as a person: developerSession after `token-vault login`)', { code: 'MISSING_API_KEY' });
    }
    this.#timeoutMs = options.timeoutMs ?? 30_000;
    this.#organization = options.organization;
    this.#fetch = options.fetch ?? fetch;
    this.#onKeyExpiry = options.onKeyExpiry;
    this.#userToken = options.userToken;
    this.#sessionId = options.sessionId;
    this.#sessionLabel = options.sessionLabel;
    this.#traceparent = options.traceparent;
    this.#options = { ...options, [AUTH]: this.#auth } as TokenVaultOptions;
  }

  /**
   * Workload mode: signs in now (normally done on first use) and returns the session: the agent
   * the workload is bound to and when the session ends. Throws AuthenticationError when the token
   * is refused (invalid, not bound, agent disabled).
   */
  async signIn(): Promise<Omit<WorkloadLoginResult, 'access_token'>> {
    if (this.#auth.mode !== 'workload') throw new TokenVaultError('signIn() is for workload identity; this client uses an API key', { code: 'NOT_A_WORKLOAD' });
    await this.#credential(true);
    const { access_token: _t, renewAt: _r, ...info } = this.#auth.session!;
    return info;
  }

  /** The credential to send: the key, or a current workload session (signing in when needed). */
  async #credential(force = false): Promise<string> {
    const a = this.#auth;
    if (a.mode === 'key') return a.key;
    if (a.mode === 'developer') {
      // Refresh a minute before the access token ends.
      if (!force && a.session && a.session.access_token !== a.stale && Date.parse(a.session.expires_at) - 60_000 > Date.now()) return a.session.access_token;
      a.pending ??= this.#developerToken(a, force).finally(() => (a.pending = null));
      return a.pending;
    }
    if (!force && a.session && Date.now() < a.session.renewAt) return a.session.access_token;
    a.pending ??= this.#workloadSignIn(a).finally(() => (a.pending = null));
    return a.pending;
  }

  /** The developer session's access token: loaded from the store, refreshed when it is ending or was refused. */
  async #developerToken(a: Extract<AuthState, { mode: 'developer' }>, force: boolean): Promise<string> {
    if (!a.loaded || a.stale) {
      // Another process (the CLI) may have signed in again or refreshed since.
      a.session = await a.store.load();
      a.loaded = true;
    }
    const s = a.session;
    if (!s) throw new AuthenticationError(`Not signed in to Token Vault at ${this.baseUrl}: run token-vault login`, { code: 'NOT_SIGNED_IN' });
    if (!force && s.access_token !== a.stale && Date.parse(s.expires_at) - 60_000 > Date.now()) return s.access_token;
    try {
      a.session = await refreshDeveloperSession(s, { fetch: this.#fetch, timeoutMs: this.#timeoutMs });
    } catch (e) {
      if (e instanceof AuthenticationError) {
        a.session = null;
        await a.store.clear().catch(() => undefined);
      }
      throw e;
    }
    a.stale = null;
    await a.store.save(a.session);
    return a.session.access_token;
  }

  /** Developer mode: who the client acts for and as (the stored session, refreshed if needed). */
  async developerSessionInfo(): Promise<Omit<StoredDeveloperSession, 'access_token' | 'refresh_token'>> {
    if (this.#auth.mode !== 'developer') throw new TokenVaultError('developerSessionInfo() is for developer sessions; this client uses another credential', { code: 'NOT_A_DEVELOPER_SESSION' });
    await this.#credential();
    const { access_token: _a, refresh_token: _r, ...info } = this.#auth.session!;
    return info;
  }

  async #workloadSignIn(a: Extract<AuthState, { mode: 'workload' }>): Promise<string> {
    let token: string;
    try {
      token = await a.token();
    } catch (e) {
      throw new AuthenticationError(`Cannot read the workload token: ${(e as Error).message}`, { code: 'WORKLOAD_TOKEN_UNREADABLE' });
    }
    let res: Response;
    try {
      res = await this.#fetch(`${this.baseUrl}/agent/v1/auth/workload`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ token, ...(a.identityId ? { identity_id: a.identityId } : {}), ...(a.agentId ? { agent_id: a.agentId } : {}) }),
        signal: AbortSignal.timeout(this.#timeoutMs),
      });
    } catch (e) {
      const timeout = (e as Error).name === 'TimeoutError';
      throw new TokenVaultError(timeout ? `Token Vault did not respond within ${this.#timeoutMs} ms` : `Cannot reach Token Vault at ${this.baseUrl}`, { code: timeout ? 'TIMEOUT' : 'NETWORK_ERROR' });
    }
    const env = await this.#envelope(res);
    if (!res.ok || !env?.details) {
      const message = env?.error || `Workload sign-in failed (HTTP ${res.status})`;
      const code = env?.code ?? 'WORKLOAD_SIGN_IN_FAILED';
      if (res.status === 401 || res.status === 403) throw new AuthenticationError(message, { code, httpStatus: res.status });
      throw new TokenVaultError(message, { code, httpStatus: res.status });
    }
    const s = env.details as WorkloadLoginResult;
    // Sign in again when a fifth of the session is left (at least 30 s before it ends).
    const ms = Date.parse(s.expires_at) - Date.now();
    a.session = { ...s, renewAt: Date.now() + Math.max(0, ms - Math.max(30_000, ms / 5)) };
    return s.access_token;
  }

  /**
   * A client that acts on behalf of one user: every request carries that user's token, and
   * Token Vault limits it to what both the agent's grant and the user's token permit.
   * Pass a function to fetch a fresh token per request. The token is never logged or serialized.
   */
  forUser(userToken: UserTokenSource): TokenVault {
    return new TokenVault({ ...this.#options, userToken });
  }

  /**
   * A client whose requests all belong to one session (a conversation, task or job), shown
   * together under Audit → Sessions with an optional label.
   */
  session(sessionId: string, label?: string): TokenVault {
    return new TokenVault({ ...this.#options, sessionId, sessionLabel: label });
  }

  /** True when this client is a sub-agent, authenticated with a delegation token (tvdt_…). */
  get isDelegated(): boolean {
    return this.#auth.mode === 'key' && this.#auth.key.startsWith('tvdt_');
  }

  /** True when this client uses a person's developer session (token-vault login). */
  get isDeveloper(): boolean {
    return this.#auth.mode === 'developer';
  }

  /** True when this client signs in with a workload token instead of an API key. */
  get isWorkload(): boolean {
    return this.#auth.mode === 'workload';
  }

  /** True when this client acts on behalf of a user. */
  get actsForUser(): boolean {
    return this.#userToken !== undefined;
  }

  /**
   * Set when Token Vault reported that this key was rotated and stops working at this time
   * (grace period); null while the key is the agent's current one.
   */
  get keyExpiresAt(): string | null {
    return this.#keyExpiresAt;
  }

  /** Public key identifier of the configured credential (safe to log). */
  get keyId(): string {
    if (this.#auth.mode === 'workload') return this.#auth.session ? this.#auth.session.access_token.split('_')[1]! : 'workload';
    if (this.#auth.mode === 'developer') return this.#auth.session ? this.#auth.session.access_token.split('_')[1]! : 'developer';
    return this.#auth.key.split('_')[1]!;
  }

  toJSON() {
    return { baseUrl: this.baseUrl, keyId: this.keyId, actsForUser: this.actsForUser };
  }

  [Symbol.for('nodejs.util.inspect.custom')]() {
    return `TokenVault { baseUrl: '${this.baseUrl}', keyId: '${this.keyId}'${this.actsForUser ? ', actsForUser: true' : ''} }`;
  }

  /**
   * Requests an operation and returns the sanitized result. Throws AccessDeniedError,
   * ExecutionFailedError or AuthenticationError (all TokenVaultError) otherwise.
   */
  async execute<T = unknown>(options: ExecuteOptions): Promise<ExecuteResult<T>> {
    const { httpStatus, body } = await this.executeRaw(options);
    if (body.decision_code === 'RESPONSE_WITHHELD') {
      throw new ResponseWithheldError(body.reason, { code: body.decision_code, httpStatus, requestId: body.request_id, response: body });
    }
    if (body.decision === 'ALLOW' && (body.execution.status === 'SUCCEEDED' || body.execution.status === 'HANDED_OFF')) {
      return {
        data: body.result as T,
        requestId: body.request_id,
        upstreamStatus: body.execution.upstream_status,
        simulated: body.execution.simulated,
        durationMs: body.execution.duration_ms,
        idempotentReplay: body.execution.idempotent_replay,
        trace: body.trace ?? null,
        filtering: body.filtering ?? null,
        authorization: body.authorization ?? null,
        response: body,
      };
    }
    const opts = { code: body.decision_code, httpStatus, requestId: body.request_id, response: body };
    if (body.decision_code === 'AGENT_UNAUTHENTICATED') throw new AuthenticationError(body.reason, opts);
    if (body.decision_code === 'APPROVAL_REQUIRED' && body.approval) {
      throw new ApprovalRequiredError(body.reason, { ...opts, approvalId: body.approval.approval_id, approvalExpiresAt: body.approval.expires_at });
    }
    if (body.decision === 'DENY') throw new AccessDeniedError(body.reason, opts);
    throw new ExecutionFailedError(body.reason, opts);
  }

  /** Like execute(), but returns the full decision for every outcome instead of throwing. */
  async executeRaw(options: ExecuteOptions): Promise<{ httpStatus: number; body: ExecuteResponseBody }> {
    const payload: ExecuteRequestBody = {
      integration_id: options.integrationId,
      operation: options.operation,
      resource: options.resource ?? {},
      input: options.input ?? {},
      idempotency_key: options.idempotencyKey ?? `sdk-${randomUUID()}`,
      ...(options.approvalId ? { approval_id: options.approvalId } : {}),
    };
    const userToken = options.onBehalfOf ?? (typeof this.#userToken === 'function' ? await this.#userToken() : this.#userToken);
    if (userToken) payload.on_behalf_of = userToken;
    const sessionId = options.sessionId ?? this.#sessionId;
    if (sessionId) payload.session_id = sessionId;
    if (sessionId && this.#sessionLabel) payload.session_label = this.#sessionLabel;
    const traceparent = typeof this.#traceparent === 'function' ? this.#traceparent() : this.#traceparent;
    const res = await this.#request('POST', '/agent/v1/request/execute', payload, traceparent ? { traceparent } : undefined);
    const body = (await this.#envelope(res))?.details as ExecuteResponseBody | null | undefined;
    if (!body || typeof body.decision !== 'string') {
      throw new TokenVaultError(`Unexpected response from Token Vault (HTTP ${res.status})`, { code: 'UNEXPECTED_RESPONSE', httpStatus: res.status });
    }
    return { httpStatus: res.status, body };
  }

  /** What this agent may currently do: its grants, operations and repository restrictions. */
  async capabilities(): Promise<AgentCapabilitiesBody> {
    const res = await this.#request('POST', '/agent/v1/capability/getdata', {});
    const body = (await this.#envelope(res))?.details;
    if (res.status === 401) throw new AuthenticationError('Agent credential is invalid, rotated or unknown', { code: 'AGENT_UNAUTHENTICATED', httpStatus: 401 });
    if (!res.ok) throw new TokenVaultError(`Capabilities request failed (HTTP ${res.status})`, { code: 'UNEXPECTED_RESPONSE', httpStatus: res.status });
    return body as AgentCapabilitiesBody;
  }

  /**
   * The shape of every operation of the applications this agent has a grant on (resource
   * fields, inputs, risk), from the signed provider definitions Token Vault uses.
   */
  async operations(): Promise<AgentOperationsBody> {
    const res = await this.#request('POST', '/agent/v1/operation/getall', {});
    const body = (await this.#envelope(res))?.details;
    if (res.status === 401) throw new AuthenticationError('Agent credential is invalid, rotated or unknown', { code: 'AGENT_UNAUTHENTICATED', httpStatus: 401 });
    if (!res.ok) throw new TokenVaultError(`Operations request failed (HTTP ${res.status})`, { code: 'UNEXPECTED_RESPONSE', httpStatus: res.status });
    return body as AgentOperationsBody;
  }

  /**
   * Asks a human for time-limited access (just-in-time). Resolves with the PENDING request;
   * an identical pending request is returned instead of creating a duplicate.
   */
  async requestAccess(options: RequestAccessOptions): Promise<AccessRequestResult> {
    const res = await this.#request('POST', '/agent/v1/accessRequest/save', {
      integration_id: options.integrationId,
      operations: options.operations,
      repositories: options.repositories ?? [],
      justification: options.justification,
      duration_minutes: options.durationMinutes ?? 60,
      ...(options.deniedRequestId ? { denied_request_id: options.deniedRequestId } : {}),
    });
    const env = await this.#envelope(res);
    const body = env?.details as AccessRequestResult | null | undefined;
    if (res.status === 401) throw new AuthenticationError('Agent credential is invalid, rotated or unknown', { code: 'AGENT_UNAUTHENTICATED', httpStatus: 401 });
    if (!res.ok || !body) throw new TokenVaultError(env?.error || `Access request failed (HTTP ${res.status})`, { code: env?.code ?? 'UNEXPECTED_RESPONSE', httpStatus: res.status });
    return body;
  }

  /**
   * Hands a narrower, short-lived slice of a grant to a sub-agent. Returns the delegation
   * with its token, shown once: start the sub-agent with `new TokenVault({ apiKey: d.token })`.
   * Everything the sub-agent does is checked against this agent's grant too, and revoking
   * the delegation (or the grant) stops it and everything it delegated further.
   */
  async delegate(options: DelegateOptions): Promise<DelegationResult> {
    const userToken = options.onBehalfOf ?? (this.isDelegated ? undefined : typeof this.#userToken === 'function' ? await this.#userToken() : this.#userToken);
    const res = await this.#request('POST', '/agent/v1/delegation/save', {
      ...(options.grantId ? { grant_id: options.grantId } : {}),
      label: options.label,
      operations: options.operations,
      resources: options.resources ?? [],
      ...(options.expiresInSeconds ? { expires_in_seconds: options.expiresInSeconds } : {}),
      ...(options.maxRequests ? { max_requests: options.maxRequests } : {}),
      ...(userToken ? { on_behalf_of: userToken } : {}),
    });
    return this.#delegationResult<DelegationResult>(res, 'Delegation failed');
  }

  /** Delegations this agent made (a sub-agent: those it made further), with their status and use. */
  async listDelegations(): Promise<AgentDelegationBody[]> {
    const res = await this.#request('POST', '/agent/v1/delegation/getall', {});
    return (await this.#delegationResult<{ items: AgentDelegationBody[] }>(res, 'Listing delegations failed')).items;
  }

  /** Revokes a delegation; everything delegated from it stops too. */
  async revokeDelegation(id: string, reason = ''): Promise<AgentDelegationBody> {
    const res = await this.#request('POST', '/agent/v1/delegation/revoke', { id, reason });
    return this.#delegationResult<AgentDelegationBody>(res, 'Revoking the delegation failed');
  }

  async #delegationResult<T>(res: Response, what: string): Promise<T> {
    const env = await this.#envelope(res);
    if (res.status === 401) throw new AuthenticationError('Credential is invalid, revoked, expired or unknown', { code: 'AGENT_UNAUTHENTICATED', httpStatus: 401 });
    if (!res.ok || !env?.details) {
      const fields = (env?.details as { fields?: Record<string, string> } | null | undefined)?.fields;
      const detail = fields ? `: ${Object.values(fields).join('; ')}` : '';
      throw new TokenVaultError(`${env?.error || `${what} (HTTP ${res.status})`}${detail}`, { code: env?.code ?? 'UNEXPECTED_RESPONSE', httpStatus: res.status });
    }
    return env.details as T;
  }

  /** Status of one of this agent's own access requests (PENDING, APPROVED, REJECTED, EXPIRED). */
  async getAccessRequest(id: string): Promise<AgentAccessRequestBody> {
    const res = await this.#request('GET', `/agent/v1/accessRequest/getbyid/${encodeURIComponent(id)}`);
    const body = (await this.#envelope(res))?.details;
    if (res.status === 401) throw new AuthenticationError('Agent credential is invalid, rotated or unknown', { code: 'AGENT_UNAUTHENTICATED', httpStatus: 401 });
    if (res.status === 404) throw new TokenVaultError(`Access request ${id} not found`, { code: 'NOT_FOUND', httpStatus: 404 });
    if (!res.ok) throw new TokenVaultError(`Access request lookup failed (HTTP ${res.status})`, { code: 'UNEXPECTED_RESPONSE', httpStatus: res.status });
    return body as AgentAccessRequestBody;
  }

  /** An approval one of this agent's requests waits for: PENDING, APPROVED, REJECTED, EXPIRED or EXECUTED. */
  async getApproval(id: string): Promise<AgentApprovalBody> {
    const res = await this.#request('GET', `/agent/v1/approval/getbyid/${encodeURIComponent(id)}`);
    const body = (await this.#envelope(res))?.details;
    if (res.status === 401) throw new AuthenticationError('Agent credential is invalid, rotated or unknown', { code: 'AGENT_UNAUTHENTICATED', httpStatus: 401 });
    if (res.status === 404) throw new TokenVaultError(`Approval ${id} not found`, { code: 'NOT_FOUND', httpStatus: 404 });
    if (!res.ok) throw new TokenVaultError(`Approval lookup failed (HTTP ${res.status})`, { code: 'UNEXPECTED_RESPONSE', httpStatus: res.status });
    return body as AgentApprovalBody;
  }

  /** Polls an approval until a human decides (or it lapses), and returns it. */
  async waitForApproval(id: string, options: WaitForApprovalOptions = {}): Promise<AgentApprovalBody> {
    const deadline = Date.now() + (options.timeoutMs ?? 10 * 60_000);
    const interval = Math.max(1000, options.intervalMs ?? 5000);
    for (;;) {
      const a = await this.getApproval(id);
      if (a.status !== 'PENDING') return a;
      if (Date.now() + interval > deadline) throw new TokenVaultError(`Approval ${id} is still pending`, { code: 'APPROVAL_WAIT_TIMEOUT' });
      await new Promise<void>((resolve, reject) => {
        const t = setTimeout(resolve, interval);
        options.signal?.addEventListener('abort', () => (clearTimeout(t), reject(options.signal!.reason)), { once: true });
      });
    }
  }

  /**
   * Runs the request an approval was given for, exactly as it was approved (same
   * integration, operation, resource, input and user). Throws like execute(). When the
   * request was made for a user, this client must act for that user (forUser) or
   * `onBehalfOf` must carry a fresh token for them.
   */
  async executeApproved<T = unknown>(approvalId: string, options: { onBehalfOf?: string } = {}): Promise<ExecuteResult<T>> {
    const a = await this.getApproval(approvalId);
    return this.execute<T>({ integrationId: a.integration_id, operation: a.operation, resource: a.resource, input: a.input, approvalId, ...(options.onBehalfOf ? { onBehalfOf: options.onBehalfOf } : {}) });
  }

  /** One of this agent's own past requests, by request ID. */
  async getRequest(requestId: string): Promise<Record<string, unknown>> {
    const res = await this.#request('GET', `/agent/v1/request/getbyid/${encodeURIComponent(requestId)}`);
    const body = (await this.#envelope(res))?.details;
    if (res.status === 401) throw new AuthenticationError('Agent credential is invalid, rotated or unknown', { code: 'AGENT_UNAUTHENTICATED', httpStatus: 401 });
    if (res.status === 404) throw new TokenVaultError(`Request ${requestId} not found`, { code: 'NOT_FOUND', httpStatus: 404 });
    if (!res.ok) throw new TokenVaultError(`Request lookup failed (HTTP ${res.status})`, { code: 'UNEXPECTED_RESPONSE', httpStatus: res.status });
    return body as Record<string, unknown>;
  }

  /**
   * Secrets (Secret Management): read values this agent has a secret access grant for. Values
   * come from the customer webhook through Token Vault; every retrieval is checked and audited.
   *
   *   const db = await tv.secrets.get('orders-db', { fields: ['password'] });
   *   db.payload.password
   */
  readonly secrets = {
    /** The secrets this agent may read (metadata, allowed fields, whether approval is needed). */
    list: async (): Promise<AgentSecretInfo[]> => {
      const res = await this.#request('POST', '/agent/v1/secret/getall', {});
      return (await this.#secretResult<{ items: AgentSecretInfo[] }>(res, 'Listing secrets failed')).items;
    },
    /** Retrieves a secret's value. Throws AccessDeniedError without a grant, ApprovalRequiredError when held. */
    get: async (ref: SecretRef, options: GetSecretOptions = {}): Promise<SecretValue> => {
      const target = typeof ref === 'string' ? (ref.startsWith('sec_') ? { secret_id: ref } : { name: ref }) : { secret_id: ref.secretId, name: ref.name, project: ref.project, workspace: ref.workspace, environment: ref.environment };
      const cacheKey = options.cacheTtlMs ? JSON.stringify([target, options.fields ?? null, options.version ?? null]) : null;
      if (cacheKey) {
        const hit = this.#secretCache.get(cacheKey);
        if (hit && hit.until > Date.now()) return hit.value;
        this.#secretCache.delete(cacheKey);
      }
      const body = { ...target, ...(options.fields ? { fields: options.fields } : {}), ...(options.version ? { version: options.version } : {}), ...(options.reason ? { reason: options.reason } : {}) };
      const value = await this.#heldCall<SecretValue>('/agent/v1/secret/retrieve', body, options, 'Retrieving the secret failed');
      if (cacheKey) this.#secretCache.set(cacheKey, { value, until: Date.now() + options.cacheTtlMs! });
      return value;
    },
    /**
     * Short-lived credentials from a dynamic secret (e.g. a PostgreSQL role valid for an hour):
     *
     *   const lease = await tv.secrets.lease('orders-dynamic', { ttlSeconds: 900 });
     *   connect(lease.credentials);  // ... later
     *   await lease.revoke();
     */
    lease: async (ref: SecretRef, options: LeaseOptions = {}): Promise<SecretLease> => {
      const target = typeof ref === 'string' ? (ref.startsWith('sec_') ? { secret_id: ref } : { name: ref }) : { secret_id: ref.secretId, name: ref.name, project: ref.project, workspace: ref.workspace, environment: ref.environment };
      const body = { ...target, ...(options.ttlSeconds ? { ttl_seconds: options.ttlSeconds } : {}), ...(options.reason ? { reason: options.reason } : {}) };
      const issued = await this.#heldCall<AgentSecretLease>('/agent/v1/secret/lease', body, options, 'Issuing the lease failed');
      const id = issued.lease_id;
      const lease = { ...issued } as SecretLease;
      Object.defineProperties(lease, {
        renew: {
          enumerable: false,
          value: async (ttlSeconds?: number) => this.#secretResult(await this.#request('POST', '/agent/v1/secret/lease/renew', { lease_id: id, ...(ttlSeconds ? { ttl_seconds: ttlSeconds } : {}) }), 'Renewing the lease failed'),
        },
        revoke: {
          enumerable: false,
          value: async (reason?: string) => void (await this.#secretResult(await this.#request('POST', '/agent/v1/secret/lease/revoke', { lease_id: id, ...(reason ? { reason } : {}) }), 'Revoking the lease failed')),
        },
      });
      return lease;
    },
    /** Forgets every value cached by get({ cacheTtlMs }). */
    clearCache: (): void => {
      this.#secretCache.clear();
    },
  };

  /**
   * Keys the agent uses without reading them (spec 4.9.3 E): the customer webhook signs, verifies,
   * encrypts, decrypts and computes MACs. Needs a grant with those key operations.
   *
   *   const { signature } = await tv.keys.sign('release-signing', artifactDigest);
   *   const { valid } = await tv.keys.verify('release-signing', artifactDigest, signature);
   */
  readonly keys = {
    sign: (ref: SecretRef, data: string | Uint8Array, options: KeyOperationOptions = {}) => this.#keyOp('sign', ref, { data: toBase64(data) }, options),
    /** A signature (or, for MAC keys, a MAC). `version`: the key version that signed it (default: the active one). */
    verify: (ref: SecretRef, data: string | Uint8Array, signature: string, options: KeyOperationOptions & { version?: number; mac?: boolean } = {}) =>
      this.#keyOp('verify', ref, { data: toBase64(data), ...(options.mac ? { mac: signature } : { signature }), ...(options.version ? { version: options.version } : {}) }, options),
    encrypt: (ref: SecretRef, plaintext: string | Uint8Array, options: KeyOperationOptions = {}) => this.#keyOp('encrypt', ref, { data: toBase64(plaintext) }, options),
    /** Decrypts what encrypt returned; `data` is the plaintext as bytes. */
    decrypt: async (ref: SecretRef, ciphertext: string, options: KeyOperationOptions = {}): Promise<KeyResult & { data: Buffer }> => {
      const r = await this.#keyOp('decrypt', ref, { ciphertext }, options);
      return { ...r, data: Buffer.from(r.plaintext ?? '', 'base64') };
    },
    mac: (ref: SecretRef, data: string | Uint8Array, options: KeyOperationOptions = {}) => this.#keyOp('mac', ref, { data: toBase64(data) }, options),
  };

  #keyOp(operation: string, ref: SecretRef, input: Record<string, unknown>, options: KeyOperationOptions): Promise<KeyResult> {
    const target = typeof ref === 'string' ? (ref.startsWith('sec_') ? { secret_id: ref } : { name: ref }) : { secret_id: ref.secretId, name: ref.name, project: ref.project, workspace: ref.workspace, environment: ref.environment };
    const body = { ...target, ...input, ...(options.algorithm ? { algorithm: options.algorithm } : {}), ...(options.aad !== undefined ? { aad: toBase64(options.aad) } : {}), ...(options.reason ? { reason: options.reason } : {}) };
    return this.#heldCall<KeyResult>(`/agent/v1/secret/key/${operation}`, body, options, `The key operation (${operation}) failed`);
  }

  readonly #secretCache = new Map<string, { value: SecretValue; until: number }>();

  /** A call a grant may hold for approval (202): throws ApprovalRequiredError, or waits when asked. */
  async #heldCall<T>(path: string, body: Record<string, unknown>, options: { approvalId?: string; waitForApproval?: GetSecretOptions['waitForApproval'] }, what: string): Promise<T> {
    const wait = options.waitForApproval ? (options.waitForApproval === true ? {} : options.waitForApproval) : null;
    const deadline = Date.now() + (wait?.timeoutMs ?? 10 * 60_000);
    const interval = Math.max(1000, wait?.intervalMs ?? 5000);
    let approvalId = options.approvalId;
    for (;;) {
      const res = await this.#request('POST', path, { ...body, ...(approvalId ? { approval_id: approvalId } : {}) });
      if (res.status === 202) {
        const held = (await this.#envelope(res))?.details as { approval_id: string; expires_at: string; reason: string };
        approvalId = held.approval_id;
        if (!wait) throw new ApprovalRequiredError(held.reason, { code: 'APPROVAL_REQUIRED', httpStatus: 202, approvalId: held.approval_id, approvalExpiresAt: held.expires_at });
        if (Date.now() + interval > deadline) throw new TokenVaultError(`Approval ${approvalId} is still pending`, { code: 'APPROVAL_WAIT_TIMEOUT' });
        await new Promise<void>((resolve, reject) => {
          const t = setTimeout(resolve, interval);
          wait.signal?.addEventListener('abort', () => (clearTimeout(t), reject(wait.signal!.reason)), { once: true });
        });
        continue;
      }
      return this.#secretResult<T>(res, what);
    }
  }

  async #secretResult<T>(res: Response, what: string): Promise<T> {
    const env = await this.#envelope(res);
    if (res.ok && env?.details) return env.details as T;
    const code = env?.code ?? 'UNEXPECTED_RESPONSE';
    const message = env?.error || `${what} (HTTP ${res.status})`;
    if (res.status === 401) throw new AuthenticationError(message, { code, httpStatus: 401 });
    if (res.status === 403) throw new AccessDeniedError(message, { code, httpStatus: 403 });
    throw new TokenVaultError(message, { code, httpStatus: res.status });
  }

  async #request(method: 'GET' | 'POST', path: string, body?: unknown, extraHeaders?: Record<string, string>, retried = false): Promise<Response> {
    const credential = await this.#credential();
    const headers: Record<string, string> = { authorization: `Bearer ${credential}`, accept: 'application/json', ...extraHeaders };
    if (body !== undefined) headers['content-type'] = 'application/json';
    if (this.#organization) headers['x-token-vault-org'] = this.#organization;
    let res: Response;
    try {
      res = await this.#fetch(`${this.baseUrl}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(this.#timeoutMs) });
    } catch (e) {
      const timeout = (e as Error).name === 'TimeoutError';
      throw new TokenVaultError(timeout ? `Token Vault did not respond within ${this.#timeoutMs} ms` : `Cannot reach Token Vault at ${this.baseUrl}`, { code: timeout ? 'TIMEOUT' : 'NETWORK_ERROR' });
    }
    // A workload session can end early (its identity changed): sign in again once.
    if (res.status === 401 && this.#auth.mode === 'workload' && !retried) {
      if (this.#auth.session?.access_token === credential) this.#auth.session = null;
      return this.#request(method, path, body, extraHeaders, true);
    }
    // A developer access token can be refused early (refreshed elsewhere, or a check failed): refresh once.
    if (res.status === 401 && this.#auth.mode === 'developer' && !retried) {
      this.#auth.stale = credential;
      return this.#request(method, path, body, extraHeaders, true);
    }
    if (res.status !== 401) {
      const expires = res.headers?.get?.('token-vault-key-expires') ?? null;
      if (expires && expires !== this.#keyExpiresAt) this.#onKeyExpiry?.(expires);
      this.#keyExpiresAt = expires;
    }
    return res;
  }

  /** The response envelope, or null when the body is not one (not JSON, a proxy's error page, …). */
  async #envelope(res: Response): Promise<Envelope | null> {
    let body: unknown;
    try {
      body = await res.json();
    } catch {
      return null;
    }
    if (!body || typeof body !== 'object' || !('details' in body)) return null;
    const status = (body as { status?: unknown }).status;
    return status === '10000' || status === '10001' ? (body as Envelope) : null;
  }
}
