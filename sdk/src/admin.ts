import type { AdminApproval, Agent, Alert, AuditEvent, Grant, Integration, IssuedCredential, OperationApproval, Policy } from '@token-vault/shared';
import { AccessDeniedError, AuthenticationError, TokenVaultError } from './errors';

/**
 * Admin SDK: manage Token Vault from your own platform (integrations, secrets, agents and access,
 * policies, audit) with a management key (tvmk_…) that an Owner creates under Settings → Management keys.
 *
 * The key acts like a member with the key's role, on the admin API routes a key may call. Actions that
 * need a person (revealing or granting production secrets, weakening policies) answer
 * AdminApprovalRequiredError; a person approves them under Settings → Admin approvals, and replay(err)
 * (or `waitForApprovals: true`) sends the same request again once approved.
 *
 * The key is never logged, never put in an error, and sent only in the Authorization header.
 */
export interface TokenVaultAdminOptions {
  /** Default: TOKEN_VAULT_URL, else http://localhost:4000. */
  baseUrl?: string;
  /** The management key (tvmk_…). Default: TOKEN_VAULT_MANAGEMENT_KEY. */
  managementKey?: string;
  /** Per-request timeout (default 30 s). */
  timeoutMs?: number;
  /**
   * Wait for a person to approve held actions, then run them (default false: throw
   * AdminApprovalRequiredError at once, and call replay(err) when you choose).
   */
  waitForApprovals?: boolean;
  /** How long to wait for an approval (default 15 minutes) and how often to check (default 5 s). */
  approvalTimeoutMs?: number;
  approvalPollMs?: number;
  /** Called once when an action is held, while waiting (with waitForApprovals). */
  onApprovalPending?: (approval: HeldAction) => void;
  fetch?: typeof fetch;
}

/** A list page from the admin API. */
export interface Page<T> {
  items: T[];
  total: number;
}

/** An action held for a person's approval. */
export interface HeldAction {
  approvalId: string;
  kind: string;
  summary: string;
  expiresAt: string;
  reason: string;
}

type Method = 'GET' | 'POST' | 'DELETE';
type Body = Record<string, unknown>;

/**
 * A management key's action waits for a person (202 DUAL_CONTROL_REQUIRED). Nothing ran. Call
 * admin.replay(err) to wait for the decision and send the same request again.
 */
export class AdminApprovalRequiredError extends TokenVaultError {
  readonly approval: HeldAction;
  /** The request that was held, replayed as is by replay(). */
  readonly request: { method: Method; path: string; body: unknown };

  constructor(approval: HeldAction, request: { method: Method; path: string; body: unknown }) {
    super(approval.reason || `A person must approve this first: ${approval.summary}`, { code: 'DUAL_CONTROL_REQUIRED', httpStatus: 202 });
    this.approval = approval;
    this.request = request;
  }
}

const KEY_PATTERN = /^tvmk_[0-9a-f]{12}_[A-Za-z0-9_-]{20,64}$/;

interface Envelope {
  status: string;
  msg?: string;
  error?: string;
  code?: string;
  details?: unknown;
}

const trimSlashes = (url: string) => {
  let end = url.length;
  while (end > 0 && url[end - 1] === '/') end--;
  return url.slice(0, end);
};

export class TokenVaultAdmin {
  readonly baseUrl: string;
  readonly #key: string;
  readonly #timeoutMs: number;
  readonly #fetch: typeof fetch;
  readonly #options: TokenVaultAdminOptions;

  constructor(options: TokenVaultAdminOptions = {}) {
    this.baseUrl = trimSlashes(options.baseUrl ?? process.env.TOKEN_VAULT_URL ?? 'http://localhost:4000');
    const key = options.managementKey ?? process.env.TOKEN_VAULT_MANAGEMENT_KEY ?? '';
    if (!KEY_PATTERN.test(key)) throw new AuthenticationError('A Token Vault management key (tvmk_…) is required: pass managementKey or set TOKEN_VAULT_MANAGEMENT_KEY. An Owner creates one under Settings → Management keys.', { code: 'MISSING_MANAGEMENT_KEY' });
    this.#key = key;
    this.#timeoutMs = options.timeoutMs ?? 30_000;
    this.#fetch = options.fetch ?? fetch;
    this.#options = options;
  }

  /** The key id (public part), for logs. Never the key. */
  get keyId(): string {
    return this.#key.slice(5, 17);
  }

  // ------------------------------------------------------------------ requests

  /**
   * Any admin API route a management key may call (path after /api/v1, e.g. '/secret/getall').
   * Returns the response's `details`.
   */
  async request<T = unknown>(method: Method, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<T> {
    let res: Response;
    try {
      res = await this.#fetch(`${this.baseUrl}/api/v1${path}`, {
        method,
        headers: { authorization: `Bearer ${this.#key}`, accept: 'application/json', ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...headers },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(this.#timeoutMs),
      });
    } catch (e) {
      const timeout = (e as Error).name === 'TimeoutError';
      throw new TokenVaultError(timeout ? `Token Vault did not respond within ${this.#timeoutMs} ms` : `Cannot reach Token Vault at ${this.baseUrl}`, { code: timeout ? 'TIMEOUT' : 'NETWORK_ERROR' });
    }
    let env: Envelope | null = null;
    try {
      env = (await res.json()) as Envelope;
    } catch {
      env = null;
    }
    const details = env?.details as Record<string, unknown> | undefined;
    if (res.status === 202 && details?.decision_code === 'DUAL_CONTROL_REQUIRED') {
      const held: HeldAction = { approvalId: String(details.approval_id), kind: String(details.kind ?? ''), summary: String(details.summary ?? ''), expiresAt: String(details.expires_at ?? ''), reason: String(details.reason ?? '') };
      const err = new AdminApprovalRequiredError(held, { method, path, body });
      if (!this.#options.waitForApprovals || headers['x-tv-approval-id']) throw err;
      this.#options.onApprovalPending?.(held);
      return this.replay<T>(err);
    }
    if (res.ok && env && env.status === '10000') return env.details as T;
    const code = env?.code ?? 'UNEXPECTED_RESPONSE';
    const message = env?.error || env?.msg || `${method} ${path} failed (HTTP ${res.status})`;
    if (res.status === 401) throw new AuthenticationError(message, { code, httpStatus: 401 });
    if (res.status === 403) throw new AccessDeniedError(message, { code, httpStatus: 403 });
    throw new TokenVaultError(message, { code, httpStatus: res.status });
  }

  /** Waits until a person decides a held action. Resolves when approved; throws when rejected, cancelled or expired. */
  async waitForApproval(approvalId: string, options: { timeoutMs?: number; pollMs?: number } = {}): Promise<AdminApproval> {
    const timeoutMs = options.timeoutMs ?? this.#options.approvalTimeoutMs ?? 15 * 60_000;
    const pollMs = options.pollMs ?? this.#options.approvalPollMs ?? 5_000;
    const until = Date.now() + timeoutMs;
    for (;;) {
      const a = await this.request<AdminApproval>('GET', `/adminApproval/getbyid/${encodeURIComponent(approvalId)}`);
      if (a.status === 'APPROVED') return a;
      if (a.status !== 'PENDING') throw new AccessDeniedError(a.status === 'REJECTED' ? `A person rejected this${a.note ? `: ${a.note}` : ''}` : `The approval is ${a.status.toLowerCase()}`, { code: `APPROVAL_${a.status}` });
      if (Date.now() + pollMs > until) throw new TokenVaultError(`Nobody decided within ${Math.round(timeoutMs / 1000)} s; it is still pending (${approvalId})`, { code: 'APPROVAL_TIMEOUT' });
      await new Promise((r) => setTimeout(r, pollMs));
    }
  }

  /** Waits for a person to approve a held action, then sends the same request again (once). */
  async replay<T = unknown>(err: AdminApprovalRequiredError, options: { timeoutMs?: number; pollMs?: number } = {}): Promise<T> {
    await this.waitForApproval(err.approval.approvalId, options);
    return this.request<T>(err.request.method, err.request.path, err.request.body, { 'x-tv-approval-id': err.approval.approvalId });
  }

  readonly #post = <T>(path: string, body: unknown = {}) => this.request<T>('POST', path, body);
  readonly #get = <T>(path: string, id: string) => this.request<T>('GET', `${path}/${encodeURIComponent(id)}`);
  readonly #delete = <T>(path: string, id: string) => this.request<T>('DELETE', `${path}/${encodeURIComponent(id)}`);

  // ------------------------------------------------------------------ resources

  /** Connected integrations (token-based; OAuth connections need a person in the console). */
  readonly integrations = {
    catalog: () => this.#post<unknown>('/integration/getCatalog'),
    list: (filter: Body = {}) => this.#post<Page<Integration>>('/integration/getall', filter),
    get: (id: string) => this.#get<Integration>('/integration/getbyid', id),
    /** Connect (no id) or update one. */
    save: (body: Body) => this.#post<Integration>('/integration/save', body),
    test: (id: string) => this.#post<unknown>('/integration/test', { id }),
    rotate: (id: string, body: Body = {}) => this.#post<unknown>('/integration/rotate', { id, ...body }),
    setAccessMode: (body: Body) => this.#post<Integration>('/integration/setAccessMode', body),
    setRotationPolicy: (body: Body) => this.#post<Integration>('/integration/setRotationPolicy', body),
    checkCredentials: (id: string) => this.#post<unknown>('/integration/checkCredentials', { id }),
    disable: (id: string) => this.#post<Integration>('/integration/disable', { id }),
    enable: (id: string) => this.#post<Integration>('/integration/enable', { id }),
    delete: (id: string) => this.#delete<unknown>('/integration/delete', id),
  };

  readonly providers = {
    list: () => this.#post<unknown>('/provider/getall'),
  };

  /** Secrets: metadata, values (stored through your webhook), rotation, versions, and who may read them. */
  readonly secrets = {
    types: () => this.#post<unknown>('/secretType/getall'),
    list: (filter: Body = {}) => this.#post<Page<unknown>>('/secret/getall', filter),
    get: (id: string) => this.#get<unknown>('/secret/getbyid', id),
    /** Create (no id: include the value) or update metadata. */
    save: (body: Body) => this.#post<unknown>('/secret/save', body),
    updateValue: (body: Body) => this.#post<unknown>('/secret/updateValue', body),
    rotate: (body: Body) => this.#post<unknown>('/secret/rotate', body),
    /** Reveals the value. A production secret waits for a person's approval. */
    retrieve: (id: string, fields?: string[]) => this.#post<unknown>('/secret/retrieve', { id, ...(fields ? { fields } : {}) }),
    import: (body: Body) => this.#post<unknown>('/secret/import', body),
    revoke: (body: Body) => this.#post<unknown>('/secret/revoke', body),
    archive: (body: Body) => this.#post<unknown>('/secret/archive', body),
    delete: (id: string) => this.#delete<unknown>('/secret/delete', id),
    rotations: (filter: Body = {}) => this.#post<unknown>('/secret/getRotations', filter),
    policies: {
      list: () => this.#post<unknown>('/secretPolicy/getall'),
      save: (body: Body) => this.#post<unknown>('/secretPolicy/save', body),
      delete: (id: string) => this.#delete<unknown>('/secretPolicy/delete', id),
    },
    /** Which agents may read which secrets. Granting production secrets waits for a person's approval. */
    access: {
      list: (filter: Body = {}) => this.#post<Page<unknown>>('/secretAccess/getall', filter),
      grant: (body: Body) => this.#post<unknown>('/secretAccess/save', body),
      revoke: (id: string, reason = '') => this.#post<unknown>('/secretAccess/revoke', { id, reason }),
    },
  };

  /** Agents (machine identities). Agents a key registers are owned by the person who created the key. */
  readonly agents = {
    list: (filter: Body = {}) => this.#post<Page<Agent>>('/agent/getall', filter),
    get: (id: string) => this.#get<Agent>('/agent/getbyid', id),
    /** Register (no id: returns the agent and its API key, once) or update one. */
    save: (body: Body) => this.#post<Agent | { agent: Agent; credential: IssuedCredential }>('/agent/save', body),
    rotateKey: (id: string, graceMinutes = 0) => this.#post<{ agent: Agent; credential: IssuedCredential }>('/agent/rotateCredential', { id, graceMinutes }),
    disable: (id: string) => this.#post<Agent>('/agent/disable', { id }),
    enable: (id: string) => this.#post<Agent>('/agent/enable', { id }),
    revokeGrants: (id: string) => this.#post<unknown>('/agent/revokeGrants', { id }),
  };

  /** Grants: which agent may do which operations on which integration. */
  readonly grants = {
    list: (filter: Body = {}) => this.#post<Page<Grant>>('/grant/getall', filter),
    get: (id: string) => this.#get<Grant>('/grant/getbyid', id),
    save: (body: Body) => this.#post<Grant>('/grant/save', body),
    saveMany: (body: Body) => this.#post<unknown>('/grant/savemulti', body),
    revoke: (id: string, reason: string) => this.#post<Grant>('/grant/revoke', { id, reason }),
    extend: (body: Body) => this.#post<Grant>('/grant/extend', body),
    expireNow: (id: string) => this.#post<Grant>('/grant/expireNow', { id }),
  };

  /** Policies. Disabling or weakening a deny or approval policy waits for a person's approval. */
  readonly policies = {
    list: (filter: Body = {}) => this.#post<Page<Policy>>('/policy/getall', filter),
    save: (body: Body) => this.#post<Policy>('/policy/save', body),
  };

  /** Operation approvals (read only: people decide them in the console or Slack). */
  readonly approvals = {
    list: (filter: Body = {}) => this.#post<Page<OperationApproval>>('/approval/getall', filter),
    get: (id: string) => this.#get<OperationApproval>('/approval/getbyid', id),
    /** This key's own held admin actions. */
    held: (status?: string) => this.#post<{ items: AdminApproval[]; total: number }>('/adminApproval/getall', status ? { status } : {}),
    cancelHeld: (approvalId: string) => this.#post<AdminApproval>('/adminApproval/cancel', { id: approvalId }),
  };

  readonly audit = {
    events: (filter: Body = {}) => this.#post<Page<AuditEvent>>('/auditEvent/getall', filter),
    event: (id: string) => this.#get<AuditEvent>('/auditEvent/getbyid', id),
    verifyIntegrity: (body: Body = {}) => this.#post<unknown>('/auditEvent/verifyIntegrity', body),
    alerts: {
      list: (filter: Body = {}) => this.#post<Page<Alert>>('/alert/getall', filter),
      get: (id: string) => this.#get<Alert>('/alert/getbyid', id),
      acknowledge: (id: string, note = '') => this.#post<Alert>('/alert/acknowledge', { id, note }),
      resolve: (id: string, note = '') => this.#post<Alert>('/alert/resolve', { id, note }),
    },
  };
}
