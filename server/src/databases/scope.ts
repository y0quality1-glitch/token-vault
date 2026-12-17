import { AsyncLocalStorage } from 'node:async_hooks';
import { PostgresQueryRunner } from 'typeorm/driver/postgres/PostgresQueryRunner.js';

/**
 * Hardening H4a: row-level security. Every table with an organization column has a policy (migration
 * 1795900000000-RowLevelSecurity): a row is visible and writable only when it belongs to the
 * organization this transaction states (`tv.org_id`), or when the transaction states a system
 * reason (`tv.system`). A transaction that states neither sees nothing.
 *
 * Who states what:
 *  - Each HTTP request starts with no organization (`requestScope`), so a request reads nothing
 *    until authentication sets one: the console session's organization, or the calling agent's
 *    (`setScopeOrganization`). A query that forgets its organization filter still returns only
 *    that organization's rows.
 *  - The few lookups that must cross organizations before one is known (sign-in, API keys,
 *    workload tokens, Slack callbacks) run in `asSystem(reason, ...)`.
 *  - Work outside a request (start-up, migrations, background jobs, tests calling repositories)
 *    runs as the system: there is no caller whose organization could be wrong.
 *
 * Every query runs in a transaction that starts with these settings (set_config(..., true): local
 * to the transaction, so a pooled connection never carries them to the next user).
 *
 * This guards against mistakes in application code. It is not a boundary against code that can
 * run its own SQL on the app's connection, which can set the same values; see docs/SECURITY.md.
 */
export interface DbScope {
  /** The organization this request acts in; null until authentication sets it. */
  orgId: string | null;
  /** Set: the work may cross organizations, for this reason (logged in tests and debugging). */
  system: string | null;
  /** The caller's address (HTTP requests), e.g. to record where an API key was used from. */
  sourceIp?: string | null;
}

const storage = new AsyncLocalStorage<DbScope>();

/** Runs `fn` (an HTTP request) with no organization: it sees nothing until one is set. */
export function requestScope<T>(fn: () => T, sourceIp: string | null = null): T {
  return storage.run({ orgId: null, system: null, sourceIp }, fn);
}

/** Sets the current request's organization (after authentication). Outside a request: no effect. */
export function setScopeOrganization(orgId: string | null): void {
  const s = storage.getStore();
  if (s) s.orgId = orgId;
}

/** Runs `fn` as the system: it may read and write any organization's rows. Keep these narrow. */
export function asSystem<T>(reason: string, fn: () => Promise<T>): Promise<T> {
  const s = storage.getStore();
  return storage.run({ orgId: s?.orgId ?? null, system: reason, sourceIp: s?.sourceIp ?? null }, fn);
}

/** Runs `fn` in one organization, e.g. to record an event for an organization the request names. */
export function inOrganization<T>(orgId: string, fn: () => Promise<T>): Promise<T> {
  return storage.run({ orgId, system: null, sourceIp: storage.getStore()?.sourceIp ?? null }, fn);
}

export function currentScope(): DbScope | undefined {
  return storage.getStore();
}

/** The current HTTP request's source address; null outside a request. */
export function currentSourceIp(): string | null {
  return storage.getStore()?.sourceIp ?? null;
}

/** The values a transaction states: outside any scope, the system. */
function settings(): [string, string] {
  const s = storage.getStore();
  if (!s) return ['', 'background'];
  return [s.orgId ?? '', s.system ?? ''];
}

const SET_SCOPE = "SELECT set_config('tv.org_id', $1, true), set_config('tv.system', $2, true)";

let installed = false;

/**
 * Makes every query state its scope. Transactions get the settings right after they start; a query
 * outside a transaction runs in a short one of its own. Installed once, before connecting.
 */
export function installScopedQueries(): void {
  if (installed) return;
  installed = true;
  const proto = PostgresQueryRunner.prototype as unknown as {
    query: (this: Runner, query: string, parameters?: unknown[], structured?: boolean) => Promise<unknown>;
    startTransaction: (this: Runner, isolationLevel?: string) => Promise<void>;
  };
  type Runner = { isTransactionActive: boolean; transactionDepth: number; commitTransaction(): Promise<void>; rollbackTransaction(): Promise<void>; startTransaction(isolationLevel?: string): Promise<void> };
  const query = proto.query;
  const startTransaction = proto.startTransaction;

  proto.startTransaction = async function (isolationLevel?: string) {
    await startTransaction.call(this, isolationLevel);
    // Savepoints (nested transactions) keep the outer transaction's settings.
    if (this.transactionDepth === 1) await query.call(this, SET_SCOPE, settings());
  };

  proto.query = async function (q: string, parameters?: unknown[], structured?: boolean) {
    if (this.isTransactionActive) return query.call(this, q, parameters, structured);
    await this.startTransaction();
    try {
      const result = await query.call(this, q, parameters, structured);
      await this.commitTransaction();
      return result;
    } catch (e) {
      await this.rollbackTransaction().catch(() => undefined);
      throw e;
    }
  };
}
