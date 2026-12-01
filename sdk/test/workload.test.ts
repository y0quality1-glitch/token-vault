import { afterEach, describe, expect, it, vi } from 'vitest';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AuthenticationError, TokenVault, TokenVaultError, injectSecrets, parseMapping } from '../src';

const ok = (details: unknown) => ({ status: '10000', msg: 'ok', error: null, details, totalRecords: 1 });
const fail = (code: string, error: string) => ({ status: '10001', msg: '', error, code, details: null, totalRecords: 0 });
const session = (n: number, inSeconds = 900) => ({ access_token: `tvws_00000000000${n}_${'s'.repeat(32)}`, token_type: 'Bearer', expires_at: new Date(Date.now() + inSeconds * 1000).toISOString(), expires_in: inSeconds, agent_id: 'agt_1', agent_name: 'orders-api', identity_id: 'wid_1', subject: 'system:serviceaccount:orders:orders-api' });
const value = (payload: Record<string, unknown>) => ({ secret_id: 'sec_1', name: 'orders-db', type_key: 'db-connection-string', version: 1, payload, expires_at: null, retrieved_at: '', grant_id: 'sag_1', request_id: 'req_1' });

/** A fake Token Vault: `route` answers each request; every call is recorded. */
function fake(route: (path: string, body: any, auth: string | null) => [number, unknown]) {
  const calls: { path: string; body: any; auth: string | null }[] = [];
  const fetchImpl = vi.fn(async (url: string, init?: RequestInit) => {
    const path = new URL(url).pathname;
    const body = init?.body ? JSON.parse(String(init.body)) : null;
    const auth = (init?.headers as Record<string, string> | undefined)?.authorization ?? null;
    calls.push({ path, body, auth });
    const [status, out] = route(path, body, auth);
    return new Response(JSON.stringify(out), { status, headers: { 'content-type': 'application/json' } });
  }) as unknown as typeof fetch;
  return { fetchImpl, calls };
}

describe('workload identity in the SDK', () => {
  const saved = { ...process.env };
  afterEach(() => {
    process.env = { ...saved };
  });

  it('signs in with the token on first use, sends the session, and reuses it', async () => {
    const { fetchImpl, calls } = fake((path) => (path === '/agent/v1/auth/workload' ? [200, ok(session(1))] : [200, ok(value({ url: 'postgres://x' }))]));
    const tv = new TokenVault({ baseUrl: 'http://tv', fetch: fetchImpl, workloadToken: 'header.claims.sig', workloadAgentId: 'agt_1' });
    expect(tv.isWorkload).toBe(true);
    expect(tv.keyId).toBe('workload');
    await tv.secrets.get('orders-db');
    await tv.forUser('user-token').secrets.get('orders-db');
    expect(calls.map((c) => c.path)).toEqual(['/agent/v1/auth/workload', '/agent/v1/secret/retrieve', '/agent/v1/secret/retrieve']);
    expect(calls[0]).toMatchObject({ body: { token: 'header.claims.sig', agent_id: 'agt_1' }, auth: null });
    expect(calls[1]!.auth).toBe(`Bearer ${session(1).access_token}`);
    expect(calls[2]!.auth).toBe(`Bearer ${session(1).access_token}`); // derived clients share the session
    expect(JSON.stringify(tv)).not.toContain('tvws_');
  });

  it('reads a token file at each sign-in, and signs in again after a 401', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'tv-wl-'));
    const file = join(dir, 'token');
    await writeFile(file, 'first.token.value\n');
    process.env.TOKEN_VAULT_WORKLOAD_TOKEN_FILE = file;
    delete process.env.TOKEN_VAULT_API_KEY;
    let n = 0;
    let reject = false;
    const { fetchImpl, calls } = fake((path) => {
      if (path === '/agent/v1/auth/workload') return [200, ok(session(++n))];
      if (reject) return (reject = false), [401, fail('AGENT_UNAUTHENTICATED', 'Invalid agent credential')];
      return [200, ok(value({ url: 'postgres://x' }))];
    });
    const tv = new TokenVault({ baseUrl: 'http://tv', fetch: fetchImpl });
    await tv.secrets.get('orders-db');
    await writeFile(file, 'second.token.value\n'); // the kubelet refreshed the projected token
    reject = true; // the session was ended (its identity changed)
    await tv.secrets.get('orders-db');
    expect(calls.filter((c) => c.path === '/agent/v1/auth/workload').map((c) => c.body.token)).toEqual(['first.token.value', 'second.token.value']);
    expect(calls.at(-1)!.auth).toBe(`Bearer ${session(2).access_token}`);
    await rm(dir, { recursive: true, force: true });
  });

  it('signs in again before the session ends; a refused token is an AuthenticationError', async () => {
    let n = 0;
    const { fetchImpl, calls } = fake((path) => (path === '/agent/v1/auth/workload' ? [200, ok(session(++n, 20))] : [200, ok(value({ url: 'x' }))]));
    const tv = new TokenVault({ baseUrl: 'http://tv', fetch: fetchImpl, workloadToken: async () => 'fresh.token.value' });
    expect(await tv.signIn()).toMatchObject({ agent_id: 'agt_1', subject: 'system:serviceaccount:orders:orders-api' });
    await tv.secrets.get('orders-db'); // a 20 s session is renewed right away
    expect(calls.filter((c) => c.path === '/agent/v1/auth/workload')).toHaveLength(2);

    const refused = fake(() => [403, fail('WORKLOAD_NOT_BOUND', 'No binding matches system:serviceaccount:orders:other')]);
    const bad = new TokenVault({ baseUrl: 'http://tv', fetch: refused.fetchImpl, workloadToken: 'a.b.c' });
    await expect(bad.secrets.get('orders-db')).rejects.toMatchObject({ constructor: AuthenticationError, code: 'WORKLOAD_NOT_BOUND' });
    expect(() => new TokenVault({ baseUrl: 'http://tv', apiKey: 'nope' })).toThrow(AuthenticationError);
  });
});

describe('injectSecrets', () => {
  it('parses mappings', () => {
    expect(parseMapping('DATABASE_URL=orders-db#url')).toEqual({ name: 'DATABASE_URL', secret: 'orders-db', field: 'url' });
    expect(parseMapping('KEY=sec_0123')).toEqual({ name: 'KEY', secret: 'sec_0123' });
    expect(() => parseMapping('1BAD=x#y')).toThrow(TokenVaultError);
    expect(() => parseMapping('no-equals')).toThrow(TokenVaultError);
  });

  it('writes one file per mapping (one retrieval per secret), and an env file', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'tv-inject-'));
    const { fetchImpl, calls } = fake((_p, body) => [200, ok(body.name === 'orders-db' ? value({ url: "postgres://o:it's@db/orders", username: 'o' }) : value({ apiKey: 'sk_test_1' }))]);
    const tv = new TokenVault({ baseUrl: 'http://tv', fetch: fetchImpl, apiKey: 'tvak_0123456789ab_abcdefghijklmnopqrstuvwxyz012345' });
    const r = await injectSecrets(tv, [parseMapping('DATABASE_URL=orders-db#url'), parseMapping('DB_USER=orders-db#username'), parseMapping('STRIPE_KEY=stripe')], { dir: join(dir, 'out'), environment: 'production', envFile: 'app.env' });
    expect(r.written).toEqual(['DATABASE_URL', 'DB_USER', 'STRIPE_KEY']);
    expect(calls).toHaveLength(2);
    expect(calls[0]!.body).toMatchObject({ name: 'orders-db', environment: 'production', fields: ['url', 'username'] });
    expect(await readFile(join(dir, 'out', 'DATABASE_URL'), 'utf8')).toBe("postgres://o:it's@db/orders");
    expect(await readFile(join(dir, 'out', 'STRIPE_KEY'), 'utf8')).toBe('sk_test_1');
    expect(await readFile(join(dir, 'out', 'app.env'), 'utf8')).toBe("DATABASE_URL='postgres://o:it'\\''s@db/orders'\nDB_USER='o'\nSTRIPE_KEY='sk_test_1'\n");
    if (process.platform !== 'win32') expect((await stat(join(dir, 'out', 'DATABASE_URL'))).mode & 0o777).toBe(0o400);
    await rm(dir, { recursive: true, force: true });
  });

  it('a secret with several fields needs one named; a refusal writes nothing', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'tv-inject-'));
    const two = fake(() => [200, ok(value({ url: 'u', username: 'o' }))]);
    const tv = new TokenVault({ baseUrl: 'http://tv', fetch: two.fetchImpl, apiKey: 'tvak_0123456789ab_abcdefghijklmnopqrstuvwxyz012345' });
    await expect(injectSecrets(tv, [parseMapping('DB=orders-db')], { dir })).rejects.toMatchObject({ code: 'FIELD_REQUIRED' });
    const denied = fake(() => [403, fail('POLICY_DENIED', 'Policy "x" denies this request')]);
    const tv2 = new TokenVault({ baseUrl: 'http://tv', fetch: denied.fetchImpl, apiKey: 'tvak_0123456789ab_abcdefghijklmnopqrstuvwxyz012345' });
    await expect(injectSecrets(tv2, [parseMapping('DB=orders-db#url')], { dir: join(dir, 'none') })).rejects.toMatchObject({ code: 'POLICY_DENIED' });
    await expect(stat(join(dir, 'none'))).rejects.toThrow();
    await rm(dir, { recursive: true, force: true });
  });
});
