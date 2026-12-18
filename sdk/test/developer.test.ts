import { describe, expect, it } from 'vitest';
import { mkdtemp, readFile, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AuthenticationError, DeveloperSessionStore, TokenVault, completeDeviceSignIn, defaultCredentialStore, dpapiStore, fileStore, keychainStore, secretServiceStore, type CredentialStore, type Runner, type StoredDeveloperSession } from '../src';

/** Hardening H6b: developer sign-in in the SDK, the credential stores, and the client's developer mode. */

const ok = (details: unknown) => ({ status: '10000', msg: 'ok', error: null, details });
const fail = (code: string, error = code) => ({ status: '10001', msg: '', error, code, details: null });
const json = (status: number, payload: unknown) => new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json' } });

const session = (over: Partial<StoredDeveloperSession> = {}): StoredDeveloperSession => ({
  baseUrl: 'http://tv.test',
  access_token: 'tvus_0123456789ab_' + 'a'.repeat(32),
  refresh_token: 'tvur_0123456789ab_' + 'r'.repeat(32),
  expires_at: new Date(Date.now() + 3_600_000).toISOString(),
  session_id: 'dses_1',
  session_expires_at: new Date(Date.now() + 12 * 3_600_000).toISOString(),
  agent: { id: 'agt_1', name: 'Demo assistant' },
  user: { id: 'usr_1', email: 'ada@demo.test', name: 'Ada' },
  organization: { id: 'org_1', name: 'Demo', slug: 'demo' },
  ...over,
});

function memoryStore(initial?: string): CredentialStore & { value: string | null } {
  const s = {
    kind: 'memory',
    value: initial ?? null,
    async load() {
      return s.value;
    },
    async save(_a: string, v: string) {
      s.value = v;
    },
    async clear() {
      s.value = null;
    },
  };
  return s;
}

describe('credential stores', () => {
  it('the file store keeps one session per address, readable only by the user', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'tv-store-'));
    const store = fileStore(dir);
    await store.save('http://a.test', 'secret-a');
    await store.save('http://b.test', 'secret-b');
    expect(await store.load('http://a.test')).toBe('secret-a');
    expect(await store.load('http://b.test')).toBe('secret-b');
    if (process.platform !== 'win32') {
      const files = (await import('node:fs')).readdirSync(dir);
      expect(((await stat(join(dir, files[0]!))).mode & 0o777).toString(8)).toBe('600');
    }
    await store.clear('http://a.test');
    expect(await store.load('http://a.test')).toBeNull();
  });

  it('secrets reach the OS tools on stdin, never on the command line', async () => {
    const calls: { cmd: string; args: string[]; input?: string }[] = [];
    const runner: Runner = async (cmd, args, input) => {
      calls.push({ cmd, args, input });
      if (cmd === 'powershell.exe') return args.at(-1)!.includes('Protect($b') && !args.at(-1)!.includes('Unprotect') ? 'U0VBTEVE\r\n' : 'the-secret\r\n';
      return '';
    };
    const dir = await mkdtemp(join(tmpdir(), 'tv-dpapi-'));
    const dpapi = dpapiStore(dir, runner);
    await dpapi.save('http://tv.test', 'the-secret');
    expect(await readFile(join(dir, (await import('node:fs')).readdirSync(dir)[0]!), 'utf8')).toBe('U0VBTEVE');
    expect(await dpapi.load('http://tv.test')).toBe('the-secret');
    await keychainStore(runner).save('http://tv.test', 'the-secret');
    await secretServiceStore(runner).save('http://tv.test', 'the-secret');
    for (const c of calls) expect(c.args.join(' ')).not.toContain('the-secret');
    expect(calls.find((c) => c.cmd === 'security')!.input).toContain(Buffer.from('the-secret').toString('hex'));
    expect(calls.find((c) => c.cmd === 'secret-tool')!.input).toBe('the-secret');
  });

  it('falls back to the file, once, when the OS store is unavailable', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'tv-fallback-'));
    const reasons: string[] = [];
    const store = defaultCredentialStore({ dir, platform: 'linux', runner: async () => Promise.reject(new Error('secret-tool: not found')), onFallback: (why) => reasons.push(why) });
    await store.save('http://tv.test', 'v1');
    expect(await store.load('http://tv.test')).toBe('v1');
    expect(store.kind).toBe('file');
    expect(reasons).toHaveLength(1);
    expect(reasons[0]).toContain('secret-service is not available');
  });
});

describe('device sign-in', () => {
  it('polls through pending and slow_down until the tokens arrive', async () => {
    const answers = [json(400, fail('authorization_pending')), json(400, fail('slow_down')), json(200, ok({ ...session(), token_type: 'Bearer', expires_in: 3600 }))];
    const slept: number[] = [];
    const s = await completeDeviceSignIn(
      { device_code: 'tvdc_x', user_code: 'WDJB-MJHT', verification_uri: 'http://c/device', verification_uri_complete: 'http://c/device?code=WDJB-MJHT', expires_in: 600, interval: 5 },
      { baseUrl: 'http://tv.test', fetch: (async () => answers.shift()!) as unknown as typeof fetch, sleep: async (ms) => void slept.push(ms) },
    );
    expect(s.refresh_token).toMatch(/^tvur_/);
    expect(slept).toEqual([5000, 5000, 10000]);
  });

  it('a denied sign-in is an AuthenticationError', async () => {
    const p = completeDeviceSignIn({ device_code: 'x', user_code: 'x', verification_uri: '', verification_uri_complete: '', expires_in: 600, interval: 1 }, { fetch: (async () => json(400, fail('access_denied', 'denied'))) as unknown as typeof fetch, sleep: async () => undefined });
    await expect(p).rejects.toBeInstanceOf(AuthenticationError);
  });
});

describe('TokenVault in developer mode', () => {
  const capsOk = json(200, ok({ agent: { id: 'agt_1' } }));

  it('uses the stored access token, and refreshes it when it is ending (keeping the refresh token)', async () => {
    const mem = memoryStore(JSON.stringify(session({ expires_at: new Date(Date.now() + 30_000).toISOString() })));
    const seen: { url: string; auth?: string }[] = [];
    const fetchMock = async (url: string, init: RequestInit) => {
      seen.push({ url, auth: (init.headers as Record<string, string>).authorization });
      if (url.endsWith('/auth/developer/refresh')) return json(200, ok({ ...session({ access_token: 'tvus_0123456789ab_' + 'n'.repeat(32) }), refresh_token: undefined, token_type: 'Bearer', expires_in: 3600 }));
      return capsOk.clone();
    };
    const tv = new TokenVault({ baseUrl: 'http://tv.test', developerSession: new DeveloperSessionStore('http://tv.test', mem), fetch: fetchMock as unknown as typeof fetch });
    expect(tv.isDeveloper).toBe(true);
    await tv.capabilities();
    expect(seen.map((s) => s.url)).toEqual(['http://tv.test/agent/v1/auth/developer/refresh', 'http://tv.test/agent/v1/capability/getdata']);
    expect(seen[1]!.auth).toContain('nnnn');
    const stored = JSON.parse(mem.value!) as StoredDeveloperSession;
    expect(stored.access_token).toContain('nnnn');
    expect(stored.refresh_token).toMatch(/^tvur_/);
  });

  it('a refused access token is refreshed once and the request retried', async () => {
    const mem = memoryStore(JSON.stringify(session()));
    let calls = 0;
    const fetchMock = async (url: string) => {
      calls++;
      if (url.endsWith('/auth/developer/refresh')) return json(200, ok({ ...session({ access_token: 'tvus_0123456789ab_' + 'z'.repeat(32) }), token_type: 'Bearer', expires_in: 3600 }));
      return calls === 1 ? json(401, fail('AGENT_UNAUTHENTICATED')) : capsOk.clone();
    };
    const tv = new TokenVault({ baseUrl: 'http://tv.test', developerSession: new DeveloperSessionStore('http://tv.test', mem), fetch: fetchMock as unknown as typeof fetch });
    await tv.capabilities();
    expect(calls).toBe(3);
  });

  it('an ended session is removed and reported; no session means "run token-vault login"', async () => {
    const mem = memoryStore(JSON.stringify(session({ expires_at: new Date(Date.now() - 1000).toISOString() })));
    const fetchMock = async () => json(401, fail('SESSION_ENDED', 'The developer session ended'));
    const tv = new TokenVault({ baseUrl: 'http://tv.test', developerSession: new DeveloperSessionStore('http://tv.test', mem), fetch: fetchMock as unknown as typeof fetch });
    await expect(tv.capabilities()).rejects.toMatchObject({ code: 'SESSION_ENDED' });
    expect(mem.value).toBeNull();
    const empty = new TokenVault({ baseUrl: 'http://tv.test', developerSession: new DeveloperSessionStore('http://tv.test', memoryStore()), fetch: fetchMock as unknown as typeof fetch });
    await expect(empty.capabilities()).rejects.toMatchObject({ code: 'NOT_SIGNED_IN' });
  });
});
