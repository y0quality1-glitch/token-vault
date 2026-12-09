import { afterEach, describe, expect, it, vi } from 'vitest';
import { randomBytes } from 'node:crypto';

/**
 * Fixes for the CodeQL findings of the first full scan on main (no database needed):
 * linear-time parsing where the input comes from a request, objects built from request keys
 * that cannot reach the prototype, and Slack replies that only go to Slack's own origin.
 */
describe('CodeQL findings (full scan on main)', () => {
  process.env.DATABASE_URL ??= 'postgres://unused:unused@127.0.0.1:1/unused';
  process.env.WEBHOOK_SIGNING_SECRET ??= randomBytes(32).toString('base64url');
  process.env.AUDIT_SIGNING_KEY ??= randomBytes(32).toString('base64url');

  /** Milliseconds `fn` takes. */
  const timed = (fn: () => unknown) => {
    const t = performance.now();
    fn();
    return performance.now() - t;
  };

  afterEach(() => vi.restoreAllMocks());

  it('PEM blocks are found in linear time, also when BEGIN lines repeat without an END', async () => {
    const { pemBlocks } = await import('@token-vault/shared');
    const { parsePinnedKeys } = await import('../../shared/src/providers/signing');
    const a = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----';
    const b = '-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----';
    expect(pemBlocks(`junk\n${a}\nmore\n${b}\n`, 'CERTIFICATE')).toEqual([a, b]);
    expect(pemBlocks(a, 'PUBLIC KEY')).toEqual([]);
    const hostile = '-----BEGIN PUBLIC KEY-----'.repeat(20_000);
    expect(timed(() => expect(pemBlocks(hostile, 'PUBLIC KEY')).toEqual([]))).toBeLessThan(500);
    expect(timed(() => expect(() => parsePinnedKeys(hostile)).toThrow('no PEM public key found'))).toBeLessThan(500);
  });

  it('a .env import parses as before, in linear time, and a __proto__ key stays a plain variable', async () => {
    const { parseDotEnv } = await import('../src/services/secretImportService/secretImportService.service');
    const text = [
      '# comment',
      '',
      'export API_URL = https://example.test # trailing comment',
      'TOKEN="a \\"quoted\\" value\\nsecond line"',
      "SINGLE='kept # as is'",
      'HASH=abc#not-a-comment',
      'EMPTY=',
      'not a pair',
      'export=1',
      '9BAD=x',
      'WINDOWS=crlf\r',
    ].join('\n');
    expect(parseDotEnv(text)).toEqual({
      variables: { API_URL: 'https://example.test', TOKEN: 'a "quoted" value\nsecond line', SINGLE: 'kept # as is', HASH: 'abc#not-a-comment', EMPTY: '', export: '1', WINDOWS: 'crlf' },
      issues: ['line 8: not KEY=VALUE', 'line 10: not KEY=VALUE'],
    });

    const spaces = ' '.repeat(380_000);
    expect(timed(() => parseDotEnv(`A=${spaces}x`))).toBeLessThan(500);
    expect(timed(() => parseDotEnv(`A=x${spaces}y`))).toBeLessThan(500);

    const { variables } = parseDotEnv('__proto__=polluted\nconstructor=also');
    expect(Object.getPrototypeOf(variables)).toBe(Object.prototype);
    expect(Object.keys(variables)).toEqual(['__proto__', 'constructor']);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it('request keys never become the prototype: pagination filters, sanitized values, secret payloads', async () => {
    const { Pagination } = await import('../src/core/Y0Params');
    const { sanitize } = await import('../src/lib/sanitize');
    const { BUILTIN_SECRET_TYPES, validateSecretTypeDefinition, validateSecretPayload } = await import('@token-vault/shared');

    const body = JSON.parse('{"__proto__": {"isAdmin": true}, "status": "ACTIVE", "pageSize": 5}');
    const p = Pagination.from(body);
    expect(p.filters).toEqual({ status: 'ACTIVE' }); // the object value is not a string filter
    expect(Object.getPrototypeOf(p.filters)).toBe(Object.prototype);
    expect(Pagination.from(JSON.parse('{"__proto__": "x"}')).filters).toEqual(JSON.parse('{"__proto__": "x"}'));

    const clean = sanitize(JSON.parse('{"__proto__": {"isAdmin": true}, "password": "hunter2", "note": "ok"}')) as Record<string, unknown>;
    expect(Object.getPrototypeOf(clean)).toBe(Object.prototype);
    expect((clean as { isAdmin?: boolean }).isAdmin).toBeUndefined();
    expect(clean).toMatchObject({ password: '[REDACTED]', note: 'ok' });

    const type = validateSecretTypeDefinition(BUILTIN_SECRET_TYPES.find((t) => t.key === 'api_key') ?? BUILTIN_SECRET_TYPES[0]!);
    const r = validateSecretPayload(type, JSON.parse('{"__proto__": {"x": 1}, "constructor": "y"}'));
    expect(Object.getPrototypeOf(r.issues)).toBe(Object.prototype);
    expect(Object.getPrototypeOf(r.value)).toBe(Object.prototype);
    expect(Object.keys(r.issues)).toEqual(expect.arrayContaining(['__proto__', 'constructor'])); // both reported as unknown fields
  });

  it('Slack interaction replies go only to https://hooks.slack.com (or the configured stand-in), path and query kept', async () => {
    const { respond } = await import('../src/services/slackService/slack.client');
    const { config } = await import('../src/config');
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(null, { status: 200 }));
    const called = async (url: string) => {
      fetchMock.mockClear();
      await respond(url, { text: 'x' });
      return fetchMock.mock.calls.map((c) => String(c[0]));
    };
    expect(await called('https://hooks.slack.com/actions/T1/123/abc?x=1')).toEqual(['https://hooks.slack.com/actions/T1/123/abc?x=1']);
    expect(await called(`${new URL(config.slackApiUrl).origin}/response/1`)).toEqual([`${new URL(config.slackApiUrl).origin}/response/1`]);
    // A path starting with // must not become a new host (new URL('//evil.test/x', origin) would).
    expect(await called('https://hooks.slack.com//evil.test/x?y=1')).toEqual(['https://hooks.slack.com/evil.test/x?y=1']);
    expect(await called('https://hooks.slack.com/%2F%2Fevil.test/x')).toEqual(['https://hooks.slack.com/%2F%2Fevil.test/x']);
    for (const refused of ['http://hooks.slack.com/actions/1', 'https://hooks.slack.com:8443/actions/1', 'https://hooks.slack.com.evil.test/a', 'https://evil.test/a', 'not a url', 'file:///etc/passwd']) {
      expect(await called(refused), refused).toEqual([]);
    }
  });
});
