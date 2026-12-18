import { afterEach, describe, expect, it, vi } from 'vitest';
import { hostAllowed, mapResponse, validateProviderDefinition, type ProviderDefinition } from '@token-vault/shared';
import { SAAS_DEFINITIONS } from '@token-vault/shared/saas-catalog';
import { executeOperation, testCredential, type AuthInjection } from '../src/providers/executor';

/**
 * The thirty SaaS applications the CMS seeds: every operation runs through the generic
 * executor, in mock mode (simulated answers) and in live mode against a stubbed network,
 * so the requests they would send to the real APIs are checked too.
 */

const defs = SAAS_DEFINITIONS.map((d) => validateProviderDefinition(d));

/** A call with the definition's example resource and a value for every declared input. */
function callFor(def: ProviderDefinition, operation: string) {
  const op = def.operations.find((o) => o.id === operation)!;
  const resource: Record<string, string> = { [def.resource.name]: def.resource.example! };
  for (const [name, f] of Object.entries(def.resourceFields)) resource[name] = f.example!;
  const input: Record<string, unknown> = {};
  for (const [name, f] of Object.entries(op.input)) input[name] = f.type === 'number' ? 7 : f.type === 'boolean' ? true : 'value';
  return { operation, resource, input, allowDestructive: true };
}

function injectionFor(def: ProviderDefinition): AuthInjection {
  const a = def.auth[0]!;
  if (a.kind === 'header') return { kind: 'header', header: a.header!, prefix: a.prefix, secret: 'test-secret' };
  if (a.kind === 'basic') return { kind: 'basic', secret: 'user:test-secret' };
  return { kind: 'bearer', secret: 'test-secret' };
}

const ops = defs.flatMap((def) => def.operations.map((op) => [`${op.id}`, def, op.id] as const));

describe('SaaS catalog', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('has thirty valid applications with unique keys, examples for every resource, and a simulated answer for every operation', () => {
    expect(defs).toHaveLength(30);
    expect(new Set(defs.map((d) => d.key)).size).toBe(30);
    for (const def of defs) {
      expect(def.catalog.availability, def.key).toBe('available');
      expect(new RegExp(def.resource.pattern).test(def.resource.example ?? ''), `${def.key} resource example`).toBe(true);
      for (const [name, f] of Object.entries(def.resourceFields)) expect(new RegExp(f.pattern).test(f.example ?? ''), `${def.key}.${name} example`).toBe(true);
      for (const op of def.operations) expect(op.mock, op.id).toBeDefined();
      expect(def.credentialTest.mock, `${def.key} credential test`).toBeDefined();
    }
  });

  it.each(ops)('%s answers in mock mode with only its allowed fields', async (_id, def, operation) => {
    const res = await executeOperation('mock', def, callFor(def, operation), injectionFor(def));
    expect(res.simulated).toBe(true);
    expect(res.upstreamStatus).toBeGreaterThanOrEqual(200);
    expect(res.upstreamStatus).toBeLessThan(300);
    const op = def.operations.find((o) => o.id === operation)!;
    const allowed = Object.keys(op.response.fields);
    const rows = Array.isArray(res.body) ? res.body : [res.body];
    for (const row of rows) for (const k of Object.keys(row as object)) expect(allowed).toContain(k);
  });

  it.each(ops)('%s sends the credential only to its own host, over https, with a fully rendered request', async (_id, def, operation) => {
    const op = def.operations.find((o) => o.id === operation)!;
    const seen: { url: URL; init: RequestInit }[] = [];
    vi.stubGlobal('fetch', async (url: URL, init: RequestInit) => {
      seen.push({ url: new URL(url), init });
      return new Response(JSON.stringify(op.mock?.body ?? {}), { status: op.mock?.status === 204 ? 200 : (op.mock?.status ?? 200) });
    });
    const res = await executeOperation('live', def, callFor(def, operation), injectionFor(def));
    expect(res.simulated).toBe(false);
    expect(seen).toHaveLength(1);
    const { url, init } = seen[0]!;
    expect(url.protocol).toBe('https:');
    expect(hostAllowed(url.hostname, def.api.allowedHosts)).toBe(true);
    expect(decodeURIComponent(url.pathname + url.search)).not.toMatch(/\{(resource|input)\./);
    expect(init.method).toBe(op.request.method);
    expect(init.redirect).toBe('manual');
    const headers = init.headers as Record<string, string>;
    const a = def.auth[0]!;
    const sent = a.kind === 'header' ? headers[a.header!.toLowerCase()] : headers.authorization;
    expect(sent, 'credential injected').toContain(a.kind === 'basic' ? 'Basic ' : 'test-secret');
    if (init.body !== undefined) expect(() => JSON.parse(init.body as string)).not.toThrow();
  });

  it.each(defs.map((d) => [d.key, d] as const))('%s checks a credential in mock mode', async (_key, def) => {
    const res = await testCredential('mock', def, def.auth[0]!, injectionFor(def));
    expect(res.upstreamStatus).toBeLessThan(300);
  });

  it('keeps only the named properties of a nested list, up to its limit', () => {
    const map = { fields: { total: 'total', rows: { path: 'data.items', items: { id: 'id', who: 'owner.name' }, limit: 2 } }, limit: 10 };
    const upstream = { total: 3, data: { items: [{ id: 1, owner: { name: 'Ada', email: 'ada@acme.example' }, token: 's1' }, { id: 2, owner: { name: 'Grace' } }, { id: 3 }] } };
    expect(mapResponse(upstream, map)).toEqual({ total: 3, rows: [{ id: 1, who: 'Ada' }, { id: 2, who: 'Grace' }] });
    // Not a list: nothing is returned for the field.
    expect(mapResponse({ total: 1, data: { items: { id: 1 } } }, map)).toEqual({ total: 1 });
  });

  it('refuses items together with pluck, and limit without items', () => {
    const base = SAAS_DEFINITIONS.find((d) => d.key === 'stripe')!;
    const withField = (spec: unknown) => ({ ...base, operations: [{ ...base.operations[0]!, response: { fields: { x: spec } } }] });
    expect(() => validateProviderDefinition(withField({ path: 'data', items: { id: 'id' }, pluck: 'id' }))).toThrow(/either items or pluck/);
    expect(() => validateProviderDefinition(withField({ path: 'data', limit: 5 }))).toThrow(/limit only applies with items/);
  });
});
