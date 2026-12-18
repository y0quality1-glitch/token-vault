import { describe, expect, it, vi } from 'vitest';
import { AccessDeniedError, AdminApprovalRequiredError, AuthenticationError, TokenVaultAdmin, TokenVaultError } from '../src/index';

const KEY = 'tvmk_0123456789ab_abcdefghijklmnopqrstuvwxyz012345';
const ok = (details: unknown, status = 200) => new Response(JSON.stringify({ status: '10000', msg: 'ok', details }), { status });
const fail = (status: number, code: string, error: string) => new Response(JSON.stringify({ status: '10001', msg: '', error, code, details: null }), { status });
const held = (id = 'aap_1') =>
  new Response(JSON.stringify({ status: '10000', msg: 'Approval Required', details: { approval_id: id, status: 'PENDING', decision_code: 'DUAL_CONTROL_REQUIRED', kind: 'reveal_production', summary: 'Reveal the value of stripe (production)', expires_at: '2030-01-01T00:00:00Z', reason: 'A person must approve this before a management key can do it' } }), { status: 202 });

function stub(...responses: Response[]) {
  const calls: { url: string; init: RequestInit }[] = [];
  const fetch = vi.fn(async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    const next = responses.shift();
    if (!next) throw new Error('no more responses');
    return next;
  });
  return { fetch: fetch as unknown as typeof globalThis.fetch, calls };
}

describe('TokenVaultAdmin', () => {
  it('needs a management key, and never shows it', () => {
    expect(() => new TokenVaultAdmin({ managementKey: 'tvak_0123456789ab_abcdefghijklmnopqrstuvwxyz' })).toThrow(AuthenticationError);
    const admin = new TokenVaultAdmin({ managementKey: KEY, baseUrl: 'http://tv.test/' });
    expect(admin.keyId).toBe('0123456789ab');
    expect(admin.baseUrl).toBe('http://tv.test');
    expect(JSON.stringify(admin)).not.toContain(KEY.slice(18));
  });

  it('calls the admin API with the key as a bearer token and returns details', async () => {
    const { fetch, calls } = stub(ok({ items: [{ id: 'agt_1' }], total: 1 }), ok({ id: 'agt_1' }));
    const admin = new TokenVaultAdmin({ managementKey: KEY, baseUrl: 'http://tv.test', fetch });
    expect(await admin.agents.list({ status: 'ACTIVE' })).toEqual({ items: [{ id: 'agt_1' }], total: 1 });
    expect(calls[0]!.url).toBe('http://tv.test/api/v1/agent/getall');
    expect((calls[0]!.init.headers as Record<string, string>).authorization).toBe(`Bearer ${KEY}`);
    expect(JSON.parse(String(calls[0]!.init.body))).toEqual({ status: 'ACTIVE' });
    await admin.agents.get('agt_1');
    expect(calls[1]!.url).toBe('http://tv.test/api/v1/agent/getbyid/agt_1');
    expect(calls[1]!.init.method).toBe('GET');
  });

  it('maps failures to typed errors without the key', async () => {
    const { fetch } = stub(fail(401, 'MANAGEMENT_KEY_REVOKED', 'This management key was revoked'), fail(403, 'MANAGEMENT_KEY_NOT_ALLOWED', 'Management keys cannot call this route'), fail(409, 'CONFLICT', 'exists'));
    const admin = new TokenVaultAdmin({ managementKey: KEY, fetch });
    await expect(admin.policies.list()).rejects.toMatchObject({ name: 'AuthenticationError', code: 'MANAGEMENT_KEY_REVOKED' });
    const denied = (await admin.request('POST', '/member/getall').catch((e: unknown) => e)) as AccessDeniedError;
    expect(denied).toBeInstanceOf(AccessDeniedError);
    expect(denied.code).toBe('MANAGEMENT_KEY_NOT_ALLOWED');
    const other = await admin.agents.save({ name: 'x' }).catch((e) => e);
    expect(other).toBeInstanceOf(TokenVaultError);
    expect(other.httpStatus).toBe(409);
    expect(String(other.message) + JSON.stringify(other)).not.toContain(KEY);
  });

  it('a held action throws AdminApprovalRequiredError; replay waits for the decision and sends it again once', async () => {
    const { fetch, calls } = stub(held(), ok({ id: 'aap_1', status: 'PENDING' }), ok({ id: 'aap_1', status: 'APPROVED' }), ok({ value: { password: 's3cret' } }));
    const admin = new TokenVaultAdmin({ managementKey: KEY, fetch, approvalPollMs: 1 });
    const err = (await admin.secrets.retrieve('sec_1', ['password']).catch((e) => e)) as AdminApprovalRequiredError;
    expect(err).toBeInstanceOf(AdminApprovalRequiredError);
    expect(err.approval).toMatchObject({ approvalId: 'aap_1', kind: 'reveal_production' });
    expect(await admin.replay(err)).toEqual({ value: { password: 's3cret' } });
    expect(calls[1]!.url).toBe('http://localhost:4000/api/v1/adminApproval/getbyid/aap_1');
    const last = calls[3]!;
    expect(last.url).toBe('http://localhost:4000/api/v1/secret/retrieve');
    expect((last.init.headers as Record<string, string>)['x-tv-approval-id']).toBe('aap_1');
    expect(JSON.parse(String(last.init.body))).toEqual({ id: 'sec_1', fields: ['password'] });
  });

  it('waitForApprovals runs the held action once approved, and reports a rejection', async () => {
    const pending = vi.fn();
    const a = stub(held('aap_2'), ok({ id: 'aap_2', status: 'APPROVED' }), ok({ id: 'pol_1', enabled: false }));
    const admin = new TokenVaultAdmin({ managementKey: KEY, fetch: a.fetch, waitForApprovals: true, approvalPollMs: 1, onApprovalPending: pending });
    expect(await admin.policies.save({ id: 'pol_1', enabled: false })).toEqual({ id: 'pol_1', enabled: false });
    expect(pending).toHaveBeenCalledWith(expect.objectContaining({ approvalId: 'aap_2' }));
    const b = stub(held('aap_3'), ok({ id: 'aap_3', status: 'REJECTED', note: 'not today' }));
    const rejecting = new TokenVaultAdmin({ managementKey: KEY, fetch: b.fetch, waitForApprovals: true, approvalPollMs: 1 });
    await expect(rejecting.policies.save({ id: 'pol_1', enabled: false })).rejects.toMatchObject({ code: 'APPROVAL_REJECTED', message: expect.stringContaining('not today') });
  });

  it('gives up waiting after the timeout', async () => {
    const { fetch } = stub(ok({ id: 'aap_4', status: 'PENDING' }), ok({ id: 'aap_4', status: 'PENDING' }), ok({ id: 'aap_4', status: 'PENDING' }));
    const admin = new TokenVaultAdmin({ managementKey: KEY, fetch });
    await expect(admin.waitForApproval('aap_4', { timeoutMs: 20, pollMs: 15 })).rejects.toMatchObject({ code: 'APPROVAL_TIMEOUT' });
  });
});
