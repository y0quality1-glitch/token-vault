import { expect, test, type APIRequestContext } from '@playwright/test';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, sign as signData, type KeyObject } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DEMO_PASSWORD, details, login, trackPageErrors } from './helpers';

/**
 * Secret Management phase 8 through the real stack:
 *  - a secret policy written in the console denies matching retrievals (conditions on the secret);
 *  - a workload identity registered in the console lets a pod sign in with its service account
 *    token: the injector (init container) writes a secret to a file, and the example service
 *    starts from those files and signs in the same way, with no Token Vault key anywhere.
 * The service account token is signed here as a cluster's API server signs one.
 */
const API = 'http://localhost:4000';
const ROOT = resolve(import.meta.dirname, '../..');
const ISSUER = 'https://e2e-cluster.k8s.example';
const SA = 'system:serviceaccount:orders:orders-api';
const DB_URL = 'postgres://orders:e2e-workload-db-password@db.orders.svc:5432/orders';
const PORT = 8098;

function saToken(key: KeyObject, sub = SA) {
  const now = Math.floor(Date.now() / 1000);
  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const input = `${enc({ alg: 'RS256', kid: 'e2e-1', typ: 'JWT' })}.${enc({ iss: ISSUER, aud: ['token-vault'], sub, iat: now, nbf: now, exp: now + 3600, 'kubernetes.io': { namespace: 'orders', serviceaccount: { name: sub.split(':').pop() } } })}`;
  return `${input}.${signData('sha256', Buffer.from(input), key).toString('base64url')}`;
}

/** Runs a TypeScript entry point with Node (as the bundled image would run it). */
function run(script: string, args: string[], env: Record<string, string>) {
  const proc = spawn(process.execPath, ['--import', 'tsx', resolve(ROOT, script), ...args], { cwd: ROOT, env: { PATH: process.env.PATH ?? '', SYSTEMROOT: process.env.SYSTEMROOT ?? '', ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  proc.stdout!.on('data', (d) => (out += String(d)));
  proc.stderr!.on('data', (d) => (out += String(d)));
  const done = new Promise<number | null>((r) => proc.once('exit', (code) => r(code)));
  return { proc, done, output: () => out };
}

test.describe.serial('secret policies and workload identity', () => {
  let owner: APIRequestContext;
  let app: APIRequestContext;
  let agentId = '';
  let agentName = '';
  let dir = '';
  const cluster = generateKeyPairSync('rsa', { modulusLength: 2048 });

  test.beforeAll(async ({ playwright }) => {
    owner = await playwright.request.newContext({ baseURL: API });
    expect((await owner.post('/api/v1/auth/login', { data: { email: 'owner@demo.test', password: DEMO_PASSWORD } })).ok()).toBe(true);
    expect((await owner.post('/api/v1/auth/selectOrganization', { data: { organizationId: 'org_demo0000000001' } })).ok()).toBe(true);
    agentName = `orders-api workload ${Date.now().toString(36)}`;
    const agent = await details(await owner.post('/api/v1/agent/save', { data: { name: agentName, environment: 'production', ownerTeam: 'Commerce', agentType: 'SERVICE' } }));
    agentId = agent.agent.id;
    app = await playwright.request.newContext({ baseURL: API, extraHTTPHeaders: { authorization: `Bearer ${agent.credential.apiKey}` } });
    for (const s of [
      { name: 'e2e-wl-orders-db', typeKey: 'db-connection-string', project: 'e2e-workload', environment: 'production', metadata: { host: 'db.orders.svc' }, payload: { connectionString: DB_URL } },
      { name: 'e2e-wl-frozen', typeKey: 'api-key', project: 'e2e-workload', environment: 'production', tags: ['frozen'], payload: { apiKey: 'e2e-frozen-api-key-0123456789' } },
    ]) {
      const r = await owner.post('/api/v1/secret/save', { data: s });
      expect(r.status(), await r.text()).toBe(201);
    }
    const g = await owner.post('/api/v1/secretAccess/save', { data: { agentId, selector: { project: 'e2e-workload' } } });
    expect(g.ok(), await g.text()).toBe(true);
    dir = mkdtempSync(join(tmpdir(), 'tv-e2e-wl-'));
  });
  test.afterAll(async () => {
    await Promise.all([owner?.dispose(), app?.dispose()]);
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  test('a secret policy written in the console denies retrievals of tagged secrets', async ({ page }) => {
    const errors = trackPageErrors(page);
    await login(page, 'security@demo.test');
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
    await page.goto('/access/policies');
    await page.getByRole('radio', { name: /^Secrets/ }).click();
    await page.getByRole('button', { name: 'New policy' }).click();
    const dialog = page.getByRole('dialog').filter({ hasText: 'New secret policy' });
    await dialog.getByRole('textbox').first().fill('Frozen secrets stay frozen');
    await expect(dialog.getByRole('checkbox', { name: 'Any request for a secret' })).toBeChecked();
    await dialog.getByRole('button', { name: 'Add rule' }).click();
    await dialog.getByLabel('Rule 1 field').fill('secret.tags');
    await dialog.getByLabel('Rule 1 operator').selectOption('equals');
    await dialog.getByLabel('Rule 1 value').fill('frozen');
    await dialog.getByRole('button', { name: 'Create policy' }).click();
    await expect(page.getByText('Policy created')).toBeVisible();
    await expect(page.getByText(/secrets · when secret\.tags equals "frozen"/)).toBeVisible();
    // It is a secret policy: not listed with the integration policies.
    await page.getByRole('radio', { name: /^Integration requests/ }).click();
    await expect(page.getByText('Frozen secrets stay frozen')).toHaveCount(0);

    const denied = await app.post('/agent/v1/secret/retrieve', { data: { name: 'e2e-wl-frozen' } });
    expect(denied.status()).toBe(403);
    expect(await denied.json()).toMatchObject({ code: 'POLICY_DENIED' });
    const allowed = await app.post('/agent/v1/secret/retrieve', { data: { name: 'e2e-wl-orders-db', fields: ['connectionString'] } });
    expect(allowed.status()).toBe(200);
    expect(errors).toEqual([]);
  });

  test('a workload identity registered in the console trusts the cluster and binds the service account', async ({ page }) => {
    const errors = trackPageErrors(page);
    await login(page, 'security@demo.test');
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
    await page.goto('/settings/workload-identity');
    await page.getByRole('button', { name: 'Add workload identity' }).click();
    const dialog = page.getByRole('dialog').filter({ hasText: 'Add workload identity' });
    await dialog.getByLabel('Name').fill('E2E cluster');
    await dialog.getByLabel('Issuer (iss)').fill(ISSUER);
    await dialog.getByRole('textbox', { name: 'JWKS' }).fill(JSON.stringify({ keys: [{ ...(cluster.publicKey.export({ format: 'jwk' }) as object), kid: 'e2e-1', use: 'sig', alg: 'RS256' }] }));
    await dialog.getByLabel('Binding 1 agent').selectOption({ label: agentName });
    await dialog.getByLabel('Binding 1 subject').fill(SA);
    await dialog.getByLabel('Binding 1 claims').fill('kubernetes.io.namespace=orders');
    await dialog.getByRole('button', { name: 'Add identity' }).click();
    await expect(page.getByText('Workload identity added')).toBeVisible();
    const row = page.getByRole('row').filter({ hasText: 'E2E cluster' });
    await expect(row).toContainText(agentName);
    await expect(row).toContainText(SA);

    // The console checks a token without signing in.
    await row.getByRole('button', { name: 'Check a token for E2E cluster' }).click();
    const check = page.getByRole('dialog').filter({ hasText: 'Check a token for E2E cluster' });
    await check.getByLabel('Workload token (JWT)').fill(saToken(cluster.privateKey));
    await check.getByRole('button', { name: 'Check token' }).click();
    await expect(check.getByText(`Valid: signs in as ${agentName}`)).toBeVisible();
    expect(errors).toEqual([]);
  });

  test('the injector (init container) signs in with the service account token and writes the secret to a file', async () => {
    const tokenFile = join(dir, 'token');
    writeFileSync(tokenFile, saToken(cluster.privateKey));
    const out = join(dir, 'app');
    const inject = run('sdk/src/cli/inject.ts', ['--dir', out, '--environment', 'production', 'DATABASE_URL=e2e-wl-orders-db#connectionString'], { TOKEN_VAULT_URL: API, TOKEN_VAULT_WORKLOAD_TOKEN_FILE: tokenFile });
    expect(await inject.done, inject.output()).toBe(0);
    expect(inject.output()).toContain('wrote DATABASE_URL');
    expect(inject.output()).toContain('workload identity');
    expect(inject.output()).not.toContain(DB_URL);
    expect(readFileSync(join(out, 'DATABASE_URL'), 'utf8')).toBe(DB_URL);

    const events = await details(await owner.post('/api/v1/auditEvent/getall', { data: { eventType: 'workload.login', pageSize: 5 } }));
    expect(JSON.stringify(events)).toContain(SA);

    // Another service account of the cluster is not bound: nothing is written.
    writeFileSync(tokenFile, saToken(cluster.privateKey, 'system:serviceaccount:orders:billing'));
    const other = join(dir, 'other');
    const refused = run('sdk/src/cli/inject.ts', ['--dir', other, 'DATABASE_URL=e2e-wl-orders-db#connectionString'], { TOKEN_VAULT_URL: API, TOKEN_VAULT_WORKLOAD_TOKEN_FILE: tokenFile });
    expect(await refused.done).toBe(1);
    expect(refused.output()).toContain('WORKLOAD_NOT_BOUND');
    expect(existsSync(other)).toBe(false);
    writeFileSync(tokenFile, saToken(cluster.privateKey));
  });

  test('the example service starts from the injected files and signs in as a workload: no key in its environment', async () => {
    const env = { PORT: String(PORT), TOKEN_VAULT_URL: API, TOKEN_VAULT_WORKLOAD_TOKEN_FILE: join(dir, 'token'), CONFIG_DIR: join(dir, 'app'), SLACK_INTEGRATION_ID: 'int_not_used_here', SLACK_CHANNEL: 'C0123456789' };
    const svc = run('examples/kubernetes/orders-api/src/server.ts', [], env);
    try {
      await expect.poll(() => svc.output(), { timeout: 30_000 }).toContain('listening');
      expect(svc.output()).toContain('workload identity');
      await expect
        .poll(async () => (await fetch(`http://localhost:${PORT}/readyz`).then((r) => r.status).catch(() => 0)), { timeout: 30_000 })
        .toBe(200);
      expect(Object.keys(env).some((k) => k === 'TOKEN_VAULT_API_KEY')).toBe(false);
      expect(svc.output()).not.toContain(DB_URL);
      // A brokered request with the workload session is authenticated as the agent (then refused: it has no Slack grant).
      const paid = await fetch(`http://localhost:${PORT}/orders/W1/paid`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
      const body = (await paid.json()) as { notified: boolean; reason: string };
      expect(body.notified).toBe(false);
      expect(body.reason).not.toBe('TOKEN_VAULT_SIGN_IN_REJECTED');
      const log = await details(await owner.post('/api/v1/accessRequest/getall', { data: { agentId, pageSize: 5 } }));
      expect(JSON.stringify(log)).toContain(agentId);
    } finally {
      svc.proc.kill('SIGTERM');
      await svc.done;
    }
  });
});
