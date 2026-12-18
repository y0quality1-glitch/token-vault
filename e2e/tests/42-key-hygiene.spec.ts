import { expect, test, type APIRequestContext, type Page } from '@playwright/test';
import pg from 'pg';
import { DEMO_PASSWORD, details, login, trackPageErrors } from './helpers';

/**
 * Hardening H6a through the real stack: an agent's key use is recorded and shown; an old key is
 * flagged in the console; an Owner turns on enforcement (after seeing which keys it covers), the
 * key is refused with the reason, and a rotated key works. The key's age is set in the database,
 * since nobody waits 90 days in a test.
 */
const API = 'http://localhost:4000';
const pgPort = Number(process.env.E2E_PG_PORT ?? process.env.POSTGRES_PORT ?? 5432);
const DB = { host: '127.0.0.1', port: pgPort, database: 'token_vault_e2e', user: 'token_vault', password: 'token_vault' };

async function sql(q: string, params: unknown[]) {
  const c = new pg.Client(DB);
  await c.connect();
  try {
    await c.query(q, params);
  } finally {
    await c.end();
  }
}

test.describe.serial('agent API key hygiene (Demo Organization)', () => {
  let page: Page;
  let owner: APIRequestContext;
  let errors: string[] = [];
  let agentId = '';
  let key = '';
  const agentName = `Key Hygiene Probe ${Date.now().toString(36)}`;
  const capabilities = (k: string) => owner.post('/agent/v1/capability/getdata', { headers: { authorization: `Bearer ${k}` } });
  /** Back to the defaults for the key rules, keeping the other rules as other specs left them. */
  const restoreKeyRules = async () => {
    const s = await details(await owner.post('/api/v1/alert/getSettings'));
    s.rules.key_age = { ...s.rules.key_age, enabled: true, threshold: 90, enforce: false };
    s.rules.key_unused = { ...s.rules.key_unused, enabled: true, threshold: 30, enforce: false };
    expect((await owner.post('/api/v1/alert/saveSettings', { data: s })).ok()).toBe(true);
  };

  test.beforeAll(async ({ browser, playwright }) => {
    owner = await playwright.request.newContext({ baseURL: API });
    expect((await owner.post('/api/v1/auth/login', { data: { email: 'owner@demo.test', password: DEMO_PASSWORD } })).ok()).toBe(true);
    expect((await owner.post('/api/v1/auth/selectOrganization', { data: { organizationId: 'org_demo0000000001' } })).ok()).toBe(true);
    page = await browser.newPage();
    errors = trackPageErrors(page);
    await login(page, 'owner@demo.test');
    await page.getByRole('button', { name: /Demo Organization/ }).click();
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
  });
  test.afterAll(async () => {
    await restoreKeyRules().catch(() => undefined);
    // An active agent with an old key would raise alerts in other specs' "Check now".
    if (agentId) await owner.post('/api/v1/agent/disable', { data: { id: agentId } }).catch(() => undefined);
    expect(errors, 'no uncaught page errors').toEqual([]);
    await Promise.all([page?.close(), owner?.dispose()]);
  });

  test('a key use is recorded, and an old key is flagged on the agent page', async () => {
    const created = await details(await owner.post('/api/v1/agent/save', { data: { name: agentName, environment: 'development', ownerTeam: 'Security', agentType: 'SERVICE' } }));
    agentId = created.agent.id;
    key = created.credential.apiKey;
    expect(created.agent.credentialLastUsedAt).toBeNull();
    expect((await capabilities(key)).status()).toBe(200);

    await sql(`UPDATE agents SET credential_issued_at = now() - interval '120 days' WHERE id = $1`, [agentId]);
    await page.goto(`/agents/${agentId}`);
    await expect(page.getByRole('term').filter({ hasText: 'Last used' })).toBeVisible();
    await expect(page.getByText(/from 127\.0\.0\.1/)).toBeVisible();
    await expect(page.getByTestId('key-hygiene')).toContainText('Old key · 120 days');
    await expect(page.getByTestId('key-hygiene-note')).toContainText('past the organization');
    // Warn only so far: the key still works.
    expect((await capabilities(key)).status()).toBe(200);
  });

  test('an Owner sees which keys enforcement covers, turns it on, and the old key is refused', async () => {
    await page.goto('/settings/alerts');
    const rule = page.getByTestId('rule-key_age');
    await expect(rule).toContainText('An old API key');
    await expect(page.getByTestId('key_age-preview')).toContainText(agentName);
    await rule.getByText('Refuse such keys').click();
    await expect(page.getByTestId('key_age-preview')).toContainText('would be refused');
    await page.getByRole('button', { name: 'Save alert rules' }).click();
    await expect(page.getByText('Alert rules saved')).toBeVisible();

    const refused = await capabilities(key);
    expect(refused.status()).toBe(401);
    expect(await refused.text()).toContain('older than 90 days');
    await page.goto(`/agents/${agentId}`);
    await expect(page.getByTestId('key-hygiene')).toContainText('Key refused');

    // Rotating issues a key that works.
    const rotated = await details(await owner.post('/api/v1/agent/rotateCredential', { data: { id: agentId, graceMinutes: 0 } }));
    expect((await capabilities(rotated.credential.apiKey)).status()).toBe(200);
    expect((await capabilities(key)).status()).toBe(401);
  });
});
