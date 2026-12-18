import { expect, test, type APIRequestContext, type Page } from '@playwright/test';
import { DEMO_PASSWORD, details, trackPageErrors } from './helpers';

/**
 * Hardening H6b through the real stack: a tool (plain requests standing in for token-vault login)
 * starts a device sign-in; the person opens the link while signed out, signs in, lands back on
 * /device, checks the tool and approves it as their agent; the tool then acts as the agent on their
 * behalf. The agent page lists the session, and ending it there stops the tool.
 */
const API = 'http://localhost:4000';
const AGENT = 'agt_github_assist01'; // owned by developer@demo.test

test.describe.serial('developer sign-in (Demo Organization)', () => {
  let page: Page;
  let developer: APIRequestContext;
  let tool: APIRequestContext;
  let errors: string[] = [];
  let access = '';
  const clientName = `token-vault CLI on e2e-${Date.now().toString(36)}`;

  const setDeveloperSignIn = async (on: boolean) => {
    const a = await details(await developer.get(`/api/v1/agent/getbyid/${AGENT}`));
    const r = await developer.post('/api/v1/agent/save', { data: { id: a.id, name: a.name, description: a.description, environment: a.environment, ownerTeam: a.ownerTeam, callbackUrl: a.callbackUrl, allowedCidrs: a.allowedCidrs, developerSignIn: on } });
    expect(r.ok(), await r.text()).toBe(true);
  };

  /** Polls like the CLI: every 5 s while pending (the server answers slow_down to faster polls). */
  const pollTokens = async (deviceCode: string) => {
    for (let i = 0; i < 6; i++) {
      await new Promise((r) => setTimeout(r, 5_000));
      const r = await tool.post('/agent/v1/auth/device/token', { data: { device_code: deviceCode } });
      if (r.ok()) return details(r);
      const code = (await r.json()).code;
      expect(['authorization_pending', 'slow_down']).toContain(code);
    }
    throw new Error('the sign-in was not approved in time');
  };

  test.beforeAll(async ({ browser, playwright }) => {
    developer = await playwright.request.newContext({ baseURL: API });
    expect((await developer.post('/api/v1/auth/login', { data: { email: 'developer@demo.test', password: DEMO_PASSWORD } })).ok()).toBe(true);
    expect((await developer.post('/api/v1/auth/selectOrganization', { data: { organizationId: 'org_demo0000000001' } })).ok()).toBe(true);
    tool = await playwright.request.newContext({ baseURL: API });
    page = await browser.newPage();
    errors = trackPageErrors(page);
  });
  test.afterAll(async () => {
    await setDeveloperSignIn(false).catch(() => undefined);
    expect(errors, 'no uncaught page errors').toEqual([]);
    await Promise.all([page?.close(), developer?.dispose(), tool?.dispose()]);
  });

  test('the person follows the link, signs in, checks the tool and approves it as their agent', async () => {
    test.setTimeout(90_000);
    await setDeveloperSignIn(true);
    const start = await details(await tool.post('/agent/v1/auth/device/start', { data: { client_name: clientName } }));
    expect(start.user_code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);

    // Signed out: the link survives signing in and choosing the organization.
    // The console sends the signed-out visitor to /login itself; sign in there (not via a fresh /login load).
    await page.goto(`/device?code=${start.user_code}`);
    await expect(page).toHaveURL(/\/login/);
    await page.getByLabel('Email').first().fill('developer@demo.test');
    await page.getByLabel('Password').fill(DEMO_PASSWORD);
    await page.getByRole('button', { name: 'Sign in' }).click();
    const heading = page.getByRole('heading', { name: 'Sign in a tool' });
    await expect(page).toHaveURL(/\/(device|select-org)/);
    if (/\/select-org/.test(page.url())) await page.getByRole('button', { name: /Demo Organization/ }).click();
    await expect(heading).toBeVisible();
    await expect(page).toHaveURL(new RegExp(`/device\\?code=${start.user_code}`));
    const request = page.getByTestId('device-request');
    await expect(request).toContainText(clientName);
    await expect(request).toContainText(start.user_code);
    await expect(request).toContainText('GitHub Assistant');
    await page.getByRole('button', { name: 'Approve sign-in' }).click();
    await expect(page.getByText(/now acts as GitHub Assistant on your behalf/)).toBeVisible();

    const tokens = await pollTokens(start.device_code);
    access = tokens.access_token;
    expect(access).toMatch(/^tvus_/);
    expect(tokens).toMatchObject({ agent: { name: 'GitHub Assistant' }, user: { email: 'developer@demo.test' } });
  });

  test('the tool acts as the agent for the person; ending the session on the agent page stops it', async () => {
    const r = await tool.post('/agent/v1/request/execute', { headers: { authorization: `Bearer ${access}` }, data: { integration_id: 'int_github_001', operation: 'github.repositories.read', resource: { repository: 'demo-org/demo-repo' } } });
    const body = await details(r);
    expect(body.decision, JSON.stringify(body)).toBe('ALLOW');
    expect(body.acting_for).toMatchObject({ email: 'developer@demo.test', issuer: 'token-vault-console' });

    await page.goto(`/agents/${AGENT}`);
    const row = page.getByTestId('developer-sessions').getByRole('row', { name: new RegExp(clientName) });
    await expect(row).toContainText('Riley Morgan');
    await row.getByRole('button', { name: 'End session' }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'End session' }).click();
    await expect(page.getByText('Session ended')).toBeVisible();
    await expect(row).toHaveCount(0);

    expect((await tool.post('/agent/v1/capability/getdata', { headers: { authorization: `Bearer ${access}` } })).status()).toBe(401);
  });
});
