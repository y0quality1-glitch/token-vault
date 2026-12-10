import { expect, test, type APIRequestContext, type Page } from '@playwright/test';
import { DEMO_PASSWORD, details, login, trackPageErrors } from './helpers';

/**
 * Hardening H4c through the real stack: an admin tightens an alert rule in the console, an agent
 * reads secrets fast enough to set it off, the alert shows under Audit → Alerts and is resolved
 * there; a SIEM reader pulls the same events after a cursor. The alert job's timer is off in e2e
 * (ALERT_INTERVAL_MS=0) so alerts never land between other specs' steps: "Check now" runs it.
 */
const API = 'http://localhost:4000';

test.describe.serial('alerts and SIEM export (Demo Organization)', () => {
  let page: Page;
  let owner: APIRequestContext;
  let app: APIRequestContext;
  let errors: string[] = [];
  const agentName = `Alert Probe ${Date.now().toString(36)}`;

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
    await Promise.all([page?.close(), owner?.dispose(), app?.dispose()]);
  });

  test('an admin tightens "Many secrets read in a short time"', async () => {
    await page.goto('/settings/alerts');
    const rule = page.getByTestId('rule-read_burst');
    await expect(rule).toContainText('Many secrets read in a short time');
    await rule.getByLabel(/At least/).fill('2');
    await page.getByRole('button', { name: 'Save alert rules' }).click();
    await expect(page.getByText('Alert rules saved')).toBeVisible();
    await page.reload();
    await expect(page.getByTestId('rule-read_burst').getByLabel(/At least/)).toHaveValue('2');
  });

  test('an agent reading two secrets at once raises an alert, resolved in the console', async ({ playwright }) => {
    const agent = await details(await owner.post('/api/v1/agent/save', { data: { name: agentName, environment: 'development', ownerTeam: 'Alerts', agentType: 'SERVICE' } }));
    app = await playwright.request.newContext({ baseURL: API, extraHTTPHeaders: { authorization: `Bearer ${agent.credential.apiKey}` } });
    for (const name of ['alerts-e2e-one', 'alerts-e2e-two']) {
      const s = await owner.post('/api/v1/secret/save', { data: { name: `${name}-${Date.now().toString(36)}`, typeKey: 'api-key', project: 'alerts-e2e', environment: 'development', metadata: { provider: 'example' }, payload: { apiKey: `value-of-${name}-0123456789` } } });
      expect(s.status(), await s.text()).toBe(201);
      const id = (await details(s)).id;
      expect((await owner.post('/api/v1/secretAccess/save', { data: { agentId: agent.agent.id, secretId: id } })).status()).toBe(201);
      expect((await app.post('/agent/v1/secret/retrieve', { data: { secret_id: id, reason: 'e2e burst' } })).status()).toBe(200);
    }

    await page.goto('/audit/alerts');
    await page.getByRole('button', { name: 'Check now' }).click();
    const row = page.getByRole('row', { name: new RegExp(`${agentName} read 2 secrets in 5 minutes`) });
    await expect(row).toBeVisible();
    await page.reload(); // the sidebar count refreshes on navigation (and every 30 s)
    await expect(page.getByLabel(/\d+ open/)).toBeVisible();
    await row.click();
    const detail = page.getByTestId('alert-detail');
    await expect(detail).toContainText('alerts-e2e-one');
    await expect(detail).toContainText('alerts-e2e-two');
    await expect(detail).not.toContainText('value-of-'); // evidence names secrets, never values
    await detail.getByRole('button', { name: 'Acknowledge' }).click();
    await expect(page.getByText('Alert acknowledged')).toBeVisible();
    await page.getByLabel('Note (optional)').fill('E2E burst, expected');
    await detail.getByRole('button', { name: 'Resolve' }).click();
    await expect(page.getByText('Alert resolved')).toBeVisible();
    await expect(detail).toContainText('E2E burst, expected');
  });

  test('a SIEM reader, shown once, pulls the security events after a cursor', async ({ playwright }) => {
    await page.goto('/settings/alerts');
    await page.getByRole('button', { name: 'Add reader' }).click();
    await page.getByLabel('Name').fill('E2E SIEM');
    await page.getByRole('dialog').getByRole('button', { name: 'Add reader' }).click();
    const once = page.getByRole('dialog').filter({ hasText: 'Reader key for E2E SIEM' });
    await expect(once).toBeVisible();
    const key = (await once.locator('code').innerText()).trim();
    expect(key).toMatch(/^tvsr_[0-9a-f]{12}_/);
    await once.getByText('I have copied and securely stored this credential').click();
    await once.getByRole('button', { name: 'Done' }).click();
    await expect(page.getByRole('row', { name: /E2E SIEM/ })).toBeVisible();

    // Through the console's origin, as a SIEM outside the cluster would.
    const siem = await playwright.request.newContext({ baseURL: page.url().replace(/\/settings\/alerts$/, ''), extraHTTPHeaders: { authorization: `Bearer ${key}` } });
    try {
      let after = 0;
      const types: string[] = [];
      for (let i = 0; i < 50; i++) {
        const r = await siem.get(`/siem/v1/audit-events?after=${after}&limit=1000`);
        expect(r.status(), await r.text()).toBe(200);
        const page_ = (await r.json()) as { records: { seq: number; event_type: string }[]; next_cursor: string; has_more: boolean };
        if (page_.records.length) expect(page_.records[0]!.seq).toBe(after + 1); // no gaps
        types.push(...page_.records.map((x) => x.event_type));
        after = Number(page_.next_cursor);
        if (!page_.has_more) break;
      }
      expect(types).toEqual(expect.arrayContaining(['alert.raised', 'alert.acknowledged', 'alert.resolved', 'siem_reader.created']));
      expect((await siem.get('/siem/v1/audit-events', { headers: { authorization: 'Bearer tvsr_000000000000_wrongwrongwrongwrongwrong' } })).status()).toBe(401);
    } finally {
      await siem.dispose();
    }
    expect(errors).toEqual([]);
  });
});
