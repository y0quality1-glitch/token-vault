import { expect, test } from '@playwright/test';
import { DEMO_PASSWORD, details, login, trackPageErrors } from './helpers';

/**
 * Hardening H3 in the console: with dual control on for production values, the owner's reveal waits
 * until the security admin approves it under Settings → Admin approvals; it then completes by itself
 * and shows the value. The owner can't approve their own request.
 */
const API = 'http://localhost:4000';
const VALUE = 'dual-control-production-value-0123456789';

test('revealing a production value waits for a second person, then completes', async ({ page, browser, playwright }) => {
  const errors = trackPageErrors(page);
  const owner = await playwright.request.newContext({ baseURL: API });
  await owner.post('/api/v1/auth/login', { data: { email: 'owner@demo.test', password: DEMO_PASSWORD } });
  await owner.post('/api/v1/auth/selectOrganization', { data: { organizationId: 'org_demo0000000001' } });
  const created = await owner.post('/api/v1/secret/save', { data: { name: `e2e-dual-control-${Date.now().toString(36)}`, typeKey: 'api-key', project: 'e2e-dual', environment: 'production', metadata: { provider: 'example' }, payload: { apiKey: VALUE } } });
  expect(created.status(), await created.text()).toBe(201);
  const secret = await details(created);

  // The owner turns dual control on for production values.
  await login(page, 'owner@demo.test');
  await page.getByRole('button', { name: /Demo Organization/ }).click();
  await page.goto('/settings/security');
  await page.getByRole('checkbox', { name: 'Revealing the value of a production secret' }).check();
  await page.getByRole('button', { name: 'Save rules' }).click();
  await expect(page.getByText('Sign-in rules saved')).toBeVisible();

  // The reveal is held.
  await page.goto(`/secrets/${secret.id}`);
  await page.getByTestId('secret-reveal').click();
  await page.getByTestId('secret-reveal-reason').fill('incident 4711');
  await page.getByTestId('secret-reveal-confirm').click();
  const waiting = page.getByRole('dialog').filter({ hasText: 'A second person must approve this' });
  await expect(waiting).toBeVisible();
  await expect(waiting).toContainText(`Reveal the value of ${secret.name} (production)`);

  // The security admin approves it.
  const sec = await browser.newPage();
  await login(sec, 'security@demo.test');
  await expect(sec.getByRole('heading', { name: 'Overview' })).toBeVisible();
  await sec.goto('/settings/admin-approvals');
  const row = sec.getByRole('row').filter({ hasText: secret.name });
  await expect(row).toContainText('Avery Chen');
  await row.getByRole('button', { name: 'Approve' }).click();
  await expect(row).toContainText('Approved');

  // The owner's reveal completes by itself.
  await expect(page.getByTestId('secret-revealed-values')).toBeVisible({ timeout: 15_000 });
  await expect(page.getByTestId('secret-revealed-values')).toContainText(VALUE);
  await page.getByTestId('secret-reveal-hide').click();

  // Back to the default for the rest of the suite.
  await page.goto('/settings/security');
  await page.getByRole('checkbox', { name: 'Revealing the value of a production secret' }).uncheck();
  await page.getByRole('button', { name: 'Save rules' }).click();
  await expect(page.getByText('Sign-in rules saved').last()).toBeVisible();
  expect(errors).toEqual([]);
  await Promise.all([sec.close(), owner.dispose()]);
});
