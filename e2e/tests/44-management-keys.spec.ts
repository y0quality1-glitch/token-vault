import { expect, test, type APIRequestContext, type Page } from '@playwright/test';
import { details, login, trackPageErrors } from './helpers';

/**
 * Admin SDK through the real stack: an Owner creates a management key in the console (shown once);
 * the platform (plain requests) uses it on the admin API; disabling a deny policy waits for a person,
 * who approves it under Settings → Admin approvals; the platform replays it; revoking the key in the
 * console stops it.
 */
const API = 'http://localhost:4000';

test.describe.serial('management keys (Demo Organization)', () => {
  let page: Page;
  let platform: APIRequestContext;
  let errors: string[] = [];
  let key = '';
  let policy: Record<string, unknown> & { id: string; name: string };
  const name = `E2E platform ${Date.now().toString(36)}`;
  const asKey = (extra: Record<string, string> = {}) => ({ authorization: `Bearer ${key}`, ...extra });

  test.beforeAll(async ({ browser, playwright }) => {
    platform = await playwright.request.newContext({ baseURL: API });
    page = await browser.newPage();
    errors = trackPageErrors(page);
  });
  test.afterAll(async () => {
    // Leave the policy on, whatever happened.
    if (key && policy) await platform.post('/api/v1/policy/save', { headers: asKey(), data: { ...policy, enabled: true } }).catch(() => undefined);
    expect(errors, 'no uncaught page errors').toEqual([]);
    await Promise.all([page?.close(), platform?.dispose()]);
  });

  test('an Owner creates a key; it is shown once', async () => {
    await login(page, 'owner@demo.test');
    await expect(page).toHaveURL(/localhost:5173\/(select-org)?$/);
    if (/select-org/.test(page.url())) await page.getByRole('button', { name: /Demo Organization/ }).click();
    await expect(page).toHaveURL(/localhost:5173\/$/);
    await page.goto('/settings/management-keys');
    await page.getByRole('button', { name: 'Create key' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.locator('#mkName').fill(name);
    await dialog.locator('#mkRole').selectOption('SECURITY_ADMIN');
    await dialog.getByRole('button', { name: 'Create key' }).click();
    await expect(page.getByText('This secret will not be shown again')).toBeVisible();
    const code = page.getByRole('dialog').locator('code').filter({ hasText: /^tvmk_[0-9a-f]{12}_[A-Za-z0-9_-]{20,}$/ });
    key = (await code.textContent())!.trim();
    expect(key).toMatch(/^tvmk_[0-9a-f]{12}_[A-Za-z0-9_-]+$/);
    await page.getByLabel('I have copied and securely stored this credential').check();
    await page.getByRole('button', { name: 'Done' }).click();
    const row = page.getByTestId(`management-key-${name}`);
    await expect(row).toContainText(`tvmk_${key.slice(5, 17)}_`);
    await expect(page.locator('body')).not.toContainText(key);
  });

  test('the platform uses the key; people’s routes stay closed to it', async () => {
    const list = await details(await platform.post('/api/v1/policy/getall', { headers: asKey(), data: {} }));
    policy = list.items.find((p: { effect: string; enabled: boolean }) => p.effect === 'DENY' && p.enabled);
    expect(policy).toBeTruthy();
    const members = await platform.post('/api/v1/member/getall', { headers: asKey(), data: {} });
    expect(members.status()).toBe(403);
    expect((await members.json()).code).toBe('MANAGEMENT_KEY_NOT_ALLOWED');
  });

  test('disabling a deny policy waits for a person, then runs once when replayed', async () => {
    const body = { ...policy, enabled: false };
    const held = await platform.post('/api/v1/policy/save', { headers: asKey(), data: body });
    expect(held.status()).toBe(202);
    const approvalId = (await held.json()).details.approval_id as string;

    await page.goto('/settings/admin-approvals');
    const request = page.getByRole('row').filter({ hasText: `Disable deny policy "${policy.name}"` }).filter({ hasText: `${name} (management key)` });
    await expect(request).toBeVisible();
    await request.getByRole('button', { name: 'Approve' }).click();
    await expect(request).toContainText('Approved');

    const ran = await platform.post('/api/v1/policy/save', { headers: asKey({ 'x-tv-approval-id': approvalId }), data: body });
    expect(ran.status(), await ran.text()).toBe(200);
    expect((await ran.json()).details.enabled).toBe(false);
    // Turning it back on is not a weakening: it runs at once.
    const back = await platform.post('/api/v1/policy/save', { headers: asKey(), data: { ...policy, enabled: true } });
    expect(back.status()).toBe(200);

    const events = await details(await platform.post('/api/v1/auditEvent/getall', { headers: asKey(), data: { actorType: 'MANAGEMENT_KEY' } }));
    expect(events.items.some((e: { actorName: string; eventType: string }) => e.actorName === `${name} (management key)` && e.eventType === 'policy.disabled')).toBe(true);
  });

  test('revoking the key in the console stops it at once', async () => {
    await page.goto('/settings/management-keys');
    const row = page.getByRole('row').filter({ has: page.getByTestId(`management-key-${name}`) });
    await row.getByRole('button', { name: 'Revoke' }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Revoke key' }).click();
    await expect(row).toContainText('Revoked');
    const after = await platform.post('/api/v1/policy/getall', { headers: asKey(), data: {} });
    expect(after.status()).toBe(401);
    expect((await after.json()).code).toBe('MANAGEMENT_KEY_REVOKED');
    key = '';
  });
});
