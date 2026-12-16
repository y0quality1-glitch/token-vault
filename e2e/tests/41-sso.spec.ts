import { expect, test, type APIRequestContext, type Page } from '@playwright/test';
import { DEMO_PASSWORD, login, trackPageErrors } from './helpers';

/**
 * Hardening H1c through the real stack: the owner connects the organization to an OpenID Connect
 * provider (a stand-in on 127.0.0.1:4300, scripts/mock-oidc-provider.mjs), then a new person signs
 * in through it: added on first sign-in with the role of their group, in that organization only.
 * Single sign-on is removed again at the end, so later runs start from passwords.
 */
const API = 'http://localhost:4000';
const IDP = 'http://127.0.0.1:4300';

test.describe.serial('single sign-on (Demo Organization)', () => {
  let page: Page;
  let owner: APIRequestContext;
  let errors: string[] = [];
  const person = `sso.${Date.now().toString(36)}@demo.test`;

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
    await owner?.post('/api/v1/sso/remove');
    await Promise.all([page?.close(), owner?.dispose()]);
  });

  test('the owner connects the organization to its identity provider', async () => {
    await page.goto('/settings/sso');
    await expect(page.getByTestId('sso-redirect-uri')).toHaveValue('http://localhost:5173/api/v1/auth/sso/callback');
    await page.getByLabel('Issuer').fill(IDP);
    await page.getByRole('button', { name: 'Check', exact: true }).click();
    await expect(page.getByText('The provider answered')).toBeVisible();
    await page.getByLabel('Client ID').fill('token-vault-console');
    await page.getByLabel('Client secret').fill('mock-oidc-client-secret');
    await page.getByLabel('Email domains').fill('demo.test');
    await page.getByLabel('Extra scopes').fill('groups');
    await page.getByRole('button', { name: 'Map a group' }).click();
    await page.getByTestId('sso-mapping-0').getByLabel('Group').fill('tv-devs');
    await page.getByTestId('sso-mapping-0').getByLabel('Role').selectOption('DEVELOPER');
    await page.getByTestId('sso-jit').check();
    await page.getByRole('switch', { name: 'Single sign-on: on' }).click();
    await page.getByTestId('sso-save').click();
    await expect(page.getByText('Single sign-on saved')).toBeVisible();
    await page.reload();
    await expect(page.getByLabel('Issuer')).toHaveValue(IDP);
    await expect(page.getByText('Stored (encrypted). Leave empty to keep it.')).toBeVisible();
  });

  test('a new person signs in through the provider and lands in the organization with their group’s role', async ({ browser }) => {
    const ctx = await browser.newContext();
    const p = await ctx.newPage();
    const pageErrors = trackPageErrors(p);
    await p.goto('/login');
    await p.getByLabel('Email').first().fill(person);
    await p.getByRole('button', { name: 'Use single sign-on' }).click();
    await expect(p.getByRole('heading', { name: 'Mock identity provider' })).toBeVisible();
    await expect(p.getByLabel('Email')).toHaveValue(person); // login_hint
    await p.getByLabel('Name').fill('Sam Single');
    await p.getByLabel('Groups').fill('tv-devs, Everyone');
    await p.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(p.getByRole('heading', { name: 'Overview' })).toBeVisible();
    await p.goto('/settings/security');
    await expect(p.getByText('Signed in with single sign-on')).toBeVisible();
    const me = await (await p.request.get('/api/v1/auth/me')).json();
    expect(me.details).toMatchObject({ user: { email: person, fullName: 'Sam Single' }, role: 'DEVELOPER', currentOrganization: { id: 'org_demo0000000001' }, sso: { manageCredentials: true } });
    expect(pageErrors).toEqual([]);
    await ctx.close();
  });

  test('someone in no mapped group is turned away with the reason', async ({ browser }) => {
    const ctx = await browser.newContext();
    const p = await ctx.newPage();
    await p.goto('/login');
    await p.getByLabel('Email').first().fill(`nogroup.${Date.now().toString(36)}@demo.test`);
    await p.getByRole('button', { name: 'Use single sign-on' }).click();
    // Wait for the provider's page: the console's login page has a "Sign in" button too.
    await expect(p.getByRole('heading', { name: 'Mock identity provider' })).toBeVisible();
    await p.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(p).toHaveURL(/\/login\?sso_error=no_role/);
    await expect(p.getByText('None of your groups gives access to this organization.')).toBeVisible();
    await ctx.close();
  });

  test('the sign-ins are in the audit log', async () => {
    await page.goto('/audit/security-events');
    await expect(page.getByRole('cell', { name: 'auth.sso_failed' }).first()).toBeVisible();
    expect(errors).toEqual([]);
  });
});
