import { expect, test, type Page } from '@playwright/test';
import type { SignedDefinition } from '@token-vault/shared';
import { verifySignedDocsPage } from '@token-vault/shared/signing';
import { DEMO_PASSWORD, trackPageErrors } from './helpers';

/**
 * Docs pages in the CMS: the documentation site's content is written in the page editor
 * (fields, Markdown body with a preview, live validation) and published through the same
 * signed workflow as definitions, then served at /catalog/v1/docs for the site build.
 */
const CMS = 'http://localhost:5174';
const CMS_API = 'http://localhost:4200';

test.describe.serial('CMS docs pages', () => {
  let page: Page;
  let errors: string[] = [];

  test.beforeAll(async ({ browser }) => {
    page = await browser.newPage();
    errors = trackPageErrors(page);
  });
  test.afterAll(async () => {
    expect(errors, 'no uncaught page errors').toEqual([]);
    await page?.close();
  });

  test('an administrator writes a page with the editor and publishes it', async () => {
    await page.goto(CMS + '/');
    await page.getByLabel('Email').fill('admin@cms.test');
    await page.getByLabel('Password').fill(DEMO_PASSWORD);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await page.getByRole('link', { name: 'Docs pages' }).click();
    await page.getByRole('button', { name: 'New docs page' }).click();
    await page.locator('#appKey').fill('e2e-rotation-guide');
    await page.locator('#appName').fill('Rotation guide');
    await page.getByRole('button', { name: 'Create draft' }).click();

    // The page editor is the default view.
    await page.locator('#docTitle').fill('Rotating secrets on a schedule');
    await page.locator('#docDescription').fill('When and how to rotate.');
    await page.locator('#docSection').selectOption('user-guide');

    // A top-level heading is reported live: the title is the page heading.
    await page.locator('#docBody').fill('# Rotation\n\nText');
    await expect(page.getByTestId('live-validation')).toContainText('1 problem');
    await expect(page.getByTestId('live-validation-issues')).toContainText('top-level heading');
    await page.locator('#docBody').fill('## When to rotate\n\nRotate **every 90 days**, and at once after a leak.\n\n| Type | Interval |\n| --- | --- |\n| API key | 90 days |\n');
    await expect(page.getByTestId('live-validation')).toContainText('Unsaved changes are valid.');
    await expect(page.getByTestId('docs-outline')).toContainText('When to rotate');

    await page.getByRole('tab', { name: 'Preview' }).click();
    const preview = page.getByTestId('docs-preview');
    await expect(preview.getByRole('heading', { name: 'Rotating secrets on a schedule' })).toBeVisible();
    await expect(preview.getByRole('heading', { name: 'When to rotate' })).toBeVisible();
    await expect(preview.locator('strong')).toHaveText('every 90 days');
    await expect(preview.getByRole('cell', { name: '90 days' })).toBeVisible();

    await page.getByRole('button', { name: 'Save draft' }).click();
    await expect(page.getByText('The saved definition is valid.')).toBeVisible();
    await page.getByRole('button', { name: 'Publish now' }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Publish now' }).click();
    await expect(page.getByText('Published and signed')).toBeVisible();
  });

  test('the page is listed by section and served signed in the docs catalog', async ({ request }) => {
    await page.goto(CMS + '/docs');
    await page.getByLabel('Section').selectOption('User guide');
    await expect(page.getByRole('row', { name: /Rotating secrets on a schedule/ })).toBeVisible();

    const { public_key_pem } = await (await request.get(`${CMS_API}/catalog/v1/public-key`)).json();
    const { pages } = (await (await request.get(`${CMS_API}/catalog/v1/docs`)).json()) as { pages: SignedDefinition[] };
    const env = pages.find((p) => (p.definition as { key: string }).key === 'e2e-rotation-guide')!;
    expect(verifySignedDocsPage(env, public_key_pem)).toMatchObject({ title: 'Rotating secrets on a schedule', section: 'user-guide' });
  });
});
