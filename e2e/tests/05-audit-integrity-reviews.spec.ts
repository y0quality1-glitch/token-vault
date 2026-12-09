import { expect, test, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { login } from './helpers';

/**
 * Access reviews and the tamper-evident audit chain, through the console. It deliberately tampers
 * with audit records (demo controls) to prove detection works: an edited record through the hash
 * chain, deleted newest records through the anchors (H4b).
 */
const ANCHOR_FILE = resolve(import.meta.dirname, '../.logs/audit-anchors.jsonl');
test.describe.serial('access reviews and audit integrity (Demo Organization)', () => {
  let page: Page;

  test.beforeAll(async ({ browser }) => {
    page = await browser.newPage();
    await login(page, 'owner@demo.test');
    await page.getByRole('button', { name: /Demo Organization/ }).click();
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
  });
  test.afterAll(async () => {
    await page.close();
  });

  test('a grant not reviewed in 30 days is flagged and can be kept', async () => {
    await expect(page.getByText(/grant due for access review/)).toBeVisible(); // Overview alert
    await expect(page.getByLabel('1 due')).toBeVisible(); // sidebar badge
    await page.goto('/access/reviews');
    const row = page.getByRole('row', { name: /Release Notes Read/ });
    await expect(row.getByText('Review due')).toBeVisible();
    await row.getByRole('button', { name: 'Keep' }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Keep access' }).click();
    await expect(page.getByText('1 grant certified')).toBeVisible();
    await expect(page.getByText('No grants are due for review')).toBeVisible();
    await page.getByRole('button', { name: /All active/ }).click();
    await expect(page.getByRole('row', { name: /Release Notes Read/ }).getByText(/Reviewed/)).toBeVisible();
  });

  test('the audit chain verifies after every earlier test wrote to it', async () => {
    await page.goto('/audit/security-events');
    await page.getByRole('button', { name: 'Verify integrity' }).click();
    await expect(page.getByText('Chain intact: no records were modified, removed or forged.')).toBeVisible();
    await expect(page.getByTestId('chain-audit_events')).toContainText(/Anchored up to #\d+/);
  });

  test('an anchor kept outside Token Vault checks out against the chain', async () => {
    // The newest anchor of this run for the demo organization's security events, as kept in the file.
    const kept = readFileSync(ANCHOR_FILE, 'utf8')
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as { type: string; org: string; table?: string; at: string })
      .filter((a) => a.type === 'token-vault.audit-anchor' && a.org === 'org_demo0000000001' && a.table === 'audit_events')
      .sort((a, b) => a.at.localeCompare(b.at))
      .at(-1);
    expect(kept).toBeTruthy();
    await page.getByRole('button', { name: 'Check an anchor' }).click();
    await page.getByTestId('anchor-json').fill(JSON.stringify(kept));
    await page.getByRole('dialog').getByRole('button', { name: 'Check', exact: true }).click();
    await expect(page.getByText('The chain holds everything this anchor vouches for.')).toBeVisible();
    await page.getByRole('dialog').getByRole('button', { name: 'Close', exact: true }).click();
  });

  test('an audit record edited directly in the database is detected', async () => {
    await page.getByRole('button', { name: 'Simulate tampering' }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Edit a record in the database' }).click();
    await expect(page.getByText('Audit record edited directly in the database')).toBeVisible();
    await page.getByRole('button', { name: 'Verify integrity' }).click();
    await expect(page.getByText(/Tampering detected/)).toBeVisible();
    await expect(page.getByText(/content no longer matches its hash: it was modified after being written/)).toBeVisible();
  });

  test('deleting the newest records is detected against the anchor', async () => {
    await page.getByRole('button', { name: 'Simulate tampering' }).click();
    await page.getByRole('dialog').getByText('Delete the three newest records').click();
    await page.getByRole('dialog').getByRole('button', { name: 'Delete the newest records' }).click();
    await expect(page.getByText('Newest audit records deleted in the database')).toBeVisible();
    await page.getByRole('button', { name: 'Verify integrity' }).click();
    await expect(page.getByText(/Tampering detected/)).toBeVisible();
    await expect(page.getByTestId('chain-audit_events')).toContainText('Newest records deleted');
    await expect(page.getByTestId('chain-audit_events')).toContainText(/the newest records were deleted/);
  });
});
