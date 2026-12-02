import { expect, test } from '@playwright/test';
import pg from 'pg';
import { DEMO_PASSWORD, login, trackPageErrors } from './helpers';

/**
 * Hardening H1b in the console: a member adds a passkey (Chromium's virtual authenticator stands in
 * for the device's fingerprint reader), signs in with it after the password, and confirms a sensitive
 * action with it (step-up), all through the real browser WebAuthn API.
 */
const pgPort = Number(process.env.E2E_PG_PORT ?? process.env.POSTGRES_PORT ?? 5432);
const DB = { host: '127.0.0.1', port: pgPort, database: 'token_vault_e2e', user: 'token_vault', password: 'token_vault' };

test('a member adds a passkey, signs in with it, and confirms a sensitive action with it', async ({ page }) => {
  const errors = trackPageErrors(page);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });

  // Add a passkey.
  await login(page, 'auditor@demo.test');
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
  await page.goto('/settings/security');
  await page.getByRole('button', { name: 'Add a passkey' }).click();
  await page.getByLabel('Name for this passkey').fill('Test laptop');
  await page.getByRole('button', { name: 'Create passkey' }).click();
  const codes = page.getByRole('dialog').filter({ hasText: 'Save your recovery codes' });
  await expect(codes).toBeVisible();
  const recovery = (await codes.getByRole('listitem').allTextContents()).map((t) => t.trim());
  expect(recovery).toHaveLength(10);
  await codes.getByRole('button', { name: 'I saved them' }).click();
  await expect(page.getByRole('list', { name: 'Your passkeys' })).toContainText('Test laptop');

  // Sign in again: password, then the passkey.
  await page.context().clearCookies();
  await page.goto('/login');
  await page.getByLabel('Email').first().fill('auditor@demo.test');
  await page.getByLabel('Password').fill(DEMO_PASSWORD);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('button', { name: 'Use a passkey' }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();

  // A sensitive action long after sign-in (here: adding an authenticator app) asks again; the passkey answers.
  const c = new pg.Client(DB);
  await c.connect();
  await c.query(`UPDATE sessions SET mfa_verified_at = now() - interval '10 minutes'`);
  await c.end();
  await page.goto('/settings/security');
  await page.getByRole('button', { name: 'Set up an authenticator app' }).click();
  const stepUp = page.getByRole('dialog').filter({ hasText: 'Confirm it is you' });
  await expect(stepUp).toBeVisible();
  await stepUp.getByRole('button', { name: 'Use a passkey' }).click();
  await expect(page.getByRole('img', { name: 'QR code for your authenticator app' })).toBeVisible();
  await page.getByRole('button', { name: 'Cancel' }).click();

  // Leave the account as it was: turn two-step sign-in off with a recovery code.
  await page.getByRole('button', { name: 'Turn off' }).click();
  const off = page.getByRole('dialog').filter({ hasText: 'Turn off two-step sign-in?' });
  await off.getByLabel('Current code from your authenticator app').fill(recovery[0]!);
  await off.getByRole('button', { name: 'Turn off' }).click();
  await expect(page.getByRole('list', { name: 'Your passkeys' })).toHaveCount(0);
  expect(errors).toEqual([]);
});
