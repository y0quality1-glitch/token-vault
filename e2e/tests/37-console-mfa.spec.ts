import { expect, test, type Page } from '@playwright/test';
import { createHmac } from 'node:crypto';
import pg from 'pg';
import { DEMO_PASSWORD, login, trackPageErrors } from './helpers';

/**
 * Hardening H1a in the console: an owner sets up an authenticator app (QR code, first code, recovery
 * codes), then signs in with a code; a sensitive action asks for a fresh code (step-up) and goes
 * through once it is entered; an organization requiring MFA for administrators sends a security admin
 * without it to enrollment. The authenticator app is computed here (RFC 6238).
 */
const pgPort = Number(process.env.E2E_PG_PORT ?? process.env.POSTGRES_PORT ?? 5432);
const DB = { host: '127.0.0.1', port: pgPort, database: 'token_vault_e2e', user: 'token_vault', password: 'token_vault' };

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Decode(text: string): Buffer {
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of text.replace(/\s/g, '').toUpperCase()) {
    value = (value << 5) | ALPHABET.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}
/** What an authenticator app shows, `offset` 30-second steps from now. */
function totp(secret: string, offset = 0): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + offset));
  const mac = createHmac('sha1', base32Decode(secret)).update(msg).digest();
  const o = mac[mac.length - 1]! & 0x0f;
  return String((mac.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

async function sql(q: string) {
  const c = new pg.Client(DB);
  await c.connect();
  try {
    await c.query(q);
  } finally {
    await c.end();
  }
}

async function signIn(page: Page, email: string) {
  await login(page, email);
}

test.describe.serial('console two-step sign-in', () => {
  let secret = '';
  let recovery: string[] = [];

  test('an owner sets up an authenticator app and saves the recovery codes', async ({ page }) => {
    const errors = trackPageErrors(page);
    await signIn(page, 'owner@demo.test');
    await page.getByRole('button', { name: /Demo Organization/ }).click();
    await page.goto('/settings/security');
    await page.getByRole('button', { name: 'Set up an authenticator app' }).click();
    await expect(page.getByRole('img', { name: 'QR code for your authenticator app' })).toBeVisible();
    secret = ((await page.getByTestId('totp-key').textContent()) ?? '').replace(/\s/g, '');
    expect(secret).toMatch(/^[A-Z2-7]{32}$/);
    await page.getByLabel('2. Enter the 6-digit code the app shows').fill(totp(secret));
    await page.getByRole('button', { name: 'Turn on' }).click();
    const dialog = page.getByRole('dialog').filter({ hasText: 'Save your recovery codes' });
    await expect(dialog).toBeVisible();
    recovery = (await dialog.getByRole('listitem').allTextContents()).map((t) => t.trim());
    expect(recovery).toHaveLength(10);
    await dialog.getByRole('button', { name: 'I saved them' }).click();
    await expect(page.getByText('Recovery codes left:')).toBeVisible();
    expect(errors).toEqual([]);
  });

  test('signing in now asks for the code after the password', async ({ page }) => {
    await page.goto('/login');
    await page.getByLabel('Email').first().fill('owner@demo.test');
    await page.getByLabel('Password').fill(DEMO_PASSWORD);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.getByLabel('Verification code')).toBeVisible();
    await page.getByLabel('Verification code').fill('000000');
    await page.getByRole('button', { name: 'Verify' }).click();
    await expect(page.getByText(/not valid/)).toBeVisible();
    await page.getByLabel('Verification code').fill(totp(secret, 1)); // the enrollment code was used
    await page.getByRole('button', { name: 'Verify' }).click();
    await expect(page.getByRole('button', { name: /Demo Organization/ })).toBeVisible();
  });

  test('a sensitive action asks for a fresh code, then goes through', async ({ page }) => {
    await page.goto('/login');
    await page.getByLabel('Email').first().fill('owner@demo.test');
    await page.getByLabel('Password').fill(DEMO_PASSWORD);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await page.getByLabel('Verification code').fill(recovery[0]!);
    await page.getByRole('button', { name: 'Verify' }).click();
    await page.getByRole('button', { name: /Demo Organization/ }).click();
    // Pretend the code was entered long ago: changing the organization's sign-in rules needs a fresh one.
    await sql(`UPDATE sessions SET mfa_verified_at = now() - interval '10 minutes'`);
    await page.goto('/settings/security');
    await page.getByLabel('Sign out after inactivity (minutes)').fill('45');
    await page.getByRole('button', { name: 'Save rules' }).click();
    const stepUp = page.getByRole('dialog').filter({ hasText: 'Confirm it is you' });
    await expect(stepUp).toBeVisible();
    await stepUp.getByLabel(/Code from your authenticator app/).fill(recovery[1]!);
    await stepUp.getByRole('button', { name: 'Confirm' }).click();
    await expect(page.getByText('Sign-in rules saved')).toBeVisible();
  });

  test('requiring MFA for administrators sends a security admin without it to enrollment', async ({ browser }) => {
    const owner = await browser.newPage();
    await owner.goto('/login');
    await owner.getByLabel('Email').first().fill('owner@demo.test');
    await owner.getByLabel('Password').fill(DEMO_PASSWORD);
    await owner.getByRole('button', { name: 'Sign in' }).click();
    await owner.getByLabel('Verification code').fill(recovery[2]!);
    await owner.getByRole('button', { name: 'Verify' }).click();
    await owner.getByRole('button', { name: /Demo Organization/ }).click();
    await owner.goto('/settings/security');
    await owner.getByLabel('Two-step sign-in').selectOption('admins');
    await owner.getByRole('button', { name: 'Save rules' }).click();
    await expect(owner.getByText('Sign-in rules saved')).toBeVisible();

    const sec = await browser.newPage();
    await signIn(sec, 'security@demo.test');
    await sec.getByRole('button', { name: /Demo Organization/ }).click();
    await expect(sec).toHaveURL(/\/settings\/security$/);
    await expect(sec.getByText('Set up a second factor to continue')).toBeVisible();
    await sec.goto('/agents');
    await expect(sec).toHaveURL(/\/settings\/security$/);

    // Back to the defaults for the rest of the suite.
    await owner.getByLabel('Two-step sign-in').selectOption('off');
    await owner.getByRole('button', { name: 'Save rules' }).click();
    await expect(owner.getByText('Sign-in rules saved').last()).toBeVisible();
    await owner.getByRole('button', { name: 'Turn off' }).click();
    const off = owner.getByRole('dialog').filter({ hasText: 'Turn off two-step sign-in?' });
    await off.getByLabel('Current code from your authenticator app').fill(recovery[3]!);
    await off.getByRole('button', { name: 'Turn off' }).click();
    await expect(owner.getByText('Recovery codes left:')).toHaveCount(0);
    await Promise.all([owner.close(), sec.close()]);
  });
});
