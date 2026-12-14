import { decisionPublicKey, newDecisionSeed } from '../scripts/lib/webhook-decision-key.mjs';
import { defineConfig, devices } from '@playwright/test';
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

/**
 * Starts the full stack (control plane, customer webhook, console, provider CMS) with secrets passed
 * as runtime environment variables only, then drives the admin console in Chromium.
 *
 * Secrets are generated per run unless provided. They are written back to process.env so
 * that every Playwright process (main + workers) sees the same values.
 */
process.env.WEBHOOK_SIGNING_SECRET ??= randomBytes(32).toString('base64url');
process.env.VAULT_ENCRYPTION_KEY ??= randomBytes(32).toString('base64');
process.env.AUDIT_SIGNING_KEY ??= randomBytes(32).toString('base64url');
// Hardening H2: the control plane signs a decision for every webhook request; the webhook pins the public key.
process.env.WEBHOOK_DECISION_KEY ??= newDecisionSeed();
// The CMS signs published definitions with an Ed25519 key generated for this run.
process.env.CMS_SIGNING_PRIVATE_KEY ??= generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
// The control plane and the webhook pin the matching public key and pull the signed catalog.
const cmsCatalog = {
  CMS_CATALOG_URL: 'http://localhost:4200/catalog/v1',
  CMS_PUBLIC_KEY: createPublicKey(createPrivateKey(process.env.CMS_SIGNING_PRIVATE_KEY)).export({ type: 'spki', format: 'pem' }).toString(),
  CMS_POLL_INTERVAL_MS: '1000',
};
// Dedicated database, wiped and reseeded when the control plane starts (SEED_MODE=reset).
// Same host port as docker-compose.yml (POSTGRES_PORT in the root .env, default 5432).
const rootEnv = resolve(import.meta.dirname, '../.env');
const pgPort = process.env.POSTGRES_PORT ?? (existsSync(rootEnv) ? readFileSync(rootEnv, 'utf8').match(/^POSTGRES_PORT=(\d+)\s*$/m)?.[1] : undefined) ?? '5432';
// Specs that connect to PostgreSQL themselves (34: dynamic secrets) read the port from here.
process.env.E2E_PG_PORT = pgPort;
const databaseUrl = process.env.E2E_DATABASE_URL ?? `postgres://token_vault:token_vault@127.0.0.1:${pgPort}/token_vault_e2e`;
// The server queries as the app role, so row-level security applies to the whole suite; the URL
// above (the owner) runs migrations and the reset (hardening H4a; the role is in scripts/pg-init.sql).
const appDatabaseUrl = process.env.E2E_DATABASE_APP_URL ?? `postgres://token_vault_app:token_vault_app@127.0.0.1:${pgPort}/token_vault_e2e`;
// Customer-zone database for the webhook (separate role), also wiped on start.
const webhookDatabaseUrl = process.env.E2E_WEBHOOK_DATABASE_URL ?? `postgres://token_vault_customer:token_vault_customer@127.0.0.1:${pgPort}/token_vault_customer_e2e`;

// Provider CMS database (its own role), wiped and reseeded on start.
const cmsDatabaseUrl = process.env.E2E_CMS_DATABASE_URL ?? `postgres://token_vault_cms:token_vault_cms@127.0.0.1:${pgPort}/token_vault_cms_e2e`;

const root = resolve(import.meta.dirname, '..');
export const LOG_DIR = resolve(import.meta.dirname, '.logs');
mkdirSync(LOG_DIR, { recursive: true });

const isCI = !!process.env.CI;

export default defineConfig({
  testDir: './tests',
  // The tests share one stateful backend (in-memory store), so run them in order.
  fullyParallel: false,
  workers: 1,
  forbidOnly: isCI,
  retries: 0,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: isCI ? [['list'], ['html', { open: 'never' }], ['github']] : [['list'], ['html', { open: 'never' }]],
  globalTeardown: './global-teardown.ts',
  use: {
    baseURL: 'http://localhost:5173',
    viewport: { width: 1440, height: 1000 },
    actionTimeout: 10_000,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 1000 } } }],
  webServer: [
    {
      name: 'webhook',
      command: `npm run start -w webhook 2>&1 | tee "${LOG_DIR}/webhook.log"`,
      cwd: root,
      port: 4100,
      reuseExistingServer: false,
      timeout: 60_000,
      env: {
        PORT: '4100',
        WEBHOOK_SIGNING_SECRET: process.env.WEBHOOK_SIGNING_SECRET,
        VAULT_ENCRYPTION_KEY: process.env.VAULT_ENCRYPTION_KEY,
        WEBHOOK_INSTANCE_ID: 'whi_local_customer_vault',
        WEBHOOK_DATABASE_URL: webhookDatabaseUrl,
        CONTROL_PLANE_DECISION_KEYS: decisionPublicKey(process.env.WEBHOOK_DECISION_KEY),
        SEED_MODE: 'reset',
        // Points the one-time legacy JSON import at a path that never exists.
        WEBHOOK_DATA_FILE: resolve(LOG_DIR, 'no-legacy-store.json'),
        UPSTREAM_MODE: 'mock',
        // Destructive operations run only after human approval; spec 22 covers that path.
        WEBHOOK_ALLOW_DESTRUCTIVE: 'true',
        // Integrations in short-lived credential mode get a token from the webhook; spec 29 covers that path.
        WEBHOOK_ALLOW_CREDENTIAL_ISSUE: 'true',
        // Dynamic secrets and provider rotation reach the e2e PostgreSQL server; spec 34 covers that path.
        PROVIDER_ALLOWED_HOSTS: `127.0.0.1:${pgPort}`,
        // Simulated OAuth access tokens expire quickly, so every call exercises the refresh path.
        MOCK_OAUTH_TOKEN_TTL_S: '2',
        ...cmsCatalog,
      },
    },
    {
      name: 'control-plane',
      command: `npm run start -w server 2>&1 | tee "${LOG_DIR}/server.log"`,
      cwd: root,
      url: 'http://localhost:4000/healthz',
      reuseExistingServer: false,
      timeout: 60_000,
      // The control plane deliberately does NOT receive VAULT_ENCRYPTION_KEY.
      env: {
        PORT: '4000',
        WEBHOOK_SIGNING_SECRET: process.env.WEBHOOK_SIGNING_SECRET,
        AUDIT_SIGNING_KEY: process.env.AUDIT_SIGNING_KEY,
        WEBHOOK_DECISION_KEY: process.env.WEBHOOK_DECISION_KEY,
        // Shared rate limits (hardening H3) stay on, with room for a whole suite from one address.
        ADMIN_RATE_LIMIT_PER_MINUTE: '20000',
        AGENT_AUTH_FAILURES_PER_MINUTE: '1000',
        DEFAULT_WEBHOOK_URL: 'http://localhost:4100',
        DATABASE_URL: appDatabaseUrl,
        DATABASE_MIGRATION_URL: databaseUrl,
        SEED_MODE: 'reset',
        HEARTBEAT_INTERVAL_MS: '30000',
        // Secret lifecycle job and notification delivery run often, so 33-secret-lifecycle.spec.ts sees them act.
        SECRET_JOB_INTERVAL_MS: '2000',
        // Export of secret values is off by default; spec 34 exercises the approval workflow.
        SECRET_EXPORT_ENABLED: 'true',
        NOTIFICATION_INTERVAL_MS: '1000',
        // Audit anchors (H4b): often, into a file spec 05 reads; a reset at start publishes a marker that retires older lines.
        AUDIT_ANCHOR_INTERVAL_MS: '10000',
        // Alerts (H4c): the timer is off so alerts never land between other specs' steps; spec 40 uses "Check now".
        ALERT_INTERVAL_MS: '0',
        AUDIT_ANCHOR_FILE: resolve(LOG_DIR, 'audit-anchors.jsonl'),
        VAULT_ENCRYPTION_KEY: '',
        // Slack approvals talk to a stand-in Slack started by 28-slack-approvals.spec.ts.
        SLACK_API_URL: 'http://127.0.0.1:4900',
        // Single sign-on (H1c): spec 41 signs in through the stand-in provider on 127.0.0.1:4300 over http.
        SSO_ALLOW_PRIVATE: 'true',
        ...cmsCatalog,
      },
    },
    {
      // A stand-in OpenID Connect provider for single sign-on (spec 41).
      name: 'mock-oidc',
      command: `node scripts/mock-oidc-provider.mjs 2>&1 | tee "${LOG_DIR}/mock-oidc.log"`,
      cwd: root,
      url: 'http://127.0.0.1:4300/healthz',
      reuseExistingServer: false,
      timeout: 30_000,
      env: { PORT: '4300' },
    },
    {
      name: 'cms-api',
      command: `npm run start -w cms/api 2>&1 | tee "${LOG_DIR}/cms.log"`,
      cwd: root,
      url: 'http://localhost:4200/healthz',
      reuseExistingServer: false,
      timeout: 60_000,
      env: {
        PORT: '4200',
        CMS_DATABASE_URL: cmsDatabaseUrl,
        CMS_SIGNING_PRIVATE_KEY: process.env.CMS_SIGNING_PRIVATE_KEY,
        SEED_MODE: 'reset',
      },
    },
    {
      name: 'cms-client',
      command: 'npm run dev -w cms/client -- --port 5174 --strictPort',
      cwd: root,
      url: 'http://localhost:5174',
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      name: 'client',
      command: 'npm run dev -w client -- --port 5173 --strictPort',
      cwd: root,
      url: 'http://localhost:5173',
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
