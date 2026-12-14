import { hkdfSync } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { loadWebhookTls, type WebhookTls } from './lib/webhook-tls';

const envFile = resolve(import.meta.dirname, '../.env');
if (existsSync(envFile)) process.loadEnvFile(envFile);

const signingSecret = process.env.WEBHOOK_SIGNING_SECRET ?? '';
if (signingSecret.length < 32) {
  console.error('[api] WEBHOOK_SIGNING_SECRET is missing or too short. Run "npm run setup" at the repo root.');
  process.exit(1);
}
// Signing-secret rotation: previous secrets are still accepted on webhook responses until removed.
const previousSigningSecrets = (process.env.WEBHOOK_PREVIOUS_SIGNING_SECRETS ?? '').split(',').map((v) => v.trim()).filter((v) => v && v !== signingSecret);
if (previousSigningSecrets.some((v) => v.length < 32)) {
  console.error('[api] every WEBHOOK_PREVIOUS_SIGNING_SECRETS entry must be at least 32 characters.');
  process.exit(1);
}

// mTLS to customer webhooks (optional): client certificate, webhook CA, and https-only.
let webhookTls: WebhookTls;
try {
  webhookTls = loadWebhookTls(process.env);
} catch (e) {
  console.error(`[api] ${(e as Error).message}.`);
  process.exit(1);
}

// HMAC key for audit-chain signatures. Kept outside the database, so someone who can write
// to the database cannot forge signatures for altered or inserted audit records.
const auditSigningKey = process.env.AUDIT_SIGNING_KEY ?? '';
if (auditSigningKey.length < 32) {
  console.error('[api] AUDIT_SIGNING_KEY is missing or too short. Run "npm run setup" at the repo root, or export a random value of 32+ characters.');
  process.exit(1);
}

// Signs admin session tokens (JWT, HS256). Required in production; elsewhere derived from
// AUDIT_SIGNING_KEY with its own label when unset, so a fresh checkout works.
const isProduction = (process.env.NODE_ENV ?? '').toLowerCase() === 'production';
const sessionSecretEnv = process.env.SESSION_JWT_SECRET ?? '';
if (sessionSecretEnv && sessionSecretEnv.length < 32) {
  console.error('[api] SESSION_JWT_SECRET must be at least 32 characters.');
  process.exit(1);
}
if (!sessionSecretEnv && isProduction) {
  console.error('[api] SESSION_JWT_SECRET is required in production (32+ random characters).');
  process.exit(1);
}
const sessionJwtSecret = sessionSecretEnv || Buffer.from(hkdfSync('sha256', auditSigningKey, 'token-vault', 'token-vault/session-jwt/v1', 32)).toString('base64url');

const databaseUrl = process.env.DATABASE_URL ?? '';
if (!/^postgres(ql)?:\/\//.test(databaseUrl)) {
  console.error('[api] DATABASE_URL is missing. Start Postgres (npm run db:up) and run "npm run setup", or export DATABASE_URL=postgres://…');
  process.exit(1);
}

// Optional read replica and TLS (certificate validation) for the control-plane database.
const databaseReadUrl = process.env.DATABASE_READ_URL ?? '';
if (databaseReadUrl && !/^postgres(ql)?:\/\//.test(databaseReadUrl)) {
  console.error('[api] DATABASE_READ_URL must be a postgres:// URL (a read replica), or unset.');
  process.exit(1);
}
// Hardening H4a: migrations (and the demo reset) as the tables' owner; the app as a role without
// ownership, so it cannot switch row-level security off, change tables or TRUNCATE.
const databaseMigrationUrl = process.env.DATABASE_MIGRATION_URL ?? '';
if (databaseMigrationUrl && !/^postgres(ql)?:\/\//.test(databaseMigrationUrl)) {
  console.error('[api] DATABASE_MIGRATION_URL must be a postgres:// URL (the role that owns the tables), or unset.');
  process.exit(1);
}
// Hardening H4b: where audit anchors are published outside the database.
if (process.env.AUDIT_ANCHOR_KEY && process.env.AUDIT_ANCHOR_KEY.length < 32) {
  console.error('[api] AUDIT_ANCHOR_KEY is too short: use 32+ random characters, or unset it to derive the key from AUDIT_SIGNING_KEY.');
  process.exit(1);
}
const auditAnchorS3LockMode = (process.env.AUDIT_ANCHOR_S3_LOCK_MODE || 'COMPLIANCE').toUpperCase();
if (!['COMPLIANCE', 'GOVERNANCE'].includes(auditAnchorS3LockMode)) {
  console.error('[api] AUDIT_ANCHOR_S3_LOCK_MODE must be COMPLIANCE (default: nobody can delete an anchor before its retention ends) or GOVERNANCE.');
  process.exit(1);
}
const auditAnchorS3RetentionDays = Number(process.env.AUDIT_ANCHOR_S3_RETENTION_DAYS || 400);
if (!Number.isInteger(auditAnchorS3RetentionDays) || auditAnchorS3RetentionDays < 1 || auditAnchorS3RetentionDays > 36_500) {
  console.error('[api] AUDIT_ANCHOR_S3_RETENTION_DAYS must be a whole number of days, 1 to 36500 (default 400).');
  process.exit(1);
}
const databaseSsl = (process.env.DATABASE_SSL ?? 'off').toLowerCase();
if (!['off', 'require'].includes(databaseSsl)) {
  console.error('[api] DATABASE_SSL must be "off" (default) or "require" (TLS with certificate validation).');
  process.exit(1);
}

const seedMode = process.env.SEED_MODE ?? 'if-empty';
if (seedMode !== 'if-empty' && seedMode !== 'reset') {
  console.error('[api] SEED_MODE must be "if-empty" (default) or "reset".');
  process.exit(1);
}

// Provider definitions are pulled from the CMS catalog and verified against this pinned key.
function readCmsPublicKey(): string | undefined {
  const file = process.env.CMS_PUBLIC_KEY_FILE;
  if (file) return readFileSync(file, 'utf8');
  const inline = process.env.CMS_PUBLIC_KEY;
  return inline ? inline.replace(/\\n/g, '\n') : undefined;
}
const cmsCatalogUrl = process.env.CMS_CATALOG_URL || undefined;
const cmsPublicKey = readCmsPublicKey();
if (cmsCatalogUrl && !cmsPublicKey) {
  console.error('[api] CMS_CATALOG_URL is set but CMS_PUBLIC_KEY is missing: definitions cannot be verified. Run "npm run setup" or unset CMS_CATALOG_URL.');
  process.exit(1);
}

export const config = {
  port: Number(process.env.PORT ?? 4000),
  databaseUrl,
  databaseReadUrl: databaseReadUrl || null,
  /** Owner connection for migrations and the demo reset; unset: DATABASE_URL does both (one role). */
  databaseMigrationUrl: databaseMigrationUrl || null,
  /**
   * Production refuses to start when the app's database role bypasses row-level security
   * (superuser or BYPASSRLS), unless this is set (ALLOW_DATABASE_RLS_BYPASS=true).
   */
  allowRlsBypass: (process.env.ALLOW_DATABASE_RLS_BYPASS ?? '').toLowerCase() === 'true',
  databaseSsl: databaseSsl === 'require',
  auditSigningKey,
  dbPoolMax: Number(process.env.DB_POOL_MAX ?? 10),
  /** if-empty: seed demo data only into an empty database. reset: wipe and reseed on start (tests). */
  seedMode: seedMode as 'if-empty' | 'reset',
  /** Shared HMAC secret for control plane <-> webhook signing. Held in env, never in the database. */
  /** Signs every request to customer webhooks. */
  webhookSigningSecret: signingSecret,
  /** Accepted on webhook responses and health challenges: the current secret, then previous ones during a rotation. */
  webhookAcceptedSecrets: [signingSecret, ...previousSigningSecrets],
  webhookSigningSecretRef: 'env:WEBHOOK_SIGNING_SECRET',
  defaultWebhookUrl: process.env.DEFAULT_WEBHOOK_URL ?? 'http://localhost:4100',
  heartbeatIntervalMs: Number(process.env.HEARTBEAT_INTERVAL_MS ?? 30_000),
  /** How often every stored credential is re-tested with its provider (default 6 h; 0 = never). */
  credentialCheckIntervalMs: Number(process.env.CREDENTIAL_CHECK_INTERVAL_MS ?? 6 * 3600_000),
  sessionTtlMs: 8 * 60 * 60 * 1000,
  /** Console sessions end after this many minutes without activity (organizations can set their own, 5–480). */
  sessionIdleMinutes: Math.min(480, Math.max(5, Number(process.env.SESSION_IDLE_MINUTES ?? 30))),
  /** HS256 key for session tokens (JWT); see SESSION_JWT_SECRET. */
  sessionJwtSecret,
  isProduction,
  sessionCookie: 'tv_session',
  cookieSecure: process.env.NODE_ENV === 'production',
  executionTtlMs: 30_000,
  webhookTimeoutMs: 5_000,
  /** Certificate issuing through ACME waits for DNS-01 validation and the CA (the webhook gives up after ACME_ORDER_TIMEOUT). */
  webhookCertificateTimeoutMs: Number(process.env.WEBHOOK_CERTIFICATE_TIMEOUT_MS ?? 180_000),
  /**
   * Hosts the control plane may fetch a workload identity's JWKS from (`*.suffix` allowed). The
   * default covers GitHub Actions, GitLab, EKS, GKE, AKS, Google and Microsoft Entra; empty
   * (`WORKLOAD_JWKS_ALLOWED_HOSTS=`) allows only pasted keys.
   */
  workloadJwksAllowedHosts: (process.env.WORKLOAD_JWKS_ALLOWED_HOSTS ?? 'token.actions.githubusercontent.com,gitlab.com,*.amazonaws.com,container.googleapis.com,www.googleapis.com,*.oic.prod-aks.azure.com,login.microsoftonline.com')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean),
  /** Allow JWKS hosts that resolve to private or loopback addresses (development and tests only). */
  workloadJwksAllowPrivate: process.env.WORKLOAD_JWKS_ALLOW_PRIVATE === 'true',
  /**
   * Hardening H1c: allow single sign-on issuers over http:// and on private or loopback addresses
   * (development and tests only; an identity provider on the internal network needs it too).
   */
  ssoAllowPrivate: process.env.SSO_ALLOW_PRIVATE === 'true',
  /** Workload logins accepted per source address and minute. */
  workloadLoginRatePerMinute: Number(process.env.WORKLOAD_LOGIN_RATE_PER_MINUTE ?? 60),
  /** Hardening H3: admin API requests per source address and minute (0 = off). Counted in the database, across instances. */
  adminRateLimitPerMinute: Number(process.env.ADMIN_RATE_LIMIT_PER_MINUTE ?? 1200),
  /** Hardening H3: failed agent authentications per source address and minute before the address is refused (0 = off). */
  agentAuthFailuresPerMinute: Number(process.env.AGENT_AUTH_FAILURES_PER_MINUTE ?? 30),
  /**
   * Which proxies may set X-Forwarded-For (Express "trust proxy"): a number of hops, or addresses and
   * subnets, comma-separated. Rate limits and audit use the client address it yields. Default: loopback.
   */
  trustProxy: ((v: string) => (/^\d+$/.test(v) ? Number(v) : v))((process.env.TRUST_PROXY ?? 'loopback').trim()) as number | string,
  /** mTLS to customer webhooks: CA, client certificate, https-only. */
  webhookTls,
  /** Where the admin console is served; OAuth providers redirect back to <this>/oauth/callback. */
  consolePublicUrl: (process.env.CONSOLE_PUBLIC_URL ?? 'http://localhost:5173').replace(/\/$/, ''),
  /**
   * Passkeys (WebAuthn): the relying party id (the console's host name) and the origins the browser may
   * report. Default: from CONSOLE_PUBLIC_URL. Passkeys are bound to the id: changing it orphans them.
   */
  get webauthnRpId(): string {
    return process.env.WEBAUTHN_RP_ID || new URL(this.consolePublicUrl).hostname;
  },
  get webauthnOrigins(): string[] {
    return (process.env.WEBAUTHN_ORIGINS ?? new URL(this.consolePublicUrl).origin).split(',').map((o) => o.trim().replace(/\/$/, '')).filter(Boolean);
  },
  /** Signed provider catalog (optional; without it only the bundled definitions are used). */
  cmsCatalogUrl,
  cmsPublicKey,
  cmsPollIntervalMs: Number(process.env.CMS_POLL_INTERVAL_MS ?? 30_000),
  /** Slack Web API base (tests and air-gapped setups point it elsewhere). */
  slackApiUrl: (process.env.SLACK_API_URL ?? 'https://slack.com/api').replace(/\/$/, ''),
  /** Where Slack sends button clicks: <this>/slack/interactions (shown in the console when configuring Slack). */
  apiPublicUrl: (process.env.API_PUBLIC_URL ?? 'http://localhost:4000').replace(/\/$/, ''),
  /**
   * Key for secrets Token Vault itself stores in its database (Slack bot token and signing
   * secret). Optional: derived from AUDIT_SIGNING_KEY when unset; set it to rotate independently.
   */
  settingsEncryptionKey: process.env.SETTINGS_ENCRYPTION_KEY ?? '',
  /**
   * Seed for the Ed25519 key that signs decision tokens (integrations not in brokered mode).
   * Optional: derived from AUDIT_SIGNING_KEY when unset. The public key is published at
   * /.well-known/jwks.json, so verifiers pick up a new key without configuration.
   */
  decisionSigningKey: process.env.DECISION_SIGNING_KEY ?? '',
  /** Seed of the Ed25519 key that signs a decision for every webhook request (hardening H2). Unset: derived from AUDIT_SIGNING_KEY. */
  webhookDecisionKey: process.env.WEBHOOK_DECISION_KEY ?? '',
  /** How long a decision token (and the decision it carries) is valid. */
  decisionTokenTtlS: Math.min(Math.max(Number(process.env.DECISION_TOKEN_TTL_S ?? 120) || 120, 10), 900),
  /**
   * Secret lifecycle job (expiry, scheduled rotation, version retention): how often it runs
   * (default 60 s; 0 = never). Several instances are safe: one runs at a time (database lock).
   */
  secretJobIntervalMs: Number(process.env.SECRET_JOB_INTERVAL_MS ?? 60_000),
  /** How often pending notifications are sent (default 5 s; 0 = never). */
  notificationIntervalMs: Number(process.env.NOTIFICATION_INTERVAL_MS ?? 5_000),
  /** Hardening H4c: how often the alert job reads the audit stream (default 1 min; 0 = never). */
  alertIntervalMs: Number(process.env.ALERT_INTERVAL_MS || 60_000),
  /** Email notifications: SMTP server (smtp:// or smtps:// URL, credentials in the URL) and sender. Unset: email channels fail visibly. */
  smtpUrl: process.env.SMTP_URL ?? '',
  smtpFrom: process.env.SMTP_FROM ?? 'Token Vault <no-reply@token-vault.local>',
  /**
   * Export of secret values (spec 4.9.14): off unless SECRET_EXPORT_ENABLED=true. Even then each
   * export needs secret:export, another member's approval, and a passphrase that encrypts the file.
   */
  secretExportEnabled: process.env.SECRET_EXPORT_ENABLED === 'true',
  /**
   * Audit anchors (hardening H4b): the head of every audit chain, signed and published outside the
   * database, so deleting the newest records is detected. How often (default 1 h; 0 = never; a new
   * anchor only when a chain grew), and the Ed25519 key's seed (unset: derived from AUDIT_SIGNING_KEY).
   */
  auditAnchorIntervalMs: Number(process.env.AUDIT_ANCHOR_INTERVAL_MS || 3_600_000),
  auditAnchorKey: process.env.AUDIT_ANCHOR_KEY ?? '',
  /** Append-only file: one JSON anchor per line (a mounted log volume, or a single host). */
  auditAnchorFile: process.env.AUDIT_ANCHOR_FILE ?? '',
  /** S3 bucket with Object Lock: one object per anchor, locked for the retention period. Credentials: the AWS default chain. */
  auditAnchorS3: {
    bucket: process.env.AUDIT_ANCHOR_S3_BUCKET ?? '',
    prefix: process.env.AUDIT_ANCHOR_S3_PREFIX || 'token-vault/audit-anchors/',
    region: process.env.AUDIT_ANCHOR_S3_REGION || process.env.AWS_REGION || '',
    /** Another endpoint (LocalStack, MinIO, a VPC endpoint); path-style addressing. */
    endpoint: process.env.AUDIT_ANCHOR_S3_ENDPOINT ?? '',
    lockMode: auditAnchorS3LockMode as 'COMPLIANCE' | 'GOVERNANCE',
    retentionDays: auditAnchorS3RetentionDays,
  },
};
