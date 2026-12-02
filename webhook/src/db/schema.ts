import { customType, index, integer, jsonb, pgTable, text, uniqueIndex } from 'drizzle-orm/pg-core';

/**
 * Customer-side store (spec section 9, "Customer webhook credential store").
 * This database belongs to the CUSTOMER trust zone: it is separate from the control
 * plane's database and is reached with a different role. Only ciphertext is stored;
 * the AES-256-GCM key comes from the environment and is never written here.
 */
const ts = customType<{ data: string; driverData: string | Date }>({
  dataType: () => 'timestamp(3) with time zone',
  fromDriver: (v) => (v instanceof Date ? v : new Date(v)).toISOString(),
  toDriver: (v) => v,
});

export const credentials = pgTable(
  'credentials',
  {
    credentialRef: text('credential_ref').primaryKey(),
    /** Organization that owns the credential; every lookup is scoped to it. */
    orgId: text('org_id').notNull(),
    provider: text('provider').notNull(),
    /** AES-256-GCM output (base64). The credential ref is bound as additional authenticated data. */
    iv: text('iv').notNull(),
    ciphertext: text('ciphertext').notNull(),
    authTag: text('auth_tag').notNull(),
    /** Which key encrypted this row (env:VAULT_ENCRYPTION_KEY#kid_…, aws-kms:…, vault-transit:…). Never the key itself. */
    encryptionKeyRef: text('encryption_key_ref').notNull(),
    /** With a KMS: this row's data key, wrapped by the KMS key named in encryption_key_ref. Null in env mode. */
    wrappedKey: text('wrapped_key'),
    maskedIdentifier: text('masked_identifier').notNull(),
    fingerprint: text('fingerprint').notNull(),
    metadata: jsonb('metadata').$type<Record<string, string>>().notNull().default({}),
    status: text('status').$type<'ACTIVE' | 'DISABLED'>().notNull(),
    createdAt: ts('created_at').notNull(),
    rotatedAt: ts('rotated_at'),
  },
  (t) => [index('credentials_org_idx').on(t.orgId)],
);

/**
 * Replay protection shared by every webhook instance: a signed request's nonce is
 * accepted once within its validity window, whichever instance receives it.
 */
export const usedNonces = pgTable(
  'used_nonces',
  {
    nonce: text('nonce').primaryKey(),
    expiresAt: ts('expires_at').notNull(),
  },
  (t) => [index('used_nonces_expires_at_idx').on(t.expiresAt)],
);

/**
 * Last verified provider catalog (one row). Envelopes are re-verified against the pinned
 * CMS key when loaded, so this row cannot inject a definition; high_water keeps replayed
 * older versions refused across restarts.
 */
export const providerCatalogState = pgTable('provider_catalog_state', {
  id: integer('id').primaryKey(),
  envelopes: jsonb('envelopes').notNull(),
  highWater: jsonb('high_water').$type<Record<string, number>>().notNull(),
  savedAt: ts('saved_at').notNull(),
});

/**
 * Store-wide keys, wrapped by the KMS (KMS mode only). Today: the HMAC key for credential
 * fingerprints, which in env mode is the encryption key itself.
 */
export const vaultSettings = pgTable('vault_settings', {
  name: text('name').primaryKey(),
  wrappedValue: text('wrapped_value').notNull(),
  keyRef: text('key_ref').notNull(),
  createdAt: ts('created_at').notNull(),
});

/**
 * Secret values (Secret Management, spec 4.9.5): one row per version of a secret, encrypted
 * like credentials (same key, KMS envelope and re-encryption). The control plane holds the
 * secret's metadata and refers to a version by value_ref; the plaintext exists only here,
 * and only as ciphertext. The additional authenticated data binds each row to its
 * organization, secret and version, so a row moved or relabelled in the database no longer
 * decrypts. Destroying a version deletes its row (crypto-shredding).
 */
export const secretValues = pgTable(
  'secret_values',
  {
    valueRef: text('value_ref').primaryKey(),
    orgId: text('org_id').notNull(),
    secretId: text('secret_id').notNull(),
    version: integer('version').notNull(),
    typeKey: text('type_key').notNull(),
    iv: text('iv').notNull(),
    ciphertext: text('ciphertext').notNull(),
    authTag: text('auth_tag').notNull(),
    encryptionKeyRef: text('encryption_key_ref').notNull(),
    wrappedKey: text('wrapped_key'),
    fingerprint: text('fingerprint').notNull(),
    createdAt: ts('created_at').notNull(),
  },
  (t) => [index('secret_values_org_secret_idx').on(t.orgId, t.secretId), uniqueIndex('secret_values_org_secret_version').on(t.orgId, t.secretId, t.version)],
);

/**
 * Customer controls (hardening H2): rules the customer sets on its own webhook, which the control
 * plane cannot override. A matching rule refuses the request (DENIED_BY_CUSTOMER). Kinds:
 * `agent` (an agent id), `secret` (a secret id), `organization` (an org id), `all` (freeze: refuse
 * every request that releases or uses a value). Managed with `npm run webhook:controls`.
 */
export const customerDenyRules = pgTable('customer_deny_rules', {
  id: text('id').primaryKey(),
  kind: text('kind').notNull(),
  value: text('value').notNull(),
  reason: text('reason').notNull().default(''),
  createdBy: text('created_by').notNull(),
  createdAt: ts('created_at').notNull(),
});

/**
 * The webhook's own access log: every request that releases or uses a value (secret reads, key
 * operations, leases, brokered calls, issued credentials, certificate issuing), with the decision the
 * control plane signed (who, why, request id) and the outcome. Kept by the customer, independent of
 * the control plane's audit log; never contains values.
 */
export const decisionLog = pgTable(
  'decision_log',
  {
    id: text('id').primaryKey(),
    at: ts('at').notNull(),
    method: text('method').notNull(),
    path: text('path').notNull(),
    orgId: text('org_id'),
    actorType: text('actor_type'),
    actorId: text('actor_id'),
    actorName: text('actor_name'),
    purpose: text('purpose'),
    requestId: text('request_id'),
    secretId: text('secret_id'),
    outcome: text('outcome').notNull(),
    reason: text('reason'),
  },
  (t) => [index('decision_log_at_idx').on(t.at), index('decision_log_actor_idx').on(t.actorId)],
);
