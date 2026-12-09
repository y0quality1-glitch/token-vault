import express, { Router, type Request, type Response, type NextFunction } from 'express';
import { config } from './config';
import { describeError } from './db/client';
import { PgNonceStore } from './security/nonce-store';
import { hmacHex, signResponse, verifySignedRequest } from './security/signature';
import { verifyDecision, type Decision } from './security/decision';
import { SENSITIVE_PATHS, denyingRule, listRules, logDecision } from './store/customer-controls';
import * as store from './store/credential-store';
import { createHash } from 'node:crypto';
import { applyResponseFilter, type HandedOffCredential, describeFilterReport, filterFingerprint, parseTraceparent, responseFilterProblem, type AuthMethodDefinition, type CredentialUseInfo, type ProviderDefinition, type ResponseFilter } from '@token-vault/shared';
import * as oauth from './providers/oauth';
import { ExecutionError, executeOperation, getExecutableOperation, injectionFor, testCredential, type ProviderCall, type ProviderResult } from './providers/executor';
import * as app from './providers/github-app';
import { catalogSync, registry } from './providers/registry';
import { secretTypeSync, secretTypes } from './providers/secret-types';
import { secretRoutes } from './secret-routes';
import { countValues } from './store/secret-store';
import type { TLSSocket } from 'node:tls';
import { checkClient, describeCertificate } from './security/tls';

// Shared across instances via PostgreSQL: a replayed request is rejected by any instance.
const nonces = new PgNonceStore(config.maxClockSkewMs * 2);
const startedAt = Date.now();

interface SignedRequest extends Request {
  rawBody?: Buffer;
  tvNonce?: string;
  /** The signing secret this request was signed with (current or previous); the response uses it too. */
  tvSecret?: string;
  tvSecretIndex?: number;
  /** The control plane's signed decision for this request (when decision keys are configured). */
  tvDecision?: Decision;
  json?: any;
}

/** Every internal endpoint requires a valid control-plane signature. No unauthenticated secret retrieval exists. */
async function requireSignature(req: SignedRequest, res: Response, next: NextFunction) {
  // mTLS first: without a trusted (and, if listed, allowed) client certificate nothing else is looked at.
  if (config.tls?.clientCa) {
    const client = checkClient(req.socket as TLSSocket, config.tls);
    if (!client.ok) {
      console.warn(`[vault] rejected ${req.method} ${req.path}: ${client.reason}`);
      res.status(401).json({ error: { code: 'CLIENT_CERTIFICATE_REJECTED', message: `mTLS: ${client.reason}` } });
      return;
    }
  }
  const raw = req.rawBody ?? Buffer.alloc(0);
  const result = await verifySignedRequest({
    secret: config.signingSecrets,
    method: req.method,
    path: req.originalUrl,
    body: raw,
    headers: req.headers,
    nonces,
    maxSkewMs: config.maxClockSkewMs,
  });
  if (!result.ok) {
    console.warn(`[vault] rejected ${req.method} ${req.path}: ${result.reason}`);
    res.status(401).json({ error: { code: 'SIGNATURE_INVALID', message: result.reason } });
    return;
  }
  req.tvNonce = result.nonce;
  req.tvSecret = result.secret;
  req.tvSecretIndex = result.secretIndex;
  try {
    req.json = raw.length ? JSON.parse(raw.toString('utf8')) : {};
  } catch {
    res.status(400).json({ error: { code: 'BAD_JSON', message: 'Body is not valid JSON' } });
    return;
  }
  const path = req.originalUrl.split('?')[0]!;
  const sensitive = SENSITIVE_PATHS.has(path);
  const body = req.json && typeof req.json === 'object' ? req.json : {};

  // Hardening H2: the request must come with a decision the control plane signed for exactly this request.
  if (config.decisionKeys.length) {
    const d = verifyDecision(req.headers['x-tv-decision'] as string | undefined, { method: req.method, path: req.originalUrl, body: raw, nonce: result.nonce }, config.decisionKeys);
    if (!d.ok) {
      console.warn(`[vault] rejected ${req.method} ${path}: ${d.reason}`);
      if (sensitive) await logDecision({ method: req.method, path, decision: null, body, outcome: 'refused', reason: d.reason });
      res.status(401).json({ error: { code: 'DECISION_INVALID', message: `No valid control-plane decision for this request (${d.reason})` } });
      return;
    }
    req.tvDecision = d.decision;
  }

  // The customer's own deny rules, which the control plane cannot override; and the customer's own access log.
  if (sensitive) {
    const rule = await denyingRule(req.tvDecision ?? null, body);
    if (rule) {
      const why = `Refused by this organization's webhook (rule ${rule.id}: ${rule.kind === 'all' ? 'all access frozen' : `${rule.kind} ${rule.value}`}${rule.reason ? `, ${rule.reason}` : ''})`;
      await logDecision({ method: req.method, path, decision: req.tvDecision ?? null, body, outcome: 'denied', reason: why });
      signedJson(req, res, 403, { error: { code: 'DENIED_BY_CUSTOMER', message: why } });
      return;
    }
    await logDecision({ method: req.method, path, decision: req.tvDecision ?? null, body, outcome: 'allowed' });
  }
  next();
}

/** Signs the response body so the control plane can verify it came from this webhook. */
function signedJson(req: SignedRequest, res: Response, status: number, body: unknown) {
  const text = JSON.stringify(body);
  // JSON only, never sniffed as HTML: request values echoed in errors cannot run as script.
  res.status(status).set('x-tv-response-signature', signResponse(req.tvSecret ?? config.signingSecret, req.tvNonce ?? '', text)).set('x-content-type-options', 'nosniff').type('application/json').send(text);
}

/** Maps credential-use failures to signed, non-revealing responses. */
function credentialFailure(req: SignedRequest, res: Response, e: unknown, context: string) {
  if (e instanceof store.KeyServiceUnavailableError) {
    // The KMS is down: the credential is fine, so this must never look like a rejected one.
    console.warn(`[vault] ${context}: key service unavailable (${e.message})`);
    return signedJson(req, res, 503, { error: { code: 'KEY_SERVICE_UNAVAILABLE', message: 'The key management service is unavailable; retry shortly' } });
  }
  if (e instanceof store.CredentialUnreadableError) {
    console.warn(`[vault] ${context}: credential ${e.credentialRef} cannot be decrypted with the configured key`);
    return signedJson(req, res, 500, { error: { code: 'CREDENTIAL_UNREADABLE', message: 'The stored credential cannot be decrypted by this webhook; rotate it or restore the original key' } });
  }
  console.warn(`[vault] ${context} failed: ${(e as Error).name}`);
  return signedJson(req, res, 502, { error: { code: 'UPSTREAM_UNREACHABLE', message: 'Upstream provider could not be reached' } });
}

/** Non-secret description of the credential actually used, for the control plane and audit. */

/**
 * The response filter the control plane asked for, when it is well formed. A malformed one is
 * ignored here: the control plane then sees no matching filter_applied and filters itself.
 */
function requestedFilter(v: unknown): ResponseFilter | null {
  if (!v || typeof v !== 'object') return null;
  const f = v as Partial<ResponseFilter>;
  const filter: ResponseFilter = {
    mask: Array.isArray(f.mask) ? f.mask : [],
    customPatterns: Array.isArray(f.customPatterns) ? f.customPatterns : [],
    removeFields: Array.isArray(f.removeFields) ? f.removeFields : [],
    promptInjection: f.promptInjection === 'flag' || f.promptInjection === 'block' ? f.promptInjection : 'off',
  };
  return responseFilterProblem(filter) ? null : filter;
}

/** " trace=<trace-id>" when the request carries W3C trace context (to join these logs with Token Vault's audit). */
function traced(v: unknown): string {
  const t = typeof v === 'string' ? parseTraceparent(v) : null;
  return t ? ` trace=${t.traceId}` : '';
}

/** " for=<user>" when the control plane says the agent acts for a user (the user's subject only). */
function actingFor(v: unknown): string {
  const sub = v && typeof v === 'object' ? (v as { sub?: unknown }).sub : undefined;
  return typeof sub === 'string' && /^[\w.@:+-]{1,256}$/.test(sub) ? ` for=${sub}` : '';
}

export type CredentialUse = CredentialUseInfo;

/** The definition's auth method a stored (non-plugin) secret is used with. */
function secretAuthMethod(def: ProviderDefinition, metadata: Record<string, string>): AuthMethodDefinition {
  const methods = def.auth.filter((a) => a.kind !== 'plugin' && a.kind !== 'oauth2');
  const chosen = methods.find((a) => a.id === metadata.auth_method) ?? methods[0];
  if (!chosen) throw new ExecutionError('UNSUPPORTED_OPERATION', `${def.name} has no secret-based auth method`);
  return chosen;
}

function definitionFor(provider: string): ProviderDefinition {
  const def = registry.get(provider);
  if (!def) throw new ExecutionError('UNSUPPORTED_OPERATION', `No provider definition for "${provider}"`);
  return def;
}

/**
 * Runs one upstream call (or a credential test) with a stored credential, through the
 * generic executor. A plain secret is injected as the definition's auth method says.
 * A GitHub App credential mints an installation token narrowed to this call's
 * repository and the operation's declared permissions, uses it once and revokes it.
 */
async function runWithCredential(rec: store.CredentialRecord, secret: string, call: ProviderCall): Promise<ProviderResult & { credential?: CredentialUse }> {
  const def = definitionFor(rec.provider);
  const isTest = call.operation === 'credential.test';
  if (oauth.isOAuthCredential(secret)) return runWithOAuth(rec, def, JSON.parse(secret) as oauth.OAuthCredential, call);
  if (!app.isGitHubAppCredential(secret)) {
    const method = secretAuthMethod(def, rec.metadata);
    const auth = injectionFor(method, secret);
    return isTest ? testCredential(config.modeFor(def.key), def, method, auth) : executeOperation(config.modeFor(def.key), def, call, auth);
  }
  const method = def.auth.find((a) => a.kind === 'plugin' && a.plugin === 'github_app');
  if (!method) throw new ExecutionError('UNSUPPORTED_OPERATION', `${def.name} does not support GitHub App credentials`);
  const permissions = isTest ? app.TEST_PERMISSIONS : getExecutableOperation(def, call.operation, call.allowDestructive).providerPermissions;
  const cred = JSON.parse(secret) as app.GitHubAppCredential;
  const key = app.resolvePrivateKey(cred, config.githubAppPrivateKey);
  const repository = call.resource[def.resource.name];
  const minted = await app.mintInstallationToken(config.modeFor(def.key), cred, key, permissions, repository);
  try {
    const auth = { kind: 'bearer' as const, secret: minted.token };
    const result = isTest ? await testCredential(config.modeFor(def.key), def, method, auth) : await executeOperation(config.modeFor(def.key), def, call, auth);
    const revoked = await app.revokeInstallationToken(config.modeFor(def.key), minted.token);
    return { ...result, credential: { type: 'github_app_installation_token', repositories: minted.repositories, permissions: minted.permissions, expires_at: minted.expiresAt, revoked } };
  } catch (e) {
    await app.revokeInstallationToken(config.modeFor(def.key), minted.token);
    throw e;
  }
}

/**
 * OAuth credentials: refresh the access token if it is about to expire, call, and if the
 * provider still rejects the token (revoked or expired early) refresh once and retry.
 * Refreshes are single-flight per credential and re-read the stored credential first, so
 * concurrent requests never spend a rotated (already used) refresh token.
 */
/**
 * The checks every operation request (execute, issue) passes before a secret is touched: short
 * validity window addressed to this webhook, an active credential of that organization, and an
 * operation of the credential's own provider. Destructive operations only with a human approval
 * and WEBHOOK_ALLOW_DESTRUCTIVE. Sends the refusal and returns null when a check fails.
 */
async function checkOperationClaims(req: SignedRequest, res: Response, claims: any): Promise<{ rec: store.CredentialRecord; allowDestructive: boolean } | null> {
  const refuse = (status: number, code: string, message: string) => {
    signedJson(req, res, status, { error: { code, message } });
    return null;
  };
  // Validate the short-lived claims (defense in depth on top of the HMAC).
  if (claims.aud !== config.instanceId) return refuse(401, 'AUDIENCE_MISMATCH', 'Execution request not addressed to this webhook');
  if (typeof claims.exp !== 'number' || claims.exp < Date.now()) return refuse(401, 'EXECUTION_EXPIRED', 'Execution request expired');
  if (typeof claims.iat !== 'number' || claims.exp - claims.iat > config.maxExecutionTtlMs) return refuse(401, 'EXECUTION_TTL_TOO_LONG', 'Execution request validity window too long');

  const rec = await store.get(str(claims.credential_ref), str(claims.org_id));
  if (!rec) return refuse(404, 'CREDENTIAL_NOT_FOUND', 'Credential reference cannot be resolved');
  if (rec.status !== 'ACTIVE') return refuse(409, 'CREDENTIAL_DISABLED', 'Credential is disabled');
  // The operation must belong to the credential's provider definition (a GitHub token is never used for another provider's call).
  // Destructive operations run only if this webhook's operator allows them (WEBHOOK_ALLOW_DESTRUCTIVE)
  // and the signed request carries the human approval the control plane required for it.
  const allowDestructive = config.allowDestructive && typeof claims.approval_id === 'string' && claims.approval_id.length > 0;
  const known = () => registry.get(rec.provider)?.operations.some((o) => o.id === claims.operation && (o.risk !== 'destructive' || allowDestructive));
  // The control plane may have seen a newer catalog: refresh once before refusing.
  if (typeof claims.operation === 'string' && !known() && catalogSync) await catalogSync.refresh();
  if (typeof claims.operation !== 'string' || !known()) {
    return refuse(400, 'UNSUPPORTED_OPERATION', 'This webhook does not execute that operation');
  }
  return { rec, allowDestructive };
}

/** Short-lived credential mode: the token the caller uses for exactly this operation (see /credentials/issue). */
async function issueCredential(rec: store.CredentialRecord, secret: string, call: ProviderCall): Promise<{ credential: HandedOffCredential; refreshed: boolean }> {
  const def = definitionFor(rec.provider);
  if (oauth.isOAuthCredential(secret)) {
    let cred = JSON.parse(secret) as oauth.OAuthCredential;
    const method = oauthMethod(def, cred);
    const refreshed = oauth.needsRefresh(cred);
    if (refreshed) cred = await refreshOAuth(rec, def, method, cred);
    return { credential: { type: 'oauth2_access_token', token: cred.accessToken!, token_type: 'Bearer', expires_at: cred.expiresAt ?? null, scopes: cred.scopes ?? [] }, refreshed };
  }
  if (app.isGitHubAppCredential(secret)) {
    if (!def.auth.some((a) => a.kind === 'plugin' && a.plugin === 'github_app')) throw new ExecutionError('UNSUPPORTED_OPERATION', `${def.name} does not support GitHub App credentials`);
    const permissions = getExecutableOperation(def, call.operation, call.allowDestructive).providerPermissions;
    const repository = call.resource[def.resource.name];
    if (!repository) throw new ExecutionError('INVALID_REQUEST', `resource.${def.resource.name} is required to issue a credential limited to it`);
    const cred = JSON.parse(secret) as app.GitHubAppCredential;
    // Not revoked here: the caller uses it. It is limited to this repository and these permissions, and expires.
    const minted = await app.mintInstallationToken(config.modeFor(def.key), cred, app.resolvePrivateKey(cred, config.githubAppPrivateKey), permissions, repository);
    return { credential: { type: 'github_app_installation_token', token: minted.token, token_type: 'Bearer', expires_at: minted.expiresAt, repositories: minted.repositories, permissions: minted.permissions }, refreshed: false };
  }
  // A stored key or personal token cannot be narrowed or made to expire: never handed out.
  throw new ExecutionError('CREDENTIAL_NOT_ISSUABLE', 'This credential is a stored key or token; only GitHub App and OAuth connections can issue short-lived credentials');
}

function oauthMethod(def: ProviderDefinition, cred: oauth.OAuthCredential): AuthMethodDefinition {
  if (cred.pending || !cred.accessToken) throw new oauth.OAuthError('OAUTH_NOT_CONNECTED', 'This OAuth connection was never completed; connect it again');
  const method = def.auth.find((a) => a.id === cred.authMethod && a.kind === 'oauth2');
  if (!method) throw new ExecutionError('UNSUPPORTED_OPERATION', `${def.name} no longer offers the OAuth method ${cred.authMethod}`);
  return method;
}

/**
 * Refreshes an OAuth access token, single-flight per credential. The stored credential is
 * re-read first, so concurrent requests never spend a rotated (already used) refresh token.
 */
async function refreshOAuth(rec: store.CredentialRecord, def: ProviderDefinition, method: AuthMethodDefinition, current: oauth.OAuthCredential): Promise<oauth.OAuthCredential> {
  const used = current.accessToken;
  return oauth.singleFlight(rec.credentialRef, async () => {
    const latestRec = await store.get(rec.credentialRef, rec.orgId);
    const latest = latestRec ? (JSON.parse(await store.withSecret(latestRec, async (s) => s)) as oauth.OAuthCredential) : current;
    // Another request already refreshed: use its token instead of spending the refresh token again.
    if (latest.accessToken !== used && !oauth.needsRefresh(latest)) return latest;
    const next = await oauth.refresh(config.modeFor(def.key), def, method, latest, config.mockOAuthTokenTtlS);
    await store.replaceSecret(rec.credentialRef, rec.orgId, JSON.stringify(next));
    console.log(`[vault] refreshed OAuth access token for ${rec.credentialRef}`);
    return next;
  });
}

async function runWithOAuth(rec: store.CredentialRecord, def: ProviderDefinition, initial: oauth.OAuthCredential, call: ProviderCall): Promise<ProviderResult & { credential?: CredentialUse }> {
  const method = oauthMethod(def, initial);
  let cred = initial;
  let refreshed = false;
  const doRefresh = async () => {
    cred = await refreshOAuth(rec, def, method, cred);
    refreshed = true;
  };
  const run = () => {
    const auth = { kind: 'bearer' as const, secret: cred.accessToken! };
    return call.operation === 'credential.test' ? testCredential(config.modeFor(def.key), def, method, auth) : executeOperation(config.modeFor(def.key), def, call, auth);
  };
  if (oauth.needsRefresh(cred)) await doRefresh();
  let result = await run();
  if (result.upstreamStatus === 401 && !refreshed && cred.refreshToken) {
    await doRefresh();
    result = await run();
  }
  return { ...result, credential: { type: 'oauth2_access_token', refreshed, expires_at: cred.expiresAt ?? null, scopes: cred.scopes ?? [] } };
}

function oauthFailure(req: SignedRequest, res: Response, e: oauth.OAuthError) {
  console.warn(`[vault] OAuth: ${e.code}`);
  const status = e.code === 'OAUTH_REFRESH_FAILED' || e.code === 'OAUTH_EXCHANGE_FAILED' ? 502 : e.code === 'OAUTH_NOT_CONNECTED' ? 409 : 400;
  // The provider's status (if any) lets the control plane tell a revoked grant from an outage.
  return signedJson(req, res, status, { error: { code: e.code, message: e.message, upstream_status: e.upstreamStatus ?? null } });
}

/** Execution errors raised before or around the upstream call (never contain secrets). */
function executionFailure(req: SignedRequest, res: Response, e: ExecutionError) {
  console.warn(`[vault] execution refused: ${e.code}`);
  const status = e.code === 'UNSUPPORTED_OPERATION' || e.code === 'INVALID_REQUEST' ? 400 : e.code === 'CREDENTIAL_NOT_ISSUABLE' ? 409 : 502;
  return signedJson(req, res, status, { error: { code: e.code, message: e.message } });
}

/** Validates a GitHub App registration request and resolves its installation. */
async function prepareAppCredential(provider: string, body: any): Promise<app.GitHubAppCredential> {
  const appId = String(body?.app_id ?? '');
  if (!/^\d{1,12}$/.test(appId)) throw new app.GitHubAppError('APP_AUTH_FAILED', 'app_id must be the numeric GitHub App ID');
  const keySource = body?.key_source === 'webhook_env' ? 'webhook_env' : 'stored';
  const installationId = body?.installation_id ? String(body.installation_id) : undefined;
  if (installationId && !/^\d{1,15}$/.test(installationId)) throw new app.GitHubAppError('INSTALLATION_NOT_FOUND', 'installation_id must be numeric');
  const cred: app.GitHubAppCredential = { type: 'github_app', appId, installationId: installationId ?? '', keySource, ...(keySource === 'stored' ? { privateKey: String(body?.private_key ?? '') } : {}) };
  const key = app.resolvePrivateKey(cred, config.githubAppPrivateKey);
  const found = await app.resolveInstallation(config.modeFor(provider), appId, key, installationId);
  return { ...cred, installationId: found.installationId, account: found.account };
}

function appFailure(req: SignedRequest, res: Response, e: unknown) {
  if (e instanceof app.GitHubAppError) {
    console.warn(`[vault] GitHub App: ${e.code}`);
    return signedJson(req, res, e.code === 'TOKEN_MINT_FAILED' || e.code === 'APP_AUTH_FAILED' ? 502 : 400, { error: { code: e.code, message: e.message, upstream_status: e.upstreamStatus ?? null } });
  }
  return credentialFailure(req, res, e, 'github app');
}

function validSecret(method: AuthMethodDefinition, secret: unknown): secret is string {
  if (typeof secret !== 'string' || secret.length < 8 || secret.length > 4096) return false;
  return method.secretPattern ? new RegExp(method.secretPattern).test(secret) : true;
}

/** String fields of a request object; fromEntries keeps request keys (even __proto__) as plain own properties. */
function stringRecord(v: unknown): Record<string, string> {
  return v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).filter((e): e is [string, string] => typeof e[1] === 'string')) : {};
}

/** Credential metadata from a request: string values, short keys and values. */
function safeMetadata(metadata: unknown): Record<string, string> {
  return Object.fromEntries(Object.entries(stringRecord(metadata)).map(([k, v]) => [k.slice(0, 40), v.slice(0, 200)]));
}

function str(v: unknown, max = 200): string {
  return typeof v === 'string' ? v.slice(0, max) : '';
}

export function buildRouter() {
  const r = Router();
  // Secret values can be larger (certificate chains, kubeconfigs: at most 256 KiB as JSON); everything else stays small.
  r.use('/internal/v1/secrets', express.raw({ type: '*/*', limit: '384kb' }));
  r.use(express.raw({ type: '*/*', limit: '64kb' }), (req: SignedRequest, _res, next) => {
    req.rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    next();
  });
  secretRoutes(r, { requireSignature, signedJson });

  // Signed health check / identity challenge.
  r.get('/internal/v1/health', requireSignature, async (req: SignedRequest, res) => {
    const challenge = str(req.query.challenge, 128);
    signedJson(req, res, 200, {
      status: 'ok',
      instance_id: config.instanceId,
      version: config.version,
      // Hardening H2: whether this webhook requires control-plane decisions, and how many deny rules it has.
      decisions: { enforced: config.decisionKeys.length > 0, keys: config.decisionKeys.length },
      deny_rules: (await listRules()).length,
      github_mode: config.githubMode,
      provider_modes: config.providerModes,
      uptime_s: Math.round((Date.now() - startedAt) / 1000),
      credentials_stored: await store.countCredentials(),
      secret_values_stored: await countValues(),
      // Key ids only (one-way), never key material: tells an operator when a previous key can be removed.
      encryption: {
        provider: config.keyProviderKind,
        key_id: store.keyIdOfRef(config.encryptionKeyRef),
        previous_key_ids: config.keyring ? [...(config.keyProvider ? [config.keyring.current] : []), ...config.keyring.previous].map((k) => k.id) : [],
        records_by_key: await store.recordsByKey(),
        last_reencryption: store.lastReencryption,
        key_service: store.keyServiceStatus,
      },
      providers: registry.list().map((e) => ({ key: e.definition.key, version: e.definition.version, source: e.source, digest: (e.digest ?? createHash('sha256').update(JSON.stringify(e.definition)).digest('hex')).slice(0, 16) })),
      catalog: catalogSync ? { key_ids: catalogSync.status.keyIds, last_success_at: catalogSync.status.lastSuccessAt, last_error: catalogSync.status.lastError, restored_from: catalogSync.status.restored?.savedAt ?? null } : null,
      // Secret types this webhook validates values against (verified by the webhook itself).
      secret_types: { count: secretTypes.list().length, source: secretTypeSync ? 'catalog' : 'bundled', last_success_at: secretTypeSync?.status.lastSuccessAt ?? null, last_error: secretTypeSync?.status.lastError ?? null },
      challenge_response: hmacHex(req.tvSecret ?? config.signingSecret, `health:${challenge}:${config.instanceId}`),
      // Transport security of this link, as the webhook sees it (certificate details are public).
      tls: config.tls
        ? { enabled: true, client_certificates: config.tls.clientCa ? 'required' : 'not requested', allowed_clients: config.tls.allowedClients, server_certificate: describeCertificate(config.tls.cert) }
        : { enabled: false },
      // During a signing-secret rotation: whether the control plane already signs with the new secret.
      signing: { request_signed_with: req.tvSecretIndex ? 'previous' : 'current', previous_secrets: config.signingSecrets.length - 1 },
    });
  });

  /**
   * A definition by key. The control plane may have seen a newly published application
   * before this webhook's next poll: refresh the catalog once before calling it unknown.
   */
  async function knownDefinition(provider: string) {
    if (!registry.get(provider) && catalogSync) await catalogSync.refresh();
    return registry.get(provider);
  }

  // Register a credential: a PAT (encrypted immediately) or a GitHub App (App ID + private key).
  r.post('/internal/v1/credentials', requireSignature, async (req: SignedRequest, res) => {
    const { org_id, provider, secret, metadata, type } = req.json ?? {};
    const def = typeof provider === 'string' ? await knownDefinition(provider) : undefined;
    if (!str(org_id) || !def) {
      return signedJson(req, res, 400, { error: { code: 'INVALID_CREDENTIAL_REQUEST', message: 'org_id and a known provider are required' } });
    }
    const safeMeta = safeMetadata(metadata);

    if (type === 'github_app') {
      if (!def.auth.some((a) => a.plugin === 'github_app')) return signedJson(req, res, 400, { error: { code: 'INVALID_CREDENTIAL_REQUEST', message: `${def.name} does not support GitHub App credentials` } });
      try {
        const cred = await prepareAppCredential(provider, req.json);
        const rec = await store.createCredential(org_id, provider, JSON.stringify(cred), { ...safeMeta, auth: 'github_app', app_id: cred.appId, installation_id: cred.installationId, account: cred.account ?? '', key_source: cred.keySource }, app.maskApp(cred));
        console.log(`[vault] stored GitHub App credential ${rec.credentialRef} app=${cred.appId} installation=${cred.installationId} key=${cred.keySource}`);
        return signedJson(req, res, 201, { ...store.publicView(rec), auth_type: 'GITHUB_APP', app_id: cred.appId, installation_id: cred.installationId, account: cred.account ?? null });
      } catch (e) {
        return appFailure(req, res, e);
      }
    }

    const method = def.auth.find((a) => a.kind !== 'plugin' && (!req.json?.auth_method || a.id === req.json.auth_method));
    if (!method) return signedJson(req, res, 400, { error: { code: 'INVALID_CREDENTIAL_REQUEST', message: 'Unknown auth method for this provider' } });
    if (!validSecret(method, secret)) {
      return signedJson(req, res, 400, { error: { code: 'INVALID_CREDENTIAL_REQUEST', message: method.secretHint ? `Invalid secret: ${method.secretHint}` : 'A 20-512 character secret is required' } });
    }
    const rec = await store.createCredential(org_id, provider, secret, { ...safeMeta, auth: method.id === 'PAT' ? 'pat' : method.id.toLowerCase(), auth_method: method.id });
    console.log(`[vault] stored credential ${rec.credentialRef} provider=${provider} (encrypted, AES-256-GCM)`);
    signedJson(req, res, 201, { ...store.publicView(rec), auth_type: 'PAT' });
  });

  r.post('/internal/v1/credentials/:ref/rotate', requireSignature, async (req: SignedRequest, res) => {
    const { org_id, secret, private_key } = req.json ?? {};
    const existing = await store.get(String(req.params.ref), str(org_id));
    if (!existing) return signedJson(req, res, 404, { error: { code: 'CREDENTIAL_NOT_FOUND', message: 'Unknown credential reference' } });
    try {
      const current = await store.withSecret(existing, async (s) => s);
      if (oauth.isOAuthCredential(current)) {
        return signedJson(req, res, 400, { error: { code: 'RECONNECT_REQUIRED', message: 'OAuth connections are renewed by connecting again, not by entering a secret' } });
      }
      if (app.isGitHubAppCredential(current)) {
        const cred = JSON.parse(current) as app.GitHubAppCredential;
        if (cred.keySource === 'webhook_env') {
          return signedJson(req, res, 400, { error: { code: 'KEY_MANAGED_BY_WEBHOOK', message: 'This App key lives in the webhook environment (GITHUB_APP_PRIVATE_KEY); rotate it there.' } });
        }
        const key = app.parsePrivateKey(String(private_key ?? ''));
        await app.resolveInstallation(config.modeFor(existing.provider), cred.appId, key, cred.installationId); // the new key must work
        const next: app.GitHubAppCredential = { ...cred, privateKey: String(private_key) };
        const rec = await store.rotateCredential(existing.credentialRef, str(org_id), JSON.stringify(next), app.maskApp(next));
        console.log(`[vault] rotated GitHub App key for ${existing.credentialRef}`);
        return signedJson(req, res, 200, store.publicView(rec!));
      }
    } catch (e) {
      if (e instanceof app.GitHubAppError) return appFailure(req, res, e);
      return credentialFailure(req, res, e, `rotate ${existing.credentialRef}`);
    }
    const def = registry.get(existing.provider);
    if (!def || !validSecret(secretAuthMethod(def, existing.metadata), secret)) {
      return signedJson(req, res, 400, { error: { code: 'INVALID_CREDENTIAL_REQUEST', message: 'A 20-512 character secret is required' } });
    }
    const rec = await store.rotateCredential(existing.credentialRef, str(org_id), secret);
    console.log(`[vault] rotated credential ${existing.credentialRef}`);
    signedJson(req, res, 200, store.publicView(rec!));
  });

  r.post('/internal/v1/credentials/:ref/test', requireSignature, async (req: SignedRequest, res) => {
    const rec = await store.get(String(req.params.ref), str(req.json?.org_id));
    if (!rec) return signedJson(req, res, 404, { error: { code: 'CREDENTIAL_NOT_FOUND', message: 'Unknown credential reference' } });
    try {
      const result = await store.withSecret(rec, (secret) => runWithCredential(rec, secret, { operation: 'credential.test', resource: {}, input: {} }));
      signedJson(req, res, 200, { valid: result.upstreamStatus === 200, upstream_status: result.upstreamStatus, simulated: result.simulated, ...store.publicView(rec) });
    } catch (e) {
      if (e instanceof app.GitHubAppError || e instanceof ExecutionError || e instanceof oauth.OAuthError) {
        return signedJson(req, res, 200, { valid: false, upstream_status: e instanceof ExecutionError ? null : e.upstreamStatus, simulated: config.modeFor(rec.provider) === 'mock', error_code: e.code, ...store.publicView(rec) });
      }
      credentialFailure(req, res, e, `test ${rec.credentialRef}`);
    }
  });

  r.post('/internal/v1/credentials/:ref/delete', requireSignature, async (req: SignedRequest, res) => {
    const ok = await store.deleteCredential(String(req.params.ref), str(req.json?.org_id));
    signedJson(req, res, ok ? 200 : 404, { deleted: ok });
  });

  /**
   * OAuth connection, step 1: store the client credentials and a PKCE verifier (encrypted),
   * and return the URL the admin's browser goes to. The state is returned so the control
   * plane can bind the callback to the admin's session; the webhook keeps only its hash.
   */
  r.post('/internal/v1/oauth/start', requireSignature, async (req: SignedRequest, res) => {
    const { org_id, provider, auth_method, client_id, client_secret, redirect_uri, metadata } = req.json ?? {};
    const def = typeof provider === 'string' ? await knownDefinition(provider) : undefined;
    const method = def?.auth.find((a) => a.id === auth_method && a.kind === 'oauth2');
    let redirect: URL | null = null;
    try {
      redirect = new URL(String(redirect_uri));
    } catch {
      redirect = null;
    }
    if (!str(org_id) || !def || !method || !redirect || !/^https?:$/.test(redirect.protocol) || redirect.search || redirect.hash) {
      return signedJson(req, res, 400, { error: { code: 'INVALID_CREDENTIAL_REQUEST', message: 'org_id, a provider with this OAuth method, and a plain redirect_uri are required' } });
    }
    if (typeof client_id !== 'string' || !/^\S{1,300}$/.test(client_id) || typeof client_secret !== 'string' || client_secret.length < 8 || client_secret.length > 1000) {
      return signedJson(req, res, 400, { error: { code: 'INVALID_CREDENTIAL_REQUEST', message: 'A client ID and a client secret (8+ characters) are required' } });
    }
    const safeMeta = safeMetadata(metadata);
    const started = oauth.start(config.modeFor(def.key), method, { clientId: client_id, clientSecret: client_secret, redirectUri: redirect.toString() });
    const rec = await store.createCredential(org_id, def.key, JSON.stringify(started.credential), { ...safeMeta, auth: 'oauth2', auth_method: method.id }, oauth.maskOAuth(started.credential));
    console.log(`[vault] started OAuth connection ${rec.credentialRef} provider=${def.key}`);
    signedJson(req, res, 201, { ...store.publicView(rec), authorize_url: started.authorizeUrl, state: started.state });
  });

  /** OAuth connection, step 2: check the state, exchange the code (PKCE), store the tokens. */
  r.post('/internal/v1/oauth/complete', requireSignature, async (req: SignedRequest, res) => {
    const { org_id, credential_ref, code, state } = req.json ?? {};
    const rec = await store.get(str(credential_ref), str(org_id));
    if (!rec) return signedJson(req, res, 404, { error: { code: 'CREDENTIAL_NOT_FOUND', message: 'Unknown credential reference' } });
    if (typeof code !== 'string' || !code || code.length > 2000 || typeof state !== 'string' || !state) {
      return signedJson(req, res, 400, { error: { code: 'INVALID_CREDENTIAL_REQUEST', message: 'code and state are required' } });
    }
    try {
      const current = await store.withSecret(rec, async (s) => s);
      if (!oauth.isOAuthCredential(current)) return signedJson(req, res, 400, { error: { code: 'INVALID_CREDENTIAL_REQUEST', message: 'Not an OAuth credential' } });
      const cred = JSON.parse(current) as oauth.OAuthCredential;
      const def = definitionFor(rec.provider);
      const method = def.auth.find((a) => a.id === cred.authMethod && a.kind === 'oauth2');
      if (!method) throw new oauth.OAuthError('OAUTH_CONFIG', `${def.name} no longer offers the OAuth method ${cred.authMethod}`);
      const connected = await oauth.complete(config.modeFor(def.key), def, method, cred, { code, state }, config.mockOAuthTokenTtlS);
      const updated = await store.replaceSecret(rec.credentialRef, rec.orgId, JSON.stringify(connected));
      console.log(`[vault] completed OAuth connection ${rec.credentialRef} (tokens stored encrypted)`);
      signedJson(req, res, 200, { ...store.publicView(updated!), scopes: connected.scopes ?? [], expires_at: connected.expiresAt ?? null, refreshable: !!connected.refreshToken });
    } catch (e) {
      if (e instanceof oauth.OAuthError) return oauthFailure(req, res, e);
      if (e instanceof ExecutionError) return executionFailure(req, res, e);
      credentialFailure(req, res, e, `oauth complete ${rec.credentialRef}`);
    }
  });

  // Execute a brokered operation with credential injection.
  r.post('/internal/v1/execute', requireSignature, async (req: SignedRequest, res) => {
    const started = Date.now();
    const claims = req.json ?? {};
    const ok = await checkOperationClaims(req, res, claims);
    if (!ok) return;
    const { rec, allowDestructive } = ok;

    try {
      const result = await store.withSecret(rec, (secret) =>
        runWithCredential(rec, secret, { operation: claims.operation, resource: stringRecord(claims.resource), input: claims.input && typeof claims.input === 'object' ? claims.input : {}, allowDestructive }),
      );
      // Response filtering happens here, on the customer side: masked or removed values never reach the control plane.
      const filter = requestedFilter(claims.response_filter);
      const filtered = filter ? applyResponseFilter(result.body, filter) : null;
      console.log(`[vault] execute ${claims.request_id} op=${claims.operation} ref=${rec.credentialRef}${actingFor(claims.acting_user)}${traced(claims.traceparent)} upstream=${result.upstreamStatus}${result.credential ? ' (minted App token, revoked)' : ''}${filtered ? ` filter: ${describeFilterReport(filtered.report)}` : ''}`);
      signedJson(req, res, 200, {
        request_id: claims.request_id,
        upstream_status: result.upstreamStatus,
        simulated: result.simulated,
        result: filtered ? filtered.value : result.body,
        ...(filter && filtered ? { filter_applied: filterFingerprint(filter), filter_report: filtered.report } : {}),
        duration_ms: Date.now() - started,
        ...(result.credential ? { credential: result.credential } : {}),
      });
    } catch (e) {
      if (e instanceof app.GitHubAppError) return appFailure(req, res, e);
      if (e instanceof ExecutionError) return executionFailure(req, res, e);
      if (e instanceof oauth.OAuthError) return oauthFailure(req, res, e);
      credentialFailure(req, res, e, `execute ${claims.request_id}`);
    }
  });

  /**
   * Short-lived credential mode: Token Vault allowed the request, and the caller makes the call.
   * Hands out a GitHub App token minted for this one repository and the operation's permissions,
   * or the connection's current OAuth access token (refreshed if about to expire). Static keys and
   * tokens are never handed out, and nothing is issued unless this webhook's operator allows it.
   */
  r.post('/internal/v1/credentials/issue', requireSignature, async (req: SignedRequest, res) => {
    const claims = req.json ?? {};
    if (!config.allowCredentialIssue) return signedJson(req, res, 403, { error: { code: 'CREDENTIAL_ISSUE_DISABLED', message: 'This webhook does not hand out credentials (WEBHOOK_ALLOW_CREDENTIAL_ISSUE is off)' } });
    const ok = await checkOperationClaims(req, res, claims);
    if (!ok) return;
    const { rec, allowDestructive } = ok;
    try {
      const issued = await store.withSecret(rec, (secret) => issueCredential(rec, secret, { operation: claims.operation, resource: stringRecord(claims.resource), input: {}, allowDestructive }));
      const c = issued.credential;
      console.log(`[vault] issue ${claims.request_id} op=${claims.operation} ref=${rec.credentialRef}${actingFor(claims.acting_user)}${traced(claims.traceparent)} type=${c.type}${c.repositories ? ` repos=${c.repositories.join(',')}` : ''} expires=${c.expires_at ?? 'unknown'}`);
      signedJson(req, res, 200, { request_id: claims.request_id, credential: c, refreshed: issued.refreshed, simulated: config.modeFor(rec.provider) === 'mock' });
    } catch (e) {
      if (e instanceof app.GitHubAppError) return appFailure(req, res, e);
      if (e instanceof ExecutionError) return executionFailure(req, res, e);
      if (e instanceof oauth.OAuthError) return oauthFailure(req, res, e);
      credentialFailure(req, res, e, `issue ${claims.request_id}`);
    }
  });

  // Database or other unexpected errors: generic, unsigned 500 without internals.
  r.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    // A KMS outage while storing or rotating a credential: a signed, retryable 503.
    if (err instanceof store.KeyServiceUnavailableError && (req as SignedRequest).tvNonce !== undefined) return void credentialFailure(req as SignedRequest, res, err, `${req.method} ${req.path}`);
    console.error('[vault] unhandled error:', describeError(err));
    res.status(500).json({ error: { code: 'INTERNAL_ERROR', message: 'Webhook internal error' } });
  });

  return r;
}
