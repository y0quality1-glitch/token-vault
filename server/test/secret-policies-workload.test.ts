import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { useTestDatabase } from './helpers/database';
import { createServer, type Server } from 'node:http';
import { generateKeyPairSync, randomBytes, sign as signData, type KeyObject } from 'node:crypto';
import { BUILTIN_SECRET_TYPES, summarizeSecretPayload, validateSecretPayload, validateSecretTypeDefinition, type SecretPayload } from '@token-vault/shared';

/**
 * Secret Management phase 8:
 *  - secret policies: Deny, Require approval and Allow policies on agent requests for secrets, with
 *    conditions on the secret (project, environment, tags, type…), the request, time and source;
 *  - workload identity: a workload signs in with a token from its platform (here a Kubernetes
 *    service account token, signed like the API server signs one) and gets a short-lived agent
 *    credential that works like the agent's key.
 * Real PostgreSQL; the customer webhook is an in-memory stand-in. Skipped without TEST_DATABASE_URL.
 */
const url = process.env.TEST_DATABASE_URL;
const suite = url ? describe : describe.skip;

const vault = vi.hoisted(() => ({ values: new Map<string, { org: string; secret: string; version: number; payload: Record<string, unknown> }>(), reads: 0 }));
vi.mock('../src/services/webhookService/webhook.client', async (orig) => {
  const real = await orig<typeof import('../src/services/webhookService/webhook.client')>();
  const types = new Map(BUILTIN_SECRET_TYPES.map((t) => [t.key, validateSecretTypeDefinition(t)]));
  let n = 0;
  return {
    ...real,
    callWebhook: async (_wh: unknown, _m: string, path: string, body: Record<string, any>) => {
      if (path === '/internal/v1/secrets/store') {
        const { value } = validateSecretPayload(types.get(body.type_key)!, body.payload);
        const ref = `sval_${++n}`;
        vault.values.set(ref, { org: body.org_id, secret: body.secret_id, version: body.version, payload: value });
        return { status: 201, latencyMs: 1, body: { value_ref: ref, version: body.version, fingerprint: `fp_${n}`, summary: summarizeSecretPayload(types.get(body.type_key)!, value as SecretPayload), type_version: 1 } };
      }
      if (path === '/internal/v1/secrets/read') {
        vault.reads++;
        const v = vault.values.get(body.value_ref);
        if (!v || v.org !== body.org_id || v.secret !== body.secret_id) return { status: 404, latencyMs: 1, body: {} };
        return { status: 200, latencyMs: 1, body: { version: v.version, payload: Object.fromEntries(Object.entries(v.payload).filter(([k]) => !body.fields || body.fields.includes(k))) } };
      }
      return { status: 404, latencyMs: 1, body: {} };
    },
  };
});

const ISSUER = 'https://kubernetes.default.svc.cluster.local';
const SA_SUBJECT = 'system:serviceaccount:orders:orders-api';

function jwk(pub: KeyObject, kid: string) {
  return { ...(pub.export({ format: 'jwk' }) as Record<string, unknown>), kid, use: 'sig', alg: 'RS256' };
}

/** A token as the Kubernetes API server issues it for a projected service account volume. */
function k8sToken(key: KeyObject, kid: string, over: Record<string, unknown> = {}) {
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: ISSUER,
    aud: ['token-vault'],
    sub: SA_SUBJECT,
    iat: now,
    nbf: now,
    exp: now + 3600,
    'kubernetes.io': { namespace: 'orders', serviceaccount: { name: 'orders-api', uid: 'a1b2' }, pod: { name: 'orders-api-7d9f', uid: 'c3d4' } },
    ...over,
  };
  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const input = `${enc({ alg: 'RS256', kid, typ: 'JWT' })}.${enc(claims)}`;
  return `${input}.${signData('sha256', Buffer.from(input), key).toString('base64url')}`;
}

suite('Secret policies and workload identity', () => {
  let m: {
    client: typeof import('../src/databases/client');
    seed: typeof import('../src/store/seed');
    repos: typeof import('../src/store/repos');
    crypto: typeof import('../src/lib/crypto');
    entities: typeof import('../src/entities');
    engine: typeof import('../src/services/policyEngine/engine');
    jwks: typeof import('../src/lib/workload-token');
    secrets: InstanceType<typeof import('../src/services/secretService/secretService.service').default>;
    access: InstanceType<typeof import('../src/services/secretAccessService/secretAccessService.service').default>;
    policies: InstanceType<typeof import('../src/services/policyService/policyService.service').default>;
    workload: InstanceType<typeof import('../src/services/workloadIdentityService/workloadIdentityService.service').default>;
  };
  let owner: any;
  let agentKey = '';
  const agentId = 'agt_github_assist01';
  let orders: { id: string };
  let cache: { id: string };
  const auth = () => `Bearer ${agentKey}`;
  const retrieve = (body: Record<string, unknown>, authorization = auth(), sourceIp = '127.0.0.1') => m.access.agentRetrieve({ authorization, sourceIp, body });
  const lastEvent = async (type?: string) => (await m.client.db.find(m.entities.AuditEventEntity, { where: { organizationId: m.seed.IDS.demoOrg, ...(type ? { eventType: type } : {}) }, order: { createdAt: 'DESC' }, take: 1 }))[0] as any;
  const policy = (over: Record<string, unknown>) =>
    m.policies.save(owner, {
      name: 'Secret policy',
      description: '',
      effect: 'DENY',
      target: 'secret',
      priority: 10,
      enabled: true,
      conditions: { agentSelector: { type: 'any' }, integrationSelector: { type: 'any' }, operations: ['*'], environment: 'any', timeWindow: null, sourceCidrs: [], arguments: [] },
      ...over,
    } as any);

  const k8s = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const other = generateKeyPairSync('rsa', { modulusLength: 2048 });
  let jwksServer: Server;
  let jwksUrl = '';
  let served: unknown = { keys: [] };

  beforeAll(async () => {
    await useTestDatabase(url!);
    process.env.WEBHOOK_SIGNING_SECRET ??= randomBytes(32).toString('base64url');
    process.env.AUDIT_SIGNING_KEY ??= randomBytes(32).toString('base64url');
    process.env.DB_POOL_MAX = '4';
    process.env.CMS_CATALOG_URL = '';
    process.env.WORKLOAD_JWKS_ALLOWED_HOSTS = '127.0.0.1,token.actions.githubusercontent.com';
    process.env.WORKLOAD_JWKS_ALLOW_PRIVATE = 'true';
    jwksServer = createServer((_req, res) => {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify(served));
    });
    await new Promise<void>((r) => jwksServer.listen(0, '127.0.0.1', r));
    jwksUrl = `http://127.0.0.1:${(jwksServer.address() as { port: number }).port}/openid/v1/jwks`;
    m = {
      client: await import('../src/databases/client'),
      seed: await import('../src/store/seed'),
      repos: await import('../src/store/repos'),
      crypto: await import('../src/lib/crypto'),
      entities: await import('../src/entities'),
      engine: await import('../src/services/policyEngine/engine'),
      jwks: await import('../src/lib/workload-token'),
      secrets: new (await import('../src/services/secretService/secretService.service')).default(),
      access: new (await import('../src/services/secretAccessService/secretAccessService.service')).default(),
      policies: new (await import('../src/services/policyService/policyService.service')).default(),
      workload: new (await import('../src/services/workloadIdentityService/workloadIdentityService.service')).default(),
    };
    await m.client.runMigrations();
    await m.seed.resetDatabase();
    const cred = m.crypto.generateAgentCredential();
    await m.repos.agentRepo.updateAgent(agentId, { credentialKeyId: cred.keyId, credentialHash: cred.hash });
    agentKey = cred.apiKey;
    owner = { user: { id: m.seed.IDS.owner, fullName: 'Avery Chen' }, org: { id: m.seed.IDS.demoOrg, name: 'Demo Organization' }, role: 'OWNER' };
    orders = await m.secrets.create(owner, { name: 'orders-db', typeKey: 'postgresql', project: 'shop', environment: 'production', tags: ['pci'], metadata: { host: 'db.internal' }, payload: { username: 'orders', password: 'orders-password-0001' } } as any);
    cache = await m.secrets.create(owner, { name: 'cache', typeKey: 'api-key', project: 'shop', environment: 'development', payload: { apiKey: 'cache-api-key-0123456789abcdef' } } as any);
    await m.access.create(owner, { agentId, selector: { project: 'shop' } });
  }, 60_000);
  afterAll(async () => {
    await m?.client.closeDatabase();
    await new Promise((r) => jwksServer?.close(r));
  });

  describe('secret policies', () => {
    it('are validated for their target, and kept apart from integration policies', async () => {
      await expect(policy({ effect: 'FILTER', responseFilter: { mask: ['email'], customPatterns: [], removeFields: [], promptInjection: 'off' } })).rejects.toMatchObject({ status: 400 });
      await expect(policy({ conditions: { agentSelector: { type: 'any' }, integrationSelector: { type: 'provider', value: 'github' }, operations: ['*'], environment: 'any' } })).rejects.toMatchObject({ status: 400 });
      await expect(policy({ conditions: { agentSelector: { type: 'any' }, integrationSelector: { type: 'any' }, operations: ['github.issues.create'], environment: 'any' } })).rejects.toMatchObject({ status: 400 });
      await expect(policy({ conditions: { agentSelector: { type: 'any' }, integrationSelector: { type: 'any' }, operations: ['*'], environment: 'any', arguments: [{ field: 'input.title', op: 'equals', value: 'x' }] } })).rejects.toMatchObject({ status: 400 });
      // An integration policy cannot use secret fields or operations.
      await expect(policy({ target: 'integration', conditions: { agentSelector: { type: 'any' }, integrationSelector: { type: 'any' }, operations: ['secret.retrieve'], environment: 'any' } })).rejects.toMatchObject({ status: 400 });
      await expect(policy({ target: 'integration', conditions: { agentSelector: { type: 'any' }, integrationSelector: { type: 'any' }, operations: ['*'], environment: 'any', arguments: [{ field: 'secret.project', op: 'equals', value: 'x' }] } })).rejects.toMatchObject({ status: 400 });

      const p = (await policy({ name: 'Never anything (disabled)', enabled: false })).policy;
      expect(p.target).toBe('secret');
      await expect(m.policies.save(owner, { ...p, target: 'integration' } as any)).rejects.toMatchObject({ status: 400 });
      expect((await m.policies.list(m.seed.IDS.demoOrg, { target: 'secret' })).items.map((x) => x.id)).toEqual([p.id]);
      expect((await m.policies.list(m.seed.IDS.demoOrg, { target: 'integration' })).items.map((x) => x.id)).not.toContain(p.id);
      // The broker never sees secret policies.
      expect((await m.repos.policyRepo.listPolicies(m.seed.IDS.demoOrg)).map((x) => x.id)).not.toContain(p.id);
      // A disabled policy changes nothing.
      expect((await retrieve({ secret_id: orders.id })).status).toBe(200);
    });

    it('Deny: conditions on the secret and request decide, and the denial is audited with the policy', async () => {
      const deny = (
        await policy({
          name: 'No PCI values outside deploys',
          conditions: { agentSelector: { type: 'any' }, integrationSelector: { type: 'any' }, operations: ['secret.retrieve'], environment: 'production', arguments: [{ field: 'secret.tags', op: 'equals', value: 'pci' }, { field: 'request.reason', op: 'not_contains', value: 'deploy' }] },
        })
      ).policy;
      await expect(retrieve({ secret_id: orders.id, reason: 'debugging' })).rejects.toMatchObject({ status: 403, code: 'POLICY_DENIED' });
      expect(await lastEvent('secret.access_denied')).toMatchObject({ outcome: 'DENIED', metadata: { reasonCode: 'POLICY_DENIED', policyId: deny.id, policyName: 'No PCI values outside deploys' } });
      // The reason makes the rule not hold; another environment is not covered.
      expect((await retrieve({ secret_id: orders.id, reason: 'deploy v2' })).status).toBe(200);
      expect((await retrieve({ secret_id: cache.id, reason: 'debugging' })).status).toBe(200);
      // Outside the time window the policy does not apply.
      const h = new Date().getUTCHours();
      await m.policies.save(owner, { ...deny, conditions: { ...deny.conditions, timeWindow: { startHour: (h + 2) % 24, endHour: (h + 3) % 24 } } } as any);
      expect((await retrieve({ secret_id: orders.id, reason: 'debugging' })).status).toBe(200);
      await m.policies.save(owner, { ...deny, enabled: false } as any);
    });

    it('Require approval holds the exact request for a human; Allow policies are recorded', async () => {
      const hold = (await policy({ name: 'Production needs a second person', effect: 'REQUIRE_APPROVAL', conditions: { agentSelector: { type: 'agent', value: agentId }, integrationSelector: { type: 'any' }, operations: ['secret.retrieve', 'secret.lease'], environment: 'production' } })).policy;
      const allow = (await policy({ name: 'Shop secrets are expected', effect: 'ALLOW', priority: 20, conditions: { agentSelector: { type: 'any' }, integrationSelector: { type: 'any' }, operations: ['*'], environment: 'any', arguments: [{ field: 'secret.project', op: 'equals', value: 'shop' }] } })).policy;
      const readsBefore = vault.reads;
      const held = await retrieve({ secret_id: orders.id, reason: 'migration' });
      expect(held).toMatchObject({ status: 202, body: { decision_code: 'APPROVAL_REQUIRED' } });
      expect((held.body as any).reason).toContain('Production needs a second person');
      expect(vault.reads).toBe(readsBefore);
      const approvalId = (held.body as any).approval_id;
      expect((await m.access.listApprovals(m.seed.IDS.demoOrg, { status: 'PENDING' })).items.find((a) => a.id === approvalId)).toMatchObject({ policy: { id: hold.id, name: 'Production needs a second person' } });
      await m.access.decide(owner, { id: approvalId }, 'APPROVED');
      const ok = await retrieve({ secret_id: orders.id, reason: 'migration', approval_id: approvalId });
      expect(ok.status).toBe(200);
      expect((await lastEvent('secret.retrieved')).metadata).toMatchObject({ approvalId, allowPolicies: [{ id: allow.id, name: allow.name }] });
      // Development secrets are not held.
      expect((await retrieve({ secret_id: cache.id })).status).toBe(200);
      await m.policies.save(owner, { ...hold, enabled: false } as any);
    });

    it('the engine: integration requests never match secret policies', () => {
      const p = { id: 'pol_x', organizationId: 'o', name: 'deny all secrets', description: '', effect: 'DENY', target: 'secret', priority: 1, enabled: true, conditions: { agentSelector: { type: 'any' }, integrationSelector: { type: 'any' }, operations: ['*'], environment: 'any' }, createdAt: '', updatedAt: '' } as any;
      const d = m.engine.secretPolicyDecision([p], { agent: { id: 'a', agentType: 'SERVICE' }, operation: 'sign', secret: { name: 'k', project: 'p', workspace: 'w', environment: 'production', typeKey: 'hmac-secret', category: 'crypto', tags: [] }, request: { reason: '', version: null, fields: [] }, sourceIp: '10.0.0.1', now: Date.now() });
      expect(d.deny).toEqual({ id: 'pol_x', name: 'deny all secrets' });
      expect(m.engine.secretPolicyDecision([{ ...p, target: 'integration' }], { agent: { id: 'a', agentType: 'SERVICE' }, operation: 'sign', secret: { name: 'k', project: 'p', workspace: 'w', environment: 'production', typeKey: 'hmac-secret', category: 'crypto', tags: [] }, request: { reason: '', version: null, fields: [] }, sourceIp: '10.0.0.1', now: Date.now() }).deny).toBeNull();
    });
  });

  describe('workload identity', () => {
    let identityId = '';
    const save = (over: Record<string, unknown> = {}) =>
      m.workload.save(owner, { name: 'Production cluster', kind: 'kubernetes', issuer: ISSUER, audience: 'token-vault', jwks: JSON.stringify({ keys: [jwk(k8s.publicKey, 'k1')] }), bindings: [{ agentId, subject: SA_SUBJECT, claims: { 'kubernetes.io.namespace': 'orders' } }], ...over } as any);

    it('validates keys, addresses and bindings', async () => {
      await expect(save({ jwks: JSON.stringify({ keys: [k8s.privateKey.export({ format: 'jwk' })] }) })).rejects.toMatchObject({ status: 400 });
      await expect(save({ jwks: null, jwksUrl: 'https://evil.example/jwks' })).rejects.toMatchObject({ status: 400 });
      await expect(save({ jwksUrl: jwksUrl })).rejects.toMatchObject({ status: 400 }); // both
      await expect(save({ bindings: [{ agentId, subject: '*', claims: {} }] })).rejects.toMatchObject({ status: 400 });
      await expect(save({ bindings: [{ agentId: 'agt_nope', subject: SA_SUBJECT }] })).rejects.toMatchObject({ status: 400 });
      const { identity, created } = await save();
      expect(created).toBe(true);
      identityId = identity.id;
      expect(await lastEvent('workload_identity.created')).toMatchObject({ severity: 'warning' });
      await expect(save()).rejects.toMatchObject({ status: 409 }); // same issuer and audience
    });

    it('a service account token signs in as the bound agent, and the session works like its key', async () => {
      const r = await m.workload.login({ body: { token: k8sToken(k8s.privateKey, 'k1') }, sourceIp: '10.2.0.5' });
      expect(r).toMatchObject({ token_type: 'Bearer', agent_id: agentId, identity_id: identityId, subject: SA_SUBJECT });
      expect(r.access_token).toMatch(/^tvws_[0-9a-f]{12}_/);
      expect(r.expires_in).toBeGreaterThan(800);
      expect(r.expires_in).toBeLessThanOrEqual(900);
      expect(await lastEvent('workload.login')).toMatchObject({ actorType: 'AGENT', actorId: agentId, metadata: { identityId, subject: SA_SUBJECT, sourceIp: '10.2.0.5' } });

      const got = await retrieve({ secret_id: cache.id }, `Bearer ${r.access_token}`);
      expect(got).toMatchObject({ status: 200, body: { payload: { apiKey: 'cache-api-key-0123456789abcdef' } } });
      expect((await m.access.agentList(`Bearer ${r.access_token}`)).items.length).toBeGreaterThan(0);
      expect((await m.workload.sessions(m.seed.IDS.demoOrg, identityId)).items).toEqual([expect.objectContaining({ agent: { id: agentId, name: 'GitHub Assistant' }, subject: SA_SUBJECT, sourceIp: '10.2.0.5' })]);
      // A tampered session credential is refused.
      await expect(retrieve({ secret_id: cache.id }, `Bearer ${r.access_token.slice(0, -2)}xx`)).rejects.toMatchObject({ status: 401 });
    });

    it('refuses tokens that are forged, for someone else, expired, too long-lived or not bound', async () => {
      const login = (token: string, extra: Record<string, unknown> = {}) => m.workload.login({ body: { token, ...extra }, sourceIp: '10.2.0.6' });
      await expect(login('not-a-jwt')).rejects.toMatchObject({ status: 401, code: 'WORKLOAD_TOKEN_INVALID' });
      await expect(login(k8sToken(other.privateKey, 'k1'))).rejects.toMatchObject({ status: 401, code: 'WORKLOAD_TOKEN_INVALID' });
      expect(await lastEvent('workload.login_failed')).toMatchObject({ outcome: 'DENIED', metadata: { reasonCode: 'WORKLOAD_TOKEN_INVALID' } });
      await expect(login(k8sToken(k8s.privateKey, 'k1', { aud: ['https://kubernetes.default.svc'] }))).rejects.toMatchObject({ status: 401 });
      await expect(login(k8sToken(k8s.privateKey, 'k1', { iss: 'https://other.example' }))).rejects.toMatchObject({ status: 401 });
      const past = Math.floor(Date.now() / 1000) - 7200;
      await expect(login(k8sToken(k8s.privateKey, 'k1', { iat: past, nbf: past, exp: past + 600 }))).rejects.toMatchObject({ status: 401 });
      await expect(login(k8sToken(k8s.privateKey, 'k1', { exp: Math.floor(Date.now() / 1000) + 9 * 86_400 }))).rejects.toMatchObject({ status: 401 });
      await expect(login(k8sToken(k8s.privateKey, 'k1', { exp: undefined }))).rejects.toMatchObject({ status: 401 });
      await expect(login(k8sToken(k8s.privateKey, 'k1', { sub: 'system:serviceaccount:orders:other' }))).rejects.toMatchObject({ status: 403, code: 'WORKLOAD_NOT_BOUND' });
      await expect(login(k8sToken(k8s.privateKey, 'k1', { 'kubernetes.io': { namespace: 'staging' } }))).rejects.toMatchObject({ status: 403, code: 'WORKLOAD_NOT_BOUND' });
      await expect(login(k8sToken(k8s.privateKey, 'k1'), { agent_id: 'agt_release_notes01' })).rejects.toMatchObject({ status: 403, code: 'WORKLOAD_NOT_BOUND' });
      // A disabled agent cannot sign in.
      await m.repos.agentRepo.updateAgent(agentId, { status: 'DISABLED' } as any);
      await expect(login(k8sToken(k8s.privateKey, 'k1'))).rejects.toMatchObject({ status: 403, code: 'AGENT_DISABLED' });
      await m.repos.agentRepo.updateAgent(agentId, { status: 'ACTIVE' } as any);
    });

    it('checks a token for the console without signing in', async () => {
      expect(await m.workload.testToken(m.seed.IDS.demoOrg, identityId, k8sToken(k8s.privateKey, 'k1'))).toMatchObject({ valid: true, subject: SA_SUBJECT, agents: [{ id: agentId, name: 'GitHub Assistant' }] });
      expect(await m.workload.testToken(m.seed.IDS.demoOrg, identityId, k8sToken(other.privateKey, 'k1'))).toMatchObject({ valid: false });
    });

    it('changing the bindings ends the identity’s sessions; disabling it refuses logins', async () => {
      const r = await m.workload.login({ body: { token: k8sToken(k8s.privateKey, 'k1') }, sourceIp: '10.2.0.7' });
      const identity = (await m.workload.list(m.seed.IDS.demoOrg)).items.find((i) => i.id === identityId)!;
      expect(identity.activeSessions).toBeGreaterThan(0);
      await m.workload.save(owner, { ...identity, bindings: [{ agentId, subject: 'system:serviceaccount:orders:*', claims: {} }] } as any);
      expect(await lastEvent('workload_identity.updated')).toMatchObject({ severity: 'warning', metadata: { sessionsEnded: expect.any(Number) } });
      await expect(retrieve({ secret_id: cache.id }, `Bearer ${r.access_token}`)).rejects.toMatchObject({ status: 401 });
      // The new wildcard binding admits the same service account.
      const again = await m.workload.login({ body: { token: k8sToken(k8s.privateKey, 'k1') }, sourceIp: '10.2.0.7' });
      expect(again.agent_id).toBe(agentId);
      await m.workload.save(owner, { ...identity, bindings: [{ agentId, subject: 'system:serviceaccount:orders:*', claims: {} }], enabled: false } as any);
      await expect(retrieve({ secret_id: cache.id }, `Bearer ${again.access_token}`)).rejects.toMatchObject({ status: 401 });
      await expect(m.workload.login({ body: { token: k8sToken(k8s.privateKey, 'k1') }, sourceIp: '10.2.0.7' })).rejects.toMatchObject({ status: 401 });
      await m.workload.remove(owner, identityId);
    });

    it('fetches keys from a JWKS address, follows a key rotation and keeps the last good keys', async () => {
      served = { keys: [jwk(k8s.publicKey, 'k1')] };
      const { identity } = await m.workload.save(owner, { name: 'GitHub Actions (test)', kind: 'github_actions', issuer: ISSUER, audience: 'token-vault', jwks: null, jwksUrl, bindings: [{ agentId, subject: SA_SUBJECT, claims: {} }] } as any);
      expect((await m.workload.login({ body: { token: k8sToken(k8s.privateKey, 'k1') }, sourceIp: '10.2.0.8' })).agent_id).toBe(agentId);
      // The issuer rotates to a new key: a token with the new kid refetches (once the cache allows).
      served = { keys: [jwk(other.publicKey, 'k2')] };
      m.jwks.clearJwksCache();
      expect((await m.workload.login({ body: { token: k8sToken(other.privateKey, 'k2') }, sourceIp: '10.2.0.8' })).agent_id).toBe(agentId);
      // The issuer is unreachable: the cached keys still work.
      served = 'not json';
      expect((await m.workload.login({ body: { token: k8sToken(other.privateKey, 'k2') }, sourceIp: '10.2.0.8' })).agent_id).toBe(agentId);
      await m.workload.remove(owner, identity.id);
    });
  });
});
