import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { randomBytes, randomUUID, X509Certificate } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import mysql from 'mysql2/promise';
import { CreateHostedZoneCommand, ListResourceRecordSetsCommand, Route53Client } from '@aws-sdk/client-route-53';
import { testLeaf } from './helpers/x509';

/**
 * Phase 7 on the customer webhook, against real servers:
 *  - MySQL (MYSQL_TEST_URL, an administrative login): dynamic users per lease, provider rotation;
 *  - Vault PKI (VAULT_TEST_ADDR + VAULT_TEST_TOKEN): a renewal signed by a PKI role;
 *  - ACME (ACME_TEST_DIRECTORY, Pebble; NODE_EXTRA_CA_CERTS trusting its root): a renewal issued
 *    after DNS-01 records made through a stand-in Cloudflare API, and through Route 53 on
 *    LocalStack (KMS_TEST_ENDPOINT).
 * Each part is skipped without its server. Needs WEBHOOK_TEST_DATABASE_URL.
 */
const url = process.env.WEBHOOK_TEST_DATABASE_URL;
const mysqlUrl = process.env.MYSQL_TEST_URL;
const vaultAddr = process.env.VAULT_TEST_ADDR;
const acmeDir = process.env.ACME_TEST_DIRECTORY;
const awsEndpoint = process.env.KMS_TEST_ENDPOINT;
const suite = url ? describe : describe.skip;

suite('MySQL engines and external certificate issuers', () => {
  const signingSecret = randomBytes(32).toString('base64url');
  let server: Server;
  let cf: Server;
  let base = '';
  const cfRecords = new Map<string, { name: string; content: string }>();
  const cfLog: string[] = [];
  let m: { client: typeof import('../src/db/client'); store: typeof import('../src/store/credential-store'); sig: typeof import('../src/security/signature') };
  let n = 0;

  async function call(path: string, body: unknown) {
    const raw = JSON.stringify(body);
    const ts = String(Date.now());
    const nonce = randomUUID();
    const res = await fetch(base + path, { method: 'POST', headers: { 'content-type': 'application/json', 'x-tv-timestamp': ts, 'x-tv-nonce': nonce, 'x-tv-signature': m.sig.hmacHex(signingSecret, m.sig.canonicalString('POST', path, ts, nonce, raw)) }, body: raw });
    return { status: res.status, body: (await res.json()) as any };
  }
  const store = (type_key: string, payload: object, secret_id = `sec_is${++n}x`) => call('/internal/v1/secrets/store', { org_id: 'org_i', secret_id, version: 1, type_key, payload });
  /** A self-signed certificate stored as a secret, then a renewal request for it. */
  async function renewal(cn: string, secret_id: string) {
    const leaf = await testLeaf(`CN=${cn}`, { dns: [cn] });
    const stored = (await store('tls-certificate', { certificate: leaf.certificate, privateKey: leaf.privateKey }, secret_id)).body;
    const request_id = `crq_${randomBytes(6).toString('hex')}`;
    const req = await call('/internal/v1/secrets/certificate/request', { org_id: 'org_i', secret_id, value_ref: stored.value_ref, request_id });
    expect(req.status, JSON.stringify(req.body)).toBe(201);
    return { request_id, request_ref: req.body.request_ref as string, csr: req.body.csr as string };
  }

  beforeAll(async () => {
    // A stand-in for the Cloudflare API: one zone, TXT records kept in memory.
    cf = createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        cfLog.push(`${req.method} ${req.url}`);
        res.setHeader('content-type', 'application/json');
        if (req.headers.authorization !== 'Bearer cf-test-token') return void res.writeHead(403).end(JSON.stringify({ success: false, errors: [{ message: 'bad token' }] }));
        const u = new URL(req.url!, 'http://x');
        if (req.method === 'GET' && u.pathname === '/zones') return void res.end(JSON.stringify({ success: true, result: u.searchParams.get('name') === 'example.test' ? [{ id: 'zone1' }] : [] }));
        if (req.method === 'POST' && u.pathname === '/zones/zone1/dns_records') {
          const id = `rec${cfRecords.size + 1}${randomBytes(2).toString('hex')}`;
          cfRecords.set(id, JSON.parse(body));
          return void res.end(JSON.stringify({ success: true, result: { id } }));
        }
        if (req.method === 'DELETE' && u.pathname.startsWith('/zones/zone1/dns_records/')) {
          cfRecords.delete(u.pathname.split('/').pop()!);
          return void res.end(JSON.stringify({ success: true, result: {} }));
        }
        res.writeHead(404).end(JSON.stringify({ success: false }));
      });
    });
    await new Promise<void>((r) => cf.listen(0, '127.0.0.1', r));

    const hosts = ['127.0.0.1:' + ((cf.address() as AddressInfo).port)];
    if (mysqlUrl) hosts.push(`${new URL(mysqlUrl).hostname}:${new URL(mysqlUrl).port || 3306}`);
    if (vaultAddr) hosts.push(`${new URL(vaultAddr).hostname}:${new URL(vaultAddr).port || 80}`);
    if (acmeDir) hosts.push(`${new URL(acmeDir).hostname}:${new URL(acmeDir).port || 443}`);
    process.env.PROVIDER_ALLOWED_HOSTS = hosts.join(',');
    process.env.CLOUDFLARE_API_URL = `http://127.0.0.1:${(cf.address() as AddressInfo).port}`;
    process.env.ACME_DNS_PROPAGATION_TIMEOUT = '0'; // the stand-in zones are not in public DNS
    if (awsEndpoint) process.env.AWS_ROUTE53_ENDPOINT = awsEndpoint;
    process.env.WEBHOOK_DATABASE_URL = url;
    process.env.VAULT_ENCRYPTION_KEY = randomBytes(32).toString('base64');
    process.env.WEBHOOK_SIGNING_SECRET = signingSecret;
    process.env.SEED_MODE = 'reset';
    process.env.CMS_CATALOG_URL = '';
    m = { client: await import('../src/db/client'), store: await import('../src/store/credential-store'), sig: await import('../src/security/signature') };
    await m.client.runMigrations();
    await m.store.initStore();
    const express = (await import('express')).default;
    const { buildRouter } = await import('../src/routes');
    const app = express();
    app.use(buildRouter());
    server = app.listen(0);
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }, 60_000);

  afterAll(async () => {
    server?.close();
    cf?.close();
    await m?.client.closeDatabase();
  });

  (mysqlUrl ? it : it.skip)('MySQL: a user per lease with its grants, dropped when the lease ends; the admin password rotates and is checked', async () => {
    const u = new URL(mysqlUrl!);
    const admin = { host: u.hostname, port: Number(u.port || 3306), username: decodeURIComponent(u.username), password: decodeURIComponent(u.password), database: u.pathname.slice(1) };
    const login = async (user: string, password: string) => {
      const c = await mysql.createConnection({ host: admin.host, port: admin.port, user, password, database: admin.database, connectTimeout: 3000 });
      try {
        const [rows] = await c.query<mysql.RowDataPacket[]>('SELECT CURRENT_USER() AS who');
        return String(rows[0]!.who);
      } finally {
        await c.end();
      }
    };
    const dyn = (await store('mysql-dynamic', { ...admin, creationStatements: `GRANT SELECT ON ${admin.database}.* TO {{name}}` }, 'sec_mydyn1')).body;
    expect((await call('/internal/v1/secrets/provider-check', { org_id: 'org_i', secret_id: 'sec_mydyn1', value_ref: dyn.value_ref })).body).toMatchObject({ ok: true, detail: expect.stringContaining(admin.username) });
    const lease = await call('/internal/v1/secrets/lease', { org_id: 'org_i', secret_id: 'sec_mydyn1', value_ref: dyn.value_ref, lease_id: 'lse_mysql0001', expires_at: new Date(Date.now() + 600_000).toISOString() });
    expect(lease.status, JSON.stringify(lease.body)).toBe(201);
    expect(lease.body).toMatchObject({ username: 'tv_lse_mysql0001', renewable: true, credentials: { host: admin.host, port: String(admin.port) } });
    expect(await login(lease.body.username, lease.body.credentials.password)).toBe('tv_lse_mysql0001@%');
    expect((await call('/internal/v1/secrets/lease/renew', { org_id: 'org_i', secret_id: 'sec_mydyn1', value_ref: dyn.value_ref, lease_id: 'lse_mysql0001', username: lease.body.username, expires_at: new Date(Date.now() + 1_200_000).toISOString() })).status).toBe(200);
    expect((await call('/internal/v1/secrets/lease/revoke', { org_id: 'org_i', secret_id: 'sec_mydyn1', value_ref: dyn.value_ref, lease_id: 'lse_mysql0001', username: lease.body.username })).body).toEqual({ revoked: true });
    await expect(login(lease.body.username, lease.body.credentials.password)).rejects.toThrow();
    // A bad grant leaves no user behind.
    const bad = (await store('mysql-dynamic', { ...admin, creationStatements: 'GRANT NONSENSE TO {{name}}' }, 'sec_mydyn2')).body;
    expect((await call('/internal/v1/secrets/lease', { org_id: 'org_i', secret_id: 'sec_mydyn2', value_ref: bad.value_ref, lease_id: 'lse_mysql0002', expires_at: new Date(Date.now() + 600_000).toISOString() })).body.error.code).toBe('PROVIDER_SQL_ERROR');
    const root = await mysql.createConnection({ host: admin.host, port: admin.port, user: admin.username, password: admin.password });
    try {
      const [left] = await root.query<mysql.RowDataPacket[]>(`SELECT 1 FROM mysql.user WHERE User = 'tv_lse_mysql0002'`);
      expect(left).toHaveLength(0);
      // Provider rotation of a static login.
      await root.query(`DROP USER IF EXISTS 'tv_rot_test'@'%'`);
      await root.query(`CREATE USER 'tv_rot_test'@'%' IDENTIFIED BY 'first-password-123'`);
      await root.query(`GRANT SELECT ON ${admin.database}.* TO 'tv_rot_test'@'%'`);
    } finally {
      await root.end();
    }
    const stat = (await store('mysql', { username: 'tv_rot_test', password: 'first-password-123' }, 'sec_mystat1')).body;
    const rotated = await call('/internal/v1/secrets/provider-rotate', { org_id: 'org_i', secret_id: 'sec_mystat1', from_ref: stat.value_ref, version: 2, connection: { host: admin.host, port: admin.port, database: admin.database } });
    expect(rotated.status, JSON.stringify(rotated.body)).toBe(201);
    await expect(login('tv_rot_test', 'first-password-123')).rejects.toThrow();
    const v2 = (await call('/internal/v1/secrets/read', { org_id: 'org_i', secret_id: 'sec_mystat1', value_ref: rotated.body.value_ref })).body.payload;
    expect(await login('tv_rot_test', v2.password)).toBe('tv_rot_test@%');
  }, 60_000);

  (vaultAddr ? it : it.skip)('Vault PKI: a PKI role signs the renewal; the CA key never leaves Vault', async () => {
    const token = process.env.VAULT_TEST_TOKEN ?? '';
    const mount = `pki-tv-${randomBytes(3).toString('hex')}`;
    const vault = (path: string, body: object) => fetch(`${vaultAddr}/v1/${path}`, { method: 'POST', headers: { 'x-vault-token': token }, body: JSON.stringify(body) });
    expect((await vault(`sys/mounts/${mount}`, { type: 'pki', config: { max_lease_ttl: '87600h' } })).status).toBeLessThan(300);
    expect((await vault(`${mount}/root/generate/internal`, { common_name: 'Vault Test Root', ttl: '87600h' })).status).toBeLessThan(300);
    expect((await vault(`${mount}/roles/web`, { allowed_domains: 'example.test', allow_subdomains: true, max_ttl: '2160h', key_type: 'any' })).status).toBeLessThan(300);
    const issuer = (await store('vault-pki-issuer', { address: vaultAddr, mount, role: 'web', token }, 'sec_vpki1')).body;
    const r = await renewal('api.example.test', 'sec_tlsv1');
    const done = await call('/internal/v1/secrets/certificate/complete', { org_id: 'org_i', secret_id: 'sec_tlsv1', type_key: 'tls-certificate', request_id: r.request_id, request_ref: r.request_ref, version: 2, issuer: { secret_id: 'sec_vpki1', value_ref: issuer.value_ref }, validity_days: 30 });
    expect(done.status, JSON.stringify(done.body)).toBe(201);
    expect(done.body.certificate).toMatchObject({ commonName: 'api.example.test', issuer: 'CN=Vault Test Root', privateKey: 'matches', chainValid: true });
    expect(Date.parse(done.body.certificate.notAfter)).toBeLessThan(Date.now() + 31 * 86_400_000);
  }, 60_000);

  (acmeDir ? it : it.skip)('ACME: Pebble issues after DNS-01 through Cloudflare; the records are removed; an account key is made when none is given', async () => {
    const acct = await store('acme-account', { directoryUrl: acmeDir, email: 'certs@example.test', dnsProvider: 'cloudflare', cloudflareApiToken: 'cf-test-token' }, 'sec_acme1');
    expect(acct.status, JSON.stringify(acct.body)).toBe(201);
    expect(acct.body.summary.accountKey).not.toContain('PRIVATE KEY');
    const r = await renewal('shop.example.test', 'sec_tlsa1');
    const done = await call('/internal/v1/secrets/certificate/complete', { org_id: 'org_i', secret_id: 'sec_tlsa1', type_key: 'tls-certificate', request_id: r.request_id, request_ref: r.request_ref, version: 2, issuer: { secret_id: 'sec_acme1', value_ref: acct.body.value_ref } });
    expect(done.status, JSON.stringify(done.body)).toBe(201);
    expect(done.body.certificate).toMatchObject({ subjectAltNames: ['DNS:shop.example.test'], privateKey: 'matches', issuer: expect.stringContaining('Pebble') });
    expect(cfLog).toEqual(expect.arrayContaining([expect.stringMatching(/^POST \/zones\/zone1\/dns_records/), expect.stringMatching(/^DELETE \/zones\/zone1\/dns_records\//)]));
    expect(cfRecords.size).toBe(0);
    // A token the DNS provider refuses is reported as such (and the order is not finished).
    const bad = (await store('acme-account', { directoryUrl: acmeDir, dnsProvider: 'cloudflare', cloudflareApiToken: 'wrong' }, 'sec_acme2')).body;
    const r2 = await renewal('www.example.test', 'sec_tlsa2');
    expect((await call('/internal/v1/secrets/certificate/complete', { org_id: 'org_i', secret_id: 'sec_tlsa2', type_key: 'tls-certificate', request_id: r2.request_id, request_ref: r2.request_ref, version: 2, issuer: { secret_id: 'sec_acme2', value_ref: bad.value_ref } })).body.error.code).toBe('PROVIDER_AUTH_FAILED');
  }, 120_000);

  (acmeDir && awsEndpoint ? it : it.skip)('ACME with DNS-01 through Route 53 (LocalStack); the record is removed afterwards', async () => {
    const r53 = new Route53Client({ region: 'us-east-1', endpoint: awsEndpoint, credentials: { accessKeyId: 'test', secretAccessKey: 'test' } });
    const zone = (await r53.send(new CreateHostedZoneCommand({ Name: 'route53.example.test', CallerReference: randomUUID() }))).HostedZone!.Id!.replace('/hostedzone/', '');
    const acct = (await store('acme-account', { directoryUrl: acmeDir, dnsProvider: 'route53', awsAccessKeyId: 'AKIAIOSFODNN7EXAMPLE', awsSecretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' }, 'sec_acme3')).body;
    const r = await renewal('app.route53.example.test', 'sec_tlsa3');
    const done = await call('/internal/v1/secrets/certificate/complete', { org_id: 'org_i', secret_id: 'sec_tlsa3', type_key: 'tls-certificate', request_id: r.request_id, request_ref: r.request_ref, version: 2, issuer: { secret_id: 'sec_acme3', value_ref: acct.value_ref } });
    expect(done.status, JSON.stringify(done.body)).toBe(201);
    expect(new X509Certificate((await call('/internal/v1/secrets/read', { org_id: 'org_i', secret_id: 'sec_tlsa3', value_ref: done.body.value_ref })).body.payload.certificate).subjectAltName).toBe('DNS:app.route53.example.test');
    const sets = (await r53.send(new ListResourceRecordSetsCommand({ HostedZoneId: zone }))).ResourceRecordSets ?? [];
    expect(sets.filter((s) => s.Type === 'TXT')).toHaveLength(0);
  }, 120_000);
});
