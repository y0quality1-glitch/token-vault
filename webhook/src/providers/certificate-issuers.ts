import 'reflect-metadata';
import * as x509 from '@peculiar/x509';
import { createHash, createHmac, createPrivateKey, generateKeyPairSync, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { ChangeResourceRecordSetsCommand, ListHostedZonesByNameCommand, Route53Client } from '@aws-sdk/client-route-53';
import type { SecretPayload } from '@token-vault/shared';
import { config } from '../config';
import { CertificateError } from './certificates';
import { ProviderError, hostAllowed } from './secret-engines';

/**
 * Certificate issuers outside the webhook (Secret Management phase 7, spec 4.9.3 F):
 *  - Vault PKI: a role signs the renewal's CSR (pki/sign/<role>); the CA key stays in Vault;
 *  - ACME (RFC 8555, e.g. Let's Encrypt): the account orders a certificate for the CSR's DNS
 *    names, proves each with a DNS-01 TXT record created through Route 53 or Cloudflare, and
 *    finalizes with the CSR. The records are removed afterwards.
 * Vault and ACME directory addresses come from the secret, so they must be on
 * PROVIDER_ALLOWED_HOSTS; the DNS APIs are fixed (or set by the operator). Nothing here logs a
 * token, a key or a challenge value.
 */

const b64url = (b: Buffer | string) => Buffer.from(b).toString('base64url');

function allowedUrl(raw: unknown, what: string): URL {
  let u: URL;
  try {
    u = new URL(String(raw));
  } catch {
    throw new CertificateError('CERTIFICATE_ISSUER_INVALID', `The ${what} is not a URL`);
  }
  const port = Number(u.port) || (u.protocol === 'https:' ? 443 : 80);
  if (!hostAllowed(u.hostname, port)) throw new ProviderError('PROVIDER_HOST_NOT_ALLOWED', `This webhook may not connect to ${u.hostname}:${port} (add it to PROVIDER_ALLOWED_HOSTS)`);
  return u;
}

/** The DNS names of a CSR (subject alternative names, or the common name without any). */
export function csrDnsNames(csrPem: string): { dns: string[]; other: string[] } {
  const csr = new x509.Pkcs10CertificateRequest(csrPem);
  const san = csr.getExtension('2.5.29.17') as x509.SubjectAlternativeNameExtension | null;
  const names = san ? san.names.toJSON() : [];
  const dns = names.filter((n) => n.type === 'dns').map((n) => n.value.toLowerCase());
  const other = names.filter((n) => n.type !== 'dns').map((n) => `${n.type}:${n.value}`);
  if (!dns.length && !san) {
    const cn = /(?:^|,\s*)CN=([^,]+)/.exec(csr.subject)?.[1];
    if (cn) dns.push(cn.toLowerCase());
  }
  return { dns: [...new Set(dns)], other };
}

const splitPem = (text: string) => text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];

// ── Vault PKI ───────────────────────────────────────────────────────

export async function issueWithVaultPki(csrPem: string, p: SecretPayload, days: number): Promise<{ certificate: string; chain: string }> {
  const base = allowedUrl(p.address, 'Vault address');
  const mount = String(p.mount || 'pki');
  let res: Response;
  try {
    res = await fetch(`${base.origin}/v1/${mount}/sign/${encodeURIComponent(String(p.role))}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-vault-token': String(p.token ?? ''), ...(p.namespace ? { 'x-vault-namespace': String(p.namespace) } : {}) },
      body: JSON.stringify({ csr: csrPem, ttl: `${days * 24}h`, format: 'pem' }),
      signal: AbortSignal.timeout(10_000),
      redirect: 'error',
    });
  } catch {
    throw new ProviderError('PROVIDER_UNAVAILABLE', `Vault at ${base.host} could not be reached`, true);
  }
  const json = (await res.json().catch(() => ({}))) as { data?: { certificate?: string; issuing_ca?: string; ca_chain?: string[] }; errors?: string[] };
  if (res.status === 403) throw new ProviderError('PROVIDER_AUTH_FAILED', 'Vault refused the stored token for this PKI role');
  if (res.status >= 500 || res.status === 429) throw new ProviderError('PROVIDER_UNAVAILABLE', `Vault could not sign (HTTP ${res.status})`, true);
  if (!res.ok || !json.data?.certificate) throw new CertificateError('CERTIFICATE_ISSUER_INVALID', `Vault refused to sign${json.errors?.[0] ? `: ${String(json.errors[0]).replace(/\s+/g, ' ').slice(0, 160)}` : ''}`);
  const chain = json.data.ca_chain?.length ? json.data.ca_chain : json.data.issuing_ca ? [json.data.issuing_ca] : [];
  return { certificate: json.data.certificate, chain: chain.join('\n') };
}

// ── DNS providers for DNS-01 ───────────────────────────────────────

interface DnsRecord {
  remove(): Promise<void>;
}

interface DnsProvider {
  createTxt(name: string, value: string): Promise<DnsRecord>;
}

function cloudflare(token: string): DnsProvider {
  const api = config.cloudflareApiUrl.replace(/\/+$/, '');
  const call = async (method: string, path: string, body?: unknown) => {
    let res: Response;
    try {
      res = await fetch(`${api}${path}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(10_000) });
    } catch {
      throw new ProviderError('PROVIDER_UNAVAILABLE', 'Cloudflare could not be reached', true);
    }
    const json = (await res.json().catch(() => ({}))) as { success?: boolean; result?: any; errors?: { message?: string }[] };
    if (res.status === 401 || res.status === 403) throw new ProviderError('PROVIDER_AUTH_FAILED', 'Cloudflare refused the stored API token');
    if (res.status >= 500 || res.status === 429) throw new ProviderError('PROVIDER_UNAVAILABLE', `Cloudflare could not answer (HTTP ${res.status})`, true);
    if (!res.ok || json.success === false) throw new CertificateError('CERTIFICATE_ISSUER_INVALID', `Cloudflare refused: ${json.errors?.[0]?.message?.slice(0, 120) ?? `HTTP ${res.status}`}`);
    return json.result;
  };
  return {
    async createTxt(name, value) {
      // The zone: the longest suffix of the name Cloudflare knows.
      const labels = name.split('.');
      let zoneId: string | null = null;
      for (let i = 1; i < labels.length - 1 && !zoneId; i++) {
        const zones = (await call('GET', `/zones?name=${encodeURIComponent(labels.slice(i).join('.'))}`)) as { id: string }[];
        zoneId = zones?.[0]?.id ?? null;
      }
      if (!zoneId) throw new CertificateError('CERTIFICATE_ISSUER_INVALID', `No Cloudflare zone for ${name} is visible to this token`);
      const rec = (await call('POST', `/zones/${zoneId}/dns_records`, { type: 'TXT', name, content: value, ttl: 60 })) as { id: string };
      return { remove: async () => void (await call('DELETE', `/zones/${zoneId}/dns_records/${rec.id}`).catch(() => undefined)) };
    },
  };
}

function route53(p: SecretPayload): DnsProvider {
  const client = new Route53Client({
    region: 'us-east-1',
    endpoint: config.awsRoute53Endpoint,
    credentials: { accessKeyId: String(p.awsAccessKeyId ?? ''), secretAccessKey: String(p.awsSecretAccessKey ?? '') },
    maxAttempts: 2,
  });
  const fail = (e: unknown, what: string): never => {
    if (e instanceof CertificateError || e instanceof ProviderError) throw e;
    const err = e as { name?: string; $metadata?: { httpStatusCode?: number } };
    const status = err.$metadata?.httpStatusCode;
    if (!status || status >= 500) throw new ProviderError('PROVIDER_UNAVAILABLE', `Route 53 could not be reached to ${what}`, true);
    if (status === 403 || ['AccessDenied', 'InvalidClientTokenId', 'SignatureDoesNotMatch'].includes(err.name ?? '')) throw new ProviderError('PROVIDER_AUTH_FAILED', `AWS refused the stored key (${what})`);
    throw new CertificateError('CERTIFICATE_ISSUER_INVALID', `Route 53 refused to ${what} (${err.name ?? `HTTP ${status}`})`);
  };
  const zoneFor = async (name: string): Promise<string> => {
    if (p.route53HostedZoneId) return String(p.route53HostedZoneId);
    try {
      const zones = (await client.send(new ListHostedZonesByNameCommand({ MaxItems: 100 }))).HostedZones ?? [];
      const match = zones.filter((z) => !z.Config?.PrivateZone && `${name}.`.endsWith(`.${z.Name}`)).sort((a, b) => b.Name!.length - a.Name!.length)[0];
      if (!match?.Id) throw new CertificateError('CERTIFICATE_ISSUER_INVALID', `No Route 53 hosted zone for ${name}`);
      return match.Id.replace('/hostedzone/', '');
    } catch (e) {
      return fail(e, 'find the hosted zone');
    }
  };
  const change = async (zoneId: string, action: 'UPSERT' | 'DELETE', name: string, value: string) =>
    client.send(new ChangeResourceRecordSetsCommand({ HostedZoneId: zoneId, ChangeBatch: { Changes: [{ Action: action, ResourceRecordSet: { Name: name, Type: 'TXT', TTL: 60, ResourceRecords: [{ Value: `"${value}"` }] } }] } }));
  return {
    async createTxt(name, value) {
      const zoneId = await zoneFor(name);
      try {
        await change(zoneId, 'UPSERT', name, value);
      } catch (e) {
        fail(e, 'create the TXT record');
      }
      return { remove: async () => void (await change(zoneId, 'DELETE', name, value).catch(() => undefined)) };
    },
  };
}

function dnsProviderOf(p: SecretPayload): DnsProvider {
  if (p.dnsProvider === 'cloudflare') {
    if (!p.cloudflareApiToken) throw new CertificateError('CERTIFICATE_ISSUER_INVALID', 'The ACME account has no Cloudflare API token');
    return cloudflare(String(p.cloudflareApiToken));
  }
  if (p.dnsProvider === 'route53') {
    if (!p.awsAccessKeyId || !p.awsSecretAccessKey) throw new CertificateError('CERTIFICATE_ISSUER_INVALID', 'The ACME account has no AWS key for Route 53');
    return route53(p);
  }
  throw new CertificateError('CERTIFICATE_ISSUER_INVALID', 'Choose route53 or cloudflare as the DNS provider');
}

/** Waits until public DNS shows the TXT value (ACME_DNS_PROPAGATION_TIMEOUT seconds; 0 skips the check). */
async function waitForTxt(name: string, value: string): Promise<void> {
  const limit = config.acmeDnsPropagationTimeoutS;
  if (!limit) return;
  const resolver = new Resolver({ timeout: 3_000, tries: 1 });
  if (config.acmeDnsResolvers.length) resolver.setServers(config.acmeDnsResolvers);
  const deadline = Date.now() + limit * 1000;
  for (;;) {
    const seen = await resolver.resolveTxt(name).catch(() => [] as string[][]);
    if (seen.some((parts) => parts.join('') === value)) return;
    if (Date.now() > deadline) throw new ProviderError('PROVIDER_UNAVAILABLE', `The DNS-01 record for ${name.replace(/^_acme-challenge\./, '')} did not appear within ${limit} s; retry`, true);
    await new Promise((r) => setTimeout(r, 5_000));
  }
}

// ── ACME (RFC 8555) ─────────────────────────────────────────────────

/** An account key for a new ACME account (EC P-256), as PEM. */
export function newAcmeAccountKey(): string {
  return generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
}

class AcmeClient {
  private dir!: Record<string, string>;
  private nonce: string | null = null;
  private kid: string | null = null;
  private readonly jwk: Record<string, string>;
  private readonly alg: 'ES256' | 'RS256';

  constructor(
    private readonly directoryUrl: URL,
    private readonly key: KeyObject,
  ) {
    const j = key.export({ format: 'jwk' }) as Record<string, string>;
    if (key.asymmetricKeyType === 'ec' && j.crv === 'P-256') {
      this.alg = 'ES256';
      this.jwk = { crv: j.crv, kty: j.kty!, x: j.x!, y: j.y! };
    } else if (key.asymmetricKeyType === 'rsa') {
      this.alg = 'RS256';
      this.jwk = { e: j.e!, kty: j.kty!, n: j.n! };
    } else throw new CertificateError('CERTIFICATE_ISSUER_INVALID', 'The ACME account key must be EC P-256 or RSA');
  }

  /** RFC 7638 thumbprint (members in lexicographic order, as built above). */
  thumbprint(): string {
    return b64url(createHash('sha256').update(JSON.stringify(this.jwk)).digest());
  }

  private async fetch(url: string, init: RequestInit): Promise<Response> {
    try {
      return await fetch(url, { ...init, signal: AbortSignal.timeout(15_000), redirect: 'error' });
    } catch {
      throw new ProviderError('PROVIDER_UNAVAILABLE', `The ACME server at ${new URL(url).host} could not be reached`, true);
    }
  }

  async directory(): Promise<Record<string, string>> {
    if (!this.dir) {
      const res = await this.fetch(this.directoryUrl.href, { method: 'GET' });
      if (!res.ok) throw new ProviderError('PROVIDER_UNAVAILABLE', `The ACME directory answered HTTP ${res.status}`, res.status >= 500);
      this.dir = (await res.json()) as Record<string, string>;
    }
    return this.dir;
  }

  private async newNonce(): Promise<string> {
    const res = await this.fetch((await this.directory()).newNonce!, { method: 'HEAD' });
    const n = res.headers.get('replay-nonce');
    if (!n) throw new ProviderError('PROVIDER_ERROR', 'The ACME server gave no nonce');
    return n;
  }

  private jws(url: string, payload: unknown, nonce: string, useJwk: boolean): string {
    const protectedHeader = b64url(JSON.stringify({ alg: this.alg, nonce, url, ...(useJwk ? { jwk: this.jwk } : { kid: this.kid }) }));
    const body = payload === '' ? '' : b64url(JSON.stringify(payload));
    const sig = cryptoSign('sha256', Buffer.from(`${protectedHeader}.${body}`), this.alg === 'ES256' ? { key: this.key, dsaEncoding: 'ieee-p1363' } : this.key);
    return JSON.stringify({ protected: protectedHeader, payload: body, signature: b64url(sig) });
  }

  /** A signed POST (payload '' is POST-as-GET); a rejected nonce is retried. */
  async post(url: string, payload: unknown, useJwk = false): Promise<{ status: number; location: string | null; body: any; text: string }> {
    for (let attempt = 0; ; attempt++) {
      const nonce = this.nonce ?? (await this.newNonce());
      this.nonce = null;
      const res = await this.fetch(url, { method: 'POST', headers: { 'content-type': 'application/jose+json' }, body: this.jws(url, payload, nonce, useJwk) });
      this.nonce = res.headers.get('replay-nonce');
      const text = await res.text();
      let body: any = null;
      try {
        body = JSON.parse(text);
      } catch {
        body = null;
      }
      if (res.status === 400 && body?.type === 'urn:ietf:params:acme:error:badNonce' && attempt < 3) continue;
      if (res.status >= 500 || res.status === 429) throw new ProviderError('PROVIDER_UNAVAILABLE', `The ACME server could not answer (HTTP ${res.status})`, true);
      if (res.status >= 400) {
        const detail = String(body?.detail ?? body?.type ?? `HTTP ${res.status}`).replace(/\s+/g, ' ').slice(0, 200);
        if (res.status === 401 || res.status === 403) throw new ProviderError('PROVIDER_AUTH_FAILED', `The ACME server refused the account: ${detail}`);
        throw new CertificateError('CERTIFICATE_ISSUER_INVALID', `The ACME server refused: ${detail}`);
      }
      return { status: res.status, location: res.headers.get('location'), body, text };
    }
  }

  /** Finds or creates the account (with external account binding when given). */
  async account(email: string | undefined, eab?: { kid: string; hmacKey: string }): Promise<void> {
    const url = (await this.directory()).newAccount!;
    const payload: Record<string, unknown> = { termsOfServiceAgreed: true, ...(email ? { contact: [`mailto:${email}`] } : {}) };
    if (eab) {
      const prot = b64url(JSON.stringify({ alg: 'HS256', kid: eab.kid, url }));
      const body = b64url(JSON.stringify(this.jwk));
      const mac = createHmac('sha256', Buffer.from(eab.hmacKey, 'base64url')).update(`${prot}.${body}`).digest();
      payload.externalAccountBinding = { protected: prot, payload: body, signature: b64url(mac) };
    }
    const r = await this.post(url, payload, true);
    if (!r.location) throw new ProviderError('PROVIDER_ERROR', 'The ACME server did not name the account');
    this.kid = r.location;
  }

  async poll(url: string, done: (b: any) => boolean, deadline: number, what: string): Promise<any> {
    for (;;) {
      const r = await this.post(url, '');
      if (r.body?.status === 'invalid') throw new CertificateError('CERTIFICATE_ISSUER_INVALID', `The ACME server marked the ${what} invalid${r.body?.error?.detail ? `: ${String(r.body.error.detail).slice(0, 160)}` : ''}`);
      if (done(r.body)) return r.body;
      if (Date.now() > deadline) throw new ProviderError('PROVIDER_UNAVAILABLE', `The ACME ${what} was not ready in time; retry`, true);
      await new Promise((res) => setTimeout(res, 2_000));
    }
  }
}

/**
 * Issues a certificate for a CSR through an ACME account: an order for the CSR's DNS names, a
 * DNS-01 record per name (removed afterwards), finalization with the CSR, then the chain.
 */
export async function issueWithAcme(csrPem: string, p: SecretPayload): Promise<{ certificate: string; chain: string }> {
  const dirUrl = allowedUrl(p.directoryUrl, 'ACME directory URL');
  const { dns: names, other } = csrDnsNames(csrPem);
  if (other.length) throw new CertificateError('CERTIFICATE_ISSUER_INVALID', `ACME issues certificates for DNS names only; the request also names ${other.join(', ')}`);
  if (!names.length) throw new CertificateError('CERTIFICATE_ISSUER_INVALID', 'The request names no DNS name to validate');
  let key: KeyObject;
  try {
    key = createPrivateKey(String(p.accountKey));
  } catch {
    throw new CertificateError('CERTIFICATE_ISSUER_INVALID', 'The ACME account key cannot be read');
  }
  const deadline = Date.now() + config.acmeOrderTimeoutS * 1000;
  const acme = new AcmeClient(dirUrl, key);
  await acme.account(typeof p.email === 'string' && p.email ? p.email : undefined, p.eabKeyId && p.eabHmacKey ? { kid: String(p.eabKeyId), hmacKey: String(p.eabHmacKey) } : undefined);

  const order = await acme.post((await acme.directory()).newOrder!, { identifiers: names.map((value) => ({ type: 'dns', value })) });
  const orderUrl = order.location!;
  const records: DnsRecord[] = [];
  try {
    const dnsProvider = dnsProviderOf(p);
    for (const authzUrl of order.body.authorizations as string[]) {
      const authz = (await acme.post(authzUrl, '')).body;
      if (authz.status === 'valid') continue;
      const ch = (authz.challenges as { type: string; url: string; token: string }[]).find((c) => c.type === 'dns-01');
      if (!ch) throw new CertificateError('CERTIFICATE_ISSUER_INVALID', `The ACME server offers no DNS-01 challenge for ${authz.identifier?.value}`);
      const recordName = `_acme-challenge.${String(authz.identifier.value).replace(/^\*\./, '')}`;
      const value = b64url(createHash('sha256').update(`${ch.token}.${acme.thumbprint()}`).digest());
      records.push(await dnsProvider.createTxt(recordName, value));
      await waitForTxt(recordName, value);
      await acme.post(ch.url, {});
      await acme.poll(authzUrl, (b) => b?.status === 'valid', deadline, `validation of ${authz.identifier.value}`);
    }
    const csrDer = new x509.Pkcs10CertificateRequest(csrPem).rawData;
    await acme.post(order.body.finalize as string, { csr: b64url(Buffer.from(csrDer)) });
    const done = await acme.poll(orderUrl, (b) => b?.status === 'valid' && !!b.certificate, deadline, 'order');
    const pem = (await acme.post(done.certificate as string, '')).text;
    const certs = splitPem(pem);
    if (!certs.length) throw new ProviderError('PROVIDER_ERROR', 'The ACME server returned no certificate');
    return { certificate: certs[0]!, chain: certs.slice(1).join('\n') };
  } finally {
    for (const r of records) await r.remove();
  }
}
