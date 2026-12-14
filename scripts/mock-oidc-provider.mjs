#!/usr/bin/env node
/**
 * A stand-in OpenID Connect provider for tests (hardening H1c): discovery, JWKS, an authorization
 * endpoint (a small sign-in form, or an immediate answer when a test queued the next user), and a
 * token endpoint that checks the client secret, the redirect URI and PKCE, and signs RS256 ID tokens.
 *
 *   import { startMockOidc } from './mock-oidc-provider.mjs'   (server tests)
 *   node scripts/mock-oidc-provider.mjs                        (e2e: PORT, default 4300)
 *
 * Not a real provider: no consent, no sessions, no refresh tokens. Never use outside tests.
 */
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';

const b64url = (v) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

export async function startMockOidc({ port = 0, host = '127.0.0.1', clientId = 'token-vault-console', clientSecret = 'mock-oidc-client-secret' } = {}) {
  let key = generateKeyPairSync('rsa', { modulusLength: 2048 });
  let kid = 'k1';
  const codes = new Map();
  const state = {
    /** The user the next /authorize answers for without a form: { sub, email, email_verified?, name?, groups?, amr? }. */
    next: null,
    /** Claims merged into the next ID token (tests that tamper with it), then cleared. */
    overrides: null,
    /** The last /authorize query (tests check prompt, max_age, login_hint). */
    lastAuthorize: null,
  };
  let issuer = '';

  const idToken = (claims) => {
    const now = Math.floor(Date.now() / 1000);
    const payload = { iss: issuer, aud: clientId, iat: now, exp: now + 300, auth_time: now, email_verified: true, amr: ['pwd'], ...claims };
    const input = `${b64url({ alg: 'RS256', typ: 'JWT', kid })}.${b64url(payload)}`;
    return `${input}.${sign('sha256', Buffer.from(input), key.privateKey).toString('base64url')}`;
  };

  const issueCode = (q, user) => {
    const code = randomBytes(24).toString('base64url');
    codes.set(code, { user, clientId: q.get('client_id'), redirectUri: q.get('redirect_uri'), nonce: q.get('nonce'), challenge: q.get('code_challenge'), at: Date.now() });
    const to = new URL(q.get('redirect_uri'));
    to.searchParams.set('code', code);
    to.searchParams.set('state', q.get('state') ?? '');
    return to.toString();
  };

  const send = (res, status, body, headers = {}) => {
    res.writeHead(status, { 'content-type': typeof body === 'string' ? 'text/html; charset=utf-8' : 'application/json', 'cache-control': 'no-store', ...headers });
    res.end(typeof body === 'string' ? body : JSON.stringify(body));
  };

  const readBody = (req) =>
    new Promise((resolve) => {
      let s = '';
      req.on('data', (c) => (s += c));
      req.on('end', () => resolve(s));
    });

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, issuer);
    try {
      if (url.pathname === '/.well-known/openid-configuration') {
        return send(res, 200, { issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks`, response_types_supported: ['code'], subject_types_supported: ['public'], id_token_signing_alg_values_supported: ['RS256'], token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'], code_challenge_methods_supported: ['S256'] });
      }
      if (url.pathname === '/jwks') return send(res, 200, { keys: [{ ...key.publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' }] });
      if (url.pathname === '/authorize' && req.method === 'GET') {
        const q = url.searchParams;
        state.lastAuthorize = Object.fromEntries(q);
        if (q.get('client_id') !== clientId || !q.get('redirect_uri') || q.get('response_type') !== 'code' || q.get('code_challenge_method') !== 'S256') return send(res, 400, '<p>invalid_request</p>');
        if (state.next) {
          const user = state.next;
          state.next = null;
          return send(res, 302, '', { location: issueCode(q, user) });
        }
        const hidden = [...q].map(([k, v]) => `<input type="hidden" name="${esc(k)}" value="${esc(v)}">`).join('');
        return send(res, 200, `<!doctype html><title>Mock identity provider</title><h1>Mock identity provider</h1>
<form method="post" action="/authorize">${hidden}
<label>Email <input name="email" value="${esc(q.get('login_hint') ?? '')}"></label>
<label>Name <input name="name"></label>
<label>Groups <input name="groups" placeholder="comma separated"></label>
<label><input type="checkbox" name="mfa" value="1"> Signed in with MFA</label>
<button type="submit">Sign in</button></form>`);
      }
      if (url.pathname === '/authorize' && req.method === 'POST') {
        const f = new URLSearchParams(await readBody(req));
        const email = f.get('email') ?? '';
        const user = { sub: `mock|${email}`, email, name: f.get('name') || email.split('@')[0], groups: (f.get('groups') ?? '').split(',').map((g) => g.trim()).filter(Boolean), amr: f.get('mfa') ? ['pwd', 'mfa'] : ['pwd'] };
        return send(res, 302, '', { location: issueCode(f, user) });
      }
      if (url.pathname === '/token' && req.method === 'POST') {
        const f = new URLSearchParams(await readBody(req));
        let id = f.get('client_id');
        let secret = f.get('client_secret');
        const basic = /^Basic (.+)$/.exec(req.headers.authorization ?? '')?.[1];
        if (basic) [id, secret] = Buffer.from(basic, 'base64').toString().split(':').map((p) => decodeURIComponent(p.replace(/\+/g, ' ')));
        if (id !== clientId || secret !== clientSecret) return send(res, 401, { error: 'invalid_client' });
        const c = codes.get(f.get('code') ?? '');
        codes.delete(f.get('code') ?? '');
        if (!c || Date.now() - c.at > 60_000 || c.redirectUri !== f.get('redirect_uri')) return send(res, 400, { error: 'invalid_grant' });
        if (createHash('sha256').update(f.get('code_verifier') ?? '').digest('base64url') !== c.challenge) return send(res, 400, { error: 'invalid_grant', error_description: 'PKCE verification failed' });
        const claims = { ...c.user, nonce: c.nonce, ...(state.overrides ?? {}) };
        state.overrides = null;
        return send(res, 200, { access_token: randomBytes(16).toString('hex'), token_type: 'Bearer', expires_in: 300, id_token: idToken(claims) });
      }
      if (url.pathname === '/healthz') return send(res, 200, { ok: true });
      send(res, 404, { error: 'not_found' });
    } catch (e) {
      send(res, 500, { error: String(e) });
    }
  });
  await new Promise((resolve) => server.listen(port, host, resolve));
  issuer = `http://${host}:${server.address().port}`;
  return {
    issuer,
    clientId,
    clientSecret,
    state,
    /** A new signing key (the provider rotated); tokens signed before it no longer verify. */
    rotateKey() {
      key = generateKeyPairSync('rsa', { modulusLength: 2048 });
      kid = `k${Date.now()}`;
    },
    /** Signs an ID token directly (tests of the verifier). */
    idToken,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const p = await startMockOidc({ port: Number(process.env.PORT ?? 4300), host: process.env.HOST ?? '127.0.0.1' });
  console.log(`[mock-oidc] ${p.issuer} (client ${p.clientId})`);
}
