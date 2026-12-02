# Secret delivery: how each secret type reaches the application that uses it

Status: proposal (phases 9–13). Follows [SECRET_MANAGEMENT.md](SECRET_MANAGEMENT.md), phases 1–8.

## The problem

Today an application gets a secret one way: a **secret access grant** lets an agent *retrieve* the value (or, for keys, run key operations; for dynamic secrets, take a lease). The grant says *who* may read *what*, but not *how the secret is used*. So for most types the application ends up holding the raw credential, and Token Vault cannot help with the part that matters: connecting to the service.

Each secret type should instead have its own **delivery mechanism**: the way an application uses it to reach its service. A PostgreSQL secret should give the application a database login of its own. A Stripe API key should let it call Stripe without seeing the key. An OAuth client should give it an access token. A TLS certificate should keep a key and certificate on its disk up to date. Revealing the value becomes the exception: the mechanism of last resort, per type.

## Core idea: connections

A **connection** replaces the generic grant for application use. It says:

> Application **A** uses secret **S** through mechanism **M** to reach service **X**, under these limits.

| Part | Meaning |
|---|---|
| Consumer | The agent (type Application or Service) that uses the secret; it authenticates with its key or a workload identity (phase 8) |
| Secret | One secret, or a selector (as grants allow today) |
| Mechanism | One of the mechanisms below, among those the secret's type supports |
| Mechanism settings | Per mechanism: lease length, HTTP paths allowed, OAuth scopes, output format, file path… |
| Limits | As grants today: validity, source addresses, approval, plus secret policies (phase 8) |

The secret type declares which mechanisms it supports and which one is the default. That declaration is part of the signed type definition (CMS), so organization-defined types get the same treatment. The console then offers, per secret, **Connect an application** with only the mechanisms that make sense for its type, and the SDKs expose one call per mechanism.

Existing grants keep working: a grant becomes a connection with mechanism `reveal`, `key-operations` or `lease`, depending on what it allows today (migration, no behaviour change).

## The mechanisms

| # | Mechanism | What the application gets | Where the secret goes | Exists today |
|---|---|---|---|---|
| M1 | **Reveal** | The value (some or all fields) | To the application | Yes: `retrieve` |
| M2 | **Inject** | Files or environment at start-up, in a chosen format | To the application's memory volume | Yes: `token-vault-inject` (phase 8); formats are new |
| M3 | **Brokered HTTP** | Calls the service through Token Vault; the customer webhook adds the credential | Never leaves the webhook | For catalog integrations only (GitHub, Slack…); new for secrets |
| M4 | **Dynamic credential (lease)** | Its own short-lived login, created at the service and removed after | A credential made for this application only | PostgreSQL, MySQL, AWS STS |
| M5 | **Token exchange** | A short-lived token the service accepts (OAuth access token, cloud token) | Stays in the webhook; only the derived token leaves | No |
| M6 | **Cryptographic operation** | Signatures, MACs, ciphertexts, verification results, JWTs | Never leaves the webhook (or Vault Transit / KMS) | Sign, verify, encrypt, decrypt, MAC; JWT issuing and webhook verification are new |
| M7 | **Certificate delivery** | A key and certificate kept current on disk, or a short-lived certificate for its own identity | Key made for the application; CA key stays in Token Vault | Renewal of stored certificates; per-application issuing is new |
| M8 | **Check-out** (people) | Exclusive, time-limited use of a shared login, rotated when returned | Shown to one person at a time | No |
| M9 | **Render** | The value in the service's native format: connection URL, JDBC URL, `.pgpass`, `config.json` for Docker, kubeconfig, `.env` | As M1 or M2 | No |

Order of preference when a type supports several: M4 or M5 (nothing long-lived leaves) → M3 or M6 (nothing leaves) → M7 → M2 → M1.

## Mechanisms per secret type

"Default" is what **Connect an application** proposes. "Build" lists what has to be added for that type; empty means it works with what exists after phase 8.

### A. API secrets

| Type | Default | Also | What the application does | Build |
|---|---|---|---|---|
| `api-key` | M3 Brokered HTTP | M2, M1 | `tv.http('stripe').post('/v1/charges', …)`; the webhook adds the key as header, query or basic auth (from `metadata.authMethod`) to calls to `metadata.endpoint` | M3 for secrets (P10) |
| `api-client-credentials` | M5 Token exchange | M3, M1 | Gets an access token from `tokenUrl` with client credentials (cached, refreshed), or calls the API brokered | M5 OAuth client credentials (P11) |
| `bearer-token` | M3 | M2, M1 | Brokered call with `Authorization: Bearer` | P10 |
| `third-party-api` | M3 | M6 (verify the provider's webhooks with `webhookSigningSecret`), M1 | Brokered calls; incoming webhooks verified by Token Vault | P10 |
| `custom-api-auth` | M3 with a declared auth recipe | M1 | The type's metadata says which fields go in which headers | P10 (recipes) |

### B. Database secrets

| Type | Default | Also | What the application does | Build |
|---|---|---|---|---|
| `postgresql` | M4 via `postgresql-dynamic` | M9 (URL, `.pgpass`), M2, M1 | Gets its own login for 15 minutes–hours; or a rendered connection URL | M9 formats (P9); linking a static login to a dynamic secret (P9) |
| `mysql` | M4 via `mysql-dynamic` | M9, M2, M1 | Same as PostgreSQL | P9 |
| `mongodb` | M4 | M9, M2, M1 | Own user per lease (`createUser` with roles) | `mongodb-dynamic` (P12) |
| `mssql` | M4 | M9 (JDBC, ADO.NET), M2, M1 | Own login per lease | `mssql-dynamic` (P12) |
| `oracle` | M9 | M2, M1 | Rendered connect descriptor | Formats (P9); dynamic later if asked |
| `redis` | M4 (Redis 6 ACL users) | M9 (`rediss://` URL), M2, M1 | Own ACL user per lease | `redis-dynamic` (P12) |
| `db-connection-string` | M2 | M1 | Injected as a file or variable | — |
| `app-database` | M9 | M2, M1 | Rendered URL for its own database | P9 |

### C. Authentication and OAuth secrets

| Type | Default | Also | What the application does | Build |
|---|---|---|---|---|
| `oauth-client` | M5 (client credentials, or the authorization-code flow for a user) | M1 | Gets an access token for the scopes the connection allows; client secret never leaves | P11 |
| `oauth-tokens` | M5 (current access token; Token Vault refreshes with the refresh token and stores the new one) | M3 | Asks for a token when it needs one; never sees the refresh token | P11 |
| `personal-access-token` | M3 | M1 | Brokered calls | P10 |
| `service-account-token` | M3 | M2, M1 | Brokered calls, or injected | P10 |
| `jwt-signing-secret` | M6 **Issue JWT** | M6 verify | `tv.jwt.sign('session-key', {sub, aud, exp})` returns a signed token; `verify` checks one | JWT issue/verify operation (P11) |
| `app-auth-secret` | M6 or M3, depending on the app (GitHub App: installation token, as integrations already do) | M1 | Gets an installation token | P11 |

### D. Cloud provider secrets

| Type | Default | Also | What the application does | Build |
|---|---|---|---|---|
| `aws-access-key` | M5 (STS session credentials from the stored key) | M4 via `aws-sts-dynamic`, M1 | Gets credentials valid for an hour; the long-lived key never leaves | M5 AWS (P11) |
| `aws-session-credentials` | M2 | M1 | Injected as `~/.aws/credentials` (M9 format) | Format (P9) |
| `azure-service-principal` | M5 (Microsoft Entra access token for the requested resource) | M1 | Gets a token for `https://management.azure.com` or another resource | P11 |
| `gcp-service-account` | M5 (OAuth access token or identity token signed with the service account key) | M1 | Gets a token; `keyJson` never leaves | P11 |
| `cloud-api-token` | M3 | M2, M1 | Brokered calls | P10 |

### E. Cryptographic secrets

| Type | Default | Also | Build |
|---|---|---|---|
| `aes-key` | M6 encrypt/decrypt | — (reveal off by default) | — |
| `rsa-private-key` | M6 sign/verify/encrypt/decrypt | M1 public key only | Public-key retrieval (P9) |
| `ecc-private-key` | M6 sign/verify | M1 public key only | P9 |
| `hmac-secret` | M6 MAC/verify | — | — |
| `vault-transit-key`, `aws-kms-key` | M6 (operations run in Vault / KMS) | — | — |
| `signing-key` | M6 sign/verify | M1 public key | P9 |

### F. Certificates and PKI

| Type | Default | Also | What the application does | Build |
|---|---|---|---|---|
| `tls-certificate` | M7 (inject key, certificate and chain; re-injected after each renewal) | M9 (PEM files, PKCS#12, Java keystore), M1 | Its sidecar writes the files and signals the process on renewal | Refresh mode for the injector, formats (P13) |
| `ca-certificate`, `vault-pki-issuer`, `acme-account` | M7 **Issue** (a certificate for the application's own name, short-lived) | M1 the CA certificate (public) | Gets its own mTLS certificate, renewed automatically | Per-application issuing (P13) |
| `pkcs12` | M7 | M1 | As TLS | P13 |
| `certificate-passphrase` | M2 | M1 | Injected next to the bundle | — |

### G. Infrastructure and SSH

| Type | Default | Also | What it gives | Build |
|---|---|---|---|---|
| `ssh-private-key` | M6 **SSH certificate** (Token Vault signs the user's own public key for minutes; the key acts as an SSH CA) | M8, M1 | Short-lived SSH certificates for a principal | SSH CA signing (P13) |
| `server-login`, `sftp`, `vpn`, `infra-automation` | M8 Check-out (people) | M2 (automation), M1 | Exclusive use for a time, rotated at check-in | P13 |
| `kubeconfig`, `kubernetes-client` | M9 (kubeconfig rendered with a short-lived token) | M2, M1 | A kubeconfig that expires | Kubernetes `TokenRequest` (P12) |
| `docker-registry` | M9 (`config.json` / `imagePullSecret`) | M2, M1 | Registry login in the format the runtime reads | P9 |

### H. Application secrets

| Type | Default | Also | Build |
|---|---|---|---|
| `env-vars`, `app-config` | M2 (as `.env` or a file) | M1 | — |
| `internal-service` | M5 (a token for the internal service) or M3 | M1 | P11 |
| `session-signing-secret` | M6 (sign and verify session cookies) | M2 for frameworks that need the key | P11 |
| `smtp` | M3 (send mail through Token Vault: `tv.mail.send(…)`) | M2, M1 | SMTP relay (P10) |
| `encryption-passphrase` | M2 | M1 | — |
| `app-database` | see Databases | | |

### I. Webhook secrets

| Type | Default | Also | Build |
|---|---|---|---|
| `webhook-signing-secret` (outgoing) | M6 **Sign webhook** (the HMAC header for a payload) | M1 | P10 |
| `webhook-verification-secret` (incoming) | M6 **Verify webhook** (Stripe, GitHub, Slack schemes) | M1 | P10 |
| `webhook-auth-token`, `webhook-api-credential` | M3 (brokered call to the webhook endpoint) | M1 | P10 |

### J. Dynamic secrets

`postgresql-dynamic`, `mysql-dynamic`, `aws-sts-dynamic`: M4 only (as today); new ones in P12.

### K. Custom secrets

The organization's type declares its mechanisms like a built-in one: M1 and M2 always; M3 with an auth recipe; M6 when a field is marked as a key.

## Changes by part of the system

| Part | Change |
|---|---|
| **Shared / CMS** | Type schema gains `delivery: { mechanisms, default, formats, http?: {authRecipe}, exchange?: {kind} }`. Signed like the rest of the type. Built-in types filled in as in the tables above |
| **Control plane** | `secret_connections` (replaces `secret_access_grants` for new connections; existing grants migrated). One agent endpoint per mechanism under `/agent/v1/connection/…`. Every use audited with its mechanism. Secret policies gain `request.mechanism` |
| **Customer webhook** | Runs every mechanism that touches the value: HTTP proxy with host allow-list, token exchanges with caching, new key operations (JWT, webhook signatures, SSH certificates), format rendering. The value still never leaves except through M1, M2 and M9 |
| **Console** | On each secret: **Connections** (who uses it, how, last use) and **Connect an application**, a wizard showing only that type's mechanisms with plain explanations. Reveal shown as the last option, with a warning where a safer mechanism exists |
| **SDKs** (Node, Python) | One call per mechanism: `tv.http(conn)`, `tv.token(conn, {scopes})`, `tv.secrets.lease(conn)`, `tv.jwt.sign(conn, claims)`, `tv.webhooks.verify(conn, request)`, `tv.files(conn)` |
| **Injector / Kubernetes** | Formats (`--format pgpass|dockerconfig|kubeconfig|aws|pem|p12`), and a refresh mode (sidecar) for leases and certificates |

## Phases

| Phase | Content | Proves it works |
|---|---|---|
| **9. Connections and type delivery profiles** | `delivery` in the type schema and the CMS; `secret_connections` with migration of grants; console Connections and wizard; M9 render formats (URL, JDBC, `.pgpass`, Docker `config.json`, AWS credentials file, PEM/P12); public-key retrieval for key pairs; static database logins paired with a dynamic secret | Existing grants behave the same after migration; each built-in type offers exactly its mechanisms |
| **10. Brokered HTTP for secrets** | M3 for `api-key`, `bearer-token`, `third-party-api`, `custom-api-auth`, `personal-access-token`, `cloud-api-token`, `webhook-*`, path and method limits per connection, response filtering (existing); webhook signing and verification; SMTP relay | An application calls an API and sends mail without the key ever in its process or logs |
| **11. Token exchange and JWT** | M5 for OAuth client credentials and refresh, AWS keys → STS, Azure service principal, GCP service account, internal services; JWT issue and verify; session signing | Tokens accepted by each provider (test doubles in CI, as for Vault and ACME) |
| **12. More dynamic credentials** | MongoDB, MSSQL, Redis ACL, Kubernetes `TokenRequest` kubeconfigs | Real servers in CI |
| **13. Certificates, SSH and people** | Per-application certificates (CA, Vault PKI, ACME) with injector refresh; SSH CA signing; check-out and check-in with rotation for shared logins | mTLS between two example services; an SSH login with a 5-minute certificate |

Each phase ends as before: tests at every level, docs, a PR.

## Decisions to take before phase 9

1. **Connections replace grants, or sit beside them?** Proposed: replace them, with an automatic migration, so there is one model. The console keeps showing "Access" until the move is done.
2. **Should Reveal stay allowed by default** for types that have a safer mechanism? Proposed: allowed, but the organization can turn it off per type, project or environment (a secret policy on `request.mechanism`).
3. **Catalog integrations vs. brokered HTTP secrets:** integrations (GitHub, Slack…) keep their per-operation rules; a brokered HTTP secret is for APIs Token Vault has no definition for, limited by method and path. Proposed: keep both, and let an integration use a stored secret as its credential.
4. **Who may use people's check-out (M8):** members, not agents. Proposed: a separate permission `secret:checkout`.
