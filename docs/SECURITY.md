# Security: threat model and hardening plan

Status: assessment of the code on `main` (Secret Management phases 1–8), and a hardening phase in progress: **H1a** (two-step sign-in with authenticator apps, step-up, sessions, throttling), **H1b passkeys** and **H2** (decisions the webhook checks), **H3** (dual control and shared rate limits), **H4a** (row-level security and separate database roles), **H4b** (audit anchoring), **H4c** (alerts and SIEM export), **H1c** (single sign-on with OpenID Connect), the CI part of **H5**, **H6a** (agent API key hygiene) and **H6b** (developer sign-in) are done.

## Summary

Token Vault's design keeps the most sensitive things out of reach:
- **Secret values** are stored only in the customer webhook, encrypted, optionally under a KMS.
- **The control plane** holds metadata, hashes and decisions, never values.
- **Applications** get nothing without a grant, and can often use a credential without ever holding it (key operations, integrations, dynamic logins).
- **The audit log** is append-only and tamper-evident.

The current build is not hardened for production. The main gaps:
1. Console sign-in has no MFA or SSO.
2. The webhook trusts any request the control plane signs, so the control plane is a single point of trust.
3. Rate limits live in each process's memory.
4. There is no row-level isolation in the database. *Now: row-level security on every organization table (H4a).*
5. No external security testing has been done.

The README describes its security model as a proof of concept, and this assessment agrees. The hardening phase below closes these gaps in five steps, in order of risk.

## What is protected

| Asset | Where it lives | Worst case if exposed |
|---|---|---|
| Secret values, integration credentials | Customer webhook database (AES-256-GCM, per-record data keys under KMS when configured) | Direct access to customers' systems |
| Webhook encryption key / KMS access | Webhook environment, or KMS (AWS KMS, Vault Transit) | Decrypts every stored value |
| `WEBHOOK_SIGNING_SECRET` | Control plane and webhook environments | Lets the holder ask the webhook for any value |
| Agent API keys | The applications; only scrypt hashes in the control plane | Whatever that agent's grants allow |
| Console accounts and sessions | Users; sessions stored as SHA-256 hashes | Whatever that user's role allows |
| `AUDIT_SIGNING_KEY`, decision-signing key | Control plane environment | Forged audit records or decisions |
| CMS signing key | CMS environment; consumers pin the public key | Malicious provider or secret-type definitions |
| Grants, policies, metadata | Control plane database | Learn what exists; change who may access it |

## Trust boundaries

```
 People (browser)            Applications / CI / pods
      │ httpOnly cookie            │ tvak_ key, tvws_ session, or OIDC token
      ▼                            ▼
┌────────────────────────────────────────────┐        ┌──────────────────────────┐
│ Control plane (vendor side)                │ HMAC + │ Customer webhook         │
│ • authenticates people and agents          │ opt.   │ (customer side)          │
│ • decides: grants, policies, approvals     │ mTLS   │ • stores and decrypts    │
│ • audit (hash-chained, signed)             ├───────►│   values                 │
│ • metadata DB (no values)                  │◄───────┤ • calls providers        │
└────────────────────────────────────────────┘ signed │ • key ops, leases        │
       ▲ signed catalog                        replies│ • customer DB + KMS      │
┌──────┴─────────┐                                    └──────────────────────────┘
│ CMS (Ed25519)  │──── signed catalog ──────────────────────────────▲
└────────────────┘
```

The most important boundary is the one between the control plane and the webhook. The webhook holds the values and the control plane holds the decisions. Today, the webhook trusts any request signed with the shared secret.

## Threats by component

### Compromise of each component

| Component compromised | Attacker gains | Limits today | Residual risk |
|---|---|---|---|
| **Control plane database** (dump or SQL access) | Metadata, grants, policies, audit; hashed agent keys and sessions | No values; scrypt and SHA-256 hashes; audit tampering is detectable (hash chain + HMAC) | Medium: metadata exposure; a writer could add grants (visible in audit) |
| **Control plane server** (code execution) | The signing secret, so it can request any value from the webhook | Audit (unless also tampered), mTLS and network rules restrict *who* can call, not *what* | **High: single point of trust** (gap G2) |
| **Webhook database** | Ciphertext | Values unreadable without the key; with KMS the key never leaves the KMS | Low |
| **Webhook server** | Values as they are decrypted; KMS use | KMS logs every unwrap; KMS access can be revoked | High, but this is the customer's own boundary |
| **CMS** | Publish malicious provider definitions or secret types | Review workflow, separation of duties, Ed25519 signatures, new API hosts need explicit confirmation | Medium: a malicious but reviewed definition could send requests to an attacker's host |
| **Network between control plane and webhook** | Observe or replay traffic | TLS, HMAC over method, path, body, timestamp and nonce; replay cache; optional mTLS | Low |

### Attacks by actor

| Actor | Attack | Controls today | Gap |
|---|---|---|---|
| **Outside attacker, console** | Password guessing, credential stuffing | 5 failures → 1-minute pause per email (in memory) | No MFA or SSO; throttle is per process; no password policy (G1, G4) |
| | Session theft (XSS, CSRF) | httpOnly + SameSite=Strict cookie, helmet headers, no CORS, React escaping | Session lasts 8 hours with no idle timeout; no re-authentication before reveals (G1) |
| **Outside attacker, agent API** | Brute-forcing keys | 192-bit random secrets, scrypt verification | No global rate limit on failed agent authentication (G4) |
| | Workload token forgery | Asymmetric signatures only, issuer, audience, expiry and lifetime checks, binding match, rate limit per address | JWKS from allow-listed hosts only; private addresses refused |
| **Stolen management key** | Changes what its role allows | Role and permission list; only integrations, secrets, access, policies and audit; production reveals and grants and policy weakening wait for a person; key rules (age, unused); audit names the key | Everything else its role allows, until revoked |
| **Stolen agent key** | Reads what the agent may | Grants (fields, versions, source IPs), secret policies, approvals, emergency stop, audit; alerts on bursts, new addresses, off-hours use and refusals, optionally pausing the agent (H4c); a maximum key age and an unused-key limit, alerting or enforced (H6a); each key's last use and address shown | A thief who stays under the thresholds, at the agent's usual address and hours, raises no alert; a key is usable until it ages out or is rotated |
| **Malicious member (insider)** | Owner or Vault Admin reveals values | Role checks; every reveal audited with the reason | One person can reveal any value alone (G6) |
| | Collusion: a Developer creates an agent and a Security Admin grants it secrets | Separate roles; grants audited | No second-person rule on grants to production secrets (G6) |
| | Approving their own agent's requests | Blocked: the agent's owner can't approve | — |
| | Exporting everything | Export needs another member's approval, a passphrase, and rate limits | — |
| | Tampering with the audit trail | Append-only triggers; hash chain + HMAC; Verify integrity; signed anchors of each chain head kept outside the database (H4b) | Records written since the latest anchor can still be removed unnoticed; an attacker with the anchor key can sign false anchors |
| **Compromised CI pipeline** | Uses the pipeline's access | Workload identity narrowed by repository, branch and environment; short sessions | Depends on narrow bindings (see CI_CD.md) |
| **Cross-tenant** | Another organization's data | Every query filters by organization; PostgreSQL row-level security limits every query to the request's organization (H4a); the webhook checks `org_id` per record | The few deliberate cross-organization lookups (credential and sign-in lookups) run as "system"; RLS guards against application bugs, not against code that sets the scope itself |
| **Supply chain** | Malicious npm dependency | Lock file; few runtime dependencies in the webhook; CI audits dependencies, registry signatures, code, history and images (H5) | Audits catch known vulnerabilities only, not a new malicious release |
| **Denial of service** | Flooding sign-in or agent endpoints | Per-grant rate limits for integrations | No global or per-address limits on most endpoints (G4) |

## Controls in place

| Area | Control | Where |
|---|---|---|
| Encryption at rest | AES-256-GCM, record id bound as AAD, envelope encryption with AWS KMS or Vault Transit, key rotation with re-encryption | `webhook/src/security` (`encryption.ts`, `key-provider.ts`, `keyring.ts`), README "Rotating keys" |
| Transport | TLS; HMAC-signed requests and responses; nonce replay cache; optional mutual TLS | README "Security model", DEPLOYMENT.md |
| Agent authentication | scrypt-hashed keys shown once; rotation with grace period; workload identity (OIDC, short sessions) | `brokerService`, `workloadIdentityService` |
| Authorization | Default deny; grants with fields, versions, source IPs and validity; secret and integration policies; approvals with separation of duties; emergency stop | `secretAccessService`, `policyEngine` |
| Using without holding | Key operations, integrations (webhook injects the credential), dynamic leases, GitHub App tokens narrowed per request | SECRET_MANAGEMENT.md, GITHUB_APP.md |
| Console | httpOnly SameSite=Strict cookie; sessions hashed server-side; helmet; no CORS; failed-login pause | `auth.middleware.ts`, `authService` |
| Roles | Five roles; only Owner and Vault Admin can reveal values | `shared/src/rbac.ts` |
| Audit | Append-only triggers; per-organization hash chain signed with a key outside the database; integrity verification; values never logged; logs scanned for secrets in e2e | README "Audit tamper evidence" |
| Outbound | Webhook allow-list for provider hosts; JWKS host allow-list; private addresses refused | `PROVIDER_ALLOWED_HOSTS`, `WORKLOAD_JWKS_ALLOWED_HOSTS` |
| Catalog integrity | Ed25519-signed definitions with pinned keys and a replay high-water mark | CMS.md |

## Gaps

| # | Gap | Impact | Likelihood | Priority |
|---|---|---|---|---|
| G1 | No MFA or SSO; 8-hour sessions with no idle timeout; no re-authentication before reveals. *Now: passkeys, authenticator apps, step-up, idle timeouts and OIDC single sign-on are done (H1a, H1b, H1c)* | High | High | **1** |
| G2 | The webhook trusts every request signed with the shared secret: a compromised control plane can read every value | High | Low–medium | **1** |
| G4 | Rate limits are in memory, per process; most endpoints have none; no password policy. *Now: database-backed limits shared across instances, and a password policy (H1a, H3)* | Medium | High | **2** |
| G6 | One Owner or Vault Admin can reveal any value or grant access alone. *Now: dual control, per organization (H3)* | High | Low | **2** |
| G3 | Organization isolation only in application code. *Now: row-level security in PostgreSQL, enforced for the app's role (H4a)* | High | Low | **3** |
| G5 | Audit chain head not anchored outside the database. *Now: the head of each chain is signed and published to an append-only file, S3 with Object Lock and notification channels, and verification checks it (H4b)* | Medium | Low | **3** |
| G7 | No alerts on unusual access (bursts, new source addresses, off-hours). *Now: alert rules on the audit stream, notifications, optional pausing, and SIEM export (H4c)* | Medium | Medium | **3** |
| G8 | No dependency, code, secret or container scanning; no external penetration test. *Now: the scanning runs in CI and blocks on high findings (H5); the penetration test remains* | Unknown | — | **1** (before production) |

## Hardening plan

Five steps. Each ends like the earlier phases: tests at every level, documentation, a PR.

### H1. People: MFA, SSO and sessions (G1, G4)

*Status: built. Two-step sign-in with authenticator apps and passkeys, recovery codes, step-up, organization requirements, idle timeouts, session lists, password rules and database throttling (H1a, H1b); single sign-on with OpenID Connect (H1c, below). SAML is not planned unless asked.*

- **MFA:** WebAuthn passkeys and TOTP for console users. An organization can require MFA for all members, or for Owner, Vault Admin and Security Admin only. Recovery codes, stored hashed.
- **SSO:** OIDC sign-in (Okta, Microsoft Entra, Google), with role mapping from groups and optional SSO-only organizations. SAML later, if asked.
- **Sessions:** a 30-minute idle timeout (configurable), plus an absolute lifetime. List and end sessions per user. Sign-in from a new device is audited.
- **Step-up:** revealing a value, exporting, creating a grant on a production secret and changing a workload identity all require a fresh MFA check (within 5 minutes).
- **Passwords:** minimum length and a check against common passwords. Lockout counters move to the database, so they are shared between servers and survive restarts.
- **Done when:** an Owner without MFA can't reveal a value when the organization requires MFA; e2e covers passkey and TOTP sign-in, and step-up before a reveal.

**H1c, single sign-on as built.** One OpenID Connect connection per organization (**Settings → Single sign-on**): any provider with discovery (Okta, Microsoft Entra ID, Google Workspace, Keycloak, Auth0).

- **Flow:** authorization code with PKCE (S256), `state` and `nonce`. The pending sign-in is stored server-side for ten minutes, used once, and tied to the browser that started it by an httpOnly cookie (`SameSite=Lax`, path `/api/v1/auth/sso`), so a callback URL replayed or sent to someone else does nothing. The client authenticates at the token endpoint with its secret, which is stored sealed (AES-GCM, bound to the organization). The ID token is verified with the provider's published keys (RS/ES/EdDSA only; keys refetched when the provider rotates) and its issuer, audience, `azp`, nonce and times are checked.
- **Fetching:** the issuer, its discovery document and every endpoint in it must be https and resolve to public addresses; redirects are refused, and answers are limited in time and size. `SSO_ALLOW_PRIVATE=true` allows http and private addresses, for development and providers on the internal network.
- **Who signs in:** the email domain on the sign-in page picks the connection (several organizations claiming one domain: the person also gives the organization's sign-in name). The ID token's email must be verified (`email_verified`; can be turned off for Entra ID, which doesn't send it) and in one of the connection's domains. A person is found by the provider's subject (`sub`) once linked, otherwise by email, then linked; a second subject with a linked account's email is refused. New members are added only when provisioning is on, with the role their groups map to (or a default role; never Owner by default). With mappings or a default role, the role follows the groups at every sign-in; a person in no mapped group is refused; the last Owner is never demoted.
- **A provider is trusted for its own organization only.** An organization's administrator controls its provider, and could make it assert anyone's email. So a session from single sign-on stays in that organization (its other memberships are hidden and can't be selected), and it can't change the account's password or second factors, or see and end its other sessions, unless the connection created the account (such accounts have a random password nobody knows). Accounts and passkeys stay user-global as before.
- **Second factor:** by default a person's own Token Vault second factor still applies after the provider. An organization can **trust the provider's MFA**: when the ID token's `amr` shows a multi-factor sign-in, it counts, and step-up (sensitive actions after five minutes) signs in with the provider again (`prompt=login`, `max_age=0`) in a pop-up; the confirmation must come from the same subject. An organization that requires MFA refuses a single sign-on that has neither.
- **SSO-only organizations:** password sign-in stops for members; a password session already in the organization loses it at its next request. Owners keep password (and second factor) sign-in as the way back if the provider fails, flagged as `auth.sso_bypassed`. Only an Owner can turn it on.
- **Changes:** `org:manage` with a recent second factor. Opening single sign-on up (turning it on, another provider or secret, new domains or higher role mappings, provisioning, trusting the provider's MFA, unverified emails, allowing passwords again) is held for a second person when dual control covers `security_settings`. Turning it off or changing the provider ends the sessions it started.
- **Audit:** `auth.login` (method `sso`, subject, role, second factor), `auth.sso_failed` with the reason, `member.added` and `member.role_changed` by "Single sign-on", `sso.settings_updated` and `sso.removed`.
- **Known limits:**
  - **Domain ownership is not verified.** Any organization can list any email domain; the sign-in page sends a person to the provider of the organization that lists their domain (asking for the organization's name only when several do). An organization that lists a domain it doesn't own could show those people its own sign-in page. Verifying domains (a DNS TXT record) is the next step; until then, operators of a shared installation should review the domains organizations list.
  - With provisioning on, a provider can add an **existing account** with an email in its domains to its own organization (the organization then appears in that person's list). It gains nothing in the person's other organizations: sessions stay pinned, and credentials can't be changed from them.
  - SCIM is not built: removing someone at the provider takes effect at their next sign-in, or when an administrator removes the member; their current session lasts until it idles out. No SAML, no provider-initiated sign-in.

### H2. Make the webhook check decisions itself (G2)

- **Signed decisions:** every value-releasing request the control plane sends gets a **signed decision**, an Ed25519 token from the existing decision-signing key. It names the organization, agent or user, secret, version, fields or operation, grant, request id and an expiry under 60 seconds.
- **Verification:** the webhook verifies the signature with a **pinned public key** that it holds itself, checks that the request matches the decision exactly, and refuses reuse. The HMAC secret alone is then not enough to read a value: an attacker also needs the decision key. That key can live in a separate signer process or a KMS, apart from the API server.
- **Customer kill switch:** a webhook-side deny list lets the customer block an agent or a secret from their side, even against the control plane.
- **Done when:** a request signed with the HMAC secret but without a valid decision gets `DECISION_REQUIRED`; tests replay, alter and expire decisions.

### H3. Dual control and limits (G4, G6)

*Status: built. Organizations choose which actions need a second person under **Settings → Security**; held requests wait under **Settings → Admin approvals** and run once approved. Admin APIs, agent authentication failures and workload sign-ins are limited in the database. Turning dual control off needs a second person too when "Relaxing sign-in rules or dual control itself" is on.*

- **Second approver:** an organization setting requires a second person for revealing production values, granting production secrets, creating workload identities and disabling policies. Uses the existing approval flow.
- **Shared rate limits:** database-backed limits on sign-in, agent authentication failures per key id and per address, workload login, and admin APIs. `429` responses with `Retry-After`.
- **Done when:** a lone Owner's reveal waits for a second member when the setting is on; rate limits hold across two server instances in a test.

### H4. Data isolation, audit anchoring and detection (G3, G5, G7)

- **Row-level security:** PostgreSQL RLS on every table with an organization column; the API sets the organization per transaction. A separate database role for migrations, and no TRUNCATE for the app role.

  *Status: built (H4a).*
  - **Policy:** 29 organization tables and `organizations` itself have a `tv_organization` policy, enabled and forced. A row is visible and writable only when its organization is the request's (`tv.org_id`), or when the transaction runs as system (`tv.system`). Writing a row into another organization, or moving one there, is refused by the database.
  - **Scope per request:** every request starts with no organization, so it sees nothing. Authentication (console session, agent key, delegation token, workload session, Slack signature) sets the organization. Each query runs in a transaction whose first statement sets the two settings with `set_config(…, true)`, so they end with the transaction and never pass to the next user of a pooled connection.
  - **System scope:** used only where a lookup must cross organizations before the organization is known (an agent key, a delegation or workload token, a person's own memberships, a Slack workspace), by background jobs and by the demo reset. Each use names its reason in the code (`asSystem`).
  - **Not covered:** sign-in sessions (they belong to a person, who may belong to several organizations), users and passkeys, throttling and rate-limit counters, and the provider catalog state. None holds an organization's data.
  - **Roles:** the server connects as a role that doesn't own the tables (`DATABASE_URL`). Migrations and the demo reset use the owner (`DATABASE_MIGRATION_URL`). The app role can read and write rows, only append to `audit_events` and `access_requests`, and has no TRUNCATE, no DDL and no access to the migrations table. At start-up the server reports whether RLS is enforced; in production it refuses to start as a superuser or a role with BYPASSRLS (`ALLOW_DATABASE_RLS_BYPASS=true` overrides).
  - **Limit:** the settings are ordinary session variables. They protect against a query that forgets its organization filter, not against code that runs on the app's connection and sets them itself (for example after SQL injection). The append-only grants hold even then.
- **Audit anchoring:** the audit chain head is signed and published periodically (to object storage with object lock, or a notification channel), and verification compares against it.

  *Status: built (H4b).*
  - **Anchor:** a statement of one chain's head (organization, chain, record number, hash, time), signed with Ed25519. The key is derived from `AUDIT_ANCHOR_KEY` (or `AUDIT_SIGNING_KEY`); the public key is at `GET /.well-known/token-vault-audit-anchor-key`, so anyone can check an anchor and holding it forges nothing.
  - **Job:** every hour by default (`AUDIT_ANCHOR_INTERVAL_MS`), each chain that grew is anchored once, even with several instances. The anchor is kept in the database (`audit_anchors`, which the app role can't delete or change) and published to every destination configured: an append-only file (`AUDIT_ANCHOR_FILE`), an S3 bucket with Object Lock (`AUDIT_ANCHOR_S3_BUCKET`, COMPLIANCE mode for 400 days by default), and notification channels subscribed to "Audit anchor". A failed upload is retried on the next run. If a chain no longer holds what its last anchor vouches for, the job refuses to anchor it and logs a warning, so deleting records and letting the chain regrow can't hide the deletion.
  - **Verification:** **Verify integrity** checks each chain against every anchor in the database and the copies in the file and in S3. An anchor beyond the chain's end means the newest records were deleted; a different hash at the anchored record means the chain was replaced; a bad signature means a forged anchor. A destination that can't be read is reported, and the check goes on without it. **Check an anchor** takes one pasted anchor (a file line, an S3 object, a notification), for when the database's own anchors may have been removed too.
  - **Resets:** the demo reset and `SEED_MODE=reset` replace the audit history on purpose. They publish a signed reset marker to the file and S3; anchors there from before it are ignored. Someone with database access alone can't sign one.
  - **Limits:** records written after the latest anchor are not covered until the next one. Someone holding the anchor key (or `AUDIT_SIGNING_KEY` when no separate key is set) can sign anchors and reset markers. The file is only as append-only as its storage; S3 in COMPLIANCE mode can't be shortened or deleted by anyone, the account root included, until the retention ends.
- **Alerts:** rules on the audit stream:
  - an agent reading many secrets in a short time;
  - a first-time source address;
  - reads outside usual hours;
  - repeated refusals;
  - emergency-stop candidates.

  Alerts go through the existing notification channels (email, Slack, signed webhook), and audit events can be exported to a SIEM.

  *Status: built (H4c).*
  - **Job:** every minute by default (`ALERT_INTERVAL_MS`), it reads each organization's agent activity since its last run: secret reads and refusals from the security events, and requests from the access log. It re-reads the last two minutes, so records committed late are not missed. A lock per organization, and a unique key per alert, keep several instances and overlapping runs from raising the same alert twice.
  - **Rules,** per organization under **Settings → Alerts & SIEM**:
    - *many secrets read in a short time*: 20 different secrets in 5 minutes by default;
    - *a new source address*: one the agent hasn't used in 30 days, when it used others (an agent's very first address is not news);
    - *reads outside working hours*: days, hours and a time zone the organization sets; off until it does; one alert per agent and day;
    - *repeated refusals*: 5 in 10 minutes;
    - *emergency-stop candidate*: one agent setting off two different rules within an hour; critical; the alert suggests pausing the agent or the emergency stop.
  - **An alert** is a row people acknowledge and resolve under **Audit → Alerts** (with a count in the sidebar), a chained `alert.raised` security event, and a notification to channels subscribed to **Alert**. Its evidence names secrets, addresses and record ids, never a value.
  - **Pausing:** each rule can also disable the agent (off by default). People enable it again; the emergency stop stays a human decision.
  - **Relaxing** a rule (turning it off, a higher threshold, a shorter window, no longer pausing, wider working hours) needs a second person when dual control covers "Relaxing sign-in rules, single sign-on, alert rules or dual control itself, or adding a SIEM reader".
  - **SIEM export:** `GET /siem/v1/audit-events` and `/siem/v1/access-requests` with a reader key (scrypt-hashed, shown once, revocable), after a cursor (the chain position, so nothing is missed or repeated). Records keep their chain hashes, so the SIEM can check the links. Adding a reader is audited and can need a second person.
  - **Limits:** rules see agents only, not console users. Detection runs up to a minute behind. A thief who stays under the thresholds, at the agent's usual address and hours, raises nothing. The SIEM gets the records as they are; it can check the links between them but not their signatures, which need the audit key.
- **Done when:** a query that forgets the organization filter returns nothing under RLS (test, done); deleting the newest audit records is detected against the anchor (test and e2e, done); an alert fires in e2e (done: spec 40).

### H5. Verification before production (G8)

- **In CI:** dependency audit (npm and pip), CodeQL, secret scanning, container image scanning, and SBOM generation for the images.
- **External penetration test** of the console, agent API and webhook, against a deployment with mTLS and KMS. Findings fixed and retested.
- **Threat model review** with the penetration testers; this document updated with the results.
- **Done when:** CI blocks on high-severity findings, and the penetration test report has no open high or critical findings.
- **Status:** the CI part is built (see "Security checks in CI" below). The penetration test and the threat model review are external and not started.

### H6. Agent credentials

An API key is a long-lived bearer secret. It often ends up in a `.env` file or a shell profile on a developer's machine, where any process running as that person can read it. H6 narrows that in two steps.

#### H6a. Key hygiene

*Status: built.*

- **Last use:** every use of an agent's current key records the time and the source address, on every agent API route (at most once a minute per address). The agent page, the agent list and **Settings → API clients** show it.
- **Rules,** under **Settings → Alerts & SIEM**, next to the activity rules:
  - *an old API key*: issued 90 days ago or more (7 to 730);
  - *an unused API key*: not used for 30 days (7 to 365), counted from its last use, or from its issue date if it was never used.

  Each raises one alert per key: one for its age, and one for each quiet spell. The alerts never pause the agent, and they don't count towards an emergency-stop candidate.
- **Enforcement** is off by default (warn first), so an upgrade breaks nothing. An Owner or Security Administrator can turn it on per rule. A key the rule covers is then refused with a 401 that says why, and the refusal is audited, until the agent owner rotates the key. A refused attempt doesn't count as a use. Nothing rewrites keys in the background, so turning enforcement off restores them at once. Before saving, the settings page shows which active agents' keys each rule covers now.
- **Notice:** when an enforced maximum age is two weeks away or less, responses carry `Token-Vault-Key-Expires`, as during a rotation grace period. The SDK reports it (`onKeyExpiry`), and the MCP server logs a warning.
- **Relaxing** the rules (a longer age, more unused days, turning a rule or its enforcement off) needs a second person when dual control covers alert rules.
- **Limits:** a key is still a bearer secret until it ages out. The rules are read once per 30 seconds per instance, so another instance can take that long to apply a change. Agents that sign in with workload identity don't need their key: let it go unused, and enforcement will turn it off.

#### H6b. Developer sign-in

*Status: built.*

Tools on a person's machine (`token-vault login`, the MCP server in an editor) sign in as that person instead of holding a `tvak_` key. This uses the OAuth device authorization grant (RFC 8628).

- **Flow:**
  1. The tool shows a short code.
  2. The person signs in to the console as usual (single sign-on, second factor) at `/device`.
  3. They see the tool's name and source address, pick an agent, and approve with a fresh second factor.
  4. The tool receives an access token (`tvus_`, one hour) and a refresh token (`tvur_`) that lasts for the session: 12 hours by default, 1 to 168 per organization.
  - Device codes are single use and valid for ten minutes. Polling faster than every five seconds is slowed down.
- **Acting for the person:** the session acts as the agent with the person as the acting user. The agent's grants and policies apply, a grant that refuses acting for users refuses it, and the access log records both. The person can't approve an operation their own session asked for.
- **Who:** the agent must allow developer sign-in (off by default, and turning it on is audited as a warning). The person must be its owner or hold `agent:manage:any`.
- **Checked on every request:** that the person is still an active member who may use the agent, and that the agent is active and still allows developer sign-in. If not, the session ends. Sessions are listed on the agent page, and the person, the agent's owner or an administrator can end one.
- **Narrower than a key:** developer sessions can't read raw secrets or delegate to sub-agents. Those stay with workloads (the agent's key or workload identity).
- **On the machine:** tokens are kept in the operating system's store through its own tools, with no native modules:
  - Windows: DPAPI for the user;
  - macOS: the login Keychain;
  - Linux: the Secret Service through `secret-tool`;
  - otherwise a 0600 file, and the CLI says so.

  Secrets reach those tools on stdin, never on the command line.
- **Phishing:** the device flow can be abused by someone who sends a person a code and asks them to approve it. The console shows the tool's name, address and start time, and warns to approve only a sign-in the person started themselves just now. Approval needs a fresh second factor.
- **Limits:**
  - A stolen refresh token works from anywhere until the session ends or someone ends it. It is not rotated, so several processes can share a session.
  - Anything running as the person can use the stored session through the same OS store. That is the same exposure as the person's browser session, but it no longer outlives their access.
  - Requests are not bound to the device that signed in (no proof-of-possession).

### Management keys (admin SDK)

*Status: built.*

An organization's own platform manages Token Vault through the admin API with a management key (`tvmk_`), created by an Owner. See [ADMIN_SDK.md](ADMIN_SDK.md).

- **Stored like agent keys:** a scrypt hash, shown once, rotation with a grace period, last use recorded. The H6a key rules apply (age and unused alerts, optional refusal).
- **Scoped:**
  - The key has a role other than Owner, optionally narrowed to some of the role's permissions.
  - It works only on integrations, secrets, agents and access, policies and audit.
  - It never manages people, sign-in, single sign-on, settings, workload identities or other keys, and never decides approvals.
- **A person for the dangerous part:** revealing or granting production secrets and weakening policies are always held until a person approves them. If dual control is also on for that kind, the key's creator can't approve alone.
- **Accountable:** the audit names the key (actor type `MANAGEMENT_KEY`). Agents a key registers belong to the person who created the key.
- **Limits:**
  - A stolen key can do what its role allows on those routes, without a second factor, until it is revoked or the key rules refuse it. Use narrow roles and permission lists.
  - Keys can't yet sign in with workload identity instead of a stored secret.
  - Keys keep working when the person who created them leaves. An Owner should review the keys when people leave.

### Later, if customers need it

- HSM support through PKCS#11 for the webhook key, and FIPS-validated crypto builds.
- Customer-managed keys per organization in a multi-tenant control plane.
- Signed and reproducible builds.

## Security checks in CI

The **Security** workflow (`.github/workflows/security.yml`) runs on every pull request, on every push to `main`, and every Monday, so new advisories against unchanged code show up. Each check fails the build on a **high or critical** finding; moderate and lower findings are reported but don't block.

| Check | What it covers | Blocks on |
|---|---|---|
| `npm audit` | Every workspace's dependencies, development ones included | High, critical |
| `npm audit signatures` | Registry signatures and provenance of every installed package | Any invalid signature |
| `pip-audit` | The Python SDK, and the Python tools CI installs (`deploy/k8s/requirements.txt`) | Any known vulnerability |
| CodeQL | JavaScript/TypeScript, Python and the workflows, with the `security-extended` queries; test code is excluded (`.github/codeql/codeql-config.yml`). On a pull request CodeQL reports only findings in the changed lines; pushes to `main`, the weekly run and a manual run (**Run workflow**) scan everything | Security severity 7.0 or above (`.github/scripts/sarif-gate.mjs`) |
| gitleaks | Every commit in the history | Any finding not listed in `.gitleaksignore` |
| Trivy | The five images' OS packages and runtime, built from `deploy/docker` | High, critical, where a fix exists |

**SBOMs:** each image run uploads two CycloneDX files as the `sbom-<image>` artifact, kept for 90 days:
- `<image>.image.cdx.json` lists the image's contents.
- `<image>.npm.cdx.json` lists the production npm packages bundled into it. The service images hold one bundled file, not `node_modules`, so an image scanner can't see these packages; `npm audit` covers them.

**Images:** the runtime stages apply the base image's security updates at build time (`apk upgrade`). The service images also drop npm, yarn and corepack, which the services never run.

**Dependabot** (`.github/dependabot.yml`) opens grouped weekly pull requests for npm, GitHub Actions and pip. Base images are build arguments and are updated by hand.

**When a check fails:**
1. Upgrade the package or base image. That is the normal fix.
2. If no fix exists and the finding doesn't apply to Token Vault, record it with the reason and a review date: an exception in `.trivyignore` for an image finding, an inline `gitleaks:allow` comment or a fingerprint in `.gitleaksignore` for a test value, or a `<rule-id> <file>` line in `.github/codeql/accepted-findings.txt` for a CodeQL finding.
3. Never weaken a gate to get a pull request through.

**Full scans:** a green pull request doesn't prove the whole codebase passes, because its scan covers only the changed lines. Check the run on `main` after merging. Before merging a change to the CodeQL setup, start the workflow by hand on the branch. The first full scan on `main` after H5 found 24 findings that pull requests had never reported. 18 were fixed: objects built from request keys now use `Object.fromEntries`, parsing of `.env` imports and PEM text takes linear time, and Slack replies go only to Slack's own origin. The other 6 are accepted below. The Slack reply is listed there too: after the fix, CodeQL still can't prove the configured stand-in origin is fixed.

**CodeQL findings accepted** (`.github/codeql/accepted-findings.txt`, each with its reason; review by 2027-06-30). No rule is turned off; the same finding in any other file still fails the build:
- `js/user-controlled-bypass` in the session check, delegations, the broker and Slack settings. The condition only decides whether a verification step runs (a user token, a new bot token), and skipping it grants nothing.
- `js/disabling-certificate-validation` in the webhook. The TLS handshake accepts a missing client certificate so probes reach `/healthz`, and every `/internal` route refuses a request without a verified certificate.
- `js/missing-rate-limiting` on the webhook's `/internal` routes. Only the control plane can call them (mutual TLS, HMAC, a signed decision per request), and it rate-limits its own callers.
- `js/insufficient-password-hash` in the webhook's request signing. SHA-256 digests a request body for the HMAC-signed canonical string; nothing is stored.
- `js/reflected-xss` in the webhook's responses. They are JSON (`application/json`, `nosniff`), and the webhook serves no HTML.
- `js/regex-injection` and `js/loop-bound-injection` in response filters. Custom patterns are regular expressions that administrators write on purpose, limited in number and length.
- `py/clear-text-logging-sensitive-data` in `check-manifests.py` and the Python injector. They print resource and file names, never values.
- `js/request-forgery` in Slack interaction replies. The request goes only to `https://hooks.slack.com` or the configured stand-in; only the path comes from `response_url`, which is read after Slack's signature verifies. The first full scan's finding here was real (any host could be reached) and is fixed.

**Accepted for now (moderate, no fix without a major upgrade):**
- `typeorm` 0.3 pulls in vulnerable `glob` and `minimatch`. TypeORM applies them only to file patterns from its own configuration, never to user input. The fix is TypeORM 1.x.
- `drizzle-kit`, a development tool, pulls in an old `esbuild`.

## Operating securely today (before hardening)

- **mTLS** between the control plane and webhooks, and a **KMS** (AWS KMS or Vault Transit) for the webhook key; see DEPLOYMENT.md.
- **Few privileged members:** give Owner and Vault Admin to as few people as possible; use Security Admin for approvals and Auditor for reviews.
- **Workload identity over API keys:** prefer it for applications and CI. Keep grants narrow (fields, source addresses, expiry) and use approval for production secrets.
- **Rotate the long-lived keys** on a schedule: `WEBHOOK_SIGNING_SECRET`, `AUDIT_SIGNING_KEY` and the encryption keys, using the documented rotation procedures.
- **Run Verify integrity regularly,** and keep an external copy of the chain head.
- **Network:** keep the webhook's `/internal` routes reachable only from the control plane.
