# API Reference

## Admin API: `/api/v1`

**Step-up.** Sensitive actions need a second factor entered within the last 5 minutes when the user has one (403 `MFA_STEP_UP_REQUIRED`; the console asks for a code and retries): `/secret/retrieve` (reveal), `/secretExport/request` and `/prepare`, `/secretAccess/save`, `/member/save`, `/userIssuer/save` and `/delete`, `/workloadIdentity/save` and `/delete`, `/organization/liftEmergencyStop`, `/organization/security`, `/sso/saveSettings` and `/sso/remove`, `/deviceSignIn/approve`. For a session whose second factor was the identity provider's (single sign-on with its MFA trusted), step-up means signing in with the provider again (`/auth/sso/stepUp`). Sessions end after `sessionIdleMinutes` without activity (401 `SESSION_IDLE`) and at most 8 hours after sign-in.

**Dual control.** When an organization turns it on (`dualControl` under `/organization/security`), these actions need a second person: revealing a production value (`/secret/retrieve`), granting a production secret (`/secretAccess/save`), creating, changing or deleting a workload identity (`/workloadIdentity/save`, `/delete`), weakening a policy (`/policy/save` that disables it or loosens its effect), giving an admin role (`/member/save`), relaxing sign-in rules, lengthening developer sessions, or dual control itself (`/organization/security`), relaxing alert rules (`/alert/saveSettings`), adding a SIEM reader (`/alert/createReader`), and opening up single sign-on or removing a required one (`/sso/saveSettings`, `/sso/remove`); the last five are the `security_settings` kind. The first call answers **202** with `{approval_id, status: PENDING, decision_code: DUAL_CONTROL_REQUIRED, kind, summary, expires_at, reason}` and does nothing. Another member with `grant:approve` (Owner, Security Admin) approves it under `/adminApproval`; the requester then sends the **identical** request again with the header `x-tv-approval-id: <approval_id>`. The body must match exactly (a digest is compared), the approval works once and within an hour (409 `APPROVAL_PENDING` or `APPROVAL_INVALID` otherwise). Pending requests expire after 24 hours.

**Management keys (admin SDK).** Instead of a console session, an organization's own platform can call the admin API with `Authorization: Bearer tvmk_…`, a key an Owner creates under `/managementKey`. The key acts as a member with its role, narrowed by its optional permission list, but only on the routes listed in [ADMIN_SDK.md](ADMIN_SDK.md): integrations, secrets, agents and access, policies, audit. Other routes answer 403 `MANAGEMENT_KEY_NOT_ALLOWED`. Revealing or granting production secrets and weakening policies are always held for a person, as under dual control (202 `DUAL_CONTROL_REQUIRED`, then replay with `x-tv-approval-id`), and step-up doesn't apply. 401 codes: `MANAGEMENT_KEY_INVALID`, `MANAGEMENT_KEY_REVOKED`, `MANAGEMENT_KEY_ROTATED`, `MANAGEMENT_KEY_REFUSED` (key rules, H6a). Audit records name the key, with actor type `MANAGEMENT_KEY`.

**Rate limits.** Admin API requests and failed agent authentications are counted per source address in the database, so limits hold across instances (`ADMIN_RATE_LIMIT_PER_MINUTE`, `AGENT_AUTH_FAILURES_PER_MINUTE`). Over the limit: 429 `RATE_LIMITED` with `Retry-After`.

Authenticated with the `tv_session` httpOnly cookie, which is set by `POST /auth/login` (a JWT recorded as a server-side session; API clients may send it as `Authorization: Bearer`). Org-scoped routes require a selected organization. Mutations are guarded by the RBAC matrix in `shared/src/rbac.ts`. The API follows the service template in [fileStructure.md](fileStructure.md); browse it at `/api-docs/` (OpenAPI: `/api-docs.json`).

**Routes.** Lists are `POST /<module>/getall` (filters in the JSON body, same names as the table's filters; also `pageNumber` from 1, `pageSize` up to 500 (the default), and `search`; the payload adds `total`, the number of matches across pages, also sent as `totalRecords`), a record is `GET /<module>/getbyid/:id`, create and update are `POST /<module>/save` (with `id`: update), and other actions are `POST /<module>/<action>` with `{ id, … }` in the body.

**Every response uses one envelope** (admin and agent API):

```json
{ "status": "10000", "msg": "Grant Fetched Successfully", "error": null, "details": { … }, "totalRecords": 0 }
```

`details` is the payload described below (lists: `{ items, … }`, with `totalRecords` = the number of items). A failure keeps its HTTP status and answers `{ "status": "10001", "msg": "", "error": "<message>", "code": "<CODE>", "details": { "fields": { "name": "…" } }, "totalRecords": 0 }`. A known path called with the wrong method answers 405 `METHOD_NOT_ALLOWED`.

| Method | Path | Permission | Notes |
| --- | --- | --- | --- |
| POST | `/auth/login` | public | `{email, password}` → session info; auto-selects the org when the user has exactly one. With a second factor, `mfa.pending` is true and only the MFA routes, `/auth/me`, `/auth/selectOrganization` and `/auth/logout` answer until `/auth/mfa/verify` (others: 401 `MFA_REQUIRED`). Failed attempts are throttled per email and per address (429 `TOO_MANY_ATTEMPTS`) |
| POST | `/auth/logout` | session | |
| GET | `/auth/me` | session | user, memberships, current org, role, permissions, and `mfa: {enrolled, pending, enrollmentRequired, verifiedAt, recoveryCodesLeft}` |
| POST | `/auth/mfa/verify` | session | `{code}`: a TOTP code or a recovery code, or `{passkey}`: the browser's WebAuthn response to `/auth/mfa/passkey/options`. Completes a sign-in, or refreshes the session for sensitive actions (step-up). Each code works once (401 `MFA_CODE_INVALID`) |
| POST | `/auth/mfa/passkey/options` | session | WebAuthn options to sign in or step up with one of the user's passkeys (the challenge is kept on the session: 5 minutes, single use) |
| POST | `/auth/mfa/passkey/registerOptions` · `/auth/mfa/passkey/register` | session (+ recent MFA when one exists) | Options to create a passkey, then `{response, name?}` stores it. The first second factor also returns `{recoveryCodes}` |
| POST | `/auth/mfa/passkeys` · `/auth/mfa/passkey/rename` · `/auth/mfa/passkey/remove` · `/auth/mfa/totp/remove` | session (remove: + recent MFA) | List `{id, name, deviceType, backedUp, createdAt, lastUsedAt}`; rename `{id, name}`; remove `{id}`. The last remaining second factor can't be removed on its own (409 `MFA_LAST_FACTOR`): turn two-step sign-in off instead |
| POST | `/auth/mfa/totp/start` · `/auth/mfa/totp/confirm` | session | Start: `{secret, otpauthUrl}` for an authenticator app. Confirm `{code}`: turns two-step sign-in on and returns `{recoveryCodes}` (ten, shown once) |
| POST | `/auth/mfa/disable` · `/auth/mfa/recoveryCodes` | session | `{code}`: turn it off (409 `MFA_REQUIRED_BY_ORGANIZATION` when an organization requires it), or get new recovery codes |
| POST | `/auth/sessions` · `/auth/sessions/revoke` · `/auth/sessions/revokeOthers` | session | The user's console sessions (address, browser, last activity); end one `{id}` or all others |
| POST | `/auth/changePassword` | session | `{currentPassword, newPassword}`: at least 12 characters, not the email or a common word; the user's other sessions end |
| | | | From a session that came from single sign-on, password and second-factor changes answer 403 `SSO_SESSION_CREDENTIALS` (unless single sign-on created the account), and `/auth/sessions` lists and ends only that provider's sessions |
| POST | `/auth/selectOrganization` | session | `{organizationId}`. 403 `SSO_SESSION_PINNED` from a session that came from single sign-on (it stays in its organization); 403 `SSO_REQUIRED` for an organization that requires single sign-on (Owners may, flagged `auth.sso_bypassed`) |
| POST | `/auth/sso/start` | public | `{email, organization?}` → `{redirectUrl}` to the identity provider, and a short-lived `tv_sso` cookie that ties the sign-in to this browser. 404 `SSO_NOT_CONFIGURED` when no organization uses single sign-on for the email's domain; 409 `SSO_ORGANIZATION_REQUIRED` when several do (send the organization's slug) |
| GET | `/auth/sso/callback` | public | The provider sends the browser here (the redirect URI). Redirects to `/login` signed in, or to `/login?sso_error=<code>` (`expired`, `provider`, `token`, `email`, `identity`, `not_member`, `no_role`, `disabled`, `mfa`); never JSON |
| POST | `/auth/sso/stepUp` | session from single sign-on | `{redirectUrl}`: sign in with the provider again (`prompt=login`) to confirm sensitive actions when its MFA counts as the second factor; the callback then redirects to `/sso/done` |
| POST | `/auth/forgotPassword` | public | placeholder |
| POST | `/organization/getdata` | any role | the current organization (`ssoOnly`: members must use single sign-on) |
| POST | `/sso/getSettings` | `org:read` | the single sign-on connection: `{enabled, issuer, clientId, clientSecretSet, extraScopes, emailDomains, groupsClaim, roleMappings: [{group, role}], defaultRole, jitProvisioning, ssoOnly, trustIdpMfa, requireVerifiedEmail, redirectUri, updatedAt, updatedBy, lastSignInAt}` (never the secret) |
| POST | `/sso/checkIssuer` | `org:manage` | `{issuer}` → the provider's endpoints from its discovery document; 400 with the reason otherwise |
| POST | `/sso/saveSettings` | `org:manage` + recent MFA | the fields above plus `clientSecret` (omit to keep the stored one); 400 names each bad field; the provider must answer discovery when `enabled`. Only an Owner can turn `ssoOnly` on (409 `SSO_ONLY_NEEDS_OWNER`). Opening it up is held for a second person when dual control covers `security_settings`. Turning it off or changing the provider ends its sessions |
| POST | `/sso/remove` | `org:manage` + recent MFA | removes the connection, its links to provider accounts and its sessions; passwords work again |
| POST | `/organization/save` | `org:manage` | |
| POST | `/organization/security` | `org:manage` + recent MFA | `{mfaRequirement?: off \| admins \| all, sessionIdleMinutes? (5–480), developerSessionHours? (1–168, default 12: how long a developer session lasts), dualControl?: (reveal_production \| grant_production \| workload_identity \| weaken_policy \| admin_roles \| security_settings)[]}`. Members the requirement covers (admins: Owner, Vault Admin, Security Admin) must set up an authenticator app before anything else (403 `MFA_ENROLLMENT_REQUIRED`). Requiring MFA needs your own second factor first |
| POST | `/adminApproval/getall` | any role | Admin actions held under dual control: `{items, total, canApprove}`; filter `status` |
| GET | `/adminApproval/getbyid/:id` | any role | One held action, with its status (`PENDING`, `APPROVED`, `USED`, `REJECTED`, `CANCELLED`, `EXPIRED`) |
| POST | `/adminApproval/approve` · `/adminApproval/reject` | `grant:approve` (approve: + recent MFA) | `{id, note?}`. Not your own request (403). An approval is valid for one use within an hour |
| POST | `/adminApproval/cancel` | the requester | `{id}` |
| POST | `/member/getall` | any role | |
| POST | `/member/save` | `members:manage` | `{id, role}`; the last owner cannot be demoted |
| POST | `/dashboard/getdata` | any role | overview aggregation |
| POST | `/webhook/getall` | any role | |
| GET | `/webhook/decisionKey` | any role | `{publicKey, kid, env}`: the key each customer webhook pins (`CONTROL_PLANE_DECISION_KEYS`); also public at `GET /.well-known/token-vault-webhook-key` |
| POST | `/webhook/save` | `webhook:manage` | without `id`, step 1: returns a `PENDING` webhook and a one-time `registrationChallenge` |
| GET | `/webhook/getbyid/:id` | any role | |
| POST | `/webhook/save` | `webhook:manage` | with `id`, step 2 / later changes: `authenticationType` (`MTLS` needs an `https://` URL and a control-plane client certificate) and `endpointUrl` (audited `webhook.endpoint_changed`) |
| POST | `/webhook/test` | `webhook:manage` | `{id}`: signed health challenge → `{webhook, result}` |
| POST | `/webhook/simulateOutage` | `webhook:manage` | demo: `{id, enabled}` |
| POST | `/integration/getCatalog` | any role | |
| POST | `/integration/getall` | any role | |
| POST | `/provider/getall` · GET `/provider/getbyid/:key` | any role | application definitions and catalog status |
| POST | `/secretType/getall` · GET `/secretType/getbyid/:key` | any role | secret types (spec 4.9.3) the control plane trusts: `{search?, filters: {category?}}` → `{types, categories, catalog}`; each type carries `categoryLabel`, `digest` and `source` (`catalog` or `bundled`) |
| POST | `/secret/getall` | `secret:read_metadata` | secrets, metadata only (never a value). Filters as top-level fields: `typeKey`, `category`, `project`, `workspace`, `environment`, `status` (`EXPIRED` includes secrets past their expiry), `tag`, `integrationId`, `createdFrom/To`, `updatedFrom/To`, `expiresBefore/After`, `search`, `sortBy` (`name`, `createdAt`, `updatedAt`, `expiresAt`), `sortOrder`. Deleted secrets only with `status: "DELETED"` |
| GET | `/secret/getbyid/:id` | `secret:read_metadata` | metadata, masked summary and fingerprint of the active version, every version, and `can.*` for the signed-in member |
| POST | `/secret/save` | `secret:create` (no `id`) · `secret:update_metadata` (`id`) | create (201): `{name, typeKey, environment, payload, project?, workspace?, description?, tags?, metadata?, expiresAt?, rotationEnabled?, rotationIntervalDays?, activate?, webhookId?}`. The value goes to the customer webhook, which validates it against the secret type and encrypts it. With `id`: metadata only (`name`, `description`, `tags`, `metadata`, `expiresAt`, rotation); a future `expiresAt` renews an expired secret |
| POST | `/secret/rotate` | `secret:rotate` | `{id, payload?, reason?}`: rotate now. With `payload`, that value; without, the customer webhook generates the new value (types with generated fields, e.g. `api-key`, `hmac-secret`, `aes-key`, `webhook-signing-secret`). Completes a rotation waiting for its value. A failed generated rotation is recorded and notified (`WEBHOOK_UNAVAILABLE`, `SECRET_NOT_GENERATABLE`) |
| POST | `/secret/getRotations` | `secret:read_metadata` | `{secretId?, status?}` rotation history (table `rotation_jobs`): trigger (`SCHEDULED`, `MANUAL`, `EXPIRY`), strategy, status (`PENDING`, `RUNNING`, `WAITING_FOR_VALUE`, `SUCCEEDED`, `FAILED`, `CANCELLED`), attempts, versions, error |
| POST | `/secret/retrieve` | `secret:retrieve` | `{id, version?, fields?, reason?}` → `{id, name, typeKey, version, payload, expiresAt, retrievedAt}`. Refused (and audited as `secret.access_denied`) for other roles, expired, pending, revoked or archived secrets, and destroyed versions; an older version needs `secret:manage_versions` |
| POST | `/secret/rollback` · `/secret/destroyVersion` | `secret:manage_versions` | `{id, version, reason?}`: a new active version with that version's value (history is not rewritten) · crypto-shred an inactive version |
| POST | `/secret/activate` · `/secret/revoke` · `/secret/archive` | `secret:update_metadata` · `secret:delete` · `secret:delete` | `{id, reason?}`: PENDING → ACTIVE · → REVOKED · REVOKED/EXPIRED → ARCHIVED |
| DELETE | `/secret/delete/:id` | `secret:delete` | destroys every version on the webhook (nothing changes if it is unreachable), then keeps a DELETED tombstone; the name is free again |
| POST | `/secret/keyVersion/disable` · `/secret/keyVersion/enable` | `secret:manage_versions` | `{id, version, reason?}`: a key version may (not) be used for key operations; a deactivated version cannot sign, encrypt, verify or decrypt (`KEY_VERSION_DISABLED`) |
| POST | `/secret/certificate/request` | `secret:update_value` | (201) `{id, keyAlgorithm? (EC-P256, EC-P384, RSA-2048, RSA-3072, RSA-4096; default: as now)}`: renewal of a `tls-certificate`. The webhook makes a new key (kept encrypted, never shown) and a CSR with the current subject and names → `{id, status: PENDING, csr, subject, subjectAltNames, expiresAt}`. One at a time (`CERTIFICATE_REQUEST_PENDING`); unused requests expire after 30 days |
| POST | `/secret/certificate/complete` | `secret:update_value` (+ `secret:retrieve` to issue) | `{requestId, certificate, chain?}` the certificate a CA issued for the CSR, or `{requestId, issuerSecretId, validityDays?}` an issuer of this organization (same webhook) issues it: a `ca-certificate` secret with its key (signed on the webhook), a `vault-pki-issuer` (signed by Vault's `pki/sign/<role>`), or an `acme-account` (an ACME CA such as Let's Encrypt, after DNS-01 records the webhook creates through Route 53 or Cloudflare and removes afterwards; DNS names only; the CA decides the validity, so `validityDays` is refused). → the secret with the new key and certificate as its next version. ACME can take a minute or two. `CERTIFICATE_KEY_MISMATCH`, `CERTIFICATE_EXPIRED`, `CERTIFICATE_ISSUER_INVALID`, `PROVIDER_HOST_NOT_ALLOWED`, `PROVIDER_AUTH_FAILED`, `PROVIDER_UNAVAILABLE` (retry) |
| POST | `/secret/certificate/cancel` | `secret:update_value` | `{requestId, reason?}`: the waiting key is destroyed |
| POST | `/secret/checkProvider` | `secret:read_metadata` | `{id}`: the webhook checks the stored credential works at its provider (types in `SECRET_PROVIDER_CAPABILITIES`) → `{ok, detail, code, checkedAt}`. The lifecycle job does this every 15 minutes; a new failure is notified (`secret.provider_failure`). Hosts outside the webhook's `PROVIDER_ALLOWED_HOSTS` are "not monitored", not failing |
| POST | `/secret/import` | `secret:create` | `{format: json \| env, content, name? (env), project?, workspace?, environment?, onConflict?: skip \| new_version \| fail, dryRun?}`. JSON: a list of `{name, typeKey, project?, workspace?, environment?, description?, tags?, metadata?, payload}` (or `{secrets: [...]}`, e.g. a decrypted export), at most 200; `.env`: one `env-vars` secret. → `{dryRun, results: [{index, name, outcome, secretId, issues, sameValueAs}], counts}`. Values identical to another live secret (same keyed fingerprint) are reported in `sameValueAs` |
| POST | `/secretLease/getall` | `secret:read_metadata` | `{secretId?, status?, holderId?}` leases of dynamic secrets (`ACTIVE`, `EXPIRED`, `REVOKED`, `REVOKE_FAILED`); never a credential |
| POST | `/secretLease/issue` | `secret:retrieve` | (201) `{secretId, ttlSeconds?, reason?}` a lease for the signed-in member; the credentials are returned once |
| POST | `/secretLease/renew` · `/secretLease/revoke` | `secret:retrieve` · own lease or `secret:manage_access` | `{id, ttlSeconds?}` lengthen (never past `maxExpiresAt`); `{id, reason?}` end now (the webhook drops the role; AWS session credentials expire on their own) |
| POST | `/secretType/saveCustom` | `secret:manage_types` | An organization-defined type (spec 4.9.3 K): key `custom-…`, category `custom`, same schema as catalog types; the server assigns the version. 400 with `details.issues` |
| DELETE | `/secretType/archiveCustom/:key` | `secret:manage_types` | No new secrets of it; refused while live secrets use it |
| POST | `/secretExport/getall` | `secret:read_metadata` | Export requests and `enabled` (`SECRET_EXPORT_ENABLED`) |
| POST | `/secretExport/request` | `secret:export` | (201) `{secretIds (≤100), reason}`; at most 5 per member and 20 per organization in 24 hours (429 `EXPORT_RATE_LIMITED`) |
| POST | `/secretExport/approve` · `/secretExport/reject` | `secret:manage_access` | `{id, note?}`, never by the requester (403 `SEPARATION_OF_DUTIES`); an approval is valid 1 hour |
| POST | `/secretExport/prepare` | `secret:export` | `{id, passphrase (≥12)}` requester only: values are read from the webhook and encrypted (scrypt + AES-256-GCM) → `{downloadUrl, expiresAt}` valid 10 minutes |
| GET | `/secretExport/download/:token` | `secret:export` | The encrypted file (`SecretExportFile`), once, to the requester; then the link is gone (404). Open it with `node scripts/decrypt-export.mjs file.json` |
| POST | `/secretPolicy/getall` | `secret:read_metadata` | Expiry and retention policies of the organization, its projects and workspaces |
| POST | `/secretPolicy/save` | `secret:manage_versions` | `{scope: ORGANIZATION \| PROJECT \| WORKSPACE, project?, workspace?, expiryWarningDays, defaultExpiresInDays, keepVersions, keepDays}` (each a number or null = not set here). Replaces that level's policy; all null removes it. The most specific level that sets a value wins, then the secret type's default |
| DELETE | `/secretPolicy/delete/:id` | `secret:manage_versions` | |
| POST | `/notificationChannel/getall` | `notification:manage` | Channels with their last delivery |
| POST | `/notificationChannel/save` | `notification:manage` | (201 on create) `{id?, name, kind: EMAIL \| WEBHOOK \| SLACK, enabled, events: [secret.created, secret.updated, secret.expiring, secret.expired, secret.rotation_scheduled, secret.rotation_succeeded, secret.rotation_failed, secret.access_denied, secret.revoked, secret.provider_failure, audit.anchored, alert.raised], scope?: {project?, environment?}, recipients? (EMAIL), url? (WEBHOOK; https in production), rotateSigningSecret? (WEBHOOK), slackChannelId? (SLACK)}`. A webhook channel's `signingSecret` is returned once, on creation or replacement |
| DELETE | `/notificationChannel/delete/:id` | `notification:manage` | |
| POST | `/notificationChannel/test` | `notification:manage` | `{id}`: sends a test notification now, returns the delivery |
| POST | `/notificationChannel/getDeliveries` · `/notificationChannel/retryDelivery` | `notification:manage` | `{channelId?, status?}` recent deliveries (`PENDING`, `DELIVERED`, `FAILED`); `{id}` send a failed one again |
| POST | `/secretAccess/getall` | `secret:read_metadata` | `{secretId?, agentId?, status?}` grants; a secret's list includes the selector grants that cover it. Each grant: agent, secret or selector, `fields` (empty: all), `versions`, `allowedCidrs`, `requireApproval`, validity, `status`, `useCount`, `lastUsedAt` |
| POST | `/secretAccess/save` | `secret:manage_access` | (201) `{agentId, secretId | selector: {project?, workspace?, environment?, typeKey?, tag?}, fields?, versions? (ACTIVE, ANY), allowedCidrs?, requireApproval?, validFrom?, expiresAt?, description?, allowRetrieve? (default true), keyOperations? (sign, verify, encrypt, decrypt, mac)}`: one secret, or every secret matching the selector (also secrets created later). `allowRetrieve: false` with key operations: the agent uses the key but never reads it (`RETRIEVE_NOT_PERMITTED`) |
| POST | `/secretAccess/revoke` | `secret:manage_access` | `{id, reason?}`; held retrievals under the grant lapse |
| POST | `/secretAccess/getApprovals` | `secret:read_metadata` | `{status?}` retrievals held for approval, each with `policy: {id, name}` when a secret policy held it (null: the grant) |
| POST | `/secretAccess/approve` · `/secretAccess/reject` | `secret:manage_access` | `{id, note?}`; never by the agent's owner (403); valid 15 minutes, for that exact request, once |
| POST | `/integration/save` | `integration:manage` | create (no `id`). PAT: `{provider, webhookId, displayName, environment, accountLabel, authType: "PAT", secret, allowedResources, description}`. GitHub App: `{…, authType: "GITHUB_APP", appId, installationId (optional), keySource: "stored" \| "webhook_env", privateKey (PEM, when stored)}`; `accountLabel` is optional and defaults to the installation's account. Secrets are forwarded to the webhook and never stored. An invalid key or unknown installation returns 400 `INVALID_PRIVATE_KEY` / `INSTALLATION_NOT_FOUND` / `APP_KEY_NOT_CONFIGURED` |
| GET | `/integration/getbyid/:id` | any role | includes granted agents |
| POST | `/integration/save` | `integration:manage` | with `id`: metadata only |
| POST | `/integration/test` | `integration:manage` | `{id}`: webhook decrypts the credential and calls the provider |
| POST | `/integration/setAccessMode` | `integration:manage` | `{id, accessMode}`: `BROKERED` (default), `DECISION_ONLY` or `SHORT_LIVED_CREDENTIAL` (GitHub App and OAuth integrations only, else 400). Audited; leaving Brokered is a warning |
| POST | `/integration/setRotationPolicy` | `integration:manage` | `{id, intervalDays}` (7–730, or `null` to remove): rotation reminder; the detail returns `rotationIntervalDays`; audited |
| POST | `/integration/checkCredentials` | `integration:manage` | re-tests every credential of the organization now (the scheduled check): returns `{valid, rejected, unknown, skipped}`; rejected → Invalid, recovered → Connected, both audited |
| POST | `/integration/rotate` | `integration:manage` | `{id, …}`. PAT: `{secret}`. GitHub App: `{privateKey}` (400 `KEY_MANAGED_BY_WEBHOOK` if the key lives in the webhook's environment). OAuth: 400 `RECONNECT_REQUIRED` |
| POST | `/integration/oauthStart` | `integration:manage` | `{provider, authType, webhookId, displayName, environment, clientId, clientSecret, allowedResources, …}` → `{authorizeUrl}` (see [OAUTH.md](OAUTH.md)) |
| POST | `/integration/oauthComplete` | `integration:manage` | `{code, state}` from the provider redirect; only the admin who started, once, within 10 minutes (`OAUTH_STATE_INVALID` otherwise) → integration |
| POST | `/integration/oauthCancel` | `integration:manage` | `{state}`: discard a pending connection |
| POST | `/integration/disable` · `/integration/enable` | `integration:manage` | `{id}` |
| DELETE | `/integration/delete/:id` | `integration:manage` | webhook crypto-shreds the credential; grants are revoked |
| POST | `/agent/getall` · GET `/agent/getbyid/:id` | any role | Each agent has `credentialLastUsedAt` and `credentialLastUsedIp` (the current key's last use) and `keyHygiene` `{ageDays, unusedDays, oldAt, unusedAt, old, unused, refusedBecause}` under the organization's key rules |
| POST | `/agent/save` | `agent:manage` | create (no `id`): returns `{agent, credential: {apiKey, keyId, issuedAt}}`. **The key is shown once** |
| POST | `/agent/save` | `agent:manage` (owner) | with `id`: update |
| POST | `/agent/rotateCredential` | `agent:manage` (owner) | `{id, graceMinutes?}` (0–1440, default 0): how long the old key keeps working; returns the new key once |
| POST | `/agent/revokePreviousCredential` | `agent:manage` (owner) | `{id}`: ends the grace period: the old key stops working now |
| POST | `/agent/disable` · `/agent/enable` | `agent:manage` (owner) | `{id}` |
| POST | `/agent/revokeGrants` | `grant:revoke` | `{id, …}` |
| POST | `/apiClient/getall` | any role | key IDs and masked keys only, with `lastUsedAt`, `lastUsedIp` and `keyHygiene` |
| POST | `/grant/getall` | any role | `{status?, agentId?, integrationId?}` |
| POST | `/grant/savemulti` | `grant:manage` | one agent, several applications: `{agentId, items: [{integrationId, scopes, repositories, name?}] (1–10, each integration once), validFrom, expiresAt, rateLimitPerMinute, …}` with the same shared fields as `/grant/save`. Creates one grant per item, all or none; a problem is reported as `items.<n>.<field>`. Default names: "<agent> → <integration>". 201 `{items: GrantDetail[]}` |
| POST | `/grant/save` | `grant:manage` | optional budgets `maxRequestsPerDay` (rolling 24 h) and `maxWritesPerHour` (rolling hour); `null` = no limit; `onBehalfOf` (`ALLOWED` default, `REQUIRED`, `NOT_ALLOWED`) and `allowedUserGroups` for acting on behalf of users |
| GET | `/grant/getbyid/:id` | any role | usage, history, versions, matching policies |
| POST | `/grant/revoke` | `grant:revoke` | `{id, reason}`; takes effect on the next authorization check |
| POST | `/grant/approve` | `grant:approve` | `{id}`: simulated approval |
| POST | `/grant/extend` | `grant:manage` | `{id, expiresAt}` |
| POST | `/grant/newVersion` | `grant:manage` | `{id, …}`: edit restrictions → new version; the old version becomes `SUPERSEDED` |
| POST | `/grant/expireNow` | `grant:manage` | `{id}`: demo (Scenario E) |
| POST | `/policy/getall` | any role | `{target?: integration \| secret}` one kind of policy (default: both) |
| POST | `/policy/save` | `policy:manage` | create, or update with `id`; `target`: `integration` (default) or `secret` (agent requests for secrets: `effect` `DENY`, `REQUIRE_APPROVAL` or `ALLOW`; `integrationSelector` `any`; `conditions.operations` `secret.retrieve`, `secret.lease`, `secret.sign`, `secret.verify`, `secret.encrypt`, `secret.decrypt`, `secret.mac` or `*`; `conditions.environment` the secret's; `conditions.arguments` on `secret.name`, `secret.project`, `secret.workspace`, `secret.environment`, `secret.type`, `secret.category`, `secret.tags`, `request.operation`, `request.reason`, `request.version`, `request.fields`). A policy keeps its target. `effect`: `DENY`, `ALLOW`, `REQUIRE_APPROVAL` or `FILTER` (with `responseFilter: {mask: [email|phone|credit_card|ip_address|secret], customPatterns: [{name, pattern}], removeFields: [], promptInjection: off|flag|block}`); `conditions.operations`: exact operation ids or selectors that also cover operations published later (`*`, `github.*` for every operation of an application, `risk:read` / `risk:write` / `risk:destructive`, `github:write` for one risk in one application); `conditions.arguments`: up to 10 `{field, op, value}` argument rules (`field` is `input.<name>`, `resource.<name>`, or `user.sub`, `user.email`, `user.name`, `user.groups`, `user.issuer` for the user the agent acts for; `op` is one of `equals, not_equals, contains, not_contains, matches, not_matches, in, not_in, longer_than, greater_than, less_than`) |
| POST | `/organization/getEmergencyStop` | any role | `{stopped, stoppedAt, stoppedBy, stoppedByName, reason}` |
| POST | `/organization/emergencyStop` | `grant:revoke` | `{reason}`: denies every agent request with `EMERGENCY_STOP` until lifted |
| POST | `/organization/liftEmergencyStop` | `grant:approve` | `{note?}` |
| POST | `/accessRequest/getall` · GET `/accessRequest/getbyid/:id` | `audit:read` | filters (body): `agentId, integrationId, grantId, decision, operation, from, to, search, user, sessionId` (`user` matches the subject or email of the user the agent acted for); each record has `onBehalfOf` |
| POST | `/auditEvent/getall` · GET `/auditEvent/getbyid/:id` | `audit:read` | filters (body): `eventType, outcome, actorType, search, category=security` |
| POST | `/grantRequest/getall` · GET `/grantRequest/getbyid/:id` | any role | just-in-time access requests (`{status: "PENDING"}`); includes the `pending` count |
| POST | `/grantRequest/approve` | `grant:approve` | `{id, durationMinutes, operations?, repositories?, rateLimitPerMinute?, note?}`; may narrow but not widen the request; the agent's owner cannot approve it; creates an expiring grant |
| POST | `/grantRequest/reject` | `grant:approve` | `{id, note?}` |
| POST | `/approval/getall` · GET `/approval/getbyid/:id` | any role | requests held by `REQUIRE_APPROVAL` policies, with the exact operation, resource and input (`{status: "PENDING"}`); includes the `pending` count |
| POST | `/approval/approve` | `grant:approve` | `{id, note?}`; the agent's owner cannot approve it; the agent may then run that exact request once, within 15 minutes |
| POST | `/approval/reject` | `grant:approve` | `{id, note?}`; the same request is answered with `APPROVAL_REJECTED` for 24 hours |
| POST | `/session/getall` | `audit:read` | `{search?, agentId?}`: requests grouped by session id (or trace id) and agent: `sessionLabel`, `requests`, `allowed`, `denied`, `held`, `firstAt`, `lastAt`, `integrations`, `users`, `subAgents` |
| POST | `/session/getdatabyid` | `audit:read` | `{id: sessionId, agentId?}`: the summary plus `timeline` (every request, oldest first) and `approvals` asked for during the session |
| POST | `/delegation/getall` | any role | `{agentId?}` or `{grantId?}`: sub-agent delegations with effective `status` (`ACTIVE`, `EXPIRED`, `REVOKED`, also when one up the chain was revoked), `statusReason` and `used` |
| POST | `/delegation/revoke` | `grant:revoke` | `{id, reason}`; stops it and everything delegated from it |
| POST | `/slackSettings/getdata` | any role | the Slack connection (workspace, channel, token hint, `interactionsUrl`); secrets are never returned |
| POST | `/slackSettings/save` | `policy:manage` | `{botToken?, signingSecret?, channelId, enabled}`; a new token is checked with Slack (`auth.test`); both secrets are required the first time and stored encrypted |
| POST | `/slackSettings/test` · `/slackSettings/disconnect` | `policy:manage` | send a test message · disconnect |
| POST | `/userIssuer/getall` | any role | identity providers trusted to vouch for users (public keys only) |
| POST | `/userIssuer/save` | `policy:manage` | `{id?, name, issuer, audience, publicKey, groupsClaim?, maxTokenLifetimeSeconds?, enabled?}`; `publicKey` is PEM or JWK (RSA 2048+, EC P-256/P-384, Ed25519), private keys are refused; `issuer` is unique per organization |
| DELETE | `/userIssuer/delete/:id` | `policy:manage` | tokens from it are refused from the next request |
| POST | `/userIssuer/verifyToken` | `policy:manage` | `{token}` → `{valid: true, user}` or `{valid: false, reason}`; runs nothing |
| POST | `/workloadIdentity/getall` | any role | workload identities (issuers of workload tokens the organization trusts) with `activeSessions` |
| POST | `/workloadIdentity/save` | `policy:manage` | `{id?, name, kind: kubernetes \| github_actions \| oidc, issuer, audience, jwks? \| jwksUrl?, maxTokenLifetimeSeconds? (60–604800, default 86400), sessionTtlSeconds? (60–3600, default 900), bindings: [{agentId, subject, claims?: {path: pattern}}], enabled?}`; `jwks` is a public JWKS (private keys refused), `jwksUrl` an `https://` address on `WORKLOAD_JWKS_ALLOWED_HOSTS`; `subject` and claim patterns use `*`; a bare `*` subject needs a claim condition; `issuer` + `audience` unique per organization. Changing the issuer, audience, keys or bindings, or disabling, ends the identity's sessions |
| DELETE | `/workloadIdentity/delete/:id` | `policy:manage` | sign-ins with its tokens are refused; its sessions end |
| POST | `/workloadIdentity/sessions` · `/workloadIdentity/revokeSessions` | any role · `policy:manage` | `{id}`: active sessions (agent, subject, source address, expiry); end them all |
| POST | `/deviceSignIn/lookup` | any role | `{userCode}` (`WDJB-MJHT`, case and dash optional) → `{userCode, clientName, clientIp, createdAt, expiresAt, status, agents: [{id, name, environment}]}`: what asks to sign in, and the agents you may pick (owner, or `agent:manage:any`; developer sign-in allowed; active). 404 when no sign-in waits for the code |
| POST | `/deviceSignIn/approve` · `/deviceSignIn/deny` | any role (approve: recent MFA) | `{userCode, agentId}` · `{userCode}`; audited `developer.sign_in_approved` / `developer.sign_in_denied` |
| POST | `/managementKey/getall` | Owner (`org:manage`) | every management key, active and revoked: `{id, name, description, role, permissions, status, maskedKey, keyId, issuedAt, lastUsedAt, lastUsedIp, previousKeyExpiresAt, createdBy, createdAt, revokedAt, revokedBy, keyHygiene}`, never the key |
| POST | `/managementKey/create` | Owner, recent MFA; an admin role is under dual control (`admin_roles`) | `{name, description?, role: VAULT_ADMIN \| SECURITY_ADMIN \| DEVELOPER \| AUDITOR, permissions?: [within the role]}` → 201 `{key, managementKey: "tvmk_…"}`, shown once; audited `management_key.created` |
| POST | `/managementKey/rotate` · `/revokePrevious` · `/revoke` | Owner (rotate: recent MFA) | `{id, graceMinutes? (0–10080)}` → `{key, managementKey}` · `{id}` ends the old key's grace period · `{id}` revokes at once |
| POST | `/developerSession/getall` · `/developerSession/revoke` | any role | `{agentId?}`: current developer sessions (yours; your agents'; all with `agent:manage:any`) as `{id, agent, user, clientName, createdIp, createdAt, expiresAt, lastUsedAt, lastUsedIp}` · `{id}`: ends one (audited `developer.session_ended`) |
| POST | `/workloadIdentity/testToken` | `policy:manage` | `{id, token}` → `{valid: true, subject, expiresAt, agents, claims}` or `{valid: false, reason}`; signs nothing in |
| POST | `/auditEvent/verifyIntegrity` | `audit:read` | verifies both audit hash chains, against every anchor in the database, the anchor file and S3 → `{ok, verifiedAt, chains: [{table, ok, chainedRecords, legacyRecords, headSeq, headHash, problems, anchor, anchorSourcesUnavailable}]}` |
| POST | `/auditEvent/verifyAnchor` | `audit:read` | `{anchor}` (JSON text or object): checks one chain against an anchor kept elsewhere → a chain result as above; 400 `INVALID_ANCHOR`, `ANCHOR_OTHER_ORGANIZATION`, `ANCHOR_SIGNATURE_INVALID` |
| POST | `/alert/getall` | `audit:read` | `{status?: OPEN \| ACKNOWLEDGED \| RESOLVED, rule?, agentId?, limit? (1–500, default 100)}` → `{items, open, acknowledged}`, newest first |
| GET | `/alert/getbyid/:id` | `audit:read` | one alert: rule, severity, agent, title, detail, evidence (counts, addresses, secret names; never a value), window, `agentPaused`, who acknowledged and resolved it |
| POST | `/alert/acknowledge` · `/alert/resolve` | `alert:manage` | `{id, note?}`; 409 once resolved (or, to acknowledge, once acknowledged). Audited as `alert.acknowledged` / `alert.resolved` |
| POST | `/alert/checkNow` | `alert:manage` | runs the rules for this organization now → `{raised}` (the job runs every `ALERT_INTERVAL_MS` anyway) |
| POST | `/alert/getSettings` · `/alert/saveSettings` | `audit:read` · `alert:manage` + recent MFA | `{rules: {read_burst, new_source_address, off_hours, repeated_refusals, key_age, key_unused, emergency_stop_candidate: {enabled, threshold?, windowMinutes?, pauseAgent, enforce?}}, workingHours: {days: [1–7], start: "HH:MM", end: "HH:MM", timeZone} \| null}`; `key_age` and `key_unused` (days) take `enforce` instead of `pauseAgent`: refuse such agent keys until rotated; `enforce` on another rule is a 400. 400 names each bad field. Relaxing a rule (including turning enforcement off) is held for a second person when dual control covers `security_settings` |
| POST | `/alert/getReaders` · `/alert/createReader` · `/alert/revokeReader` | `alert:manage` (create: + recent MFA, dual control `security_settings`) | SIEM readers; `{name}` → 201 `{reader, key}` (the key `tvsr_…` is returned once); `{id}` |
| POST | `/accessReview/getdata` | any role | active grants with review status, 30-day usage, due / unused / expiring counts (`{summary: "1"}` for counts only) |
| POST | `/accessReview/certify` | `grant:revoke` | `{grantIds[], note?}`: records the review and restarts the 30-day interval. Revoke with `/grant/revoke` |
| POST | `/demo/reset` | `demo:reset` | |
| POST | `/demo/tamperAudit` | `demo:reset` | demo only: edits the newest chained audit event directly in the database (bypassing the append-only trigger) to demonstrate detection |

## Agent API: `/agent/v1`

The same envelope as the admin API: `details` holds the bodies shown below (for `request/execute` the decision, also for denials, whose envelope has `status: "10001"`, `code` = `decision_code` and `error` = `reason`). Delegations: `POST /delegation/save`, `POST /delegation/getall`, `POST /delegation/revoke` `{id, reason?}`; `GET /accessRequest/getbyid/:id` reads a just-in-time request.

Authenticated **only** with `Authorization: Bearer tvak_<keyId>_<secret>` (the agent's key), a sub-agent's delegation token (`tvdt_…`), or a workload session (`tvws_…`, below). Admin cookies are ignored here.

**Developer sign-in** (hardening H6b; OAuth device authorization grant, RFC 8628; no `Authorization` header unless noted):

- `POST /agent/v1/auth/device/start` `{client_name?}` → `{device_code: "tvdc_…", user_code: "WDJB-MJHT", verification_uri, verification_uri_complete, expires_in: 600, interval: 5}`. 429 `RATE_LIMITED` above 10 a minute per address.
- `POST /agent/v1/auth/device/token` `{device_code}` → 400 with code `authorization_pending`, `slow_down` (poll every `interval` seconds), `access_denied` or `expired_token`; once approved, `{access_token: "tvus_…", refresh_token: "tvur_…", token_type, expires_at, expires_in, session_id, session_expires_at, agent, user, organization}`, once.
- `POST /agent/v1/auth/developer/refresh` `{refresh_token}` → a new access token (same shape, without `refresh_token`); 401 `SESSION_ENDED` when the session is over or the person may no longer use the agent.
- `POST /agent/v1/auth/developer/logout` (Bearer access token, or `{refresh_token}`) → `{ended}`.
- `POST /agent/v1/auth/developer/session` (Bearer access token) → `{session_id, agent, user: {id, email, name, role}, organization_id, client_name, access_expires_at, session_expires_at}`.

The access token is sent like an agent key on every agent route. Requests act as the agent with the person as the acting user (`acting_for.issuer: "token-vault-console"`); sending `on_behalf_of` as well is 403 `USER_TOKEN_INVALID`. Secret routes and `/delegation/save` answer 403 `DEVELOPER_SESSION_NOT_ALLOWED`.

**Workload identity:** `POST /agent/v1/auth/workload` (no `Authorization` header) `{token, identity_id?, agent_id?}`: a Kubernetes service account token, GitHub Actions OIDC token or other OIDC token from an issuer registered under `/api/v1/workloadIdentity` → `{access_token: "tvws_…", token_type: "Bearer", expires_at, expires_in, agent_id, agent_name, identity_id, subject}`. The session authenticates as the bound agent until `expires_at` (the identity's session length, never past the token's expiry). Refusals: 401 `WORKLOAD_TOKEN_INVALID` (signature, issuer, audience, expiry, lifetime), 403 `WORKLOAD_NOT_BOUND`, 403 `AGENT_DISABLED`, 409 `WORKLOAD_AMBIGUOUS` (give `identity_id` or `agent_id`), 429 `RATE_LIMITED`, 503 `WORKLOAD_KEYS_UNAVAILABLE`; each audited as `workload.login_failed`, sign-ins as `workload.login`.

**Secrets** (Secret Management, see [SECRET_MANAGEMENT.md](SECRET_MANAGEMENT.md)): an agent reads a secret only under a secret access grant (default deny). Sub-agents (delegation tokens) cannot read secrets.

| Method | Path | Body | Result |
| --- | --- | --- | --- |
| POST | `/agent/v1/secret/getall` | | `{items: [{secret_id, name, type_key, project, workspace, environment, status, active_version, expires_at, grant_id, fields, versions, requires_approval}]}`, never a value |
| POST | `/agent/v1/secret/retrieve` | `{secret_id}` or `{name, project?, workspace?, environment?}`, plus `version?`, `fields?`, `reason?`, `approval_id?` | 200 `{secret_id, name, type_key, version, payload, expires_at, retrieved_at, grant_id, request_id}` with only the fields asked for (default: those the grant allows); 202 `{approval_id, status: "PENDING", expires_at, decision_code: "APPROVAL_REQUIRED"}` when the grant or a secret policy requires approval (retry with `approval_id` once approved) |

| POST | `/agent/v1/secret/lease` | Dynamic secrets: the same target as retrieve, plus `ttl_seconds?`, `reason?`, `approval_id?` | 201 `{lease_id, secret_id, name, type_key, credentials, expires_at, max_expires_at, renewable, grant_id, request_id}`: short-lived credentials created by the customer webhook (a PostgreSQL role with `VALID UNTIL` and the secret's grants, or AWS STS session credentials). A grant limited to some fields cannot issue leases (`LEASE_NOT_PERMITTED`). 202 when the grant requires approval |
| POST | `/agent/v1/secret/lease/renew` | `{lease_id, ttl_seconds?}` | A lease this agent holds, up to `max_expires_at` (`LEASE_AT_MAXIMUM`, `LEASE_NOT_RENEWABLE`) |
| POST | `/agent/v1/secret/lease/revoke` | `{lease_id, reason?}` | End it now |

| POST | `/agent/v1/secret/key/{operation}` | `sign`, `verify`, `encrypt`, `decrypt` or `mac`: the same target as retrieve, plus `data` (base64, ≤64 KiB), `signature?` or `mac?` (verify), `ciphertext?` (decrypt), `aad?` (encrypt/decrypt), `algorithm?` (JOSE names: PS256…, RS256…, ES256/384/512, EdDSA, HS256/384/512, A256GCM, RSA-OAEP-256), `version?` (verify), `reason?`, `approval_id?` | 200 `{secret_id, name, operation, version, algorithm, signature \| valid \| ciphertext \| plaintext \| mac, grant_id, request_id}`. The customer webhook uses the key (or Vault Transit / AWS KMS does); it never leaves. Needs a grant listing the operation (`KEY_OPERATION_NOT_PERMITTED`), allowed by the key's usage policy (`KEY_OPERATION_NOT_ALLOWED`) and its type (`KEY_OPERATION_NOT_SUPPORTED`), on an enabled version (`KEY_VERSION_DISABLED`). Signing, encrypting and MACs use the active version; verify uses `version` (default active); decrypt the version its `tv:v<n>:` ciphertext names. ECDSA signatures are r ‖ s. 202 when the grant holds operations for approval (the approval covers that exact input) |

Dynamic secrets are never returned by `/retrieve` (`SECRET_IS_DYNAMIC`): their stored value is the administrative credential leases are created with. Expired leases are ended at the provider by the lifecycle job.

Refusals (each audited as `secret.access_denied`): `SECRET_ACCESS_DENIED` (no grant, or no such secret: the same answer), `POLICY_DENIED` (a secret policy, named in the message and the audit), `IP_NOT_ALLOWED`, `SECRET_FIELDS_NOT_PERMITTED`, `SECRET_VERSION_NOT_PERMITTED`, `SECRET_EXPIRED`, `SECRET_NOT_ACTIVE`, `SECRET_VERSION_DESTROYED`, `AGENT_DISABLED`, `EMERGENCY_STOP`, `APPROVAL_MISMATCH`, `APPROVAL_REJECTED`, `APPROVAL_USED`, `APPROVAL_EXPIRED`, `DELEGATION_NOT_ALLOWED`; and without refusal audit: `SECRET_AMBIGUOUS` (a name in several scopes), `SECRET_FIELD_UNKNOWN`.

`POST /agent/v1/request/execute`

```json
{
  "integration_id": "int_github_001",
  "operation": "github.issues.create",
  "resource": { "repository": "demo-org/demo-repo" },
  "input": { "title": "Token Vault POC test", "body": "Created through credential brokering." },
  "idempotency_key": "demo-request-0001",
  "on_behalf_of": "eyJhbGciOiJFUzI1NiJ9.…"
}
```

`session_id` and `session_label` are optional: the agent's session (conversation, task, job) this call belongs to. The optional `traceparent` header carries W3C trace context. When either is sent, the response includes `"trace": { "session_id", "trace_id", "span_id", "parent_span_id" }` and the access record keeps it (see *Sessions* in [AGENTS.md](AGENTS.md#sessions-and-tracing)).

`on_behalf_of` is optional: a signed user token (JWT) from an issuer registered under Settings → User Identity. With it, the agent acts for that user (see below).

Response (the same shape for allow and deny):

```json
{
  "request_id": "req_…",
  "correlation_id": "corr_…",
  "decision": "ALLOW",
  "decision_code": "ALLOWED",
  "reason": "Authorized by grant \"GitHub Issue Creation\".",
  "matched_rule": { "type": "grant", "id": "grt_…", "name": "GitHub Issue Creation" },
  "grant_id": "grt_…",
  "execution": { "status": "SUCCEEDED", "webhook_status": "OK", "upstream_status": 201, "duration_ms": 182, "simulated": true, "idempotent_replay": false, "credential": null },
  "result": { "number": 44, "title": "Token Vault POC test", "state": "open", "html_url": "…" },
  "checks": [{ "step": 1, "name": "Authenticate caller", "passed": true, "detail": "…" }]
}
```

**Access modes.** When the integration is not brokered, an allowed request is not run. The response has `execution.status: "HANDED_OFF"`, `result: null` and:

```json
"authorization": {
  "mode": "DECISION_ONLY",
  "decision_token": "eyJhbGciOiJFZERTQSIs…",
  "expires_at": "2026-11-12T10:02:00.000Z"
}
```

In `SHORT_LIVED_CREDENTIAL` mode, `authorization.credential` adds the token the customer webhook issued: `{type, token, token_type: "Bearer", expires_at, repositories?, permissions?, scopes?}`. The audit records what was issued (`execution.credential`), never the token. The decision token is a compact JWS (`alg: EdDSA`, `typ: tv-decision+jwt`) with the claims `iss`, `sub` (agent), `jti` (request id), `iat`, `exp`, `org_id`, `integration_id`, `provider`, `operation`, `resource`, `input_sha256` (SHA-256 of the input as canonical JSON, keys sorted), `mode`, and when they apply `on_behalf_of`, `delegation_id`, `approval_id`. Verify it with the keys at `GET /.well-known/jwks.json` (public, cached 5 minutes), or with the SDK's `verifyDecisionToken`. A Filter responses policy can't apply outside Brokered mode, so a request it covers is denied with `FILTER_NEEDS_BROKERED` (403).

HTTP status codes: 200 allowed · 202 waiting for human approval · 400 malformed or unknown operation · 401 unauthenticated (including a key the organization's key rules refuse; the reason says to rotate it) · 403 denied (including `APPROVAL_REJECTED`, `EMERGENCY_STOP` and the `USER_*` codes) · 404 unknown integration · 409 `APPROVAL_INVALID` · 429 rate limited or `BUDGET_EXCEEDED` · 502 upstream error · 503 webhook unavailable.

**Human approval.** When a `REQUIRE_APPROVAL` policy matches a request that every other check allows, nothing runs. The response is HTTP 202 with `decision: "DENY"`, `decision_code: "APPROVAL_REQUIRED"` and:

```json
"approval": { "approval_id": "apv_…", "status": "PENDING", "expires_at": "…" }
```

Sending the same request again returns the same pending approval rather than a new one. Once a human approves it, send the identical request again (same integration, operation, resource and input), optionally with `"approval_id": "apv_…"`. All checks run again, so a revoked grant still wins, and the approval is then used up: the response carries `approval.status: "EXECUTED"`. A request with an `approval_id` that is unknown, for a different request, expired or already used is denied with `APPROVAL_INVALID`. An agent can have at most 10 approvals waiting; pending approvals lapse after 1 hour.

**Acting on behalf of a user.** With `on_behalf_of`, the token is verified first: signature (RS256/384/512, ES256/384 or EdDSA with the issuer's public key), `iss` registered and enabled, `aud` matching, `exp` not passed, lifetime within the issuer's maximum, and a `sub`. Any failure is denied with `USER_TOKEN_INVALID` (403), recorded, and nothing runs. Then step 9 (*Acting user*) applies the grant's setting and the user's own permissions from the token's `token_vault` claim:

| Code | When |
| --- | --- |
| `USER_REQUIRED` | The grant works only on behalf of a user, and the request has no user token |
| `USER_NOT_ALLOWED` | The grant works only for the agent itself, or the user is not in its allowed groups |
| `USER_PERMISSION_DENIED` | The operation or resource is outside the user's `token_vault` permissions |

The response then carries `"acting_for": { "sub", "email", "name", "issuer" }`. Approvals are bound to the user: an approval for one user's request is `APPROVAL_INVALID` for another user. `GET /agent/v1/approval/getbyid/:id` includes `on_behalf_of` (`sub`, `issuer`), and capabilities include each grant's `on_behalf_of` (`ALLOWED`, `REQUIRED` or `NOT_ALLOWED`) and `allowed_user_groups`.

**Response filtering.** When `FILTER` policies match an allowed request, the result is filtered (by the customer webhook, or by the control plane if the webhook did not) and the response carries `"filtering": { "policies", "masked": [{kind, count}], "removed_fields", "prompt_injection": { "detected", "signals": [{path, signal}] }, "withheld" }`. A withheld result (likely prompt injection with `promptInjection: block`, or too large to inspect) returns HTTP 200 with `decision: "ALLOW"`, `decision_code: "RESPONSE_WITHHELD"` and `result: null`; the operation did run. Access records include `filtering` (counts and signals, never values, and `appliedBy`: `webhook` or `control-plane`).

**Delegation to sub-agents.** `Authorization: Bearer tvdt_…` (a delegation token) works on every agent endpoint except `POST /accessRequest/save` (403). The request is evaluated as the delegating agent's, restricted to the delegated grant, operations, resources and request cap; the response then carries `"delegation": { "delegation_id", "label", "used", "max_requests" }`.

| Code | HTTP | When |
| --- | --- | --- |
| `DELEGATION_DENIED` | 403 | Outside the delegated grant, operations or resources; the request cap is used up; or the sub-agent sent its own user token |
| `DELEGATION_REVOKED` | 403 | The delegation, or one it came from, was revoked |
| `DELEGATION_EXPIRED` | 403 | The delegation, or one it came from, expired |

`POST /agent/v1/delegation/save` `{grant_id, label, operations[], resources[]?, expires_in_seconds? (60–86400, default 3600), max_requests?, on_behalf_of?}` returns 201 with the delegation and its `token` (shown once). Called with a delegation token, it delegates further from that delegation (`grant_id` optional). 400 when it would widen anything or includes a destructive operation, 403 when the grant is not active or the depth would exceed 3, 429 at 50 active delegations. `POST /agent/v1/delegation/getall` lists what the caller delegated (with `status`, `used`); `POST /agent/v1/delegation/revoke` (`{id, reason?}`) `{reason?}` revokes one (and so everything delegated from it).

`GET /agent/v1/approval/getbyid/:id` returns one of the agent's own approvals: `status` (`PENDING`, `APPROVED`, `REJECTED`, `EXPIRED` or `EXECUTED`), the exact `integration_id`, `operation`, `resource` and `input` that were approved, `decision_note` and `executed_request_id`.

`GET /agent/v1/request/getbyid/:id` returns one of the calling agent's own requests.

`POST /agent/v1/accessRequest/save` submits a just-in-time access request: `{integration_id, operations[], repositories[], justification, duration_minutes, denied_request_id?}`. It returns 201 with a `PENDING` request, 200 with `duplicate: true` if an identical request is already pending, 400 for destructive or unknown operations, and 429 once the agent has 3 pending requests. `GET /agent/v1/accessRequest/getbyid/:id` returns the status of one of the agent's own requests, including `grant_id` and `grant_expires_at` once approved.

`POST /agent/v1/operation/getall` returns the shape of every operation of the applications the calling agent has a grant on (any status): the primary resource and extra resource fields (name, label, anchored pattern, example), and per operation its id, label, risk, whether the resource is required, and its inputs (type, required, maximum length). `version` changes whenever one of those definitions changes. Definitions are not secret; the MCP server uses this to offer typed tools. Authorization is still decided per request.

`POST /agent/v1/capability/getdata` returns the calling agent's own grants: integration, operations, repositories, status and expiry. Revoked and expired grants are listed with their status, and superseded versions are omitted. Agent tooling uses it to pick an integration and to show the model what it may do. Authorization is still decided per request by `/execute`. See [AGENTS.md](AGENTS.md) for the SDK and MCP server.

## SIEM export: `/siem/v1`

A SIEM pulls the audit stream with a reader key (**Settings → Alerts & SIEM**), `Authorization: Bearer tvsr_<keyId>_<secret>`. Reachable through the console's address, like the agent API.

| Method | Path | Returns |
| --- | --- | --- |
| GET | `/siem/v1/audit-events?after=<seq>&limit=<1–1000, default 500>` | security events in chain order: `{records, next_cursor, has_more}` |
| GET | `/siem/v1/access-requests?after=<seq>&limit=…` | agent requests (the access log), the same way |

- **Cursor:** `seq`, the record's position in its chain, so there are no gaps and no repeats. Pass `next_cursor` as `after` next time; start at `0`.
- **NDJSON:** `Accept: application/x-ndjson` (or `format=ndjson`) returns one record per line, with the cursor in the `Token-Vault-Next-Cursor` and `Token-Vault-Has-More` headers.
- **Records** carry `seq`, `prev_hash` and `hash`, so the SIEM can check that each record links to the one before. Records from before the chain existed are not exported.
- **Errors:** 401 for a missing, wrong or revoked key; 400 `INVALID_CURSOR` or `INVALID_LIMIT`; 429 above 120 pulls a minute per reader. Pulls are not audited (they would feed the stream itself); the reader's *last pull* shows them.

## Slack: `/slack/interactions`

Slack's Interactivity Request URL (public, no session). Each request must carry a valid Slack signature (`X-Slack-Signature`, v0 HMAC-SHA256 over `v0:<timestamp>:<raw body>` with the stored signing secret) and a timestamp within five minutes; otherwise 401. Approve / Reject clicks are mapped to a Token Vault member by the Slack user's email and decided with the same rules as `POST /approvals/:id/approve` and `/reject`; the reply goes to Slack's `response_url`.

## Customer webhook: `/internal/v1` (port 4100)

Every endpoint requires a valid control-plane signature: the `x-tv-timestamp`, `x-tv-nonce` and `x-tv-signature` headers carrying HMAC-SHA256 of `METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256(body)`. Every response carries `x-tv-response-signature`. No endpoint returns secret material.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/internal/v1/health?challenge=` | identity proof: `challenge_response = HMAC("health:<challenge>:<instance_id>")`; also reports the secret types the webhook verified (`secret_types: {count, source, last_success_at, last_error}`) |
| POST | `/internal/v1/credentials` | encrypt and store → `{credential_ref, masked_identifier, fingerprint, …}` |
| POST | `/internal/v1/credentials/:ref/rotate` | re-encrypt with a new secret |
| POST | `/internal/v1/credentials/:ref/test` | decrypt and call the provider; returns validity only |
| POST | `/internal/v1/credentials/:ref/delete` | crypto-shred |
| POST | `/internal/v1/execute` | validate `aud`, `exp`, TTL and org, then inject the credential and return a sanitized result |
| POST | `/internal/v1/credentials/issue` | short-lived credential mode: the same checks as `execute`, then return a GitHub App token minted for the request's repository and the operation's permissions (not revoked), or the current OAuth access token (refreshed if about to expire). 403 `CREDENTIAL_ISSUE_DISABLED` unless `WEBHOOK_ALLOW_CREDENTIAL_ISSUE=true`; 409 `CREDENTIAL_NOT_ISSUABLE` for stored keys and tokens |
| POST | `/internal/v1/secrets/store` | `{org_id, secret_id, version, type_key, payload}`: validate against a secret type the webhook verified itself, encrypt (bound to organization, secret and version) → `{value_ref, fingerprint, summary}` with sensitive fields masked |
| POST | `/internal/v1/secrets/read` | `{org_id, secret_id, value_ref, fields?}` → the payload (only `fields`, if given) |
| POST | `/internal/v1/secrets/copy` | `{org_id, secret_id, from_ref, version}`: a new version with an older version's value (rollback), checked against the current type |
| POST | `/internal/v1/secrets/destroy` | `{org_id, secret_id, value_refs}` → `{destroyed}` (crypto-shred) |

For a GitHub App integration, `execution.credential` describes the token the webhook minted for this one request (the token itself is never returned):

```json
{ "type": "github_app_installation_token", "repositories": ["demo-org/demo-repo"], "permissions": { "issues": "write" }, "expires_at": "2026-11-04T13:00:00.000Z", "revoked": true }
```

It is also recorded in the audit event's metadata. For PAT integrations it is `null`.

If a stored credential cannot be decrypted with the configured key, `test` and `execute` return HTTP 500 with `CREDENTIAL_UNREADABLE`. No secret material or ciphertext is included.

### Secret notifications (outbound webhooks)

A webhook notification channel receives `POST <url>` with a JSON body (`SecretNotificationPayload`: `id`, `event`, `occurredAt`, `organization`, `secret` metadata, `details` such as versions, trigger and reason codes, and `consoleUrl`; never a value) and these headers:

| Header | Value |
| --- | --- |
| `Token-Vault-Event` | The event, e.g. `secret.rotation_succeeded` (`notification.test` for a test) |
| `Token-Vault-Delivery` | The delivery id (the same on retries: use it to ignore duplicates) |
| `Token-Vault-Signature` | `t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<raw body>">` with the channel's signing secret |

Verify the signature over the raw body, compare in constant time and reject timestamps older than five minutes. Answer 2xx to acknowledge; other answers, timeouts (5 seconds) and redirects are retried after 30 seconds, 2 minutes, 10 minutes and 1 hour, then the delivery is marked failed.
