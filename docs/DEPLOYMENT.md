# Deploying Token Vault

Token Vault runs as five containers. They come in two trust zones, and only the customer webhook ever decrypts provider credentials.

| Image | What | Port | Zone |
| --- | --- | --- | --- |
| `token-vault/server` | Control plane (admin API `/api/v1`, agent API `/agent/v1`) | 4000 | Token Vault |
| `token-vault/console` | Admin console (nginx), proxying `/api` and `/agent/v1` to the control plane | 8080 | Token Vault |
| `token-vault/cms-api` | Provider CMS API and public catalog `/catalog/v1` | 4200 | Token Vault platform team |
| `token-vault/cms-ui` | CMS UI (nginx), proxying `/api` and `/catalog/v1` to the CMS API | 8080 | Token Vault platform team |
| `token-vault/webhook` | Customer webhook: encrypted credential store, calls the providers | 4100 | **Customer** |

Each Node service needs its own PostgreSQL database, with its own role. Each applies its migrations at start-up.

## The images

Build from the repository root:

```bash
docker build -f deploy/docker/service.Dockerfile --build-arg SERVICE=server  -t token-vault/server .
```
```bash
docker build -f deploy/docker/service.Dockerfile --build-arg SERVICE=webhook -t token-vault/webhook .
```
```bash
docker build -f deploy/docker/service.Dockerfile --build-arg SERVICE=cms/api -t token-vault/cms-api .
```
```bash
docker build -f deploy/docker/web.Dockerfile --build-arg APP=client     -t token-vault/console .
```
```bash
docker build -f deploy/docker/web.Dockerfile --build-arg APP=cms/client -t token-vault/cms-ui .
```

**Node services:**
- Each is bundled into a single file with its SQL migrations. There's no `node_modules` in the runtime image.
- They run as UID 1000, work with a read-only root filesystem, and read configuration from environment variables only.

**UIs:**
- Static builds on `nginx-unprivileged` (UID 101).
- Security headers on every response: Content-Security-Policy, X-Frame-Options, nosniff.
- Each proxies its API on the same origin, so session cookies (SameSite=Strict) work.

**Build options:**
- Behind a registry mirror, pass `--build-arg NODE_IMAGE=…` and `--build-arg NGINX_IMAGE=…`.
- Behind a TLS-inspecting proxy, pass `--secret id=extra_ca,src=/path/to/ca.pem`. The CA is used during the build only, never stored in the image.

## Docker Compose (one host: evaluation, demos, staging)

```bash
node deploy/compose/generate-env.mjs
```
```bash
docker compose -f deploy/compose/docker-compose.yml up -d --build --wait
```
```bash
node deploy/compose/smoke-test.mjs
```

- **Console:** http://localhost:8080. It's also the agent API, so agents use `TOKEN_VAULT_URL=http://localhost:8080`.
- **CMS:** http://localhost:8081.
- **`generate-env.mjs`:** writes `deploy/compose/.env` with random secrets (mode 600, git-ignored). It **refuses to overwrite** the file, because a new `VAULT_ENCRYPTION_KEY` would make every stored credential unreadable.
- **Networks mirror the trust zones:**
  - only the two UIs are published;
  - the APIs, the webhook and PostgreSQL sit on internal networks;
  - only the webhook can reach the internet, which live provider calls need.
- **Hardening:** every container runs with a read-only root filesystem, no capabilities and `no-new-privileges`.
- **Database roles:** the control plane connects as `token_vault_app`, which row-level security applies to, and runs migrations as `token_vault`, the tables' owner (see *Database roles and row-level security* below). A volume created before this change lacks `token_vault_app`; create it as shown there.
- **Data:** lives in the `pgdata` volume. `docker compose down` keeps it; `down -v` deletes it. After deleting it, regenerate the secrets with `--force`.
- **Smoke test:** works against any deployment, given its console and CMS URLs. It signs in with the demo accounts, checks the CMS catalog sync, the signed webhook health challenge and one agent request end to end, then revokes what it created.

## Kubernetes

Kustomize manifests are in `deploy/k8s`.

- **Namespaces:**
  - `token-vault`: control plane, console, CMS API and CMS UI.
  - `token-vault-customer`: the webhook, which in a real split runs in the customer's cluster.
  - Both enforce the Pod Security **restricted** profile.
- **Workloads:**
  - Every pod runs with a numeric non-root UID, a read-only root filesystem, no capabilities, seccomp and probes.
  - The API services run one replica with the `Recreate` strategy: migrations run at start-up, and rate limits and OAuth refreshes are coordinated in-process (roadmap 1.5).
  - The UIs run two replicas, with PodDisruptionBudgets.
- **NetworkPolicies:** deny everything by default, then allow exactly the connections Token Vault makes:
  - ingress controller → UIs;
  - console → control plane, and CMS UI → CMS API;
  - control plane → webhook;
  - control plane and webhook → CMS API (catalog);
  - each service → its database;
  - webhook → port 443 (providers, live mode).

  This needs a CNI that enforces policies, such as Calico or Cilium.
- **Ingress:** publishes the console and the CMS UI only, with TLS (session cookies are `Secure`). The APIs and the webhook are never exposed directly.
- **Reloader:** each Deployment carries the Stakater Reloader annotation, so pods restart when their Secret changes, for example after a rotation.

### `overlays/external-secrets` (production pattern)

Each service's Secret comes from your secrets manager through External Secrets Operator, via a `ClusterSecretStore` named `token-vault`. The entries you need:

| Entry | Keys |
| --- | --- |
| `token-vault/server` | `DATABASE_URL` (app role), `DATABASE_MIGRATION_URL` (owner), `WEBHOOK_SIGNING_SECRET`, `WEBHOOK_PREVIOUS_SIGNING_SECRETS`, `AUDIT_SIGNING_KEY`, `SESSION_JWT_SECRET`, `CMS_PUBLIC_KEY` |
| `token-vault/webhook` | `WEBHOOK_DATABASE_URL`, `WEBHOOK_SIGNING_SECRET`, `WEBHOOK_PREVIOUS_SIGNING_SECRETS`, `VAULT_ENCRYPTION_KEY`, `VAULT_PREVIOUS_ENCRYPTION_KEYS`, `CMS_PUBLIC_KEY` |
| `token-vault/cms-api` | `CMS_DATABASE_URL`, `CMS_SIGNING_PRIVATE_KEY`, `CMS_JWT_SECRET` |

`node deploy/compose/generate-env.mjs` produces suitable values. Only the webhook's Secret ever holds `VAULT_ENCRYPTION_KEY`, and only the CMS's holds its signing key; `check-manifests.py` enforces this. The webhook's ExternalSecret uses `deletionPolicy: Retain`, so deleting the resource never deletes the key to the stored credentials.

Set the image registry and tags, ingress hosts, TLS secrets and `CONSOLE_PUBLIC_URL` in the overlay, then apply:
```bash
kubectl apply -k deploy/k8s/overlays/external-secrets
```

### `overlays/local` (kind, minikube, k3d)

1. Generate the Secrets. They're written to `deploy/k8s/overlays/local/secrets/`, which is git-ignored:
   ```bash
   node deploy/k8s/overlays/local/generate-secrets.mjs
   ```
2. Build the five images (above) and load them into the cluster, for example:
   ```bash
   kind load docker-image token-vault/server:dev token-vault/webhook:dev token-vault/cms-api:dev token-vault/console:dev token-vault/cms-ui:dev
   ```
3. Deploy:
   ```bash
   kubectl apply -k deploy/k8s/overlays/local
   ```
4. Open the console and the CMS:
   ```bash
   kubectl -n token-vault port-forward svc/console 8080:80
   ```
   ```bash
   kubectl -n token-vault port-forward svc/cms-ui 8081:80
   ```
5. Check it:
   ```bash
   node deploy/compose/smoke-test.mjs
   ```

The local overlay runs PostgreSQL as a StatefulSet in `token-vault-data`, with the same bootstrap script as compose. It also replaces the Ingress with port-forwarding and allows the admin's direct publishing in the CMS.

### Checks

CI renders every overlay, including `examples/kubernetes`, and validates it with `kubeconform`: Kubernetes 1.31, plus the External Secrets CRD schemas. It then runs `deploy/k8s/check-manifests.py`, which catches what schemas don't:
- selectors that select nothing, and NetworkPolicy peers that match no pods;
- Secrets that are referenced but never created;
- keys held by the wrong service's Secret;
- Pod Security "restricted" violations;
- unpinned images.

Run the same locally:
```bash
kubectl kustomize deploy/k8s/overlays/local | python3 deploy/k8s/check-manifests.py
```

## Protecting the vault key with a KMS

By default the webhook seals credentials with `VAULT_ENCRYPTION_KEY`, an environment variable. With a KMS it uses **envelope encryption** instead:
- each credential is sealed with its own random 256-bit data key;
- the KMS wraps that data key, and only the wrapped key is stored next to the ciphertext;
- the master key never leaves the KMS, and every unwrap is logged there (CloudTrail, or Vault's audit device);
- each record names the key that protects it, so records keep opening when you switch keys.

| Setting | AWS KMS | HashiCorp Vault / OpenBao Transit |
| --- | --- | --- |
| `VAULT_KEY_PROVIDER` | `aws-kms` | `vault-transit` |
| Key | `KMS_KEY_ID` (id, ARN or `alias/…`), `AWS_REGION` | `VAULT_ADDR`, `VAULT_TRANSIT_KEY` (mount `VAULT_TRANSIT_MOUNT`, default `transit`) |
| Authentication | Default AWS chain: IRSA or EKS Pod Identity, task role, instance profile | `VAULT_K8S_ROLE` (Kubernetes auth; recommended) or `VAULT_TOKEN`; `VAULT_NAMESPACE` for Enterprise |
| Permissions | `kms:Encrypt`, `kms:Decrypt` on that key | `update` on `transit/encrypt/<key>` and `transit/decrypt/<key>` |
| Binding | The credential reference is the KMS encryption context (authenticated; visible in CloudTrail) | Records are bound by AES-GCM associated data |

**Moving an existing store to a KMS**
1. Keep `VAULT_ENCRYPTION_KEY` set, add the KMS settings, and restart the webhook.
2. At start-up, it checks the KMS (`key service … ok` in its log) and re-encrypts every credential under it.
3. Webhook Health confirms it: *Credentials encrypted with key aws-kms:…*, with none left on an older key.
4. Then remove `VAULT_ENCRYPTION_KEY`.

Fingerprints keep their values across the switch: the fingerprint key is itself stored wrapped by the KMS.

**Rotation:** AWS automatic key rotation and Vault's `transit/keys/<key>/rotate` need nothing from Token Vault, because old key versions keep decrypting. To move to a **different** key (a new ARN, or a new Transit key), change `KMS_KEY_ID` or `VAULT_TRANSIT_KEY` and restart. Records name their key, so they still open, and the webhook re-encrypts them under the new one.

**Outages:**
- Requests that need a credential fail with `KEY_SERVICE_UNAVAILABLE` (HTTP 503). That is never treated as a rejected credential, so nothing is marked Invalid, and the scheduled check reports them as "unknown".
- Webhook Health shows **KEY SERVICE UNAVAILABLE** until the KMS is back.
- Unwrapped data keys are cached for `KMS_DATA_KEY_CACHE_SECONDS` (default 300), which also bridges short outages. Set `0` to have every use logged in the KMS.
- Calls time out after `KMS_TIMEOUT_MS` (default 2000), well inside the control plane's webhook timeout.

**Try it:** Vault Transit with compose. This override adds a Vault *dev* server, which keeps everything in memory: restarting it loses the key. It's for trying the feature, not for data you keep.
```bash
docker compose -f deploy/compose/docker-compose.yml -f deploy/compose/vault-transit.yml up -d --build --wait
```

**Kubernetes:** add a component to your overlay, then fill in the placeholders it documents (key ARN and IAM role, or Vault address and role):
- `components: [../../components/aws-kms]` annotates the webhook's service account for IRSA.
- `components: [../../components/vault-transit]` mounts a short-lived service-account token for Vault only, and lets the webhook reach Vault.

## Mutual TLS between the control plane and webhooks

The control plane calls each customer webhook to use credentials. With mTLS, that link is authenticated in both directions at the TLS layer, in addition to the signed requests (HMAC, nonce, expiry, audience), which stay on:
- the webhook serves HTTPS and accepts `/internal/*` calls only from a client certificate issued by the CA it trusts, optionally only from listed identities (a SPIFFE ID, DNS name or CN);
- the control plane checks the webhook's server certificate against its own CA bundle and presents its client certificate;
- `/healthz` stays reachable without a client certificate, because Kubernetes probes have none.

| Side | Setting | Meaning |
| --- | --- | --- |
| Webhook | `WEBHOOK_TLS_CERT[_FILE]`, `WEBHOOK_TLS_KEY[_FILE]` | Serve HTTPS with this certificate and key |
| Webhook | `WEBHOOK_TLS_CLIENT_CA[_FILE]` | Require a client certificate from this CA on `/internal/*` |
| Webhook | `WEBHOOK_TLS_ALLOWED_CLIENTS` | Optional, comma-separated: `URI:spiffe://token-vault/control-plane`, `DNS:…` or `CN=…` |
| Control plane | `WEBHOOK_TLS_CA[_FILE]` | CA bundle for webhook server certificates (default: the system CAs) |
| Control plane | `CONTROL_PLANE_TLS_CERT[_FILE]`, `CONTROL_PLANE_TLS_KEY[_FILE]` | Client certificate presented to webhooks |
| Control plane | `WEBHOOK_REQUIRE_TLS` | `true`: refuse `http://` webhook URLs, both when registering and when calling |

**Per webhook:** a webhook set to **Mutual TLS + signed requests** (wizard step 2, or *Change URL or authentication* on its page) is never called without TLS and the client certificate. The console offers that option only when the control plane has a client certificate and the URL is `https://`.

**What operators see:**
- Webhook Health shows the transport: *mutual TLS, webhook certificate CN=… issued by CN=…, valid N more days*. Under 14 days it warns that the certificate expires soon.
- Failures name the cause: an untrusted CA, an expired certificate, a host the certificate doesn't name, a client certificate the webhook rejected (`CLIENT_CERTIFICATE_REJECTED`), or a refused plain-HTTP URL. They show as Unhealthy, never as invalid credentials.

**Renewal:** both sides re-read their certificate files every minute and use the new ones without a restart. The webhook ignores a half-written file and keeps its working certificate. That makes it fit cert-manager, Vault PKI agents or any tool that rewrites the files.

**Try it with compose:**
```bash
npm run tls:dev-certs
```
```bash
docker compose -f deploy/compose/docker-compose.yml -f deploy/compose/mtls.yml up -d --build --wait
```
`tls:dev-certs` writes a development CA and both certificates to `deploy/compose/tls/` (git-ignored; keys readable by the containers). Don't use them outside development. A stack that already ran over HTTP keeps its stored `http://` webhook URL: change it to `https://webhook:4100` on the webhook's page, or start from empty volumes (`down -v`).

**Kubernetes:** `components: [../../components/mtls]` needs cert-manager. It:
- issues the webhook's server certificate and the control plane's client certificate (ECDSA P-256, 90 days, renewed 15 days ahead) from a `ClusterIssuer` backed by your CA;
- mounts both, and switches the webhook's probes to HTTPS;
- points the control plane at `https://webhook.token-vault-customer.svc.cluster.local:4100` with `WEBHOOK_REQUIRE_TLS=true`.
In a real split, the customer issues the webhook's certificate from their own CA, and gives you that CA for `WEBHOOK_TLS_CA`.

## Control-plane decisions and customer controls

Besides the HMAC signature, every request the control plane sends to a webhook carries a **decision**: a short-lived token signed with the control plane's Ed25519 key. It names the exact request (method, path, SHA-256 of the body, the request's nonce) and who it is for (organization, agent or person, purpose, request id). Its private key exists only on the control plane, while the HMAC secret is also in every webhook's configuration. So with decisions required, someone holding a webhook's configuration (and network access to it) still cannot read a value.

1. **Control plane:** set `WEBHOOK_DECISION_KEY` (32+ random characters; `npm run setup`, `deploy/compose/generate-env.mjs` and `deploy/k8s/overlays/local/generate-secrets.mjs` create one). Keep it apart from other secrets.
2. **Each webhook:** pin the public key, from `GET <control plane>/.well-known/token-vault-webhook-key` or **Webhook Health → Webhook identity**:
   ```
   CONTROL_PLANE_DECISION_KEYS=ed25519:…
   ```
   The webhook then refuses requests without a valid decision (`DECISION_INVALID`, 401). Its start-up log and the health check on **Webhook Health** say whether decisions are required.
3. **Rotating the key:** add the new public key on every webhook (comma-separated), switch `WEBHOOK_DECISION_KEY` on the control plane, then remove the old public key.

**Customer controls.** On the customer side, with the webhook's own configuration (the control plane cannot change these):

| Command | Effect |
|---|---|
| `npm run webhook:controls -- deny agent agt_…` `[reason]` | Refuse every request for that agent: secret reads, key operations, leases, brokered calls |
| `npm run webhook:controls -- deny secret sec_…` | Refuse every request for that secret |
| `npm run webhook:controls -- deny organization org_…` | Refuse everything for one organization |
| `npm run webhook:controls -- freeze` `[reason]` / `unfreeze` | Refuse every request that releases or uses a value (incident response) |
| `npm run webhook:controls -- rules` / `allow <rule id>` | List and remove rules |
| `npm run webhook:controls -- log [count]` | The webhook's own access log: time, path, organization, actor, purpose, request id, secret, outcome (allowed, denied, refused). Never a value |

A refused request answers `DENIED_BY_CUSTOMER` (403); the control plane audits it like its own refusals. Rules apply within about 5 seconds on every webhook instance sharing the database.

## Database roles and row-level security

Every table that holds an organization's data has a PostgreSQL row-level security policy (hardening H4a). It applies only to a role that is not a superuser, has no BYPASSRLS, and should not own the tables. So the control plane uses two roles:

| Variable | Role | Used for |
| --- | --- | --- |
| `DATABASE_URL` | App role, e.g. `token_vault_app`: `LOGIN NOSUPERUSER NOBYPASSRLS`, `CONNECT` on the database | Every request and background job |
| `DATABASE_MIGRATION_URL` | The tables' owner, e.g. `token_vault` | Migrations at start-up, the grants below, the demo reset |

- **Grants:** after migrating, the server grants the app role what it needs: rows in every table, append-only on `audit_events` and `access_requests` (no UPDATE, DELETE or TRUNCATE), nothing on `tv_migrations`. You only create the role and grant `CONNECT`.
- **Compose and the local Kubernetes overlay** create both roles (`CONTROL_PLANE_APP_DB_PASSWORD`). For a managed database, or a volume created before this change:

  ```sql
  CREATE ROLE token_vault_app LOGIN PASSWORD '…' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  GRANT CONNECT ON DATABASE token_vault TO token_vault_app;
  ```
- **Start-up check:** the server logs whether RLS is enforced. With `DATABASE_MIGRATION_URL` unset, one role does both: as the owner, RLS still applies (it is forced) but the role could turn it off, and the server warns. As a superuser or with BYPASSRLS, RLS doesn't apply at all, and in production the server refuses to start unless `ALLOW_DATABASE_RLS_BYPASS=true`.
- **Pooling:** the organization is set per transaction (`set_config(…, true)`), so PgBouncer in transaction mode works.

## Audit anchoring

The audit chains catch an edited or forged record by themselves, but not the deletion of the newest records: what is left still links up. So the control plane signs the head of each chain (hardening H4b) and keeps that anchor where someone with database access can't reach it. **Verify integrity** then compares the chain with every anchor it can read.

| Variable | Default | Meaning |
| --- | --- | --- |
| `AUDIT_ANCHOR_INTERVAL_MS` | `3600000` (1 hour) | How often chains that grew are anchored; `0` turns the job off. Records written since the latest anchor aren't covered yet, so this is the window an attacker has. |
| `AUDIT_ANCHOR_KEY` | derived from `AUDIT_SIGNING_KEY` | Seed (32+ random characters) of the Ed25519 key that signs anchors. Set it to keep it apart from the audit key. Changing it makes older anchors fail as forged, so keep it stable. The public key is at `GET /.well-known/token-vault-audit-anchor-key`. |
| `AUDIT_ANCHOR_FILE` | unset | Append-only file, one JSON anchor per line. Put it on storage the database's administrators can't write: a separate volume, a log shipper's input, `chattr +a`. |
| `AUDIT_ANCHOR_S3_BUCKET` | unset | S3 bucket with Object Lock; one object per anchor, under `AUDIT_ANCHOR_S3_PREFIX` (`token-vault/audit-anchors/`). |
| `AUDIT_ANCHOR_S3_REGION` | `AWS_REGION` | The bucket's region. |
| `AUDIT_ANCHOR_S3_LOCK_MODE` | `COMPLIANCE` | `COMPLIANCE`: nobody, the account root included, can delete or shorten an anchor before its retention ends. `GOVERNANCE`: people with `s3:BypassGovernanceRetention` can. |
| `AUDIT_ANCHOR_S3_RETENTION_DAYS` | `400` | How long each anchor is locked (1 to 36500). Keep it longer than you keep audit records. |
| `AUDIT_ANCHOR_S3_ENDPOINT` | unset | Another S3 endpoint (a VPC endpoint, MinIO, LocalStack); path-style addressing. |

Anchors always go to the database (`audit_anchors`, which the app role can't delete or change) and to notification channels subscribed to **Audit anchor** (email, Slack, signed webhook), whatever else is set. Those copies are useful for **Check an anchor**, which takes one pasted anchor.

**S3 bucket.** Create it with Object Lock (which turns on versioning); you can't add it to an existing bucket without AWS support. The server warns at start-up if the bucket has no Object Lock. It needs only:

```json
{
  "Effect": "Allow",
  "Action": ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject", "s3:ListBucket", "s3:GetBucketObjectLockConfiguration"],
  "Resource": ["arn:aws:s3:::example-token-vault-audit-anchors", "arn:aws:s3:::example-token-vault-audit-anchors/*"]
}
```

No `s3:DeleteObject`, no `s3:BypassGovernanceRetention`. Credentials come from the AWS default chain: IRSA or EKS Pod Identity in Kubernetes, `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` in a compose override file. In Kubernetes, also allow the server egress on 443 to S3 in your overlay: the base network policy allows none.

**Resets.** The demo reset and `SEED_MODE=reset` replace the audit history on purpose. They publish a signed reset marker to the file and S3, and anchors there from before it are ignored. Expect no false alarms after a reset. A marker someone signs without the anchor key is ignored.

**When verification fails.**
- *Newest records deleted:* an anchor vouches for a record beyond the chain's end.
- *Replaced after anchoring:* the chain has a different record at an anchored position.
- *Forged anchor:* an anchor's signature fails. Check that `AUDIT_ANCHOR_KEY` hasn't changed.

While a chain doesn't match its last anchor, the job won't anchor it again, and it logs `[anchor] … no longer matches its anchor`. Treat that as an incident: compare with a backup, and keep the anchors.

## Alerts and SIEM export

The control plane watches agent activity for signs of a stolen or misused key (hardening H4c). A job reads each organization's audit stream every minute (`ALERT_INTERVAL_MS`; `0` turns it off): secret reads and refusals from the security events, and requests from the access log. Several instances can run it; an organization is evaluated by one at a time.

- **Rules** are per organization, under **Settings → Alerts & SIEM**: many secrets read in a short time, a new source address, activity outside working hours (set the hours and a time zone first), repeated refusals, and an agent that sets off two of those within an hour. Each can also **pause the agent**; that is off by default, because a false alarm then stops a working agent.
- **Where alerts go:** **Audit → Alerts**, where people acknowledge and resolve them, and the security events as `alert.raised`. Subscribe a notification channel (email, Slack or a signed webhook, under **Settings → Notifications**) to **Alert** so someone hears about them outside the console.
- **Addresses:** the *new source address* rule is only as good as the address the control plane sees. Behind a load balancer, set `TRUST_PROXY` (see the checklist below), or every request comes from the balancer.
- **SIEM export:** add a reader under **Settings → Alerts & SIEM** and give its key to the SIEM's HTTP input. It polls `GET /siem/v1/audit-events` and `/siem/v1/access-requests` through the console's address (the ingress and the console's nginx route `/siem/v1/` like `/agent/v1/`), passing the previous answer's `next_cursor` as `after`. Up to 1000 records per pull, at most 120 pulls a minute per reader. See [API.md](API.md#siem-export-siemv1).
- **Who can change them:** the Owner and Security Administrators (`alert:manage`), after a recent second factor. With dual control on "Relaxing sign-in rules, single sign-on, alert rules or dual control itself, or adding a SIEM reader", relaxing a rule or adding a reader needs a second person.

## Single sign-on

Members can sign in to the console with the organization's identity provider over OpenID Connect (hardening H1c). An Owner sets it up under **Settings → Single sign-on**.

1. **Register Token Vault with the provider** as a web application using the authorization code flow, with the redirect URI the page shows: `<CONSOLE_PUBLIC_URL>/api/v1/auth/sso/callback`. Set `CONSOLE_PUBLIC_URL` to the console's https address first; the console's nginx and the ingress already send `/api/` to the control plane.
   - **Okta:** an OIDC web app; issuer `https://<you>.okta.com/oauth2/default` (or your authorization server). For groups, add a `groups` claim to the ID token and the extra scope `groups`.
   - **Microsoft Entra ID:** an app registration (web), issuer `https://login.microsoftonline.com/<tenant id>/v2.0` (one tenant; the `common` endpoint is not supported). Add the `email` optional claim and, for roles, the `groups` claim (group object IDs). Turn off **Require a verified email address**: Entra ID doesn't send `email_verified`.
   - **Google Workspace:** issuer `https://accounts.google.com`. Google sends no groups: use a default role.
2. **Fill in** the issuer (**Check** reads its discovery document), client ID and secret, and the email domains people sign in with. Map groups to roles; choose whether to add members on their first sign-in.
3. **Test** with one account, then consider **Require single sign-on** (Owners keep their password as a way back in) and **Trust the provider's multi-factor sign-in** if your provider enforces MFA.

The control plane must reach the provider over https on a public address. A provider on the internal network (Keycloak, ADFS) needs `SSO_ALLOW_PRIVATE=true`, which also allows plain http: use it only for that. With dual control covering security settings, turning single sign-on on or opening it up needs a second person.

## Staging checklist

- **TLS** at the ingress or load balancer, with `CONSOLE_PUBLIC_URL` set to the console's https URL (OAuth redirects use it).
- **mTLS** to the webhook (see above), with `WEBHOOK_REQUIRE_TLS=true`.
- **Client addresses:** behind a load balancer or ingress, set `TRUST_PROXY` on the control plane (`1` for one proxy hop, or the proxies' subnets). Otherwise rate limits and the audit log see the balancer's address, and one busy client can hit the shared limit for everyone.
- **Single sign-on** to your identity provider (see above), ideally required for the organization, with Owners' passwords and second factors kept for emergencies.
- **Dual control:** turn it on under **Settings → Security** for production reveals, production grants, workload identities, policy changes, admin roles and security settings. It needs at least two members who can approve (Owner or Security Admin).
- **Control-plane decisions** required on every webhook (`CONTROL_PLANE_DECISION_KEYS`, see above), with `WEBHOOK_DECISION_KEY` kept apart from the control plane's other secrets.
- **Alerts:** a notification channel subscribed to **Alert** that someone watches, working hours if your agents keep them, and a SIEM reader if you run a SIEM.
- **Audit anchors** to S3 with Object Lock in COMPLIANCE mode (`AUDIT_ANCHOR_S3_BUCKET`, see above), and a notification channel subscribed to **Audit anchor** outside the operators' reach.
- **Databases:** managed PostgreSQL, one database and role per service; for the control plane, an app role and the owner (`DATABASE_URL`, `DATABASE_MIGRATION_URL`, see above), with the start-up log saying row-level security is enforced. Give the webhook its own server, in the customer's environment. Keep backups of the webhook's database together with its `VAULT_ENCRYPTION_KEY`: one is useless without the other.
- **Secrets** come from your secrets manager (`overlays/external-secrets`). Rotate them with the documented steps in the README (*Rotating keys*), which need no downtime.
- **CMS:** set `CMS_ADMIN_DIRECT_PUBLISH=false` to require two people per publication. The Kubernetes base already does.
- **Providers:** start with `UPSTREAM_MODE=mock`. Switch applications to live one at a time with `PROVIDER_MODES=github=live,…`.
- **Destructive operations** (delete a repository, write a file) are refused by the webhook unless you set `WEBHOOK_ALLOW_DESTRUCTIVE=true`. Even then it runs them only for requests a human approved in Token Vault.
- **Not production-ready yet:**
  - the seeded demo accounts and passwords exist until you remove them; members can sign in with single sign-on (above), and two-step sign-in can be required under **Settings → Security**;
  - the vault key is an environment variable unless you configure a KMS (see above);
  - API services run one replica (roadmap 1.5).

## What has been verified

- **All five images:** built; the stack ran with compose. The smoke test passed:
  - catalog sync;
  - a signed webhook health check;
  - an agent request through control plane → webhook → simulated GitHub;
  - CMS sign-in and catalog.
- **Restarts:** the smoke test passed again after `down`/`up`, with the stored credentials still decrypting.
- **UIs:** both sign in and render in a browser under their Content-Security-Policy.
- **Exposure:** only the UI ports were reachable from the host.
- **Kubernetes:** the manifests validate and pass the semantic checks. They have **not** yet been applied to a running cluster; kind can't start nested containers in the environment where this was built. Running `overlays/local` on your own cluster is the remaining check.
