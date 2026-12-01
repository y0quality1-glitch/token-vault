# Kubernetes example: a Node service with Token Vault

`orders-api` is a small Node service that runs on Kubernetes and posts to Slack **only through Token Vault**. The pod never holds a Slack token.

It gets its configuration at boot in one of two ways:
- **From a secrets manager** (overlays `vault` and `local`): environment variables through External Secrets, including the service's Token Vault key.
- **From Token Vault itself, with no stored key** (overlay `token-vault`): the pod signs in with its Kubernetes service account token, an init container writes the secrets it needs to an in-memory volume, and the service signs in the same way. See [Without a secrets manager](#without-a-secrets-manager-token-vault-injects-the-secrets).

```
 Secrets manager (Vault, AWS SM, …)        Kubernetes                          Pod: orders-api
┌──────────────────────────────┐  ESO   ┌───────────────────────────┐ envFrom ┌──────────────────────────────┐
│ secret/orders-api            │ ─────► │ ExternalSecret            │ ──────► │ DATABASE_URL                 │
│   DATABASE_URL               │ (pod's │   → Secret                │  boot   │ TOKEN_VAULT_API_KEY          │
│   TOKEN_VAULT_API_KEY        │  SA    │     orders-api-config     │         │ SLACK_INTEGRATION_ID, …      │
│   SLACK_INTEGRATION_ID, …    │ token) └───────────────────────────┘         └──────────────┬───────────────┘
└──────────────────────────────┘                                                             │ tv.execute(slack.messages.post)
                                                                                             ▼
                            Token Vault control plane ── checks the grant ──► customer webhook ──► Slack
                                                                              (adds the bot token)
```

## Which value lives where

| Value | Lives in | Reaches the pod? |
| --- | --- | --- |
| `DATABASE_URL`, other app config | Your secrets manager | Yes, at boot: the app needs it |
| `TOKEN_VAULT_API_KEY` | Your secrets manager | Yes, at boot: the app's only provider-facing key, limited by its grant |
| `SLACK_INTEGRATION_ID`, `SLACK_CHANNEL` | Your secrets manager (or a ConfigMap) | Yes; not secret |
| Slack bot token, Stripe key, GitHub token… | The Token Vault customer webhook, encrypted | **Never.** The app warns if one is set |

## What is here

| Path | Purpose |
| --- | --- |
| `orders-api/src/server.ts` | The service: reads settings from the environment or from files in `CONFIG_DIR`, signs in with a key or a workload token, fails fast on missing config, `/healthz` (liveness), `/readyz` (Token Vault reachable, cached 30 s), `POST /orders/:id/paid` (posts to Slack through Token Vault, idempotent per order), graceful `SIGTERM` |
| `orders-api/Dockerfile` | Bundles the service and the SDK into one file, and the injector (`token-vault-inject`) into another; non-root runtime image with no `node_modules` |
| `k8s/base` | Namespace, ServiceAccount, Deployment (non-root, read-only root filesystem, no capabilities, probes, `envFrom`), Service, PodDisruptionBudget, NetworkPolicy (egress only to DNS, Token Vault and the database) |
| `k8s/overlays/vault` | HashiCorp Vault through External Secrets Operator: `SecretStore` (Kubernetes auth as the pod's service account) and `ExternalSecret` (refreshed hourly) |
| `k8s/overlays/local` | Local cluster without a secrets manager: the Secret is generated from `config.env` |
| `k8s/overlays/token-vault` | No Secret at all: a projected service account token (audience `token-vault`), an init container that injects `DATABASE_URL` from Token Vault into an in-memory volume, and the service signing in as a workload |

## Run it on a local cluster

1. Start Token Vault on your machine (`npm run dev`). In the console:
   - connect Slack;
   - register an agent of type **Service**;
   - grant it **Post a message** on your channel.
2. Fill in the configuration:
   ```bash
   cp examples/kubernetes/k8s/overlays/local/config.env.example examples/kubernetes/k8s/overlays/local/config.env
   ```
   Put the agent key, the integration ID and the channel in `config.env`. It's git-ignored.
3. Build the image and load it into the cluster (kind shown):
   ```bash
   docker build -f examples/kubernetes/orders-api/Dockerfile -t orders-api:dev .
   ```
   ```bash
   kind load docker-image orders-api:dev
   ```
4. Deploy, then try it:
   ```bash
   kubectl apply -k examples/kubernetes/k8s/overlays/local
   ```
   ```bash
   kubectl -n orders port-forward svc/orders-api 8080:80
   ```
   ```bash
   curl -X POST localhost:8080/orders/A100/paid -H 'content-type: application/json' -d '{"amount":"EUR 42.00"}'
   ```

Behind a TLS-inspecting proxy, give the build its CA: `docker build --secret id=extra_ca,src=/path/to/ca.pem …`. The CA is used only during the build and is not stored in the image.

The local overlay points the pod at `http://host.docker.internal:4000`. On Linux with kind, use the Docker bridge address (usually `172.18.0.1`), or run Token Vault in the cluster.

## Production: HashiCorp Vault and External Secrets

1. In Vault, store `secret/orders-api` (KV v2) with `DATABASE_URL`, `TOKEN_VAULT_API_KEY`, `SLACK_INTEGRATION_ID` and `SLACK_CHANNEL`.
2. Enable Kubernetes auth with a role `orders-api`, bound to the `orders/orders-api` service account and allowed to read only that path.
3. Install External Secrets Operator. Optionally install Stakater Reloader, so pods restart when the Secret changes.
4. Set your image and the Vault address in `k8s/overlays/vault`, set `TOKEN_VAULT_URL` in the Deployment, and adjust the NetworkPolicy selectors to where Token Vault and the database run. Then apply:
   ```bash
   kubectl apply -k examples/kubernetes/k8s/overlays/vault
   ```

For AWS Secrets Manager, GCP Secret Manager or Azure Key Vault, change only the `SecretStore`.

## Without a secrets manager: Token Vault injects the secrets

```
 Pod: orders-api
┌──────────────────────────────────────────────────────────────────────────────┐
│ projected token (aud: token-vault, 1 h, refreshed by the kubelet)            │
│     │                                                                        │
│     ├─► init container token-vault-inject ──► /run/secrets/app/DATABASE_URL  │
│     │     (signs in as the workload, reads orders-db)   (emptyDir, memory)   │
│     │                                                          │ read-only   │
│     └─► app: signs in as the workload, reads CONFIG_DIR ◄──────┘             │
└──────────────────────────────────────────────────────────────────────────────┘
          │ POST /agent/v1/auth/workload (token) → short-lived session (tvws_…)
          ▼
   Token Vault: checks the token against the cluster's keys, binding
   system:serviceaccount:orders:orders-api → agent orders-api, then its grants
```

Nothing secret is stored in the cluster: no Kubernetes Secret, no Token Vault key, no secrets manager. The service account token is useless elsewhere: its audience is `token-vault` only, and it expires within the hour.

1. In Token Vault:
   - Create the secret `orders-db`: type **Database connection string**, environment `production`.
   - Register an agent `orders-api` (type **Service**). Grant it the secret (**Secrets → orders-db → Access**) and Slack **Post a message**.
   - **Settings → Workload identity → Add workload identity**, platform **Kubernetes service accounts**:
     - Issuer: the cluster's service account issuer (`kubectl get --raw /.well-known/openid-configuration`).
     - Audience: `token-vault`.
     - Public keys: paste `kubectl get --raw /openid/v1/jwks`. For EKS, GKE and AKS, give the published JWKS address instead, so key rotations are picked up.
     - Binding: agent `orders-api` ← subject `system:serviceaccount:orders:orders-api`, claim `kubernetes.io.namespace=orders`.
   - Check it with a real token: `kubectl -n orders create token orders-api --audience token-vault`, then **Check a token**.
2. Set your image, `TOKEN_VAULT_URL` (in both containers) and the Slack settings in `k8s/overlays/token-vault`, then apply:
   ```bash
   kubectl apply -k examples/kubernetes/k8s/overlays/token-vault
   ```

The init container prints `wrote DATABASE_URL to /run/secrets/app (workload identity)`, never a value. If Token Vault refuses (no grant, a secret policy, an unbound service account), it exits 1 with the reason, and the pod does not start. Every sign-in and retrieval is in the audit log with the pod's service account.

**Secret rotation:** the files are written at start-up. After a rotation, restart the pods (`kubectl rollout restart`), or read the value with the SDK at runtime instead (`tv.secrets.get('orders-db')`).

## Rotations

- **The Slack token:** rotate it in the Token Vault console. The next call uses it. No redeploy, no pod restart, nothing to change in the secrets manager.
- **The app's Token Vault key:**
  1. In the console, **Agents → orders-api → Rotate API credential**, with a grace period (say 1 hour).
  2. Put the new key in Vault.
  3. External Secrets refreshes the Secret (within `refreshInterval`, or force a refresh), and Reloader rolls the pods.

  The old key works until the grace period ends, so no request fails. Meanwhile the service logs a warning (`this Token Vault key was rotated and stops working at …`), and the agent page shows when the old key was last used.
- **Revoking access:** revoke the grant in the console. The next request is denied (`GRANT_REVOKED`), the service answers `202 {"notified": false}`, and it keeps running.

## How this example is tested

`e2e/tests/36-secret-policies-workload.spec.ts` covers the `token-vault` overlay's flow against the running stack: it registers a cluster (a key pair standing in for the API server) in the console, runs the injector with a signed service account token, checks the file, checks that another service account is refused and nothing is written, then starts the service from the injected files with only the token, no key, and checks it is ready.


`e2e/tests/18-kubernetes-example.spec.ts` starts the service with exactly the environment the Secret provides, against the running stack, and checks:
- readiness, a Slack post through Token Vault, and that no Slack token is anywhere in the pod's environment or output;
- a revoked grant;
- graceful shutdown;
- refusing to boot without its configuration.

`ORDERS_API_IMAGE=orders-api:dev` runs the same test against the built image. The manifests are rendered with kustomize and validated with kubeconform (Kubernetes 1.31 and the External Secrets CRD schemas).
