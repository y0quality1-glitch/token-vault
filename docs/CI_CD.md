# Using Token Vault from CI/CD pipelines

A pipeline uses Token Vault like any other application: it signs in as an agent, and that agent's grants decide which secrets it may read, which keys it may use, and which integrations it may call. The difference is how it signs in. Most CI systems give every job an OIDC token, so the pipeline needs **no stored Token Vault key at all**.

## How it works

```
CI job ──(1) asks its CI for an OIDC token (audience "token-vault")
   │
   ├──(2) POST /agent/v1/auth/workload {token} ──► Token Vault checks the signature, issuer, audience and
   │                                               expiry, finds the binding for the token's subject
   │                                               (repository, branch, environment) → a session for agent X
   │
   └──(3) with the session (tvws_…): read secrets / write them to files / use keys / call integrations,
          under agent X's grants, secret policies and approvals; every step audited
```

1. **The CI proves which job is running.** The OIDC token says which repository, branch, environment and workflow the job belongs to, signed by the CI system. It lasts minutes.
2. **Token Vault maps it to an agent.** You register the CI system once under **Settings → Workload identity** and bind a subject, for example "jobs of `acme/orders` in environment `production`", to an agent such as `orders-deploy`. Other branches, forks and repositories don't match and are refused (`WORKLOAD_NOT_BOUND`).
3. **The job does its work.** The SDKs and the injector sign in by themselves from the token file.

## Set up, once per pipeline

1. **Agent:** **Agents → Register agent**, type **Service**, named after the pipeline (`orders-deploy`). You never need its API key.
2. **Grants:** give that agent only what the job needs:
   - **Secrets → *secret* → Access**: fields, versions, approval;
   - key operations, for signing releases;
   - **Access Management → Grants**: integrations, for example posting to Slack or opening a GitHub issue.
3. **Workload identity:** **Settings → Workload identity → Add**, with the values for your CI (table below), and a binding from the job's subject to the agent. **Check a token** verifies a real token without signing in.
4. **Optional gates:**
   - a grant that requires approval makes production reads wait for a security admin;
   - a secret policy can refuse reads outside a branch, environment or time window.

## Values per CI system

| CI | How the job gets its token | Issuer | Keys | Subject to bind (example) |
|---|---|---|---|---|
| **GitHub Actions** | `permissions: id-token: write`, then `$ACTIONS_ID_TOKEN_REQUEST_URL&audience=token-vault` | `https://token.actions.githubusercontent.com` | `https://token.actions.githubusercontent.com/.well-known/jwks` | `repo:acme/orders:environment:production` (or `repo:acme/orders:ref:refs/heads/main`) |
| **GitLab CI** | `id_tokens: TOKEN_VAULT_ID_TOKEN: aud: token-vault` | `https://gitlab.com` (or your GitLab URL) | `https://gitlab.com/oauth/discovery/keys` | `project_path:acme/orders:ref_type:branch:ref:main` |
| **CircleCI** | `$CIRCLE_OIDC_TOKEN_V2` (audience: set the organization's) | `https://oidc.circleci.com/org/<org id>` | `…/.well-known/jwks-pub.json` | `org/<org id>/project/<project id>/user/<user id>` |
| **Bitbucket Pipelines** | `oidc: true` → `$BITBUCKET_STEP_OIDC_TOKEN` | Shown under Repository settings → OpenID Connect | Same page | `{repository uuid}:{step uuid}` (bind with claims such as `branchName`) |
| **Azure DevOps** | Workload identity federation service connection | `https://vstoken.dev.azure.com/<org id>` | Issuer's discovery document | `sc://<org>/<project>/<service connection>` |
| **Buildkite** | `buildkite-agent oidc request-token --audience token-vault` | `https://agent.buildkite.com` | `https://agent.buildkite.com/.well-known/jwks` | `organization:acme:pipeline:orders:ref:refs/heads/main:commit:…:step:deploy` (use `*`) |
| **Jenkins, TeamCity, others without OIDC** | — | — | — | Store the agent's `tvak_…` key as a CI credential and set `TOKEN_VAULT_API_KEY`; keep its grants narrow and rotate the key with a grace period |

Use the token's claims to narrow a binding further: a GitHub binding can require `repository_owner=acme` or `environment=production`, and `*` matches any characters (`repo:acme/*:environment:production`).

**Fetching keys:** the control plane fetches an issuer's public keys only from hosts on `WORKLOAD_JWKS_ALLOWED_HOSTS`. GitHub, GitLab, AWS, Google, Azure AKS and Microsoft Entra are allowed by default. For other CI systems, add their host or paste their keys. Self-hosted CI is often on a private address; pasting its keys is the simple option there.

## Ready-to-copy pipelines

- [examples/ci/github-actions-deploy.yml](../examples/ci/github-actions-deploy.yml): get the OIDC token, write secrets to files, mask them in the log, deploy, sign the artifact with a key the runner never sees, post to Slack through an integration, clean up.
- [examples/ci/gitlab-ci-deploy.yml](../examples/ci/gitlab-ci-deploy.yml): the same with GitLab's `id_tokens`.

Both use the Python SDK (`sdk-python/`, standard library only), which every CI image with Python can run. The Node SDK works the same way: `new TokenVault({ workloadTokenFile })`, and `sdk/src/cli/inject.ts` for files.

## What a pipeline can do

| Need | Call | What the runner gets |
|---|---|---|
| Configuration and credentials for the deploy | `python -m token_vault --dir DIR NAME=secret#field …` | Files (mode 0400), written atomically; nothing if any secret is refused |
| A value in code | `tv.secrets.get("orders-db", fields=["password"])` | Only the granted fields |
| Database migrations | `tv.secrets.lease("orders-db-dynamic", ttl_seconds=900)` | A login for this job only, removed afterwards |
| Sign a release, an SBOM or a container digest | `tv.keys.sign("release-signing", digest)` | A signature; the key never reaches the runner |
| Post a message, open an issue, create a release | `tv.execute(integration, operation, …)` | The result; the provider token never reaches the runner |
| A production gate | Grant with **Require approval**, or a secret policy | The job waits (`wait_for_approval`) until a person approves that read |

## Security notes

- **Bind narrowly.** Prefer `environment:production` subjects: GitHub only issues them to jobs that passed the environment's protection rules. Never bind `repo:acme/orders:*` to a production agent, since that would include pull requests.
- **Mask what you print.** Write secrets to files and pass file paths. If a value may reach the log, mask it (`::add-mask::` on GitHub, masked variables on GitLab). Remove the files in an `always()` / `after_script` step.
- **Short sessions.** A session never outlives the CI token (minutes). Long jobs fetch a fresh token and sign in again; the SDKs do this by themselves when given a function or a token file that is kept current.
- **Reachability.** Hosted runners need Token Vault on a public address (TLS). Self-hosted runners can use an internal one.
- **Audit.** Every sign-in (`workload.login`), refusal, read and key use carries the agent and the token's subject. Filter by the agent under **Audit → Security events**, and see integration calls under **Audit → Access logs**.

## Try it without a CI system

`my-app` (next to this repository) has `npm run demo:ci`: it simulates a GitHub Actions deploy job on your machine with tokens shaped like GitHub's (a local key stands in for GitHub). The job signs in with no stored key, writes two secrets to files with the Python injector, signs a release with an HMAC key it never sees, and records the deployment through the GitHub integration. A feature-branch job is refused and writes nothing.

## Not built yet

- No published SDK package or ready-made GitHub Action / GitLab component: vendor `sdk-python/` or publish it to your package index.
- Not yet tested against the real GitHub and GitLab issuers. The automated tests use tokens shaped like theirs with a stand-in key server.
