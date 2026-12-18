# Admin SDK: manage Token Vault from your own platform

The console is one way to manage Token Vault. Your own platform can do the same work through the admin API, using a **management key**: connect integrations, store and rotate secrets, register agents, grant access, set policies, and read the audit trail and alerts. An automation platform, an internal developer portal or a provisioning job are typical callers.

The TypeScript SDK (`sdk/`) has a client for this, `TokenVaultAdmin`. Any language can call the same HTTP API.

## Management keys

An Organization Owner creates keys under **Settings → Management keys**. Each key has:

- **Format:** `tvmk_<keyId>_<secret>`. It is shown once. Token Vault keeps only a scrypt hash, and the key id is the public part, used for lookup.
- **Name and description:** use one key per platform or job.
- **Role:** Vault Administrator, Security Administrator, Agent Developer or Auditor. A key acts like a member with that role. Owner is a person's role only.
- **Permission list (optional):** narrows the role. For example, a Vault Administrator key limited to `secret:create` and `secret:update_value` can store secrets but not delete them or grant access to them.

Creating or rotating a key needs a recent second factor, like other sensitive console actions. When the organization has turned on dual control for administrative roles, a key with an administrative role waits for a second person, as a member's role change would.

### What a key can and can't do

| Area | Routes (under `/api/v1`) |
|---|---|
| Integrations | `/integration/*` except the OAuth flow (that needs a person in a browser), `/provider/*` |
| Secrets | `/secret/*`, `/secretType/*`, `/secretPolicy/*`, `/secretLease/*`, `/secretAccess/getall, save, revoke, getApprovals` |
| Agents and access | `/agent/*`, `/apiClient/*`, `/grant/*` except `approve`, `/delegation/*`, `/accessRequest/*`, and reading `/grantRequest/*` and `/approval/*` |
| Policies | `/policy/*` |
| Audit | `/auditEvent/*`, `/alert/getall, getbyid, acknowledge, resolve, getSettings`, `/dashboard/*` |
| Its own held actions | `/adminApproval/getall, getbyid, cancel` (only its own requests) |

A key **never**:
- manages members, sign-in, single sign-on, sessions, organization settings, workload identities, notification channels, alert rules, SIEM readers, or other management keys;
- decides anything a person must decide: operation approvals, grant requests, secret retrieval approvals, held admin actions.

Any other route answers `403 MANAGEMENT_KEY_NOT_ALLOWED`. Within an allowed route, the key's role and permission list apply as for a person: `403 PERMISSION_DENIED` names what is missing.

### Actions that wait for a person

A management key has no second factor. These actions are always **held** for a person, whatever the organization set for people:

- revealing the value of a production secret (`/secret/retrieve`);
- granting an agent access to production secrets (`/secretAccess/save`);
- disabling or weakening a deny or approval policy (`/policy/save`).

A held request answers `202` with `decision_code: DUAL_CONTROL_REQUIRED` and an `approval_id`. Nothing has run yet.

A member who can approve (an Owner or Security Administrator) approves or rejects it under **Settings → Admin approvals**. The request shows the key's name, for example "Platform sync (management key)". If the organization has dual control on for that kind of action, the person who created the key can't be the one who approves it.

Once approved, the key sends the **same request again** with the header `x-tv-approval-id: <approval_id>`. It runs once, within an hour. Any other dual-control kinds the organization turned on apply to keys too.

### Rotation, hygiene and revocation

- **Rotate** issues a new key. The old key can stay valid for a grace period (up to 7 days), and **End old key** stops it early.
- **Revoke** stops the key at once (`401 MANAGEMENT_KEY_REVOKED`).
- The key rules from hardening H6a apply, as they do to agent keys:
  - each key's last use and address are recorded;
  - keys over the maximum age, or unused beyond the limit, raise `key_age` and `key_unused` alerts;
  - with enforcement on, such a key is refused (`401 MANAGEMENT_KEY_REFUSED`) until it is rotated.

### Audit

Everything a key does is audited with the actor type `MANAGEMENT_KEY` and the key's name. **Security Events** can filter on it. Anything the key creates names the key as its creator, for example a secret's "created by". The exception is agents: an agent a key registers is owned by the person who created the key, so it stays someone's responsibility (separation of duties, developer sign-in).

## The TypeScript client

```ts
import { TokenVaultAdmin, AdminApprovalRequiredError } from '@token-vault/sdk';

const admin = new TokenVaultAdmin({
  baseUrl: 'https://vault.example.com',           // or TOKEN_VAULT_URL
  managementKey: process.env.TOKEN_VAULT_MANAGEMENT_KEY, // the default
});

// Register an agent for a new tenant of your platform, and grant it GitHub issue creation.
const { agent, credential } = await admin.agents.save({ name: 'Tenant 42 bot', agentType: 'SERVICE', environment: 'production', ownerTeam: 'Platform', allowedCidrs: [] }) as any;
await admin.grants.save({ name: 'Tenant 42 issues', agentId: agent.id, integrationId: 'int_github_001', environment: 'production', scopes: ['github.issues.create'], repositories: ['acme/tenant-42'] });

// Store a secret (the value goes to your webhook, never to the control plane).
await admin.secrets.save({ name: 'orders-db', typeKey: 'postgresql', project: 'shop', environment: 'production', metadata: { host: 'db.internal', port: 5432 }, payload: { username: 'orders', password: process.env.ORDERS_DB_PASSWORD } });

// Read the audit trail.
const { items } = await admin.audit.events({ eventType: 'secret.', limit: 50 });
```

Resources: `integrations`, `providers`, `secrets` (with `secrets.access` and `secrets.policies`), `agents`, `grants`, `policies`, `approvals` (read only, plus `held()` and `cancelHeld()` for the key's own held actions), and `audit` (with `audit.alerts`). The request bodies are those of the [admin API](API.md). For any other allowed route, `admin.request(method, path, body)` returns the response's `details`.

### Held actions in code

By default a held action throws `AdminApprovalRequiredError`. Its `approval` property carries `approvalId`, `summary` and `expiresAt`. Call `admin.replay(err)` to wait for the decision and send the same request again:

```ts
try {
  await admin.policies.save({ ...policy, enabled: false });
} catch (err) {
  if (!(err instanceof AdminApprovalRequiredError)) throw err;
  notifyOnCall(`Approve in Token Vault: ${err.approval.summary}`);
  await admin.replay(err, { timeoutMs: 30 * 60_000 }); // throws if rejected, cancelled or expired
}
```

Alternatively, set `waitForApprovals: true` (with `approvalTimeoutMs`, `approvalPollMs` and `onApprovalPending`) and every call waits and runs once approved.

### Errors

| Error | When |
|---|---|
| `AuthenticationError` | 401: the key is unknown, revoked (`MANAGEMENT_KEY_REVOKED`), rotated past its grace period, or refused by the key rules (`MANAGEMENT_KEY_REFUSED`) |
| `AccessDeniedError` | 403: a route keys can't call (`MANAGEMENT_KEY_NOT_ALLOWED`), the role or permission list doesn't allow it, or a held action was rejected (`APPROVAL_REJECTED`) |
| `AdminApprovalRequiredError` | 202: the action waits for a person |
| `TokenVaultError` | Anything else (validation 400, not found 404, conflicts 409, `TIMEOUT`, `NETWORK_ERROR`, `APPROVAL_TIMEOUT`) |

The key is never put in an error message or a log.

## Keeping a key safe

- Store it in your platform's secret manager and give it to the one service that needs it.
- Use the smallest role, and a permission list where you can. Prefer several narrow keys to one broad key.
- Rotate on a schedule. The H6a maximum key age turns that into an alert or a hard stop.
- A stolen key can do what its role allows on the routes above, until it is revoked. It can't reveal or grant production secrets or weaken policies without a person, and it can't touch members, sign-in or other keys. Watch **Security Events** for the key's actor name, and revoke it under **Settings → Management keys**.
- Not yet: management keys can't sign in with workload identity instead of a stored key.
