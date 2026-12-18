# Agents and access

How to register agents, manage their API keys, grant them access with grants and policies, and let workloads sign in without stored keys.

## Agents

An agent is an AI agent, application or service that calls Token Vault with its own identity. It holds only its Token Vault API key, never the application's credential. Without a grant, everything it tries is denied.

| Task | Roles |
| --- | --- |
| See agents | Everyone |
| Register an agent | Owner, Agent Developer |
| Change, rotate the key of, disable or enable an agent | The agent's owner (an Agent Developer or Owner), or any Owner |
| Revoke all of an agent's grants | Owner, Vault Administrator, Security Administrator |

### Registering an agent

1. Go to **Agents → Agent Registry** and click **Register agent**.
2. Fill in **Agent name** (at least 3 characters), **Agent type** (AI Agent, Application or Service), **Environment**, **Owner / team** and an optional **Description**.
3. Optionally set a **Callback URL** and an **Allowed network / IP range** (IPv4 CIDRs, enforced on every request).
4. Optionally tick **Allow developer sign-in**. See [Developer sign-in](./developer-sign-in.md).
5. Click **Register agent**.

The **API credential** dialog shows the key (`tvak_...`) once. Copy it into the agent's secret store (for example `TOKEN_VAULT_API_KEY`). Token Vault keeps only a hash and cannot show it again. **Use in Playground** opens the Access Playground with this key.

### The agent page

Click an agent to open it. The tabs are:

- **Overview**: identity, the **API credential** card (masked key, key ID, issued, last used), secrets it may read, developer sessions, and how to connect an MCP client.
- **Access Grants**: its grants (with **Create grant**) and any delegations to sub-agents.
- **Activity**: its last 25 access decisions.
- **Configuration**: edit its settings and **Save changes**. The agent type cannot be changed.

If you can see but not change an agent, the page says only its owner or an Organization Owner can change it.

## Agent API keys

### Rotating a key

1. On the agent page, click **Rotate API credential**.
2. Choose **Keep the old key working for**: no grace period, 15 minutes, 1 hour, 4 hours or 24 hours.
3. Click **Rotate credential** and copy the new key, shown once.

During the grace period the old key still works, and the card shows "Old key still accepted until ...". Click **Revoke old key now** to stop it early; anything still using it then gets `AGENT_UNAUTHENTICATED`.

### Stopping an agent

- **Disable agent**: the agent is denied on its next request (`AGENT_DISABLED`). Grants are kept and apply again after **Enable agent**.
- **Revoke all grants**: revokes every active, scheduled or pending grant of the agent.
- Rotating with no grace period also cuts off a leaked key immediately.

### Key hygiene alerts

The organization's key rules (under **Settings → Alerts & SIEM**) flag keys that are too old (default 90 days) or unused (default 30 days). Flagged keys show badges such as **Old key · 120 days** or **Unused · 45 days** on the agent page and under **Settings → API Clients**, and raise alerts. If the rule is set to **Refuse such keys**, the badge reads **Key refused** and requests with that key fail until the key is rotated. See [Audit and alerts](./audit-and-alerts.md#alert-rules).

**Settings → API Clients** lists every agent's key (masked), its agent, when it was issued and last used, and its key-rule badges. Click a row to open the agent.

## Grants

A grant authorizes one agent to use one integration for specific operations, resources and a time window. Owners and Vault Administrators create grants.

### Creating a grant

Go to **Access Management → Access Grants → Create grant** (or **Create grant** on an agent or integration). The wizard has five steps:

1. **Select agent**. Disabled agents cannot receive grants.
2. **Select integrations**: one, or up to 10 at once. One grant is created per application.
3. **Select permissions**: the operations allowed. Destructive operations need a Require approval policy covering them.
4. **Configure restrictions**: the name and allowed resource per application, **Valid from** and **Expiry date/time**, **Maximum requests per minute**, optional budgets (**requests per 24 hours**, **writes per hour**), who the agent may act for, an optional **Allowed source IP / CIDR**, and **Approval required**.
5. **Review and create**, then click **Create grant**.

With **Approval required**, the grant waits as pending until an Owner or Security Administrator opens it and clicks **Approve**. Otherwise the agent is authorized immediately.

### Managing a grant

On a grant's page you can **Edit restrictions** (saving creates a new version and marks the old one Superseded), **Extend expiry**, **View audit trail**, and **Revoke grant** with a reason. Revocation applies on the agent's next request (`GRANT_REVOKED`). The page also lists the policies that apply to the grant and its version history.

### Access requests and reviews

- **Access Requests**: an agent that was denied can ask for time-limited access. See [Approvals](./approvals.md#access-requests).
- **Access Reviews**: grants become due for review when not reviewed for 30 days. Filter by **Due**, **Unused** or **All active**, then choose **Keep** or revoke. Owners, Vault Administrators and Security Administrators decide reviews.

## Policies

Grants say what an agent may do. Policies are organization-wide rules checked on every request on top of grants. Owners and Security Administrators manage them under **Access Management → Policies → New policy**.

| Decision | Effect |
| --- | --- |
| **Deny** | Blocks matching requests. Always wins over grants |
| **Require approval** | Holds matching requests for a human. See [Approvals](./approvals.md) |
| **Allow** | Records the matched rule for traceability. Never grants access |
| **Filter responses** | Masks or removes data in results before the agent sees them. Brokered integrations only |

Choose **Policies for** integrations or secrets. Each policy has a name, decision, priority (lower runs first), and conditions on who (any agent, an agent type, a specific agent) and what. Disabling, deleting or weakening a deny or approval policy may need a second person when dual control covers it.

## Acting for users

**Settings → User Identity** (Owner, Security Administrator) lists identity providers trusted to say which user an agent acts for. **Add issuer** with its issuer, audience and public key, and use **Check a user token** to test a token. Until an issuer exists, any request with a user token is denied.

## Workload identity

**Settings → Workload identity** (Owner, Security Administrator) lets applications sign in with the identity their platform gives them (a Kubernetes service account, a GitHub Actions OIDC token, a cloud identity) instead of a stored key.

1. Click **Add workload identity**.
2. Enter the **Name**, **Platform**, **Issuer (iss)**, **Audience (aud)** and the public keys (**Paste the JWKS** or **Fetch from an address**).
3. Add **Bindings**: each maps a token subject and claims to an agent.
4. Set the **Session length** and **Longest token lifetime**, then save.

A test panel verifies a sample workload token without signing anything in. Changing or deleting an identity needs your second factor, and a second person when dual control covers workload identities. **End all sessions** makes every workload sign in again.

## Emergency stop

On the **Overview**, **Stop all agent access** denies every agent request in the organization until someone resumes it (`EMERGENCY_STOP`). A reason is required and shown to agents, and a banner appears on every page. Owners, Vault Administrators and Security Administrators can stop; only Owners and Security Administrators can **Resume agent access**. Grants, keys and credentials are not changed.

## Access Playground

**Access Playground** (marked Demo) sends test requests as an agent, so you can check a grant or policy before a real agent relies on it. Each request appears in Access Logs.
