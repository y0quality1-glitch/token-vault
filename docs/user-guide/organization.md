# Organization settings

How Organization Owners and administrators manage members and roles, single sign-on, sign-in rules, dual control and the other organization settings in Token Vault.

## Who can change what

Everyone can open the **Settings** pages and see most of them. Changes are limited by role:

| Page | Who can change it |
| --- | --- |
| Security (your own account) | Everyone |
| Security (sign-in rules for the organization) | Owner |
| Single sign-on | Owner |
| Organization | Owner |
| Members & Roles | Owner |
| Management keys | Owner (see [Management keys](./management-keys.md)) |
| Admin approvals | Owner and Security Administrator decide; anyone runs or cancels their own |
| User Identity, Workload identity, Slack approvals | Owner, Security Administrator |
| Notifications | Owner, Vault Administrator, Security Administrator |
| Alerts & SIEM | Owner, Security Administrator (see [Audit and alerts](./audit-and-alerts.md#alert-rules)) |
| API Clients | View only |

## Organization

**Settings → Organization** shows the **Organization name**, **Default environment** (Development, Staging or Production), the **Slug** (used to attribute unauthenticated agent attempts in the audit log) and the **Organization ID**. An Owner edits the name and default environment and clicks **Save changes**. Other members see "Only Organization Owners can change these settings."

## Members and roles

**Settings → Members & Roles** lists every member with their role and when they joined.

To change a role (Owner only):

1. Pick the new role in the member's **Role** list.
2. Confirm it is you if asked.

The change takes effect at once and is audited. Two rules apply:

- An organization must keep at least one Owner.
- Giving someone an administrative role may need a second person when dual control covers it. See [Approvals](./approvals.md#admin-approvals-dual-control).

The page also shows a **Role permission matrix** and the description of each role. See [Getting started](./getting-started.md#roles-at-a-glance).

### Adding members

The console has no invitation screen. New members join through single sign-on when **Add members on their first sign-in** is on (see below). Otherwise, accounts are created by whoever operates your Token Vault deployment.

## Single sign-on

**Settings → Single sign-on** connects an OpenID Connect identity provider (Okta, Microsoft Entra ID, Google Workspace and others). Everyone can view it; changing it needs the Owner role.

### Setting it up

1. Register Token Vault with your provider as a web application (authorization code flow), using the **Redirect URI** shown (copy button next to it).
2. Turn on **Single sign-on**.
3. Enter the **Issuer** and click **Check** to confirm the provider answers.
4. Enter the **Client ID** and **Client secret**. The secret is stored encrypted and never shown again; leave it empty later to keep it.
5. Enter the **Email domains** whose people sign in here, and any **Extra scopes** (Okta usually needs `groups`).
6. Keep **Require a verified email address** on, except for Microsoft Entra ID, which does not send that claim.
7. Click **Save**.

### Mapping groups to roles

Under **Members and roles**:

- **Groups claim**: the token claim that lists the person's groups.
- **Group → role**: click **Map a group** and pick a role for each group. Groups decide the role at every sign-in.
- **Everyone else**: the role for someone in no mapped group, or **No access**.
- **Add members on their first sign-in**: create members automatically. Without it, only existing members can sign in.

### Sign-in rules for single sign-on

- **Trust the provider's multi-factor sign-in**: the provider's MFA counts as the second factor, and sensitive actions confirm by signing in there again.
- **Require single sign-on**: passwords stop working for this organization. Owners keep their password and second factor as a way back in; each such sign-in is flagged in the audit log.

Turning single sign-on off ends the sessions that came from it. **Remove** deletes the configuration: sessions from it end and members sign in with passwords again. Opening up single sign-on needs a second person when dual control covers sign-in rules.

## Sign-in rules and dual control

At the bottom of **Settings → Security**, an Owner sees **Sign-in rules for** the organization:

- **Two-step sign-in**: **Not required**, **Required for Owners, Vault Admins and Security Admins**, or **Required for everyone**. Members it applies to must set up a second factor before using the console.
- **Sign out after inactivity (minutes)**: 5 to 480 (default 30).
- **Developer sessions last (hours)**: 1 to 168 (default 12). See [Developer sign-in](./developer-sign-in.md).
- **Dual control**: tick the actions that need a second person (an Owner or Security Administrator) to approve. The list is in [Approvals](./approvals.md#admin-approvals-dual-control).

Click **Save rules**. Turning dual control off, or relaxing sign-in rules, itself needs a second person when the "Relaxing sign-in rules ..." option is on.

## Admin approvals

**Settings → Admin approvals** lists actions held for a second person. See [Approvals](./approvals.md#admin-approvals-dual-control).

## API Clients

**Settings → API Clients** lists every agent API key (masked), its agent and status, when it was issued and last used, and key-rule badges. Rotate keys from the agent's page. See [Agents and access](./agents-and-access.md#agent-api-keys).

## User Identity and Workload identity

These pages decide which identity providers Token Vault trusts for users that agents act for, and for workloads signing in without stored keys. See [Agents and access](./agents-and-access.md#acting-for-users).

## Slack approvals

**Settings → Slack approvals** posts requests that need a human's approval to a Slack channel with **Approve** and **Reject** buttons. Enter the **Bot token**, **Signing secret** and channel from your Slack app. Both secrets are stored encrypted and never shown again. See [Approvals](./approvals.md#approving-from-slack).

## Notifications

**Settings → Notifications** sends secret lifecycle events (expiry warnings, rotations, failures) and alerts to channels. Click **New channel**, choose the **Channel kind** (email recipients, a URL, or a Slack channel ID), optionally limit it to a project or environment, and save. Use **Send test** to check it. Webhook channels get a signing secret, shown once, so your receiver can verify deliveries; **New signing secret** replaces it. **Recent deliveries** shows what was sent; failed deliveries are retried, and **Send again** resends one. Notifications never contain a secret value.
