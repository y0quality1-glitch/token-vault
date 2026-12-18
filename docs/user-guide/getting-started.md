# Getting started

How to sign in to the Token Vault console, pick an organization, find your way around, and what each role can do.

## Signing in

Open the console and you land on **Sign in to your workspace**. There are two ways in.

### With email and password

1. Enter your **Email** and **Password**.
2. Click **Sign in**.
3. If two-step sign-in is on for your account, enter the 6-digit **Verification code** from your authenticator app (or one of your recovery codes) and click **Verify**. If you have a passkey, you can click **Use a passkey** instead.

After five failed attempts for the same email, sign-in is locked for a short time ("Too many failed attempts. Try again in ..."). Wait and try again.

**Forgot password?** opens a reset dialog. In this version the reset is a placeholder: ask an Organization Owner for help if you are locked out.

### With single sign-on

If your organization has set up single sign-on (see [Organization settings](./organization.md#single-sign-on)):

1. Enter your work **Email**.
2. Click **Use single sign-on**. Your browser goes to your identity provider (Okta, Microsoft Entra ID, Google Workspace or another OpenID Connect provider).
3. If your email domain is used by more than one organization, an **Organization sign-in name** field appears. Ask your administrator for it (for example `acme-corp`).

When the organization has turned on **Require single sign-on**, passwords stop working for everyone except Owners, who keep their password and second factor as a way back in.

If single sign-on fails, the sign-in page explains why, for example "You are not a member of this organization" or "None of your groups gives access to this organization". See [Troubleshooting](./troubleshooting.md#single-sign-on-errors).

### Two-step sign-in (MFA)

You set up your own second factor under **Settings → Security** (see [Your security settings](#your-security-settings)). An Owner can require it for administrators or for everyone. If it is required for your role and you have not set it up, the console sends you to **Settings → Security** and stays closed until you do.

## Choosing an organization

If you belong to one organization, you go straight to the **Overview**. If you belong to several, you see **Select an organization**, with your role in each. Click one to continue.

To switch later, click the organization name at the top left of any page and pick another under **Switch organization**. Your role can be different in each organization.

A session that came from single sign-on stays in the organization it signed in to. To use another organization, sign out and sign in again.

## Finding your way around

The sidebar groups the console into these areas. Items you are not allowed to use are either hidden or show a "Permission denied" page.

| Area | What is there |
| --- | --- |
| **Overview** | Setup checklist, key numbers, recent activity, alerts, expiring grants, and the emergency stop |
| **Integrations** | Integration Catalog, Connected Integrations, Credential Status. See [Connecting integrations](./integrations.md) |
| **Secrets** | All Secrets, Access Grants, Retrieval Approvals, Rotations, Expiry & Retention, Leases, Secret Types, Import, Exports. See [Managing secrets](./secrets.md) |
| **Agents** | Agent Registry. See [Agents and access](./agents-and-access.md) |
| **Access Management** | Access Grants, Access Requests, Approvals, Access Reviews, Policies |
| **Access Playground** | A demo page to send test requests as an agent |
| **Webhook / Vault Agent** | Webhook Setup and Health & Connectivity for your customer webhook |
| **Audit & Activity** | Access Logs, Sessions, Security Events, Alerts. See [Audit and alerts](./audit-and-alerts.md) |
| **Settings** | Your security, single sign-on, admin approvals, organization, members, keys, identities, notifications and alert rules. See [Organization settings](./organization.md) |

Amber numbers next to sidebar items show work waiting for you: pending access requests, approvals, retrieval approvals, reviews due and open alerts. They refresh every 30 seconds.

Your name and role are at the top right. Click them to see your email and to **Sign out**.

## Roles at a glance

Every member has one role per organization. Roles are fixed; an Owner changes them under **Settings → Members & Roles**.

| Capability | Owner | Vault Administrator | Security Administrator | Agent Developer | Auditor |
| --- | --- | --- | --- | --- | --- |
| Manage organization, members, SSO, management keys | Yes | No | No | No | No |
| Configure the customer webhook | Yes | Yes | No | No | No |
| Connect, test and rotate integrations | Yes | Yes | No | No | No |
| Register and manage agents | Yes (any agent) | No | No | Yes (own agents) | No |
| Create grants | Yes | Yes | No | No | No |
| Approve grants, approvals and access requests | Yes | No | Yes | No | No |
| Revoke grants, stop all agent access | Yes | Yes | Yes | No | No |
| Manage policies, user and workload identities, Slack approvals | Yes | No | Yes | No | No |
| View audit logs, security events and alerts | Yes | Yes | Yes | No | Yes |
| Triage alerts and change alert rules | Yes | No | Yes | No | No |
| See secret metadata | Yes | Yes | Yes | Yes | Yes |
| Create, update, rotate and reveal secrets | Yes | Yes | No | No | No |
| Grant agents access to secrets | Yes | Yes | Yes | No | No |
| Revoke, archive and delete secrets | Yes | Yes | Yes | No | No |
| Export secret values | Yes | No | No | No | No |
| Manage notification channels | Yes | Yes | Yes | No | No |

The role descriptions shown in the console:

- **Organization Owner**: full access to organization configuration and user management.
- **Vault Administrator**: manage webhook, integrations, credential metadata, and grants.
- **Security Administrator**: manage policies, approve and revoke grants, and inspect audit events.
- **Agent Developer**: register and manage assigned agents; view integration availability and grant status.
- **Auditor (read-only)**: read-only access to audit, policy, and grant information.

## Your security settings

**Settings → Security** is for your own account. Everyone can use it.

- **Two-step sign-in**: add a passkey (**Add a passkey**) or an authenticator app (**Set up an authenticator app**, scan the QR code, enter the code, **Turn on**). Save the 10 recovery codes shown once. Use **New recovery codes** or **Turn off** later, each with a current code.
- **Password**: at least 12 characters. Changing it ends your other sessions.
- **Where you are signed in**: your sessions, with **Sign out** for one or **Sign out everywhere else**. Sessions end after a period without activity and at the latest 8 hours after sign-in.

If you signed in with single sign-on, you change your password and second factors at your identity provider instead, unless single sign-on created your account.

## Confirming it is you

Sensitive actions (revealing or exporting secret values, granting secrets, changing roles or trusted identities, approving admin actions, creating management keys, approving a tool sign-in) need a second factor entered within the last 5 minutes. When needed, a **Confirm it is you** dialog asks for a code, a passkey, or a new sign-in at your identity provider, then the action continues.

Some actions also need a second person. See [Approvals](./approvals.md#admin-approvals-dual-control).
