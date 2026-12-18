# Managing secrets

How to store, version, rotate, reveal, import and export secrets in Token Vault, and how agents get access to them.

## How secrets are stored

A secret is a database password, API key, certificate or any other credential. Its value is validated against its type, encrypted and stored on your customer webhook. Token Vault keeps only metadata (name, type, scope, tags, expiry) and a fingerprint of each version. Values are shown only through an audited reveal.

| Task | Roles |
| --- | --- |
| See the secret list and metadata | Everyone |
| Create, import, update values, rotate, manage versions, reveal | Owner, Vault Administrator |
| Grant agents access, approve agent retrievals | Owner, Vault Administrator, Security Administrator |
| Revoke, archive, delete | Owner, Vault Administrator, Security Administrator |
| Custom secret types, expiry and retention policies | Owner, Vault Administrator |
| Request an export | Owner only |

## Secret types

Every secret has a type. The type decides its fields, which fields are sensitive (masked everywhere), how each is validated, and its lifecycle: whether it keeps versions, can be rotated and can expire.

**Secrets → Secret Types** lists the built-in types by category (API secrets, Database secrets, Certificates and PKI, Cloud provider secrets, and others). Owners and Vault Administrators can click **New custom type** to define one with value fields (at least one sensitive), descriptive details and lifecycle defaults, and can edit or archive custom types. An archived type takes no new secrets.

Some types behave specially:

- **Certificates**: the expiry and the subject, issuer and names are read from the certificate.
- **Keys**: applications can use the key (for example to sign or encrypt) through a grant without reading it.
- **Dynamic secrets**: an administrative credential used only to create short-lived leases. See [Leases](#leases).

## Finding secrets

**Secrets → All Secrets** lists secrets with their type, project/workspace, environment, status, active version, tags and expiry. Search by name or description, and filter by category, type, environment, status, project or tag. Sort by last updated, created, name or expiry. Deleted secrets are hidden unless you pick that status.

Statuses: **Pending**, **Active**, **Expiring**, **Expired**, **Rotation pending**, **Rotating**, **Revoked**, **Archived**, **Deleted**.

## Creating a secret

1. Click **New secret**.
2. **Choose a type**.
3. Fill in **Name** (unique within its project, workspace and environment), optional **Tags** and **Description**.
4. Set **Project** and **Workspace** (both default to `default`) and the **Environment**: Development, Staging or Production. The environment is required.
5. Enter the **Value** fields. Sensitive fields are masked as you type.
6. Fill in any **Details** the type defines. These are stored in clear: never put secrets there.
7. Under **Lifecycle**, set **Expires**, **Rotation reminder** with its interval, **Rotation strategy** and **Grace period (hours)** where the type allows.
8. Leave **Activate now** ticked, or untick it to create the secret as Pending (it cannot be retrieved until activated).
9. Click **Create secret**.

## Production secrets

Production secrets work like the others, but an Owner can put two actions on them under dual control (**Settings → Security**): revealing the value of a production secret, and granting an agent access to production secrets. When on, those actions wait for a second person. See [Approvals](./approvals.md#admin-approvals-dual-control).

## Versions

Each new value becomes a new version and the active one. The **Versions** card on a secret's page lists every version by fingerprint, never by value. For previous versions you can:

- **Reveal** it (if you may reveal secrets).
- **Roll back**: create a new active version with that version's value.
- **Destroy**: delete that value on the webhook for good. Its fingerprint stays in the history.

To store a new value yourself, click **New value** on the secret's page.

## Rotation

Click **Rotate** on a secret's page (or **Rotate now** in its Rotation card). Depending on the type and strategy you can:

- **Generate a new value**: the webhook creates it; nobody sees it.
- **Change it at the provider**: the webhook changes the credential where it is used (for example in PostgreSQL), checks it works, then stores it. If any step fails, the current credential keeps working.
- **Enter the new value** you already changed at its source (manual).

The replaced version stays usable for the grace period. When a scheduled manual rotation is due, the secret shows **Rotation pending** and a **Store new value** button; the current value keeps working until then.

**Secrets → Rotations** shows every rotation across the organization, newest first. Failed generated rotations are retried.

## Expiry

A secret with an expiry shows **Expiring** as it nears the date and **Expired** after it. Agents' retrievals of an expired secret are refused with `SECRET_EXPIRED`. To renew it, set a later expiry with **Edit metadata**, or store a new value.

**Secrets → Expiry & Retention** sets, per organization, project or workspace, when secrets warn before expiry, the default expiry for new secrets, and how many replaced versions are kept. The most specific level wins.

## Revealing a value

1. Open the secret and click **Reveal** (only shown to Owners and Vault Administrators, and only for secrets that can be retrieved).
2. Optionally enter a **Reason** and choose the **Fields to reveal**.
3. Click **Reveal value**.

What to expect:

- You may be asked to **confirm it is you** with your second factor.
- For a production secret, if the organization has dual control on for reveals, the request goes to a second person first. See [Approvals](./approvals.md#admin-approvals-dual-control).
- The value is shown for 30 seconds, then hidden. Click **Hide now** to close it sooner.
- Every reveal is recorded in the audit log with your name and reason.

## Giving agents access

Agents read secrets only through a secret access grant (default deny).

- On a secret's page, click **Grant access** in its access card, or on **All Secrets** click **Grant by selector** to cover every secret matching a project, workspace, environment, type or tag.
- Choose the **Agent**, which fields it may read, the versions, an optional expiry and IP ranges, and optionally **Require approval for each retrieval**.
- Click **Grant access**. Revoke a grant with **Revoke access** and a reason.

**Secrets → Access Grants** lists all secret grants. Granting production secrets may need a second person (see above).

### Retrieval approvals

With **Require approval for each retrieval**, an agent's request waits in **Secrets → Retrieval Approvals**. A member with access management approves or rejects it; approval lets the agent repeat exactly that retrieval once, within 15 minutes. The agent's owner cannot decide its requests. See [Approvals](./approvals.md#secret-retrieval-approvals).

## Leases

**Secrets → Leases** lists short-lived credentials issued from dynamic secrets. The webhook creates each one at the provider and removes it when the lease ends. On a dynamic secret's page, members who may reveal secrets can click **Issue a lease**; the credentials are shown once. Click **End lease** to end one early.

## Lifecycle actions

In a secret's **Lifecycle** card:

- **Activate** a pending secret.
- **Archive**: keep it for the record; it can no longer be retrieved.
- **Revoke**: refuse every retrieval from now on. Cannot be undone.
- **Delete**: destroy every version on the webhook. You type the secret's name to confirm. The record remains for the audit trail.

## Importing secrets

**Secrets → Import** (Owner, Vault Administrator):

1. Choose **JSON** (a list of secrets, or a decrypted Token Vault export, at most 200) or **.env file** (stored as one "Environment variables" secret, which needs a **Secret name**).
2. Paste or upload the content (at most 2 MB).
3. Set the default project, workspace and environment.
4. Choose what happens **When a secret with the same name exists**: skip it, store the value as a new version, or report it as failed.
5. Check first: nothing is stored until you import. Then import and review the results.

## Exporting secrets

**Secrets → Exports** takes values out of Token Vault. Exports are off unless an operator turns them on; the page then says "Exports are turned off".

1. An Owner clicks **Request export**, chooses secrets and gives a **Reason**.
2. Another member with access management clicks **Approve** (or **Reject**).
3. The requester clicks **Prepare**, chooses a passphrase and downloads the encrypted file. The link works once, for 10 minutes. Nothing can recover a lost passphrase.

## Notifications

Owners, Vault Administrators and Security Administrators can send secret lifecycle events (expiry warnings, rotations, failures) to email, webhooks or Slack under **Settings → Notifications**. Notifications never contain a value.
