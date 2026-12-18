# Management keys

How Organization Owners create, rotate and revoke management keys that let your own platform manage Token Vault through the admin API and admin SDK.

## What management keys are for

A management key lets an automation platform, internal developer portal or provisioning job manage Token Vault without a person's console session. It can work with integrations, secrets, agents and access, policies and audit, through the admin API or the admin SDK. See [ADMIN_SDK.md](../ADMIN_SDK.md) for the code side.

A key acts like a member with its role. It never:

- manages members, sign-in, single sign-on, organization settings or other keys;
- approves anything a person must decide.

The audit log names the key on everything it does.

Only an **Organization Owner** can see and manage keys, under **Settings → Management keys**. Other members see "Only an Organization Owner can see and manage management keys."

## Creating a key

1. Go to **Settings → Management keys** and click **Create key**.
2. Enter a **Name** (up to 80 characters), for example "Automation platform (production)", and an optional **Description**.
3. Choose a **Role**: Vault Administrator, Security Administrator, Agent Developer or Auditor. Owner is not available for keys.
4. Optionally tick **Limit to some of the role's permissions** and select only the permissions the job needs, for example `secret:create` and `secret:update_value`.
5. Click **Create key**.

You may be asked to confirm it is you with your second factor. If the organization has dual control on for administrative roles, a key with an administrative role waits for a second person first. See [Approvals](./approvals.md#admin-approvals-dual-control).

Use one key per platform or job, with the smallest role that does the work.

### The key is shown once

The new key (`tvmk_...`) is shown once in a dialog. Copy it into your platform's secret store, for example as `TOKEN_VAULT_MANAGEMENT_KEY`. Token Vault keeps only a hash and cannot show it again. If you lose it, rotate the key.

## The key list

| Column | Shows |
| --- | --- |
| Key | Name, masked key and description |
| Role | The role, and "Only: ..." if limited to some permissions |
| Status | **Active** (with key-rule badges and "Old key until ..." during a grace period) or when and by whom it was revoked |
| Last used | When, and from which address |
| Created | When, and by whom |

## Rotating a key

1. Click **Rotate** on the key.
2. Choose **Keep the old key working for**: no grace period, 1 hour, 24 hours or 7 days.
3. Click **Rotate key** and copy the new key, shown once.

Put the new key in place before the grace period ends. To stop the old key early, click **End old key** and confirm. Rotating may ask you to confirm it is you.

## Revoking a key

Click **Revoke** and confirm **Revoke key**. The key stops working at once, and anything still using it gets `401 MANAGEMENT_KEY_REVOKED`. This cannot be undone: create a new key instead.

## Key rules

The organization's key rules for agent keys apply to management keys too (see [Audit and alerts](./audit-and-alerts.md#alert-rules)):

- A key older than the maximum age, or unused for longer than the limit, shows a badge and raises an alert.
- If the rule is set to refuse such keys, the key is refused (`MANAGEMENT_KEY_REFUSED`) until it is rotated.

## Actions held for approval

A management key has no second factor. These actions by a key always wait for a person, even if the organization has not turned on dual control for people:

- revealing the value of a production secret;
- granting an agent access to production secrets;
- disabling, deleting or weakening a deny or approval policy.

Any other dual-control kinds the organization has turned on apply to keys too.

A held request does not run. It appears under **Settings → Admin approvals** with the key's name. An Owner or Security Administrator approves or rejects it there. Once approved, the platform sends the same request again and it runs once, within an hour. See [Approvals](./approvals.md#admin-approvals-dual-control).

## Keeping keys safe

- Store each key in your platform's secret manager, for the one service that needs it.
- Prefer several narrow keys to one broad key.
- Rotate on a schedule.
- Watch **Audit & Activity → Security Events**, filtering **Actor type** by **Management keys**, and revoke a key you suspect.
