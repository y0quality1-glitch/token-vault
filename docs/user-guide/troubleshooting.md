# Troubleshooting

Common problems in the Token Vault console and with agents, what the messages and codes mean, and how to fix them.

## Signing in

| You see | Cause | Fix |
| --- | --- | --- |
| "Invalid email or password" | Wrong email or password | Check both. Password reset is a placeholder in this version: ask an Owner for help |
| "Too many failed attempts. Try again in ..." | Five failures for one email (or many from one address) lock sign-in for a while | Wait for the time shown, then try again |
| "... requires single sign-on: use "Use single sign-on"" | The organization turned on **Require single sign-on** | Click **Use single sign-on** |
| "That code did not work" | Wrong or expired authenticator code | Use the current code, or a recovery code. Check your device's clock |
| "You were signed out after a period of inactivity" | The organization's inactivity limit passed | Sign in again |
| The console only shows **Settings → Security** and "Set up a second factor to continue" | The organization requires two-step sign-in for your role | Add a passkey or an authenticator app, then use the console |

### Single sign-on errors

When single sign-on fails, the sign-in page says why:

| Message | Fix |
| --- | --- |
| "The single sign-on attempt expired or was started in another browser" | Start again in the same browser |
| "You are not a member of this organization" | Ask an Owner to turn on **Add members on their first sign-in**, or to add you |
| "None of your groups gives access to this organization" | Ask an Owner to map one of your groups to a role, or set a default role |
| "The identity provider did not send a verified email address in an allowed domain" | Check your email domain is listed; for Entra ID the Owner turns off the verified-email check |
| "This organization requires a second factor" | Sign in with your provider's multi-factor sign-in |
| "Organization sign-in name" field appears | Your email domain is used by several organizations: enter the name your administrator gives you |

## Access denied in the console

**"Permission denied"** with "Your role does not include access to this area" means your role cannot open that page. For example, Agent Developers cannot open Access Logs, Sessions, Security Events or Alerts. A disabled button, or one that is missing, usually means the same. See the [roles table](./getting-started.md#roles-at-a-glance) and ask an Owner to change your role if you need it.

**"You can view this agent, but only its owner or an Organization Owner can change it"**: ask the agent's owner, or an Owner.

**"Confirm it is you"** appears for sensitive actions when you have not used your second factor in the last 5 minutes. Enter a code or use a passkey, and the action continues. Cancelling leaves the action undone.

## Waiting for an approval

**"A second person must approve this"** means the organization put that action under dual control. It is not an error. Keep the dialog open, or click **Close and wait** and later use **Run now** under **Settings → Admin approvals**. You cannot approve your own request.

| Message on Admin approvals | Meaning |
| --- | --- |
| "It has not been approved yet" | Still pending: ask an Owner or Security Administrator |
| "It expired; ask again" | Pending requests expire after 24 hours, approvals after 1 hour |
| "It was already used; ask again" | An approval runs once |
| "That approval is for a different request" | The request changed: start it again |

For agents waiting on an approval, see [Approvals](./approvals.md). Agents' requests held by a policy get `APPROVAL_REQUIRED`. After a rejection they get `APPROVAL_REJECTED`.

## An agent is denied

Open **Audit & Activity → Access Logs**, find the request, and read the decision code and the decision trace.

| Code | Meaning | Fix |
| --- | --- | --- |
| `AGENT_UNAUTHENTICATED` | Unknown, wrong or expired key (for example after a rotation's grace period) | Give the agent its current key, or rotate and update it |
| `AGENT_DISABLED` | The agent is disabled (by a person or an alert rule) | **Enable agent** on its page, once safe |
| `EMERGENCY_STOP` | All agent access is stopped | An Owner or Security Administrator clicks **Resume agent access** on the Overview |
| `GRANT_MISSING` | No grant for this integration | Create a grant, or approve the agent's access request |
| `GRANT_REVOKED`, `GRANT_EXPIRED` | The grant was revoked or expired | Create a new grant, or **Extend expiry** |
| `GRANT_NOT_YET_VALID` | The grant's start time is in the future | Wait, or edit its restrictions |
| `GRANT_PENDING_APPROVAL` | The grant needs approval | An Owner or Security Administrator approves it |
| `SCOPE_DENIED`, `RESOURCE_DENIED` | Operation or resource outside the grant | Edit the grant's restrictions, if appropriate |
| `POLICY_DENIED` | A Deny policy matched | Check the matched rule; change the policy only if it is wrong |
| `RATE_LIMITED`, `BUDGET_EXCEEDED` | Per-minute limit or budget used up | Wait, or raise the limit on the grant |
| `IP_DENIED` | Source address outside the allowed ranges | Fix the agent's or grant's IP ranges |
| `INTEGRATION_UNAVAILABLE` | The integration is disabled or unusable | Enable it, or fix its credential |
| `APPROVAL_POLICY_MISSING` | A destructive operation has no Require approval policy covering it | Add one, if the operation should be possible |
| `FILTER_NEEDS_BROKERED` | A Filter responses policy applies but the integration is not Brokered | Switch the integration's access mode to **Brokered** |
| `USER_TOKEN_INVALID`, `USER_REQUIRED`, `USER_NOT_ALLOWED` | Problems with the user the agent acts for | Check **Settings → User Identity** and the grant's acting-for setting |
| `WEBHOOK_UNAVAILABLE`, `UPSTREAM_ERROR` | The webhook or the application did not answer | Check **Health & Connectivity**, then the application |

## A key is invalid

- **Agent key refused** (**Key refused** badge on the agent page): an enforced key rule refuses keys that are too old or unused. Rotate the key with **Rotate API credential**.
- **Old key stopped working after a rotation**: the grace period ended. Update the agent with the new key.
- **Management key**: `MANAGEMENT_KEY_REVOKED` means it was revoked (create a new one); `MANAGEMENT_KEY_REFUSED` means a key rule refuses it (rotate it); `MANAGEMENT_KEY_NOT_ALLOWED` means keys cannot call that route at all. See [Management keys](./management-keys.md).
- **A lost key** cannot be shown again. Rotate it to get a new one.

## An integration test fails

- **"Connection test failed. Upstream responded 401"** (or 403): the application rejected the credential. Use **Rotate / replace** with a valid one. OAuth connections are renewed by connecting again.
- **"A connected customer webhook is required"** when connecting: register and verify a webhook under **Webhook Setup** first.
- **"The webhook rejected the credential"**: the secret has the wrong format or the webhook could not verify it (for a GitHub App, check the App ID and private key).
- **Checks are "skipped (disabled or webhook unhealthy)"**: enable the integration, or fix the webhook in **Health & Connectivity**.
- **The Connect button is disabled**: the application is **Coming soon**, or your role cannot connect integrations.

## Secrets

| You see | Fix |
| --- | --- |
| No **Reveal** button | Only Owners and Vault Administrators can reveal, and only Active, Expiring or similar retrievable secrets |
| "Pending activation" | Click **Activate** in the Lifecycle card |
| `SECRET_EXPIRED` | Set a later expiry with **Edit metadata**, or store a new value |
| "Rotation due: store the new value to complete it" | Click **Store new value** |
| `SECRET_ACCESS_DENIED` for an agent | The agent has no secret grant for it: add one under **Secrets → Access Grants** |
| "Exports are turned off" | An operator must enable exports on the control plane |

## Developer sign-in

| You see | Fix |
| --- | --- |
| "No agent to pick" | Ask the agent's owner to turn on **Allow developer sign-in**, or check you own the agent |
| "The code expired before anyone approved it" | Codes last 10 minutes: start the sign-in again in the tool |
| "The sign-in was denied in the console" | Someone clicked **Deny**: start again if it was yours |

See [Developer sign-in](./developer-sign-in.md).
