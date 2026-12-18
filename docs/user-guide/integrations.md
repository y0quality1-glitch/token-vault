# Connecting integrations

How to connect external applications such as GitHub to Token Vault, test and rotate their credentials, and disable or delete them.

## What an integration is

An integration is a connection to an external application (for example GitHub) that agents can use through Token Vault. The application's credential is never stored by Token Vault: it goes to your **customer webhook**, which encrypts it and keeps it in your own environment. The console only ever shows a credential reference, a masked identifier and a fingerprint.

**Who can do what:**

| Task | Roles |
| --- | --- |
| Browse the catalog and see connected integrations | Everyone |
| Connect, test, edit, rotate, disable, delete | Owner, Vault Administrator |
| Grant agents access to an integration | Owner, Vault Administrator (see [Agents and access](./agents-and-access.md#grants)) |

## Before you start: a connected webhook

You need at least one customer webhook with status *Connected*. If there is none, the connect page shows "A connected customer webhook is required" with a **Configure webhook** button.

An Owner or Vault Administrator registers the webhook under **Webhook / Vault Agent → Webhook Setup** (endpoint URL, authentication, then a signed health check). **Health & Connectivity** shows its last heartbeat, success rate and latency. Deploying the webhook itself is covered in [DEPLOYMENT.md](../DEPLOYMENT.md).

## The integration catalog

**Integrations → Integration Catalog** lists every application your platform team has published. Each tile shows the name, category, tags, supported authentication methods and a link to the application's API documentation.

- Filter with **All**, **Connected** and **Not connected**, by category, or search by name, category or tag.
- The badge shows how many connections exist ("2 connected"), **Not connected**, or **Coming soon**.
- The catalog refreshes on its own every 15 seconds, so newly published applications appear without reloading.

### What "Coming soon" means

An application marked **Coming soon** is listed in the catalog but your platform team has not made it available for connection yet. Its button is disabled. There is nothing you can do in the console to enable it; ask whoever manages your provider catalog.

## Connecting an integration

1. In the catalog, click **Connect** (or **Connect another** if one exists already).
2. Fill in **Credential details**:
   - **Integration name** (at least 3 characters).
   - **Environment**: Development, Staging or Production.
   - **Account / organization label**: required for a personal access token, optional otherwise.
   - **Customer webhook**: which connected webhook stores the credential.
3. Under **Authentication**, choose a method. The options come from the application's definition.
4. Enter the credential for that method (see below).
5. Optionally list **Allowed ... values** (for GitHub, repositories such as `demo-org/demo-repo`). Grants can only ever target these.
6. Optionally add a **Description**.
7. Click **Store in customer vault**, or for OAuth **Continue to** the provider.

On success you see **Integration connected** with its status, credential reference, masked identifier and fingerprint. The secret is never shown again. Click **Next: register an agent** or **View integration**.

### Authentication methods

| Method | What you enter | Notes |
| --- | --- | --- |
| Token or API key | The secret, in a masked field | For a GitHub personal access token, at least 20 characters and no spaces |
| Username and password (basic) | `username:password` | Sent as HTTP basic auth |
| GitHub App | **App ID**, optional **Installation ID**, and the private key | Marked "Recommended for production". Each request gets its own short-lived token for one repository |
| OAuth | **Client ID** and **Client secret** of an OAuth app you registered at the provider | Register the redirect URI shown on the page first |

For a GitHub App private key, choose **Store it in the customer vault** (paste it or use **Load .pem file**) or **Already configured on the webhook** (the key never passes through Token Vault).

### OAuth connections

1. Register an OAuth app at the provider with the redirect URI the page shows (use **Copy**). The page also lists the scopes it will request.
2. Enter the client ID and secret, then click **Continue to** the provider.
3. Approve access at the provider. You come back to the console, which shows "Completing the connection…" and then the result.

If it fails you see "Connection not completed" and **Back to the catalog**. OAuth tokens are kept and refreshed by your webhook. See [OAUTH.md](../OAUTH.md).

## Viewing connected integrations

**Integrations → Connected Integrations** lists each integration with its environment, credential reference, masked identifier, webhook, status and when it was last validated. Click a row to open it.

The integration page shows its details, the credential reference, the agents granted access (with **Create grant**), a rotation reminder and the access mode.

## Testing a credential

- On an integration's page, click **Test connection**. The webhook decrypts the credential and calls the application. You see "Connection test passed" or "Connection test failed" with the upstream status code.
- On **Integrations → Credential Status**, click **Test** on one row, or **Check all now** for every credential. Credentials the application rejects are marked invalid. Disabled integrations, and those behind an unhealthy webhook, are skipped.

Credentials are also re-tested on a schedule. If a test fails, see [Troubleshooting](./troubleshooting.md#an-integration-test-fails).

## Rotating a credential

1. Open the integration and click **Rotate / replace**.
2. Enter the new secret (or for a GitHub App, the new private key) and confirm.

The new masked identifier is shown. OAuth connections have no rotate button: connect again to renew them.

**Rotation reminder**: on the integration page, choose **Every 30, 60, 90, 180 or 365 days**, or **No reminder**. **Credential Status** then shows "In N d" or "Overdue N d" in the **Rotate by** column. An overdue credential keeps working until it is rotated.

## Access mode

On the integration page, **Access mode** decides what happens after Token Vault allows a request:

- **Brokered** (default, "Most secure"): your webhook makes the call and returns the result. Agents never see a credential.
- **Decision only**: Token Vault returns a signed decision and the agent calls the application with its own credentials.
- **Short-lived credential**: your webhook issues a short-lived token the agent calls with. Only for GitHub App and OAuth connections.

In the two non-brokered modes, Filter responses policies cannot apply, so requests they cover are refused. Switching away from Brokered asks for confirmation.

## Editing, disabling and deleting

- **Edit metadata** changes the name, account label, allowed repositories and description. It never touches the secret.
- **Disable** blocks the integration: agents are denied on their next request with `INTEGRATION_UNAVAILABLE`. The credential stays encrypted, and **Enable** turns it back on.
- **Delete** asks the webhook to destroy the stored credential and revokes every grant for the integration. You must type the integration's name to confirm. This cannot be undone.
