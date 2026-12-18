# SaaS applications in the catalog

Besides GitHub, the provider CMS seeds 31 connectable applications: Slack and the 30 below. Google Workspace and OpenAI stay "coming soon". Each one is an ordinary [provider definition](PROVIDER_DEFINITIONS.md), so it can be edited, re-published or archived in the [CMS](CMS.md) like any other. The definitions live in [`shared/src/providers/saas-catalog.ts`](../shared/src/providers/saas-catalog.ts).

## Mock first, live when ready

Every operation has a simulated answer, and the webhook runs in mock mode by default. Until you switch it, you can connect an application with any credential in the right format, grant it to an agent and call it, and the webhook answers with realistic sample data. Nothing leaves your machine.

The definitions are written against the real APIs (hosts, paths, authentication and request bodies). Tests send every operation through the webhook's executor against a stubbed network and check that each request goes only to the application's own host over https, is fully rendered, and carries the credential. To make real calls to one application:

1. Set `PROVIDER_MODES=<key>=live` on the customer webhook, for example `PROVIDER_MODES=github=live,jira=live`.
2. Connect it with a real credential: a token, or for OAuth applications the client ID and secret of an app you register at the provider, with redirect URI `<console>/oauth/callback` (see [OAUTH.md](OAUTH.md)).
3. Run one read operation from the Access Playground before granting writes.

Live calls haven't been run against the real services from this repository. Try each application in a sandbox account first.

## The applications

Operations marked (w) write; (d) are destructive. A destructive operation needs a Require approval policy, a human approval for each request, and `WEBHOOK_ALLOW_DESTRUCTIVE=true` on the webhook.

| Application | Category | Key | Sign-in | Grants are scoped to | Operations |
| --- | --- | --- | --- | --- | --- |
| GitLab | Developer tools | `gitlab` | Personal or project access token | Project ID | `issues.list`, `issues.create` (w), `pipelines.list`, `pipelines.create` (w), `releases.create` (w), `branches.delete` (d) |
| Bitbucket | Developer tools | `bitbucket` | Repository or workspace access token; username and app password | Repository (workspace/repo) | `pullrequests.list`, `pullrequests.comment` (w), `pipelines.list` |
| Vercel | Cloud & hosting | `vercel` | Access token | Project name or ID | `deployments.list`, `deployments.promote` (w), `deployments.delete` (d) |
| Netlify | Cloud & hosting | `netlify` | Personal access token | Site ID | `deploys.list`, `builds.create` (w) |
| Cloudflare | Cloud & hosting | `cloudflare` | API token | Zone ID | `dns.list`, `dns.create` (w), `cache.purge` (d) |
| DigitalOcean | Cloud & hosting | `digitalocean` | Personal access token | App ID | `deployments.list`, `deployments.create` (w) |
| Jira | Project management | `jira` | Sign in with Atlassian | Site (cloud ID) + project key | `issues.search`, `issues.create` (w), `issues.comment` (w), `issues.transition` (w) |
| Confluence | Project management | `confluence` | Sign in with Atlassian | Site (cloud ID) + space ID | `pages.list`, `pages.read`, `pages.create` (w) |
| Linear | Project management | `linear` | Personal API key | Team ID | `issues.list`, `issues.create` (w) |
| Asana | Project management | `asana` | Personal access token | Project ID | `tasks.list`, `tasks.create` (w) |
| ClickUp | Project management | `clickup` | Personal API token | List ID | `tasks.list`, `tasks.create` (w) |
| monday.com | Project management | `monday` | API token | Board ID | `items.list`, `items.create` (w) |
| Todoist | Project management | `todoist` | API token | Project ID | `tasks.list`, `tasks.create` (w) |
| Notion | Project management | `notion` | Internal integration secret | Database ID | `databases.query`, `pages.create` (w) |
| Airtable | Project management | `airtable` | Personal access token | Table (base/table) | `records.list`, `records.create` (w) |
| Sentry | Monitoring & incidents | `sentry` | Auth token | Project (organization/project) | `issues.list`, `issues.resolve` (w) |
| PagerDuty | Monitoring & incidents | `pagerduty` | REST API key | Service ID | `incidents.list`, `services.read`, `oncalls.list` |
| Datadog | Monitoring & incidents | `datadog` | API key | Service tag | `events.create` (w) |
| Discord | Communication | `discord` | Bot token | Channel ID | `messages.list`, `messages.post` (w) |
| Microsoft Teams | Communication | `microsoft-teams` | Sign in with Microsoft | Team ID + channel ID | `messages.list`, `messages.post` (w) |
| Zoom | Communication | `zoom` | Sign in with Zoom | User (ID, email or "me") | `meetings.list`, `meetings.create` (w) |
| Twilio | Communication | `twilio` | Account SID and auth token | Account SID | `messages.list`, `usage.list` |
| SendGrid | Email | `sendgrid` | API key | Verified sender address | `mail.send` (w) |
| Postmark | Email | `postmark` | Server API token | Sender signature | `email.send` (w), `stats.outbound` |
| HubSpot | CRM & support | `hubspot` | Private app access token | CRM object | `records.search`, `notes.create` (w) |
| Intercom | CRM & support | `intercom` | Access token | Replying admin ID | `conversations.list`, `conversations.reply` (w) |
| Stripe | Payments | `stripe` | Restricted API key (read only) | Customer ID | `customers.read`, `charges.list`, `balance.read` |
| Box | Files & design | `box` | Sign in with Box | Folder ID | `folders.list`, `folders.create` (w) |
| Dropbox | Files & design | `dropbox` | Access token; sign in with Dropbox | Folder path | `files.list`, `folders.create` (w) |
| Figma | Files & design | `figma` | Personal access token | File key | `files.read`, `comments.list`, `comments.create` (w) |

Slack (`slack`, bot token, scoped to a channel): `messages.post` (w), `messages.list`, `channels.read`.

Operation IDs are the key plus the name above, for example `jira.issues.create`.

## What the definitions leave out, and why

- **Stripe and Twilio are read only.** They accept writes only as form-encoded bodies, and the webhook sends JSON. Refunds, charges and SMS need form-encoding support in the executor first.
- **PagerDuty is read only.** Its writes need a `From` header naming a PagerDuty user, and definitions can't set per-request headers.
- **Per-tenant hosts are avoided.** Salesforce, Zendesk, Shopify, Okta, Freshdesk and Mailchimp each give every customer their own API host (for example `acme.zendesk.com`). A definition has one fixed host, so these need a per-integration host first. Jira and Confluence use Atlassian's shared host `api.atlassian.com` with the site's cloud ID; the credential check lists the cloud IDs the signed-in account can reach.
- **Lists return only named fields.** Where an API wraps a list (`{"data": [...]}`), the definition names the properties of each element to keep (`items`), and nothing else leaves the webhook.

## Existing installations

On start-up, a CMS database seeded before these applications existed gets every missing one, published and signed by the system. Slack, if it's still exactly as the system seeded it, gets the new definition (available, three operations) as its next version. An application anyone has edited is never overwritten, and every upgrade is in the CMS audit log.
