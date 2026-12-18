# Audit and alerts

How to read Token Vault's access logs, sessions and security events, check the audit trail's integrity, and handle alerts on unusual agent activity.

## Who can see what

| Page | Roles |
| --- | --- |
| Access Logs, Sessions, Security Events, Alerts | Owner, Vault Administrator, Security Administrator, Auditor |
| Acknowledge and resolve alerts, **Check now**, change alert rules, add SIEM readers | Owner, Security Administrator |

Agent Developers see a "Permission denied" page on these screens. They can still see their own agent's last 25 decisions on the agent's **Activity** tab.

Records are append-only and sanitized. API keys, OAuth tokens, authorization headers, passwords, secret values and secret request bodies are never logged.

## Access Logs

**Audit & Activity → Access Logs** lists every agent access decision, allowed or denied.

Filters:

- Search by request ID, correlation ID or agent.
- **Agent**, **Integration**, **Decision** (Allow, Deny or both) and **Operation**.
- **On behalf of user**: requests an agent made for a particular person.
- Session and grant filters, set when you arrive from a session or a grant's **View audit trail**. Clear them with the small x next to each.
- **Reset filters** clears everything.

Columns show the time, request ID, agent (and the user it acted for), integration, operation, decision, reason, source address and duration. Click a row to open **Audit detail**, which shows:

- the decision, its reason and the **Matched rule**;
- the **Decision trace**: each check the request passed or failed;
- the session, trace, sub-agent and acting user, if any;
- the webhook execution status and upstream response code;
- what **Response filtering** did, if a Filter responses policy applied;
- correlated audit events.

**Export JSON** downloads the records currently listed.

## Sessions

**Audit & Activity → Sessions** groups agent requests by the conversation, task or job they belong to, so you can see why something happened. Sessions appear when an agent sends a session ID or W3C trace context (the MCP server and the SDK do this). Search by session ID, label, trace ID or agent, or filter by **Agent**.

Open a session for its **Timeline** (every request, oldest first), a **Summary** (agent, requests, integrations, users acted for, sub-agents, trace IDs) and any **Approvals in this session**. The session label is written by the agent: treat it as a description, not proof of intent.

## Security Events

**Audit & Activity → Security Events** lists administrative actions, denials, revocations and webhook health changes. Successful agent access is in Access Logs.

Filters:

- Search by actor, target or event.
- **Event type**: access decisions, grants, agents, integrations, webhooks, policies, members, authentication, access requests, alerts, and others.
- **Outcome**: Success, Denied or Failure.
- **Actor type**: Users, Management keys, Agents or System.

Click a row for the event ID, actor, target, outcome, severity, correlation ID, chain position and sanitized metadata.

### Checking integrity

The **Audit integrity** panel at the top of Security Events proves the log was not altered. Each record is hash-linked to the previous one and signed, and the head of each chain is anchored outside the database.

- **Verify integrity** checks the whole chain.
- **Check an anchor** checks the chain against an anchor you kept outside Token Vault (a line of the anchor file, an S3 object, or an anchor from a notification).

Run these before an audit. See [SECURITY.md](../SECURITY.md) for how the chain works.

## Alerts

**Audit & Activity → Alerts** shows unusual agent activity found in the audit stream. The alert job reads the stream every minute, and the sidebar shows how many alerts are open.

Filter by **Status** (Open, Acknowledged, Resolved) and **Rule**. Each alert shows when it was raised, its severity (warning or critical), what happened and the agent (or management key). Open one for its details and **Evidence**: counts, addresses, secret names and record IDs, never a value.

To handle an alert:

1. Open it and investigate, using the evidence and the Access Logs.
2. Add a **Note** on what you found or did. It is kept with the alert and in the audit log.
3. Click **Acknowledge** (you are looking into it) or **Resolve** (done).

**Check now** runs the alert job immediately. If an alert says **The agent was paused**, the rule disabled the agent: enable it again on the agent's page once it is safe. **Consider stopping the agent** appears for emergency-stop candidates.

Alerts also appear as security events, and on notification channels set up for them under **Settings → Notifications**.

## Alert rules

**Settings → Alerts & SIEM** sets the rules. Everyone with audit access can view them; Owners and Security Administrators change them.

| Rule | Fires when | Default |
| --- | --- | --- |
| Many secrets read in a short time | One agent reads this many different secrets within the window | 20 secrets in 5 minutes |
| A new source address | An agent calls from an address it has not used in the window, after using others | 30-day window |
| Reads outside working hours | An agent reads a secret or calls an integration outside working hours | Off until working hours are set |
| Repeated refusals | One agent is refused this many times within the window | 5 refusals in 10 minutes |
| An old API key | An agent's or management key is this many days old | 90 days |
| An unused API key | A key has not been used for this many days | 30 days |
| Emergency-stop candidate | One agent sets off two or more activity rules within the window | 60 minutes |

Each rule can be turned off and its threshold or window changed; click **Save alert rules** when done. Options:

- **Pause the agent** (activity rules): disable the agent when the rule fires. Someone enables it again.
- **Refuse such keys** (the two API key rules): requests with old or unused keys fail until the key is rotated. Off means alerts only.
- **Working hours**: tick **Use working hours** and set the days, **From**, **To** and **Time zone** for the off-hours rule.

Relaxing a rule needs a second person when dual control covers alert rules. See [Approvals](./approvals.md#admin-approvals-dual-control).

## SIEM export

Under **SIEM export** on the same page, Owners and Security Administrators can click **Add reader**, name it after the system that uses it (Splunk, Elastic, Sentinel and others), and click **Add reader** again. The reader key is shown once; give it to the SIEM as a bearer token. The SIEM then pulls security events and access records after a cursor, so nothing is missed or sent twice. **Revoke** a reader to refuse its next pull. Adding a reader may need a second person under dual control.
