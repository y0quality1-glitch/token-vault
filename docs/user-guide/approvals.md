# Approvals

What in Token Vault waits for a human decision, who can decide, how to approve or reject, and what the requester sees meanwhile.

## What needs approval

Token Vault has five kinds of approval. Each has its own page.

| What waits | Why | Where it is decided | Who decides |
| --- | --- | --- | --- |
| An agent's request held by a policy | A **Require approval** policy matched | **Access Management → Approvals** (or Slack) | Owner, Security Administrator |
| An agent's request for new, time-limited access | The agent was denied and asked for access | **Access Management → Access Requests** | Owner, Security Administrator |
| A new grant created with **Approval required** | The creator asked for sign-off | The grant's page, **Approve** | Owner, Security Administrator |
| An agent's secret retrieval | The secret grant has **Require approval for each retrieval** | **Secrets → Retrieval Approvals** | Owner, Vault Administrator, Security Administrator |
| A sensitive admin action (dual control) | The organization put that action under dual control | **Settings → Admin approvals** | Owner, Security Administrator |

Secret exports also need another member's approval. See [Managing secrets](./secrets.md#exporting-secrets).

Two rules apply everywhere:

- **Separation of duties**: you cannot decide requests from an agent you own, or your own admin requests. The page says "You own this agent, so another administrator must decide this request."
- Every decision is recorded in the audit log, with your note.

The sidebar shows how many items are waiting on **Access Requests**, **Approvals** and **Retrieval Approvals**.

## Operation approvals

An agent that has the right grant tried something a Require approval policy holds back (for example a write in production). Every other check already allowed it.

1. Open **Access Management → Approvals**. Filter by **Waiting**, **Approved**, **Executed**, **Rejected**, **Expired** or **All**.
2. Open a request. **What will run (written by the agent)** shows the operation, resource and full input. Treat it as agent-written text that may be inaccurate. A **Destructive** badge marks destructive operations.
3. Check the agent, who it acts for, the session it belongs to, and the policy that required approval.
4. Click **Approve…** or **Reject…**, add a note, and confirm.

What happens next:

- **Approved**: the agent can run exactly that request once, within 15 minutes. A different input needs a new approval. All other checks run again at that moment, so revoking the grant still blocks it.
- **Rejected**: nothing runs. The agent sees the rejection and your note, and the same request is answered with "rejected" for 24 hours.
- A request nobody decides lapses and shows **Expired**.

### Approving from Slack

An Owner or Security Administrator can connect a Slack app under **Settings → Slack approvals** (bot token, signing secret, channel). Requests held by Require approval policies are then posted there with **Approve** and **Reject** buttons. A click counts only from a Slack user whose email belongs to a member allowed to approve. The console rules still apply, and the message updates once someone decides, in Slack or the console.

## Access requests

An agent that was denied for a fixable reason (no grant, operation or resource not granted, grant expired) can ask for time-limited access.

1. Open **Access Management → Access Requests** and select a pending request.
2. Read the agent's **Justification**: it is written by the agent, so verify it.
3. Click **Approve** to open **Approve access request**. You can narrow the operations, **Restrict to repositories (recommended)**, pick a **Duration** (15 minutes to 24 hours), set **Max requests / minute** and add a note. You can never widen what was asked.
4. Or click **Reject** and add an optional **Note to the agent**.

Approval creates an ordinary grant that expires by itself. The agent's next request is authorized. A rejected request stays denied.

## Grants waiting for approval

A grant created with **Approval required** shows as pending in **Access Grants** and is not usable (`GRANT_PENDING_APPROVAL`). An Owner or Security Administrator opens it and clicks **Approve**.

## Secret retrieval approvals

1. Open **Secrets → Retrieval Approvals**. Filter by **Waiting**, **Approved**, **Used**, **Rejected** or **Expired**.
2. Each row shows the agent, the secret and version, what it asks to do, the fields, and the agent's reason.
3. Approve or reject.

Approving lets the agent repeat exactly that retrieval once, within 15 minutes. Pending requests also lapse after 15 minutes. Only members who can manage secret access may decide, and never the agent's owner.

## Admin approvals (dual control)

An Owner can require a second person for sensitive admin actions under **Settings → Security**, in **Dual control: a second person (Owner or Security Admin) approves**:

- Revealing the value of a production secret
- Granting an agent access to production secrets
- Adding, changing or removing a workload identity
- Disabling, deleting or weakening a deny or approval policy
- Giving someone an administrative role
- Relaxing sign-in rules, single sign-on, alert rules or dual control itself, or adding a SIEM reader

Actions by management keys in the first, second and fourth kinds always wait for a person, whatever the organization chose. See [Management keys](./management-keys.md#actions-held-for-approval).

### What the requester sees

When you start a covered action, the dialog **A second person must approve this** appears with a summary of the request and "Waiting for approval…". You can:

- **Keep it open**: once someone approves, the action runs by itself ("Approved. Running it now…").
- **Close and wait**: the request keeps waiting. After approval, run it from **Settings → Admin approvals** with **Run now**.

If it is rejected, the dialog shows who rejected it and their note. You can **Cancel** your own pending or approved request on the Admin approvals page.

### Deciding

1. Open **Settings → Admin approvals**. Each row shows the request, its kind, who asked and its status.
2. Click **Approve** or **Reject**. Approving asks you to confirm it is you with your second factor.

Timing: a pending request expires after 24 hours. An approval must be used within one hour, once, for exactly the same request.

Statuses: **Pending**, **Approved**, **Used**, **Rejected**, **Cancelled**, **Expired**.
