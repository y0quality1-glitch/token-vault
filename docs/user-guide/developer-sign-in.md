# Developer sign-in

How to sign in the Token Vault CLI or an editor's MCP server on your own machine as an agent, without storing the agent's API key, and how to manage those sessions.

## Why use it

On a laptop, an agent key in a `.env` file or shell profile can be read by anything running as you, and it keeps working after you leave. Developer sign-in replaces it: you sign in as yourself, approve the tool in the console, and the tool acts as the agent on your behalf for a limited time.

Requests from the tool use the agent's grants and policies, and are recorded as made for you, so the audit shows both the agent and the person.

## Who can use it

- The agent must allow it. Its owner turns on **Allow developer sign-in** on the agent's **Configuration** tab (or when registering it).
- You must be the agent's owner, or an Owner, who can manage every agent.
- The agent must be active, and you must still be an active member.

A session cannot read raw secrets or delegate to sub-agents, and you cannot approve an operation that your own session asked for.

## Signing in a tool

1. In a terminal, start the sign-in, for example:

   ```bash
   npx token-vault login --url https://tv.example.com
   ```

   The tool prints a code such as `WDJB-MJHT` and opens the console at `/device`.

2. Sign in to the console if you are not already (password, second factor or single sign-on). You come back to the sign-in page afterwards.
3. On **Sign in a tool**, check the **Code** (or type it and click **Continue**).
4. Check the details: **Tool**, **From address**, **Started** and **Code expires**.
5. Under **Act as which agent?**, pick the agent.
6. Click **Approve sign-in**. If you use two-step sign-in and have not entered a code in the last 5 minutes, you are asked to confirm it is you.

The page says **Signed in** and names the agent. Return to your terminal or editor.

If you did not start the sign-in, click **Deny** instead and tell your security team. Someone who sends you a code is asking for access as you.

### If no agent is listed

The page shows **No agent to pick** when none of the agents qualify. Ask the agent's owner to turn on **Allow developer sign-in**, or check that you own the agent.

### Code problems

- The code is 8 letters and digits, shown as two groups of four.
- A code is valid for 10 minutes. After that you see that it may have expired: start the sign-in again in the tool.

## How long a session lasts

The tool refreshes its access token by itself every hour. The whole session ends after the organization's **Developer sessions last (hours)** setting (12 hours by default, 1 to 168), set by an Owner under **Settings → Security**. Then you sign in again.

Every request checks that you are still a member who may use the agent, and that the agent is active and still allows developer sign-in. If not, the session ends.

## Managing sessions

Sessions are listed on each agent's **Overview** tab, in the **Developer sessions** card:

| Column | Meaning |
| --- | --- |
| Person | Who signed in |
| Tool | The tool's name and the address it signed in from |
| Last used | When and from where it was last used |
| Ends | When the session expires |

Click **End session** and confirm to stop a session. The tool stops working at its next request; the person can sign in again.

You can end your own sessions and those of agents you own. An Owner can end any session.

From the tool itself, `token-vault whoami` shows the person, agent and session end, and `token-vault logout` ends the session.

## Related

- [Agents and access](./agents-and-access.md) for agents and grants.
- [AGENTS.md](../AGENTS.md#developer-sign-in-your-own-machine) for the CLI, SDK and where tokens are stored on each operating system.
