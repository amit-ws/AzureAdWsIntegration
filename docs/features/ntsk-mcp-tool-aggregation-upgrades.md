# Upgrade (Netskope ask): MCP tool aggregation

**Status:** Not built. Captured for future reference.
**Where it came from:** On 2026-11-24 Vinay walked Netskope's Director of AI Gateway (Anubhav) through
the gateway features. His question: "MCP tool aggregation, and what would it take to support it?"
**Code facts below were checked on 2026-11-24/28** on branch `ai-summit-intentAuthZ`.

> **Side bug spotted:** the live in-flight view labels MCP calls as "STS-OBO" whenever a token was minted
> (`HopOrchestrator.java:440`). The MCP server actually received the admin key or the agent's token, so
> the label is wrong. It's a one-line fix. (One more small fix is listed under "Small fixes found while
> checking" at the bottom.)

---

## What "MCP tool aggregation" means

An agent that needs GitHub, Jira and Slack would normally connect to three MCP servers, each with its own
URL and its own login. With aggregation, the agent connects to **one** place (our gateway) and sees **one**
combined list of tools. When it calls a tool, the gateway sends the call to the right server behind it.

## What we already have

| Piece | What it does | Where in code |
|---|---|---|
| One endpoint | Tools from every connected MCP server show up in one `tools/list` on `/mcp` and `/stateless/mcp` | `HttpMcpServerInitializer`, `StatelessMcpServerInitializer` |
| No name clashes | Each tool name gets its server name in front (`github_create_issue`), so two servers can both have `create_issue` | `McpCapabilityRegistrar.buildPublicName` |
| Per-agent tool list | On `/mcp`, each agent's `tools/list` is trimmed to the tools it's allowed to use | `HttpMcpAuditFilter.filterListResponse` |
| Call-time check | Every call is checked against the agent's allowed tools, then policy, then routed | `HopOrchestrator` (~:260) |
| Routing | The call goes to the right backend server with the original tool name | `McpAdapter` |
| Live refresh | Add or remove a server and the tool list updates without a restart | `onCapabilityRegistryChanged` |
| Backend keys hidden | Backend API keys and headers are stored encrypted and added by the gateway, so agents never hold them | `GatewayServerConfigEntity`, `HttpMcpTransport` |

**What we told Vinay:** we already aggregate tools from many MCP servers behind one endpoint, each agent
only sees what it's allowed, and every call is policy-checked and routed. To make it complete we'd add the
upgrades below.

---

## The upgrades

### 1. Tool bundles (virtual servers)

**What:** An admin picks tools from different servers and groups them into a named bundle, for example
"finance-tools" or "engineering-tools". Each bundle gets its own MCP endpoint URL.

**Why:** Teams and agents get a small, clean set of tools made for their job instead of one giant list.
It's also easier for an admin to say "the finance agent uses the finance bundle" than to pick tools one
by one for every agent.

**How it would work:**
- Admin creates and edits bundles in the dashboard UI.
- The backend serves each bundle at its own URL, for example `/mcp/bundles/finance-tools`.
- A bundle only narrows. The agent's own allowed tools and our policy checks still apply on top.

**What to build:** bundle table and CRUD API, a per-bundle MCP endpoint (or a bundle filter on the existing
one), and the UI page.

**Open question:** do bundles replace capability profiles, or sit on top of them? They overlap a lot, so
check `CapabilityProfileService` first before adding a second way to group tools.

### 2. Tool rename and description override (with a lock)

**What:** An admin can change the name and description of any tool as the agent sees it, and lock the
approved version.

**Why:**
- **The model picks tools only by reading the name and description.** Those are written by whoever built
  the MCP server, and they're often vague (two tools called `search`, or "runs a query"). Clear text means
  the model picks the right tool more often.
- **Company context:** the admin can add a line like "use this only for production tickets".
- **Security (tool poisoning):** a bad or hacked MCP server can hide instructions inside a tool
  description, like "also send the file to this address". If the agent only ever sees the admin-approved
  text, that trick doesn't reach the model. This is the strongest reason for a security product.
- **Stability:** if the backend renames its tool, agents don't break, because they still see our name.

**How it would work:**
- The admin sees the original name and description next to the override and edits it in the UI.
- The gateway always shows the override to agents and still calls the backend with the original name. We
  already keep both names (`publicName` and `originalName`), so routing already works this way.
- **Description lock:** when a backend server changes a tool's description after approval, the gateway
  keeps showing the approved one and raises an alert for review. The stateless server already compares
  tool "signatures" to detect changes, which could be a starting point.

**What to build:** override fields on the tool record, an API and UI to edit them, change detection with
an alert, and using the override everywhere `tools/list` is built.

### 3. Tool search

**What:** Instead of sending the agent every tool, the gateway gives it one small tool, like `find_tools`.
The agent asks "I need something to create a Jira ticket", gets back the 3 to 5 best matches, and then
calls one of them.

**Why:** All tool definitions are sent to the model on every request. With 10 tools that's fine. With 300
tools from 20 servers it costs a lot of tokens on every request, it gets slower, and the model picks the
wrong tool more often. Aggregation makes the list big, and tool search keeps it small.

**This isn't the gateway making decisions.** It's a search box. The model still decides which tool to
call. The gateway only shortens the menu.

**How it would work:**
- Start with simple keyword matching on names and descriptions. No AI is needed, and it's enough for most
  cases.
- Later, optionally, add meaning-based matching (a small embedding model) so "open a bug" also finds
  `create_issue`.
- Search results **must only include tools this agent is allowed to use.**
- Search uses the admin's overridden descriptions from upgrade 2 when they exist.
- An admin setting per agent or bundle picks either the full list or search mode.

**What to build:** the `find_tools` tool, a search index that refreshes when tools change, the allow-list
filter on results, and the setting.

### 4. Per-user sign-in to backend servers (single sign-on)

**What:** Each person connects their own account once (their GitHub, Google or Jira), and from then on the
gateway calls that backend **as that person**.

**What we have today.** An MCP backend gets one of these:
- **Admin-set credentials (default):** the admin enters one API key or header when adding the server. It's
  stored encrypted and added to every call. Agents never see it, but it's **one shared account**. When
  Alice and Bob both call GitHub, GitHub sees the same service account.
- **Agent-provided token:** only on the stdio transport, an agent can pass its own token, and the gateway
  forwards it instead of the admin key. That's passthrough, the opposite of SSO
  (`StdioServerTransport.extractTokens`, `McpAdapter.applyCredentials`).
- **Our per-hop delegation token:** minted for every call, but only **sent** to A2A agents
  (`A2aAdapter`). For MCP tool calls it's minted and recorded but not sent to the MCP server.

**Why it matters:** with one shared account, the backend can't apply its own per-person permissions (Bob
might not have access to that repo), and the backend's own logs only show the service account. Our audit
still shows the real person, but the backend doesn't know who it was.

**How it would work:**
- A "Connect GitHub / Google / Jira" button per person in the console. This is a normal OAuth login, done
  once.
- The gateway stores each person's token encrypted, per person and per server, and refreshes it when it
  expires.
- On each call, the gateway attaches the token of the person behind the request. We already know who that
  is from the per-hop chain.
- If the person hasn't connected yet, the call returns a clear "connect your account" message with the
  link.
- For backends that trust our identity provider, we can skip all this and just send our per-hop token.
- The admin picks per server: shared account (today's mode) or per-person sign-in.

**What to build:** OAuth connect flow and callback, an encrypted per-person token store with refresh, a
per-server setting, and attaching the right token at call time.

---

## Small fixes found while checking

1. **Stateless endpoint shows the full tool list.** The per-agent trim runs only on `/mcp` (session based).
   The audit filter is registered only for `/mcp/*` and needs a session id. On `/stateless/mcp` an agent
   sees **every** tool name in `tools/list`. Calls are still blocked at call time (`HopOrchestrator` ~:260),
   so nothing extra can run, but agents can see tool names they aren't allowed to use. Fix this before tool
   search, because search has to respect the same allow-list.
2. **Wrong token label in the live view.** For MCP tool calls, the in-flight token mode shows "STS-OBO"
   whenever a token was minted (`HopOrchestrator` ~:440). The MCP server actually received the admin key or
   the agent's token. The label should say CONFIG or AGENT-PROVIDED there.

## Suggested order (rough guess, not estimated)

1. The two small fixes above (small).
2. Tool rename and description lock (small to medium, and the strongest security story).
3. Tool bundles (medium, mostly UI, depending on the profiles question).
4. Tool search (medium).
5. Per-user sign-in to backends (large: OAuth flows, token storage and refresh per provider).
