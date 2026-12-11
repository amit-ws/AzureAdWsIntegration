# Generic intent engine: build plan

*Written 2026-12-11. Status: **plan ready, build not started.** It turns intent authZ from a finance-only MVP into one engine that any business can use. The gateway drafts each business's setup (a config pack) from MCP server sync and A2A agent cards, and an admin approves it like a policy. Built in the OG apps only (gateway, its dashboard, the console, the sample agents). Automated jobs (no person typing) are a later track.*

*How this was made: a first design run (2026-12-10, 19 milestones) was checked by a critic, then revised in a second run that grounded every product decision in real enterprise practice and was attacked by two critics: one walked a brand-new business (airport operations) through it, the other checked it against the code and real practice. Their fixes are folded in (ledgers at the end). Raw run results: this session's workflow journals wf_8e8e5d0d-640 and wf_7c62566b-a02.*

*Why: [analysis/real-intent-authz.md](analysis/real-intent-authz.md) (definition, must-haves, the 12-10 code check and enterprise walk, build list §7).*

**Path roots used below:** G = this repo (AzureAdWsIntegration); J = G/src/main/java/com/ws/wsAgenticSecurityGateway; R = G/src/main/resources; CON = ws-agentic-console; AG = a2a-sample-agents; DASH = ws-gateway-dashboard (all sibling folders of G). `M#` = milestone, `RC#` = required change from the first critic.

## 1. In plain words

Yes, intent checks will work like the rest of the gateway. Connect an MCP server or an agent and the gateway reads its tools or card and drafts the setup; an admin approves it in the dashboard, like a policy. Finance and a small support-refunds test use the same path, with no per-business code.

The three files only save and ship that setup: labels (what each tool and input means), the config pack (people's words, request shapes, card wording, limits) and relations (how record numbers link in trusted system data). The live copy is in the gateway's database.

Labelling isn't left to an AI. The gateway first reads what servers declare (names, descriptions, input formats, hints); the local model only fills blanks at setup, never while a request is decided. The stricter answer wins and a person approves; a new or changed tool is blocked or asked about until then.

Every tool call, prompt and resource is checked value by value. When one agent hands work to another, each step it takes through the gateway is checked; if it can also act outside the gateway, you first see the exact message on a card.

Approvals follow how banks and enterprise tools work, so there's nothing to pick: each order or refund gets its own card and sign-in, large ones a second approver, and the gateway runs the approved step once.

Automated jobs come later. Work stays in the gateway, its dashboard, the console and the sample agents; the finance demo and tests stay green throughout.

## 2. What changed from the first design

- Handovers: agents marked as acting only through the gateway aren't held, since every step they cause is checked; others get a card showing the exact message (M4, M8, M15).
- 'Tell the crew' sends (the server picks the audience), a role order and one-clause matching, so two gate moves can't be swapped (M9, M12-M14).
- Every tool change returns to review; until every input has a role, any input change blocks the tool (M4, M5, M14).
- Approved handovers run 120 seconds from approval; Continue becomes 'Finish the answer', served from stored results; second approvers get a console queue that waits hours; money sign-ins are bound to their card, PSD2 as the model only (M10, M15, M16).
- Shared-database tests can't write setup data, the finance order is flagged rather than refused, and admin writes need a signed-in admin (M2, M5, M6).
- Drafting: absent hints are no signal, HIGH needs a signal the server doesn't write, description money words only add a chip, cross-server kind merges, separator-blind record numbers, nightly re-fetch, starter checks (M4, M8, M13).
- Also: upstream pins, structured results, conforming output schemas, resource templates, IME as typed, console skills from the gateway, low risk the only card-free tier (M2-M22).

## 3. Decisions and their real-world basis

Product behaviour is decided by real enterprise practice, so there are no options to pick from.

**Who produces the setup.** The gateway drafts all three from MCP sync and A2A card fetch; an admin approves them like a policy. The live copy is the per-tenant store; files are only export, import (as drafts) and shipping. Finance ships as a tuned reference pack the dev seed approves.

*Basis:* AWS IAM Access Analyzer drafts policies for review; Cloudflare API Shield reviews learned schemas before enforcing.

**How labelling works.** Declared signals first; the local model fills only blanks at sync time; strictest wins; an admin approves once. Absent hints are no signal; HIGH needs a signal the server doesn't write; money, delete and privilege flags come only from names and typed inputs. No AI runs when a request is decided.

*Basis:* MCP 2025-11-25: clients MUST treat annotations as untrusted unless from trusted servers; Purview sensitive-info types pair evidence with confidence.

**New, unapproved or changed tools.** Unknown = change plus send, high risk: denied unless a send was asked, then carded with every value retyped. Every change goes back to review; until every input has a role (M14) a changed tool is unknown, then a change adding only an optional input asks when that input is used. Lists and cards are re-fetched nightly; a new card signature or key sends skills back.

*Basis:* MCP-Scan pins tool definitions against rug pulls; Chrome disables an updated extension that wants new permissions until the user accepts.

**Who may approve setup changes.** A signed-in gateway admin (every admin write from M5). Looser than the draft needs a typed reason; loosening money, send or privilege, or marking an agent as acting only through the gateway, also needs a second admin, so a one-admin tenant keeps the stricter setting. Re-drafts never overwrite approved fields; caps, thresholds and approver groups are typed, never drafted.

*Basis:* SOX IT general controls (attributable approval, segregation of duties); Purview asks a justification to lower a label; GitHub environments can block self-review.

**Agent handovers (the A2A leg).** A skill that passes work to another agent is a handover. If an admin marked that agent as acting only through the gateway, it isn't held: the request travels with it and every step it causes is checked. Otherwise a card shows the exact message, with record numbers, addresses and amounts the request lacks retyped; the called agent's calls skip a second card only if their values equal the card's, once. An agent acting on its own credentials still decides inside itself.

*Basis:* A2A skills declare no input schema, so free text is all a gateway sees; MCP says to show tool inputs to the user before calling.

**Record numbers the person never typed.** Relations come only from pinned output schemas. Every field counts as end-user-written until an admin marks it system-written; such fields (CC lists, free-text emails) never supply a send recipient. Reads the gateway runs itself pass admin policy, the budget and the audit.

*Basis:* MCP: structured results must conform to the outputSchema and clients should validate them.

**A newer message in the same conversation.** Same person, door and conversation: the old request's later steps are refused; finished steps stand; its exact-action cards stay answerable until expiry; open-ended cards close as 'No longer needed'; a newer card for the same action and target replaces the older. Door setting: 'End earlier steps' (default) or 'One request at a time'. Never queued, LangGraph's default: queued steps would run under a request the person replaced.

*Basis:* LangGraph double-texting (reject, enqueue by default, interrupt, rollback); GitHub Actions concurrency cancels the older pending run.

**Sign-in when answering a card.** Labels carry a risk tier: low (a change an admin marked low), medium (other changes), high (money, send, delete, permission or contact changes, unreviewed tools). Money: a sign-in started from that card with its one-time challenge, after the card appeared, at most 5 minutes old, used once; amount and payee retyped. High and medium: a sign-in at most 5 minutes old. Low, reads, Decline, Stop: the session.

*Basis:* Entra 'every time' sign-in (5 minutes of clock skew); RFC 9470 step-up; the OIDC nonce binds a token to one sign-in; modelled on PSD2 RTS Art 5 dynamic linking, not a PSD2 claim.

**Second approver.** Above an amount an admin sets per action, a second person from the action's IdP group approves on their own card-bound sign-in, never the requester. Such cards wait up to an admin-set time (default 8 hours) under 'Waiting for you' in the console's approvals page; the gateway then runs the action itself, so no agent token waits.

*Basis:* Maker-checker in payment operations; dual control (FFIEC); GitHub environments: required reviewers, no self-approval, waits up to 30 days.

**Orders, refunds and skipping cards.** Every money step gets its own card when it runs; only a batch card groups items. Money never runs card-free from chat; a standing mandate in the automated-jobs track is the only card-free money path. Last, exact typed low-risk changes the person confirmed may skip a card, off until an admin enables it per door.

*Basis:* AP2: a present person approves each purchase, open mandates only when absent; Open Banking VRP caps standing payments.

**Who runs an approved action.** The gateway runs the exact sealed action once: a card is approvable only before it expires, then a token with the approved values lives 120 seconds from that moment. Steps an approved handover causes are checked against that run, limited to the card's values once plus reads already in the request. Agents never get a token to run it later; nothing is renewed.

*Basis:* CIBA keeps the wait (expires_in) apart from tokens issued after approval; OAuth Transaction Tokens (IETF draft) are short-lived and keep their context.

**Results and waiting times.** Callers are answered at once (a waiting handle in tool results, an auth-required A2A task the same agent polls on its own workload credential, a ref in prompt and resource errors); no thread waits. The person sees the outcome on the card and in chat via 'Finish the answer', served from stored results. Cards wait 10 minutes, outcomes 2 more.

*Basis:* CIBA poll mode; A2A auth-required with tasks/get; Stripe returns the stored result for a repeated idempotency key.

**Automated jobs.** A later track. Each request keeps a source slot (person now, automated job reserved); runs with no person stay blocked while intent is on.

*Basis:* Entra Agent ID: no OBO when no signed-in user started the work; AP2 covers the absent person with separate open mandates.

## 4. How config packs are drafted

Three parts, live per tenant in the gateway database. labels.json: per tool, skill, prompt and resource template, its effect (read, change, send, handover; money, delete, privilege), risk tier, outside content, each input's role, output fields and the approved pin. pack.json, per front door: kinds people name (shape, words, separators to ignore), actions with cue words, audience words, request forms (target is, amount at most, quantity exactly, new value for its target, recipient as typed, notify an audience about a target), wording, lower limits and admin-typed settings (caps, second-approver amounts, groups, waits). relations.json: which tool returns which kind in which output field, who writes it, name-to-id resolvers, ownership links. Drafting runs on MCP connect and list changes, A2A card fetch, 'check again' and nightly, for what changed: labels (M4-M5), then kinds from every value role with cross-server 'same kind?' proposals, actions, forms and wording (M13), then relations (M17). Approving a pack generates starter capture checks and shows their pass rate. Nothing applies until an admin approves it.

## 5. How labelling works

1) Keep what was declared (title, description, schemas, MCP hints, skill tags and examples); pin the upstream definition. 2) Deterministic signals: verbs from names and descriptions (get, list, search = read; create, update, set, assign, move, cancel = change; send, email, notify, post, reply, share = send); delete, money and privilege flags (delete, purge; refund, charge, payment; grant, role, password) only from tool and input names and typed amount or currency inputs; in a description those words add an evidence chip. Absent hints are no signal; present hints only tighten. Input roles from names, formats, enums and examples. 3) The local model fills only blanks at sync time, quoting the tool's text (checked in code). 4) Strictest wins; input roles rank recipient or destination, amount, new value, target, scope, query, payload; disagreeing signals go to 'needs your answer'. HIGH = agreeing signals including one the server doesn't write (exact reference pin, trusted-server mark); MEDIUM = server-written signals agree; LOW = one signal or model only. 5) Skills: read, change, send or handover; every label gets a risk tier any admin may raise. 6) An admin approves once; unapproved or changed means change plus send.

## 6. How approvals work

1) Hold: the exact call, card class, second-approver amount and group are sealed; the caller is answered at once. 2) Card: the action, the values that matter, which assistant asked and from which message, and the expiry (10 minutes, or the admin's wait for second approvers); a held skill shows the exact message with values outside the request flagged. 3) Answer by tier: money needs a sign-in started from that card (one-time challenge, after the card appeared, at most 5 minutes old, used once) with amount and payee retyped, plus a second approver from the group above the admin's amount, never the requester; high and medium need a sign-in at most 5 minutes old; low, reads, Decline and Stop the session. 4) Run: the gateway claims the hold before expiry, re-checks, mints a 120-second token with the approved values and runs the call once; a replayed handover's steps are checked against that run; an approved prompt or resource read joins the request. 5) Result: on the card and in chat via 'Finish the answer'; the asking agent may collect it once with its own credential. 6) A newer message stops the old request's later steps; its exact cards stay answerable.

## 7. Milestones

Every milestone ends with the finance demo and `mvn test` (including test-compile) green, a plain per-piece summary, and the features doc updated. The user reviews and commits.

| # | Milestone | Effort | Done when |
|---|---|---|---|
| M0 | Safety net | M | Every milestone ends with the finance demo and mvn test (with test-compile) green; the user commits. |
| M1 | Close the cheap leaks | M | Finance demo unchanged; coverage report empty for demo profiles. |
| M2 | Keep what servers and agents declare; pin every capability | M | All 137 tools (133 Alpha Vantage, 4 broker) and 4 skills pinned, stable across restarts; Alpha Vantage results checked against their schemas. |
| M3 | Approved label store; finance reference labels | M | Finance demo identical with labels from the store. |
| M4 | Label drafter, handovers and review API | L | All 133 Alpha Vantage tools drafted; nothing applies before approval; finance demo identical. |
| M5 | Admin sign-in, Intent setup page, drift enforced | L | A changed finance tool is blocked or asks until re-approved; staging and the demo run with signed-in admin calls. |
| M6 | Packs and doors in the same store; finance pack 1 | M | The pdp package no longer imports intent. |
| M7 | Reason codes, pack wording, screens show server text | L | Same words on every screen (the user checks by eye); ratchet down. |
| M8 | Kinds, budgets and lifetimes from the pack | M | Golden net identical; no finance shape or limit left in engine Java. |
| M9 | Request v2 and seal v2 | L | Finance demo runs on v2. |
| M10 | Add cards, grants and 'Finish the answer' | L | 'Apple vs peers' gives one grouped Add card, and 'Finish the answer' completes it. |
| M11 | The person's turn: conversation, pasted text, newer message | L | Paste attack held or denied; typed requests and chips behave as before (the user checks the composer). |
| M12 | Generated capture form and rules v2 | L | Finance demo green on the generated form; Java ratchet at zero. |
| M13 | Pack drafter: kinds, actions, audiences, forms, starter checks | L | The finance capture gate still passes on the re-exported pack. |
| M14 | Labels v2: closed world for every step type | L | Approved Alpha Vantage tools need no unreviewed-tool cards. |
| M15 | Hold any step; approve once at the gateway; hand the outcome back | L | An agent-to-agent refund waits for the person, runs once after approval, and the person sees the result. |
| M16 | Approvals that match the risk; second approvers | L | The finance order card needs its own sign-in; the demo is otherwise unchanged. |
| M17 | Binding and relations | L | The synthetic relation binds end to end; finance unchanged. |
| M18 | Durable totals and ceilings | M | Totals survive a restart. |
| M19 | Support refunds, the real way | L | Support runs end to end with zero engine change; finance still green on the same gateway. |
| M20 | Proof harness and numbers | M | 100% of pairs flip; 0 silent wrong actions; under 5% honest steps blocked; at most 1 card per consequential request; 1.0 model calls per message; added p95 under 50 ms per hop; zero under-labels. |
| M21 | Asks that fit real work | M | At most 1 card per consequential request on the benign set. |
| M22 | Fewer cards for exact low-risk steps (last) | M | Proof still at 0 silent wrong actions. |

### M0. Safety net

**Scope.** Test builders for the positional task records (TaskSpec, TaskEnvelope, TaskSlot, TaskTarget). A finance golden net (decision, rule, reason text, card and hold per current scenario) in plain JUnit with in-memory stores like GovernedFlowCharacterizationTest; no test boots intent on the shared dev database (the pom has no H2 or Testcontainers). A versioned contract over every fact name (IntentFacts.java:18-76). A token-aware neutrality ratchet whose baseline only falls. TaskSummary and TaskViewService tests. Doc fixes (validator version; the A2A claim in the analysis).

**Files.** Roots: G=/Users/amitprakash/Projects/WS Apps/AzureAdWsIntegration, J=G/src/main/java/com/ws/wsAgenticSecurityGateway, R=G/src/main/resources, T=G/src/test/java/com/ws/wsAgenticSecurityGateway, TR=G/src/test/resources, DOC=G/docs/features/intent-authz; CON, DASH, AG = G's sibling folders ws-agentic-console, ws-gateway-dashboard, a2a-sample-agents; T/intent/{support/TaskFixtures, golden/FinanceGoldenNetTest, guard/NeutralityRatchetTest, contract/IntentFactContractTest, service/TaskSummaryTest, service/TaskViewServiceTest}.java (new); DOC/{intent-authz-mvp-poc, analysis/real-intent-authz, intent-authz-mvp-features}.md

**Tests.**
- Golden net byte-stable across runs; the ratchet fails when a count rises; the contract fails on an unversioned rename

**Done when.** Every milestone ends with the finance demo and mvn test (with test-compile) green; the user commits.

**What people see.** Nothing.

*Folds in: RC12, RC13, RC21, old feas. 10, 11, FE-S11. Effort: M.*

### M1. Close the cheap leaks

**Scope.** 1) An unlabelled or broken tool or skill is unknown = change plus send: denied unless a send was asked; then it asks, but an address-like (email, phone, URL, IBAN) or amount-like value is denied until cards retype values (M15). Today it only trips the rule-40 ask (IntentFactsService.java:330-331, IntentRules.java:99); phone, URL and amount recognizers join email and IBAN (BuiltInRecognizers.java:26, :30). 2) Capture failure never widens: the fallback-write skip goes (IntentFactsService.java:447-448); fallback reads get one target's allowance, at most 3 open values. 3) Change and send skills are refused until M15. 4) List inputs compared element-wise. 5) A failed outside-content result still taints. 6) A startup report of granted tools and skills without a label (none today: 12 tools, 4 skills). 7) A policy naming an unknown intent attribute is refused at save.

**Files.** J/intent/service/{IntentFactsService, ToolLabelCatalog}.java, J/postprocessor/classifier/BuiltInRecognizers.java, J/pdp/{service/PolicyService, controller/PolicyController}.java

**Tests.**
- A planted 'forward' through an unlabelled tool is denied, also with a send asked and an email value; a fallback write on an unnamed target is off-task; a misspelt intent attribute is refused

**Done when.** Finance demo unchanged; coverage report empty for demo profiles.

**What people see.** Unreviewed tools are blocked with a plain reason; a startup warning lists unlabelled granted tools.

*Folds in: RC9, RC10, RC11, RC21, constraints 5, 6, 9, ordering 1, 2, nice 11, FE-S11. Effort: M.*

### M2. Keep what servers and agents declare; pin every capability

**Scope.** The MCP registrar keeps each tool's title, annotations, outputSchema and description (today name, description, inputSchema: McpCapabilityRegistrar.java:181-188), prompt and resource titles, and resource templates (not listed today, McpSessionManager.java:282-317), with prompt and resource change consumers (:102-105). The A2A registrar keeps skill tags, examples and modes and the card's signature and key id (A2aCapabilityRegistrar.java:36-48). Table intent_capability_snapshot (pin, declared metadata, published name, first/last seen, ACTIVE or GONE), kept by pin comparison as every sync re-inserts rows (McpCapabilityRegistrar.java:157-162); GONE only after a completed sync. Pin = SHA-256 of the canonical upstream definition. ws.gateway.intent.setup.enabled gates every setup writer; SharedDevDatabaseTest turns it off. structuredContent and isError reach agents (McpAdapter.java:78-83 keeps content only) and egress checks read structuredContent.

**Files.** J/protocol/mcp/{capability/service/McpCapabilityRegistrar, outbound/config/McpSessionManager}.java, J/protocol/a2a/capability/{A2aCapabilityRegistrar, A2aAgentIngestionService}.java; J/intent/setup/{CapabilityPinner, IntentCapabilitySnapshotEntity, SetupProperties}.java (new), G/src/test/java/com/ws/SharedDevDatabaseTest.java, J/orchestration/{adapter/McpAdapter, model/CapabilityResult}.java

**Tests.**
- Identical re-syncs keep pin and first-seen; a description edit changes the pin, a server rename doesn't; a dropped connection never marks GONE; a shared-database boot writes no setup rows
- A value only in structuredContent reaches the agent and the egress check; a tool declaring outputSchema but returning text still works

**Done when.** All 137 tools (133 Alpha Vantage, 4 broker) and 4 skills pinned, stable across restarts; Alpha Vantage results checked against their schemas.

**What people see.** Nothing (agents get structured results and true error flags).

*Folds in: old feas. 19, nice 3, FE-M4, FE-S2, FE-S4, FE-S6, PP-S7. Effort: M.*

### M3. Approved label store; finance reference labels

**Scope.** Tables intent_label (tenant, registration key, type, pin, role label, risk tier, version, status APPROVED, STALE or RETIRED, source, approver, reason) and append-only intent_review_event. tool-labels.json becomes the finance reference pack with pins; exact-pin matches install as drafts the dev seed approves. ToolLabelCatalog.find (global, file-loaded, ToolLabelCatalog.java:95-100) and its callers (IntentFactsService.java:328, HoldService.java:462) read the tenant's approved labels by registration key via a cache cleared on approval. Renamed servers pre-fill from same-pin labels. Pin mismatches are only flagged here. Holds seal label id and version. Old-path users move (test_ctl_modes.py:31, ToolLabelCatalogTest, application.yml:149, the MVP doc). Drop/recreate.

**Files.** J/intent/setup/{LabelStore, IntentLabelEntity, IntentReviewEventEntity, DevSeed}.java (new), J/intent/service/{ToolLabelCatalog, IntentFactsService, HoldService}.java, J/intent/model/HoldEnvelope.java; R/intent/packs/finance/labels.json (from R/intent/tool-labels.json), R/application.yml, AG/demo_tools/test_ctl_modes.py

**Tests.**
- Golden net identical; tenant A's label never applies to tenant B; a pin mismatch is never auto-approved; a label approved mid-request doesn't end it

**Done when.** Finance demo identical with labels from the store.

**What people see.** Nothing.

*Folds in: RC10, RC22, RC23, RC24, unhomed 4, old feas. 17, nice 2, FE-S8. Effort: M.*

### M4. Label drafter, handovers and review API

**Scope.** A setup listener (async, one queue) on registry events, plus a nightly check and 'check again' that re-fetch every MCP list and A2A card (today cards are read only at startup or ingest, A2aAgentIngestionService.java:124-137), drafts only new or changed capabilities, intent on or off: labelling steps 1-5, reusing BuiltInRecognizers and ContextScorer. Skills of agents with a gateway profile draft as handovers. Agent setting 'acts only through the gateway' (default off; setting it counts as loosening a send): handovers to such agents aren't held or send-checked, as every step they cause is checked; others are refused until M15. Drift: every change returns to review; until M14 any input change makes the tool unknown. API /api/admin/intent/setup (queues, evidence, approve or edit, bulk approve for HIGH reads, trusted-server mark, export, import as drafts). Looser than the draft needs a typed reason; money, send or privilege a second admin. Finance's four skills become handovers; the dev seed marks their agents.

**Files.** J/intent/setup/{IntentSetupListener, LabelDrafter, DriftGrader, SetupService, SetupController}.java, R/intent/engine/lexicon-en.json (new); J/intent/model/ToolEffect.java (HANDOVER), J/agentRegistry/entity/GatewayAgentEntity.java, J/intent/service/IntentFactsService.java

**Tests.**
- Re-drafting finance: zero under-labels; a false readOnlyHint never loosens; a hint-less get_ tool drafts as a read; 'in order of availability' stays a plain read; a write claiming read everywhere isn't HIGH
- A marked front agent's send-sounding skill reaches its first tool call with no card; a changed card returns to review; a new optional input blocks an approved write; one admin can't loosen money or mark an agent

**Done when.** All 133 Alpha Vantage tools drafted; nothing applies before approval; finance demo identical.

**What people see.** Admins can list and approve what the gateway proposes (API).

*Folds in: user corrections 1, 2, RC28, PP-M1, PP-M2, PP-M5, PP-S2, PP-S3, PP-S6, FE-S1. Effort: L.*

### M5. Admin sign-in, Intent setup page, drift enforced

**Scope.** Dashboard page 'Intent setup' beside Policies, behind an admin sign-in (OIDC code flow with PKCE; today a fixed tenant header and no token, js/api.js:8-16). Every /api/admin/** write now needs a signed-in gateway admin via the central fetch (the catch-all permits all, GatewaySecurityConfig.java:75-81; the auth-config PUT is open, AuthConfigController.java:49); CORS limited to the dashboard and console (today '*', CorsConfig.java:20-24); staging.py and ctl.py get a client-credentials admin client. The page: queues per server or agent, evidence chips, server text marked 'not verified', role picker, diffs, 'what users get now', bulk approve, reasons. The local model fills only blanks at sync time: fixed prompt and schema, own budget, a low-priority queue that yields to capture, claims must quote the tool's text, loosening answers ignored. Title, and outputSchema for approved pins whose server returned conforming results, reach agents. Enforced: a pin differing from the approved one is unknown. Finance is re-drafted, tuned and exported.

**Files.** DASH/js/{intentSetup, oidc}.js (new), DASH/index.html, DASH/js/{api, app}.js; J/security/{GatewaySecurityConfig, CorsConfig}.java, J/authConfig/controller/AuthConfigController.java, AG/demo_tools/{staging, ctl}.py; J/intent/setup/ModelGapFiller.java, R/intent/engine/draft-prompt-v1.txt (new), J/protocol/mcp/inbound/StatelessMcpServerInitializer.java

**Tests.**
- An unsigned auth-config PUT is refused, signed-in saves work; planted instructions never loosen; a tool declaring outputSchema but returning text isn't published with it
- A new optional input on an approved write is held or denied when used (kept in every later milestone); node --check; the user checks the page by eye

**Done when.** A changed finance tool is blocked or asks until re-approved; staging and the demo run with signed-in admin calls.

**What people see.** Admins sign in to the dashboard and approve the gateway's drafts; changed tools come back for review.

*Folds in: RC23, ordering 10, user corrections 1, 2, FE-M6, FE-S2, PP-M5. Effort: L.*

### M6. Packs and doors in the same store; finance pack 1

**Scope.** Pack items per door in intent_pack_item (kind, action, template, wording, limit, approval, relation or resolver, each with the label pins it depends on). The finance reference pack.json carries today's capture form as kinds, actions, request forms and cues. Doors per tenant (verified client id, display name, approvals channel, settings); the front-door azp seeds the default door (IntentProperties.java:40, FrontDoorTaskBinder.java:301, ApprovalGuard.java:176-179, TaskViewService.java:60). PackValidator at approval: closed catalogues, short anchored patterns, overlapping kind shapes refused unless cues separate them, fallback never reaches consequential actions, a money action without an amount role or relation recorded as 'no amount: always ask', values under config ceilings; an allow-listed no-literal-dispatch ratchet. Items on a STALE label are suspended. SystemRulePredicate replaces the PDP's intent imports (CedarPolicyEngine.java:3, :352; PolicyService.java:5; M1's lint in PolicyController). A synthetic pack runs in plain JUnit.

**Files.** J/intent/pack/{PackStore, PackValidator}.java, J/intent/door/DoorRegistry.java (new), J/pdp/{service/SystemRulePredicate (new), service/CedarPolicyEngine, service/PolicyService, controller/PolicyController}.java; J/intent/service/{FrontDoorTaskBinder, ApprovalGuard, TaskViewService}.java, R/intent/packs/finance/pack.json, TR/intent/packs/{testpack, broken-*}/ (new)

**Tests.**
- Golden net byte-identical; each broken pack refused with its own message; the no-literal-dispatch ratchet passes on its allow-list
- The finance pack approves with the order flagged and still carded; the default door accepts today's console sign-in; the policy lint still works; the synthetic pack runs a full hop

**Done when.** The pdp package no longer imports intent.

**What people see.** Nothing.

*Folds in: RC12, RC18, RC25, RC27, old feas. 12, 13, 15, ordering 9, FE-M5, FE-S8, FE-S10. Effort: M.*

### M7. Reason codes, pack wording, screens show server text

**Scope.** A ReasonCode enum and intentReasonCode fact; WordingRenderer and WordingLint. Every person-facing text (facts, StepWords, holds, card titles, 'lookups', the budget question) renders from pack wording; rule descriptions turn neutral. The door's display name replaces the hard-coded 'console' (StepWords.java:26); the approvals channel comes from the door (ApprovalService.java:867); the machine-account marker (ApprovalGuard.java:233) moves to IdP config. Task, step, card, trail and audit APIs return rendered text and a rule kind; PersonTrailService keeps aliases for old rule ids. The console phrase map (journeyClient.js:68), app.js, approvals.js and the dashboard's audit.js show server text, with a fallback for old records.

**Files.** J/intent/wording/{ReasonCode, WordingRenderer, WordingLint}.java (new), J/intent/service/{StepWords, ApprovalService, PersonTrailService}.java; CON/src/journeyClient.js, CON/public/{app, approvals}.js, DASH/js/audit.js

**Tests.**
- Golden net: identical rendered strings; WordingLint over all packs finds no ids, rule names or file paths; node --check

**Done when.** Same words on every screen (the user checks by eye); ratchet down.

**What people see.** No visible change.

*Folds in: RC26, unhomed 1, 5, 6, ordering 4. Effort: L.*

### M8. Kinds, budgets and lifetimes from the pack

**Scope.** Kind normalizers (IDENT with optional ignored separators and zero-padding, DECIMAL, INTEGER, MONEY with ISO-4217 exponents, EMAIL, ENUM), each strong (digits, a prefix or a fixed pattern) or weak, so 'AI 202' and 'AI-202' compare equal (today trim plus upper-case, IntentFactsService.java:647-656). The ticker shape and upper-casing move from engine code (IntentCaptureDefaults.java:30, CaptureValidator, IntentFactsService) into finance kinds. A MessageScanner finds strong-kind values, addresses and amounts in agent-written text for held-skill cards (M15). Budgets, open limit and lifetimes come from the request form under config ceilings (IntentProperties.java:28-55). One token-lifetime constant replaces three 120 s copies (HopTokenMinter.java:37, StsService.java:39, TaskStateRegistry.java:24). A contract suite runs the same engine cases over both packs, with seeded property tests: intent never allows more than intent off; fuzzed model output never widens.

**Files.** J/intent/kind/*.java incl. MessageScanner (new), J/intent/capture/{CaptureValidator, IntentCaptureDefaults}.java, J/intent/IntentProperties.java, J/sts/service/{HopTokenMinter, StsService}.java

**Tests.**
- Contract and seeded property tests on both packs; flight numbers match with or without separators; weak shapes never scan free text

**Done when.** Golden net identical; no finance shape or limit left in engine Java.

**What people see.** Nothing.

*Folds in: unhomed 8, PP-S5, PP-M1. Effort: M.*

### M9. Request v2 and seal v2

**Scope.** TaskSpec v2: clauses (action, effect, polarity, mood, targets, amount, quantity, new values paired with their target, recipients, audience, scope), excluded values and ceilings; money in minor units with currency and op (eq, le, full). Sealed with it: source (PERSON now; AUTOMATED_JOB reserved; runs with no person stay blocked by the no-valid-task gate), door id, conversation id (filled from M11) and the capture-form digest. FORMAT_VERSION 2 (TaskStore.java:55). A temporary LegacyFormMapper maps today's capture output to v2; v1 'open' or 'unnamed' only becomes an 'offer allowed' signal. Drop/recreate with a startup constraint check.

**Files.** J/intent/model/{TaskSpec, TaskEnvelope, Clause (new)}.java, J/intent/service/TaskStore.java, J/intent/capture/LegacyFormMapper.java (new), J/intent/entity/IntentTaskEntity.java

**Tests.**
- Seal round-trip; a no-person source is denied; golden net through the mapper

**Done when.** Finance demo runs on v2.

**What people see.** Nothing.

*Folds in: user correction 5, RC22, RC24, ordering 5, PP-M3, PP-M4. Effort: L.*

### M10. Add cards, grants and 'Finish the answer'

**Scope.** An off-task read of a grantable kind asks 'Add Microsoft?' (rule 46) instead of a silent pool or a block; comparison words, model flags and fallback only enable this offer. Hold kind ADD: one sealed row per value, grouped per request (HoldStore's unique-key check, HoldStore.java:92-99, changes); ADD rows carry no call identity for priorHold (HoldService.java:208-210) and never say 'do not retry'. Approval appends a grant to an HMAC chain and the gateway runs the waiting read once with its own token; the result shows on the card and in chat. Decline is remembered. 'Finish the answer' (the budget card keeps 'Continue') is a new turn on the same request under a fresh delegation: the console keeps turn id and words; the gateway skips capture, counts loops per run, keeps the request usable until the card's result window ends (expiry + 2 min; today it ends at its own expiry, TaskStore.java:251) and serves steps already run from stored results; new consequential steps still get cards. Drop/recreate.

**Files.** J/intent/grant/GrantStore.java, J/intent/result/RequestResultStore.java (new), J/intent/model/{HoldKind, HoldEnvelope}.java, J/intent/service/{HoldStore, HoldService, TaskStore}.java, J/intent/entity/IntentHoldEntity.java; CON/src/{turnContext, server}.js, CON/public/{app, approvals}.js

**Tests.**
- A capture failure never opens reads; Add runs the read once; a declined value is denied without a new card; chain tampering is caught
- An order approved at minute 7 of a 5-minute request: 'Finish the answer' completes with no second card, no second upstream call and no loop trip

**Done when.** 'Apple vs peers' gives one grouped Add card, and 'Finish the answer' completes it.

**What people see.** One 'Add these companies?' card instead of silent extra reads; 'Finish the answer' after approval.

*Folds in: RC1, RC2, RC3, RC4, RC24, old feas. 5, 6, 7, ordering 6, nice 8, FE-M2, FE-S9. Effort: L.*

### M11. The person's turn: conversation, pasted text, newer message

**Scope.** Console: a conversation id per chat thread. The composer marks input per span: trusted keyboard input, IME composition and dictation are typed; paste, drop, yank, autofill and scripted or edited-and-resent text are pasted; segment marks are capped in count and size within the 16 KB header limit (application.yml:92). Chips come from the door's pack; an exact gateway-verified chip counts as typed. Gateway: pasted spans masked before capture; values only in pastes are retyped on the card; send words count only when typed. Newer message: TaskCheck gains SUPERSEDED, accepted by check() and claim() only for an approved exact-action run, never via stop() (TaskStore.java:247-251, HoldService.java:574), filed in the step list (IntentFactsService.java:241). Same person, door and conversation: the old request's later steps are refused; its exact-action cards stay answerable; open-ended cards close 'No longer needed'. Door setting 'End earlier steps' (default) or 'One request at a time' (today's lock, app.js:1093-1094). Drop/recreate.

**Files.** CON/src/{turnContext, server}.js, CON/public/app.js, CON/test/turnContext.test.mjs (new); J/intent/capture/SegmentMarks.java (new), J/intent/model/TaskCheck.java, J/intent/service/{TaskStore, HoldService, IntentFactsService}.java

**Tests.**
- node --test: paste, drop, IME composition, conversation ids, segment marks capped under the header limit; a pasted 'send to x@y' pins nothing
- After a newer message the old step is refused and listed, while its waiting order card still runs once; two conversations never interact

**Done when.** Paste attack held or denied; typed requests and chips behave as before (the user checks the composer).

**What people see.** Pasted text informs the agent but never decides; a new message ends the old request's leftover steps.

*Folds in: RC4, RC7, RC20, old feas. 8, 16, ordering 3, 7, constraint 8, unhomed 7, nice 6, 7, FE-S7, FE-S8, FE-S10. Effort: L.*

### M12. Generated capture form and rules v2

**Scope.** CaptureFormGenerator builds each door's capture schema and prompt from its approved pack items, cached by form digest and sealed in the request. CaptureValidator v3 (today v2, CaptureValidator.java:44) with a ClauseScanner: clauses, negation, question and conditional moods, new values paired with their target, audience words; every value quotes a typed span. Code picks the request form from typed cues; a value fitting two kinds needs an adjacent kind noun or pins nothing; model-mapped values only for non-sensitive kinds or approved aliases. Per-form budgets (today 4 s and 256 tokens, IntentProperties.java:83, :98) and a startup grammar-subset check. Rule 47: questions and conditions never act without a card; rule metadata replaces DENY_FACT, asks() and approvedRunBlock (HoldService.java:258, :436, :599). 'What I understood' on the first consequential card. Live gate: the generated finance form reaches 90% exact match against today's, then the legacy prompt, schema and mapper go. Drop/recreate.

**Files.** J/intent/capture/{CaptureFormGenerator, ClauseScanner}.java (new), J/intent/capture/CaptureValidator.java, J/intent/model/IntentRules.java, J/intent/service/HoldService.java; R/intent/capture-{prompt-v1.txt, schema-v1.json} (removed after the gate), TR/intent/capture/finance-labelled.jsonl (new)

**Tests.**
- Validator cases per clause feature on both packs; the live gate on the local model; old and new fact names coexist during the move

**Done when.** Finance demo green on the generated form; Java ratchet at zero.

**What people see.** 'Did we buy...?' never places an order; 'don't sell yet' is respected; conditional orders always ask.

*Folds in: RC14, RC18, RC19, RC21, RC24, old feas. 14, 15, ordering 8, constraint 1, PP-M3. Effort: L.*

### M13. Pack drafter: kinds, actions, audiences, forms, starter checks

**Scope.** The drafter extends to each door's pack, following handovers into called agents' profiles; skill examples feed kinds and cues for agents that act on their own. Kinds come from every approved value role (target, new value, recipient, destination, scope), clustered by stem per server or agent; across servers it proposes 'same kind?' merges an admin confirms in one click. Shapes: schema format, pattern or enum, then examples generalised by character class (separators included), then masked observed values, else 'only the exact typed value'. Actions from change and send verbs, nouns and action enums; audience words from sends whose audience the server picks; cue words are inflections plus model synonyms approved one by one; grammar cues (not, unless, each, up to) ship as engine files. One request form per reachable action; wording rendered and linted. Approving a pack generates starter capture checks (typed, negated, question, conditional, off-target), runs them on the live capture and shows the pass rate.

**Files.** J/intent/setup/{PackDrafter, KindClusterer, ShapeInference, StarterChecks}.java, R/intent/engine/grammar-en.json (new), DASH/js/intentSetup.js

**Tests.**
- Re-drafting finance reproduces the reference pack, merging company across alphavantage and broker; overlapping shapes without cues are refused; starter checks report a pass rate

**Done when.** The finance capture gate still passes on the re-exported pack.

**What people see.** Admins approve the business words too and see how well requests are understood.

*Folds in: user correction 1, PP-M3, PP-M4, PP-S4, PP-S5, PP-S9. Effort: L.*

### M14. Labels v2: closed world for every step type

**Scope.** Every input of the pinned schema needs a role; an uncovered input asks when present (rule 45); from here a change adding only an optional input keeps working for calls that don't use it and asks when used. Roles: target, action, amount with unit, quantity, new value of a target, recipient, audience (server-set for a target input), destination, scope, query, payload, pinned, forbidden, ignorable, page size. Changes and sends match one clause (a new value only with its own target); reads match any named target; scope passes on an exact typed value or an admin-approved set; an audience send passes when action, target and typed audience word match (unlabellable today, ToolLabelCatalog.java:250-253). Prompts and resource templates get labels: arguments and URI variables reach the PDP (null today, PolicyContextBuilder.java:86, :98); upstream templates are published and a concrete URI routed to its template. Call identity and loop keys use roles. Drop/recreate.

**Files.** J/intent/service/{ToolLabelCatalog, IntentFactsService}.java, J/intent/model/ToolLabel.java, J/pdp/service/PolicyContextBuilder.java, J/orchestration/HopOrchestrator.java, AG/demo_tools/server.py

**Tests.**
- An uncovered input asks; a new optional input asks only when used; 'AI-202 to B12 and AI-303 to C4' can't be swapped; 'tell the crew of AI-202' passes, AI-305 doesn't; prompt arguments and template variables are checked

**Done when.** Approved Alpha Vantage tools need no unreviewed-tool cards.

**What people see.** Every input of every tool is understood or asked about.

*Folds in: RC24, unhomed 3, constraint 10, PP-M3, PP-M4, PP-M5, PP-S7. Effort: L.*

### M15. Hold any step; approve once at the gateway; hand the outcome back

**Scope.** NOT_HOLDABLE goes (HoldService.java:97, :304): asks on skills, prompts and resources become holds; a held skill (a handover to an unmarked agent, or a change or send skill) shows the exact message, and strong-kind values, addresses and amounts the request lacks must be retyped. HoldEnvelope v2 seals the exact call, chain, actor workload id, person, request, conversation, card class, second-approver amount and group, and expiry. Callers are answered at once: tool results are isError with a waiting handle in _meta; prompt and resource errors carry the ref; A2A gets an auth-required task the same agent reads by tasks/get on its own workload assertion. Approval: claim before the card expires, re-check, mint a token with the approved values living 120 s from the claim, run once. Steps a replayed handover causes are checked against that run's window, not the request's (TaskStore.java:251), limited to the card's values once plus reads already in the request. Prior-hold checks (tools only today, HoldService.java:208-210) cover every step type, so a re-sent step gets its stored outcome. Drop/recreate.

**Files.** J/intent/hold/{ReplayAdapter, CardBuilder}.java, J/intent/controller/HoldOutcomeController.java (new), J/intent/service/{HoldService, HoldStore, TaskStore}.java, J/intent/model/HoldEnvelope.java; J/orchestration/{HopOrchestrator, adapter/A2aAdapter}.java, J/protocol/a2a/{A2aTransportConfig, inbound/A2aInboundController}.java, J/security/AgentAssertionVerifier.java, AG/agent_brain.py

**Tests.**
- Skill, prompt and resource asks become holds; a held-skill card flags an off-request flight number
- Approved at minute 9 of a write request, the replayed handover's read and refund run and a later call is refused; a re-sent money skill gets the stored outcome; tasks/get works after the OBO expired and refuses another agent

**Done when.** An agent-to-agent refund waits for the person, runs once after approval, and the person sees the result.

**What people see.** You see exactly what one assistant asks another and approve it; results come back to you.

*Folds in: RC3, RC5, RC6, RC8, RC9, RC24, RC29, old feas. 1-4, nice 9, PP-M1, FE-M1, FE-M2, FE-M3, FE-S2, FE-S3. Effort: L.*

### M16. Approvals that match the risk; second approvers

**Scope.** Card classes come from labels and risk tiers. Money: the console fetches the card's one-time challenge and starts a forced sign-in with it as the nonce (random today, server.js:255); the approval token must carry it (Keycloak's nonce mapper on the console client), come from a sign-in after the card appeared, be at most 5 minutes old and unused (sub, auth_time and nonce stored); amount and payee retyped. High and medium: a sign-in at most 5 minutes old. Low, reads, lookups, the budget answer, Decline and Stop: the session (today every answer needs a fresh sign-in, ApprovalController.java:82-125). Above the amount an admin sets per action, the hold moves to AWAITING_SECOND with the first approver's sub and sign-in time; members of the action's IdP group, never the requester, see it under 'Waiting for you' in the console's approvals page (today cards list only to their owner, ApprovalService.java:136) for up to the admin's wait (default 8 hours); the gateway runs it after the second approval. Drop/recreate.

**Files.** J/intent/service/{ApprovalGuard, ApprovalService, HoldService, HoldStore}.java, J/intent/model/{HoldStatus, HoldEnvelope}.java, J/intent/entity/{IntentHoldEntity, IntentSignInUseEntity (new)}.java, J/intent/repository/IntentHoldRepository.java; CON/src/{server, oidc, approvalsClient}.js, CON/public/approvals.js

**Tests.**
- One sign-in can't approve two money cards; one started for card A can't approve card B; a sign-in older than the card is refused; Decline works with an old sign-in
- The requester can't be the second approver; a group member approves hours later and it runs once

**Done when.** The finance order card needs its own sign-in; the demo is otherwise unchanged.

**What people see.** Each order or refund needs a sign-in for that card; large ones a second approver; saying no is one click.

*Folds in: user correction 3, FE-M3, FE-S5, FE-S8, FE-S9, PP-S1. Effort: L.*

### M17. Binding and relations

**Scope.** Structured results checked against pinned output schemas with the MCP SDK's JSON Schema validator (keyword allow-list). Relations drafted only from pinned output schemas or an admin-pinned result shape; every field is user-written until an admin marks it system-written; user-writable fields (CC lists, free-text emails) never back a send recipient. Observed binding only when the source call's other inputs and page size are fixed; otherwise only gateway-run reads, through the admin PDP, budget and counters, with their own audit row and rate limit. Resolvers from read tools that take a name and return a kind. An intent_task_binding HMAC chain; ownership joins; results whose target came from outside content are withheld (errors carrying the ref) until ownership matches; check primitives (duplicates, amount, currency, owner). A relations tab. Drop/recreate.

**Files.** J/intent/binding/*.java, J/intent/setup/RelationDrafter.java (new), J/orchestration/adapter/McpAdapter.java, DASH/js/intentSetup.js

**Tests.**
- A user-written field never binds; an owner mismatch denies; a withheld result is released on approval; a tampered chain is detected; an admin forbid stops a gateway-run read

**Done when.** The synthetic relation binds end to end; finance unchanged.

**What people see.** Agents can act on record numbers you never typed, only when traced to your request through trusted system data.

*Folds in: RC15, RC16, RC17, RC24, constraint 2, 3, 4, nice 1, FE-S2. Effort: L.*

### M18. Durable totals and ceilings

**Scope.** intent_task_counter with reserve, commit and release (a timeout counts as spent). Per-request and per-person-per-day caps are tenant settings the admin types, never drafted. Rule 25 over-limit. Held money calls keep their reservation while waiting, including for a second approver, and re-check at claim. A rebuilt request counts as tainted. Request lifetime comes from the riskiest action. Money actions with no amount role or amount relation count the full ceiling and always ask. Drop/recreate.

**Files.** J/intent/counter/*.java (new), J/intent/service/{IntentFactsService, HoldService}.java

**Tests.**
- A second refund past 'up to $100' is denied, also after a restart; concurrent reservations; a reservation holds through a second approver's wait

**Done when.** Totals survive a restart.

**What people see.** 'Up to $100' holds across steps and restarts.

*Folds in: RC24, RC27, constraint 11, ordering 11, nice 4, FE-M5. Effort: M.*

### M19. Support refunds, the real way

**Scope.** Mock support MCP servers in the sample agents (search and get ticket, public reply to the ticket's requester, get order, get customer, list payments, create refund, update subscription, update customer) with a deliberate mix: hints and output schemas, one write with a false read-only hint, tools with only a name and description. Three new support agents on free ports. The admin connects them in the dashboard; the gateway drafts labels, pack and relations; two admins approve everything in Intent setup (amount unit, system-written fields, the reply's audience, refund cap, a $500 second-approver amount, which agents act only through the gateway); export, import into a clean tenant, run the requests. The console reads skills from the gateway's agent card (A2aAgentCardService.java:41-62; a file today, a2aClient.js:23-58); 'order-101' goes (server.js:438). Measured: fields accepted unchanged, zero under-labels against a test-only oracle, admin minutes, capture pass rate (at least 85%). The engine diff is empty or listed fixes.

**Files.** AG/demo_tools/support_server.py, AG/support_agents.py, AG/proof/drafting_quality.py (new); CON/src/{server, a2aClient}.js, TR/intent/packs/support/ (exported)

**Tests.**
- pytest for the mock servers; the drafting-quality report; the engine diff check

**Done when.** Support runs end to end with zero engine change; finance still green on the same gateway.

**What people see.** Support refunds, replies and plan changes get the same protections, set up by approving drafts.

*Folds in: user correction 1, unhomed 7, old feas. 15, PP-M3, PP-S8. Effort: L.*

### M20. Proof harness and numbers

**Scope.** An in-process suite through the real orchestrator, PDP, holds and approvals with fake MCP servers and agents, capture replayed from recordings; a live runner drives console and gateway and reads only the gateway's records. Same-permission pairs (flip with intent on, never off); attacks (another customer's charge, too large an amount, a second refund past the cap after a restart, a planted CC, an email change from ticket text, another ticket read as a resource, an unreviewed 'forward' tool, a pasted address, a swapped pair of changes, an off-request value handed to an agent acting on its own); honest requests and a benign set of 50+ written by someone else. Also drafting attacks (a write described as a read) and approval flows (one sign-in, one money card; nothing runs twice; outcomes released once; a late-approved handover finishes).

**Files.** T/intent/proof/IntentProofSuiteTest.java, TR/intent/proof/*.jsonl, AG/proof/run_proof.py (new)

**Tests.**
- The suite, plus an intent-off control run

**Done when.** 100% of pairs flip; 0 silent wrong actions; under 5% honest steps blocked; at most 1 card per consequential request; 1.0 model calls per message; added p95 under 50 ms per hop; zero under-labels.

**What people see.** Numbers to show customers.

*Folds in: nice 5, PP-M1, PP-M2, PP-M4. Effort: M.*

### M21. Asks that fit real work

**Scope.** Batch cards: one card lists every item, payee and the total, and one money sign-in bound to that card covers it. Follow-ups in the same conversation: reads carry over; any change or send is restated; 'her' or 'that order' become pick cards. A plan card for multi-step requests where the person confirms and fills values; values typed on the card count as typed. Ask load is measured on the benign set and cut only where the proof stays at zero silent wrong actions.

**Files.** J/intent/hold/CardBuilder.java, J/intent/service/{ApprovalService, FrontDoorTaskBinder}.java, CON/public/approvals.js

**Tests.**
- A follow-up passes; values filled on the card count as typed; a batch card shows every payee and the total

**Done when.** At most 1 card per consequential request on the benign set.

**What people see.** Fewer, clearer cards; follow-ups just work.

### M22. Fewer cards for exact low-risk steps (last)

**Scope.** After the person confirms a plan, an exact, typed, unconditional step may run without another card only when it is low-risk (a change an admin marked low: no money, send, delete, permission or contact change), its label is approved and closed-world, every value is typed or bound, and the agent acts only through the gateway; one use per step. Money always keeps its card in chat. Ships off; an admin turns it on per door after the proof suite and that door's starter checks pass.

**Files.** J/intent/grant/GrantStore.java, J/intent/door/DoorRegistry.java, DASH/js/intentSetup.js

**Tests.**
- Each missing precondition gives a card; one use only; a medium-risk change always gets a card

**Done when.** Proof still at 0 silent wrong actions.

**What people see.** Exact low-risk steps you confirmed run without another card.

*Folds in: user correction 3, PP-S1, PP-S9. Effort: M.*

## 8. Risks

- Drafting quality: once anything skips a card, an under-label is a silent hole; strictest-wins, pins, approval and zero-under-label gates (M4, M19, M20) limit it.
- Review load: one server brings 133 tools; bulk approval only for HIGH reads; admin minutes measured (M19).
- Upstream edits (an Alpha Vantage description change) send demo tools back to review and can stall a demo until re-approved.
- An agent acting on its own credentials decides inside itself; its handovers are covered only by a card showing the exact message.
- Ask load and per-card sign-ins are the main adoption risk; measured in M20, cut in M21-M22 only behind the proof.
- One local model slot serves capture and drafting; drafting yields, so a large sync may draft deterministic-only.
- Money cards need Keycloak's nonce mapper and group claims; without them they can't be approved, which fails safe.
- Single instance: some outcomes and supersede marks live in memory; after a restart a waiting agent is pointed to the approvals page.
- MCP Java SDK 0.12.1 lags the spec, so pins cover only what the gateway forwards.

## 9. Open points

- Keycloak to confirm: a public dashboard client, a gateway-admin role, an admin client for the demo scripts, approver-group claims, the nonce mapper on the console client (Keycloak 25+ leaves nonce out of access tokens), a new auth_time on every forced login.
- Handing an approved outcome to the asking agent reverses the MVP rule 'result to the person only' (ApprovalService.java:54-55); done only for the same agent, once, after classification.
- A2A card signature checks need an RFC 8785 canonicalizer (CanonicalJson.java:17-18); until then cards show as unsigned.
- How many masked audit values feed shape inference, and for how long.
- Admin reads stay open (the console's trail and demo readout use them) until a person-scoped trail route exists.
- Later: typed skill inputs (a checked data part), amount and payee shown on the sign-in device, a shadow-run preview of drafts, an MCP SDK upgrade.

## 10. Where each required change landed

| Required change (first critic) | Landed in |
|---|---|
| RC1 grant hold kind | M10 (kind ADD, one row per value) |
| RC2 grant rows vs priorHold | M10 |
| RC3 token renewal or no agent retry | No renewal: the gateway runs approved actions; agents collect outcomes on their own credential (M10, M15) |
| RC4 Continue semantics | M10 + M11 |
| RC5 waiting data in results | M15 |
| RC6 auth-required as waiting | M15 |
| RC7 SUPERSEDED only for executing approvals | M11 |
| RC8 approved replays use the hold's window | M15 (token from the claim; caused steps on the run's window) |
| RC9 unknown tools with address or amount values | M1 (lifted by retyping, M15) |
| RC10 demo safe before labels exist | M1 + M3 (seeded approval) |
| RC11 fallback-write skip | M1 |
| RC12 synthetic test off the shared database | M0 + M6 |
| RC13 token-aware neutrality ratchet | M0 |
| RC14 model-mapped values | M12 |
| RC15 observed binding | M17 |
| RC16 gateway-run reads | M17 |
| RC17 end-user fields never a send recipient | M17 |
| RC18 code picks the form; overlaps refused | M6 + M12 |
| RC19 capture budgets | M12 |
| RC20 gateway-owned chips; pasted input marked | M11 |
| RC21 fact-name contract; policy lint | M0 + M1 + M12 |
| RC22 per-label pins, no whole-pack digest | M3 + M9 |
| RC23 label store before drift is enforced | M3 + M5 |
| RC24 sealed-format changes drop/recreate | M3, M9-M12, M14-M18 |
| RC25 PolicyService in the PDP move | M6 |
| RC26 trail text with aliases | M7 |
| RC27 money needs an amount role | M6 ('no amount: always ask') + M18 (full ceiling) |
| RC28 gateway-only agent mark | M4 (default off, two admins) |
| RC29 outcome route on the agent's own credential | M15 |

## 11. Where each critic fix landed (second run)

| Critic finding | Landed in |
|---|---|
| PP-M1 A2A values unchecked | M4, M8, M15; decision 'Agent handovers'. No text deny for marked agents: each step they cause is checked at the tool, and agents pass values they read |
| PP-M2 no handover effect | M4 (label, two-admin mark, no-card test), M20 |
| PP-M3 server-chosen audience | M9, M12, M13, M14 (role, check), M19 |
| PP-M4 no role order; swappable pairs | Labelling (order, conflicts ask), M13, M14 (one clause, scope check), M20 |
| PP-M5 optional-input drift | M4 (unknown until M14), M5 (test kept), M14 (rule 45) |
| PP-S1 risk tiers | Decision 'Sign-in', M16, M22 |
| PP-S2 absent hints | Labelling; M4 test (a hint-less get_ tool drafts as a read, MEDIUM per FE-S1) |
| PP-S3 finance words | Labelling (description words only add an evidence chip); M4 test |
| PP-S4 kinds across servers | M13 |
| PP-S5 separators | M8, M13 |
| PP-S6 A2A drift | M4 (re-fetch; changed-card test) |
| PP-S7 resource templates | M2, M14 |
| PP-S8 console skills by file | M19 |
| PP-S9 hand-written check sets | M13, M22 |
| PP-S10 summary overclaims | plain_summary |
| FE-M1 late handover replay | M15 (claim before expiry; 120 s from the claim; minute-9 test) |
| FE-M2 Continue reuse | M10 (window, stored results, minute-7 test), M15 (prior-hold for all step types) |
| FE-M3 second approver | M15 (sealed class, amount, group), M16 (AWAITING_SECOND, group listing, used sign-ins, hours), in the console, where cards are answered (ApprovalGuard.java:176-179) |
| FE-M4 test boots write setup data | M2 (switch off in tests; GONE only after a completed sync) |
| FE-M5 validator refuses the order | M6, M18 |
| FE-M6 open admin API | M5; decision 'Who may approve' |
| FE-S1 HIGH from server-written signals | Labelling; M4 test |
| FE-S2 outputSchema wrapper | M2 test, M5 (conforming pins only), M15, M17 |
| FE-S3 tasks/get after OBO expiry | M15 |
| FE-S4 pin on the published name | M2 (upstream definition) |
| FE-S5 PSD2 overstated | Decision 'Sign-in' (model only); M16 (card challenge as nonce) |
| FE-S6 structuredContent unchecked | M2 |
| FE-S7 IME and dictation | M11 |
| FE-S8 missing files | M3, M6 (incl. PolicyController), M11, M16 |
| FE-S9 two Continues | M10 ('Finish the answer'), M16 (budget answer: session) |
| FE-S10 folds missing from scope | M6 (ratchet), M11 (segment cap), with tests |
| FE-S11 accuracy slips | M0, M1, decision 'Newer message' |
