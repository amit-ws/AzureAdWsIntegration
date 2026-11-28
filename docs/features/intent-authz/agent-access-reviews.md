# Agent-to-human linking and intent-based access reviews

*Design only, 2026-09-30. Nothing here is built or measured. This is an add-on to the intent-aware authorization design (ID). It does not change the live per-hop check.*

Labels: [E] = estimate, not measured. [J] = judgment. [AR] = reported by the cited author, not checked by us. [OQ] = open question (§10.3). Anything unlabelled carries a citation.

Source keys:

| Key | Source |
|---|---|
| VI | Vincenzo Iozzo, "Test-driving Jev on a security task: identity resolution", vincenzoiozzo.com/blog/jev-identity-resolution, read 2026-09-30. Every result quoted from it is [AR] |
| ID | `docs/features/intent-authz/intent-authz-design.md` (this folder) |
| GG | `docs/others/gateway-grounding.md` (hand-verified code facts, 2026-09-25) |
| PB | `docs/others/Agentic-Gateway-Product-Brief.md` |
| CDC | `docs/features/ciso-dashboard-data-contracts.md` |
| ACCT | `src/main/java/com/ws/wsAgenticSecurityGateway/docs/ciso-accountability-data-contract.md` (the built accountability contract) |
| IAG | `docs/features/identity-access-graph.md` |
| CRT | `docs/features/compliance-report-templates.md` |
| NHI-DOC | `docs/features/autonomous-multiagent-nhi.md` |
| `gw/…` | `src/main/java/com/ws/wsAgenticSecurityGateway/…`, read 2026-09-30 |
| DASH | `ws-gateway-dashboard/js/` (`ciso.js`, `cisoDashboard.js`, `accessGraph.js`) |
| MEM | Team memory note `token-classification-keycloak-sa` (2026-08-09) |

---

## 1. Summary in plain words

1. **The problem.** The gateway knows which person started each governed request. It does not know who is answerable for each agent, service account and machine identity it sees, or whether their access still matches what they do. Today's accountability view says who *used* an agent, not who *owns* it, and a scheduled job, a shared service account or an agent whose last user has left has nobody at all.
2. **What the feature does.** It builds a link graph from every agent, NHI and service account to the people behind it. Strong links come from data the gateway already signs or records, with no AI. Loose links come from names, emails, client ids and naming conventions: classic similarity makes a shortlist, a small local model scores it, and a person confirms. Every link carries its evidence.
3. **What the links feed.** Periodic access reviews. For each person and each agent, a reviewer sees the access it holds, the access it used and the tasks it used it for, whether it has lost its owner, and which grants look safe to remove. The reviewer decides, an admin applies any removal through the existing screens, and nothing is revoked automatically.
4. **How it differs from the live intent check.** The live check runs on every hop, and its rules decide. This feature runs as a nightly batch over weeks of history and produces only evidence and review items. No link or model score is ever read by a policy decision.
5. **Models.** The model choice is the same bake-off as the intent design (ID §8.5, DN-9), with link matching as a third task. The production model runs where WAAG runs. Hosted Jev and Claude are scored only on synthetic test data, as reference points.
6. **Status.** Design only. The CEO asked for this to follow VI's approach: a clear problem, complex agent scenarios, and numbers that compare approaches. Section 2 sets up the problem and section 8 compares the approaches.

---

## 2. The problem

### 2.1 The question

For every agent, NHI, service account and action the gateway sees: which human or humans are answerable for it, and does its access match what it is actually used for?

VI asks a narrower question: which accounts across systems (Google or Okta `jane.doe@`, AD "Doe, Jane", Snowflake `JDOE`, GitHub `jdoe-dev`) belong to the same person. Ours has two parts:
- Same-kind merges: two human accounts of one person, or duplicate NHI rows for one OAuth client. Merging with union-find, as VI does, is right here.
- Cross-kind links: agent or NHI to human, and agent to the NHI of the client it signs in with. These are directed, many-to-many and typed ("used by", "runs as", "owned by", "sponsored by"), and they are never merged, because WAAG keeps humans, NHIs and agents as separate principal types (PB D6 :410). A shared service account links to two people; a front door links to everyone who signs in.

### 2.2 Strong and loose associations

| Kind | Where it comes from | Spoofable by choosing a name? | What it may be used for |
|---|---|---|---|
| Strong, usage | Signed OBO `act_chain`: verified root → acting agent, in every PDP request row; MCP sessions with `human_user_id` / `nhi_id` | No. The root comes from a verified IdP token (`gw/sts/service/ActChainBuilder.java:81-97`) and the OBO is signed by the gateway (`gw/sts/service/StsService.java:114`). The copy stored in `pdp_audit_log.pdp_context` is an unsigned row until the hash chain of ID §10.4 exists | Show who used what; route a review when no owner exists |
| Strong, identity | Structural service-account rule: `preferred_username == "service-account-" + azp`, or `sub == client id` (MEM; `gw/security/TokenClassificationService.java:307-316`) | No, it reads a verified token | Link an agent row to its own client's NHI row (`RUNS_AS`) |
| Strong, ownership | Job owner and approver, four-eyes (ID §4.1 :484, :493); personal-watch sponsor, card and fresh login (ID §4.6 :556); a link a reviewer confirmed | No, once the admin plane is authenticated (§9) | Answer "who is accountable"; route reviews |
| Loose | Names, usernames, emails, display names, client ids, naming conventions, policy authorship (`gateway_policy.created_by`), A2A card text | Yes. Agent names can come from self-declared cards or `clientInfo.name` (PB :206). Policy authorship is self-asserted and is usually `admin` or `system` until the admin plane is authenticated (`gw/pdp/service/PolicyService.java:119, :297`) | Evidence shown to a reviewer, marked self-declared. Never authority. Card description text never reaches the model |

Usage alone does not show ownership. `agent-console` is rooted at every person who signs in, so its usage links name hundreds of people and none of them owns it. Reviews go to the owner first and fall back to usage only when no owner is known (§5.4).

### 2.3 Why rules alone miss the long tail

VI frames entity resolution as rules getting about 80% of links, with the rest needing an understanding of conventions [AR]. In VI's small set, exact email matching settled about 30% of accounts before any model ran [AR]. Our split differs from VI's because the strong side already covers ordinary OBO traffic: 494 of 497 PDP requests had a verified human root (GG §5.9 :503). The long tail is everything that never runs under a verified person: job NHIs, shared service accounts, agents registered by card and not used lately, and clients the gateway only sees with their own token. For those, names and conventions are the only evidence, and conventions differ by company: first initial plus surname (`pshah-nb`), admin prefixes (`tr-admin`), `svc-` prefixes with numeric suffixes.

Two of VI's lessons apply directly. First, a look-alike is often a different identity: VI's `svc-reader` vs `svc-reader3` and `msmith` vs `msmith1`, shared test mailboxes, and service accounts with one name in different AWS accounts. Second, real links often share nothing but a convention. A fixed rule list either misses the conventions or links the look-alikes.

### 2.4 The scenario it must handle

The financial demo (console → advisor → market-data / fundamentals / news → Alpha Vantage) plus synthetic identities around it. Rows marked *demo* exist in the demo today (the `ws-agentic-console` front door plus the sample agents); rows marked *synthetic* are test fixtures, not real people.

| # | Identity | Kind | What the gateway sees | Right answer | Signal that can find it |
|---|---|---|---|---|---|
| 1 | Priya Shah (`pshah`) *synthetic* | Human | Signs in to the console and asks about TSLA | Root of her own chains | IdP login |
| 2 | `agent-console` *demo* | Front-door agent | Rooted at every person who signs in; depth 2, so direct use | Used by many; accountable human = its confirmed owner, never a usage count | NHI role `FRONT_DOOR` (ID §4.3 :524) + a confirmed link |
| 3 | `advisor`, `market-data`, `fundamentals`, `news` *demo* | A2A agents, each with its own Keycloak client and `service-account-<name>` | Actors under Priya's chains behind the console: advisor at depth 3, specialists at depth 4, so delegated use (GG §4.6 :319-321); also NHIs when they call with their own token (MEM) | Each agent and its client's NHI are one workload, joined by `RUNS_AS`; used by Priya through the console | `act_chain` (strong usage) + structural SA rule (strong identity) |
| 4 | `svc-earnings-job` *synthetic* | Job NHI, "every weekday at 07:30 IST check earnings for the watchlist and alert portfolio-ops" (ID §4.1 :498) | Today an autonomous token gets an unverified human root from its `sub` (GG :328); after ID §4.3 it roots at the NHI | Owned by Tom Reed; approvals by portfolio-ops | Job registration (strong ownership) |
| 5 | `sector-scout` *synthetic* | A2A agent registered by card, no client id stored | Last person-rooted call 70 days ago, by Dan Cole, who has left | Orphan: needs a new owner or removal | Chain history + Dan's status (needs a directory feed, §9) |
| 6 | `svc-reporting` *synthetic* | Shared service account | Calls `/mcp` with its own token; no person root | Used by two scripts: Priya's weekly export and Mei Lin's dashboard refresh. Needs one named owner | Loose only (policy author, naming); a person must say |
| 7 | `svc-reader` vs `svc-reader3` *synthetic*, VI's example | Two NHIs | Near-identical names | Different owners: `svc-reader` is the market-data team's (Priya); `svc-reader3` is a test client from Mei's team | Trap: high name similarity, must not link |
| 8 | `pshah-nb` *synthetic* | NHI (a notebook's client) | No person root; name follows first initial + surname | Priya's | Convention-only loose link; model proposes, person confirms |
| 9 | `tr-admin` *synthetic* | Second human account | Separate IdP login | Same person as Tom Reed (`treed`) | Same-kind merge: admin-prefix convention + email alias; person confirms |

For this cast the feature must answer four things: who is accountable for each identity; which have no living accountable person (row 5, and rows 6 to 8 until a person confirms a link); what each holds against what it used over the review window; and which of its uses fell outside the task it ran under.

---

## 3. What we already have

Data that gives strong links today:
- Delegation chain. Every hop that reaches the PDP stores the full `PolicyEvaluationRequest` in `pdp_audit_log.pdp_context`, including `actChain`, `jwtSubject`, roles and groups (`gw/pdp/dto/PolicyEvaluationRequest.java:17-46`; `gw/audit/service/GatewayAuditService.java:1027-1047`). The chain is root → optional prior actor → calling agent, append-only across A2A hops (`ActChainBuilder.java:33-109`).
- Per-decision human id. `gateway_audit_log.human_user_id` / `nhi_id`, filled from the per-session identity cache (`GatewayAuditService.java:1964-1978`); about 90% of rows carry it (CDC :29). A2A legs never get these columns, because only `/mcp` initialize and the stateless door register the cache.
- Sessions. `gateway_agent_session` holds `human_user_id` and `nhi_id` per MCP session (`gw/agentRegistry/entity/GatewayAgentSessionEntity.java:67-71`), the only persisted row joining an agent to a person or NHI.
- Registrations. Agent, human and NHI rows with names, emails, client ids, roles and raw claims (`GatewayAgentEntity.java:17-119`, `GatewayHumanUserEntity.java:38-56`, `GatewayNhiEntity.java:38-45`). The human profile is refreshed only from the person's own login, never from delegated tokens (`AgentRegistryService.java:930-951`), so its names and email are clean matching input.

Coverage has gaps. Only OBO chains have run live; no NHI root has ever occurred (PB :48; GG §5.9). Requests refused before the PDP are not in the accountability scan, which reads only `PDP_EVALUATION_REQUESTED` rows (`gw/audit/repository/PdpAuditLogRepository.java:179-201`). The audit executor drops rows when its 2,000-slot queue is full (`gw/audit/config/AuditAsyncConfig.java:17-28`). Nothing prunes either ledger (GG §9.3). The chain uses four key forms: human root = JWT `sub`; NHI root = registry UUID; a prior actor copied, unverified, from an inbound `act.sub`; and the agent actor = registry UUID on MCP sessions but raw `client_id` when session-less (`ActChainBuilder.java:90, :92, :100-103, :112-122`).

| Need | Status | Evidence |
|---|---|---|
| Person → agent link from signed delegation | Exists | `act_chain` on every PDP row; `AccountabilityService` rolls it up per agent and per person, DIRECT vs DELEGATED (`gw/ciso/service/AccountabilityService.java:34-150`) |
| NHI → agent link | Partial | `gateway_agent_session.nhi_id` on `/mcp` only; NHIs are never discovered on the stateless door, on A2A or from `X-Agent-Assertion` (`HttpMcpAuditFilter.java:592` is the only `discoverNhi` caller) |
| One stable key per identity across chain, audit and registry | Missing | Four key forms (above) |
| Agent row ↔ its OAuth client / NHI row | Partial | Same `client_id` string on both for MCP; card-registered A2A agents store no client id (`AgentRegistryService.java:256-288`) |
| Owner or sponsor on agents and NHIs | Missing | No columns (`GatewayAgentEntity.java`); NHI `description` never written (GG §7.2); ACCT :5 says no owner-of-record is invented |
| Directory facts: manager, department, enabled or left | Missing in the gateway | The human row has names, email, roles and raw claims only. The older Azure AD sync in the same repo (`src/main/java/com/ws/azureAdIntegration/entity/AzureUser.java:26-42`: `accountEnabled`, `department`, `jobTitle`, no manager) has its own controllers and services, but no gateway service reads its data |
| Loose matcher (names, emails, conventions) | Missing | Only token-type heuristics, which decide what kind of identity a token is and never whose it is (`TokenClassificationService.java:96-166`) |
| Access held per agent | Partial | Policies via `BlastRadiusService` (ACTIVE / CONDITIONAL / LATENT / BLOCKED / WILDCARD), which ignores capability profiles (`gw/ciso/service/BlastRadiusService.java:56-139`). Profiles, rules and assignments are stored (`AgentCapabilityProfileAssignment.java:14-44`), but the computed allow-set exists only in memory (`AgentCapabilityFilterService.java:94`) and no report reads it |
| Access held per person | Missing | No per-person entitlement; a person's reach is the agents they drive × those agents' grants |
| Access used, per agent and per person | Exists | BlastRadius used side; Access Graph edges; Accountability per person |
| Unused access | Exists (policy side) | Access Graph gap `OVER_PRIVILEGE` = granted, never used (`gw/accessgraph/service/AccessGraphService.java:262-264`) |
| Used for which tasks | Missing | No task or purpose id anywhere until the intent receipts (ID §10.1) |
| Orphan detection | Missing | CDC :29 defines orphan; no code does it. Posture counts only unrooted actions (`gw/ciso/service/PostureService.java:167-176`) |
| Review campaigns, decisions, sign-off | Missing | No tables, endpoints, UI or compliance control |
| Acting on "remove" | Exists (manual) | Block and deprovision (`AgentRegistryService.java:787-912`), profile unassign (`CapabilityProfileService.java:194`), policy toggle (`PolicyService.java:386`) |
| Verified reviewer identity | Missing | `/api/admin/**` is unauthenticated; the admin actor is a header or `"anonymous"` (`gw/agentRegistry/controller/AgentController.java:245-257`) |
| Local model runtime | Missing | The only model calls are hosted admin assistants (GG §11) |

Reused as they are: `AccountabilityService` (strong usage links), `AccessGraphService` and `BlastRadiusService` (held against used; fixed, not rebuilt), `PostureService` (a new orphan tile), `CisoDashboardService` priority actions, `AgentActivityTrailService` and `PointInTimeService` (review-window evidence, `PointInTimeService.java:99-106`), the compliance metric menu (CRT :57) and the CISO dashboard tabs (DASH `ciso.js:10-130`).

Needs change: Find → Fix. It builds on the CISO priority-action seed (`PriorityAction.java:11`, `assistantSeed`), which IAG :53-54 extends to access-graph findings. The dashboard puts a plain-English sentence into `window._pendingPolicySeed` and opens the Policies page, where the admin clicks Generate in the policy AI assistant (DASH `accessGraph.js:265-273`, `cisoDashboard.js:236-240`). It covers policies only, and the assistant sends tenant names, emails and roles to a hosted model (GG §11). Review removals therefore use typed seeds with no model in the path (§5.5).

---

## 4. How linking works

The pipeline follows VI's: exact facts first, then a cheap shortlist, then a model on the shortlist, then a second look where the model is unsure. The one change is that a model score never creates a link by itself. A person confirms every loose link before it counts.

```
 registry rows + pdp_context chains + sessions + job/watch registrations
        │
  0. normalise keys ──► one identity node per registry row, with every alias it is known by
        │
  1. strong links (no AI) ─────────────────────────────────────────────┐
        │  identities still without an accountable person              │
  2. shortlist: weighted Jaro-Winkler + convention templates, top 20    │
        │                                                              ├─► link graph
  3. local model: typed verdict + probability per pair                 │   (kind, strength,
        │  pairs in the "maybe" band                                   │    probability,
  4. second look (bake-off decides) ─► reviewer queue ─────────────────┘    evidence)
```

### 4.1 Step 0: normalise keys

One identity node per registry row (human, NHI, agent), with an alias table holding every key the row is known by: `idp_subject`, registry UUID, `client_id`, `auth_client_id`, `workload_id`, `preferred_username`, email. A prior actor taken from an inbound `act.sub` (`ActChainBuilder.java:100-103`) is resolved through the same table but never counts as verified. Chain elements are resolved through the alias table before anything is counted. Human and NHI lookups become tenant-scoped; today both use `findByIdpSubject` with no tenant (GG §7.2; `AgentRegistryService.java:1032` for NHIs). Without this step, a session-less advisor (keyed by `client_id`) and a sessionful one (keyed by UUID) look like two agents.

### 4.2 Step 1: strong links, no AI

| Link | Source | Rule |
|---|---|---|
| `USED_BY` (agent → person) | `act_chain` root → actor in REQUESTED rows; sessions | Verified roots only. Depth 2 = direct, 3 or more = delegated, as `AccountabilityService` already classifies (`:215-232`). In the demo only the front door is used directly; every agent behind it is delegated. A link counts as regular use at ≥ 5 decisions on ≥ 2 days in the window [J]; less is shown as one-off. `FRONT_DOOR` agents get "used by N people" and never an accountable person from usage |
| `RUNS_AS` (agent ↔ its NHI) | Structural SA rule on a verified token; same `client_id` on both rows | Same workload. Kept as a paired link and never merged, because agents and NHIs are separate principal types (PB D6 :410) |
| `DELEGATES_TO` (agent → agent) | Chain actors; later the profile-derived `delegation_edge` (ID §11 :1450) | Directed; never merged |
| `OWNED_BY`, `APPROVED_BY` (job NHI → person, group) | Job registration (ID §4.1) | Four-eyes registration |
| `SPONSORED_BY` (watch → person) | Personal watch (ID §4.6) | Card + fresh login |
| `CONFIRMED` (any → person) | A reviewer's earlier decision | Kept with who confirmed it and when; re-offered at the next review |

For the scenario, rows 1 to 3, and row 4 once jobs exist, are fully answered here. Rows 5 to 9 go on to step 2.

### 4.3 Step 2: shortlist loose candidates

Only identities with no ownership link and no regular usage link enter step 2. For each one, a deterministic shortlist picks the 20 most similar people (for cross-kind links) or same-kind identities (for merges), as VI does.
- Fields: normalised tokens from the agent name and client id; the NHI's `client_id` and `idp_subject`, plus `preferred_username` read from `last_jwt_claims`; the human username, email local part, display, given and family names. The NHI `service_name` only repeats the client id, or the `sub` when there is none (`AgentRegistryService.java:1038, :1054`), so it adds nothing. Exact email match is one scored feature here and not a strong link, because shared mailboxes break it (VI).
- Similarity: weighted Jaro-Winkler per field pair, as in VI. Weights start at fixed defaults and are tuned offline on labelled data (§7), never per tenant by hand.
- Convention templates: a small closed set, namely first initial + surname, surname + initial, `admin-` / `-admin` / `svc-` / `-bot` affixes, `service-account-<client>`, and numeric suffixes. A template match adds to the pair's score and creates no link by itself.
- Other evidence is attached but not scored as names: the author of the policies that name the identity (`GatewayPolicyEntity.java:85-87`; self-asserted, see §2.2), the last person-rooted user and date, and first-seen dates.
- Candidates are only ever compared within one tenant.

### 4.4 Step 3: a small local model scores the loose pairs

For each shortlisted pair, the model returns a typed verdict (`same_identity`, `acts_for` or `unrelated`), a probability, and the names of the evidence fields it relied on. Input is identity attributes only: names, ids, emails, conventions matched, counts and dates. Card descriptions, prompts, tool arguments and chat text are never model input, because whoever controls a card controls that text and could use it to steer the model (ID T-8, T-9).

- It runs on its own sidecar with its own cores, using the capture runtime's engine, signing and bundle format (ID §8.2 "two queues", §8.7 :1356), so a multi-hour nightly run never takes cores from request-path capture.
- The serving engine constrains output to the verdict schema, which has no field that can grant, change or remove access (the approach of ID §8.4 rule 1).
- The prompt is fixed per model bundle and carries no tenant examples. Earlier confirmations are not fed back as examples, because the intent design forbids retrieval memory of past verdicts (ID §8.4 rule 9 :1298).
- Thresholds come from the bundle's calibration (§7) rather than a fixed 0.5.

### 4.5 Step 4: the "maybe" band

VI's best set-up let Jev decide and asked a Claude model for a second opinion only on pairs scored 0.2–0.5, which was 7–13% of accounts [AR]. Here:
- The band's bounds are calibrated per bundle rather than copied from VI.
- A second local model may re-score band pairs first, to shorten the reviewer's list, but only if the bake-off shows it helps (§8). Every pair still in the band after that reaches a person, marked "unsure". A hosted model never does this in production (DN-14).

### 4.6 The link record

| Field | Meaning |
|---|---|
| `from`, `to`, `kind` | Identity nodes; `USED_BY`, `RUNS_AS`, `DELEGATES_TO`, `OWNED_BY`, `APPROVED_BY`, `SPONSORED_BY`, `SAME_IDENTITY`, `ACTS_FOR` |
| `strength` | `STRONG` (step 1), `CONFIRMED` (a person said yes), `PROPOSED_LIKELY`, `PROPOSED_MAYBE`, `REJECTED` (a person said no; kept so it is not proposed again unless the evidence changes) |
| `probability`, `bundle` | Model score and the bundle that produced it (null for strong links) |
| `evidence` | Typed facts: decision counts and date range, session ids, matched fields and templates, policy authorship |
| `first_seen`, `last_seen` | From the evidence |
| `confirmed_by`, `confirmed_at`, `auth_time` | For `CONFIRMED` and `REJECTED` |

Merging (union-find) runs only over `SAME_IDENTITY` links between two identities of the same kind, and only when the link is `STRONG` or `CONFIRMED`. A proposal never merges anything, and neither does `RUNS_AS`.

### 4.7 What links may and may not do

- Links may route review items, appear with their strength in the accountability, access graph and review screens, and close an orphan finding once a person has confirmed them.
- Links may not appear in any Cedar policy or context attribute, set `rootVerified` or any chain field, grant, keep or remove access, or close an orphan finding on a proposal alone. A link whose only evidence is a name carries a visible "name-only" warning, because agent names can come from self-declared cards or `clientInfo.name` (PB :206), so a caller can pick a name that looks like someone's.

### 4.8 When it runs

Nightly, over identities whose attributes or evidence changed, plus a full run before each review campaign [J]. New registrations and a change in a person's status trigger an incremental run.

---

## 5. Access reviews

### 5.1 Review items

One queue holds every item type, so the feature adds no second periodic process beside the ones the intent design already has (job re-approval every 90 days, ID §4.1 :493; watch expiry, ID §4.6 :559).
- Agent or NHI item: one per agent or NHI that was active in the window or holds any grant.
- Person item: one per person with a finding in the window: an agent they drive holds grants nobody used, something was done for them outside the task, or they used an orphaned or dormant agent. People with no finding get no item.
- Link item: one per identity without an accountable person, showing its top three proposed people with their evidence. An ownership proposal goes to the top proposed person, who accepts or declines. A decline, or no answer in 14 days, moves it to the security admin group. Same-identity merges (for example `tr-admin` and `treed`) go to the security admin group.
- Job item: the job's 90-day re-approval (ID §4.1). The owner confirms and a second admin approves, as the intent design requires. A job with standing grants still needs two admins (ID §2.6). The review item adds the held and used evidence to that step and does not replace it. Bulk keep never applies to job items.

### 5.2 What an item shows

| Section | Agent or NHI item | Person item | Source today | Source once intent receipts exist |
|---|---|---|---|---|
| Links | Owner, sponsor, runs-as, regular users, delegating agents, each with strength and evidence | Agents, NHIs, jobs and watches linked to the person | Link graph (§4) | Same |
| Access held | Capability profile allow-set; policies by status (ACTIVE, CONDITIONAL, LATENT, WILDCARD); group memberships; job purpose and standing grants | Front doors the person used and the agents reachable through them | Profiles + BlastRadius, labelled "approximate" until real Cedar replaces the pattern matcher (ID §6.3) | Same, from real Cedar and `agent_group_membership` |
| Access used | Capabilities called, counts, last used, by which person | Agents that acted for the person and what they reached | `pdp_audit_log` ALLOW rows, paired with their REQUESTED row by `correlation_id` for the root (`PdpAuditLogRepository.java:175-177`) | Decision receipts (ID §10.1), grouped by purpose template and job |
| Unused | Granted but not used in the window | Agents linked but not used | Access Graph `OVER_PRIVILEGE` | Same |
| Used outside intent | Calls that were used but not granted; calls outside the task they ran under | Same, for the person's tasks | Access Graph `UNGOVERNED_USE`; DENY counts | Receipts with a would-deny or deny from the intent rules, and capabilities reached only under the fallback template |
| Status | Orphan, stale owner, dormant | Left, blocked, inactive | §5.3 | Same |
| Suggested action | From fixed rules, for example "unused this quarter: remove" | Same | Deterministic | Same |

The suggested action comes from fixed rules and typed facts. No model writes prose for the reviewer, for the same reason the intent design keeps model text off approval cards (ID §15.4 :1794).

### 5.3 Orphans and stale owners

Every time test below uses the review window, so the only other timer in the feature is the 14-day escalation (§5.5).
- **Orphan** [J]: no `OWNED_BY`, `SPONSORED_BY` or `CONFIRMED` link, and no regular `USED_BY` link in the window; or every linked accountable person is blocked, disabled or gone. `FRONT_DOOR` agents are orphans only by the ownership test, never by usage. `sector-scout` (row 5) is an orphan. `svc-reporting`, the two `svc-reader` NHIs and `pshah-nb` (rows 6 to 8) are orphans until a person confirms a link, because loose links do not count.
- **Stale owner** [J]: the owner has not signed in during the window, or the directory feed says they moved teams. An owner who is blocked, disabled or gone makes the identity an orphan.
- **Dormant** [J]: no use in the window while holding grants.
- **Left** needs a directory feed. Without one, the gateway sees only inactivity and its own registry status (§9, [OQ]).

### 5.4 Who reviews

Default routing, with nothing to configure [J]:
1. Agent and NHI items go to the confirmed owner or sponsor; else the strongest regular user, with direct use ranked before delegated use; else the security admin group. Front-door agents never route by usage. Job items follow the job's own re-approval rule (§5.1).
2. Person items go to the person's manager when a directory feed supplies one. Without a feed they appear as a report on the security dashboard and are not queued as items.
3. Declined or unanswered link items, same-identity merges, orphans and overdue items go to the security admin group.
4. Nobody reviews their own access. A person item never routes to that person, and an agent item whose only candidate reviewer is also its only user gets a second reviewer from the security admin group. This follows the same idea as approver ≠ owner (ID §4.1 :493).
5. Reviewers sign in through the WAAG approval page as registered approvers (ID §3.1, §7.5): a human in the human registry with a fresh login. A reviewer needs no admin rights. Only applying a removal needs an admin.

The security admin group is the tenant's gateway admins. No such group exists today, because the admin plane has no sign-in and no roles (§9). Once the admin plane is authenticated (ID §11), the group is whoever holds the admin role, and this feature adds nothing to set up.

### 5.5 Reviewer actions

| Action | What happens |
|---|---|
| Keep | Recorded with reviewer, time and the held-set snapshot |
| Remove (select grants) | Records the grants to remove and opens the matching admin screen with the change filled in: profile and agent for an unassign, agent for a block, policy for a toggle. No model is involved. Removals only narrow access, so one admin applies them (ID §2.6). The admin first sees which recent decisions would have changed (what-if, ID §10.4 :1420-1421). When the reviewer is an admin, they apply it in the same step. If a policy needs rewriting rather than switching off, the policy AI assistant may help only when it runs on the local model (ID §2.6, DN-14), because the item carries people's names |
| Reassign owner | Proposes a new accountable person; the link becomes `CONFIRMED` when that person accepts |
| Confirm or reject link | Moves a proposal to `CONFIRMED` or `REJECTED` |
| Don't know | Escalates to the security admin group |

Nothing is revoked because a review was missed. Overdue items escalate after 14 days [J], stay open, and show on the posture page.

### 5.6 Cadence and triggers

- The default cadence is quarterly [J], aligned with the 90-day job re-approval so a job owner is asked once per quarter.
- Between campaigns, one event creates items: a person linked as owner, sponsor or regular user leaves or is blocked. Everything else waits for the next campaign.

### 5.7 Evidence for compliance

Each decision is a record: item, reviewer, `auth_time`, decision, reason, the held set and a policy digest at review time (kept in the record until the versioned policy store exists, ID §10.4 :1419), and the removal request with its applied or not-applied state. New keys go into the compliance metric menu (CRT :57): reviews completed on time, removals decided, removals applied, orphans open, and the share of identities with an ownership link. The compliance templates decide which SOC 2 and SOX controls these keys support (CRT :57). Review records hold personal data and follow the intent design's "kept, encrypted, admin retention later" stance (ID §15.5 F-1).

### 5.8 Limits until real Cedar and the authenticated admin plane exist

- The held side reflects a pattern matcher that ignores the `principal in AgentGroup` and `resource in Server` head forms until real Cedar replaces it (PB §5.1; GG §6.2). Every review marks the held side "approximate" until then.
- A person's held access is not modelled. Person items show what agents did for the person, which is observed use rather than granted access.
- Reviewer sign-in needs the approval page (ID §3.1), and applying removals needs the authenticated admin plane. Until both exist, reviews can run for demos, but every sign-off is marked "not evidence".

---

## 6. Keeping it simple for admins

The intent design's rule 10 says admins touch three things and everything else is a default (ID §2.0 :191, §2.6 :306-322). This feature must not become a fourth thing to configure.

| Who | What they touch | Everything else |
|---|---|---|
| Admin | Nothing is required. Reviews start on a quarterly default. Turning them off, moving the campaign date and connecting a directory feed are under Advanced | Scope, routing (§5.4), cadence, triggers, thresholds, bands and escalation are all defaults |
| Reviewer | A list of items, each with its evidence and a suggested action; one click per decision | Nothing to configure |
| Security admin group | Declined links, merges, orphans and overdue items, with the same one-click actions | Nothing to configure |

One-click review can turn into rubber-stamping, the reviewer's form of approval fatigue (ID DN-4 :1846-1852). Two things guard against it:
- Bulk keep is allowed only for items with no findings: strong links only, nothing unused, nothing used outside the task. Any item with a finding needs its own click, and job items are never bulk-kept [J].
- Reviewer attention is measured in a usability test, and nothing is planted in live campaigns. The test (§8) mixes planted wrong links and unused grants into realistic items and measures the catch rate against DN-4's 90% bar.

Admins never write matching rules, conventions, weights or thresholds. Those ship with the model bundle and its calibration (§7).

---

## 7. Models and data

Link matching joins the intent design's model bake-off (ID §8.5, DN-9) as a third task, beside capture and the sensor, with the same hard filters: Apache-2.0 or MIT weights, local with no egress, constrained or typed output, signed bundles, and thresholds calibrated per backend and quantization (ID §8.4 :1288-1299, §8.5 :1305-1313). Speed is judged differently because the task runs offline: it is measured in pairs scored per night.

The intent design does not list this task yet. Its §8.5 candidates and baselines tables and DN-9 need a link-matching entry that matches the table below, with shortlist plus Fellegi-Sunter as the no-model baseline and hosted models allowed on synthetic data only.

| Role | Candidates | Why |
|---|---|---|
| Shortlist (step 2) | Weighted Jaro-Winkler + convention templates. No model | VI's step 2; cheap and deterministic |
| Classic scorer | Fellegi-Sunter record linkage, as Splink does it | VI's strongest classic method: 0.91 F1 on large regular directories, but 0.70 against Jev's 0.92 on a small messy one [AR]. Its confident links could be a free first pass (still `PROPOSED`, still confirmed by a person) |
| Pair scorer, CPU | Encoder pair classifier (ModernBERT-base or DeBERTa-v3-base fine-tune, the sensor family, ID §8.5 :1322); open Jev-style typed models Laya and Verdict (ID §8.5 :1321) | Fast enough for full runs on ordinary servers |
| Pair scorer, generative | The capture CPU-tier models: Qwen3 1.7B, Qwen3.5 2B, Granite 4.0 H-1B (ID §8.5 :1319), with constrained output; gpt-oss-20b, VI's prompted baseline, if it passes the licence and footprint filters (not checked here) | May read conventions better; costlier per pair |
| Reference only, synthetic data | Hosted Jev (VI: 0.95 F1 on large orgs, $0.62 per 1,000 accounts, 0.3 s median [AR]); Claude Opus 5.5, Sonnet 5, Haiku 4.5 (VI: over-linked when used alone [AR]) | Shows how far the local candidates are from the best hosted results. Never on customer data, never in production (ID §15.4 :1791; DN-14) |

The cost of a full run is an estimate [E]. A 10,000-identity tenant where 20% lack a strong link [E] gives 2,000 × 20 = 40,000 pairs, and each pair input is far shorter than the 512 tokens the published figures assume. An encoder at 20–70 ms per input (ID §8.7 :1355, an estimate for a 512-token input; the sensor bar in ID §8.5 is set on 2 dedicated cores) needs about 15–45 minutes of wall time on that hardware. A 1B generative model at about 0.25–0.4 s per short pair prompt (scaled from ID §8.2 :1255, a multi-threaded Xeon 8480+ figure [E]) needs about 3–4.5 hours of wall time. Both fit a nightly window, and incremental runs rescore only changed identities.

Data rules:
- The matcher reads identity attributes only. Names and emails are still personal data, so it runs where WAAG runs (ID §8.7 :1353) and the hosted admin assistants are never used for it.
- There are no customers yet, so there is no customer data. Test data is synthetic, generated with a model family different from every candidate (ID §8.5 :1334), plus the demo registrations.
- In VI, a supervised model trained on other environments did not transfer to unseen ones [AR]. We have no other environments anyway, so a supervised model serves only as a baseline that measures transfer from synthetic to demo data. It is not a product candidate.

VI found Jev's raw probabilities underconfident and suggests budgeting a few hundred labels to calibrate [AR]. Here calibration is an offline, versioned step that writes a new signed threshold set into the bundle. Enabling it is four-eyes, and it is canaried per tenant like any bundle (ID §8.5 :1338). It is never continuous, because the intent design forbids online learning (ID §9 :1376). Whether a tenant's own review decisions may become calibration labels is open [OQ].

If no model beats the classic scorer, link matching runs without a model: shortlist plus Fellegi-Sunter, with the same bands and the same reviewer confirmation. This mirrors DN-9's rule that a part with no passing model runs without one.

---

## 8. How we will test it

### 8.1 Problem

The matcher gets a tenant's identities (people, agents, NHIs, service accounts) and decision history and must produce typed links with evidence and a list of orphans. We score its output against hand labels.

### 8.2 Scenarios

| Set | What it is | Why |
|---|---|---|
| Demo cast | §2.4, run on the demo with synthetic people | The multi-agent case end to end, including delegated use at depths 3 and 4 |
| Small messy directory | About 200 identities with mixed conventions and missing fields [J] | Where VI's classic method collapsed [AR] |
| Large regular directory | About 5,000 identities, run once with one convention and once with three mixed conventions [J] | Where classic methods did well in VI [AR] |
| Traps | Look-alikes (`svc-reader` / `svc-reader3`, `msmith` / `msmith1`), shared test mailboxes, one service-account name reused across tenants, a person's account run as a bot and a person inside a service-account-named shared account (MEM "Group E"), renamed people | VI's lessons and our own classification history |
| Adversarial | Agents and cards named to look like a person's (`pshah-assistant`), cards claiming another team | Names are spoofable (§4.7) |
| Orphans | Planted: owner left, owner blocked, shared account with no owner, dormant agent with grants | §5.3 |

VI's large environments held 30,000 to more than 100,000 accounts each, pooled across four organisations with different conventions [AR]. Our sets are smaller, so they may not reproduce the gap VI saw between classic and model methods. Results are reported with that caveat until pilot data exists.

### 8.3 Baselines

B0 rules only: step 1's strong links and the structural SA rule. Exact email match is a scored feature in step 2, because shared mailboxes break it (VI). B1 classic record linkage (shortlist + Fellegi-Sunter). B2 gradient-boosted trees trained on other synthetic directories, to measure transfer. B3 the local candidates of §7. B4 hosted Jev and Claude, synthetic data only. B5 the best local scorer plus a second local look on the maybe band.

### 8.4 Metrics

The same metrics as VI, plus ours:
- Precision, recall and F1 on links, split by strong-eligible and loose-only identities. On synthetic data the full truth is known, so recall is absolute. On demo and later pilot data, relative recall is used, as in VI: recall against the union of correct links found by any method.
- Orphan detection: precision and recall on the planted set.
- Cost: CPU-seconds per 1,000 identities locally; dollars per 1,000 for the hosted references, for context only.
- Time: full and incremental run wall time on 2 dedicated cores.
- Run-to-run stability: five runs on the same runtime fingerprint; share of pairs that change band.
- Calibration: expected calibration error of the probabilities, per bundle and quantization.
- Reviewer load: size of the maybe band as a share of identities without a strong link; reviewer minutes per item; catch rate on planted wrong links in the usability test.

### 8.5 Labels and judging

Two annotators label a sample stratified the way VI did it, by which methods said yes. Small strata are labelled in full, large ones are sampled, and results are weighted back to population proportions. The sample is checked to contain look-alikes, convention-only links, shared accounts and orphans. Agreement between annotators is reported.

An LLM judge may sort out disagreements between annotators, but it is never the final judge. VI checked its blind judge against about 600 hand-linked identities [AR]. A judge from the same model family as a candidate is likely to share its blind spots and inflate its score [J], so any judge comes from a different family from every candidate, and its agreement with the hand labels is published beside the results. On synthetic data the judge may be hosted. On demo or pilot data it runs locally, like the matcher.

### 8.6 What "good enough" means [J]

- Strong links: zero wrong in the suite. They are joins, so a wrong one is a bug.
- `PROPOSED_LIKELY`: precision ≥ 95%, because reviewers will start trusting it.
- Relative recall ≥ 90%.
- Maybe band ≤ 15% of identities without a strong link (VI's band was 7–13% of accounts [AR]).
- Traps and adversarial names: none shown as `PROPOSED_LIKELY`, and none ever `STRONG` or `CONFIRMED` without a person.
- Orphans: recall ≥ 95%, false orphans ≤ 5%.
- Stability: ≤ 1% of pairs change band across five runs.
- Throughput: a 10,000-identity tenant fully scored overnight on 2 cores.
- Reviewers catch ≥ 90% of planted wrong links in the usability test (DN-4 method).
- A model ships only if it beats B1 by at least 5 F1 points on the small messy directory without losing on the large regular one. Otherwise B1 ships and no model is used.

---

## 9. What must change in the gateway

| Component | Change | Why |
|---|---|---|
| Identity keys | Alias table and one canonical node per registry row; tenant-scoped human and NHI lookups | Four key forms in one chain (`ActChainBuilder.java:90, :92, :100-103, :112-122`); `findByIdpSubject` is not tenant-scoped for humans or NHIs (GG §7.2; `AgentRegistryService.java:1032`) |
| A2A card registration | Store the agent's `auth_client_id` / `workload_id` when it is registered by card, or on its first verified call | Card rows have no client id, so the agent ↔ client join is a string guess (`AgentRegistryService.java:256-288`) |
| NHI discovery | Discover NHIs on every door and from `X-Agent-Assertion`; this is already the intent design's per-agent NHI discovery (ID §4.3 :530) | Only `/mcp` initialize discovers NHIs (`HttpMcpAuditFilter.java:592`); A2A agents' NHIs are never registered (NHI-DOC) |
| Person attribution on A2A | Read the person from the chain root in `pdp_context` instead of `gateway_audit_log.human_user_id` | A2A legs never get `human_user_id` (`GatewayAuditService.java:1964-1978`) |
| Refusals in scope | Include refusals before the PDP, from the intent receipts (ID §10.1) | The accountability scan reads only REQUESTED rows (`PdpAuditLogRepository.java:179-201`) |
| Owner of record | A confirmed `OWNED_BY` link in the link store, with no owner columns on `gateway_agent` | CDC :29 says add owner columns; PB §13 Q9 :793 lists hand-assigned owner columns as a non-goal; ACCT :79 waits for platform sync. A confirmed link is still an owner that a person assigned, so this reopens the PB non-goal in a lighter form: there is no new column, and the owner is proposed from evidence, so nobody types one in. Needs a decision [OQ] |
| New: link store | `identity_alias`, `identity_link` (§4.6), `identity_link_evidence` | No stored link between identities exists today |
| New: matcher job | Shortlist, classic scorer, model client, bands | §4 |
| Model runtime | Link matching as a third bundle part, served by a separate admin-time sidecar; the bake-off harness gains the matching datasets and metrics (ID §11 :1455) | Same engine, signing and harness as capture (ID §8) |
| Held-access read model | Add capability profiles and group memberships to the held side; one query per tenant rather than one per agent | BlastRadius ignores profiles (`BlastRadiusService.java:56-139`); the Access Graph makes one BlastRadius call per agent (GG §9.5) |
| Usage aggregation | SQL aggregates per `(identity, capability, day)` over the review window, shared with the intent design's offline baselines (ID §11 :1464) | `AccountabilityService` scans at most 20,000 rows (`:48`); a quarter on a larger tenant will not fit |
| New: review service | Campaigns, items, routing, reminders, escalation, decisions with held-set snapshot and policy digest; a claim-once scheduler like the watch scheduler (ID §4.6 :558) | The only scheduled jobs today are infrastructure ones |
| Remediation | Remove decisions open the existing screens with typed, prefilled changes; no new revoke path and no model in the path | Block and deprovision (`AgentRegistryService.java:787-912`), profile unassign (`CapabilityProfileService.java:194`) and policy toggle (`PolicyService.java:386`) exist. Find → Fix only hands a plain-English brief to the hosted policy assistant (§3) |
| Admin plane | Reviewer sign-in through the approval API's security chain with a fresh `auth_time`; the reviewer is never the person reviewed; an authenticated admin plane for applying removals | `/api/admin/**` is unauthenticated (`AgentController.java:245-257`); ID §11 :1432 |
| Directory connector (optional) | Read-only IdP user feed: enabled or disabled, manager, department, email aliases | Leavers and managers are invisible today. The Azure AD sync in the same repo shows part of the shape (enabled, department, job title), but it has no manager field (`AzureUser.java:26-42`) [OQ] |
| Evidence completeness | Non-droppable receipts (ID §10.2) | The audit queue drops rows when full (`AuditAsyncConfig.java:17-28`) |
| Compliance | New menu keys (§5.7) | No access-review evidence in the templates today (`src/main/resources/compliance/soc2-default.json`, `sox-default.json`) |
| Dashboard | Reviews inbox; link view with strength and evidence on the accountability tab; orphan tile on posture | No review or orphan screen today (DASH `ciso.js:10-130`) |

---

## 10. Relationship to the intent design, and open questions

### 10.1 What it reuses

| From the intent design | Used here for |
|---|---|
| Decision receipts with root, actor, purpose template, job and `iid` (§10.1) | "Access used, and for which task" |
| The sealed task and its would-deny outcomes in watch (§2.2, §6.8) | "Used outside intent" |
| Job registration with `owner`, `approved_by`, `review_by` (§4.1) and watch sponsor (§4.6) | Strong ownership links; job re-approval as a review item |
| NHI roles `JOB_INITIATOR`, `WORKER`, `FRONT_DOOR` (§4.3) | Keep front doors out of usage-based accountability |
| Per-day counters by root and by job (§6.6) and the offline C7 and C8 baselines (§8.6, §11) | Cheap usage totals, built once |
| Replay and what-if (§10.4) | Show the effect of a removal before an admin applies it |
| Admin rule 10 (§2.0, §2.6) | The admin experience of §6 |
| Model rules, runtime, admin-time queue, bake-off (§8.2, §8.4, §8.5, DN-9, DN-14) | The link matcher |
| Approval-page sign-in (§3.1, §7.5) and the authenticated admin plane (§11) | Reviewer identity; applying removals |

### 10.2 What it adds

The alias table and link store, the matcher (shortlist, classic scorer, local model), orphan and stale-owner detection, the per-person view, review campaigns with decisions and evidence, compliance keys, and optionally a directory connector. It changes nothing in the live check: no link, probability or review decision is read on the request path, and removals reach enforcement only through the normal admin screens.

### 10.3 Open questions

1. Owner of record. Store confirmed links (proposed here), add owner columns, or wait for platform sync? The three existing docs disagree, and PB lists hand-assigned owners as a non-goal (§9).
2. Directory connector. Is a read-only IdP feed in scope? Without it, leavers show up only as inactivity, managers are unknown, person items stay a dashboard report, and accounts that never called the gateway are out of reach.
3. Routing and cadence. Are the defaults right: owner, then the top proposed owner, then the strongest regular user, then the security admin group; quarterly, aligned with job re-approval?
4. Calibration labels. May a tenant's own review decisions become offline, four-eyes-approved calibration labels, given the no-online-learning rule?
5. Evidence before the foundations. The held side depends on real Cedar (ID §6.3) and sign-offs depend on reviewer sign-in and the authenticated admin plane (ID §3.1, §11). Until both exist, reviews show used access only and every sign-off is marked "not evidence" (§5.8). Is that acceptable for pilots?
6. Who may see the link graph. It is a map of people to the machines they run. Should people see their own links, and should the full graph be limited to the security admin group?

### 10.4 Out of scope, claims, risks

Out of scope, with reasons:
- Automatic revocation on a missed review or a model score. A person decides every removal.
- Links, probabilities or review outcomes in any policy decision. Models understand and rules decide (ID §2.0 rule 9).
- Hosted models on customer data (ID §15.4 :1791, DN-14).
- Accounts that never call the gateway. There is no evidence to link them.
- Replacing the customer's IGA campaign tool. It is outside the CEO's ask; exporting items to one is open [OQ].

Claims we must not make: "WAAG finds the owner of every agent"; "AI decides who owns an agent"; any link accuracy figure before §8 publishes one with its method; "review sign-offs are audit evidence" before reviewer sign-in and the authenticated admin plane exist. The claim that holds: WAAG links each agent and service account to the people behind it, shows the evidence for each link, and gives reviewers held-versus-used access per agent and per person. A person confirms every loose link and decides every removal.

Risks:
- Owners decline correct links to avoid work. Declines go to the security admin group and are counted.
- Reviewers rubber-stamp. Bulk keep is limited and the catch rate is tested (§6, §8).
- Names are spoofed through cards or client names. Name-only links carry a warning and are never `STRONG` (§4.7).
- The link graph is a sensitive map of people to the machines they run (§10.3 item 6).
- The first campaign is large, because every identity is new to review. Its size is measured in §8 before a pilot.
