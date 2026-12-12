# Intent-aware authorization: start here

**Status (2026-12-01):** the design is finished and reviewed. **The MVP is built** (all 14 pieces, verified live): a small, real, working version on the current gateway, with no refactoring. Build status lives in one place, the status line of [intent-authz-mvp-poc.md](intent-authz-mvp-poc.md). What it does so far, in plain words, is in [intent-authz-mvp-features.md](intent-authz-mvp-features.md).

This file is a **map and a plain-words summary**. It owns only: the summary below, the doc map, the table of shared topics, the decision timeline, the words to use and the open notes. Every detail lives in the doc it points to. **If this file and a linked doc disagree, the linked doc wins.**

---

## 1. What it is, in plain words

Today the gateway asks one question at every step: **"may this agent use this tool?"** It can't tell when an agent that has permission does the wrong thing. Examples: it looks up Ford when you asked about Tesla, it places a trade during research, it loops 50 times, or it follows an instruction hidden in a news article.

Intent-aware authorization adds a second question at every step: **"does this action serve the task the person actually asked for?"**

How it works:

1. **Capture, once per request.** The app the person types into (our console) sends the person's exact words to the gateway. A small open-source language model runs locally, next to the gateway. It turns those words into a short typed task, for example "Stock research · TSLA · read-only · 15 min". Plain code then checks every value. Each value must point to words the person actually typed, and each must pass a format check. If the model is down, slow or unsure, a safe default task applies: reads only, and every change needs a person's approval.
2. **Seal.** The gateway stores the task and puts its id and a fingerprint (hash) into every per-hop token it already issues. No agent can change the task. A later step can only narrow it, never widen it.
3. **Check every step.** At each hop, for MCP tools and A2A skills alike, rules compare the real action with the task and with what the chain has done so far. Examples: is this ticker in the task? Is this a change during a read-only task? Has any agent read outside content such as news? How many calls so far?
4. **Answer: ALLOW, DENY or ASK** (ask = REQUIRE_APPROVAL). An ask never holds anything up. The gateway stores the exact action, answers the agent at once, and runs that exact action once if the person approves, even after the chat has ended. *(MVP: MCP tool calls only, see the MVP doc.)*
5. **Explain.** Every decision records the task, the rule that fired and the reason in business language. Agents get only a generic reason. The person and the admin see the real one.

The rules that never bend:

- **Authority comes only from the person**, or from an automated job whose purpose admins approved. Agents, tool output and models can only take permission away.
- **Models understand, rules decide.** The model writes the task once, and the person sees it. No model ever decides an allow.
- **Fail closed.** Missing data, an error or an unknown value means deny, or for a change, ask.
- **Approvals are exact and single-use**, and they come only from the person's own fresh login, never from an agent.

Where the CEO's starting idea ended up: his light local LLM is in the core. It reads each person's request once, at the front door. It doesn't run at every agent step, it doesn't make the decision, and "memory" means the signed chain plus the audit trail, not the model remembering (design §14).

---

## 2. Which doc is the source of truth for what

### In this folder

| Doc | What it is | Status |
|---|---|---|
| [intent-authz-mvp-poc.md](intent-authz-mvp-poc.md) | What we build **now**: the no-refactor working MVP, its decisions, what it leaves for later, and its real test scenarios | **CURRENT**: owns "what we build now" |
| [intent-authz-mvp-features.md](intent-authz-mvp-features.md) | Every feature the MVP has so far, big and small, in plain words for demos, plus honest limits and when they're addressed. Grows after each piece | **CURRENT**: the "what can I tell people" view |
| [intent-engine-plan.md](intent-engine-plan.md) | The build plan for the generic intent engine. Starts with the ranked gaps in today's intent authZ (what to fix first and what each fix brings), the six rules every answer comes from, the demo and pilot plan, and the new Off / Watch only / On setting. Then config packs the gateway drafts from MCP sync and A2A cards, approved by an admin; 26 milestones (M0 to M22, plus M0b, M7b and M9b); decisions grounded in enterprise practice (2026-12-11) | **NEXT**: owns the generic-engine build order and the ranked gap list. M0 done (2026-12-12); in progress: M0b, steps 1 to 7 of 11 built (2026-12-13) |
| [intent-authz-design.md](intent-authz-design.md) | The complete target design: milestones M0–M8, every rule, attacker model, decision notes DN-1…DN-19, future feature F-1 | **TARGET**: owns the full design. The MVP deviates from it only where the MVP doc says so |
| [agent-access-reviews.md](agent-access-reviews.md) | A separate feature: link every agent to its people, then run periodic access reviews | **FUTURE**: owns that feature (design §15.6 points to it) |
| [research/](research/) (9 dossiers + 1 update) | Evidence from 2026-09-26: Reva, standards, Dogwood/AgentCore, academic, TealTiger/Dakera, small models, Jev, vendor landscape, internal fit. Plus `vendor-update-2026-11.md` (Netskope, Saviynt) | **HISTORICAL INPUT**: cited by the design. Their `../sources/` links point to the private source folder below. The update file owns its own findings |
| [analysis/](analysis/) (5 analyses) | Pressure test of the CEO idea, Jev verdict, no-LLM path, decision taxonomy, and [real-intent-authz.md](analysis/real-intent-authz.md): what real intent authZ must do and how far today's code is from it (2026-12-02, checked in code 2026-12-10, corrected 2026-12-12) | **HISTORICAL INPUT**: cited by the design. `real-intent-authz.md` is the input to the engine plan's ranked gaps |
| [design-candidates/](design-candidates/) (3 designs + synthesis) | The three competing drafts and the judge's merge | **HISTORICAL, superseded.** Several draft choices were later reversed (for example "no model in v1", a ticker dictionary, copying the whole task into every token, deny-and-retry approvals). Never build from these |

### Elsewhere in the repo

| Doc | Status and relation to intent authZ |
|---|---|
| [../../others/gateway-grounding.md](../../others/gateway-grounding.md) | The verified code map of today's gateway (written 2026-09-25, hand-verified 2026-09-26). Gateway source hasn't changed since. A 2026-11-28 re-check against the code found it still accurate apart from small citation drifts and details, and the ones that matter for the MVP are in the MVP doc's appendix. Owns "how the gateway works today". §13 lists what intent work can use |
| [../../others/Agentic-Gateway-Product-Brief.md](../../others/Agentic-Gateway-Product-Brief.md) | Product brief. Owns the FIX-NOW / NEXT / LATER engineering lists (§11.5). §12 lists what intent authZ needed that wasn't there |
| [../autonomous-multiagent-nhi.md](../autonomous-multiagent-nhi.md) | **FUTURE.** Owns autonomous (no-person) multi-agent chains rooted at a machine identity (Netskope Q7). The design's §4 job path builds on it |
| [../ntsk-mcp-tool-aggregation-upgrades.md](../ntsk-mcp-tool-aggregation-upgrades.md) | **FUTURE.** Owns the Netskope MCP tool aggregation upgrades (bundles, rename/description lock, tool search, per-user sign-in) |
| [../post-processor-egress-governance-plan.md](../post-processor-egress-governance-plan.md) | **FUTURE.** Owns egress (response) enforcement |
| [../a2a-missing-governance-checks.md](../a2a-missing-governance-checks.md) | Gap list for the `/a2a` door. The design's M0 closes these |

### Outside the repo (frozen copies, do not edit)

| Location | What it is |
|---|---|
| `~/Projects/WS Apps/intent AuthZ/WhiteSwan-Intent-Aware-Authorization-Approach.pdf` (source: `intent-authz-paper-src/WhiteSwan-Intent-Aware-Authorization-Approach.md`) | The 24-page approach paper sent to the CEO on 2026-10-16, which he may share with Netskope. External wording must stay consistent with it |
| `~/Projects/WS Apps/intent AuthZ/WhiteSwan-Intent-Aware-Authorization-Brief.pdf` (source: `intent-authz-paper-src/content-brief.md`) | The 11-page brief (2026-09-28). `WhiteSwan-Intent-Aware-Authorization.pdf` is the same file |
| `~/Projects/WS Apps/intent AuthZ/WhiteSwan-Intent-Aware-Authorization-Architecture.pdf` (source: `intent-authz-paper-src/content.md`) | The 29-page first paper (2026-09-27), replaced by the brief and then the approach paper |
| `~/Projects/WS Apps/intent AuthZ/intent-authz-sources/` | The original source texts S01–S05 (Reva, LangChain/SemIf, the CEO idea and Jev chat, Reva on Dogwood, Reva on Inference Hooks). Private, never commit. Restored 2026-11-28 |

---

## 3. Topics that appear in more than one doc (so they don't collide)

| Topic | Where it appears | Who owns it |
|---|---|---|
| Foundation fixes (real Cedar, admin auth, tenant from token, door parity) | Product brief FIX-NOW, design M0 | **Design M0** for intent work. The MVP skips them on purpose, and the MVP doc §5 says what that leaves open |
| "Outside content was read" flag vs post-processor provenance taint | Design §6.7; team note on post-processor taint (deferred) | **Different mechanisms, both stay.** Intent taint is set from tool labels at dispatch and only adds friction to later changes. Post-processor taint inherits data sensitivity for egress reporting |
| Tool-description poisoning | ntsk doc (upgrade 2, description lock); design §2.1/§3.2 (approved, hash-pinned tool labels) | **Design** for capture and decisions. The ntsk doc owns the admin rename/lock UI |
| `tools/list` trimmed per agent and per task | ntsk doc (small fix: `/stateless/mcp` not trimmed); design §5.5 (narrowing by task, M2), M0 door parity | **Design** |
| Machine-rooted chains (jobs, autonomous agents) | `autonomous-multiagent-nhi.md`; design §4 | **Design §4** (it cites the NHI doc) |
| Admin-set retention of the person's words | Design §15.5 F-1 | **Design** (future, needs a business/legal discussion) |

---

## 4. Decision timeline (user decisions)

| Date | Decision | Recorded in |
|---|---|---|
| 2026-09-01 | Intent authZ is the gap in our Netskope coverage (their Q15 "tighten or block by risk or intent" was answered "Partially") | Design §14.1 (Netskope Q15) |
| 2026-09-17 | Starting idea from a colleague, then the CEO: a light LLM in the customer's environment | Source S03 (private sources folder); verdict in design §14 |
| 2026-09-25 | Start the feature. Enterprise grade, research others first, no guessing, ground in the gateway first | Design §0 |
| 2026-09-26 | Pressure-test the CEO idea, then Jev, then the no-LLM path. Gateway changes are fine (for example capturing the full request text). Cover automated workflows too. The CEO idea may be dropped, but only with clear reasons | Design §0, §4, §14 |
| 2026-09-27 | D1–D8: one complete service; small local LLM for capture, no business dictionary; second opinion in the service; no hosted Jev; CEO verdict; Reva at a glance; decision notes; doc standards. Plus: runs in the customer's own environment; keep the person's words for now (admin retention = future F-1); admin work stays simple (three things); never use another tenant's policies when the tenant is missing | Design "What changed"; design rule 8 (§2.0) |
| 2026-09-27/28 | CEO papers: short, human voice, no build plan or testing notes | Paper sources |
| 2026-09-30 | Confirmed the model is chosen by testing several on-premise models side by side (the bake-off of D4). Add agent access reviews as a separate feature | Design §8.5, §15.6 |
| 2026-10-04 | The design is final. Stop going deeper and start building. The task service creates the task, and the existing token service seals it | This file |
| 2026-10-14 | The "small local model" is the same light LLM as in the design, not a second one | This file |
| 2026-10-16 | Approach paper for the CEO/Netskope: drop the build plan, testing and glossary sections, humanize, don't change the approach | Paper source |
| 2026-11-28 | Build a working, real (not fake) MVP first with no refactoring; go deeper once they like it. Keep the LLM. The current Cedar-like engine is enough for now (no cedar-java, no Dogwood yet). Demo from the user's Mac. Real test scenarios, not dummy or predicted results. This relaxes D1 ("one complete service") for the MVP only; the design stays the target | [intent-authz-mvp-poc.md](intent-authz-mvp-poc.md) |

---

## 5. Words to use

- **"Task", not "intent", in new APIs and screens.** Existing docs and APIs already use "intent" for the admin's plain-English policy description (for example policy generation "from an intent"). Calling the new thing a *task* avoids the clash.
- **The policy engine is "Cedar-style" (an in-house engine that reads a subset of Cedar syntax), not "Cedar".** The real Cedar library is the design's M0 step. Until it ships, don't say "Cedar-based" (design §15.4).
- Other claims to avoid: see design §15.4.

---

## 6. Open notes (not decided, not in the design yet)

1. **Real Cedar library vs our own engine.** The design's M0 swaps in cedar-java. An earlier team note records the user rejecting the AWS Cedar library in favour of the flexible in-house engine (design §15.3 item 1 left this open). Decide before the deeper build.
2. **Existing statements that need one line changed when the MVP ships.**
   - "How the WhiteSwan Agentic Gateway uses AI.pdf" says no model sits in the authorization path and request content never goes to a model. With the MVP, a local model reads the person's words but never decides. What stays true is "no model ever decides access".
   - The gateway documentation PDF says there is no outside service on the request path.
   - [../policy-engine-reference.md](../policy-engine-reference.md) and its PDF, `gateway doc.pdf` and the AI PDF call the engine "Cedar-based" and promise that one tenant's policies never decide another tenant's request. Design §6.3 found that a missing tenant evaluates every tenant's policies.
   - The product brief (§11.5, §12) says the foundation fixes come before intent authZ; the 2026-11-28 MVP runs ahead of them by decision (MVP doc §5).
   - Today the paper says the build starts with the foundation and moves to the official Cedar library first. If asked, the one-line update is: "the order changed: a working MVP comes first, on our Cedar-style engine; the official Cedar library comes with the deeper build."
3. **Compliance mapping.** Reva maps its decision records to EU AI Act / NIST AI RMF / ISO 42001 evidence (S01). Our design doesn't, nor does it link receipts to the existing SOC 2/SOX packs.
4. **A malicious person as the requester** isn't a row in the design's attacker model (§2.0). It's bounded only by "the task only narrows". Worth stating explicitly.
5. **Newer vendor claims** (Netskope Agent Action Control, Saviynt intent-aware runtime authorization): checked 2026-11-28. See [research/vendor-update-2026-11.md](research/vendor-update-2026-11.md). In short: neither shows an off-task read caught inside an allowed tool, or an approval that runs the exact action once. Position ours beside Netskope's action-risk floor, not against it.
6. **Earliest precedent:** the Dec 2025 MCP Security PRD had a third outcome, "CHALLENGE", in which the agent relayed the approver's id, a self-asserted approval. Our approvals must never work that way.
