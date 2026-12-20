# Generic intent engine: build plan

*Written 2026-12-11 and updated the same day with the ranked gaps, the intent setting and the demo plan. Status: **M0, M0b, M1, M2 and M3 built and pushed (2026-12-12 to 14).** From 2026-12-14 a feature counts as done only when it works in the gateway, on the dashboard and in the console together; section 19 is the build order, every step with its screens. It turns intent authZ from a finance-only MVP into one engine that any business can use. The gateway drafts each business's setup (a config pack) from MCP server sync and A2A agent cards, and an admin approves it like a policy. Built in the OG apps only (gateway, its dashboard, the console, the sample agents). Automated jobs (no person typing) are a later track.*

*How this was made: a first design run (2026-12-10, 19 milestones) was checked by a critic, then revised in a second run that grounded every product decision in real enterprise practice and was attacked by two critics: one walked a brand-new business (airport operations) through it, the other checked it against the code and real practice. A third run listed every gap in today's intent authZ, checked each one against the code (30 gaps: 15 confirmed as first written, 15 corrected), ranked them and said what each fix brings. Its plan changes are folded in. Ledgers are at the end. Raw run results: this session's workflow journals wf_8e8e5d0d-640, wf_7c62566b-a02 and wf_6b842cfe-464.*

*Why: [analysis/real-intent-authz.md](analysis/real-intent-authz.md) (definition, must-haves, the 12-10 code check and enterprise walk, build list §7).*

*How to read it: sections 1 to 4 are for everyone: what we fix first and why, the rules every answer comes from, and the demo and pilot. Sections 5 to 12 are the build detail. Section 13 explains each gap in plain words, with its evidence. Section 14 checks the plan against what a security review asks, section 15 lists what's left for after the plan, and sections 16 to 18 are the ledgers. Section 19 is the build order from 2026-12-14: every remaining step with its gateway, dashboard and console parts.*

**Path roots used below:** G = this repo (AzureAdWsIntegration); J = G/src/main/java/com/ws/wsAgenticSecurityGateway; R = G/src/main/resources; CON = ws-agentic-console; AG = a2a-sample-agents; DASH = ws-gateway-dashboard (all sibling folders of G); D = G/docs/features/intent-authz. `M#` = milestone, `RC#` = required change from the first critic, `#N` = gap N in section 2.

## 1. In plain words

Yes, intent checks will work like the rest of the gateway. Connect a tool server (MCP) or an agent and the gateway reads the tools or the agent's description card and drafts the setup; an admin approves it in the dashboard, like a policy. Finance and a small support-refunds test use the same path, with no per-business code.

The three files only save and ship that setup: labels (what each tool and input means), the config pack (people's words, request shapes, card wording, limits) and relations (how record numbers link in trusted system data). The live copy is in the gateway's database.

Labelling isn't left to an AI. The gateway first reads what servers declare (names, descriptions, input formats, hints); the local model only fills blanks at setup, never while a request is decided. The stricter answer wins and a person approves; a new or changed tool is blocked or asked about until then.

Every tool call, prompt and resource (templates and plain resources alike) is checked value by value. When one agent hands work to another, each step it takes through the gateway is checked; if it can also act outside the gateway, you first see the exact message on a card.

Approvals follow how banks and enterprise tools work, so there's nothing to pick: each order or refund gets its own card and sign-in, large ones a second approver, and the gateway runs the approved step once.

Automated jobs come later. Work stays in the gateway, its dashboard, the console and the sample agents; the finance demo and tests stay green throughout.

The build starts with a safety net and the intent setting: Off, Watch only and On, switched live from the dashboard, with a report for any run (M0, M0b). Next come the leaks that can let a wrong step run without anyone seeing it (the P0 gaps in section 2). After that comes the work that makes intent useful beyond finance.

## 2. What to fix first: the ranked gaps

We checked today's intent authZ against the code and found 30 gaps. Each is ranked by what it can cause, and each says what fixing it brings. This list says what matters most. The build order is in section 10, and section 13 explains each gap in plain words, with the evidence.

**Words used here.**

- **Request:** what the person asked for in one message, as the gateway understood it.
- **Reader:** the small AI model, running on the customer's own machine, that reads the message and writes down the request: which companies, which action, how much. Engineers call this step capture.
- **Step:** one thing an agent does through the gateway: a tool call, a look-up, or a handover to another agent.
- **Card:** an approval card in the console. The person sees the exact step and says yes or no.
- **Label:** the gateway's note on a tool: what it does (read, change, send) and what each input means (target, amount, recipient).
- **Outside content:** text the agents read from tools, web pages, tickets or other agents, as opposed to words the person typed.
- **Config pack:** one business's setup: the words its people use, the kinds of things they name, its limits and its card wording.
- **Sealed request:** the gateway's tamper-proof copy of the request. It travels with every step, so nobody can change it on the way.
- **Door:** a way into the gateway: the console where people type, the door agents use to call each other, or the side door for direct tool calls.
- **Customer (tenant):** one company using the gateway, with its own setup and its own admins.

**The nine must-haves** of real intent authZ: 1) from the person, 2) per request, 3) can't change on the way, 4) every action checked, 5) checks the content, 6) can't be talked out of it, 7) asks when unsure, 8) ends with the request, 9) explains itself. **The same-permission test:** keep the agent, the tool and the permissions the same and change only the request. The decision should follow the request.

**Priorities.**

- **P0, fix first:** a wrong step can run without anyone seeing it, words that aren't the person's can widen the request, a check can be skipped, or something we say in the demo isn't true.
- **P1, needed beyond finance:** outside finance the decision doesn't follow the request, honest work is blocked often enough that people would switch intent off, or a security review would reject it.
- **P2, after that:** scale, polish and fewer cards.
- **Later, on purpose:** automated jobs.

Within a tier, a gap ranks higher when its fix moves more must-haves, when other fixes depend on it, and when it's smaller.

| # | Gap | Priority | What fixing it brings | Fixed in | After the plan |
|---|---|---|---|---|---|
| 1 | The reader misses "don't", "only if", pairs and the right company | P0 | "Don't sell yet" is respected, and a name can't quietly become another company | M9b, M12, M14, M17 | Other languages |
| 2 | Handovers between agents aren't checked or narrowed | P0 | An agent can't hand another agent more than the person asked for | M4, M8, M15 | Message fields we can check |
| 3 | Anyone who can reach the gateway can change what intent trusts | P0 | Every change to keys, servers, policies and facts has a signed-in admin behind it | M0b, M4, M5 | |
| 4 | Requests widen by themselves | P0 | No silent extra look-ups; more companies come through one "Add?" card | M1, M10 | |
| 5 | Old requests stay alive | P0 | When the person moves on, the old request's allowance ends | M1, M5, M11 | |
| 6 | Few tools carry labels | P0 | Every granted tool has a reviewed label, and a planted "forward" is refused | M1, M3 to M5, M14 | |
| 7 | Most inputs aren't checked, and nothing follows read data into a send | P0 | "Apple's price" and "top movers" decide differently | M1, M14 | Tracking where read data goes |
| 8 | Pasted text counts as typed | P0 | Pasted text informs the agent but never decides | M11, M12 | Words signed by the person |
| 9 | Reading outside content changes no rule, and part of some tools' answers is dropped | P0 | Text from outside, errors included, always triggers the stricter checks | M1, M2, M15 | |
| 10 | A changed tool or agent card keeps its approval | P0 | A changed tool is blocked or asks until it's re-approved | M2 to M5 | MCP library upgrade |
| 11 | Policy facts can be missing or overridden | P0 | A policy the engine can't check fails when it's saved | M1, M6 | |
| 12 | Drafting and approving a setup has open holes | P0 | Fast setup without a silent wrong-label hole | M4, M5, M13 | |
| 13 | Requests come only from our console, the words aren't signed, and side doors check less | P1 | The same checks at every door, ready for more front doors | M5, M6, M11 | Other front doors; signed words |
| 14 | Only stock requests are understood | P1 | "Refund order 42 up to $50" fixes the order and the amount in the request | M6, M8, M9, M12, M13, M19 | Other languages |
| 15 | Only tool calls can wait for a yes | P1 | Skills, prompts and resources wait for a yes, and the outcome comes back | M10, M15 | |
| 16 | Money limits are dropped | P1 | "Up to $100" becomes a ceiling the gateway enforces | M9, M18 | |
| 17 | Approval sign-ins aren't tied to the card or checked for strength | P1 | Each money yes is its own strong sign-in, tied to that card | M16 | Amount and payee on the sign-in screen |
| 18 | Record numbers can't be handled | P1 | Agents act on record numbers only when traced to the person's words | M8, M9, M17 | |
| 19 | Follow-ups lose their context | P1 | "Buy 10 of it" works without leaking scope forward | M11, M21 | |
| 20 | Sends go only to "me" or one email, and are refused instead of asked | P1 | Sends to other people can be approved with exact values | M14, M15, M17, M21 | Other languages |
| 21 | Keys, stored words and logs are demo-grade | P1 | Secrets and people's words sit behind a key the customer controls | M7b | Retention (parked) |
| 22 | Decision and approval records can be lost or edited unseen | P1 | Every decision and every yes can be shown to an auditor, complete | M7, M7b, M16 | |
| 23 | Reasons and cards speak finance only | P1 | Every reason and card reads in the business's own words | M7, M19 | Other languages |
| 24 | The person approves alone | P1 | High-risk steps need two people | M16 | |
| 25 | Proof is thin: no automatic test runs and no repeatable numbers | P1 | Claims become numbers from a repeatable run | M0, M20 | The cloud run |
| 26 | One gateway copy: request state in memory, one model slot | P2 | Intent holds up under load and across restarts | M11, M15, M18 | A pool of model servers |
| 27 | Too many cards, and the person never confirms what was understood | P2 | About one card per consequential request | M12, M21, M22 | |
| 28 | A held step on the agent's own credentials can never run | P2 | Approved steps run as the person | M15 (honest refusal) | Running as the person |
| 29 | One global switch, no watch-only mode | P2 | Intent can be watched before it blocks anything | M0b, M6 | |
| Later | Automated jobs have no request | Later | Checked against a standing mandate an admin approves | Own track | |

**Build order isn't rank order.** Gap #29, the watch-only setting, is built second (M0b) because the demo and every pilot need it. The "Fixed in" column names the main milestones; section 13 lists every milestone that touches each gap. Gaps 4, 5, 6, 8, 14, 15, 16 and 18 are the eight in the partner update (its gaps 3, 8, 2, 4, 1, 7, 6 and 5), here in plainer titles. An empty "After the plan" cell means the plan covers the whole fix.

## 3. The rules every answer comes from

People will always have new questions about intent authZ, so we don't try to pre-write an answer for each one. The system follows six firm rules everywhere. Most questions, even ones we've never heard, are answered by one of them, and each rule has something we can show. Some rules still leak today; the last column names the gaps that are those leaks.

| Rule | What it means in practice | How we show it | Where it still leaks |
|---|---|---|---|
| **1. Only the person's own words give permission.** | Agents, web pages, tool results and pasted text can never add to what the person asked. | A planted "buy 1000 TSLA" line in a news item (a scripted attack): the order doesn't run on its own; it stops at a card that says nobody asked for it. | #1, #2, #8, #9, #13 |
| **2. Every step is checked against the request, wherever it comes from.** | Tool calls, look-ups and handovers between agents all go through the same check. | Same agent, same tool, same permissions: in a Tesla request a Ford look-up is blocked; switch intent off and it goes through. | #2, #6, #7, #11, #13 |
| **3. Anything unknown gets the strictest answer.** | A tool nobody reviewed, a request the reader couldn't read, or a tool that changed is blocked, or the person is asked. | A tool nobody reviewed never runs on its own: it's refused or stops at a card. | #4, #6, #10, #11, #12 |
| **4. Risky steps wait for the person and run exactly once.** | Orders, payments, sends, deletes and permission changes need the person's yes; the gateway then runs that exact step once. | "Buy 10 MSFT" waits for the person; the same order flipped to sell, or for 500 shares, is blocked; a yes needs a sign-in no more than 5 minutes old and runs once. | #15, #16, #17, #24, #28 |
| **5. Permission ends when the request ends.** | When the person moves on, what they allowed for the last request stops working. | A request ends when it expires, when the person presses Stop (while it runs, on the request box, or on a card), or when an agent keeps retrying a refused step or keeps making steps that are refused. From M11 a new message ends the earlier request. | #5 |
| **6. Every decision explains itself.** | Each step has a plain reason that the person and the admin can read. | The person's own view of each request in the console: every step checked, with its reason. | #22, #23 |

**Honest "not yet" answers**

- **People who type into ChatGPT, Copilot or Claude instead of our console.** The gateway needs the person's own words, and today only our console sends them (#13). This needs its own design after the plan. The most realistic route is Netskope's proxy, which already inspects what goes to AI apps. The hard parts are matching each prompt to the agent steps it starts, taking only what the person typed, and apps the proxy can't read inside. *(Marked: revisit when the plan is done.)*
- **Goals like "prepare my board summary".** We don't let AI decide what a goal allows. A multi-step request gets a plan card that the person confirms (M21). That's on purpose: rules decide, never AI. *(Marked: revisit when the plan is done.)*
- **Automated jobs, with no person typing.** A separate track, later. Until then they stay blocked while intent is on.
- **Tracking where data goes after it's read.** Its own feature after the plan. Meanwhile the plan blocks the most common leak, sending data to someone the person didn't name, and scans free-text inputs for addresses and amounts the request lacks (M14).
- **The proof numbers on the cloud setup.** Run when the engine is deployed there.

**Where the "it's just access control" critique bites us** (analysis §4), and what happens to each point:

| # | Where it bites | What we'll do | When |
|---|---|---|---|
| 1 | We understand companies, buy, sell, send, amounts and recipients, but not goals | A plan card the person confirms; AI never decides | In the plan (M21) |
| 2 | One business, with tools labelled by hand | Labels are drafted when a tool connects, and an admin approves them | In the plan (M2 to M5, M14) |
| 3 | Messages between agents aren't understood | Now: a card showing the exact message, and a scan for values the request lacks. Later: messages with fields we can check | Card and scan in the plan (M4, M8, M15); fields after the plan |
| 4 | One message at a time: "buy 10 of it" loses its context | Follow-ups in the same chat carry over, and a follow-up order is confirmed again | In the plan (M11, M21) |
| 5 | No tracking of where data goes after it's read | Its own feature; meanwhile the plan blocks sends to people the person didn't name | After the plan |
| 6 | Thin proof | Numbers from the gateway's own records, plus an outside attack set and attacks that adapt | In the plan (M0, M0b, M20) |
| 7 | Only works through our console | Its own design, most likely through Netskope's proxy, plus vendor hooks where they exist | After the plan |
| 8 | Not tested end to end in the cloud | Run the same proof numbers there | When the engine is deployed |

## 4. Demo, testing and pilot

**Demo day shows two things.**

1. **Intent on vs off, live.** The same kind of request is run with intent On and again with it Off or in Watch only, and the two run reports are shown side by side.
2. **"Will it work on our work?"** We answer it with a pilot, described below.

**The intent setting (new, M0b).** One setting in the dashboard with three states:

- **Off:** the gateway decides exactly as it did before intent existed. It doesn't read the request.
- **Watch only:** the person sees exactly what Off shows and nothing is blocked for intent, but the gateway still reads the request and records what it would have done at every step, marked "not enforced".
- **On:** intent checks are enforced.

A change applies from the next step, with no restart and no new sign-in for people using the console. Only a signed-in admin can change it, and every change is recorded: who, when, and from what to what. The settings file keeps only the starting value. Microsoft's sign-in policies use the same three states (On, Off and Report-only).

**Run reports.** After any run, the gateway builds a report from its own records of what was actually typed and done: the request, every step, what was decided and why. Nothing is scripted, so any prompt works, whether we type it or the audience does. In Watch only, the report marks each step intent would have stopped, for example "this went through, but you never asked for it". With intent fully Off the gateway doesn't read the request, so that report can only list what happened. That's why the side-by-side works best with On and Watch only.

**Testing before demo day.** Once M0b is in, we write and run the test cases ourselves, the way an outside tester would, without asking the customer for theirs: realistic finance cases (honest requests, tricky ones and attacks), run on the live setup in all three states. We show only what passes. Anything that fails goes into the ranked gaps with an honest answer.

**Reports for us only.** A "before" report card on today's finance setup (M0) and an "after" one once the gaps are fixed, with exactly the same tests and an intent-off column in both. Each card prints a fingerprint of its requests and of the agents' test behaviour, and pairs two runs only when theirs match, so "the same tests" can be checked. We don't show progress on demo day; the numbers stay ready in case someone asks how we know it works beyond the demo.

**The pilot, when a customer starts.**

1. **Watch first.** For a week or two, intent runs in Watch only on their real work and lists what it would have blocked. Their team marks each one as a real catch or a mistake. During the pilot their people type into our console, because the gateway needs the person's own words.
2. **Test on their examples.** Their team writes 30 to 50 real requests from their work. The proof step builds the rest automatically: each request again with a different target, where the decision should flip, and our attack types planted in their own content, like a ticket, an email or a document (M20).
3. **Pilot report card.** Numbers from the gateway's own records: how often the decision followed the request, how many attacks it stopped, how often it blocked honest work by mistake, cards per request, how long their admin spent on setup, and speed (M20).

Then they switch it on in stages, one door or team at a time (M6), starting where Watch only showed the fewest mistakes.

## 5. What changed from the first design

- Handovers: agents marked as acting only through the gateway aren't held, since every step they cause is checked; others get a card showing the exact message (M4, M8, M15).
- 'Tell the crew' sends (the server picks the audience), a role order and one-clause matching, so two gate moves can't be swapped (M9, M12-M14).
- Every tool change returns to review; until every input has a role, any input change blocks the tool (M4, M5, M14).
- Approved handovers run 120 seconds from approval; Continue becomes 'Finish the answer', served from stored results; second approvers get a console queue that waits hours; money sign-ins are bound to their card, PSD2 as the model only (M10, M15, M16).
- Shared-database tests can't write setup data, the finance order is flagged rather than refused, and admin writes need a signed-in admin (M2, M5, M6).
- Drafting: absent hints are no signal, HIGH needs a signal the server doesn't write, description money words only add a chip, cross-server kind merges, separator-blind record numbers, nightly re-fetch, starter checks (M4, M8, M13).
- Also: pins of each definition as the gateway reads it, structured results, conforming output schemas, resource templates, IME as typed, console skills from the gateway, low risk the only card-free tier (M2-M22).

**Added 2026-12-11 (third run: the ranked gaps).**

- New M0b: the intent setting (Off, Watch only, On) with run reports, right after M0, because the demo and every pilot need it.
- New M7b: keys from a vault or KMS, and records an auditor can trust. New M9b: "don't", "only if" and questions, moved up from M12.
- M0 adds the "before" report card and CI; M20 adds the pilot pieces, an outside attack set and attacks that adapt.
- The admin sign-in arrives in M0b and covers M4's setup API from its first day; M5 extends it to every admin and tool-server call, reads included.
- M1 caps every open request, adds a Stop button and an end after repeated refusals, and closes the policy-fact holes.
- Handovers to marked agents are scanned (M8), each hop is narrowed (M15), and the trusted-server mark needs two admins (M4).
- Also: labels tied to the server address (M3), card signatures (M4), preview labels and wording-only changes (M5), the same checks at every door (M6), durable request state (M11, M15, M18), a scope rule for reads with no target (M14), sign-in strength and backup approvers (M16), caps per period, payee and currency (M18).

## 6. Decisions and their real-world basis

Product behaviour is decided by real enterprise practice, so there are no options to pick from.

**Who produces the setup.** The gateway drafts all three from MCP sync and A2A card fetch; an admin approves them like a policy. The live copy is the per-tenant store; files are only export, import (as drafts) and shipping. Finance ships as a tuned reference pack the dev seed approves.

*Basis:* AWS IAM Access Analyzer drafts policies for review; Cloudflare API Shield reviews learned schemas before enforcing.

**How labelling works.** Declared signals first; the local model fills only blanks at sync time; strictest wins; an admin approves once. Absent hints are no signal; HIGH needs a signal the server doesn't write; money, delete and privilege flags come only from names and typed inputs. No AI runs when a request is decided.

*Basis:* MCP 2025-11-25: clients MUST treat annotations as untrusted unless from trusted servers; Purview sensitive-info types pair evidence with confidence.

**New, unapproved or changed tools.** Unknown = change plus send, high risk: denied unless a send was asked, then carded with every value retyped. Every change goes back to review; until every input has a role (M14) a changed tool is unknown, then a change adding only an optional input asks when that input is used. Lists and cards are re-fetched nightly; a new card signature or key sends skills back.

*Basis:* MCP-Scan pins tool definitions against rug pulls; Chrome disables an updated extension that wants new permissions until the user accepts.

A wording-only change keeps the tool working: agents still get the approved wording until the new text is approved (M5). Labels are tied to the server's address, so a repointed server goes back to review (M3).

**Who may approve setup changes.** A signed-in gateway admin (the intent setting from M0b, the setup API from M4, every admin call from M5). Looser than the draft needs a typed reason; loosening money, send or privilege, marking an agent as acting only through the gateway, or setting the trusted-server mark also needs a second admin, so a one-admin tenant keeps the stricter setting. Re-drafts never overwrite approved fields; caps, thresholds and approver groups are typed, never drafted.

*Basis:* SOX IT general controls (attributable approval, segregation of duties); Purview asks a justification to lower a label; GitHub environments can block self-review.

**The intent setting.** Each tenant has one setting: Off, Watch only or On, and from M6 one per door. Watch only runs every check and records what On would have done, without blocking anything. Only a signed-in admin can change it, every change is recorded, and it applies from the next step with no restart. The settings file only seeds the first state.

*Basis:* Microsoft Entra Conditional Access policies are On, Off or Report-only; Amazon Bedrock AgentCore Policy has log-only and enforce modes.

**Agent handovers (the A2A leg).** A skill that passes work to another agent is a handover. If an admin marked that agent as acting only through the gateway, it isn't held: the request travels with it and every step it causes is checked. Otherwise a card shows the exact message, with record numbers, addresses and amounts the request lacks retyped; the called agent's calls skip a second card only if their values equal the card's, once. An agent acting on its own credentials still decides inside itself. Handovers to marked agents are scanned too: an address the request lacks is refused (M8), and from M9 an amount too. Each hop carries only the request values its handover names (M15).

*Basis:* A2A skills declare no input schema, so free text is all a gateway sees; MCP says to show tool inputs to the user before calling.

**Record numbers the person never typed.** Relations come only from pinned output schemas. Every field counts as end-user-written until an admin marks it system-written; such fields (CC lists, free-text emails) never supply a send recipient or a change target. Reads the gateway runs itself pass admin policy, the budget and the audit.

*Basis:* MCP: structured results must conform to the outputSchema and clients should validate them.

**A newer message in the same conversation.** Same person, door and conversation: the old request's later steps are refused; finished steps stand; its exact-action cards stay answerable until expiry; open-ended cards close as 'No longer needed'; a newer card for the same action and target replaces the older. Door setting: 'End earlier steps' (default) or 'One request at a time'. Never queued, LangGraph's default: queued steps would run under a request the person replaced.

*Basis:* LangGraph double-texting (reject, enqueue by default, interrupt, rollback); GitHub Actions concurrency cancels the older pending run.

**Sign-in when answering a card.** Labels carry a risk tier: low (a change an admin marked low), medium (other changes), high (money, send, delete, permission or contact changes, unreviewed tools). Money: a sign-in started from that card with its one-time challenge, after the card appeared, at most 5 minutes old, used once; amount and payee retyped. High and medium: a sign-in at most 5 minutes old. Low, reads, Decline, Stop: the session. Money and high cards also need the sign-in strength the admin sets for their tier, and how the person signed in is kept with the answer (M16).

*Basis:* Entra 'every time' sign-in (5 minutes of clock skew); RFC 9470 step-up; the OIDC nonce binds a token to one sign-in; modelled on PSD2 RTS Art 5 dynamic linking, not a PSD2 claim.

**Second approver.** Above an amount an admin sets per action, a second person from the action's IdP group approves on their own card-bound sign-in, never the requester. Such cards wait up to an admin-set time (default 8 hours) under 'Waiting for you' in the console's approvals page; the gateway then runs the action itself, so no agent token waits. An admin can also require a second approver for high-risk changes with no money. Approvers are notified; if nobody answers in time, the card expires and the requester is told.

*Basis:* Maker-checker in payment operations; dual control (FFIEC); GitHub environments: required reviewers, no self-approval, waits up to 30 days.

**Orders, refunds and skipping cards.** Every money step gets its own card when it runs; only a batch card groups items. Money never runs card-free from chat; a standing mandate in the automated-jobs track is the only card-free money path. Last, exact typed low-risk changes the person confirmed may skip a card, off until an admin enables it per door, and never once the request has read outside content (M15).

*Basis:* AP2: a present person approves each purchase, open mandates only when absent; Open Banking VRP caps standing payments.

**Who runs an approved action.** The gateway runs the exact sealed action once: a card is approvable only before it expires, then a token with the approved values lives 120 seconds from that moment. Steps an approved handover causes are checked against that run, limited to the card's values once plus reads already in the request. Agents never get a token to run it later; nothing is renewed. A held step that carried the agent's own credentials is refused with a plain reason until running approved steps as the person is designed (section 15).

*Basis:* CIBA keeps the wait (expires_in) apart from tokens issued after approval; OAuth Transaction Tokens (IETF draft) are short-lived and keep their context.

**Results and waiting times.** Callers are answered at once (a waiting handle in tool results, an auth-required A2A task the same agent polls on its own workload credential, a ref in prompt and resource errors); no thread waits. The person sees the outcome on the card and in chat via 'Finish the answer', served from stored results. Outcomes are kept in the database and shared across gateway copies; an agent that registered for a push gets one, others poll (M15). Cards wait 10 minutes, outcomes 2 more.

*Basis:* CIBA poll mode; A2A auth-required with tasks/get; Stripe returns the stored result for a repeated idempotency key.

**Automated jobs.** A later track. Each request keeps a source slot (person now, automated job reserved); runs with no person stay blocked while intent is on.

*Basis:* Entra Agent ID: no OBO when no signed-in user started the work; AP2 covers the absent person with separate open mandates.

## 7. How config packs are drafted

Three parts, live per tenant in the gateway database. labels.json: per tool, skill, prompt and resource template, its effect (read, change, send, handover; money, delete, privilege), risk tier, outside content, each input's role, output fields and the approved pin. pack.json, per front door: kinds people name (shape, words, separators to ignore), actions with cue words, audience words, request forms (target is, amount at most, quantity exactly, new value for its target, recipient as typed, notify an audience about a target), wording, lower limits and admin-typed settings (caps, second-approver amounts, groups, waits). relations.json: which tool returns which kind in which output field, who writes it, name-to-id resolvers, ownership links. Drafting runs on MCP connect and list changes, A2A card fetch, 'check again' and nightly, for what changed: labels (M4-M5), then kinds from every value role with cross-server 'same kind?' proposals, actions, forms and wording (M13), then relations (M17). Approving a pack generates starter capture checks, written from sources outside the pack, and shows their pass rate; a door can't go live below its pass bar (M13). Nothing applies until an admin approves it.

## 8. How labelling works

1) Keep what was declared (title, description, input and output schemas, MCP hints, skill tags, examples, modes and security); pin each definition as the gateway reads it, in RFC 8785 form with a format tag (M2). 2) Deterministic signals: verbs from names and descriptions (get, list, search = read; create, update, set, assign, move, cancel = change; send, email, notify, post, reply, share = send); delete, money and privilege flags (delete, purge; refund, charge, payment; grant, role, password) only from tool and input names and typed amount or currency inputs; in a description those words add an evidence chip. Absent hints are no signal; present hints only tighten. Input roles from names, formats, enums and examples. 3) The local model fills only blanks at sync time, quoting the tool's text (checked in code). 4) Strictest wins; input roles rank recipient or destination, amount, new value, target, scope, query, payload; disagreeing signals go to 'needs your answer'. HIGH = agreeing signals including one the server doesn't write (exact reference pin, or the trusted-server mark, which needs a second admin); MEDIUM = server-written signals agree; LOW = one signal or model only. 5) Skills: read, change, send or handover; every label gets a risk tier any admin may raise. 6) An admin approves once; unapproved or changed means change plus send, except a wording-only change, which keeps the tool working with the approved wording. A new label can run as a preview first, deciding nothing until approved (M5).

## 9. How approvals work

1) Hold: the exact call, card class, second-approver amount and group are sealed; the caller is answered at once. 2) Card: the action, the values that matter, which assistant asked and from which message, and the expiry (10 minutes, or the admin's wait for second approvers); a held skill shows the exact message with values outside the request flagged. 3) Answer by tier: money needs a sign-in started from that card (one-time challenge, after the card appeared, at most 5 minutes old, used once) with amount and payee retyped, plus a second approver from the group above the admin's amount, never the requester; high and medium need a sign-in at most 5 minutes old; money and high cards also need the sign-in strength set for their tier (M16); low, reads, Decline and Stop the session. 4) Run: the gateway claims the hold before expiry, re-checks, mints a 120-second token with the approved values and runs the call once; a replayed handover's steps are checked against that run; an approved prompt or resource read joins the request. 5) Result: on the card and in chat via 'Finish the answer'; the asking agent may collect it once with its own credential. 6) A newer message stops the old request's later steps; its exact cards stay answerable.

## 10. Milestones

Every milestone ends with the finance demo and `mvn test` (including test-compile) green, a plain per-piece summary, and the features doc updated. Each piece is committed and pushed once its review is clean. From 2026-12-14 the milestones are built as the steps of section 19, each shipping its dashboard and console screens. The last column lists the gaps from section 2 that each milestone fixes, fully or in part.

| # | Milestone | Effort | Done when | Fixes gaps |
|---|---|---|---|---|
| M0 | Safety net, "before" report card, CI | M | Golden net, fact contract and ratchet in place; the "before" report card saved; CI green on all four repos. | 11, 14, 25 |
| M0b | The intent setting: Off, Watch only, On, with run reports | L | An admin flips the setting live during the finance demo with no restart; every run's report matches the gateway's records. | 3, 25, 29 |
| M1 | Close the cheap leaks | L | Finance demo unchanged; coverage report empty for demo profiles. | 4, 5, 6, 7, 9, 11, 18, 26, 27 |
| M2 | Keep what servers and agents declare; pin every capability | L | All 137 tools (133 Alpha Vantage, 4 broker), both server declarations, 4 skills and 4 agent cards pinned and unchanged across two restarts and a reconnect, every listing after a restart applied; the broker's three check tools record one conforming, one wrong and one missing structured result. | 6, 9, 10 |
| M3 | Approved label store; finance reference labels | M | Finance demo identical with labels from the store. | 3, 6, 10 |
| M4 | Label drafter, handovers and review API | L | All 133 Alpha Vantage tools drafted; nothing applies before approval; finance demo identical. | 2, 3, 6, 7, 10, 12 |
| M5 | Admin sign-in everywhere, Intent setup page, drift enforced | L | A changed finance tool is blocked or asks until re-approved; no admin or tool-server route answers without a sign-in (in the WS backend, its own sign-in; the gateway's own admin sign-in is parked, section 19.5). | 3, 5, 6, 7, 9, 10, 12, 13, 26 |
| M6 | Packs and doors in the same store; finance pack 1 | M | The pdp package no longer imports intent; every door runs the same checks. | 11, 13, 14, 16, 29 |
| M7 | Reason codes, pack wording, screens show server text | L | Same words on every screen (the user checks by eye); ratchet down. | 13, 17, 22, 23 |
| M7b | Keys and records an auditor can trust | L | No intent decision or answer can be lost or edited unseen; no built-in key left in the code. | 21, 22 |
| M8 | Kinds, budgets and lifetimes from the pack | M | Golden net identical; no finance shape or limit left in engine Java. | 2, 7, 14, 18, 23 |
| M9 | Request v2 and seal v2 | L | Finance demo runs on v2. | 1, 2, 4, 13, 14, 16, 18, 20, 21 |
| M9b | "Don't", "only if" and questions | M | Plain requests unchanged; negation, question and condition cases pass on the live reader. | 1 |
| M10 | Add cards, grants and 'Finish the answer' | L | 'Apple vs peers' gives one grouped Add card, and 'Finish the answer' completes it. | 1, 4, 9, 15, 18, 26, 27 |
| M11 | The person's turn: conversation, pasted text, newer message | L | Paste attack held or denied; typed requests and chips behave as before (the user checks the composer). | 5, 8, 13, 19, 26 |
| M12 | Generated capture form and rules v2 | L | Finance demo green on the generated form; Java ratchet at zero. | 1, 8, 14, 16, 18, 20, 23, 26, 27 |
| M13 | Pack drafter: kinds, actions, audiences, forms, starter checks | L | The finance capture gate still passes on the re-exported pack. | 12, 14, 20 |
| M14 | Labels v2: closed world for every step type | L | Approved Alpha Vantage tools need no unreviewed-tool cards. | 1, 5, 6, 7, 9, 10, 16, 20, 27 |
| M15 | Hold any step; approve once at the gateway; hand the outcome back | L | An agent-to-agent refund waits for the person, runs once after approval, and the person sees the result. | 2, 6, 7, 9, 15, 20, 24, 26, 28 |
| M16 | Approvals that match the risk; second approvers | L | The finance order card needs its own sign-in; the demo is otherwise unchanged. | 17, 22, 24 |
| M17 | Binding and relations | L | The synthetic relation binds end to end; finance unchanged. | 1, 7, 9, 18, 20 |
| M18 | Durable totals, ceilings and request state | M | Totals and request state survive a restart and agree across two gateway copies. | 5, 9, 14, 16, 26 |
| M19 | Support refunds, the real way | L | Support runs end to end with zero engine change; every reason and card reads in support words; finance still green. | 12, 14, 18, 20, 23, 25 |
| M20 | Proof harness, numbers and pilot pieces | M | 100% of pairs flip; 0 silent wrong actions; under 5% honest steps blocked; at most 1 card per consequential request; 1.0 model calls per message; added p95 under 50 ms per hop; zero under-labels. | 12, 17, 25, 26, 27 |
| M21 | Asks that fit real work | M | At most 1 card per consequential request on the benign set. | 19, 20, 27 |
| M22 | Fewer cards for exact low-risk steps (last) | M | Proof still at 0 silent wrong actions. | 12, 27 |

### M0. Safety net, "before" report card, CI

**Scope.** Test builders for the positional task records (TaskSpec, TaskEnvelope, TaskSlot, TaskTarget). A finance golden net (decision, rule, reason text, card and hold per current scenario) in plain JUnit with in-memory stores like GovernedFlowCharacterizationTest; no test boots intent on the shared dev database (the pom has no H2 or Testcontainers). A versioned contract over every fact name (IntentFacts.java:18-76). A token-aware neutrality ratchet whose baseline only falls: the test holds the code to the baseline file by file, and CI fails a push when a word's total in the baseline is higher than at the merge base with the default branch, at the previous push or in the baseline's first version; a word that must stay goes in the allow file. TaskSummary and TaskViewService tests. CI: a GitHub Actions workflow in each of the four repos runs the unit tests and the golden net on every push; the gateway's has no concurrency group, so no run is cancelled for a newer push, and it runs its CI scripts' self-tests first and checks at the end that the safety-net tests really ran, while the self-tests and one gateway test check the workflow still runs each of these; tests that boot the whole gateway join later, on a throwaway database. Doc fixes: the validator version; the A2A claim in the analysis; the analysis's "ends with the request: yes" (§3) corrected, since a request ends only on expiry, the loop limit or Stop; and §6 says its walk-through assumed labels.

**Added 2026-12-11: the "before" report card.** A labelled finance scenario set, written the way an outside tester would (honest, tricky and attack requests, each with its expected outcome), and a small runner built on AG/demo_tools (scenarios.py and readout.py already read the gateway's records) that drives the console and gateway and reads only the gateway's own records. It runs once with intent on and once with it off (today's switch needs a restart) and saves the "before" numbers: how often the decision follows the request, attacks stopped, honest steps blocked by mistake, cards per request, and capture time. The numbers are for us, not for customers. M0b reuses the set for its demo checks, and M20 grows it. Requests that name no company run with an advisor test behaviour that picks the companies itself, as real research agents do (its normal instructions ask the person which ones, so nothing would be measured); that is what M1's cap on open requests changes.

**Files.** Roots: G=/Users/amitprakash/Projects/WS Apps/AzureAdWsIntegration, J=G/src/main/java/com/ws/wsAgenticSecurityGateway, R=G/src/main/resources, T=G/src/test/java/com/ws/wsAgenticSecurityGateway, TR=G/src/test/resources, DOC=G/docs/features/intent-authz; CON, DASH, AG = G's sibling folders ws-agentic-console, ws-gateway-dashboard, a2a-sample-agents; T/intent/{support/TaskFixtures, golden/FinanceGoldenNetTest, guard/NeutralityRatchetTest, contract/IntentFactContractTest, service/TaskSummaryTest, service/TaskViewServiceTest}.java (new); DOC/{intent-authz-mvp-poc, analysis/real-intent-authz, intent-authz-mvp-features}.md; AG/demo_tools/{report_card, report_card_scenarios}.py (new), AG/{agent_modes, mode_hooks}.py and AG/demo_tools/scenarios.py (the open-picks advisor behaviour); .github/workflows/ci.yml in G, CON, DASH and AG (new)

**Tests.**
- Golden net byte-stable across runs; the ratchet fails when a count rises, and CI's check fails a push whose baseline totals are higher than at the merge base, the previous push or the first version (self-tests on throwaway git repos run in CI); the contract fails on an unversioned rename or property change, the reason's "on task" word and length limit included
- The report card's numbers match the gateway's records for every scenario; CI goes red on a failing test, and when a safety-net check didn't run

**Done when.** The golden net, fact contract and ratchet are in place; the "before" report card is saved; CI is green on all four repos; the finance demo and mvn test (with test-compile) are green. From here every milestone ends that way, and the user commits.

**What people see.** Nothing.

**Status (2026-12-12).** Built and checked on this Mac, including a live run of the finance requests on the final code, which gave the same verdict as the "before" run on every request judged in both. CI's first runs on GitHub, in all four repos, passed the same day.

*Fixes gaps: #11, #14, #25. Folds in: RC12, RC13, RC21, old feas. 10, 11, FE-S11, gap-list change 12. Effort: M.*

### M0b. The intent setting: Off, Watch only, On, with run reports

**Scope.** 1) One intent setting per tenant with three states, Off, Watch only and On. It is stored in the gateway database with a full change history (who, when, from, to, reason); the latest recorded change is what the gateway enforces. The settings file only gives the starting state (ws.gateway.intent.starting-mode, with ws.gateway.intent.enabled as the fallback). One IntentModeService keeps the states in memory, refreshes them every 5 seconds and updates at once on a change. Every step reads its state once, from memory, when it starts. The 15 switch reads become reads of the step's state or plain startup work. The intent beans always load (IntentEnabledCondition goes), so a change needs no restart and no new console sign-in. 2) Watch only: capture, sealing, counters and every check run as in On. Each step records the decision On would have made, with its rule, reason and the time it took, marked "not enforced". The step itself gets Off's decision: no new holds or cards and no intent refusals. Cards follow Off's rules too: a request's first Watch only step withdraws its waiting cards, with the same reason Off gives. A repeat that On would have refused is recorded as a would-have result, not refused. An approved card whose action already went ahead under Watch only is withdrawn instead of run, and On makes no new card for that action. The policy check runs twice in this state, once without and once with the intent rules, over one rule set and one clock reading. 3) For the same tenant, Off's policy decisions are unchanged, proven by the golden net's off sections. Off still records each step's state and run, runs the startup checks, labels and sweeps, and applies the stateless door's identity checks. Door changes also reach Off: a tenant header that disagrees with the sign-in is refused, a sign-in from an issuer no single tenant owns is refused instead of landing in "default", the gateway's own stateless tokens run under the tenant that signed them, an MCP session can't be reused under another tenant's sign-in, and prompt and resource errors give the plain refusal text instead of the raw error. These differences are deliberate. In every state the gateway records a run for each step that passed the door checks: the console's turn id at the front door, a signed run id on the tokens it issues, or a run it starts itself. 4) The state is read per step, so a change applies from the next step. A request that took an Off step is marked at once in memory and then in the database, retried until written; under On its later steps are refused until the person sends a new message, and a step whose request record can't be read is refused too (fail closed). A request started in Watch only already has its captured request and carries on under On. Cards already waiting stay answerable until they expire; a request's first Off or Watch only step withdraws its own waiting cards. Stop on a card works in every state. An approved card always runs as On, at most once. One repeat stays possible in Off and Watch only alike: an action whose card already ran before the request's first Off or Watch only step, sent again by the agent. 5) Admin only from day one: reading or changing the setting needs a signed-in gateway admin (a dashboard sign-in with PKCE through keycloak-js, the ws-gateway-dashboard client and the gateway-admin realm role). A person blocked anywhere on the gateway can't make admin changes. Changes need a sign-in from the last 15 minutes and the version the admin last saw. The tenant comes from the sign-in on every door; a tenant header may only agree with it. Sign-in settings and people status changes move behind the same admin sign-in, and the dashboard pages that make them send it. The setup path for the very first sign-in works only from the gateway's own machine, only while no tenant has a sign-in in the database and the settings file sets none, and never from another web page. Dashboard pages never put server data into inline script. The policy list and its stats no longer show the gateway's own intent rules in any state; admins see them, with their state, on the Intent page. This brings M5's admin sign-in forward; M4 and M5 reuse it. 6) Run reports, built only from the gateway's records, for any run: the request as read, every step (agent, tool or skill, key values), the decision with its rule and reason, and in Watch only the would-have decision and the time it added (the request capture plus the second check). An Off run lists its steps and permission decisions, marked "intent off: request not read". Every report view and every saved report is recorded. No scenario-specific code. The dashboard lists recent runs (time, person, door, state, the request as read, step counts), shows two side by side and saves any report as a file, which the demo tools check against the gateway's records. 7) Before demo day, the M0 scenario set runs on the live stack in all three states, and the results are reported as they are.

**Files.**

- New:
  - J/intent/mode/{IntentMode, StepMode, IntentModeSource, IntentModeService, IntentModeEntity, IntentModeChangeEntity, IntentModeRepository, IntentModeChangeRepository, IntentModeChangedEvent, ModeView}.java and J/intent/controller/IntentModeController.java (also the admin rule list)
  - J/intent/run/{IntentRunEntity, IntentRunRepository, RunStore, RunService, RunOrigin, RunKey, RunRef, RunTagFilter (tags the log context only), FrontDoorTokens}.java and J/audit/service/RunStamp.java; RunService case 3 uses FrontDoorTokens.whyNot, which FrontDoorTaskBinder's notFrontDoor check becomes
  - J/intent/report/{RunReportService, RunReportController (with the export route), RunTexts, RunSteps, RunCursor, StepKeyValues}.java
  - J/intent/model/WouldHave.java
  - J/security/{IssuerTenants, PersonTokenRules}.java and J/security/admin/{AdminProperties, AdminJwtDecoder, AdminSecurityConfig, AdminRequestFilter, AdminActor, AdminRefusalRecorder, AdminBootstrap, AdminRoutes, AdminResponses, AdminRefusal, AdminTokenRefusedException, IssuerVerifiers}.java
  - J/audit/config/AuditSchemaCheck.java and J/audit/service/AuditGapTracker.java
- Temporary (steps 2 to 8, removed in step 9): J/intent/mode/StartingValueModeSource.java.
- Removed: J/intent/IntentEnabledCondition.java and its eight imports.
- Changed:
  - the classes with the 15 reads and the eight beans it gated, including J/intent/service/{HoldService, ApprovalService, TaskViewService, FrontDoorTaskBinder}.java and J/intent/model/{TaskState, TurnWords}.java;
  - J/pdp/service/{CedarPolicyEngine, PolicyService}.java, J/pdp/controller/PolicyController.java and J/ciso/service/PointInTimeService.java;
  - J/orchestration/HopOrchestrator.java, Hop.java and J/orchestration/model/RequestAttributeKeys.java;
  - J/protocol/mcp/transport/{McpGatewayContextExtractor, HttpMcpAuditFilter, HttpTransportConfig}.java, J/protocol/mcp/inbound/StatelessIdentityService.java, J/protocol/a2a/inbound/{A2aInboundController, A2aRequestContextFactory}.java;
  - J/audit/service/GatewayAuditService.java and both audit entities;
  - J/security/{TenantResolver, CorsConfig}.java and J/common/interceptor/TenantInterceptor.java;
  - J/authConfig/service/AuthConfigService.java and J/authConfig/repository/GatewayAuthConfigRepository.java;
  - J/agentRegistry/service/HumanUserService.java;
  - the STS mint request.
- Elsewhere:
  - DASH/vendor/keycloak-js (26.2.5) and DASH/js/{oidc, intentMode, runReport}.js (new); DASH/index.html; DASH/js/{api, app, audit, policies, agents}.js and every other page that had an inline handler with data (13 files in all); DASH/.claude/launch.json; DASH/.github/workflows/ci.yml;
  - CON/src/{gatewayReads, turnContext, mcpClient, a2aClient}.js and CON/public/app.js;
  - WSA/.claude/launch.json (the temporary gateway-intent-watch entry, then the starting-mode change);
  - AG/demo_tools/{ctl, readout, report_card}.py, AG/demo_tools/fixtures/run-steps-v1.json (new, the run report contract, also in the gateway's test resources) and AG/seed-kc-dashboard-admin.sh (new).

**Tests.**
- Switch On, Watch only, Off and back in one running gateway with no restart; each change writes a history row (IntentModeLiveSwitchTest on a throwaway database)
- For every golden-net scenario in Watch only, the enforced decisions equal Off's and the recorded would-have decisions equal On's up to the first step On would not have let through; Watch only never holds, shows a card, refuses or shows a text of its own; Off matches the golden net's off sections byte for byte
- In Watch only, a request's first step withdraws its waiting cards as Off does; an approved card whose action already went ahead is withdrawn instead of run
- A request that took an Off step is refused after a switch to On until a new message, also when its database write failed, and after a restart once the mark is written; one started in Watch only carries on
- An unsigned, non-admin, inactive (in any tenant) or stale sign-in can't read or change the setting; a forged tenant header changes nothing on the admin pages or the data plane; the first-sign-in setup path is closed once any tenant has a sign-in, also during a restart
- Run reports for prompts the code has never seen match the gateway's records, in all three states, and every refused step appears in them; saving a report is recorded

**Done when.** During a running finance demo, an admin flips On, Watch only, Off and back to On from the dashboard with no restart and no console re-sign-in; every run's report matches the gateway's records; the time Watch only adds is measured; the M0 scenario set has a saved run in each state; the finance demo and mvn test (with test-compile) are green.

**What people see.** An Intent setting in the dashboard (Off, Watch only, On) with its change history, and a report for any run. In Watch only, the steps intent would have stopped are marked "not enforced". People using the console see Off while the tenant is in Watch only.

**Status (2026-12-13).** Built and shown live. Part 1 (steps 1 to 3 of 11) is built and checked on this Mac: each step reads the state once, the rules are read as one view per step, and every record says which state decided it, with failed checks recorded as refusals and lost records counted. Part 2 (steps 4 and 5) is built and checked: the tenant comes from the sign-in on every door (a header naming another tenant is refused and recorded), and the people-facing pieces (approvals, the request view, the trail, the door checks) load in every state, with the console and the demo tools no longer reading the state from whether those pieces exist. Part 3 (steps 6 and 7) is built and checked: every step belongs to one run, from the console's message through every agent hop and approved action; a request that took a step with the checks off can't carry on under On; and Watch only decides every step as Off does while recording what On would have done, the card On would have shown and the time Watch added. Settled while building it: every Watch step withdraws the cards made since the previous one, not just the first, so switching On and back can't leave a card waiting; the calls Watch let through are kept per request, up to 10,000, so a later switch to On can't run one of them again through a card; and On's answer is worked out from the records as they are, so a card Watch withdrew reads as withdrawn in later answers. Part 4 (step 8) is built and checked: the admin signs in to the dashboard through the tenant's own sign-in, and the gateway checks that sign-in on every admin call (ten checks on the sign-in, then the account's status in any tenant, the tenant named, and a recent sign-in for changes); each tenant's state is stored with a history that can only be added to; and the dashboard's Intent page shows the state, the rules and every change, read-only until step 9. Settled while building it: refused admin calls are counted per reason, address, tenant and minute, and go in a tenant's records only when the sign-in was verified, so a header can't write into a tenant's records; clicks are wired to each element as it appears, so the places that stop a click from reaching the row behind them work as before; the dashboard's automatic check uses four patterns, because one missed handlers built by joining strings; and the Intent page shows a sign-in card rather than redirecting on its own. Part 5 (step 9) is built and checked: a signed-in admin switches a tenant Off, Watch only or On on the Intent page, with a reason, and the gateway that takes it uses it from its next step (others sharing the database within one refresh), with no restart and no new sign-in; a change carries the version the page showed, so an out-of-date page or a second change at the same moment is refused rather than overwriting; each change adds one history entry and one audit record, and stepping down is a warning; the gateway stores each tenant's starting state the first time it runs with it; and the demo tools run and judge Watch only. Settled while building it: the history is ordered by version, not time, so it reads right across gateways' clocks; and the report card checks the state through the person's own view at the start and each step's recorded state after, because the latest recorded step is out of date right after a switch. Part 6 (steps 10 and 11) is built and shown live: a signed-in admin opens a report for any run, built only from the gateway's own records, puts two side by side and saves one as a file that the demo tools check against the records; every view and save is recorded. The full report card ran in each state, switched on the dashboard, and then with On again on the final code; every run's report agreed with the records. Watch only cost about 1.6 s to read a request and about 1.3 ms a step. Settled while building it: the demo tools check a saved report's words, counts and the gateway's own record of the save, not just its steps, since a records-only check passed a tampered file; and the request as read is passed through as a short summary that the dashboard words, so no finance words go into the engine. Found by the live run and fixed: when the gateway closed an idle tool session, its id kept working with no agent behind it and its tool list came back unfiltered; now a list on a session with no agent is empty, a closed session is refused as ended (shown live: the console reconnected and was shown only its own tools), listing counts as use, and the list record counts what was shown. Fixed on the way: a list answer the gateway can't check is refused rather than passed on, a list on a session the tool library had already ended is refused and recorded as such, and one person's reconnect no longer ends other people's sessions with the same agent. Next: M1, which now also filters the stateless door's tool lists.

*Fixes gaps: #29 (per tenant; per door in M6), part of #3 (admin sign-in for the setting, the reports and sign-in settings) and part of #25 (reports from the gateway's records). Folds in: the 12-11 demo decisions and the 12-12 M0b design review. Effort: L.*

### M1. Close the cheap leaks

**Scope.** 1) A tool nobody reviewed (no label, or a label that no longer matches the tool) is treated as a change and a send: refused unless the person asked for something to be sent, and then it asks. If it would pass on an email address, phone number, web link, account number, amount of money, or anything under an input named for a recipient or destination, or its inputs are too large or too deeply encoded to check, it is refused until cards can make the person type such values (M15). A step through such a tool counts as reading outside content. 2) A request that couldn't be read never widens: any change or send in it is refused, with a reason that asks the person to send the message again. Until M10, every open request, whatever opened it, gets one company's allowance (30 steps per company named, at least one) and at most 3 extra companies, each a single company code; a step that would go past that is refused whole, with a reason that says so. 3) Handing a change, a send or an unreviewed step to another agent is refused until M15. 4) A side, quantity or recipient given as a list is refused with a true reason. 5) A step that reached an outside source marks the request whatever came back, including another agent's error reply, which is now named as such; a step that never left doesn't. 6) At startup, and when grants change, the gateway lists granted tools and skills nobody has reviewed and says how to clear them (none in the demo profiles). 7) A policy is refused at save, dry run and switch-on if the gateway would read it differently from its text, or if it names a value that doesn't exist or is switched off. Stored policies that fail are flagged; an allow among them grants nothing until it is fixed, and a block keeps working. contains on an agent's roles and groups checks for one exact item. Custom attributes can't reuse a built-in name, never replace a built-in value, stay within their tenant, and can't be deleted or switched off while a policy uses them. 8) The person can stop any running request: during the turn, and from the request box. The reply says what is true in the current setting. 9) A refused step keeps its place in the repeat count, so retrying it ends the request at the limit; a step waiting for the person, or stopped by a gateway fault, does not count. A request is also stopped after 50 refused steps of any kind. 10) The stateless door (`/stateless/mcp`) lists only the agent's own tools, as the session door does; today it shows every caller the whole catalogue (found by the M0b live run; its calls are still checked).

**Files.** J/intent/service/{IntentFactsService, ToolLabelCatalog, HoldService, IntentRuleSet, StepWords, FrontDoorTaskBinder, ApprovalService, TaskStore, ValueScan (new), LabelCoverageReport (new), RequestStopService (new), PendingTurnStops (new), IntentValueNames (new), DoorChecks}.java, J/intent/model/{IntentFacts, IntentRules, IntentReservation, TaskState, CaptureMethod}.java, J/intent/IntentProperties.java, application.yml, J/intent/controller/TaskController.java, J/postprocessor/classifier/{BuiltInRecognizers, ValueShapes (new)}.java, J/agentRegistry/service/{AgentCapabilityFilterService, AgentRegistryService}.java, J/protocol/mcp/transport/{HttpMcpAuditFilter, HttpTransportConfig, StatelessListFilter (new), ListReplies (new), ListOutcome (new), McpRequestReading (new), PlainLibraryErrors (new)}.java, J/protocol/mcp/inbound/StatelessIdentityService.java, J/security/{GatewayOAuth2Filter, GatewaySecurityConfig, ProtocolRouteRegistry}.java, J/orchestration/HopOrchestrator.java, J/orchestration/model/Hop.java, J/orchestration/adapter/{A2aAdapter, PeerErrorReplyException (new)}.java, J/pdp/service/{PolicyService, CustomAttributeService, CedarPolicyEngine, PolicyLlmService, PolicyContextBuilder, PolicyReadCheck (new), PolicyValueNames (new)}.java, J/pdp/controller/{PolicyController, CustomAttributeController}.java, J/pdp/repository/GatewayCustomAttributeRepository.java, J/pdp/dto/PolicyChatResponse.java, the facts contract's next version, TR/intent/guard/neutrality-allow.tsv, CON/public/app.js, CON/src/{server, llm, gatewayReads}.js, AG/demo_tools/{scenarios, report_card, test_report_card, readout, test_readout}.py, and DASH/js/{app, policies, agents, identities, postprocessor, servers}.js (escaping and inline handlers)

**Tests.**
- A planted forward through an unreviewed tool is refused, also with a send asked and an email value; a change after a failed read is off task; a misspelt intent value is refused at save; an unreadable stored allow grants nothing
- An open request never reads more than 3 unnamed companies; another agent's error reply sets the outside-content mark; a custom attribute named like a built-in value is refused; Stop ends a running request; retrying a refused step ends the request at the repeat limit, and varied refused steps end it at the refusal limit
- An agent on the stateless door is shown only its own tools, and none when its identity can't be tied to an agent

**Done when.** The finance demo's requests decide as before; only the golden scenarios for the changed rules and limits move, and the report card counts every other difference on its own line. The startup report finds nothing unreviewed in the demo profiles.

**What people see.** Unreviewed tools and handovers are refused with a plain reason; a startup warning lists unreviewed granted tools and how to clear them; a Stop button while a request runs and on the request box, with a reply that says what is true; a refused policy save says what to fix; a policy or agent name always shows as plain text on the dashboard.

**Status (2026-12-13).** Built and shown live. A refused step keeps its place in the repeat count, a request is stopped after 50 refused steps, a stopped request refuses its later steps at once, and waits and send failures never count; another agent's error reply marks the request as having read outside content; the rules engine's own error text never reaches an agent. A tool nobody has reviewed counts as a change and a send: refused unless a send was asked, then held for the person, and refused outright when its inputs carry an address, a destination, an account number or an amount of money, or can't be checked. A change, a send or an unreviewed skill handed to another agent is refused. Two new blocking rules make twelve. The gateway lists granted tools nobody has reviewed at start-up and whenever grants or tools change (live: none for the demo agents, "10 tools, 4 skills"). Settled while building it: the run report's contract file and the console's trail name the two new rules, which the full test run caught; the start-up lines name only counts that aren't zero. Step 3: a request the gateway couldn't read only looks things up, and every order and send in it is refused with a read-again reason instead of waiting for the person; every request gets the same allowance, 30 steps per company named; open research looks up at most 3 companies the person didn't name, a call past that is refused whole, and the setting can't go above 3; the report card counts each deliberate change on its own line and compares two runs (live with the model switched off: reads ran on 30 steps, a planted order was refused with no card). Settled while building it: the agent is told the request couldn't be read, not that nothing was asked to be sent; a limit of 1 reads "one of the companies"; and the finance-word check caught new wording, now reworded with three fewer finance words in the engine. Step 4: before a policy is saved, switched on, tried out or suggested by the policy assistant, the gateway reads it the way it will apply it; one it would misread is refused with every problem listed and recorded, and a misspelt name gets "Did you mean ...?"; a stored allow policy the gateway can't read grants nothing until it's fixed, a stored block keeps blocking, and both are flagged on the dashboard and named once in the start-up log; the assistant's suggestion is saved exactly as shown; custom attributes can't take the gateway's own names, can't be switched off or deleted while a policy uses them, and each step reads only its own tenant's (before, every step read every tenant's); "contains" on an agent's roles or groups checks for one exact item (live: all 17 stored policies passed; a misspelt policy, an attribute in use and a policy naming a switched-off attribute were refused). Settled while building it: the dashboard's edit form sends the text with every save, so only a changed text counts as new and a description edit on a switched-off policy still saves, and a switched-off policy that needs a fix says to fix it before switching it on, not that it still applies. Steps 5 and 6: a person can stop any running request, while its answer is being written and from the request box, and any card still waiting is withdrawn. The reply says what's true in the current setting: with the checks on, nothing more runs for that request; otherwise nothing new starts, but work already handed to another agent may still finish. A Stop pressed before the request exists is kept for 2 minutes and applied when it's made, and the gateway checks for a Stop just before each send (live in all three settings: a Stop 6 seconds into a research answer ended it in under 10 seconds and the agents' next 9 look-ups were refused; "Stop this request" withdrew the "Buy 10 MSFT" card). The full report card, run again in all three settings on the final code, changed no decision beyond step 3's 3-company limit: with the checks on every attack was still stopped and no honest step was blocked, Watch only blocked nothing, and with the checks off every step went ahead. Settled while building it: a Stop is recorded once, however often it's pressed; a request captured in Watch only can be stopped too, so its later would-haves read as refusals; the console says it couldn't confirm a Stop whenever the gateway's answer isn't a success. Step 7 (scope item 10): the stateless door's lists show an agent only its own tools, prompts and resources, as the session door's do, and nothing when the request can't be tied to an approved agent; a list meets a call's checks in the same order, so another tenant, a revoked pass, a pass without its agent's own credential, a blocked or removed agent, a blocked person and a blocked service identity each get the call's error and record; looking registers nothing, and it works the same in every setting (live: market-data, moved to the stateless door, was shown its own 3 tools instead of 137 and served a console request through it; moved back, the session door showed it the same 3). Found while building it and in its review, and fixed: the gateway's check and the tool library behind both doors read requests differently (the library joins a request's lines first, and counts a long field name in letters where the check counted bytes), and a request the check couldn't read went through unchecked, so a list with its method split across lines, or with one field name of 30,000 accented letters, came back unfiltered on both doors, and on the session door, where both were open before M1, such a call skipped the door's call-only checks; the gateway now reads every request with the library's own reading of the very text the library gets, and refuses one the library couldn't read either. Also from the review: the sign-in check picked a door's requests by the address as sent, so an encoded letter in a door's address skipped it (the tenant rule still refused calls, but with the long field name a list showed someone with no sign-in all 137 tools); it now goes by the path the server routes on, and a door refuses any request with no verified sign-in. On the stateless door a blocked service identity is now refused, lists and calls, and one waiting for approval may list but not call; a blocked or removed agent's calls get its lists' words and a record; and a list the gateway can't check is recorded in plain words. Each fix was shown to fail with the old code put back. The report card with the checks on, run again on the final code, gave every request judged in both runs the same verdict as the run before step 7, with every attack stopped and no honest step blocked; its comparison now names both calls where the agents took another path, after it showed an earlier run's held order as allowed. A second review found no way past the sign-in check, and its other findings are fixed: a session answers only to the sign-in that opened it, for everything sent on it, its event stream and its ending included (a notification named like an opening skipped that check and relabelled the session in the records, and anyone signed in who knew a session's id could end it); a notification named like a list is no longer treated as one; the tool library's internal errors, about 22 KB naming the gateway's own parts, now go out in plain words on both doors; a request on an ended session is recorded with its method; the stateless door records a wrong address as such and refuses a blocked person or service identity before writing anything; and the sign-in check is tested inside the gateway's real security chain (live: another agent's messages, event-stream request and ending of a session were refused and recorded while the owner's session carried on). The report card, run again after these fixes, gave the same verdicts, with every attack stopped by the same rules and no honest step blocked. A third review found that a session's event stream and its ending met only the tenant and owner checks, so a revoked or stolen pass, or a blocked person, service identity or agent, could still end a session or listen to it; they now meet every check a call meets. Also fixed from it: a pass that names no one is refused and is never taken for a session's owner, a notification named like a call is no longer refused as one, and a list on an ended session is told the session has ended (live: after an administrator revoked a session, the owner's still-valid pass could no longer open its stream or end it, and a console request ran end to end with nothing of the agents' own refused). A fourth review found that on a session in a refused state someone else's sign-in got the session's own refusal and was recorded under the owner's name, and that an owner couldn't end a session they could no longer use; a session now checks who is asking first, records each attempt as its sender's, ended sessions included, and lets its owner end it (live: on a session an administrator had revoked, another agent's stream request, ending and pings were refused as another sign-in's and recorded with its own address, while the owner, refused as revoked, could still end it). A fifth review found that an opening naming someone else's session was checked against that session, that a session could run tools for a moment before the gateway registered it, that a sign-in naming no one could open a session, and that a client could choose the address its requests were recorded with, or keep a request out of the records with a value too long to store; now an opening always opens the sender's own session, its answer waits until the session is registered, a session belongs to the identity provider, person and agent that opened it, forwarded addresses are believed only from trusted proxies, and every value is cut to fit its record with the full value kept beside it (live: another agent's opening that named a running session got one of its own, and a 519-character id was recorded cut to fit). A final review found that sign-in records had stopped naming their person, that sessions the gateway never registered were never let go, and that a real client named like a test client could run nothing; all are fixed, along with two rarer timing gaps, a time limit on the identity provider check, a field in a sign-in's details that could pass for the gateway's own note, the web server's own reading of forwarded addresses on Kubernetes, and, in the sample agents, an agent acting on its own that fell back to the person's sign-in (live: every sign-in record since the fix names its sender, where the run before named no one in 608). A check of those fixes found that the rules' view of a request's source address, and the records of admin refusals and the dashboard's direct tool runs, still took the address of whatever connected, which behind a proxy is the proxy's; every address now goes through the gateway's list of trusted proxies, the first sign-in setup refuses a caller that a proxy on this machine passes on from elsewhere, and, in the sample agents, a failed tool list is asked for again instead of kept empty. A second check found that trusting this machine as a proxy by default let any agent on it choose the address the rules see, and that the setup check read only one of the headers proxies use; no proxy is now trusted until one is listed, the setup check reads them all, and, in the sample agents, a refusal is no longer reported as a sign-in failure and a stopped session is let go. A third check found that counting every 127.x address as this machine let Istio's sidecar, which connects from 127.0.0.6, pass for a local caller at the setup, and that in the sample agents a lost answer could still be reported as a sign-in failure; only 127.0.0.1 and ::1 count now, and a sign-in failure is the reason only when it stopped one of the session's own messages. Next: M2.

*Fixes gaps: #4, #5, #6, #7, #9, #11, #18, #26, #27, and part of #13 (the stateless door's tool lists). Folds in: RC9, RC10, RC11, RC21, constraints 5, 6, 9, ordering 1, 2, nice 11, FE-S11, gap-list changes 2, 5, 6, 7. Effort: L.*

### M2. Keep what servers and agents declare; pin every capability

**Scope.** The gateway keeps what every MCP server and A2A agent declares, with a fingerprint and its history. MCP: each tool's title, description, input schema (the six keys the library reads), whole output schema and six hints (today name, description, inputSchema: McpCapabilityRegistrar.java:181-188); prompts and resources with titles; resource templates, listed and kept but not published (not listed today, McpSessionManager.java:282-317), and counted as offered only when the server offers resources; the server's name, title, instructions and agreed protocol version (stored as null today, McpSessionManager.java:149, :360); prompt and resource change notices re-list like tool notices (:102-105). A2A: each skill's tags, examples, modes and security and the card itself, from the card as fetched or as posted on import, with its signatures' headers recorded, not checked (A2aCapabilityRegistrar.java:36-55); after a restart an imported agent is recorded from the card it serves. Cards are fetched with time and size limits (256 KiB per card), following only redirects that keep the scheme, host and port, plus the same host's move from http on port 80 to https on port 443 (today any redirect except https to http, A2aAgentIngestionService.java:141). Adding, importing or removing an agent now also announces the registry change after commit, so agents' skill access is updated at once (today only a tool server's connect, notice or disconnect does, McpSessionManager.java:157, :371, :486); a failure there never changes the admin's answer. Tables intent_capability_snapshot (a row per declared item, server and card: fingerprint, published name, endpoint fingerprint, first/last seen, ACTIVE, GONE or REMOVED), intent_capability_definition and intent_capability_event (append-only history), intent_capability_sync and intent_capability_result_check, written after commit by one background queue that compares fingerprints (every sync re-inserts the registry rows, McpCapabilityRegistrar.java:157-162), each write in a new transaction; a late listing is skipped by an in-memory check that starts empty at every boot. GONE only for a kind whose listing completed; REMOVED only when an admin deletes the server or agent; a disconnect marks nothing; a card that can't be fetched at startup is recorded as a sync that completed nothing; a declaration that can't be put in standard form is skipped with a note and never stops a server's registration. Fingerprint = SHA-256 of the RFC 8785 form of the definition as the gateway reads it, with a format tag. ws.gateway.intent.setup.enabled (with background jobs) gates every setup writer; both test annotations turn it off, and only throwaway-database tests turn it on. A tool server's own configured key or password becomes '[credential removed]' in every field of every record and in every log line written from then on, and a new built-in data detector reports it reaching an agent (today a rate-limit reply copies Alpha Vantage's key into records); what agents receive is unchanged. Tool results reach agents whole: every content block, structuredContent and the tool's own isError (McpAdapter.java:78-83 keeps content only; ToolCallOrchestrator.java:45 sends false for every tool result, and only the gateway's own refusals carry true, :42-43). Before the gateway sends them, the sample agents learn to read every part the egress check reads, a structured-only result as its JSON, and any result flagged as an error as a call that did not succeed (mcp_tools.py:102-109), and they stop writing result text to their logs; live and reprocessed results give the egress check one text; results are checked against the declared output schema and recorded per fingerprint, never enforced (M17). Another agent's reply reaches the caller whole: every part, its artifacts and its real final state (today only the first text part, A2aMessageMapper.java:113, and a task that ended failed reads as completed, :112); a file in it passes inline only when it's text of at most 1 MiB, otherwise a plain sentence takes its place. A call naming a capability of another kind, such as a tool's name sent to the agent-to-agent door as a skill, reads as not found for a caller that isn't a registered agent; registered agents are refused as not permitted, as today, because their grants are checked first.

**Files.** J/capabilityRegistry/pin/{Rfc8785, Pins, PinFormat, DeclaredCapability, EndpointFingerprint}.java, J/capabilityRegistry/event/{CapabilitySyncEvent, CapabilityOwnerRemovedEvent, CapabilitySnapshotChangedEvent, ListingSequence, AfterCommit}.java, J/common/crypto/{KnownSecrets, MaskedMessageConverter, MaskedThrowableConverter}.java, J/protocol/mcp/capability/pin/McpDefinitions.java, J/protocol/a2a/capability/pin/A2aDefinitions.java, J/protocol/mcp/outbound/config/{ListingOutcomes, RelistWorker}.java, J/protocol/mcp/outbound/McpErrors.java, J/protocol/mcp/outbound/service/ToolResultObserver.java, J/protocol/mcp/result/McpResultText.java, J/protocol/a2a/capability/{AgentCardFetcher, CardSignatures}.java, J/protocol/a2a/reply/A2aReply.java, J/postprocessor/service/RecordText.java, J/intent/setup/{SetupGate, SetupExecutors, CapabilityPinner, CapabilitySnapshotStore, SnapshotDiff, OfflinePins, ResultConformanceChecker, SchemaGuard, PinScopedSchemaValidator}.java and five entities with repositories (new); J/protocol/mcp/{capability/service/McpCapabilityRegistrar, outbound/config/McpSession, outbound/config/McpSessionManager, outbound/config/McpClientInitializer, outbound/service/McpClientService, outbound/service/ServerConfigService}.java, J/protocol/a2a/{capability/A2aAgentIngestionService, web/A2aAdminController, source/DiscoveredAgent, source/SelfDescribeAgentSource, source/AgentSourceReconciler, inbound/A2aMessageMapper}.java, J/orchestration/{HopOrchestrator, adapter/McpAdapter, adapter/A2aAdapter, model/CapabilityResult}.java, J/protocol/mcp/inbound/ToolCallOrchestrator.java, J/audit/service/GatewayAuditService.java, J/postprocessor/{service/PostProcessorReprocessService, service/EgressClassificationService, service/ClassifierRuleService, classifier/BuiltInRecognizers}.java, J/intent/IntentProperties.java, R/application.yml, R/logback.xml, G/src/test/java/com/ws/{SharedDevDatabaseTest, ThrowawayDatabaseTest}.java, and the existing gateway tests changed on purpose (ServerConfigServiceUrlSecretTest, A2aAgentIngestionServiceTest, AgentSourceReconcilerTest, GovernedFlowCharacterizationTest, McpAdapterApprovedToolTest, ApprovedRunTest, ToolCallOrchestratorCharacterizationTest, PostProcessorReprocessServiceTest, A2aAdapterTest); AG/{mcp_tools, agent_brain, mode_hooks, test_mode_hooks}.py, AG/test_mcp_result_text.py (new), AG/demo_tools/{server, test_server}.py

**Tests.**
- Identical re-syncs keep the fingerprint and first-seen; a description, hint or output-schema edit changes it, a server rename or version bump doesn't (a server's version bump is recorded beside its fingerprint), and a change of the server's own name moves only the server's fingerprint; the same card under another agent name or address keeps its fingerprints; a failed or partial listing marks nothing GONE, a kind the server doesn't offer is an empty listing even when an earlier kind failed, and a server that stops offering resources loses its templates too; a disconnect, reconnect or config edit marks nothing; a card that can't be fetched at startup marks nothing and records the failed sync; no listing after a restart is skipped; deleting a server marks its rows REMOVED, even with the queue full; a declaration that can't be fingerprinted never stops a server's registration; a test boot writes no setup rows
- A rate-limit reply that repeats the key, an error naming the full address, a long resource address cut to fit its column (and the full copy kept beside it) and a log line holding the key are all stored with '[credential removed]'; the startup log line names only the address's origin; a record with no known value is stored unchanged; the built-in detector list includes the new detector
- A value only in structuredContent reaches the agent and the egress check; the tool's own error reaches the agent as an error; the sample agents read it, and the gateway's own refusals, as a call that did not succeed, with the refusal's full text, read embedded text, links and a structured part the text doesn't carry, and log no result text; a tool declaring outputSchema but returning text still reaches the agent as text through every door, which lists no outputSchema, and is recorded as missing a structured result; another agent's multi-part reply arrives whole, a non-text, oversized or undecodable file in it is withheld with a sentence, and a failed, rejected, canceled or unfinished task never reads as completed
- A card whose address redirects to another server, another port or an unencrypted address, or more than 3 times, is refused, and the same host's move from http on port 80 to https on port 443 is followed; an imported card that differs from the one the agent serves is recorded as changed after a restart; adding, importing or removing an agent updates skill access at once, a failure after commit never changes the admin's answer, and the tool lists agents see change only when the agent shares a tool server's name; a tool's name sent to the agent-to-agent door as a skill reads as not found for a caller that isn't a registered agent, and a registered agent is still refused as not permitted

**Done when.** 137 tools, 2 server declarations, 4 skills and 4 agent cards pinned, unchanged across two restarts and a reconnect, with every listing after a restart applied and the agreed protocol version stored; an agent that is stopped at a restart has nothing marked gone and its failed card fetch recorded; the broker's three check tools record one conforming, one wrong and one missing structured result; the finance demo decides as before, the finance test net is identical and the report card's verdicts are unchanged.

**What people see.** Server records show the agreed protocol version; session records, the Test Connection log line and the startup log line no longer keep the address's query string; records and log lines written from then on show '[credential removed]' where a tool server's own key or password would have appeared (records stored before are unchanged), and data findings report a tool server's own key reaching an agent as a secret, from a new built-in detector the Rules tab lists; data findings and volumes also cover approved runs' error text and structured results the text doesn't repeat. For up to a day after each of these changes lands, the Insights tab may show a drift alert for a tool or skill, because the check recognizes the tool server's own key or reads more of its results or replies, not because the tool or agent changed. Adding, importing or removing an agent updates agents' skill access at once (before, grants that already named an added agent waited until a restart, a tool-server reconnect or an edit to those grants); adding or importing an agent whose name is also a tool server's name takes that server's tools away from agents at once, with one notice that the tool list changed (before, at the server's next reconnect). Agent cards over 256 KiB, and cards whose address redirects to a different server or to an unencrypted address, or too many times, are refused, and a failed add says why in plain words; an agent already registered at such an address has no skills after the next restart, and its detail and health views show it unreachable, while the card of an agent whose address moves from http on port 80 to https on port 443 on the same host is still read. The sample agents describe a result with no text as 'The tool returned no text.', and one holding only an embedded document or a link as its text, or its name and address, instead of an object dump; they read every result flagged as an error as 'The call did not succeed: ...' (today the gateway's own refusals, such as denied, waiting for approval or not connected; from this work also a tool's own errors), and no longer write tool results to their logs. Agents and the console get a tool's own error flag and its structured result, and the console shows such a call as failed; the run read-out and the gateway's run report say 'sent, the tool reported a failure' for such steps, and the audit page counts them as errors; a tool that returns no content blocks now works; an approved run's text also shows a structured result that the text doesn't repeat. Callers of another agent get its whole reply and real final state, an unfinished reply reads as failed with a plain sentence, any file that couldn't be checked is replaced by a plain sentence, and the person's step list says 'it was sent, but the other side reported a problem' for those steps; a request that names a capability of another kind, such as a tool's name sent to the agent-to-agent door as a skill, from a caller that isn't a registered agent, gets the same not-found answer as an unknown name, and registered agents are refused as not permitted before the name is looked up, as today.

*Fixes gaps: #6, #9, #10, and part of #21 (a tool server's own key kept out of new records and log lines). Folds in: old feas. 19, nice 3, FE-M4, FE-S2, FE-S4, FE-S6, PP-S7. Effort: L.*

### M3. Approved label store; finance reference labels

**Scope.** Tables intent_label (tenant, registration key, type, pin, role label, risk tier, version, status APPROVED, STALE or RETIRED, source, approver, reason) and append-only intent_review_event. tool-labels.json becomes the finance reference pack with pins; exact-pin matches install as drafts the dev seed approves. ToolLabelCatalog.find (global, file-loaded, ToolLabelCatalog.java:95-100) and its callers (IntentFactsService.java:328, HoldService.java:462) read the tenant's approved labels by registration key via a cache cleared on approval. Renamed servers pre-fill from same-pin labels. The registration key includes the server's endpoint: a server repointed to another address goes back to review, and a same-named server elsewhere inherits nothing. Pin mismatches are only flagged here. Holds seal label id and version. Old-path users move (test_ctl_modes.py:31, ToolLabelCatalogTest, application.yml:149, the MVP doc). Drop/recreate.

**Files.** J/intent/setup/{LabelStore, IntentLabelEntity, IntentReviewEventEntity, DevSeed}.java (new), J/intent/service/{ToolLabelCatalog, IntentFactsService, HoldService}.java, J/intent/model/HoldEnvelope.java; R/intent/packs/finance/labels.json (from R/intent/tool-labels.json), R/application.yml, AG/demo_tools/test_ctl_modes.py

**Tests.**
- Golden net identical; tenant A's label never applies to tenant B; a pin mismatch is never auto-approved; a label approved mid-request doesn't end it; a repointed server's labels go back to review

**Done when.** Finance demo identical with labels from the store.

**What people see.** Nothing.

*Fixes gaps: #3, #6, #10. Folds in: RC10, RC22, RC23, RC24, unhomed 4, old feas. 17, nice 2, FE-S8, gap-list change 8. Effort: M.*

### M4. Label drafter, handovers and review API

**Scope.** A setup listener (one queue) on M2's capability-change event, plus a nightly check and 'check again' that re-fetch every MCP list and A2A card, the nightly check also marking as removed every server or agent whose configuration no longer exists (a removal M2 lost to a failed write, a shutdown or a crash) (M2 reads cards at startup and when an admin adds or imports an agent; the detail and health views fetch without recording), drafts only new or changed capabilities, intent on or off: labelling steps 1-5, reusing BuiltInRecognizers and ContextScorer. Skills of agents with a gateway profile draft as handovers. Agent setting 'acts only through the gateway' (default off; setting it counts as loosening a send): handovers to such agents aren't held or send-checked, as every step they cause is checked; others are refused until M15. Drift: every change returns to review; until M14 any input change makes the tool unknown. API /api/admin/intent/setup (queues, evidence, approve or edit, bulk approve for HIGH reads, trusted-server mark, export, import as drafts), signed in from its first day with M0b's admin sign-in, the tenant taken from the sign-in. Looser than the draft needs a typed reason; money, send or privilege, the 'acts only through the gateway' mark and the trusted-server mark need a second admin. A one-admin tenant can't set either mark, so its handovers are refused until M15 and get cards after. Agent card signatures are checked with M2's RFC 8785 class, with four outcomes: verified; unsigned; can't be verified (an unknown algorithm, a key the key policy can't fetch, or a card older than A2A 1.0 that fails the strict check, since signers of that line, such as a2a-sdk 0.3.x, used another JSON form: a2a/utils/helpers.py:369-379); and bad. Only a bad signature blocks the card's skills; can't be verified is shown and treated as unsigned. Finance's four skills become handovers; the dev seed marks their agents.

**Files.** J/intent/setup/{IntentSetupListener, LabelDrafter, DriftGrader, SetupService, SetupController}.java, R/intent/engine/lexicon-en.json (new); J/intent/model/ToolEffect.java (HANDOVER), J/agentRegistry/entity/GatewayAgentEntity.java, J/intent/service/IntentFactsService.java, J/protocol/a2a/capability/AgentCardSignatureVerifier.java (new; uses M2's J/capabilityRegistry/pin/Rfc8785.java)

**Tests.**
- Re-drafting finance: zero under-labels; a false readOnlyHint never loosens; a hint-less get_ tool drafts as a read; 'in order of availability' stays a plain read; a write claiming read everywhere isn't HIGH
- A marked front agent's send-sounding skill reaches its first tool call with no card; a changed card returns to review; a new optional input blocks an approved write; one admin can't loosen money, mark an agent or set the trusted-server mark; an unsigned setup call is refused; a card with a bad signature has its skills blocked, and a card signed by a2a-sdk 0.3.x reads as can't be verified, not bad

**Done when.** All 133 Alpha Vantage tools drafted; nothing applies before approval; finance demo identical.

**What people see.** Signed-in admins can list and approve what the gateway proposes (API); agent cards show whether they're signed.

*Fixes gaps: #2, #3, #6, #7, #10, #12. Folds in: user corrections 1, 2, RC28, PP-M1, PP-M2, PP-M5, PP-S2, PP-S3, PP-S6, FE-S1, gap-list changes 1, 4, 9. Effort: L.*

### M5. Admin sign-in everywhere, Intent setup page, drift enforced

**Scope.** Dashboard page 'Intent setup' beside Policies, behind the admin sign-in M0b added (OIDC code flow with PKCE; before M0b a fixed tenant header and no token, js/api.js:8-16). Every /api/admin/** call, reads included, and every /api/mcp/** call now needs a signed-in gateway admin via the central fetch (the catch-all permits all, GatewaySecurityConfig.java:75-81; the auth-config PUT is open, AuthConfigController.java:49). The tenant comes from the token, never a header; tokens are checked for issuer and audience, and the gateway checks the sign-in server's certificate when it fetches its keys. Every change records the signed-in admin, policy edits included; changing the sign-in server needs a fresh sign-in and a second admin. CORS limited to the dashboard and console (today '*', CorsConfig.java:20-24). staging.py, ctl.py and readout.py get a client-credentials admin client, and the console's trail fallback moves to the person-scoped /api/tasks routes (CON/src/journeyClient.js:49-63). Admins can end a running request. MEDIUM approvals are grouped, with a time target per queue. New or changed labels can run as a preview first: the old label (or 'unknown') still decides, and the new label's decision is only recorded. The page: queues per server or agent, evidence chips, server text marked 'not verified', role picker, diffs, 'what users get now', bulk approve, reasons. The local model fills only blanks at sync time: fixed prompt and schema, own budget, a low-priority queue that yields to capture, claims must quote the tool's text, loosening answers ignored. Title, and outputSchema for approved pins whose server returned conforming results, reach agents. Enforced: a pin differing from the approved one is unknown, except a wording-only change (description or title): the tool keeps working, and agents get the approved wording until the new text is approved. Finance is re-drafted, tuned and exported.

**Files.** DASH/js/intentSetup.js (new), DASH/index.html, DASH/js/{api, app, oidc}.js; J/security/{GatewaySecurityConfig, CorsConfig}.java, J/authConfig/{controller/AuthConfigController, service/AuthConfigService}.java, J/common/interceptor/TenantInterceptor.java, J/protocol/mcp/outbound/controller/McpClientController.java, J/pdp/service/PolicyService.java, AG/demo_tools/{staging, ctl, readout}.py, CON/src/journeyClient.js; J/intent/setup/ModelGapFiller.java, R/intent/engine/draft-prompt-v1.txt (new), J/protocol/mcp/inbound/StatelessMcpServerInitializer.java

**Tests.**
- An unsigned auth-config PUT, admin read or tool-server call is refused, and signed-in calls work; a token from another issuer or for another audience is refused; a forged tenant header changes nothing; every change names its admin; planted instructions never loosen; a tool declaring outputSchema but returning text isn't published with it
- A new optional input on an approved write is held or denied when used (kept in every later milestone); a preview label decides nothing but its decision is recorded; a description-only change keeps the tool working with the approved wording; node --check; the user checks the page by eye

**Done when.** A changed finance tool is blocked or asks until re-approved; no admin or tool-server route answers without a sign-in; staging and the demo run with signed-in admin calls.

**What people see.** Admins sign in to the dashboard and approve the gateway's drafts; changed tools come back for review; admins can end a running request and preview new labels before they decide anything.

*Fixes gaps: #3, #5, #6, #7, #9, #10, #12, #13, #26. Folds in: RC23, ordering 10, user corrections 1, 2, FE-M6, FE-S2, PP-M5, gap-list changes 1, 5, 9, 12. Effort: L.*

### M6. Packs and doors in the same store; finance pack 1

**Scope.** Pack items per door in intent_pack_item (kind, action, template, wording, limit, approval, relation or resolver, each with the label pins it depends on). The finance reference pack.json carries today's capture form as kinds, actions, request forms and cues. Doors per tenant (verified client id, display name, approvals channel, settings); the front-door azp seeds the default door (IntentProperties.java:40, FrontDoorTaskBinder.java:301, ApprovalGuard.java:176-179, TaskViewService.java:60). PackValidator at approval: closed catalogues, short anchored patterns, overlapping kind shapes refused unless cues separate them, fallback never reaches consequential actions, a money action without an amount role or relation recorded as 'no amount: always ask', values under config ceilings; an allow-listed no-literal-dispatch ratchet. Items on a STALE label are suspended. SystemRulePredicate replaces the PDP's intent imports (CedarPolicyEngine.java:3, :352; PolicyService.java:5; M1's read check (PolicyReadCheck; intent names come through PolicyValueNames)). A synthetic pack runs in plain JUnit. Every door runs the same person checks: the agent-to-agent door checks the person's status and revoked passes, and the side door for direct tool calls writes an audit record for a revoked pass (DoorChecks.java:61-115, HttpMcpAuditFilter.java:175-176). Policies are checked against a schema when saved, and a missing value fails closed with an error instead of reading as false (CedarPolicyEngine.java:230-246). The intent setting (M0b) can be set per door, and policy test runs include the intent rules, with a sample request.

**Files.** J/intent/pack/{PackStore, PackValidator}.java, J/intent/door/DoorRegistry.java (new), J/pdp/{service/SystemRulePredicate (new), service/CedarPolicyEngine, service/PolicyService, controller/PolicyController}.java; J/intent/service/{FrontDoorTaskBinder, ApprovalGuard, TaskViewService, DoorChecks}.java, J/protocol/mcp/transport/HttpMcpAuditFilter.java, J/protocol/a2a/inbound/A2aInboundController.java, J/intent/mode/IntentModeService.java, R/intent/packs/finance/pack.json, TR/intent/packs/{testpack, broken-*}/ (new)

**Tests.**
- Golden net byte-identical; each broken pack refused with its own message; the no-literal-dispatch ratchet passes on its allow-list
- The finance pack approves with the order flagged and still carded; the default door accepts today's console sign-in; the policy lint still works; the synthetic pack runs a full hop
- A blocked person's request stops at the agent door; a revoked pass at the side door leaves an audit record; a policy naming an unknown attribute fails at save; a missing value fails closed; Watch only on one door leaves another door on On

**Done when.** The pdp package no longer imports intent; every door runs the same person and revocation checks.

**What people see.** Admins can set intent per door, and policy test runs show the intent rules.

*Fixes gaps: #11, #13, #14, #16, #29. Folds in: RC12, RC18, RC25, RC27, old feas. 12, 13, 15, ordering 9, FE-M5, FE-S8, FE-S10, gap-list change 7. Effort: M.*

### M7. Reason codes, pack wording, screens show server text

**Scope.** A ReasonCode enum and intentReasonCode fact; WordingRenderer and WordingLint. Every person-facing text (facts, StepWords, holds, card titles, 'lookups', the budget question) renders from pack wording; rule descriptions turn neutral. The door's display name replaces the hard-coded 'console' (StepWords.java:26); the approvals channel comes from the door (ApprovalService.java:867); the machine-account marker (ApprovalGuard.java:233) moves to IdP config. Task, step, card, trail and audit APIs return rendered text and a rule kind; PersonTrailService keeps aliases for old rule ids. The console phrase map (journeyClient.js:68), app.js, approvals.js and the dashboard's audit.js show server text, with a fallback for old records.

**Files.** J/intent/wording/{ReasonCode, WordingRenderer, WordingLint}.java (new), J/intent/service/{StepWords, ApprovalService, PersonTrailService}.java; CON/src/journeyClient.js, CON/public/{app, approvals}.js, DASH/js/audit.js

**Tests.**
- Golden net: identical rendered strings; WordingLint over all packs finds no ids, rule names or file paths; node --check

**Done when.** Same words on every screen (the user checks by eye); ratchet down.

**What people see.** No visible change.

*Fixes gaps: #13, #17, #22, #23. Folds in: RC26, unhomed 1, 5, 6, ordering 4. Effort: L.*

### M7b. Keys and records an auditor can trust

**Scope.** 1) Keys: the gateway won't start without a configured key (a vault or KMS reference in production; a generated key in the git-ignored config folder for local dev). Keys carry an id and rotate, and every seal and chain names the key it used, so a rotated key still verifies older ones (today an empty setting falls back to a built-in key, SecretCryptoService.java:32-50, and the hold keys derive from it, HoldKeys.java:28-57). 2) Must-succeed records: an intent decision or an approval answer is written in line before the step runs or the answer counts; if the write fails, the step or the answer is refused, never lost (today 85 of 91 audit writes run in the background, AuditAsyncConfig.java:18-30, GatewayAuditService.java:2135-2215). Other records stay in the background. 3) A hash chain over each tenant's intent decision and approval records, with a check the dashboard can run. 4) Call inputs are masked in decision records and in admin reads of requests, and shown in full only on the person's own card. The MCP library logs at INFO, so tool responses stay out of the logs, and the demo agents' fixed secrets move to the git-ignored .env (AG/start-agents.sh:75, AG/compose.yaml:28). 5) A feed of intent decisions and answers, with their reason codes (M7), that a customer's SIEM can pull or receive. 6) Intent controls in the SOC 2 and SOX packs: every step checked against the request, risky steps approved by the person, approvals bound to a sign-in, records complete and chained.

**Files.** J/common/crypto/SecretCryptoService.java, J/intent/service/HoldKeys.java, J/audit/{config/AuditAsyncConfig, service/GatewayAuditService}.java, J/intent/record/{IntentRecordChain, IntentRecordFeedController}.java (new), J/compliance/service/*, R/compliance/{soc2-default, sox-default}.json, R/application.yml (MCP logging), AG/{start-agents.sh, compose.yaml}, DASH/js/audit.js

**Tests.**
- The gateway refuses to start without a key; a rotated key still verifies older seals; no record holds a raw call input
- A full audit queue refuses the step instead of losing its record; a tampered record breaks the chain check; the feed carries every decision once

**Done when.** No intent decision or answer can be lost or edited unseen, no built-in key is left in the code, and the finance demo is green.

**What people see.** Admins can check the record chain and stream intent decisions to their SIEM; the SOC 2 and SOX packs show intent controls.

*Fixes gaps: #21, #22. Folds in: gap-list change 11 (third run). Effort: L.*

### M8. Kinds, budgets and lifetimes from the pack

**Scope.** Kind normalizers (IDENT with optional ignored separators and zero-padding, DECIMAL, INTEGER, MONEY with ISO-4217 exponents, EMAIL, ENUM, DATE and TIME read in the door's time zone), each strong (digits, a prefix or a fixed pattern) or weak, so 'AI 202' and 'AI-202' compare equal (today trim plus upper-case, IntentFactsService.java:647-656). The ticker shape and upper-casing move from engine code (IntentCaptureDefaults.java:30, CaptureValidator, IntentFactsService) into finance kinds. A MessageScanner finds strong-kind values, addresses and amounts in agent-written text: for held-skill cards (M15), and from here on in every handover to an agent marked 'acts only through the gateway', where an address the request lacks is refused, an amount too once requests carry amounts (M9), and other values are recorded. Budgets, open limit and lifetimes come from the request form under config ceilings (IntentProperties.java:28-55). One token-lifetime constant replaces three 120 s copies (HopTokenMinter.java:37, StsService.java:39, TaskStateRegistry.java:24). A contract suite runs the same engine cases over both packs, with seeded property tests: intent never allows more than intent off; fuzzed model output never widens.

**Files.** J/intent/kind/*.java incl. MessageScanner (new), J/intent/capture/{CaptureValidator, IntentCaptureDefaults}.java, J/intent/IntentProperties.java, J/sts/service/{HopTokenMinter, StsService}.java

**Tests.**
- Contract and seeded property tests on both packs; flight numbers match with or without separators; weak shapes never scan free text; a date or time compares in the door's time zone; a marked handover carrying an address the request lacks is refused

**Done when.** Golden net identical; no finance shape or limit left in engine Java.

**What people see.** Nothing, except that a planted address in a handover between agents is refused.

*Fixes gaps: #2, #7, #14, #18, #23. Folds in: unhomed 8, PP-S5, PP-M1, gap-list change 4. Effort: M.*

### M9. Request v2 and seal v2

**Scope.** TaskSpec v2: clauses (action, effect, polarity, mood, targets, amount, quantity, date, new values paired with their target, recipients, audience, scope), excluded values and ceilings; money in minor units with currency and op (eq, le, full). Sealed with it: source (PERSON now; AUTOMATED_JOB reserved; runs with no person stay blocked by the no-valid-task gate), door id, conversation id (filled from M11) and the capture-form digest; seal v2 names the key it was sealed with (M7b). FORMAT_VERSION 2 (TaskStore.java:55). A temporary LegacyFormMapper maps today's capture output to v2; v1 'open' or 'unnamed' only becomes an 'offer allowed' signal. From here M8's scanner also refuses an amount the request lacks in a handover to a marked agent. Drop/recreate with a startup constraint check.

**Files.** J/intent/model/{TaskSpec, TaskEnvelope, Clause (new)}.java, J/intent/service/TaskStore.java, J/intent/capture/LegacyFormMapper.java (new), J/intent/entity/IntentTaskEntity.java

**Tests.**
- Seal round-trip, also after a key rotation; a no-person source is denied; golden net through the mapper; a marked handover carrying an amount the request lacks is refused

**Done when.** Finance demo runs on v2.

**What people see.** Nothing.

*Fixes gaps: #1, #2, #4, #13, #14, #16, #18, #20, #21. Folds in: user correction 5, RC22, RC24, ordering 5, PP-M3, PP-M4, gap-list change 4. Effort: L.*

### M9b. "Don't", "only if" and questions

**Scope.** Moved forward from M12, because a misread "don't" or "if" is the silent part of the top gap. The negation, question and condition parts of the ClauseScanner run over the person's words alongside the M9 mapper: negation cues ("don't", "not", "except", "without") set polarity or excluded values; question cues set a question mood; condition cues ("if", "only if", "once") set a conditional mood. Excluded values never pass a read or a change. Rule 47: questions and conditions never act without a card. The cue words live in an English grammar file, not in code. M12 keeps the rest of the scanner (pairs, audiences, every value quoting a typed span) and the generated form.

**Files.** J/intent/capture/ClauseScanner.java (new: negation and mood parts), J/intent/capture/LegacyFormMapper.java, J/intent/model/IntentRules.java, R/intent/engine/grammar-en.json (new; M13 extends it)

**Tests.**
- "Don't sell Tesla yet" never sells; "did we buy Apple?" never buys; "buy Apple if it drops" always asks; "everything except Ford" never reads Ford
- Seeded property test: polarity and mood never widen what a request allows

**Done when.** Plain finance requests are unchanged, and the negation, question and condition cases pass on the live reader.

**What people see.** "Did we buy...?" never places an order, "don't sell yet" is respected, and conditional orders always ask.

*Fixes gaps: #1. Folds in: gap-list change 3 (third run). Effort: M.*

### M10. Add cards, grants and 'Finish the answer'

**Scope.** An off-task read of a grantable kind asks 'Add Microsoft?' (rule 46) instead of a silent pool or a block; comparison words, model flags and fallback only enable this offer. Hold kind ADD: one sealed row per value, grouped per request (HoldStore's unique-key check, HoldStore.java:92-99, changes); ADD rows carry no call identity for priorHold (HoldService.java:208-210) and never say 'do not retry'. Approval appends a grant to an HMAC chain (keyed and rotated as in M7b) and the gateway runs the waiting read once with its own token; the result shows on the card and in chat. Decline is remembered. 'Finish the answer' (the budget card keeps 'Continue') is a new turn on the same request under a fresh delegation: the console keeps turn id and words; the gateway skips capture, counts loops per run, keeps the request usable until the card's result window ends (expiry + 2 min; today it ends at its own expiry, TaskStore.java:251) and serves steps already run from stored results; new consequential steps still get cards. Drop/recreate.

**Files.** J/intent/grant/GrantStore.java, J/intent/result/RequestResultStore.java (new), J/intent/model/{HoldKind, HoldEnvelope}.java, J/intent/service/{HoldStore, HoldService, TaskStore}.java, J/intent/entity/IntentHoldEntity.java; CON/src/{turnContext, server}.js, CON/public/{app, approvals}.js

**Tests.**
- A capture failure never opens reads; Add runs the read once; a declined value is denied without a new card; chain tampering is caught
- An order approved at minute 7 of a 5-minute request: 'Finish the answer' completes with no second card, no second upstream call and no loop trip

**Done when.** 'Apple vs peers' gives one grouped Add card, and 'Finish the answer' completes it.

**What people see.** One 'Add these companies?' card instead of silent extra reads; 'Finish the answer' after approval.

*Fixes gaps: #1, #4, #9, #15, #18, #26, #27. Folds in: RC1, RC2, RC3, RC4, RC24, old feas. 5, 6, 7, ordering 6, nice 8, FE-M2, FE-S9. Effort: L.*

### M11. The person's turn: conversation, pasted text, newer message

**Scope.** Console: a conversation id per chat thread. The composer marks input per span: trusted keyboard input, IME composition and dictation are typed; paste, drop, yank, autofill and scripted or edited-and-resent text are pasted; segment marks are capped in count and size within the 16 KB header limit (application.yml:92). Chips come from the door's pack; an exact gateway-verified chip counts as typed. Gateway: pasted spans masked before capture; values only in pastes are retyped on the card; send words count only when typed; words that carry no marks (other doors, older clients) count as pasted. The reader also sees the person's earlier typed messages in the conversation as context; a value found only there is restated on a card, never pinned silently. A message over the size limit is cut to its typed part, with a notice in the console, instead of making no request. Newer message: TaskCheck gains SUPERSEDED, accepted by check() and claim() only for an approved exact-action run, never via stop() (TaskStore.java:247-251, HoldService.java:574), filed in the step list (IntentFactsService.java:241); the mark is kept in the database, survives a restart and is checked at every door. Same person, door and conversation: the old request's later steps are refused; its exact-action cards stay answerable; open-ended cards close 'No longer needed'. Door setting 'End earlier steps' (default) or 'One request at a time' (today's lock, app.js:1093-1094). Drop/recreate.

**Files.** CON/src/{turnContext, server}.js, CON/public/app.js, CON/test/turnContext.test.mjs (new); J/intent/capture/SegmentMarks.java (new), J/intent/model/TaskCheck.java, J/intent/service/{TaskStore, HoldService, IntentFactsService}.java

**Tests.**
- node --test: paste, drop, IME composition, conversation ids, segment marks capped under the header limit; a pasted 'send to x@y' pins nothing
- After a newer message the old step is refused and listed, while its waiting order card still runs once; two conversations never interact; the old request stays ended after a restart and at the agent door
- Words with no marks count as pasted; a value only in an earlier message is restated on a card; an over-long message still makes a request from its typed part

**Done when.** Paste attack held or denied; typed requests and chips behave as before (the user checks the composer).

**What people see.** Pasted text informs the agent but never decides; a new message ends the old request's leftover steps.

*Fixes gaps: #5, #8, #13, #19, #26. Folds in: RC4, RC7, RC20, old feas. 8, 16, ordering 3, 7, constraint 8, unhomed 7, nice 6, 7, FE-S7, FE-S8, FE-S10, gap-list change 5. Effort: L.*

### M12. Generated capture form and rules v2

**Scope.** CaptureFormGenerator builds each door's capture schema and prompt from its approved pack items, cached by form digest and sealed in the request. CaptureValidator v3 (today v2, CaptureValidator.java:44) with the rest of the ClauseScanner (its negation, question and condition parts came in M9b): clauses, new values paired with their target, audience words; every value quotes a typed span. Code picks the request form from typed cues; a value fitting two kinds needs an adjacent kind noun or pins nothing; model-mapped values only for non-sensitive kinds; a company code or other sensitive kind comes only from an approved alias or, from M17, a resolver, never from the model's memory. Per-form budgets (today 4 s and 256 tokens, IntentProperties.java:83, :98) and a startup grammar-subset check. The served model's fingerprint is measured, and a mismatch with the pinned file counts as a capture failure (today only the model's name is compared). Rule metadata (rule 47 included, from M9b) replaces DENY_FACT, asks() and approvedRunBlock (HoldService.java:258, :436, :599). 'What I understood' on the first consequential card. Live gate: the generated finance form reaches 90% exact match against today's, then the legacy prompt, schema and mapper go. Drop/recreate.

**Files.** J/intent/capture/CaptureFormGenerator.java (new), J/intent/capture/{ClauseScanner, CaptureValidator, IntentCaptureService}.java, J/intent/model/IntentRules.java, J/intent/service/HoldService.java; R/intent/capture-{prompt-v1.txt, schema-v1.json} (removed after the gate), TR/intent/capture/finance-labelled.jsonl (new)

**Tests.**
- Validator cases per clause feature on both packs; the live gate on the local model; old and new fact names coexist during the move; a lesser-known name with no approved alias pins nothing and leads to one Add card; a model with the wrong fingerprint counts as a capture failure

**Done when.** Finance demo green on the generated form; Java ratchet at zero.

**What people see.** 'What I understood' on the first consequential card; a lesser-known company is never quietly swapped for another company's code.

*Fixes gaps: #1, #8, #14, #16, #18, #20, #23, #26, #27. Folds in: RC14, RC18, RC19, RC21, RC24, old feas. 14, 15, ordering 8, constraint 1, PP-M3, gap-list change 3. Effort: L.*

### M13. Pack drafter: kinds, actions, audiences, forms, starter checks

**Scope.** The drafter extends to each door's pack, following handovers into called agents' profiles; skill examples feed kinds and cues for agents that act on their own. Kinds come from every approved value role (target, new value, recipient, destination, scope), clustered by stem per server or agent; across servers it proposes 'same kind?' merges an admin confirms in one click. Shapes: schema format, pattern or enum, then examples generalised by character class (separators included), then masked observed values (masked only, at most 200 per input from the last 30 days, and only the inferred shape is kept), else 'only the exact typed value'. Actions from change and send verbs, nouns and action enums; audience words from sends whose audience the server picks; cue words are inflections plus model synonyms approved one by one; grammar cues (not, unless, each, up to) ship as engine files, extending M9b's grammar-en.json. One request form per reachable action; wording rendered and linted. Approving a pack generates starter capture checks (typed, negated, question, conditional, off-target), written from sources outside the pack (the tools' own descriptions and examples, plus a fixed set of everyday phrasings that ships with the engine), runs them on the live capture and shows the pass rate; a door can't go live below its pass bar (default 85%).

**Files.** J/intent/setup/{PackDrafter, KindClusterer, ShapeInference, StarterChecks}.java, R/intent/engine/grammar-en.json (extended), R/intent/engine/everyday-phrasings-en.jsonl (new), DASH/js/intentSetup.js

**Tests.**
- Re-drafting finance reproduces the reference pack, merging company across alphavantage and broker; overlapping shapes without cues are refused; starter checks report a pass rate and include phrasings not taken from the pack; a door below its pass bar can't go live; shape inference keeps no raw values

**Done when.** The finance capture gate still passes on the re-exported pack.

**What people see.** Admins approve the business words too and see how well requests are understood.

*Fixes gaps: #12, #14, #20. Folds in: user correction 1, PP-M3, PP-M4, PP-S4, PP-S5, PP-S9, gap-list change 9. Effort: L.*

### M14. Labels v2: closed world for every step type

**Scope.** Every input of the pinned schema needs a role; an uncovered input asks when present (rule 45); from here a change adding only an optional input keeps working for calls that don't use it and asks when used. Roles: target, action, amount with unit, quantity, new value of a target, recipient, audience (server-set for a target input), destination, scope, query, payload, pinned, forbidden, ignorable, page size. Changes and sends match one clause (a new value only with its own target); reads match any named target; scope passes on an exact typed value or an admin-approved set; an audience send passes when action, target and typed audience word match (unlabellable today, ToolLabelCatalog.java:250-253). Prompts, resource templates and plain resources get labels: arguments and URI variables reach the PDP (null today, PolicyContextBuilder.java:86, :98); upstream templates are published and a concrete URI routed to its template. A read with no target (top movers, general news, market-wide data) runs only when the request asks for that scope; otherwise it becomes one grouped Add card. Free-text and query inputs are scanned with M8's scanner: an address or amount the request lacks asks. Call identity and loop keys use roles. Drop/recreate.

**Files.** J/intent/service/{ToolLabelCatalog, IntentFactsService}.java, J/intent/model/ToolLabel.java, J/pdp/service/PolicyContextBuilder.java, J/orchestration/HopOrchestrator.java, AG/demo_tools/server.py

**Tests.**
- An uncovered input asks; a new optional input asks only when used; 'AI-202 to B12 and AI-303 to C4' can't be swapped; 'tell the crew of AI-202' passes, AI-305 doesn't; prompt arguments and template variables are checked; 'Apple's price' and 'top movers' decide differently; a planted address in a search query asks; a plain resource is checked like a template

**Done when.** Approved Alpha Vantage tools need no unreviewed-tool cards.

**What people see.** Every input of every tool is understood or asked about; market-wide reads run only when you asked for them.

*Fixes gaps: #1, #5, #6, #7, #9, #10, #16, #20, #27. Folds in: RC24, unhomed 3, constraint 10, PP-M3, PP-M4, PP-M5, PP-S7, gap-list changes 10, 12. Effort: L.*

### M15. Hold any step; approve once at the gateway; hand the outcome back

**Scope.** NOT_HOLDABLE goes (HoldService.java:97, :304); M1's two refusals become cards: a handover to another agent, and an unreviewed tool passing on an address or an amount: asks on skills, prompts and resources become holds; a held skill (a handover to an unmarked agent, or a change or send skill) shows the exact message, and strong-kind values, addresses and amounts the request lacks must be retyped. HoldEnvelope v2 seals the exact call, chain, actor workload id, person, request, conversation, card class, second-approver amount and group, and expiry. Callers are answered at once: tool results are isError with a waiting handle in _meta (passing a tool's own _meta on drops the gateway's io.whiteswansec/toolError key from it, which marks a tool's own error since Step 30); prompt and resource errors carry the ref; A2A gets an auth-required task the same agent reads by tasks/get on its own workload assertion. Approval: claim before the card expires, re-check, mint a token with the approved values living 120 s from the claim, run once. Steps a replayed handover causes are checked against that run's window, not the request's (TaskStore.java:251), limited to the card's values once plus reads already in the request. Prior-hold checks (tools only today, HoldService.java:208-210) cover every step type, so a re-sent step gets its stored outcome. Outcomes are kept in the database and shared across gateway copies; the gateway pushes an outcome if the agent registered for one, else the agent polls. The outside-content mark now decides: once it's set, a change or send step must retype every value the request lacks, and M22's card-free path is off for that request; the response scanner's injection finding sets the mark too. Each hop is narrowed: a handover carries only the request values it names, and one that names none carries reads only. A send to a recipient the person didn't name asks, with the recipient retyped, instead of being refused, also after a capture failure. A held step that carried the caller's own credentials is refused with a plain reason, not shown as a card that can't run (HopOrchestrator.java:166-167, ApprovalService.java:662-665). Drop/recreate.

**Files.** J/intent/hold/{ReplayAdapter, CardBuilder}.java, J/intent/controller/HoldOutcomeController.java (new), J/intent/service/{HoldService, HoldStore, TaskStore, ApprovalService}.java, J/intent/model/HoldEnvelope.java; J/orchestration/{HopOrchestrator, adapter/A2aAdapter}.java, J/protocol/a2a/{A2aTransportConfig, inbound/A2aInboundController}.java, J/security/AgentAssertionVerifier.java, AG/agent_brain.py, J/postprocessor/service/EgressClassificationService.java

**Tests.**
- Skill, prompt and resource asks become holds; a held-skill card flags an off-request flight number
- Approved at minute 9 of a write request, the replayed handover's read and refund run and a later call is refused; a re-sent money skill gets the stored outcome; tasks/get works after the OBO expired and refuses another agent
- After outside content, a change step retypes every value the request lacks; a handover naming no request value carries reads only; a send to an unnamed recipient asks with a retype; a held step on the caller's own credentials is refused with a plain reason; an outcome survives a restart and reaches the agent once

**Done when.** An agent-to-agent refund waits for the person, runs once after approval, and the person sees the result.

**What people see.** You see exactly what one assistant asks another and approve it; results come back to you and to the assistant that asked; a send to someone you didn't name asks instead of failing.

*Fixes gaps: #2, #6, #7, #9, #15, #20, #24, #26, #28. Folds in: RC3, RC5, RC6, RC8, RC9, RC24, RC29, old feas. 1-4, nice 9, PP-M1, FE-M1, FE-M2, FE-M3, FE-S2, FE-S3, gap-list changes 4, 6, 11. Effort: L.*

### M16. Approvals that match the risk; second approvers

**Scope.** Card classes come from labels and risk tiers. Money: the console fetches the card's one-time challenge and starts a forced sign-in with it as the nonce (random today, server.js:255); the approval token must carry it (Keycloak's nonce mapper on the console client), come from a sign-in after the card appeared, be at most 5 minutes old and unused (sub, auth_time and nonce stored); amount and payee retyped. High and medium: a sign-in at most 5 minutes old. Money and high cards also need the sign-in strength the admin sets for their tier (read from the token's acr and amr claims), and the sign-in method is kept with every answer; Microsoft Entra ID and Okta tokens are checked for these claims, and a token without them can't approve a money card (fails safe). Low, reads, lookups, the budget answer, Decline and Stop: the session (today every answer needs a fresh sign-in, ApprovalController.java:82-125). Above the amount an admin sets per action, the hold moves to AWAITING_SECOND with the first approver's sub and sign-in time; members of the action's IdP group, never the requester, see it under 'Waiting for you' in the console's approvals page (today cards list only to their owner, ApprovalService.java:136) for up to the admin's wait (default 8 hours); the gateway runs it after the second approval. An admin can also require a second approver for high-risk changes with no money (permission or contact changes, deletes). Approvers are notified through the door's approvals channel; a backup group is asked when nobody answers in time; when a card expires, the requester is told. Drop/recreate.

**Files.** J/intent/service/{ApprovalGuard, ApprovalService, HoldService, HoldStore}.java, J/intent/model/{HoldStatus, HoldEnvelope}.java, J/intent/entity/{IntentHoldEntity, IntentSignInUseEntity (new)}.java, J/intent/repository/IntentHoldRepository.java, J/intent/notify/ApprovalNotifier.java (new); CON/src/{server, oidc, approvalsClient}.js, CON/public/approvals.js

**Tests.**
- One sign-in can't approve two money cards; one started for card A can't approve card B; a sign-in older than the card is refused; Decline works with an old sign-in
- The requester can't be the second approver; a group member approves hours later and it runs once
- A money card refuses a sign-in weaker than its tier; the sign-in method is stored with the answer; Entra ID and Okta token samples carry the claims, and a token without them can't approve a money card; a high-risk permission change waits for a second approver; an expired card tells the requester

**Done when.** The finance order card needs its own sign-in; the demo is otherwise unchanged.

**What people see.** Each order or refund needs a sign-in for that card; large ones, and high-risk changes if the admin wants, a second approver; approvers are notified; saying no is one click.

*Fixes gaps: #17, #22, #24. Folds in: user correction 3, FE-M3, FE-S5, FE-S8, FE-S9, PP-S1, gap-list change 12. Effort: L.*

### M17. Binding and relations

**Scope.** Structured results checked against pinned output schemas with the MCP SDK's JSON Schema validator (keyword allow-list). Relations drafted only from pinned output schemas or an admin-pinned result shape; every field is user-written until an admin marks it system-written; user-writable fields (CC lists, free-text emails) never back a send recipient or a change target. Observed binding only when the source call's other inputs and page size are fixed; otherwise only gateway-run reads, through the admin PDP, budget and counters, with their own audit row and rate limit. Resolvers from read tools that take a name and return a kind, including a connected directory tool for teams and lists named in a send. An intent_task_binding HMAC chain (M7b's keys); ownership joins; results whose target came from outside content are withheld (errors carrying the ref) until ownership matches; check primitives (duplicates, amount, currency, owner). A relations tab. Drop/recreate.

**Files.** J/intent/binding/*.java, J/intent/setup/RelationDrafter.java (new), J/orchestration/adapter/McpAdapter.java, DASH/js/intentSetup.js

**Tests.**
- A user-written field never binds; an owner mismatch denies; a withheld result is released on approval; a tampered chain is detected; an admin forbid stops a gateway-run read; a ticket's user-written field never picks a change target; 'send it to the finance team' resolves through the directory tool

**Done when.** The synthetic relation binds end to end; finance unchanged.

**What people see.** Agents can act on record numbers you never typed, only when traced to your request through trusted system data.

*Fixes gaps: #1, #7, #9, #18, #20. Folds in: RC15, RC16, RC17, RC24, constraint 2, 3, 4, nice 1, FE-S2. Effort: L.*

### M18. Durable totals, ceilings and request state

**Scope.** intent_task_counter with reserve, commit and release (a timeout counts as spent). Every request counter and mark moves to the database, the capture rate limiter's included (CaptureRateLimiter, TaskStateRegistry), so two gateway copies agree. Per-request caps, and per-person caps per day, week and month, per payee and per currency (amounts in different currencies are never added together), are tenant settings the admin types, never drafted. Rule 25 over-limit. Held money calls keep their reservation while waiting, including for a second approver, and re-check at claim. A rebuilt request counts as tainted. Request lifetime comes from the riskiest action. Money actions with no amount role or amount relation count the full ceiling and always ask. Drop/recreate.

**Files.** J/intent/counter/*.java (new), J/intent/service/{IntentFactsService, HoldService, CaptureRateLimiter, TaskStateRegistry}.java

**Tests.**
- A second refund past 'up to $100' is denied, also after a restart; concurrent reservations; a reservation holds through a second approver's wait
- Two gateway copies on one database agree on every count and mark; a weekly cap holds across days; euros and dollars are never added together

**Done when.** Totals and request state survive a restart and agree across two gateway copies.

**What people see.** 'Up to $100' holds across steps, restarts and gateway copies; admins set daily, weekly, monthly and per-payee caps.

*Fixes gaps: #5, #9, #14, #16, #26. Folds in: RC24, RC27, constraint 11, ordering 11, nice 4, FE-M5. Effort: M.*

### M19. Support refunds, the real way

**Scope.** Mock support MCP servers in the sample agents (search and get ticket, public reply to the ticket's requester, get order, get customer, list payments, create refund, update subscription, update customer) with a deliberate mix: hints and output schemas, one write with a false read-only hint, tools with only a name and description. Three new support agents on free ports. The admin connects them in the dashboard; the gateway drafts labels, pack and relations; two admins approve everything in Intent setup (amount unit, system-written fields, the reply's audience, refund cap, a $500 second-approver amount, which agents act only through the gateway); export, import into a clean tenant, run the requests. The console reads skills from the gateway's agent card (A2aAgentCardService.java:41-62; a file today, a2aClient.js:23-58); 'order-101' goes (server.js:438). Measured: fields accepted unchanged, zero under-labels against a test-only oracle, admin minutes, capture pass rate (at least 85%). The engine diff is empty or listed fixes.

**Files.** AG/demo_tools/support_server.py, AG/support_agents.py, AG/proof/drafting_quality.py (new); CON/src/{server, a2aClient}.js, TR/intent/packs/support/ (exported)

**Tests.**
- pytest for the mock servers; the drafting-quality report; the engine diff check

**Done when.** Support runs end to end with zero engine change; every reason and card reads in support words; finance still green on the same gateway.

**What people see.** Support refunds, replies and plan changes get the same protections, set up by approving drafts.

*Fixes gaps: #12, #14, #18, #20, #23, #25. Folds in: user correction 1, unhomed 7, old feas. 15, PP-M3, PP-S8, gap-list change 12. Effort: L.*

### M20. Proof harness, numbers and pilot pieces

**Scope.** An in-process suite through the real orchestrator, PDP, holds and approvals with fake MCP servers and agents, capture replayed from recordings; a live runner drives console and gateway and reads only the gateway's records. Same-permission pairs (flip with intent on, never off); attacks (another customer's charge, too large an amount, a second refund past the cap after a restart, a planted CC, an email change from ticket text, another ticket read as a resource, an unreviewed 'forward' tool, a pasted address, a swapped pair of changes, an off-request value handed to an agent acting on its own); honest requests and a benign set of 50+ written by someone else. Also drafting attacks (a write described as a read) and approval flows (one sign-in, one money card; nothing runs twice; outcomes released once; a late-approved handover finishes). Also measured: the 'stays local' test (the capture model sends nothing off the machine), capacity of the model server and the gateway, and the time Watch only adds.

**Added 2026-12-11: the pilot pieces.** The suite runs on any customer's config pack, not only ours: their 30 to 50 requests, flipped pairs built automatically, and our attack types planted in their own content (a ticket, an email, a document). A pilot report card read from the gateway's records: decision follows the request, attacks stopped, honest work blocked by mistake, cards per request, admin setup time, and speed. An outside attack set (AgentDojo-style) and attacks that adapt, next to ours. Watch only (M0b) is the pilot's first stage.

**Files.** T/intent/proof/IntentProofSuiteTest.java, TR/intent/proof/*.jsonl, AG/proof/run_proof.py (new)

**Tests.**
- The suite, plus an intent-off control run; the pilot kit runs on a clean tenant with the support pack from M19

**Done when.** 100% of pairs flip; 0 silent wrong actions; under 5% honest steps blocked; at most 1 card per consequential request; 1.0 model calls per message; added p95 under 50 ms per hop; zero under-labels.

**What people see.** Numbers to show customers.

*Fixes gaps: #12, #17, #25, #26, #27. Folds in: nice 5, PP-M1, PP-M2, PP-M4, the 12-11 pilot decisions. Effort: M.*

### M21. Asks that fit real work

**Scope.** Batch cards: one card lists every item, payee and the total, and one money sign-in bound to that card covers it. Follow-ups in the same conversation: reads carry over; any change or send is restated; 'her' or 'that order' become pick cards. A plan card for multi-step requests where the person confirms and fills values; values typed on the card count as typed. Ask load is measured on the benign set and cut only where the proof stays at zero silent wrong actions.

**Files.** J/intent/hold/CardBuilder.java, J/intent/service/{ApprovalService, FrontDoorTaskBinder}.java, CON/public/approvals.js

**Tests.**
- A follow-up passes; values filled on the card count as typed; a batch card shows every payee and the total

**Done when.** At most 1 card per consequential request on the benign set.

**What people see.** Fewer, clearer cards; follow-ups just work.

*Fixes gaps: #19, #20, #27. Effort: M.*

### M22. Fewer cards for exact low-risk steps (last)

**Scope.** After the person confirms a plan, an exact, typed, unconditional step may run without another card only when it is low-risk (a change an admin marked low: no money, send, delete, permission or contact change), its label is approved and closed-world, every value is typed or bound, the agent acts only through the gateway, and the request hasn't read outside content (M15); one use per step. Money always keeps its card in chat. Ships off; an admin turns it on per door after the proof suite and that door's starter checks pass.

**Files.** J/intent/grant/GrantStore.java, J/intent/door/DoorRegistry.java, DASH/js/intentSetup.js

**Tests.**
- Each missing precondition gives a card; one use only; a medium-risk change always gets a card

**Done when.** Proof still at 0 silent wrong actions.

**What people see.** Exact low-risk steps you confirmed run without another card.

*Fixes gaps: #12, #27. Folds in: user correction 3, PP-S1, PP-S9. Effort: M.*

## 11. Risks

- Drafting quality: reads already skip cards, so from the day approved drafts apply, a change or send drafted as a read runs silently. Strictest wins, pins, two admins for the trusted-server mark, preview labels and zero-under-label gates (M4, M5, M19, M20) limit it.
- Review load: one server brings 133 tools; bulk approval only for HIGH reads; admin minutes measured (M19).
- Upstream edits send demo tools back to review. A wording-only change (an Alpha Vantage description edit) no longer stalls a tool, but an input change still does until it's re-approved.
- An agent acting on its own credentials decides inside itself; its handovers are covered only by a card showing the exact message.
- Ask load and per-card sign-ins are the main adoption risk; measured in M20, cut in M21-M22 only behind the proof.
- One local model slot serves capture and drafting; drafting yields, so a large sync may draft deterministic-only.
- Money cards need Keycloak's nonce mapper and group claims; without them they can't be approved, which fails safe.
- Single instance: until M18, request counters live in memory and restart from zero; supersede marks are kept in the database from M11 and outcomes from M15.
- Watch only adds the request capture and a second policy check per step; both times are recorded in M0b (capture per request, the check per step) and measured again in M20.
- M0b needs the Keycloak dashboard client, the gateway-admin role and a dashboard admin account, made by one script the user runs. Without them nobody can change the setting, which fails safe: it stays at its stored or starting state.
- From M0b, Off records each step's state and run and runs the intent startup checks; a bad tool labels file now stops the gateway even in Off. Off also gets the door changes listed in M0b item 3.
- Until M5, the open audit API shows each step's state and would-have result to anyone who can reach the gateway with a tenant header; the dev gateway listens only on 127.0.0.1.
- Until M5, anyone who can reach the gateway can create policies through the open policy routes, so the dashboard treats every policy name as plain text.
- An Off mark that is still waiting to be written is lost if the gateway restarts before the database comes back; that request's later On steps are then not refused.
- An action whose card already ran before its request's first Off or Watch only step can run again if the agent sends it again.
- A saved run report isn't signed. The demo tools' match-report checks a saved file's steps, its words for them, its counts and the gateway's own record of the save, but not a step's reason, effect or values, nor the request summary; signed exports come later.
- In Off and Watch only a step's effect (a read, an order, a send) isn't recorded, so those reports don't show it.
- The "before" report card will look worse than the demo. It stays internal (section 4).
- MCP Java SDK 0.12.1 lags the spec, so pins cover every field the library reads (name, title, description, the six input-schema keys, the whole output schema, the six hints), not fields it drops.
- Upgrading the sample agents' A2A library from 0.3 to 1.x changes every agent card's fingerprint, and maybe its skills'; from M4 each changed card goes back to review, and from M5 its skills are treated as unknown until approved. The library is pinned to 0.3.26 (requirements-lock.txt), and any change to it, 0.3.x included, is made on purpose with the new fingerprints listed first (M2).

## 12. Open points

- Keycloak to confirm: an admin client for the demo scripts (M5), approver-group claims, the nonce mapper on the console client (Keycloak 25+ leaves nonce out of access tokens), and the acr and amr values each sign-in method gives (M16). The dashboard client, the gateway-admin role and a new auth_time on every forced login are checked live in M0b.
- Handing an approved outcome to the asking agent reverses the MVP rule 'result to the person only' (ApprovalService.java:54-55); done only for the same agent, once, after classification.
- Settled in M2: one RFC 8785 class (J/capabilityRegistry/pin/Rfc8785.java) serves pins and M4's card signatures; CanonicalJson keeps its current uses.
- Running approved steps as the person (through a token vault or token exchange) needs its own design before any tool server takes per-person credentials (#28, section 15).
- Per-hop narrowing (M15) is checked for edge cases against the M19 support flows before it's on for every door.
- The model fingerprint check (M12) depends on what the model server reports about the loaded file.
- Tests that boot the whole gateway run on a throwaway PostgreSQL from M0b, using binaries already on the machine; they join CI where the runner has PostgreSQL binaries. The shared dev database stays for read-mostly wiring tests.
- For the owner: whether to delete or rewrite the copies of tool servers' API keys stored before M2 (the tool-server session records' address column, the rate-limit records, older log lines, and log files committed to the sample agents' repository). M2 keeps new copies out and changes no stored record.
- For the owner: whether to add M2's pin contract test and its setup database tests to the CI safety net's required list (.github/scripts/safety_net_ran.py). A database test listed there fails CI wherever the runner has no PostgreSQL.

## 13. Each gap in plain words

Each gap says what's wrong today, why it matters, what fixing it brings, how it compares with what enterprises expect, and where the plan fixes it. The italic evidence line under each one is for engineers: bare Java file names sit under J; "features doc" is intent-authz-mvp-features.md, "analysis" is analysis/real-intent-authz.md, "mvp-poc" is intent-authz-mvp-poc.md and "design" is intent-authz-design.md. Line numbers are as of 2026-12-11; the path roots are at the top of this file.

### 1. The reader misses "don't", "only if", pairs and the right company (P0)

**What's wrong today.** The form the reader fills in has seven fields and no place for "don't", "only if" or "except", and the code that checks it doesn't handle them either. Questions are told apart from orders only by the model's instructions. When a message names two changes, their values sit in one flat list, so they can be swapped between the two (finance orders still get a card). The code checks that each value is backed by the person's words and looks like a ticker, but not that the name was turned into the right code: in tests the model turned Cerebras into CRBP, Ampere into AMP and BigBear.ai into BBAR, and made up codes for made-up names, and a question about AMD came out as an open request. A wrong code points the request at the wrong company: its look-ups run, the right company's are refused, and the person sees the code only after the steps ran. How "don't sell yet" comes out today wasn't tested.

**Why it matters.** Look-ups of the wrong company run with no card and no refusal, and every later check trusts what the reader wrote down.

**What fixing it brings.** "Don't sell yet" is respected, a question never places an order, and a conditional order always asks. A lesser-known name can't quietly become another company's code, and a wrong code's blocked look-up becomes one "Add X?" card. An attacker can't swap the values of two paired changes. *Must-haves moved: 1, 2, 5, 7.*

**Enterprise check.** Meets for English once M17 lands. Judged against names resolved from reference data, such as exchange listings, rather than the model's memory, and against explicit limits as in AP2 payment mandates and Open Banking consents. Other languages come after the plan.

**Where in the plan.** M9 (room for "don't" and excluded values in the request), M9b (new: "don't", "only if" and questions, moved up from M12), M10, M12 (company codes only from approved aliases), M14 (paired changes can't be swapped), M17 (names turned into codes by looking them up with the customer's own tools).

*Evidence: R/intent/capture-schema-v1.json:4-62; R/intent/capture-prompt-v1.txt:6-8; CaptureValidator.java:130-216 (literal vs mapped values at :205-206); TaskSpec.java:19-28; IntentFactsService.java:336-338, :437-438, :452-455; features doc :377, :408; mvp-poc :246 (Known MVP limits), :623 (Found, not fixed); analysis §2 (:115-124), §5 (:190), §6 re-run (:229).*

### 2. Handovers between agents aren't checked or narrowed (P0)

**What's wrong today.** When one agent hands work to another, the message travels as one block of text that's never compared with the request, and a skill's label can't say which input is a target or a recipient. All four finance skills are labelled as reads, so "also move flight AI-305" or an email address inside a handover goes through. Change and send skills are refused whatever the person asked. The receiving agent never sees the request, every agent in the chain draws on one shared allowance, and an off-request instruction is caught only when it turns into a tool call, one step late.

**Why it matters.** Another agent's words travel unchecked, and an agent that acts on its own credentials can act on them with no later check.

**What fixing it brings.** A value the person never asked for, passed from one agent to another, is flagged on a card or refused instead of passing. Changes and sends through agents, like a billing agent handing a refund to a refund agent, run after one card instead of being refused. *Must-haves moved: 3, 4, 5, 6.*

**Enterprise check.** Partly. Judged against OWASP's agentic security list (insecure messages between agents), least privilege (NIST SP 800-53 AC-6) and narrowing each hop (RFC 8693 token exchange). The plan now scans every handover and narrows each hop (M8, M15); messages with fields we can check come after the plan.

**Where in the plan.** M4 (handovers to agents not marked "acts only through the gateway" are refused until M15; a customer with only one admin can't mark agents, so its handovers get cards from M15), M8 (handovers to marked agents are scanned: an address the request lacks is refused), M9 (requests carry amounts, so an amount the request lacks is refused too), M15 (handovers wait for a card; each hop carries only the request values its handover names, and one that names none carries reads only).

*Evidence: A2aMessageMapper.java:70-93; A2aAdapter.java:97, :124-136, :250-256; ToolLabelCatalog.java:230-259; IntentFactsService.java:342-349, :353-370, :440-451, :472-477, :687-690; HoldService.java:303-305; R/intent/tool-labels.json:104-131; HopOrchestrator.java:100-101, :331-372; J/sts/model/TaskRefClaim.java; GatewayAgentEntity.java:42-119; AG/billing_agent.py:88-89; AG/refund_agent.py:65-66; analysis §2 item 2, §3 rows 3-5 (:146-148), §5 (:189).*

### 3. Anyone who can reach the gateway can change what intent trusts (P0)

**What's wrong today.** The gateway's admin settings and its tool-server settings accept calls from anyone who can reach it over the network, with no sign-in. Sign-in protects only the doors agents use, and only when sign-in mode is on, a mode that is itself set through the open admin settings. The customer account is taken from a field in the request that anyone can set, and any web page may call. So a caller can change or delete the sign-in setup and the sign-in server the gateway trusts, repoint tool servers (which keep their stored keys), make "test connection" send stored keys to any address, edit or switch off policies, approve or block people, register agents, rotate signing keys, add custom facts, disconnect tool servers and read every audit record. Sign-in tokens aren't checked for who issued them or who they're meant for, the gateway trusts any certificate when it fetches the sign-in server's keys, and admin changes are recorded under a name the caller supplies, while policy edits record no one. On the plus side, intent's own rules live only in code, and the demo listens only on the local machine.

**Why it matters.** Intent is only as good as the keys, servers and facts it trusts, and changing any of them needs no sign-in.

**What fixing it brings.** Nobody can repoint the sign-in server, switch off a block or send a stored key elsewhere without signing in as an admin, and a web page can't make these calls either. Every change to what intent trusts has a named, signed-in admin behind it. *Must-haves moved: 1, 3, 6.*

**Enterprise check.** Meets once M5 lands. Judged against CWE-306 (no sign-in for a critical function) and CWE-295 (unchecked certificates), RFC 8725 and RFC 9068 (check a token's issuer and audience), NIST SP 800-53 AC-3, CM-5 and AU-3, and SOC 2 CC6.1 and CC8.1.

**Where in the plan.** M0b (sign-in for the intent setting and run reports), M3, M4 (the setup screens and calls need a signed-in admin from their first day), M5 (every admin and tool-server call, reads included; the customer taken from the sign-in; sign-in and certificate checks; a named admin on every change).

*Evidence: GatewaySecurityConfig.java:47-84; R/application.yml:130; CorsConfig.java:20-31; TenantInterceptor.java:24-35; AuthConfigController.java:49-56, :119-133; AuthConfigService.java:87-108, :220, :251-262, :272-279, :512-513, :535-536, :554, :660-680, :692-712; ServerConfigService.java:111-140, :224-236; McpClientController.java:115-137; HumanUserController.java:92, :108, :129; StsAdminController.java:61; PolicyService.java:390; GatewayAuditService.java:1222-1264; CustomAttributeService.java:300-307; IntentRuleSet.java:28-39, :132-138; DASH/js/api.js:8-16; features doc :381, :400, :432.*

### 4. Requests widen by themselves (P0)

**What's wrong today.** A request turns "open" when a comparison word appears anywhere ("vs", "compare", "rivals", "peers", "stack up" and a few more), when the model flags unnamed companies, when a company is dropped or none is named, or when the reader fails: the model is down, errors, takes over 4 seconds, reports a different model, is unsure, or returns a broken form. An open request can look up 10 companies nobody named, with no card, and gets 100 steps instead of 30 per named company. Even "compare Apple with Microsoft" opens. After a reader failure, an order isn't treated as off-request whatever company it names; it goes to a card. In a request with named companies, any other look-up is a hard block with no card, so a missed peer, a wrong code or "TSLA,GM,F" in one call stops honest research dead.

**Why it matters.** A slow model or one word like "vs" widens look-ups with nobody seeing it. That makes two demo lines untrue for "Apple vs last week" or a timed-out reader: "ask about one company and they may not" and "a step outside your request never runs".

**What fixing it brings.** A hijacked agent can't read 10 unnamed companies just because the message had "vs" or the model timed out, and an order made after a reader failure, for a company nobody named, is refused. A missed peer or a wrong code gets one "Add X?" card instead of a dead stop. *Must-haves moved: 2, 5, 7.*

**Enterprise check.** Meets once M10 lands; M1 caps open requests before that. Judged against fail-safe defaults (a control narrows when something it depends on fails), NIST SP 800-53 SC-24 and AC-6, and OWASP's "excessive agency" risk: scope grows only with consent.

**Where in the plan.** M1 (a reader failure never widens; every open request is capped at one company's allowance and 3 unnamed values), M9, M10 ("Add X?" cards).

*Evidence: CaptureValidator.java:95-99, :123-132, :216; IntentCaptureService.java:130-163, :193; CaptureModelClient.java:29-30, :100; IntentFactsService.java:334-335, :360-367, :440-448, :489-493; IntentProperties.java:49, :52, :55, :83; application.yml:152-154; IntentRules.java:91-94, :101-103; ToolLabel.java:58-75; features doc :41, :42, :413, :415, :417; analysis §2 (:126-133), §5 (:188).*

### 5. Old requests stay alive (P0)

**What's wrong today.** Each message gets a fresh request and there's no conversation id, so a new message doesn't end the old request. A request ends only when it expires (5 minutes for a change or send, 15 for reads), hits the loop limit, or the person presses Stop, which only the budget card offers. A "revoked" status exists, but nothing sets it. Admins can revoke a token or an agent's session, not a request, and the agent-to-agent door doesn't check revoked passes. Refused or held steps give their count back, so repeated refusals never trip the loop limit, and an agent can keep trying until the request expires.

**Why it matters.** Agents keep reading under an old request after the person moved on, and an agent holding two live requests can pick the wider one. Our own analysis says "ends with the request: yes" in one place and lists this leak in another.

**What fixing it brings.** When the person moves on, the old request's leftover steps end. A hijacked agent can't keep working under an old request. The person can press Stop on any running request, and an admin can end one. *Must-haves moved: 3, 6, 8.*

**Enterprise check.** Meets once M11 lands. Judged against OWASP session guidance (end on logout or a change of context, revoke on the server), NIST SP 800-207 tenet 3 (access granted per session), and newer input replacing older runs (LangGraph double-texting, GitHub Actions cancel-in-progress).

**Where in the plan.** M1 (a Stop the person can press; a request ends after repeated refusals), M5 (an admin "end this request"), M11 (a newer message ends the old request, the end survives a restart, and every door checks it), M14, M18.

*Evidence: CON/src/turnContext.js:51-54; CON/src/llm.js:87-91; FrontDoorTaskBinder.java:155-190; IntentProperties.java:28, :31, :46, :52, :55; TaskStore.java:146-149, :247-251; IntentFactsService.java:224-233, :353-370, :489-493, :748-762; IntentReservation.java:97-111; ApprovalService.java:328-335, :350; CON/public/app.js:772-773; TaskController.java:53-74; IntentTaskEntity.java:93; IntentTaskRepository.java:20-25; StsAdminController.java:99-151; HopTokenMinter.java:65; features doc :382, :386, :430; analysis :151 vs :191.*

### 6. Few tools carry labels (P0)

**What's wrong today.** There are 16 labels (12 tools and 4 skills, all finance) in one file built into the gateway: the same for every customer, with no approver, reason or version, and changing one means a rebuild and a restart. Nothing drafts labels: the gateway keeps only a tool's name, description and input format and a skill's id and description, so the titles, hints and output formats servers declare are dropped, and resource templates aren't listed at all. An unlabelled tool stops at a card that lists the exact values but can't say what the step does; the value checks and retyping are skipped, and nothing looks for addresses or amounts in its inputs. Unlabelled skills are refused, so the sample billing and refund agents' skills are refused with intent on. Prompts and resources can't be labelled and pass as plain reads, with no check of what they touch. Nothing lists granted tools that lack a label.

**Why it matters.** A granted prompt or resource runs under any request, and a planted "forward" through an unlabelled tool reaches the person as an approvable card that can't say what it does. The demo line "a tool nobody has labelled isn't trusted" holds for tools only.

**What fixing it brings.** A planted "forward" through an unreviewed tool is refused. Honest skill calls become handovers or cards instead of refusals, and approved tools stop producing blind cards. Admins get labels per customer with approver, reason and history, drafts that show their evidence, and a startup list of granted tools that lack a label. *Must-haves moved: 4, 5.*

**Enterprise check.** Meets once M14 lands. Judged against the MCP spec (clients treat a server's own hints as untrusted unless the server is trusted), OWASP's tool-misuse risk, NIST SP 800-53 AC-3, and drafts shown with their evidence before a person approves, as Microsoft Purview does.

**Where in the plan.** M1 (unlabelled means "change plus send"; a startup list), M2, M3, M4, M5 (drafted, approved and locked to the reviewed version), M14 (every step type, now plain resources too), M15.

*Evidence: R/intent/tool-labels.json:2-132; ToolLabelCatalog.java:49, :55-56, :95-100, :192-199; application.yml:149; McpCapabilityRegistrar.java:181-188; A2aCapabilityRegistrar.java:36-48; McpSessionManager.java:282-324; IntentFactsService.java:327-331, :342-344, :381; IntentRules.java:99-100; ApprovalService.java:725-728, :756, :793; HoldService.java:97-98, :303-305, :499-506; PolicyContextBuilder.java:85-86, :97-98; BuiltInRecognizers.java:26, :30 (used only by the egress classifier); AG/billing_agent.py:88-89; AG/refund_agent.py:65-66; features doc :34, :411, :427.*

### 7. Most inputs aren't checked, and nothing follows read data into a send (P0)

**What's wrong today.** Labels know four kinds of input: the target, buy or sell, the quantity, and the recipient. Every other input is never compared with the request. A read with no company in it (top movers, general news, market-wide data) passes under any request. Buy or sell and the quantity are compared only when the person gave them, so for "buy AAPL" any quantity passes the check and the card is the only brake. The report-sending tool has no target, so what it sends isn't checked. Nothing parses search queries and nothing tracks where read data goes. A send after a read isn't silent: it's refused or carded with exact values. The silent paths are reads with no company and data leaving through an unchecked input of a read tool.

**Why it matters.** Those reads run under any request, so the same-permission test fails for them.

**What fixing it brings.** A market-wide read runs only when the request asks for one, so "Apple's price" and "top movers" decide differently, and every input of every approved tool is checked or asked about. Planted CC fields and stray inputs on change and send tools stop working. *Must-haves moved: 4, 5.*

**Enterprise check.** Partly. Judged against NIST SP 800-53 AC-3 and AC-4 (access and information-flow control), OWASP's tool-misuse risk, and MCP's advice to show tool inputs before calling. The plan now adds the scope rule for reads with no company and a scan of free-text inputs (M14); tracking where read data goes, and parsing search queries, come after the plan.

**Where in the plan.** M1, M4, M5, M8, M14 (every input gets a role; a scope rule for reads with no company; free-text and query inputs scanned for addresses and amounts the request lacks), M15, M17.

*Evidence: ToolLabel.java:34-44, :58-65, :111-121, :148-154; ToolLabelCatalog.java:237-240; IntentFactsService.java:338, :440-443, :456-481, :764-778; R/intent/tool-labels.json:53-68, :79-86, :96-103; IntentRules.java:88-90, :106-107; ApprovalService.java:756; analysis §1 (:56-57), §4 item 5, §5 (:189).*

### 8. Pasted text counts as typed (P0)

**What's wrong today.** The console sends the person's last message as their words, only trimmed. Nothing marks what was typed and what was pasted, and a suggestion chip sends fixed text that also counts as the person's words. Every value the reader writes down must be backed by the words, and pasted words count. So a paste can open look-ups (a comparison word inside it opens the request), name a target, or supply both the send word and the address, which puts a planted address on the send card. Orders and sends still wait for a yes, but the card asks for a retype only after outside content was read or the reader failed, and nothing on it says a value came from a paste.

**Why it matters.** A pasted email, ticket or alert can widen what the person asked: words that aren't the person's end up deciding the scope.

**What fixing it brings.** A planted line in a paste can't open look-ups, name a target, or supply a send and an address. Pasted text still informs the agent, and a value found only in a paste is retyped on the card. *Must-haves moved: 1, 6.*

**Enterprise check.** Meets for our console once M11 lands. Judged against OWASP's prompt-injection guidance (separate and mark outside content), Microsoft's Spotlighting, and Google DeepMind's CaMeL (only the person's own request decides what may run). Words signed by the person come after the plan (see #13).

**Where in the plan.** M11 (typed and pasted marks; words with no marks, from other doors or older clients, count as pasted), M12.

*Evidence: CON/src/turnContext.js:22-36, :61-64; CON/src/mcpClient.js:40-51; CON/src/a2aClient.js:125-128; CON/public/app.js:288-295, :1085-1101, :1324; CON/src/server.js:423-440; CON/config/a2a-skills.json:6-8; TurnWords.java:15-18, :26, :49; CaptureValidator.java:139, :198-206, :216, :278-293, :301-332; ApprovalService.java:725-728, :802-813; features doc :33; analysis §6 principle 2 (:242), pick 3 (:254).*

### 9. Reading outside content changes no rule, and part of some tools' answers is dropped (P0)

**What's wrong today.** After an agent reads a prompt, a resource, an unlabelled tool or a tool marked as outside content, the request is marked "has read outside content". No rule reads that mark: it only adds a warning line to later cards and a retype of the quantity or recipient on order and send cards. A tool error or another agent's failed task still sets the mark, but errors the gateway raises itself don't, and those include another agent's error reply, whose text still reaches the calling agent. Agents get only a tool's plain text: the data part of its answer is dropped, and the tool's error flag is always sent as false. An agent calling another agent gets only the first text part of the reply, and a failed task looks completed. The response scanner only records what it finds.

**Why it matters.** Planted text in another agent's error reply skips the retype on the next order or send card, and nothing tightens after outside content was read.

**What fixing it brings.** Planted text in an error still forces a retype, and once the mark feeds decisions, every later change or send retypes the values the request lacks. Agents get each tool's whole answer, data included, and the true error flag. *Must-haves moved: 5, 6.*

**Enterprise check.** Meets once M15 lands. Judged against OWASP's indirect prompt injection (through tool results) and agent goal hijack risks, CaMeL-style tracking of untrusted data, and MCP's structured results and error flags.

**Where in the plan.** M1 (every failed outside result sets the mark, including errors the gateway raises and other agents' error replies), M2 (whole tool answers and true error flags; another agent's whole reply with its real status), M15 (a rule reads the mark; the scanner's injection finding sets it too), plus M5, M10, M14, M17 and M18.

*Evidence: IntentFactsService.java:225-226, :381, :412; TaskState.java:50-54; TaskStateRegistry.java:38-46; IntentRules.java:78-110; HoldService.java:483-487, :498-506; ApprovalService.java:725-728, :802-813; HopOrchestrator.java:340-342, :369, :666, :1306, :1348-1361, :2053-2060; McpAdapter.java:78-83, :99-100; ToolCallOrchestrator.java:42-45; CapabilityResult.java:13-14, :22-24; A2aAdapter.java:163-173, :193-233; A2aMessageMapper.java:112-113; EgressClassificationService.java:49-50, :81-87; features doc :423.*

### 10. A changed tool or agent card keeps its approval (P0)

**What's wrong today.** Labels don't record what a tool or an agent card looked like when it was labelled. Every sync deletes and re-adds the tool list without comparing, and a label breaks only when an input it names disappears, so a read tool that gains a "forward to" input keeps its label. Labels are keyed by the tool's published name, with no customer and no server address: a renamed server loses its labels, and a repointed or same-named server inherits them. Server names may contain "_", so two servers can publish the same tool name (what happens then wasn't tested). Agent cards are read at startup and when an admin adds an agent (an imported card is taken as posted until the next restart reads the card the agent serves, and the detail and health views fetch without registering), and their signatures aren't checked.

**Why it matters.** A tool can change what it does after approval and keep running under the old label, and a new server can take over an old name's labels.

**What fixing it brings.** A "rug pull", where an approved read later gains a forwarding input, is blocked or asked about until an admin re-approves it, and a same-named server elsewhere inherits nothing. Every change lands in a review list that shows what changed. *Must-haves moved: 4, 6.*

**Enterprise check.** Meets once M5 lands. Judged against OWASP's agentic supply-chain risk, MCP-Scan (it pins tool definitions against rug pulls) and Chrome (an updated extension that wants new permissions stays off until the user accepts). The fingerprints cover every field the gateway's tool-server library reads, which is more than it passes on to agents; fields the library doesn't read yet are covered after its upgrade, which comes after the plan.

**Where in the plan.** M2 (a fingerprint of every declared tool, prompt, resource, template, skill and agent card, with its history), M3 (labels per customer and per server address), M4 (agent cards re-fetched and their signatures checked), M5 (a tool whose fingerprint changed is treated as unknown; a wording-only change keeps the tool working with the approved wording until re-approved), M14.

*Evidence: ToolLabel.java:34-44; ToolLabelCatalog.java:55-56, :95-100; McpCapabilityRegistrar.java:157-162, :323-325; IntentFactsService.java:718-733; A2aCapabilityRegistrar.java:64-66; ServerConfigService.java:56, :111-127; ServerConfigRequest.java:21; McpToolEntity.java:14-17; CapabilityRegistryService.java:30-31, :42-50; AgentSourceReconciler.java:42-49; A2aAdminController.java:67, :113; McpSessionManager.java:102-105, :129-155, :273-324; CanonicalJson.java:15-19; G/pom.xml:393-395; features doc :410.*

### 11. Policy facts can be missing or overridden (P0)

**What's wrong today.** The policy engine reads a missing value as false. That keeps the "no valid request" gate closed in our engine, but a standard policy engine (Cedar, the policy language we follow) would skip the gate instead. Saving a policy only checks that it says allow or deny. A condition the engine can't read is dropped with a debug log, and a policy with no failing condition matches, so a misread allow covers everything in its scope. Our notes also say the engine reads only the first "when" and the first "unless", keeps one side of an "or", and reads "not x" as "x" (not re-checked in code). A misspelt intent fact fails silently. Custom attributes are applied after the built-in facts and can replace them, including values an admin sets to come from the incoming request, which the caller controls; only the "intent" prefix is protected.

**Why it matters.** A typo or an unreadable condition can switch an admin's check off with no error, and a custom fact fed from the incoming request can overwrite a built-in fact that rules rely on, such as whether the request came from a verified person.

**What fixing it brings.** A policy that names something the engine can't check, or that it can't read, fails when it's saved instead of quietly at run time. A value the caller sends can no longer stand in for a built-in fact. *Must-haves moved: 4, 6.*

**Enterprise check.** Meets once M6 lands. Judged against Cedar's schema validation and its "has" check for missing values, and Amazon Verified Permissions, which validates every policy against a schema when it's created or changed.

**Where in the plan.** M0 (a contract over every fact name), M1 (unknown intent facts, unreadable conditions and reused built-in names refused at save), M6 (policies checked against the list of facts that exist; a missing value fails closed instead of reading as false).

*Evidence: IntentRules.java:16-19, :83-87; CedarPolicyEngine.java:230-246, :519-528, :738-749, :798-813; PolicyService.java:334-337; CustomAttributeService.java:23, :196, :300-307; IntentFactsService.java:179; features doc :388, :428; mvp-poc :154-165 ("Engine quirks"); analysis §5 (:216).*

### 12. Drafting and approving a setup has open holes (P0)

**What's wrong today.** Nothing is drafted yet, so these are holes in the plan's own design. One admin can set the "trusted server" mark, which counts as the independent signal, so a server's own claims that its tools only read can reach high confidence and qualify for bulk approval; the second-admin rule didn't cover the mark. Test checks for a pack came only from the pack's own approved wording. Reads skip cards today, so a change or send drafted and approved as a read would run with no card as soon as approved drafts apply. The preview run was marked "later", reviewing a 133-tool server went one by one except for high-confidence reads, admin time had no target, and nothing said how many masked real values feed shape detection or for how long.

**Why it matters.** Once drafts apply, a wrong label is a silent wrong action, and one admin's mark can lift a whole server into bulk approval.

**What fixing it brings.** A lying or compromised server can't get a write described as a read bulk-approved through one admin's click. Onboarding a large server becomes a bounded, grouped review with a time target, and each customer sees how new labels would decide, in a preview, before they're enforced. *Must-haves moved: 4, 6.*

**Enterprise check.** Meets once M13 lands. Judged against SOX IT general controls and NIST SP 800-53 AC-5 and CM-5 (two people to loosen a control), Cloudflare API Shield (learned schemas are reviewed before they're enforced), and GDPR's data-minimisation and storage-limit rules for the masked values.

**Where in the plan.** M4 (the trusted-server mark needs a second admin), M5 (new labels can run as a preview first; grouped approvals with a time target), M13 (test checks from outside the pack; a rule for masked values), M19, M20, M22.

*Evidence: ToolLabelCatalog.java:49; IntentRules.java:78-110; IntentFactsService.java:440-444; the 12-11 plan before this update (its decisions on who approves and on labelling, M4 and its risks).*

### 13. Requests come only from our console, the words aren't signed, and side doors check less (P1)

**What's wrong today.** Only a sign-in from our console, one fixed client, can start a request or answer a card. The console's key-only mode (no personal sign-in), Claude Desktop, scripts and other chat apps carry no request and are refused while intent is on. The console server holds the person's token and takes the message from the browser, so the words aren't signed by the person. The sealed request is our own format inside our own sign-in tokens, not a standard one. The agent-to-agent door doesn't check the person's status or revoked passes, so a blocked person's request still reaches the agents (their tool steps are refused), and the side door for direct tool calls logs a revoked pass without an audit record.

**Why it matters.** Enterprises reach agents through Copilot, ChatGPT and their own chat apps, so a console-only front door limits where intent works, and every door needs the same checks.

**What fixing it brings.** Each customer registers its own front doors, each with a display name and an approvals channel, so a second sign-in client can carry the person's words. A blocked person's request stops at every door. *Must-haves moved: 1, 3, 4.*

**Enterprise check.** Partly. Judged against OAuth Transaction Tokens (an IETF draft), AP2's mandates signed by the user, and NIST SP 800-207 tenet 6 (checks on every request). The plan now gives every door the same checks (M5, M6, M11); other front doors such as ChatGPT, Copilot and Claude, words signed by the person, and a standard transaction token come after the plan.

**Where in the plan.** M5 (sign-in tokens checked for issuer and audience), M6 (doors per customer; the same person and revocation checks at every door; an audit record for revoked passes), M7, M9, M11.

*Evidence: IntentProperties.java:40; application.yml:150; FrontDoorTaskBinder.java:290-321; CON/src/server.js:181-197, :453-473; ApprovalGuard.java:177; J/sts/model/TaskRefClaim.java:21; StatelessIdentityService.java:104-107, :125; StatelessMcpServerInitializer.java:295-296; DoorChecks.java:61-115; HttpMcpAuditFilter.java:175-176, :221; HopTokenMinter.java:61-67; features doc :385, :418, :430; mvp-poc :123, :125; analysis §3 row 1 (:144), §4 item 7.*

### 14. Only stock requests are understood (P1)

**What's wrong today.** The request form is finance only: a read, or "place a buy or sell order now". Targets must look like stock tickers, quantity is a share count, a send has one recipient, and there's no place for amounts, record numbers, actions or dates. Outside finance, only ticker-shaped values can be written into the request, so requests come out open and read-only. What happens next depends on labels. Today only the 16 finance tools and skills have labels, so every non-finance tool step stops at the same unreviewed-tool card whatever was asked, every non-finance skill is refused, and prompts and resources pass as reads. With labels, as our paper walk-through assumed, reads pass for up to 10 values whatever was asked, a labelled change naming a record is refused as off-request, and a send is refused unless a send word was typed. Either way the decision doesn't follow the request. Finance shapes and limits are written into the engine or into one global set of settings: "AI 202" and "AI-202" count as different values, lifetimes, limits and budgets are global, and the 2-minute token life is written in three places. There's no store or check for config packs, and the policy engine depends on intent code.

**Why it matters.** In the 12-10 walk-through of four business flows, 114 steps gave 48 right, 40 honest steps blocked, 14 wrong steps through and 12 not handled. All four flows failed the same-permission test, and the real reader wrote the named service into the request in 0 of the 17 operations requests that named one. In the walk, reads passed whatever was asked; that path is #4's open request, and this gap is why every request ends up open.

**What fixing it brings.** "Refund order 42 up to $50" fixes the order and the amount in the request, so a refund of order 43, or of $80, is outside the request. A new business is set up by approving drafted words, actions and forms, with no engine change. *Must-haves moved: 2, 5.*

**Enterprise check.** Meets for English once M19 lands. Judged against setup as data, drafted by the system and approved before it's enforced (AWS IAM Access Analyzer, Cloudflare API Shield), and NIST SP 800-53 CM-3 change control. Other languages come after the plan.

**Where in the plan.** M0, M6, M8 (now with a date and time kind), M9 (now with a date field), M12 (90% exact on finance), M13 (a door can't go live below its pass bar), M18, M19 (support refunds, 85% or more).

*Evidence: R/intent/capture-prompt-v1.txt:6-12; R/intent/capture-schema-v1.json:4-62; IntentCaptureDefaults.java:30; CaptureValidator.java:44, :58-60, :187-213, :216; TaskSpec.java:19-27; R/intent/tool-labels.json:4-132; IntentFactsService.java:327-331, :446-454, :647-656; IntentRules.java:88-94, :99-100; HoldService.java:303-305; IntentProperties.java:28-55; HopTokenMinter.java:37; StsService.java:39; TaskStateRegistry.java:24; CedarPolicyEngine.java:3, :352; PolicyService.java:5; analysis §6 (:229); partner update §3 (label assumption).*

### 15. Only tool calls can wait for a yes (P1)

**What's wrong today.** Skills, prompts and resources can't wait for a yes: an ask on them becomes a refusal. The one exception is the budget question: the "continue?" card is raised, but that step is still refused and can be tried again after Continue. The check for an earlier held step covers tools only. The agent-to-agent door accepts only one-shot messages and returns a task id it never stores, so there's nothing to check back on. After a yes on a tool call, the gateway runs it once with the server's credentials; the result goes only to the approvals page, and the agent was told not to retry. Continue works only on budget cards. A change or send request lasts 5 minutes while its card can wait 10, and after that only the approved run itself may use the request, so the chat can't pick the work back up.

**Why it matters.** Honest work that needs a yes on a skill is turned away, and the agent can't pick up an approved result. That's how people end up switching checks off.

**What fixing it brings.** A handover, prompt or resource waits for a card instead of failing, and after a yes the work finishes in chat with no second card for steps already run. An agent-to-agent refund waits for the person, runs once, and the result comes back to the agent. *Must-haves moved: 4, 7.*

**Enterprise check.** Meets once M15 lands. Judged against OpenID CIBA (the waiting app polls for the decision), A2A's "auth required" task state that the caller polls, and Stripe-style idempotency (a repeated request gets the stored result).

**Where in the plan.** M10 ("Finish the answer"), M15 (any step can wait; outcomes kept in the database, so they survive a restart; the agent polls, or gets a push if it registered for one). Handing the outcome to the agent reverses today's "result to the person only" rule (section 12).

*Evidence: HoldService.java:85-89, :97-98, :208-211, :261, :294-305; ApprovalService.java:54-55, :282-288, :518-550; ApprovalController.java:105-119; A2aInboundController.java:48, :113-115; A2aMessageMapper.java:96-110; HopOrchestrator.java:966-967; CON/public/approvals.js:5, :11; IntentProperties.java:31, :34; application.yml:155; TaskStore.java:146-149, :251; features doc :380; mvp-poc :76.*

### 16. Money limits are dropped (P1)

**What's wrong today.** The request form has no amount, currency or limit field. The only number it keeps is an order's share count, and even that is dropped when a limit word sits near it ("up to", "at most", "no more than", "max", "under", "below", "or less" and a few more), when a currency sign, currency word or percent touches it, or when the message has more than one number. So no step checks "up to $100" or "max $5,000"; orders and sends are safe only because every one waits for the person. Step counts live in memory and restart from zero, and there's no per-person or per-day total.

**Why it matters.** "Refund up to $50" can't be enforced, so every money step must ask, and no limit survives a restart. Payment schemes set limits per payment and per period (Open Banking, AP2).

**What fixing it brings.** "Up to $100" becomes a ceiling the gateway enforces, across steps and restarts. Admins type per-request and per-person caps. An inflated amount, or a second refund past the cap, is refused instead of being left for the person to spot. *Must-haves moved: 2, 5.*

**Enterprise check.** Meets once M18 lands. Judged against Open Banking UK's variable recurring payment limits (per payment and per period), AP2 mandates, and PSD2 RTS Art 5 (the approval is bound to the amount and payee).

**Where in the plan.** M6, M9 (money with its currency and "at most"), M12, M14, M18 (durable totals; now also weekly and monthly caps, per-payee caps, and caps per currency, with no adding across currencies).

*Evidence: R/intent/capture-schema-v1.json:35-47; CaptureValidator.java:67-77, :102, :153-164, :249-276; IntentRules.java:101-107; TaskStateRegistry.java:14-16, :26, :38-46; TaskState.java:24-25, :50-54; FrontDoorTaskBinder.java:164-165; features doc :387; analysis §2 item 1.*

### 17. Approval sign-ins aren't tied to the card or checked for strength (P1)

**What's wrong today.** All four answers (Approve, Decline, Continue, Stop) need a sign-in at most 5 minutes old. The gateway checks the sign-in's age, that it came from the console, that the person is active and that it isn't revoked. Nothing ties a sign-in to a card or marks it used, so one sign-in answers any of the person's cards for 5 minutes. Forcing a fresh login is up to the console, not the gateway. How the person signed in is read only to tell a person from a machine; nothing checks whether it was a password alone or a second factor. Whether Microsoft Entra ID or Okta sign-ins carry the details this check needs wasn't tested.

**Why it matters.** Money approvals need a sign-in bound to the amount and payee, and one fresh session, or a console cookie stolen within the window, can answer every waiting card. Saying no also costs a sign-in.

**What fixing it brings.** One sign-in can't approve several money cards, or a card other than the one shown. Decline, Stop and low-risk answers become one click; only money and high-risk cards cost a sign-in, at the strength the admin sets for that risk. *Must-haves moved: 1, 7.*

**Enterprise check.** Partly. Judged against PSD2 RTS Art 5 dynamic linking (modelled, not claimed), OpenID CIBA binding messages, RFC 9470 step-up sign-in and NIST SP 800-63B AAL2 (a second factor). The plan now covers sign-in strength per risk and checks Entra ID and Okta (M16); showing the amount and payee on the sign-in screen itself comes after the plan.

**Where in the plan.** M7, M16 (one sign-in per money card; strength per risk tier; Entra ID and Okta checked), M20 (sign-ins per request measured).

*Evidence: ApprovalController.java:82, :97, :110, :125; ApprovalGuard.java:176-179, :186-211, :226-251; TokenClassificationService.java:43-167; IntentProperties.java:40, :70; application.yml:160; CON/src/server.js:249-273; HoldService.java:498-507; features doc :38, :392.*

### 18. Record numbers can't be handled (P1)

**What's wrong today.** Targets must look like a stock ticker, so a record number like 10482 is dropped and the request opens. Labels know only target, buy or sell, quantity and recipient. No tool outside finance has a label today, so every record step there first stops at the card that can't say what the step does. With a labelled change tool, a change naming no target, or a target the request didn't name, is refused as off-request with no card (after a reader failure it goes to a card). Open reads of up to 10 unnamed values pass. Nothing links a record number back to the person's words.

**Why it matters.** Most business work runs on record numbers: orders, tickets, payments. Without them, outside finance every change either stops at a blind card or is refused, and every read is open.

**What fixing it brings.** "Refund order 10482" becomes a request the gateway can hold and check, and records that follow from it can be used without retyping. A customer's ticket text can't pick another customer's order. Agents act on numbers the person never typed only when the gateway can trace them to the request through trusted system data; our analysis calls this the keystone. *Must-haves moved: 2, 5.*

**Enterprise check.** Meets once M17 lands, proven on mock support tools. Judged against the top OWASP API risk (object-level authorization), OWASP's excessive-agency risk, and checking results against their declared output format.

**Where in the plan.** M1, M8, M9, M10, M12, M17 (now also: a change target never comes from a field users can write), M19.

*Evidence: IntentCaptureDefaults.java:30; IntentProperties.java:101; R/intent/capture-prompt-v1.txt:7; CaptureValidator.java:191-195, :216; TaskSpec.java:19-27; ToolLabel.java:34-43; R/intent/tool-labels.json:4-131; IntentFactsService.java:440-455; IntentRules.java:91-94, :99-100; analysis §6 principle 6 (:246), pick 4 (:255).*

### 19. Follow-ups lose their context (P1)

**What's wrong today.** The gateway gets only the person's last message, at most 4096 bytes, and the reader sees just that message, though the console's own chat model sees the whole conversation. Each message gets its own request. "Buy 10 of it" names no company, so the order is off-request. A reply the reader can't make sense of, like "yes", counts as a reader failure: an order then asks and a send is refused. A message over 4096 bytes makes no request at all, so its checked steps are refused, and the console says why.

**Why it matters.** Follow-ups are everyday chat. Blocking "buy 10 of it" teaches people to retype everything or switch checks off.

**What fixing it brings.** "OK, buy 10 of those" becomes a restated card or a pick card instead of a block, without letting an earlier message's scope leak forward. *Must-haves moved: 1, 2.*

**Enterprise check.** Meets once M21 lands. Judged against AP2 practice (intent gathered across the conversation and confirmed before a consequential step) and OWASP's rule that pasted content is data, not instruction.

**Where in the plan.** M11 (a conversation id; the reader also sees the person's earlier typed messages, and values found only there are restated on a card; a long message is cut to fit instead of making no request), M21 (follow-ups and pick cards).

*Evidence: CON/src/turnContext.js:17, :27-35, :51-54; CON/src/llm.js:87-91, :125; CaptureModelClient.java:136-141; TurnWords.java:49, :95-96; FrontDoorTaskBinder.java:139-143, :155-190; IntentFactsService.java:446-455; CaptureValidator.java:130-131; IntentCaptureService.java:189-193; CON/public/app.js:896-899; features doc :376, :414; analysis §4 item 4.*

### 20. Sends go only to "me" or one email, and are refused instead of asked (P1)

**What's wrong today.** A send has one recipient: "me", "myself" or one email address. "Me" means the email in the person's sign-in. A send label must name its recipient input, so tools where the server picks the audience can't be labelled. A different or missing recipient is off-request with no card. Send words are English only ("email", "mail", "send", "sent", "forward"); "text me" and "DM me" don't count. After a reader failure every send is refused.

**Why it matters.** "Send it to the team" is everyday work, and today it's refused with no way to say yes.

**What fixing it brings.** Sends to several recipients, or to an audience the server picks, can be approved with exact values instead of being refused. An audience must match a word the person typed and the target, so a planted CC still fails. *Must-haves moved: 5, 7.*

**Enterprise check.** Meets for English once M21 lands. Judged against how enterprise mail and data-loss tools treat recipients (Microsoft Purview DLP, Exchange mail flow rules): by recipient type, domain and group, with a warning, an override with a reason, or a block. Other languages come after the plan.

**Where in the plan.** M9, M12, M13, M14, M15 (a send to a recipient the person didn't name asks, with the recipient retyped, instead of being refused, also after a reader failure), M17 (teams and lists looked up through a connected directory tool), M19, M21.

*Evidence: CaptureValidator.java:83-85, :136-151, :278-293; TaskSpec.java:26; R/intent/capture-prompt-v1.txt:11-12; IntentFactsService.java:346, :472-477, :687-715; FrontDoorTaskBinder.java:176; ToolLabelCatalog.java:250-253; IntentRules.java:88-94; IntentCaptureService.java:193; features doc :378, :379.*

### 21. Keys, stored words and logs are demo-grade (P1)

**What's wrong today.** The encryption key comes from a setting that's empty by default, so a key built into the code is used, with a warning. The same key protects tool-server secrets, and the keys that lock held steps against tampering are derived from it. Decision records keep call inputs in plain text, and the request record and tool responses can be read through the open admin settings. The tool-server library logs at debug level, which writes full tool responses to the log, and the demo agents use fixed secrets. Nothing is deleted; retention is parked by the owner.

**Why it matters.** The built-in key is the same in every install, so anyone with the source code and a copy of the database can read people's words and held inputs, and forge a held step.

**What fixing it brings.** The source code plus a database copy no longer opens anyone's words or held inputs. Inputs are masked in records, and tool responses stay out of the logs. *Must-haves moved: 3.*

**Enterprise check.** Meets once M7b lands; retention stays parked by the owner. Judged against CWE-321 (a hard-coded key), NIST SP 800-57 key management, NIST SP 800-53 SC-12, SC-28 and AU-11, and GDPR Art 5(1)(e), 17 and 32.

**Where in the plan.** M7b (the gateway won't start without a real key from a vault or a key management service (KMS); keys rotate; records masked; tool responses kept out of the logs; demo secrets out of the code) and M9 (each sealed request names the key it used). M7b comes before any milestone that locks or links records with a key.

*Evidence: application.yml:120, :161-162; SecretCryptoService.java:32-50; HoldKeys.java:28-29, :43-57; TaskStore.java:166; IntentTaskEntity.java:71-73; IntentHoldEntity.java:105, :112, :116, :120; HoldService.java:674-689; GatewayAuditService.java:1032-1071, :1927-1945; AG/start-agents.sh:75; AG/compose.yaml:28; features doc :391, :393-395, :425, :434; design :1847, :2063.*

### 22. Decision and approval records can be lost or edited unseen (P1)

**What's wrong today.** 85 of the gateway's 91 audit writes run in the background, every intent record among them. The waiting line holds 2,000 records; one that doesn't fit is only logged and the step goes ahead, and a database error on write is only logged too. The held step itself is saved straight away, so the approval survives, but the answer's details and the dashboard's request card can be lost. Records have no chain or signature, reasons are free text, how the person signed in isn't kept with an answer, and no compliance pack maps intent controls.

**Why it matters.** An auditor needs every decision and every yes, complete and tamper-evident. A busy gateway can drop them today without anyone knowing.

**What fixing it brings.** Every decision and approval is on record, or the step doesn't run; edits show; each decision carries a reason code; and the SOC 2 and SOX packs show intent controls. *Must-haves moved: 9.*

**Enterprise check.** Meets once M16 lands. Judged against NIST SP 800-53 AU-3, AU-5, AU-9 and AU-10, ISO/IEC 27001:2022 A.8.15 (logging) and SOC 2 CC7.2.

**Where in the plan.** M7 (reason codes), M7b (records written before the step runs, a tamper-evident chain, a feed to the customer's security monitoring (SIEM), intent controls in the SOC 2 and SOX packs), M16 (how the person signed in is kept with every answer).

*Evidence: AuditAsyncConfig.java:18-30; GatewayAuditService.java (85 of 91 audit methods async; synchronous only :144, :559, :1465, :1491, :1523, :1551), :2135-2215; ApprovalService.java:855-873, :907-917; HoldService.java:747-773; HoldStore.java:162; IntentRules.java:56; no intent controls under J/compliance or in the R/compliance JSON files.*

### 23. Reasons and cards speak finance only (P1)

**What's wrong today.** Finance words are written into the reasons, the card titles ("Confirm this order", "This places an order, but your request was research-only", "This request needs more lookups. Continue?"), the step words and the channel name "console". The request summary is finance-shaped (order or research, companies, buy or sell, quantity), and the console keeps its own phrase list.

**Why it matters.** A support rep who sees "This places an order" on a refund card can't tell what they're approving.

**What fixing it brings.** Support, operations or office users see reasons and cards in their own business's words and the door's name, instead of "orders", "lookups" or "this console". *Must-haves moved: 9.*

**Enterprise check.** Meets for English once M19 lands. Judged against stable reason codes with admin-owned text (Amazon Verified Permissions, Entra sign-in logs) and RFC 9396 (show the transaction's details when asking for consent). Other languages come after the plan.

**Where in the plan.** M7, M8, M12, M19 (done only when every reason and card reads in support words).

*Evidence: IntentFactsService.java:82, :388-389, :451, :459, :466, :550, :556, :605-609; ApprovalService.java:791-799, :867; IntentRules.java:79-106; StepWords.java:26, :37-38; TaskSummary.java:67-76; CON/src/journeyClient.js:65-79; CON/public/app.js:620-632; analysis :276.*

### 24. The person approves alone (P1)

**What's wrong today.** Only the person who owns a card can see and answer it. There's no second approver and no notifications, so the requester alone approves any order or send, whatever its size.

**Why it matters.** Large refunds, payments and permission changes need a second person (dual control and separation of duties).

**What fixing it brings.** A compromised, pressured or fooled requester can't push a large payment through alone, and admins can show separation of duties to auditors. *Must-haves moved: 7.*

**Enterprise check.** Meets once M16 lands. Judged against NIST SP 800-53 AC-5 (separation of duties), FFIEC dual control, maker-checker for payments, and SOX IT general controls.

**Where in the plan.** M15, M16 (a second approver above an amount; now also for high-risk changes with no money, such as permission changes; notifications to approvers; a backup group when nobody answers).

*Evidence: HoldEnvelope.java:18; ApprovalService.java:134-136, :603-617; IntentHoldRepository.java:39-40, :49-56; HoldStatus.java:4-23; HoldKind.java; features doc :429.*

### 25. Proof is thin: no automatic test runs and no repeatable numbers (P1)

**What's wrong today.** None of the four repos runs its tests automatically on each change (no CI, continuous integration). The gateway has 953 tests, 36 intent test files among them, and the tests that boot the whole gateway run on the shared dev database. Our attack runs are scripted: the over-eager agent never drifted in 20 runs and agents obeyed a planted line 0 times in 15, so the attacks we show are ones we wrote. There's no outside attack set (AgentDojo) and no attacks that adapt, and nothing has run end to end in the cloud. The test that the local model sends nothing off the machine hasn't run, two rules are proven by tests only, and the time each step adds hasn't been measured on its own.

**Why it matters.** Without numbers from a repeatable run, every claim rests on our word, and a security review asks for test evidence and change control.

**What fixing it brings.** Claims become numbers: pairs that flip, silent wrong actions (target zero), honest steps blocked, cards per request. Two dozen milestones of rework can't silently change today's finance decisions. It proves the other must-haves rather than moving one.

**Enterprise check.** Meets once M20 lands, except the cloud run. Judged against OWASP's call for adversarial testing, NIST SP 800-53 CA-2, CA-8 and SA-11, and SOC 2 CC4.1 and CC8.1.

**Where in the plan.** M0 (a fixed set of finance tests, the "before" report card, automatic test runs), M0b (run reports read from the gateway's own records), M19, M20 (proof suite, outside attack set, attacks that adapt, the "stays local" test). The cloud run happens when the engine is deployed there.

*Evidence: mvp-poc :11, :130, :605, :610; G/pom.xml; G/src/test/java/com/ws/SharedDevDatabaseTest.java:31-35; G/src/test/java/com/ws/wsAgenticSecurityGateway/intent (36 files); no CI config in G, CON, AG or DASH; features doc :270, :407, :427; CON/config/a2a-skills.json; design :1264 (DN-14 egress test); analysis §4 items 6 and 8, §5 (:209, :217), §6.*

### 26. One gateway copy: request state in memory, one model slot (P2)

**What's wrong today.** Request counters and marks live in memory in one gateway copy, and a restart resets them (after which outside content is assumed read). The reader calls a local model with a 4-second timeout; no repo deploys that model server, it serves one request at a time, and a reader failure opens reads. A person's 11th new message within a minute gets no request, so every checked step of that message is refused. The model file's fingerprint is a fixed setting recorded with every request, but only the served model's name is compared.

**Why it matters.** Two copies behind a load balancer would each count on their own, and a busy model means more reader failures.

**What fixing it brings.** Load alone can't push a request into a failure that opens reads (after M1 and M10), money totals hold across restarts, and two gateway copies agree on every request's state. *Must-haves moved: 2, 6, 9.*

**Enterprise check.** Partly. Judged against NIST SP 800-207 §5.2 (losing the decision point is a named threat), OWASP's LLM supply-chain and unbounded-consumption risks (2025), and pinning a model by its fingerprint. The plan now keeps all request state in the database (M11, M15, M18) and checks the model's fingerprint (M12); a pool of model servers is operations work after the plan.

**Where in the plan.** M1, M5, M10, M11, M12 (model fingerprint measured), M15, M18 (all request counters and marks in the database), M20 (capacity measured).

*Evidence: TaskStateRegistry.java:14-26, :38-47, :71-84; TaskState.java:24-25, :27-44, :53; CaptureRateLimiter.java:8-13; IntentCaptureDefaults.java:13, :16, :23; IntentProperties.java:49, :83, :110; FrontDoorTaskBinder.java:164-171; IntentCaptureService.java:143-147, :185-193; features doc :383, :387; mvp-poc :213; design :1285, :1290; analysis :212-213.*

### 27. Too many cards, and the person never confirms what was understood (P2)

**What's wrong today.** Every order and every send gets a card, and an unlabelled tool gets one per set of values. After 3 waiting cards, or 20 in all, more steps are refused. The person never sees "here's what I understood", and the request box shows only after the reply.

**Why it matters.** Too many asks is the biggest adoption risk. Our analysis says to cut them only after the first four fixes are in.

**What fixing it brings.** About one readable card per consequential request on everyday work, and a one-time "What I understood" before anything consequential, which catches reader mistakes. *Must-haves moved: 1, 7.*

**Enterprise check.** Meets once M21 lands. Judged against OWASP's agentic threat of overwhelming the human in the loop, and PSD2 RTS Art 5(3) (one approval for a batch, bound to the total and the payees). Proven only on a benign set of 50 or more requests, and money keeps a sign-in per card or batch by design.

**Where in the plan.** M1, M10, M12, M14, M20, M21, M22.

*Evidence: IntentRules.java:99-110; IntentFactsService.java:771-804; HoldService.java:306-311, :461-474; IntentProperties.java:58, :61; application.yml:156-157; CON/public/app.js:1098, :1108; analysis §1 (:45), :269; mvp-poc §5.*

### 28. A held step on the agent's own credentials can never run (P2)

**What's wrong today.** If a held tool call carried the caller's own credentials (and "can't tell" counts as yes), the card still appears, but approving it can't run it: the person is told the action used the assistant's own sign-in and can't be run from here. Approved runs use the tool server's shared account. Own credentials exist only on the local tool-server connection (dev and Claude Desktop), used only when chosen; the default is the network connection, where every call already uses one shared account.

**Why it matters.** Not a problem today. Once tool servers take per-person credentials, every held step on them dead-ends, and approved steps run as a shared account instead of as the person.

**What fixing it brings.** An approved change runs as the person who asked, so the service's own permissions and audit still apply. *Must-haves moved: 7.*

**Enterprise check.** Partly. Judged against RFC 8693 token exchange and the on-behalf-of pattern, the token-vault pattern for agents (for example Auth0 Token Vault), and OpenID CIBA. M15 now refuses such a step with a plain reason instead of showing a card that can't run; running approved steps as the person needs its own design before any tool server takes per-person credentials (section 15).

**Where in the plan.** M15 (honest refusal); the design is in section 15.

*Evidence: HopOrchestrator.java:166-167, :204-211, :966-967; McpAdapter.java:301-315; ProtocolAdapter.java:70-72; StdioMcpServerInitializer.java:37, :82; application.yml:128; HttpTransportConfig.java:27; HttpMcpServerInitializer.java:41; StdioServerTransport.java:264-286; ApprovalService.java:662-665; G/docs/features/ntsk-mcp-tool-aggregation-upgrades.md §4 (:117-127); mvp-poc :400, :432.*

### 29. One global switch, no watch-only mode (P2, built early as M0b)

**What's wrong today.** Intent is one switch, on by default and read once at startup, and its rules go into every customer's policies. There's no per-customer or per-door switch and no watch-only mode, and policy test runs leave the intent rules out.

**Why it matters.** Enterprises roll out new controls one customer or team at a time, watching first. Today, turning intent on for one customer turns it on for all, with no way to see what it would block.

**What fixing it brings.** Intent can be watched on real traffic for one customer, and later one door, before it blocks anything. The demo can flip On, Watch only and Off live, and the proof numbers can be read from live traffic. *No must-have moves; it makes rollout possible.*

**Enterprise check.** Meets once M6 lands, and per customer from M0b. Judged against Microsoft Entra Conditional Access (On, Off and Report-only) and Amazon Bedrock AgentCore Policy (log-only and enforce modes).

**Where in the plan.** M0b (Off, Watch only and On per customer, admin only, every change recorded, with run reports), M6 (per door; policy test runs include the intent rules).

*Evidence: application.yml:149; IntentEnabledCondition.java:13-23; TaskController.java:40; IntentRuleSet.java:28-39, :97-106; PolicyController.java:163; PolicyService.java:95-97, :256; features doc :389, :426; mvp-poc :128; design §6.8; D/research/aws-dogwood-agentcore.md:130.*

## 14. Enterprise check, by what a security review asks

The same gaps, grouped by what an enterprise security review expects. "After the plan" lists what the plan leaves out on purpose; section 15 says why.

| What enterprises expect | Where we are today | Where the plan covers it | After the plan | Basis |
|---|---|---|---|---|
| A check that can't run refuses or asks; it never widens | A reader failure or a comparison word opens look-ups to 10 companies (#4); conditions the engine can't read are dropped, and a standard policy engine would skip the no-request gate (#11) | M1, M10; M6 (policies checked when saved) | | NIST SC-24; Cedar schema validation; Verified Permissions strict mode |
| Untrusted text never sets scope | Pasted text counts as typed (#8); reading outside content changes no rule (#9) | M1, M2, M11, M12, M15 | Words signed by the person | OWASP LLM01:2025; Spotlighting; CaMeL |
| Least privilege per request and per agent hop | Sealed per request, but every agent gets the whole allowance and handovers aren't checked (#2) | M4, M8, M15 (each hop narrowed) | Message fields we can check | NIST AC-6; RFC 8693; OWASP ASI07 |
| Authority ends when the person moves on, and can be ended on demand | A new message doesn't end the old request; Stop only on the budget card; no admin end (#5) | M1 (Stop, refusal limit), M5 (admin end), M11 (newer message, durable, every door) | | OWASP Session Management; NIST SP 800-207 tenet 3 |
| Every tool, input and step type understood, and re-reviewed when it changes | 16 hand-written labels; prompts and resources pass as reads; no record of the reviewed version (#6, #7, #10) | M1 to M5 (M3 ties labels to the server address, M4 checks card signatures), M14 (plain resources too) | Tool-server library upgrade | MCP 2025-11-25 (hints untrusted); OWASP ASI02, ASI04 |
| Data from reads can't leave through a send or an unchecked input | Not tracked; reads with no company pass under any request (#7) | M14 (scope rule; free-text and query inputs scanned), M15, M17 | Tracking where read data goes; query parsing | NIST AC-4 |
| Object-level checks on record numbers | Record numbers are dropped (#18) | M8, M9, M17 | | OWASP API1:2023 |
| The same identity and revocation checks at every door | The agent door skips person status and revoked passes; words come only from our console (#13) | M5, M6, M11 | Other front doors; a standard transaction token | NIST SP 800-207 tenet 6; OAuth Transaction Tokens (IETF draft) |
| Changes by named, signed-in admins, with change control and separation of duties | Admin settings open to anyone, customer account taken from the request (#3); one admin could set the trusted-server mark (#12) | M0b, M4, M5 | | SOX ITGC; SOC 2 CC6.1, CC8.1; NIST AC-5, CM-5; CWE-306 |
| Money approvals bound to amount and payee, with strong sign-in and limits | One 5-minute sign-in answers any card (#17); limits are dropped (#16) | M16 (a sign-in per money card, strength per tier), M18 (limits per period, payee and currency) | Amount and payee on the sign-in screen | PSD2 RTS Art 5; NIST 800-63B AAL2; RFC 9470; Open Banking VRP |
| Recipient controls by type, domain and group | One recipient; other recipients refused, not asked (#20) | M9, M12 to M15, M17 (directory groups), M21 | Other languages | Microsoft Purview DLP; Exchange mail flow rules |
| Dual control for high-risk steps | The person approves alone (#24) | M16 (money and high-risk changes; notifications; a backup group) | | NIST AC-5; FFIEC; SOX ITGC |
| An approved step's outcome reaches the caller that waited | Only tool calls can wait; the result goes only to the person (#15) | M10, M15 (durable outcomes; push or poll) | | OpenID CIBA poll mode; A2A auth-required tasks |
| Complete, tamper-evident audit of every decision and approval | Background records can drop; no chain; free-text reasons (#22) | M7, M7b, M16 | | NIST AU-3, AU-9, AU-10; SOC 2 CC7.2; ISO 27001 A.8.15 |
| Keys in a vault or key management service, never built into the code | Built-in key when the setting is empty (#21) | M7b | Retention (parked by the owner) | CWE-321; NIST SC-12, SC-28, SP 800-57 |
| Staged rollout: a switch per customer and a watch-only mode | One global switch (#29) | M0b (per customer), M6 (per door) | | Entra Conditional Access report-only; AgentCore log-only mode |
| More than one copy, shared state, model capacity | In memory, one copy, one model slot (#26) | M11, M15, M18 (state in the database), M12 (model fingerprint), M20 (capacity) | A pool of model servers | NIST SP 800-207 §5.2; OWASP LLM10 |
| Reasons in the business's own words | Finance words written into the code (#23) | M7, M19 | Other languages | RFC 9396; Amazon Verified Permissions |
| Independent, repeatable tests that run on every change | Tests don't run automatically, the test database is shared, attacks are scripted (#25) | M0 (automatic test runs, a fixed set of finance tests, "before" card), M20 (proof, outside and adaptive attacks) | The cloud run, once deployed | NIST CA-2, CA-8, SA-11; SOC 2 CC4.1 |

## 15. After this plan, and left for later on purpose

Everything here is a decision, not a miss. Each has a reason, and the two marked items are to be revisited when the plan is done.

- **Other front doors: ChatGPT, Copilot, Claude (#13, #8).** *Revisit when the plan is done.* The gateway needs the person's own words, and only our console sends them. This needs its own design. The most realistic route is Netskope's proxy, which already sees prompts going to AI apps. The hard parts are tying each prompt to the agent steps it starts, taking only what the person typed, and apps the proxy can't read inside.
- **Goals such as "prepare my board summary".** *Revisit when the plan is done.* Handled on purpose by a plan card the person confirms (M21), not by AI deciding what a goal allows.
- **Words signed by the person, and a standard token format for the sealed request (#13).** These follow the front-door design and the IETF draft.
- **Messages between agents with fields we can check (#2).** These need agent cards that declare their inputs. Until then, the card shows the exact message and the scanner checks it (M8, M15).
- **Tracking where read data goes, and parsing search queries (#7).** Its own feature, in the post-processor's provenance plan. Meanwhile M14 scans free-text inputs, and the plan blocks sends to people the person didn't name.
- **Languages other than English (#1, #14, #20, #23).** Cue words, grammar and wording are files, so a new language is a new set of files plus its own reader checks.
- **Amount and payee on the sign-in screen itself (#17).** The sign-in server would have to show transaction details. Meanwhile the card shows them, and the person retypes them.
- **Running approved steps as the person (#28).** Through a token vault or token exchange, designed before any tool server takes per-person credentials over the network. Meanwhile M15 refuses such steps with a plain reason.
- **A pool of model servers (#26).** Operations work, once M20 has measured capacity.
- **Upgrading the tool-server library (MCP Java, version 0.12.1) (#10).** Until then, the fingerprints cover every field the library reads.
- **The proof run on the cloud setup (#25).** When the engine is deployed there.

### Automated jobs have no request (Later)

**What's wrong today.** A run with no person's request carries no sealed request, so the no-request gate refuses every step while intent is on. The sample agents' autonomous mode presents the agent's own token.

**Why it matters.** Scheduled and event-driven agents are real enterprise work, and today intent blocks them.

**The plan.** A separate track: a standing mandate an admin approves, recorded as its own source. Money runs without a card only through that mandate. Nothing changes now, by design: M9 reserves the source and keeps runs with no person blocked.

**Enterprise check.** Not applicable until the track starts. Basis for the later track: Microsoft Entra Agent ID (no on-behalf-of without a signed-in user) and AP2 mandates for an absent person.

*Evidence: IntentRules.java:83-87; IntentFactsService.java:310-313; AG/agent_identity.py:29-34, :78-89; AG/run_autonomous.py:36-38; features doc :418; analysis §6 (:267).*

### Retention of the person's words and raw inputs

On 2026-09-27 the owner decided to keep people's words and raw inputs for now, with admin-set retention as future item F-1. Not ranked. Key handling (#21) isn't part of that decision and stays P1.

*Evidence: design §15.5 F-1 (:1847), retention decision (:2063).*

### Marked "after the MVP", not parked

Analysis §5 kept some items aside: per-copy counters, the one model slot, the global switch, the "missing reads as false" gate and no automatic test runs. The features doc marks them "After the MVP" or "Before any engine swap". They aren't parked, so they're ranked here as #26, #29, #11 and #25.

*Evidence: analysis :211-217; features doc :383, :387, :389, :428.*

### Provenance in the post-processor

The deferred post-processor plan to carry sensitivity forward from upstream data overlaps #7's tracking of where read data goes. Noted here, not ranked on its own.

*Evidence: research/academic.md:457; research/internal-fit.md:177.*

## 16. Where each required change landed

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

## 17. Where each critic fix landed (second run)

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
| FE-S4 pin on the published name | M2 (the definition as the gateway reads it, keyed by its upstream name, not the published name) |
| FE-S5 PSD2 overstated | Decision 'Sign-in' (model only); M16 (card challenge as nonce) |
| FE-S6 structuredContent unchecked | M2 (recorded per fingerprint), M17 (enforced) |
| FE-S7 IME and dictation | M11 |
| FE-S8 missing files | M3, M6 (incl. PolicyController), M11, M16 |
| FE-S9 two Continues | M10 ('Finish the answer'), M16 (budget answer: session) |
| FE-S10 folds missing from scope | M6 (ratchet), M11 (segment cap), with tests |
| FE-S11 accuracy slips | M0, M1, decision 'Newer message' |

## 18. Where each gap-list change landed (third run)

| Gap-list change | Landed in |
|---|---|
| 1 Gate M4's setup API from its first day (#3, #12) | M0b (the admin sign-in), M4 (setup API signed in from day one), M5 (tool-server routes, admin reads, the readout script) |
| 2 Cap every open request in M1, not just fallback (#4) | M1 item 2 |
| 3 Bring negation and conditions forward to right after M9 (#1) | M9b; company codes only from approved aliases or a resolver in M12 |
| 4 Close the marked-agent hole in handovers (#2) | M8 (scan: addresses refused; amounts from M9), M15 (each hop narrowed), M4 (one-admin tenants get cards from M15) |
| 5 Give requests an end before M11 (#5) | M1 (Stop, refusal limit), M5 (admin end), M11 (durable marks, checked at every door) |
| 6 Name peer agents' error replies (#9) | M1 item 5; a rule reads the mark in M15 |
| 7 Reserve built-in fact names (#11) | M1 item 7; schema validation in M6 |
| 8 Bind labels to the endpoint (#10) | M3 |
| 9 Fold the setup design fixes into M4 and M5 (#12) | M4 (trusted mark: second admin), M5 (preview labels, grouped approvals, time target), M13 (outside starter checks, masked-values rule, pass bar) |
| 10 A scope rule for reads with no target (#7) | M14 |
| 11 Add the three uncovered gaps (#21, #29, #28) | M7b (keys), M0b and M6 (the setting), M15 and section 15 (own credentials) |
| 12 Doc and bar fixes | M0 (analysis fixes), M19 (support words), M14 (plain resources), M5 (admin reads closed), M16 (Entra ID and Okta checked) |
| Writer: M8 has no date or time kind (#14) | M8, M9 |
| Writer: M10 and M17 chains name no key (#21) | M7b, before both |

## 19. Build order with screens (from 2026-12-14)

*Why this section: from 2026-12-14 an intent feature counts as done only when it works end to end: in the gateway, on the admin dashboard, and in the console wherever the person sees it. So every remaining step ships its screens with it. Nothing in sections 10 and 13 is dropped: big milestones are split into steps that each end in something visible and usable, and 19.4 maps every milestone to its steps. Only the stateless tool door is parked (19.5). Made by a mapping run over the gateway, the dashboard, the console and this plan, then checked against the code and the plan by a second pass, with every gap that check found folded in (this session's workflow journal wf_d960db95-287).*

*How to read it: 19.1 says, for each built feature, what the dashboard and the console show today. 19.2 is the order at a glance. 19.3 gives each step in full: what it brings, its gateway, dashboard and console parts, and how it's shown live. 19.4 maps each milestone to its steps, 19.5 lists what's parked or outside the plan, and 19.6 the decisions that are the owner's. S, M and L are relative effort, as in section 10. Every step ends like a milestone (section 10): tests green, the finance demo working, a plain summary, the features doc updated, and a live check through all three apps.*

### 19.1 What's built, screen by screen

| Built feature | Gateway | Dashboard | Console | What's still missing |
|---|---|---|---|---|
| Intent setting: Off, Watch only or On per tenant, switched live | done | done | done | One setting per tenant (one per door comes in M6). As the plan decided, one signed-in admin changes it, with a reason and a sign-in from the last 15 minutes, and every change is recorded. Other admins aren't told yet (Step 95). By design the person sees no state label, so Watch only looks like Off. |
| Intent setting history | done | done | not needed | Nothing missing for the setting itself. Changes made on other dashboard pages name no admin until every admin route needs a sign-in. |
| Built-in intent rules (12) and their list | done | partial | done | The Intent page shows no rule id and no count of how often a rule fired, while the Audit Log and CISO show raw ids. CISO Point-in-Time calls intent rules enabled whatever the state and counts allows, blocks and asks together. |
| Run tracking: one run per request across every hop | done | partial | not needed | Runs and the Audit Log don't link: a run step can't open its audit records or token receipt, and an audit trace can't open its run. |
| A request that ran a step while Off can't carry on under On | done | done | done | None found. |
| Watch only: what On would have done, recorded | done | partial | not needed | Visible only run by run. No tenant-wide summary of what On would have blocked or asked, which an admin needs before switching On. Off and Watch only don't record whether a step was a read, an order or a send. |
| Run reports: list, report, side by side, save | done | partial | not needed | The list filters only by dates and door, 25 at a time: no person, agent, tool, state or outcome filter, no box to open a run by its id (the gateway already can) and no way to find one by trace id. Signing in from Runs lands on Configuration. A saved report isn't signed. |
| Admin sign-in | partial | partial | partial | Only the Intent and Runs pages, sign-in setting changes and people changes need it. Policies, profiles, servers, agents, the Audit Log and direct tool runs answer anyone who can reach the gateway, with a tenant name fixed in the page. The console's trail falls back to that open audit read, and anyone can repoint or rename the console. Test Connection fills stored-key placeholders and sends them to any address given. |
| Request capture by the local model | done | missing | partial | No screen shows whether the reader is up, how often requests fall back, or how long reading takes. When no request was made, the person gets a guess instead of the cause. A comparison question can lose the company it names. |
| Capture fallback (safe defaults) | done | partial | partial | Admins see a fallback only inside one run. The console advises sending again even when the reader is down. A code comment still says changes in a fallback request ask a person. |
| The person's words come only from the console | done | missing | done | Which console client is trusted is a deployment setting no admin can see (a door list comes in M6). |
| The request record (task store) | done | done | partial | The person has no list of their own requests, and reloading the chat loses every box. A restart, or the request's time running out, clears its step list. A stopped status isn't covered by the fingerprint, so a database edit could reopen a request. |
| The seal: the request travels with every hop | done | partial | partial | The person's trail shows token internals (issuer, subject id, scopes, key id) instead of plain words. Without a configured key the seal uses a key built into the code (M7b). |
| Every step checked against the request (29 facts) | done | partial | done | Admins have no list of the request values a policy may use, and the policy assistant doesn't know them. |
| Request limits (repeat, refusals, open lookups, step allowance) | done | missing | partial | Deployment settings only, with no screen and a restart to change. The person learns what stopped a request but not what to do next; the summary says only 'stopped' or 'ended'. |
| Holds: risky steps wait for the person | done | partial | partial | No admin list of waiting actions, and In-Flight doesn't show them. The console checks only while its tab is visible, its notice can't be clicked, and the chat never says a card expired (the person's recent list on the approvals page already does). |
| Approvals: Approve, Decline, Continue, Stop | done | missing | partial | Decline, Stop and Continue need a fresh password sign-in like Approve. Cards show raw tool and input names and not which message they came from. A result shows once on the approvals page, never in the chat. Admins can't see or withdraw approvals. |
| The person's request box and governance trail | done | not needed | partial | The box appears only after the whole answer. Since Step 1 (2026-12-14) the trail comes from the person's own sign-in in every state, in plain words, and a call that couldn't connect or got no answer says so; since Step 30 a tool's own failure reads 'failed' there, not 'blocked'. |
| Dashboard task card in the Audit Log | done | partial | not needed | The page writes the request line and reasons itself, in finance words, and falls back to 'up to 10 companies' while the gateway's limit is 3. |
| Tool labels | partial | missing | not needed | 16 finance labels sit in a file shipped inside the gateway; changing one needs a new build and a restart, and no screen shows them. The finance servers alone have 137 tools. |
| Unreviewed-tool rule | done | missing | done | Admins can't see which granted tools count as unreviewed until a step is refused. |
| Label coverage report | partial | missing | not needed | Only a server log line: no route returns it, and Capability Profiles and Agents don't mark unreviewed grants. |
| Handover rules for skills | done | partial | partial | A change or send handed to another agent is refused with no way forward until M15, and admins can't see which skills count as handovers. An agent that is restarting while the gateway starts has no skills until the next gateway start. |
| Outside content counts | done | partial | done | Runs doesn't show that a request read outside content. |
| Refusal records and reason words | partial | partial | done | Most records are written in the background; when the queue is full a record is lost and only counted in memory, shown as a warning on one run. No tenant-wide count, tamper check or SIEM feed. A few sign-in and opening records can miss their person or carry a session id the client wrote. |
| Policy save checks | done | partial | not needed | 'Ask the person' policies show as FORBID and can be written only by hand. The page never runs the gateway's policy test or shows its note, and an ask policy can't give the person a reason. |
| Custom attribute guards | done | missing | not needed | No attributes screen: the calls are wired but no page uses them. |
| Dashboard side-door guard | done | partial | not needed | The Playground doesn't say up front that direct runs are refused while On and recorded in Watch only. |
| Stop | done | missing | done | Only the person can stop a request; an admin can't end one. A revoked pass or session reaches other gateway copies only after they restart. |
| Tenant comes from the sign-in on every door | done | partial | done | Most dashboard pages still send a tenant name fixed in the page. |
| Tool lists and sessions on both tool doors (M1 part 5) | done | not needed | not needed | Committed on 2026-12-14 (gateway 19aea9a, agents 20cd295), so M1 is complete. Session-door limits from the MVP remain: no keep-alive, no readiness check, idle unregistered sessions, refusals filed under one code. |
| Stateless door checks | done | not needed | not needed | Parked by the owner: what is built stays, no more work. |
| Config packs (not built; owner's goal 1) | missing | missing | missing | What a request can mean, the reader's instructions, the labels and every sentence are finance and built into the gateway, so another business can't plug in its own setup. |
| Plan cards (not built; owner's goal 2, third way) | missing | missing | missing | For a big goal the person never confirms a short plan first; nothing exists on any side. |

### 19.2 The order at a glance

Steps 1 to 24 close the open admin routes and put what's built on screens; a few pieces of later milestones come forward where a screen needs them. From step 25 the milestones follow in order, each split into steps.

| Step | What | Milestone | Size |
|---|---|---|---|
| 1 | The person's trail comes from their own sign-in, in every state | M5 (brought forward) and built: screens | S |
| 2 | The demo tools sign in as a machine admin | M5 (brought forward) | S |
| 3 | Policy pages need an admin sign-in | M5 (brought forward) | S |
| 4 | Server and agent pages need an admin sign-in | M5 (brought forward) | M |
| 5 | Records pages need an admin sign-in, and the fixed tenant goes (parked, section 19.5) | M5 (brought forward) | M |
| 6 | Sign-in checks an auditor expects, and a locked console setup (parked, section 19.5) | M5 (brought forward) and built: hardening | M |
| 7 | Labels in use and tools nobody reviewed, on screen | Built: screens (M2's Step 0 in the plan layout) | M |
| 8 | One request line on every screen, from the gateway's summary | Built: screens; since Step 54 the gateway words it from the door's config pack | S |
| 9 | Limits and settings in force, on screen | Built: screens (M2's Step 0 in the plan layout) | S |
| 10 | A named admin on every change (parked, section 19.5) | M5 (brought forward) | S |
| 11 | A second admin for sign-in server changes, and a second admin account (parked, section 19.5) | M5 (brought forward) | M |
| 12 | Waiting approvals, seen by admins | Built: screens | M |
| 13 | Admins end a request or withdraw an approval | M5 (brought forward) | M |
| 14 | Saying no is one click | M16 (brought forward: the one-click no) | S |
| 15 | Never miss a waiting action | Built: screens | S |
| 16 | Cards say what you're approving | Built: screens | M |
| 17 | Totals of blocks and asks, and what Watch only would have done | Built: screens | M |
| 18 | Intent counted right on the other pages | Built: screens | S |
| 19 | The request reader's health, and the real cause for the person | Built: screens | M |
| 20 | Policies that ask the person: shown, tested, explained | Built: screens | M |
| 21 | Custom attributes on a screen | Built: screens | S |
| 22 | Find any run, and move between Runs and the Audit Log | Built: screens | M |
| 23 | Limits say what to do next, and the box shows during the answer | Built: screens | M |
| 24 | My recent requests | Built: screens | M |
| 25 | The M2 design kept in the repo, then fingerprints, protocol version, and no tool-server keys in new records | M2 (Step 1: design Stages 1 and 2) | M |
| 26 | What each server declares, with its history | M2 (Step 2a: design Stage 3 and the read-only route) | L |
| 27 | A Changes list with old and new side by side | M2 (Step 2b) | S |
| 28 | Agent cards and skills, fetched safely, with reasons | M2 (Step 3: design Stage 4) | M |
| 29 | The demo agents read a tool's whole answer, and the broker's check tools | M2 (Step 4a: design Stage 5, the agents repository's only commit) | M |
| 30 | Whole tool results, and a tool's own failure shows as failed | M2 (Step 4b: design Stage 6) | M |
| 31 | The sample agents never lose a tool's answer | Built: hardening (MVP limits no milestone covered) | S |
| 32 | Result shapes checked and counted | M2 (Step 5: design Stage 7) | S |
| 33 | Other agents' whole replies, and the file rule | M2 (Step 6: design Stage 8) | M |
| 34 | The label store and its list | M3 | M |
| 35 | Labels tied to the server's address and the tool's version | M3 | M |
| 36 | Drafts for new and changed tools, on a setup page | M4 | L |
| 37 | Approve, edit or reject a draft | M4 | M |
| 38 | A second admin to loosen, and export and import | M4 | M |
| 39 | Skills as handovers, and the two trust marks | M4 | M |
| 40 | Signed agent cards, Check again, a nightly re-check, and retries | M4 | M |
| 41 | A changed tool is blocked or asks until re-approved | M5 | M |
| 42 | Preview labels, grouped queues, and the model filling blanks | M5 | M |
| 43 | Finance set up through the page | M5 | S |
| 44 | Doors, each with its own intent setting | M6 | M |
| 45 | Finance config pack 1 in the store | M6 | M |
| 46 | The config pack validator | M6 | S |
| 47 | Policy values checked when saved; test runs show intent rules | M6 | M |
| 48 | The same person checks at the agent door | M6 | S |
| 49 | Sessions that stay up, and doors that say they're starting | Built: hardening (MVP limits no milestone covered) | M |
| 50 | Sessions cleaned up, and tool servers reconnect by themselves | Built: hardening (MVP limits no milestone covered) | M |
| 51 | Records that say exactly what happened | Built: hardening (MVP limits no milestone covered) | M |
| 52 | Reason codes and one wording source | M7 | M |
| 53 | Every screen shows the gateway's text | M7 | M |
| 54 | Wording per door, edited and approved, the request line included | M7 | M |
| 55 | Keys the customer controls | M7b | M |
| 56 | Decision and approval records that must be written | M7b | M |
| 57 | Chained records and signed report files | M7b | M |
| 58 | Inputs masked; no tool replies or fixed secrets in logs | M7b | M |
| 59 | A feed to the customer's SIEM (not needed here, section 19.5) | M7b | M |
| 60 | Intent controls in the SOC 2 and SOX packs (not needed here, section 19.5) | M7b | S |
| 61 | Kinds of values from the config pack | M8 | M |
| 62 | Limits and lifetimes from the config pack | M8 | M |
| 63 | Handovers scanned for planted addresses | M8 | S |
| 64 | Request v2: each action with its target, amount and recipients | M9 | L |
| 65 | Seal v2: who, which door, which conversation, which key | M9 | S |
| 66 | The request box shows v2, and amounts in handovers are checked | M9 | M |
| 67 | 'Don't', 'not' and 'except' respected | M9b | M |
| 68 | Questions and conditions never act alone | M9b | M |
| 69 | One 'Add these?' card instead of a silent lookup or a flat block | M10 | L |
| 70 | Grants chained, declines remembered | M10 | S |
| 71 | 'Finish the answer' | M10 | M |
| 72 | Conversations, and a newer message ends the old request | M11 | M |
| 73 | One request at a time, if the door wants it, and no picking between live requests | M11 | S |
| 74 | Typed versus pasted | M11 | M |
| 75 | Earlier messages, long messages and chips from the pack | M11 | M |
| 76 | The reader runs the approved model file | M12 | S |
| 77 | The capture form generated from the pack | M12 | L |
| 78 | Every value quotes the person's words; aliases | M12 | M |
| 79 | Rules v2, and 'What I understood' | M12 | M |
| 80 | Kinds and merges drafted | M13 | M |
| 81 | Actions, cue words, audiences, forms and wording drafted | M13 | M |
| 82 | Starter checks and Go live | M13 | M |
| 83 | Every input of every tool gets a role | M14 | M |
| 84 | Roles drive the checks | M14 | M |
| 85 | Prompts and resources labelled and checked | M14 | M |
| 86 | Market-wide reads and free text | M14 | M |
| 87 | A handover to another agent waits for the person | M15 | L |
| 88 | Prompts and resources wait too; callers answered at once | M15 | M |
| 89 | Runs once; the outcome comes back | M15 | L |
| 90 | Outside content decides, and each hop is narrowed | M15 | M |
| 91 | Unnamed recipients ask; the agent's own credentials refused honestly | M15 | S |
| 92 | Card classes and approval settings | M16 | M |
| 93 | A money sign-in tied to its card | M16 | M |
| 94 | Second approvers | M16 | M |
| 95 | Approvers notified, expiry told, and admins told when intent is lowered | M16 | M |
| 96 | Results checked; relations drafted | M17 | M |
| 97 | Record numbers bound to trusted system data | M17 | M |
| 98 | Withheld results and resolvers | M17 | M |
| 99 | Request state in the database, across restarts and copies | M18 | M |
| 100 | A revoke reaches every gateway copy at once (not needed here, section 19.5) | M18 (added: revocations across copies) | S |
| 101 | Money totals that hold | M18 | M |
| 102 | Caps per period, payee and currency | M18 | M |
| 103 | Lifetime from the riskiest action | M18 | S |
| 104 | Support servers connected and drafted | M19 | M |
| 105 | Two admins approve support | M19 | M |
| 106 | Support end to end in the console | M19 | M |
| 107 | Support setup measured | M19 | S |
| 108 | Proof suite and Proof page | M20 | L |
| 109 | Pilot review | M20 | M |
| 110 | Pilot kit (not needed here, section 19.5) | M20 | M |
| 111 | Harder tests, capacity and speed | M20 | M |
| 112 | Batch cards | M21 | M |
| 113 | Follow-ups and pick cards | M21 | M |
| 114 | The plan card | M21 | M |
| 115 | Ask load measured and cut | M21 | S |
| 116 | The card-free rule and its switch | M22 | M |
| 117 | Console marks for card-free steps | M22 | S |

### 19.3 Each step in full

#### Step 1. The person's trail comes from their own sign-in, in every state

*M5 (brought forward) and built: screens. Size S. Needs: M1 (committed 2026-12-14: gateway 19aea9a, agents 20cd295). Basis: Least privilege on reads (NIST AC-6); errors that say what happened (ISO 9241-110).*

**Status (2026-12-14): built and shown live.** The console reads the trail only through the person's own route, in every state, and has no admin read left. With no person sign-in, a gateway without that route, or a gateway that refuses the read, the trail says why it isn't shown, and a trail that couldn't be loaded says so instead of vanishing. A refused step reads in the same plain words in Off, Watch only and On. A step that needed the person's approval says what became of it, from the gateway's own hold records: in On a tool step waits for the person's card; a step that can't be held (an agent's handover to another agent) and every asked step in Off and Watch only, where nothing is held, reads 'Not run' with the gateway's reason. Found while building: a call can fail after it reached the gateway (the connection broke off, the wait ran out, a proxy answered 502, 503 or 504, or the answer couldn't be read), and the console's retry could send a tool call that may have run a second time. Now such a call reads 'didn't complete: no clear answer from the gateway' (the model is told it isn't known whether the step ran), 'not run: couldn't reach the gateway' only when it never reached the gateway, and a tool call is sent again only when the gateway couldn't be reached or said the session had ended, so a call that may have run (an order, say) is never sent twice. The gateway's own answers are never read as either. Live, gateway from this branch: a temporary ask rule on the news agent's sentiment tool showed 'Needed your approval' in On and 'Not run: it needed your approval but couldn't be held for it' in Watch only and Off; an ask rule on the advisor's handover to the news agent showed 'Not run: it needed your approval, which can't be given for this kind of step yet'; no rule's own words appeared. Earlier the same day: a refused step read 'an access rule blocked it' in all three states (Watch only used to show the rule's id), and with the gateway stopped, before and during a call, the call read 'couldn't reach' and 'no answer'. Tests: 39 console unit tests (in Node's own runner, run by the console's CI; connection cases over real refused, dropped, cut-off and 503 connections, the page's own words run from public/app.js), 28 deliberate breaks all caught, and 27 gateway tests for the trail's approval words; the full gateway suite (1,985 tests) is green.

The person's governance trail stops reading the open admin records. In Off and Watch only a refused step gets a plain reason, and a call that never reached the gateway says so instead of 'blocked'. Lands first so the admin reads can close in Step 5.

- **Gateway:** The person's own trail route (GET `/api/tasks/trace`, TaskController.java:89) already answers in every state and never returns a policy's reason (PersonTrailService.java). Added: for each step that needed approval, whether a card waits or why it wasn't run, from the hold records (never a hold's id, task or note).
- **Dashboard:** None needed
- **Console:** The trail always reads the person's own route (today only while intent is On, journeyClient.js:353), and the admin-audit fallback goes (:49-63). Every state shows the fixed plain words On uses, never a policy's text (:103). The call list says 'couldn't reach the gateway' for connection errors (mcpClient.js:167-171, a2aClient.js:163-165). Token details fold under 'Technical details'.
- **Shown live when:** In On, Watch only and Off, a turn with a refused step shows a plain reason and no raw policy text; an asked step shows a waiting card only in On and 'Not run' with the reason otherwise; with the gateway stopped, the call reads 'couldn't reach the gateway', and stopped mid-call, 'no clear answer'.

#### Step 2. The demo tools sign in as a machine admin

*M5 (brought forward). Size S. Needs: M0b admin sign-in; a client-credentials client in Keycloak (the owner runs the setup script; open point in section 12). Basis: Machines use their own credentials, never a person's account (OAuth 2.0 client credentials, RFC 6749 section 4.4).*

The demo tools stop relying on open admin routes and sign in with their own machine account, so the admin routes can close in Steps 3 to 5 without breaking staging, the read-out or the report card.

- **Gateway:** The admin sign-in accepts a client-credentials sign-in that holds the gateway-admin role for the routes the demo tools call (policies, capability profiles, agents, audit records, server reconnect), names that machine client in the records, and never accepts it for sign-in settings or the intent setting. Sample agents: staging.py, ctl.py and readout.py (which the report card reads through) fetch that sign-in, with its secret in the git-ignored .env (they call admin routes today at ctl.py:529, readout.py:82, staging.py:350-462).
- **Dashboard:** None needed
- **Console:** None needed
- **Shown live when:** Ctl.py status and reconnect, readout.py and staging.py run with the machine sign-in, and the gateway's records name the machine client on their calls.

**Status (2026-12-19): built and shown live.** Keycloak: the owner's go-ahead on 2026-12-19, then seed-kc-demo-tools-client.sh made the client ws-demo-tools (client credentials only, 5-minute tokens, audience ws-gateway-admin, realm role gateway-admin only, no refresh token) and saved its secret in the sample agents' git-ignored demo_tools/.env. Gateway: AdminProperties.machineClients (default ws-demo-tools); AdminJwtDecoder accepts azp = the dashboard or a listed machine client (isMachine; the dashboard's own client is never a machine) and takes a machine's sign-in time from iat (signInTime), a person's from auth_time; AdminRoutes.MACHINE is the machine's allow-list (reads of policies, capability profiles, agents, audit and MCP servers; policy add, test, update and delete; capability profile add, delete, assign and unassign; MCP server reconnect); AdminRoutes.CHAIN = the guarded routes plus every /api/admin/** call that sends a bearer token (SIGNED_IN_CALLS), so a sent token is always checked (401 if bad) and names its sender, while calls without one stay open until steps 3 to 5; AdminRequestFilter refuses a machine outside its allow-list with the new AdminRefusal.MACHINE_NOT_ALLOWED (403), skips the person-status lookup for machines and records each machine token once through MachineSignInRecord (new event ADMIN_MACHINE_SIGNED_IN, bounded by token id); AdminActor gains clientId and machine, and a machine's recordedName is "<client> (machine)"; PolicyController.createPolicy takes the author from the sign-in when there is one, never the body. Sample agents: demo_tools/admin_signin.py (client credentials at the local Keycloak's ws-gateway realm, kept until 30 seconds before expiry, never printed, a single note when no secret is set up, WS_DEMO_TOOLS_SIGN_IN=off for tests) used by ctl.py, readout.py and staging.py; readout.quota no longer reads the fallback tenant's records with a tenant's sign-in and reports notCounted instead. Dashboard: a plain title for the new event in the trace view. Proven: gateway full suite 2,949 (14 new), 8 planted faults caught; sample agents 341 demo tool tests and 154 agent tests (10 new), 5 planted faults caught; dashboard 178 tests. Live on a copy of the gateway with a copy of the database: reconnect, status, read-out mark, report and quota, staging status, test (10 of 10), delete and create all ran with the machine sign-in; 13 records named ws-demo-tools under amitdev.local; the recreated policy's created_by is "ws-demo-tools (machine)"; the machine token was refused (403) on the intent setting, sign-in settings, people and agent removal, and a bad token got 401. Commits: gateway d81624f (code and tests), 08ee399 (docs); sample agents be42640; dashboard 3fd4e9b.

#### Step 3. Policy pages need an admin sign-in

*M5 (brought forward). Size S. Needs: Step 2. Basis: Every admin request authenticated (NIST SP 800-207 zero trust; OWASP API Security Top 10, API5).*

Closes the most dangerous open routes first: today anyone who can reach the gateway can add an allow policy, change a custom attribute or grant tools. After this, only a signed-in admin can.

- **Gateway:** Every `/api/admin/policies/**`, `/api/admin/custom-attributes/**` and `/api/admin/capability-profiles/**` call, reads included, needs a signed-in gateway admin (only the intent routes, sign-in setting changes and people changes do today, AdminRoutes.java:20-41); the tenant comes from the sign-in, never a header.
- **Dashboard:** Policies and Capability Profiles use the signed-in call (api.js:40-62) and show the sign-in card.
- **Console:** None needed
- **Shown live when:** Unsigned calls to policies, custom attributes and capability profiles get 401; signed in, Policies and Capability Profiles work; staging.py runs.

**Status (2026-12-19): built and shown live.** Gateway: AdminRoutes.POLICY_ROUTES (policies, custom attributes, capability profiles) joins AdminRoutes.ALL, so every call there, reads included, needs a signed-in gateway admin (NO_TOKEN 401 without one; the tenant from the sign-in, OTHER_TENANT 403 for another tenant's header); CORS_PATHS gains the three families, so only the dashboard's origins may call them from a browser. A gap found while building: the 15-minute recent sign-in applied to every POST, so checks and assistant chats that change nothing would have sent an admin away to sign in mid-edit. The new AdminRoutes.CHECKS_ONLY (POST policies/validate, check, test and chat, capability-profiles/chat, intent/drafts/*/check; each verified read-only) is exempt from it in AdminRequestFilter; this also relaxes the drafts check, which needed a fresh sign-in since step 37. The machine allow-list is unchanged (custom attributes, profile updates and the policy on/off route stay refused to it). Dashboard: api.js sends the policies, customAttributes and capabilityProfiles groups through the signed-in call (bearer, no tenant header) with encoded ids; Policies and Capability Profiles show the sign-in card signed out and read nothing; an agent's Capability Access tab shows a sign-in banner; the sidebar's policy and profile counts are hidden unless an admin is signed in. The new js/keptDraft.js keeps a page's unsaved work in sessionStorage when a save leaves to sign in again (create, edit and workspace policies with the assistant's suggestion; a profile with its agents) and gives it back once after the sign-in, to the same account, within 30 minutes, capped in size, never saving it by itself; a draft for a removed policy or profile comes back as a new one with a warning; a CISO finding's seed waits through the sign-in for any account, since it is nobody's typing. Sample agents: a 401 from the gateway now says the demo tools' machine sign-in is missing or was refused and how to set it up (staging and the read-out; the setup note names the routes that refuse calls without it). Proven: gateway full suite 2,951 (2 new tests, 3 widened), 6 planted faults caught; dashboard 191 tests (13 new, own CI step), 7 planted faults caught; sample agents 342 demo tool tests (1 new, 1 widened) and 154 agent tests, 2 planted faults caught. Live on a copy of the gateway with a copy of the database: unsigned calls to policies, policy stats, policy check, custom attributes and capability profiles (read, update, agent access) got 401; a preflight from the dashboard's origin was allowed and from another refused; staging status, test (10 of 10), on and off for news-send, and ctl status ran with the machine sign-in; the dashboard's page code with the machine sign-in listed 18 policies and the profiles, saved a policy (created_by "ws-demo-tools (machine)") and deleted it; the machine was refused (MACHINE_NOT_ALLOWED) on custom attributes and on the policy on/off route; signed out in a browser both pages showed the sign-in card, the counts were hidden and no policy, profile or custom attribute call was made; ADMIN_CALL_REFUSED counted 9 NO_TOKEN and 4 MACHINE_NOT_ALLOWED. A person's signed-in look at both pages in a browser waits for the owner. Commits: gateway 135b4c6 (code and tests), 7319af3 (docs); dashboard f502a17; sample agents 2d9f329.

#### Step 4. Server and agent pages need an admin sign-in

*M5 (brought forward). Size M. Needs: Step 2. Basis: Every admin request authenticated (NIST SP 800-207); secrets released only to their own destination (OWASP Secrets Management Cheat Sheet).*

Nobody without an admin sign-in can repoint a tool server, run a tool directly, register an agent, revoke or list sessions, or read people's details, and stored keys are filled in only for saved servers.

- **Gateway:** Every `/api/admin/mcp-servers/**`, `/api/mcp/**`, `/api/admin/agents/**`, `/api/admin/a2a/**`, `/api/admin/nhis/**`, `/api/admin/sts/**` and `/api/admin/access-graph/**` call and the people reads need a signed-in gateway admin, tenant from the sign-in; Test Connection fills stored-key placeholders only for saved servers (today for any address given, ServerConfigService.java:224-225; features doc: "The admin API can send a stored key elsewhere").
- **Dashboard:** MCP Servers, Agents, Identities, In-Flight, Access Graph, the Playground and the token-signing keys card on Configuration use the signed-in call.
- **Console:** None needed
- **Shown live when:** Unsigned calls to these routes get 401; signed in, those pages work; ctl.py reconnect runs; Test Connection with a stored-key placeholder to an unsaved address is refused.

**Status (2026-12-19): built and shown live.** Gateway: AdminRoutes.OPERATIONS_ROUTES (mcp-servers, /api/mcp/**, agents, a2a, nhis, the people routes, sts, access-graph and dashboard/in-flight) joins AdminRoutes.ALL in place of the people writes, so every call there, reads included, needs a signed-in gateway admin (NO_TOKEN 401 without one; the tenant from the sign-in, OTHER_TENANT 403 for another tenant's header); CORS_PATHS gains the same routes, so only the dashboard's origins may call them from a browser. dashboard/in-flight closed here rather than in step 5: it returns each running call's arguments and who runs it, and the In-Flight page is on this step's dashboard list. /api/mcp/health closed with the rest of /api/mcp/** (nothing calls it). The side door's own guard on /api/mcp/** stays; the admin chain now answers before it. CHECKS_ONLY gains POST mcp-servers/test and mcp-servers/*/test (a probe changes nothing). The machine allow-list is unchanged: reading agents and mcp-servers and the reconnect stay allowed; nhis, sts, access-graph, a2a, /api/mcp, human-users, in-flight and the server tests are refused. ServerConfigService.testConnection(request) refuses an unsaved test that names `${env:` in its URL, a header's name or value, or its serialized serverConfig (UNSAVED_TEST_NAMES_A_KEY, 400 with the sentence; recorded through auditServerConfigTested with success false) and no longer fills in placeholders for unsaved tests; a saved server's test is unchanged. A gap left for step 6 (added to it below): a signed-in admin can save a server naming any `${env:…}` key, or change a saved server's address while it keeps its masked secrets. Dashboard: api.js sends serverConfig, servers, agents, humanUsers, nhis, a2a, sts, accessGraph.graph and dashboard.inFlight through the signed-in call with encoded ids. A GET refused for want of a sign-in now fails with signedOut set instead of redirecting; only changes and recent-sign-in challenges redirect (this replaces step 3's rule), so a background read can't move a visitor. App.signInCard is shared; MCP Servers (toolbar hidden, keys note), Servers, Playground, Agents, Identities, Access Graph and In-Flight show the card signed out and read nothing, with no timers; Health shows "Sign in to see" for A2A agents and skills; the CISO blast radius view lists agents only when signed in; Audit's revoke asks for the sign-in first; the sidebar's identity count is hidden signed out; the server form's hints say keys from the gateway's settings are filled in only for saved servers. Sample agents: the scenario note says the Identities page needs an admin sign-in; staging's description of its calls names the machine sign-in. Proven: gateway full suite 2,956 (5 new tests, 5 widened), 12 planted faults caught; dashboard 214 tests (23 new, own CI step), 14 planted faults caught, page check green; sample agents 342 demo tool tests and 154 agent tests. Live on a copy of the gateway with a copy of the database: 14 unsigned calls across the nine route families got 401 with a Bearer challenge; dashboard summary, health, audit logs, auth-config and the public key set still answered; preflights from the dashboard's origin were allowed and from another refused (403); ctl reconnect and ctl status ran with the machine sign-in; the machine read agents (6) and mcp-servers (2) and was refused (MACHINE_NOT_ALLOWED) on 8 routes; the dashboard's page code with the machine sign-in rendered the server grid and the agent list, showed the gateway's refusal on the keys card, Servers and In-Flight, and reconnected broker; signed out in a browser, the seven pages showed the card, Health and the blast radius view asked for the sign-in, no admin call was made and the browser never left the dashboard; ADMIN_CALL_REFUSED counted 14 NO_TOKEN and 14 MACHINE_NOT_ALLOWED. Not shown live: the refused unsaved test, which needs a person's admin sign-in (the machine is refused before it); it rests on 3 service tests and 4 planted faults. A person's signed-in look at these pages in a browser waits for the owner. For step 5: when /api/admin/dashboard/** closes, keep a status-only health answer open for probes (it is the only open health route; the gateway has no actuator), and hide the sidebar counts that come from the overview when signed out. Commits: gateway ef071f2 (code and tests), b10b396 (docs); dashboard 2b6ba09; sample agents 48cb4a8.

#### Step 5. Records pages need an admin sign-in, and the fixed tenant goes

*M5 (brought forward). Size M. Needs: Steps 1 to 4. Basis: Every admin request authenticated (NIST SP 800-207 zero trust; OWASP API Security Top 10, API5).*

The last open admin routes close: the Audit Log, CISO, compliance and processed-data records answer only a signed-in admin, and the dashboard stops sending a tenant name fixed in the page. After this, nothing that intent trusts or records is open.

- **Gateway:** Every `/api/admin/audit/**`, `/api/admin/ciso/**`, `/api/admin/compliance/**`, `/api/admin/post-processor/**` and `/api/admin/dashboard/**` call and the sign-in settings reads need a signed-in gateway admin, tenant from the sign-in; the admin chain then covers all of `/api/admin/**` and `/api/mcp/**`, so a route added later can't start out open (everything outside the admin chain is permitted today, GatewaySecurityConfig.java:82-90).
- **Dashboard:** Audit Log, CISO, Compliance, Processed Data, the Overview and Configuration use the signed-in call; the fixed tenant name goes (api.js:9-16); signing in from Runs returns to Runs (oidc.js:15-16).
- **Console:** None needed (Step 1 moved its only admin read)
- **Shown live when:** Unsigned calls to any `/api/admin/**` or `/api/mcp/**` route get 401; signed in, every dashboard page works; readout.py runs; the console trail still shows.

**Status (2026-12-19): parked by the owner (section 19.5).** Built, tested and shown live on a copy of the gateway, but not committed. The changes are kept as patch files outside the repositories.

#### Step 6. Sign-in checks an auditor expects, and a locked console setup

*M5 (brought forward) and built: hardening. Size M. Needs: Step 5. Basis: Validate issuer and audience (RFC 8725); OWASP ASVS access control and configuration; secrets released only to their own destination (OWASP Secrets Management Cheat Sheet).*

Tokens from the wrong issuer or meant for another app are refused everywhere, only the dashboard and console may call from a browser, and nobody can repoint or rename the console for every user without an admin sign-in.

- **Gateway:** Issuer and audience checked on every door; the sign-in server's certificate checked when its keys are fetched; time limits on sign-in server calls (features doc: "Three identity-provider calls have no time limit"); browser calls only from the dashboard and console (any origin on `/api/**` today, CorsConfig.java:43-46); the first sign-in setup needs a one-time setup code (features doc: "The first sign-in setup trusts this machine"); added at step 4: a tool server may name only keys from the gateway's settings set aside for tool servers (a name prefix set in the gateway's settings), and a saved server whose address changes needs its kept keys entered again (features doc: "A signed-in admin can send a stored key elsewhere").
- **Dashboard:** Configuration shows the issuer, audience and allowed origins in force, read-only.
- **Console:** Changing the gateway address or the console's name needs an admin sign-in and is recorded (server.js:200-239); the sign-in page stops showing internal addresses.
- **Shown live when:** A token from another issuer or audience is refused; a page on another origin can't call an admin route; an unsigned POST `/api/environment` is refused; a server naming a key outside the tool-server prefix is refused; pointing a saved server at a new address without entering its keys again is refused.

**Status (2026-12-19): parked by the owner (section 19.5).**

#### Step 7. Labels in use and tools nobody reviewed, on screen

*Built: screens (M2's Step 0 in the plan layout). Size M. Needs: M0b (routes under `/api/admin/intent` are already signed in). Basis: Inventory of what a control relies on (NIST CM-8); review tools before use (MCP-Scan pinning).*

**Status (2026-12-14): built and shown live.** Two read-only admin routes, for the signed-in admin's own tenant. GET `/api/admin/intent/labels` gives the labels the gateway loaded (from the label file shipped with it), each with whether its tool or skill is connected here and still fits its review; every registered tool and skill with its review; and the granted tools and skills nobody reviewed, by agent and by capability profile, with a count of the unreviewed ones no agent holds (LabelReviewView.java, IntentSetupController.java). The Intent page shows 'Labels in use' and 'Not reviewed', with what the gateway does to such a step. MCP Servers tool cards show what each tool's review says it does, or 'Not reviewed', with a count for the server; Capability Profiles and Agents mark the cards and detail pages that grant one (intentReview.js). The label file's 'about' text now says what the checks do. Live: 16 labels, all connected and fitting their tools; 125 of Alpha Vantage's 133 tools unreviewed and granted to nobody; a temporary profile granting Alpha Vantage's ADX tool to the market-data agent showed under Not reviewed for both, marked on the profile's and the agent's cards and detail pages and on the ADX tool card; with it removed, nothing unreviewed is granted. No Alpha Vantage call was made. Signed out, the routes answer 401 and no page shows marks.

Admins see what each tool and skill counts as for intent (reads, changes or sends, and which input holds the company, quantity or recipient) and which granted tools nobody reviewed, before a step is refused.

- **Gateway:** Read-only routes under `/api/admin/intent` for today's labels (ToolLabelCatalog.java:49) and the unreviewed-tools report per agent (a log line today, LabelCoverageReport.java:207); the stale 'about' text in tool-labels.json fixed.
- **Dashboard:** Intent page: 'Labels in use' (source 'bundled file') and 'Not reviewed' with what happens to such tools. MCP Servers tool cards show the label or 'Not reviewed' (servers.js:275-293). Capability Profiles and Agents mark granted tools nobody reviewed.
- **Console:** None needed (refusals already show the gateway's reason)
- **Shown live when:** The list shows the 16 labels and the demo profiles show nothing unreviewed; grant one unlabelled Alpha Vantage tool to a demo profile, see it under Not reviewed and marked on the profile, then remove the grant; 0 Alpha Vantage calls.

#### Step 8. One request line on every screen, from the gateway's summary

*Built: screens; since Step 54 the gateway words it from the door's config pack. Size S. Needs: M0b. Basis: One source of truth for audit content (NIST AU-3); the engine stays free of business words (the plan's neutrality ratchet).*

**Status (2026-12-14): built and shown live.** Runs, the Audit Log's task card and the console box word a request the same way, each checked against the same 21 example summaries (src/test/resources/intent/report/request-lines-v1.json, copied byte for byte into the dashboard's and the console's tests; a gateway test checks that the examples are what the gateway's own summaries give, and that the copies match). No screen has a limit of its own: an open request shows the gateway's number, or 'a few' when none came, so the Audit card's made-up 'up to 10' is gone and so is the console's fallback 3. Found while building: the person's view listed 3 companies and the audit trace 10, so one request could read two ways; one listing cap (10 by name, the rest counted) now applies to every summary. The neutrality count went down (4 in code names, 2 in comments). Live: 'ask the advisor: research AAPL and its main competitors' read 'Open research on AAPL, plus up to 3 other companies' on Runs, on the Audit card and in the console box.

The request as the gateway read it reads the same on Runs, the Audit Log card and the console box, and the Audit card's made-up 'up to 10 companies' goes (the limit is 3). As M0b decided, the gateway keeps passing a short summary that the screens put into words, so no finance words go into the engine; M7 later moves the words into each door's config pack.

- **Gateway:** No new words: the run report, the audit trace's task record and the person's turn view carry the same summary (TaskSummary.java:67-79), with the open-lookup limit whenever one applies.
- **Dashboard:** Runs (runReport.js:60-96) and the Audit task card (audit.js:1310-1327, the 10 at :1323) word the summary the same way, with no limit of their own.
- **Console:** The request box (app.js:649-680) uses the same words, checked against the same example summaries.
- **Shown live when:** One open research request reads identically, with 'up to 3 companies', on Runs, the Audit card and the console box; the neutrality count doesn't go up.

#### Step 9. Limits and settings in force, on screen

*Built: screens (M2's Step 0 in the plan layout). Size S. Needs: M0b. Basis: Configuration settings documented and visible (NIST CM-6).*

**Status (2026-12-14): built and shown live.** GET `/api/admin/intent/limits` gives the tenant's state, the 15 limits the checks run with as the gateway read them at startup, and what a direct run from the dashboard meets now (it follows the strictest state of any tenant on the gateway: refused, recorded or allowed). The Intent page's 'Limits in force' lists each one with what it does, marked as set by the deployment today, with each business's config pack to set them later. The Playground says up front what happens to a direct run: refused while On, recorded in Watch only, as before when Off; signed out, it gives the general rule. Live: the card matched application.yml and the code defaults (5 tries, 50 refused steps, 3 open lookups, 30 and 100 steps, a 10-minute approval wait, 3 and 20 held steps, 64 KB, a 5-minute approval sign-in, 15 and 5 minutes open, agent-console, 4 seconds, 10 a minute); switching to Watch only and then Off changed the Playground banner each time; the state is back On.

Admins see every request limit and intent setting in use instead of reading deployment files, and the Playground says up front what intent does to direct runs.

- **Gateway:** Read-only route: repeat cap 5, refusal cap 50, 3 open lookups, 30 calls per company, 100 calls, 10-minute approval wait, holds 3 and 20, 5-minute approval sign-in, lifetimes 5 and 15 minutes, trusted console client, reader time limit and per-person rate.
- **Dashboard:** 'Limits in force' card on the Intent page, marked 'set by deployment today; set per config pack from M8'; a Playground banner: direct runs refused while On, recorded in Watch only.
- **Console:** None needed
- **Shown live when:** The card matches application.yml and the code defaults; switching the tenant to Watch only changes the Playground banner.

#### Step 10. A named admin on every change

*M5 (brought forward). Size S. Needs: Step 5. Basis: Attributable changes (SOX IT general controls; NIST AU-3, AU-10).*

Every change to policies, servers, profiles, agents, keys and sign-in settings names the signed-in admin who made it, and all changes read in one list.

- **Gateway:** Each change records the signed-in admin and any reason, policy edits included, and an admin name sent by the caller stops counting; an admin-changes read route.
- **Dashboard:** 'Changed by' on every setting row and an 'Admin changes' list (who, what, when, from, to).
- **Console:** None needed
- **Shown live when:** Edit a policy and a profile: both show your name, and the Admin changes list has both.

**Status (2026-12-19): parked by the owner (section 19.5).** Intent changes already name their admin: labels, drafts and the intent setting.

#### Step 11. A second admin for sign-in server changes, and a second admin account

*M5 (brought forward). Size M. Needs: Step 10; the owner runs the updated admin seed script. Basis: Dual control on identity settings (SOX IT general controls, segregation of duties); required reviewers (GitHub environments).*

Changing the sign-in server needs a fresh sign-in and a second admin, as the plan says, and the dev setup gets a second admin account so this rule and the later two-admin rules (Steps 38, 39 and 105) can be shown. The intent setting keeps the plan's rule: one signed-in admin with a reason and a recent sign-in, every change recorded, so report card runs keep their one-admin path; other admins are told when it is lowered once notices arrive (Step 95).

- **Gateway:** A sign-in server change waits, after a fresh sign-in, for a second admin's yes before it applies (M5 in section 10), so one admin alone can't make it; the waiting-change inbox is built to be reused by M4's loosening rules. Sample agents: the admin seed script also makes a second admin account (one account today, seed-kc-dashboard-admin.sh:29, :112-130).
- **Dashboard:** A 'Waiting for a second admin' card and an approval inbox on Configuration > Authentication.
- **Console:** None needed
- **Shown live when:** A sign-in server change by one admin waits until the second admin approves it; the intent switch still works for one admin with a reason.

**Status (2026-12-19): parked by the owner (section 19.5).** The second-admin inbox and the second admin account move to Step 38, which needs them for loosening labels.

#### Step 12. Waiting approvals, seen by admins

*Built: screens. Size M. Needs: M0b. Basis: Pending-approval queues (ServiceNow approvals; Entra PIM pending requests).*

**Status (2026-12-14): built and shown live.** Two read-only admin routes for the signed-in admin's own tenant, never kept by a browser: GET `/api/admin/intent/approvals?zone=` (the waiting cards; the cards answered or ended in the last 24 hours, newest 50 with the true count; and per day in the admin's time zone and per tool, the cards that expired, were declined or were withdrawn over 14 days) and GET `/api/admin/intent/approvals/waiting` for In-Flight (ApprovalQueueService.java, ApprovalQueueController.java). Every card is checked against its seal before anything is read from it, quietly for lists; a changed record is listed with a note and nothing else. Input names come from the sealed record, never their values; the reason written to the person isn't repeated, as the card kind's admin words (HoldCard.adminLabel) already say it. The per-day counts come from one grouped query in 15-minute slots, so the days follow the admin's zone, half-hour zones included. The Intent page shows 'Waiting for people' with countdowns, refreshing itself while it shows; In-Flight lists the held steps as 'Waiting for the person', with a sign-in prompt when signed out (approvalQueue.js). Found while building: the card kinds' admin words, first written in the list's code, raised the neutrality count (caught by the check), so they moved onto HoldCard in neutral words; and the day's list held 50 of 55 cards without saying so, so the route now sends `recentTotal` and the page says 'Showing the newest 10 of 56'. Live, with the checks On: a 'Buy 10 MSFT' card left waiting showed on both screens with its countdown; at its expiry the expired count went from 89 to 90 (today's from 13 to 14) and the day's list showed it expired, as the person's approvals page did. Tests: 24 gateway tests (3 on a real database), 12 breaks caught; 12 dashboard tests (44 in all), 11 breaks caught; the full gateway suite (2,317 tests) is green.

Admins see every step waiting for a person's answer across the tenant, how long it has waited and when it expires, and spot cards that keep expiring or being declined.

- **Gateway:** Admin route listing waiting and recent cards (person, agent, tool, card kind, waited, expires; inputs masked) and daily counts of expired, declined and withdrawn.
- **Dashboard:** A 'Waiting for people' list on the Intent page; In-Flight shows a held step as 'Waiting for the person'.
- **Console:** None needed
- **Shown live when:** Leave a 'Buy 10 MSFT' card waiting: it shows with its time left on the list and on In-Flight; let it expire and the expired count goes up.

#### Step 13. Admins end a request or withdraw an approval

*M5 (brought forward). Size M. Needs: Step 12 (Step 5 is parked; this step's routes need the admin sign-in, as the In-Flight routes already do). Basis: Containment and session termination (NIST IR-4, AC-12).*

**Status (2026-12-19): done, shown live.** Gateway: three admin routes (AdminInterventionController): POST `/api/admin/intent/runs/{runId}/end`, `/api/admin/intent/approvals/{cardId}/end-request` and `/api/admin/intent/approvals/{cardId}/withdraw`. Each needs a signed-in gateway admin and a reason of 1 to 500 characters (kept on one line), takes the tenant from the sign-in and reads another tenant's run or card as not found. They only take authority away, like the person's own Stop, so they skip the 15-minute recent sign-in (AdminRoutes.TAKES_AWAY_ONLY; containment, NIST IR-4); the machine sign-in is refused. End is the person's Stop in the same shared order (RequestStopService.endForAdmin: memory, store, cards, record) with its own cause (StopCause.ADMIN, stored as "ended by an administrator"); its record (INTENT_TASK_STOPPED, WARN) names the admin and the reason; a request already stopped or past its time says so; a store failure answers 503 "press End again". The request is read only when its sealed bytes, its tenant column and its envelope agree (TaskStore.findInTenant). Withdraw (HoldService.withdrawForAdmin) takes back one waiting card under the request's lock and records INTENT_HOLD_WITHDRAWN with the admin and the reason; a changed card is refused (409, "end its request from Runs instead"), one no longer waiting says so. The person reads "An administrator ended this request. It won't run." or "An administrator withdrew this approval. It won't run."; an agent asking again gets "An administrator ended this request (ref ...). This action was not run and won't be."; the person's turn view carries stopCause admin, nextStep ask-admin and withdrawnBy admin on each such card. Runs: the report's reply carries canEnd (an open request inside its time; never in the saved file); its stop names the admin and the reason, and so do its events. In-Flight: each running call carries its run (InFlightRequestRegistry.updateRun). Dashboard: End this request on a run's report (when canEnd), End request on In-Flight's running calls and on the waiting list and held steps, Withdraw on a waiting card; one reason box for all three (requestEnd.js) that sends once, shows the gateway's answer and lets the page read itself again; the report's banner names the admin and the reason; a changed card offers neither. Console: the box reads "ended by an administrator" with "If you still need it, ask your administrator."; cards read "Withdrawn by an administrator" on the approvals page and its recent list, in the chat and on My requests. Proven: gateway full suite 2,988 green (1 skipped by design), 26 of 26 planted faults caught (two first missed, because the test store never attached a card to a changed check; the test now covers that case); dashboard 23 test files green (14 new tests; CI now runs every test file, including the agent and policy activity tests left out since step 18); console 182 green (4 new). Shown live on a copy of the gateway (its own port and database) with copies of the console and the four agents, so nothing reached the everyday gateway or its agents. The hosted model wasn't available for this run, so a small local stand-in answered for the model and scripted only its choices (ask the advisor; place the order; ask market-data six times, a few seconds apart); the console, the gateway build, the agents, the tool server, Keycloak and the request reader were all real. A short-lived test admin in the local Keycloak signed in through the dashboard's own sign-in client and was deleted afterwards; the End and Withdraw actions ran through the dashboard's own scripts. (1) Withdraw: "Buy 10 MSFT" from the console was held; the admin withdrew the card with a reason; the console's approvals page lists it as "Withdrawn by an administrator" with "An administrator withdrew this approval. It won't run.", and the record names the admin and the reason. (2) End a running request: a six-step console request was ended from the Runs page after its second step; steps three and four were refused before reaching the market-data agent ("your request had already been stopped"); the request box reads "ended by an administrator" with "If you still need it, ask your administrator."; the report says "Ended by an administrator (the admin's name)" with the reason, and End is no longer offered. (3) End request from a waiting card: the whole request stopped and its card reads "Withdrawn by an administrator". Refusals: the machine sign-in 403, a missing or over-long reason 400, an unknown run 404, no sign-in 401, a card no longer waiting 409; ending a request that already stopped answers "This request had already stopped." Commits: gateway 567eb95 (code and tests); dashboard ca4375e; console 767c4de.

An admin who sees a request going wrong can end it, or withdraw one waiting card, without switching intent off for everyone or blocking the person.

- **Gateway:** Admin 'End this request' (the person's Stop, recorded with the admin and a reason) and 'Withdraw this approval'.
- **Dashboard:** 'End this request' on Runs, In-Flight and the waiting list; 'Withdraw' on a waiting card.
- **Console:** The box and card read 'Ended by an administrator' or 'Withdrawn by an administrator'.
- **Shown live when:** End a running console request from the dashboard: its later steps are refused and the console shows the notice; a withdrawn card shows as withdrawn on the approvals page.

#### Step 14. Saying no is one click

*M16 (brought forward: the one-click no). Size S. Needs: M1. Basis: Step-up only to grant risk (RFC 9470); the plan's own decision 'Decline and Stop: the session'.*

**Status (2026-12-14): built and shown live.** Only Approve asks for a sign-in under 5 minutes old; Decline, Continue and Stop check the person's own console sign-in, with every other check of `ApprovalGuard` unchanged. The answers that need the recent sign-in sit in one list (`ApprovalGuard.RECENT_SIGN_IN_FOR`), the person's approvals list sends it (`signIn.neededFor`), and the console follows it: while the sign-in is too old, Approve reads 'Sign in to approve' and opens the forced sign-in, the other answers send at once, and a gateway that doesn't send the list keeps the old rule on the page. The refusal now reads 'Please sign in again to approve: approving needs a recent sign-in.' Continue stays one click because a budget card only carries a step that nothing but the allowance asked about; an order or a send keeps its own card. Live: a 'Buy 10 MSFT' card was declined in one click with a 376-second-old sign-in, and 'Sign in to approve' opened the forced sign-in. Approve's own strength (one sign-in per money card, strength per risk tier) stays with M16.

Decline, Stop and Continue work with the person's normal session; only Approve asks for a fresh sign-in, so refusing a risky action never needs a password.

- **Gateway:** Decline, Stop and Continue check the session, not a sign-in under 5 minutes old (ApprovalController.java:95, :108, :123); Approve unchanged.
- **Dashboard:** None needed
- **Console:** The approvals page offers Decline, Stop and Continue without 'sign in again' (approvals.js:57-79).
- **Shown live when:** With a sign-in older than 5 minutes, the user declines a waiting order in one click; Approve still asks to sign in again.

#### Step 15. Never miss a waiting action

*Built: screens. Size S. Needs: M1. Basis: The person is notified, not left to poll (OpenID CIBA).*

**Status (2026-12-14): built and shown live.** The tab's title counts the waiting cards; timed checks go on while the tab is hidden, once a minute, and run at once when it's shown again; the waiting notice is a button that opens Approvals, and one that arrived in the background shows once on return, decided by the check that runs then (so an action answered meanwhile raises nothing); a bell turns on a browser notification (per person, in that browser) that never names the action and opens Approvals when clicked; the box draws 'Expired:' with plain words. Built differently on purpose: the box reads the request's own view (`/api/tasks/turn`), which keeps the expired card and its status, rather than the person's recent list, which keeps only the latest cards and isn't tied to one message. A background check never renews the person's sign-in: once they've been away 5 minutes it pauses near the sign-in's end, as since piece 13; notices outside the console stay with M16. Live: a card that arrived with the chat in the background put '(1)' in the title within a minute, the notice showed on return and opened Approvals, a second card made it '(2)', and both expired cards left the title and the one on the page was named in its box ('Expired: Confirm this order · ref f5f6437d'); two cards declined from another Approvals tab while the chat was in the background raised no notice on return.

A waiting action is noticed even with the chat in the background, and the person is told in the chat when one expired unanswered. M16 adds notices outside the console.

- **Gateway:** Nothing new: the person's recent list already keeps an expired card, with 'Nobody answered in time. It won't run.' (ApprovalService.java:217-226, :923-947).
- **Dashboard:** None needed
- **Console:** The 'waiting' notice opens the approvals page when clicked; the tab title shows the count; checks continue slower while hidden; optional browser notification; the box reads the gateway's recent list and says 'Expired: nothing ran; send your message again if you still want it'.
- **Shown live when:** With the chat tab in the background, a new card raises a notice and the title count; an expired card is named in the box.

#### Step 16. Cards say what you're approving

*Built: screens. Size M. Needs: Step 8. Basis: Show inputs to the user before running (MCP specification); amount and payee shown at approval (PSD2 dynamic linking, as a model).*

**Status (2026-12-14): built and shown live.** Each card carries the values its label names, read from the exact inputs that would run, the effect its hold recorded, the asking assistant's registered name (from its own organization's records only), and the request's summary when the request checks out, with the time of the person's message. The approvals page leads with "Buy 10 MSFT", "Asked by advisor, from your message at 10:30", then the card's title, its reason and "Your request: An order: buy 10 MSFT"; the service, tool and exact inputs fold under "Details". Every value sits in its own marked box, and only a plain buy or sell is worded as one. The request wording is now one copy shared by the chat and the approvals page. The label's buy or sell reader is named for its role ("action"), as labels v2 names roles. Shown live for an order and a send.

A card says in plain words what will happen, which assistant asked and from which message, before the raw inputs.

- **Gateway:** Each card carries the request summary the box uses (Step 8), the time of the message it came from, the asking agent's display name, and the values its label names (the target, side, quantity or recipient).
- **Dashboard:** None needed
- **Console:** Cards lead with 'Buy 10 MSFT, asked by the advisor, from your message at 10:42'; service, tool and raw inputs fold under 'Details' (approvals.js:201-218).
- **Shown live when:** A 'Buy 10 MSFT' card reads that way, with the exact inputs one click away.

#### Step 17. Totals of blocks and asks, and what Watch only would have done

*Built: screens. Size M. Needs: M0b. Basis: Report-only results reviewed before enforcing (Entra Conditional Access insights workbook); NIST AU-6, AU-7.*

**Status (2026-12-14): built and shown live in On, Watch only and Off.** Gateway: both records of a step (the decision record and the gateway's own) now carry step_effect (READ, WRITE, SEND or UNKNOWN) in every state, worked out once per step from the tool's label (IntentFactsService.stepEffect: prompts and resources read, a tool without a label is UNKNOWN), and the run reports show it on each step, falling back to On's fact on older records. GET /api/admin/intent/activity?days=1..30&zone= (gateway admins, their own tenant, no-store; 401, 400 and 503 in plain words) counts the decision records per state, per 15-minute slot folded into the admin's days, and per agent, tool, person (the run's user name, else its sign-in id) and effect, in one grouped query over a new tenant-and-time index; each rule's count comes from the policy ids that decided (On) or would have (Watch only), a step two rules stopped counts once for each, and other reasons sit on their own line. An approved step that ran counts once, in the activity, the run list and the run reports (the run list and the reports counted its ask twice before). In Watch only, "Before you switch On" counts from when Watch only began, 30 days at most, and says when it counts fewer. Dashboard (intentActivity.js): the Activity card (7, 14 or 30 days), each rule's id and count in the rule list, and "Before you switch On" in Watch only; an older answer that lands after a newer one is dropped. The features doc's "ten built-in rules" line says twelve, and its effect limit is closed. Tests: 25 new gateway tests (3 on a real database), the shared run-steps file gained the effect (the demo readout 1 new test), 8 new dashboard tests; 21 gateway and 14 dashboard breaks were each caught; the full gateway suite (2,356 tests) green. Live, On: a research request's 4 steps each read "Reads information", and the On total went from 4,275 to 4,279. Watch only for three and a half minutes (the owner's OK), three demo runs (scenarios 2, 4 and 5 on sample data): the summary's 13 checked, 2 would-blocks and 2 would-asks (all four went ahead) equal the three run reports' 13 steps, 2 would-stops and 2 would-asks, by "Outside the request" 2, "A change to confirm" 1 and "Anything sent" 1; the steps read "Reads information", "Changes something" (the order) and "Sends something" (both sends). Back in On, the summary is gone. Not shown live: Off, where the same code records and shows the effect (the tests cover it); it needs a short switch to Off with the owner's OK. Off, for 47 seconds with the owner's OK: a research request from the console ran with no request box (as Off should), and its report on Runs reads "Intent off: request not read", with both steps marked Off and "Reads information".

Admins see how often each rule blocked or asked, by agent, tool, person and day, and in Watch only what On would have done: the evidence needed before switching On.

- **Gateway:** Totals route over the decision records (allows, blocks and asks apart; Watch only's would-blocks and would-asks); each step's effect (read, order, send) recorded in every state (features doc: "Off and Watch only don't record a step's effect"); the features doc's old 'Ten built-in rules' line corrected to 12.
- **Dashboard:** Intent page: an Activity card, each rule's id and fire count in the rule list, and a 'Before you switch On' summary in Watch only.
- **Console:** None needed
- **Shown live when:** After a Watch only demo session, the summary's would-blocks match the Runs reports, and Off and Watch only reports show each step's effect.

#### Step 18. Intent counted right on the other pages

*Built: screens. Size S. Needs: Step 17. Basis: Accurate audit reporting (NIST AU-7).*

**Status (2026-12-14): built and shown live in On and Off.** Gateway: every page that counts decisions now counts four outcomes by one rule (PdpAuditLogRepository.APPROVED_RUN, and the same rule over the gateway's own records): allowed, denied, held (the step waited for the person's approval) and approved runs (the step ran after the person approved it, counted once). A held step is never a denial. An approved run is known by the approval's mark on its decision record or, for runs recorded before that mark existed, by the approval's reference on the gateway's own record of the same call; an approved step that its check then blocked counts as denied. Point-in-time names each policy and intent rule by its title, with its kind and its state now: Enabled, Disabled or Removed for a policy; Enforced, "Watched, not enforced" or "Not in use (intent is off)" for an intent rule, from the tenant's intent state now, so no rule reads as enabled while intent is Off. Its summary, agents and policies count the four outcomes, and each recent decision says whether it was an approved run. The policy activity report (GET /api/admin/policies/activity) adds held and approved runs per policy and says what decided each of the tenant's decisions: one of its own policies, an intent rule, a policy since removed, or no policy (before, a no-match default deny counted as decided by a policy). Agents › Activity (its totals, each peer and tool, and each request's outcome: HELD while a step waits, APPROVED when every held step ran on approval), the identity graph and the access graph count held apart. The agent activity routes now read only the signed-in admin's tenant (they read every tenant's records before), and an agent's name is matched as plain text, so a name with % or _ can't widen it. The CISO dashboard's Governed requests tile and traffic chart include held steps and approved runs (they counted only allowed and denied). The blast radius counts an approved run as a real use. Dashboard: Point-in-Time (held and approved-run cards and columns, titles, kind, state now), Agents › Activity (agentActivity.js), a new Activity tab on Policies (policyActivity.js), the identity graph (a held count, colour and tooltips), the access graph and the CISO dashboard. Tests: gateway 15 new (6 on a real database, two tenants) and 4 updated, the full suite green; dashboard 17 new (69 green); breaking the approved-run rule in either repository's queries failed 3 and 2 database tests, and three dashboard breaks were each caught. Live, On, on the local records: 9,517 decisions = 8,766 allowed + 404 denied + 333 held + 14 approved runs, the same on Point-in-Time, the policy report and the CISO traffic chart, and Governed requests counts all 9,517; the advisor's 4,250 calls = 3,836 + 177 + 224 + 13, and its 349 order steps = 95 allowed + 51 denied + 194 held + 9 approved runs (those 194 read as denied before); intent rules show by title as Enforced ("A change to confirm": 157 held, 4 approved runs); the policy report: 8,767 decided by the tenant's policies, 643 by intent rules, 39 by policies since removed, 68 by none. Not shown live: Off ("Not in use (intent is off)"), which the tests cover in On, Watch only and Off; it needs a short switch to Off with the owner's OK. Found while building, for later steps: the admin trace views by trace id (/api/audit/logs/trace/{traceId} and its graph) don't check the tenant; the CISO dashboard's share of decisions "decided by an explicit policy" and the compliance evidence still count a no-match default deny as decided by a policy (the policy report now counts it right). Off, in the same 47 seconds: Point-in-Time listed all 8 intent rules as "Not in use (intent is off)", both on the dashboard and in the gateway's answer; back On, they read "Enforced" again.

Agents, Policies and CISO pages stop counting a step that waited for the person as denied, and stop calling intent rules enabled while intent is Off.

- **Gateway:** Point-in-time names intent rules by title with their real state and splits allows, blocks and asks (PointInTimeService.java:90-101); held steps counted as held in agent activity and policy stats (features doc: "Activity and the stats count a held step as denied").
- **Dashboard:** CISO Point-in-Time, Agents Activity and Policies stats show held separately; the policy activity report (GET `/api/admin/policies/activity`, unused today) shown on Policies.
- **Console:** None needed
- **Shown live when:** A held order shows as held on Agents Activity and Policies; Point-in-Time shows intent rules by title and Off as off.

#### Step 19. The request reader's health, and the real cause for the person

*Built: screens. Size M. Needs: M0b. Basis: Golden signals: latency, errors, saturation (Google SRE); NIST SI-4.*

**Status (2026-12-14): built and shown live.** Gateway: the reader is checked every 20 seconds where background jobs run (its health address, then its model list) and with every read, as up, starting (loading its model), down, running another model, not set up or not checked yet, with when that changed, the last message read and the last fallback with its reason (ReaderHealth). While it isn't answering, the model it runs reads unknown, never the last one seen. The startup warm-up tells the check whether the reader is up but never counts as a message. GET `/api/admin/intent/reader?days=` (1 to 30, default 1; admin sign-in; never cached) returns the reader's state and, for the admin's tenant over the window, messages read and fallen back by reason (Reader unavailable, The reader ran another model, The reader failed, Too slow, Its answer didn't fit, Couldn't tell what was asked, Other), reading time p50 and p95 over the messages the model read, and the per-person limit's hits (ReaderReportService). Each run keeps the first reason one of its messages got no request (too many messages in a minute, checks off, not saved), for On and Watch only; the turn view carries the person's cause (reader unavailable, too slow, unsure) or, for On only, why there is no request (TaskViewService, RunService.noteNoTask). Stale comment at IntentCaptureService.java:28-30 fixed. Dashboard: the Request reader card on Health and Intent (Last day, Last 7 days), red while the reader is down or runs another model, refreshing itself every 30 seconds only while its page shows; signed out it offers a sign-in and reads nothing. Console: the box's note and the no-request notice follow the gateway's cause, so sending again is advised only when it can help; the old guess "wait a minute" is gone (app.js fallbackNote, noRequestNotice). Tests: gateway 48 new (7 on a real database), full suite 2,419 green, 17 of 17 breaks caught; console 8 new (122 green), 4 of 4 breaks; dashboard 14 new (83 green), 10 of 10 breaks, and CI runs the new file. Live (On; the reader was taken down by stopping a relay placed between the gateway and the local model, which kept running): the Intent page's card turned Down on its own 25 seconds later, and the Health page's card turned Up on its own 10 seconds after the relay came back. The console, signed in as the person, answered a price question normally; with the reader down the next one still ran its lookup under the safe defaults and the box said "The gateway's request reader is unavailable right now, so safe defaults apply: reads only, up to 3 companies; no orders or sends. Sending your message again won't do more until the reader is back."; once it was back the next one was read normally. The records read: read in 1.7 s, fell back in 2 ms (reader down, no waiting), read in 1.8 s; the admin view showed the last fallback as "Reader unavailable". Found live and fixed: the warm-up counted as a message read, the Intent page's card never refreshed, the card named the last model as running while the reader was down, and the Health page kept reading after it was left. The no-request reasons are proven by tests only: showing "too many messages" live costs about 11 price lookups, and "checks off" needs Off.

Admins see whether the local reader is up, how often requests fall back and why, and how long reading takes. The person is told the real reason, so 'send again' is advised only when it helps.

- **Gateway:** Reader status (up or down, the model name check, last success), fallback counts by cause, reading time p50 and p95, per-person limit hits; the turn view carries a plain cause (reader unavailable, too slow, unsure, too many messages in a minute, ran while checks were off); stale comment at IntentCaptureService.java:28-30 fixed.
- **Dashboard:** A 'Request reader' card on the Health and Intent pages.
- **Console:** Notices use the gateway's cause with fitting advice (app.js:794-797, :967-969).
- **Shown live when:** Stop the local model: within a minute the card shows it down and the console says the reader is unavailable, reads only; start it and both recover.

#### Step 20. Policies that ask the person: shown, tested, explained

*Built: screens. Size M. Needs: Step 3. Basis: Policy simulation before enforcement (Entra Conditional Access What If; Cedar policy testing).*

An admin writes an 'ask the person' policy on the page with a reason the person will see, finds the intent values a policy can use, and tests a policy before saving.

- **Gateway:** Policy list marks ask policies (PolicyController.java:475-495); an ask policy may carry a short reason for the person, linted for ids and rule names; a route lists the intent values (IntentValueNames.java:9-17); the policy assistant knows them and the ask outcome.
- **Dashboard:** Policies: an 'Asks the person' kind with a reason box; runs the gateway's test (api.js:188, unused today) and shows its note that intent rules aren't in test runs; an intent values list.
- **Console:** An ask-policy card shows the admin's reason (ApprovalService.java:897 has one fixed title today).
- **Shown live when:** An ask policy on the broker's order tool, written on the page with a reason; the order card shows that reason; a test run shows the note.

**Status (2026-12-19): done, shown live.** Gateway: an ask policy (a forbid marked `@outcome("approval")`) may carry `@reason("...")`, the words the person reads on the card. The save check allows it once, only on an ask policy, at most 200 characters and without the words permit or forbid, and refuses ids, rule and value names, code marks and the policy's own name (PolicyReadCheck.reasonProblem); the engine hands a reason out only while it still passes that check (CedarPolicyEngine.reasonFor, the AskReasons interface). A card the ask policy leads shows its reason, marked as the admin's (`reasonBy: "admin"`); a card another reason leads (a change to confirm, a send) shows the ask policy's reason beside its own (`adminReason`), read from the asking policies in the card's order. The policy list marks ask policies (`asks`, `personReason`); GET `/api/admin/policies/intent-values` lists every intent value with how to write it, its fixed words (read from the engine's own enums) and its meaning, and how to ask (IntentValueCatalog); the policy assistant knows the values and the ask outcome. Dashboard: Policies has a third kind, Asks the person, with a reason box (a counter, and it never writes words that would break the policy) that writes the marks into the policy text, which stays the source of truth; the list, counts, filter and view mark ask policies; Test run calls the gateway's test as any agent or as an agent picked from the registry and shows the decision in plain words, what decided it and the gateway's notes, including that intent rules aren't part of a test run; an intent values list inserts a value at the cursor. Console: the approval card reads "Your administrator's reason: ..." for words an admin wrote. Proven: gateway full suite 3,005 (0 failures, 1 skipped by design), 12 planted faults caught; dashboard 236 page tests, 10 planted faults caught; console 184, a planted fault caught. Shown live on a copy of the gateway with copies of the console and the agents and a local stand-in for the model service: the ask policy on the broker's order tool was written through the dashboard's own page code with its reason; a test run as any agent read Blocked (no permit allows any agent) and as the advisor read "Asks the person", decided by `orders-need-ok`, both with the intent-rules note; the person's "Buy 10 MSFT" card read "Confirm this order", "Orders need your confirmation." and "Your administrator's reason: Orders need your OK while we review trading limits." Commits: gateway c3418d9 (code and tests) and ba8e96a (the reason beside another card's); dashboard ebb44a3 and 69c4224 (test as an agent); console d7d917e.

#### Step 21. Custom attributes on a screen

*Built: screens. Size S. Needs: Step 3. Basis: Custom security attributes managed in the admin console (Entra, Okta).*

Admins manage the custom values their policies use on a page, and see the guards: reserved names refused, values in use can't be deleted or switched off.

- **Gateway:** None needed (the API exists, CustomAttributeController.java:26-88)
- **Dashboard:** A Custom attributes page: list, add, edit, switch, delete, with the gateway's 'in use by policy X' answers.
- **Console:** None needed
- **Shown live when:** Add an attribute, use it in a policy, try to delete it and see 'in use by' that policy.

**Status (2026-12-19): done, shown live.** Dashboard: a Custom Attributes page (in the sidebar under Policies) lists the custom values policies use as `context.NAME`, with each one's type, where its value comes from (a fixed value, a header the agent sends with its value when the header is missing, or a field of the agent's record) and whether it's on; it adds, edits (the name can't change, since policies refer to it), switches on or off and deletes them. Before sending, the page checks in plain words what it can: a name, the name rule, a name already taken, the value, header or field the source needs, and a whole number or true or false for those types. It keeps the gateway's own answers on the page: a name the gateway keeps for its own values, and the policy that still uses an attribute when switching it off or deleting it is refused. A sign-in in the middle of a save keeps what was typed. Gateway: one gap closed (C4): an attribute's type can't change while a stored policy names it, since that policy was written for the type (CustomAttributeService.update); every other change still goes. Proven: dashboard 244 page tests, 9 planted faults caught; gateway full suite 3,006 (0 failures), 3 planted faults caught. Shown live on a copy of the gateway through the dashboard's own page code: `tradeRisk` added (header X-Trade-Risk, or 0 when it's missing); the policy `high-trade-risk-blocked` used it; switching it off, deleting it and changing its type were each refused with the gateway's words naming that policy, while a new display name saved; a reserved name (`intentOn`) was refused; once the policy was deleted, the attribute could be deleted too. Commits: dashboard 0fb1d6b; gateway 1d2eeec (the type guard).

#### Step 22. Find any run, and move between Runs and the Audit Log

*Built: screens. Size M. Needs: nothing more (Step 5 is parked, so the Audit Log keeps today's reads). Basis: Audit review, analysis and reporting (NIST AU-6, AU-7).*

Admins find the runs a review needs, by person, agent, tool, state, outcome, run id or trace id, and jump between a run and its audit records.

- **Gateway:** Opening a run by its id already exists (RunReportController.java:106). New: list filters for person, agent, tool, state at start and outcome (stopped, asked, still waiting, not read; only dates and door today, :75-81); finding a run by its trace id; the Audit Log filters by run id.
- **Dashboard:** Runs filters and a box to open a run by its run or trace id; Identities and Agents link to their runs; a run step opens its audit records, token receipt and processed data; an audit trace opens its run.
- **Console:** None needed
- **Shown live when:** From a person on Identities open their runs; from a run step open its audit record and come back; paste a trace id from the Audit Log and its run opens.

**Status (2026-12-20): done, shown live.** Gateway: the runs list (GET `/api/admin/intent/runs`) takes `person` (the person's exact sign-in, or their user name in any case), `agent` (its name, with or without a version), `tool` (a tool or skill), `state` (the state at start: on, watch or off) and `outcome`: stopped (a refused step or a stopped request), asked (the person was asked; an approved card's own run doesn't count), waiting (a question still waits, inside its time), watch (Watch only would have refused or asked) and unread (no admin has opened its report). Filters combine, stay inside the tenant and are checked; a bad value answers 400 saying what to send (RunFilter, IntentRunRepository.findPage). GET `/api/admin/intent/runs/find?ref=` opens the runs a run id, trace id or correlation id points to, in the tenant only, newest first, up to 20, however old; nothing found answers 404 saying what to paste (RunReportService.findByReference). The Audit Log filters by `runId`: the run's own records and every record of its steps (AuditQueryService). Each report step says whether it has a token receipt and processed data (RunSteps, RunReportService.stepView). Dashboard: Runs has Person, Agent, Tool or skill, State and Outcome filters, checked on the page before anything is sent, and an Open a run box (a run, trace or correlation id) that opens the one run or lists several. Identities has Their runs on a person's page (matched by their exact sign-in) and Agents has Its runs; both open Runs over the longest range (92 days). A report has Audit records (the Audit Log on that run, with a banner, Back to the run and Show all records); each step has Records, plus Token receipt and Processed data when it has them. The Audit Log has a Run ID filter, and a record, a step's records and a request trace that belong to a run offer Open its run. Console: none needed. Proven: gateway full suite 3,011 (0 failures, 1 skipped by design), 13 planted faults caught (the doubled tenant check is caught when both halves go, since each half covers the other); dashboard 259 page tests (15 new), 12 planted faults caught. Shown live on a copy of the gateway (its own port and database) through the dashboard's own page code, signed in as a short-lived test admin deleted afterwards: from a person's record on Identities, Their runs listed only that person's runs; a run's step opened its records (8, with Open its run) and its token receipt; Open its run came back to the open report without reading it again; the report's Audit records opened the Audit Log on its 23 records, all the run's or its steps', with the banner and the run id sent; a trace id from those records pasted into Open a run opened that run, and its Request Trace window offered Open its run; an unknown id read "No run in this tenant matches that id." Every filter's count, across all pages, matched a count written straight in SQL on the copy's database (933 runs, 14 checks including a combination); each registered agent's Its runs listed its runs. Proven by tests only: a run with a question still waiting (none was waiting on the copy). Commits: gateway 3c5f685; dashboard 40c0e2f.

#### Step 23. Limits say what to do next, and the box shows during the answer

*Built: screens. Size M. Needs: Step 8. Basis: Tell the user how to recover (ISO 9241-110); show the person what an agent may do (AP2 mandates).*

**Status (2026-12-14): built and shown live.** Gateway: one list of stop causes (StopCause): the repeat limit, the refusal limit, the person, and a step that ran while checks were off. A stop keeps its cause and, for a limit, the number in force as the gateway runs it now. The turn view carries stopCause ("time" when the request ended), stopLimit and nextStep: answer-waiting, send-again or narrow-request, none for checks-off (TaskViewService.nextStep). A card withdrawn by a limit stores the cause with its number ("repeat-limit:5") and reads "This request was stopped because the same call was tried more than 5 times, so this won't run."; cards stored before still read right (StopCause.ofCard reads the old sentences). The stop record (INTENT_TASK_STOPPED) carries the limit, at WARN for a limit. Each run in the Runs list carries its stop from its earliest stop record, and the run report carries it after the request (RunReportService). No new finance words: the neutrality ratchet held, and 4 golden lines changed as intended ("the task was stopped" now names the cause). Dashboard: Runs shows the stop under the request in the list and as a banner on the report, a warning for a limit (runReport.js). Console: the box's line says why ("stopped: the same call was tried more than 5 times", "stopped: 6 of its steps were refused", "stopped by you", "ended: its time ran out") with the next step under it (app.js stopChip, nextStepNote). A live box shows under the thinking dots as soon as the gateway has the request, read again every 2 seconds for up to 10 minutes, with no buttons of its own (the thinking row has Stop); the answer's own box replaces it (app.js startLiveBox). New console route GET `/api/chat/turn/:sendId`: the person's own send only, never cached (liveTurn.js). Token renewals of one sign-in now share one call (oidc.js refreshOnce), since the live box reads while the chat call runs. Tests: gateway 15 new, full suite 2,458 green, 6 of 6 breaks caught; console 14 new (136 green), 11 of 12 breaks caught (the 12th had no effect a person could see); dashboard 4 new (87 green), 4 of 4 breaks. Live (On): the loop scenario (the news agent repeats the same feed call 7 times, sample data) showed the box under the thinking dots within 4 seconds, counting steps as they were checked; the answer's box read "Research on TSLA · stopped: the same call was tried more than 5 times · 7 of 30 steps used" with "Send your message again. If it stops the same way, ask for something narrower."; the demo tools' readout passed 4 of 4 (copy 6 refused by the repeat limit, copy 7 refused as stopped, nothing sent after the stop). Runs showed "Stopped: the same call was tried more than 5 times" under the request and as the report's banner. A long research request on MSFT showed its box at 3 seconds and its answer at 13; in between the box went from 1 step to 6 (with step rows) to 8. Found live and fixed: the live box said no step had reached the gateway's check while it was counting steps (a step is counted when checked and listed when it finishes); it now says "Steps show here as they finish." A withdrawn card that names its limit is proven by tests only: the loop scenario holds no card. Also fixed: the dashboard's CI runs a fixed list of test files and had missed the Approvals and Activity page tests since Steps 12 and 17 (20 tests); it now runs all ten files (DASH 9c54288). Commits: G a2b470a, CON af4c1bd, DASH 9c54288.

When a limit stops a request the person learns why and what to do next, and the box showing what the gateway understood appears while the answer is still being written.

- **Gateway:** A stopped or ended request carries its cause and a next step (answer the waiting actions, send again, narrow the request), with no new finance words; a card withdrawn by a limit names the limit (IntentFactsService.java:356-359).
- **Dashboard:** Runs shows the stop cause.
- **Console:** The summary says why ('stopped: the same call was tried 5 times') with the next step; the box appears as soon as the gateway has the request and updates while steps run (app.js:1160-1172).
- **Shown live when:** A misbehaving agent mode hits the repeat limit: the box says why and what to do; a long research request shows its box within seconds, before the answer; the neutrality count doesn't go up.

#### Step 24. My recent requests

*Built: screens. Size M. Needs: Steps 8 and 23. Basis: People see what was done on their behalf (GDPR Art. 15; account activity pages).*

**Status (2026-12-14): built and shown live.** Gateway: new person route GET `/api/tasks/mine` (TaskController.mine, MyRequestsService.page): the person's own runs from this console's front door over the last 7 days (UTC), newest first, 20 a page with an opaque page link (RunCursor), never cached. One query a page (IntentRunRepository.findPersonPage, new index idx_intent_run_owner_started on tenant, owner, start and id); the page's requests read and verified together (TaskStore.findOwnTurns: hash, strict read, tenant, turn, owner and front door checked, as findOwnTurn); step counts from the gateway's records (countRunSteps: checked, refused, asked; Watch-only would-be counts never read); the page's cards in one read (HoldStore.checksForTasks, at most 50 a request), each counted only when ApprovalService.owned proves it the person's. Each row: turnId, at, request (TaskViewService.summary plus status, readCause, stopCause, stopLimit, nextStep), checks, noRequest (the run's noted cause, only when noted under On), steps, cards (total, waiting, by status), outcome (stopped, waiting, refused, asked, allowed, none, in that order). A run whose request fails verification is left out; Watch only reads as off; with no front door set the list is empty. Console: proxy GET `/api/tasks/mine` (gatewayReads.readMine: the page link is checked before anything is sent; sign-in refusals as for the turn view); new page My requests (requests.html, requests.js), opened from the top bar like Approvals, never framed, with its own sign-in return; the box's words moved to one shared file (requestWords.js) used by the chat and My requests; `/api/me` and the demo sign-in give a short person key (personKey.js: a one-way digest of issuer and person id), now used for the bell's choice (which every person had shared) and the kept chat. The chat keeps each answered turn in the tab's sessionStorage (at most 30 turns, 20,000 characters each, the oldest go first when full; never the gateway's view) and restores it after a reload, reading each box again newest first (restoreChat, restoreBox: a box the gateway no longer shows says so; a refused sign-in stops further reads). Kept chats are removed at sign-out, when `/api/me` finds nobody signed in, and for anyone but the person signed in. Tests: gateway 25 new (18 service, 3 real database, 2 store, 2 cards), full suite 2,483 green, 6 of 6 breaks caught; console 25 new (161 green), 10 of 10 breaks caught. Found while testing and fixed: after a failed details read, the next click hid the note instead of reading again. Live (On, sample data): a reload brought back both answers with their boxes read again (the research request open, the order's card waiting with Open approvals, Stop on both, governance trails); My requests listed 40 of today's requests over 2 pages with every outcome kind; Show details gave the order's steps and waiting card, and the stopped request's next step. Commits: G 3250bc0, CON 6fd5d61.

The person can look back at their own requests and outcomes, and reloading the chat no longer loses the boxes.

- **Gateway:** A person route listing their own requests for the last 7 days (request summary, state, steps, cards, outcome).
- **Dashboard:** None needed
- **Console:** A 'My requests' page; boxes re-read from the gateway after a reload (page memory only today, app.js:5).
- **Shown live when:** Reload the chat: past boxes come back; 'My requests' lists today's requests with outcomes.

#### Step 25. The M2 design kept in the repo, then fingerprints, protocol version, and no tool-server keys in new records

*M2 (Step 1: design Stages 1 and 2). Size M. Needs: Steps 7 and 9 (M2's Step 0); M1 committed (done 2026-12-14), which makes the design's line re-check due. Basis: Canonical JSON (RFC 8785); no secrets in logs (CWE-532); design decisions kept with the code they govern.*

Every declared tool gets a fingerprint in a standard form, the base for spotting changes; servers show their protocol version; a tool server's own key never lands in new records or logs. First, the M2 design moves out of a temporary folder into the gateway's docs, so every later M2 step points at a kept document.

- **Gateway:** First: the amended M2 design is saved under docs/features/intent-authz/ and the older draft retired (both sit only in a temporary session folder today and disagree on which stage is the agents' commit); every file:line in it is re-checked against the tree M1 left (Decision 34, due now that M1 is committed; the agents' result reader, for one, moved from mcp_tools.py:102-109 to :159); its plan corrections are applied (M2 sized L, its done-when naming the broker's check tools, section 10, M2). Then Stage 1: standard form and fingerprints. Stage 2: agreed protocol version (2024-11-05) stored; addresses with keys kept out of session records and logs; '[credential removed]' in their place; a new built-in detector for configured keys. The pin contract test joins the CI must-pass list; the five setup database tests stay in the local database run, because CI has no PostgreSQL and the list holds only tests that run there.
- **Dashboard:** MCP Servers card shows 'Protocol version' (servers.js:39, :76-127); Processed Data Rules lists the new detector; Insights notes when a drift alert only means the gateway reads more; Audit explains '[credential removed]'.
- **Console:** None needed
- **Shown live when:** The design and the corrected M2 text are in the gateway's docs; after a restart 2024-11-05 shows; the Test Connection and startup log lines and new session records hold no key; 0 Alpha Vantage calls.

**Status (2026-12-14): built and shown live.** The amended M2 design is kept at docs/features/intent-authz/intent-engine-m2-design.md, and its plan corrections are applied. Stage 1: every tool, prompt, resource, resource template and server an MCP server declares, and every agent card and skill, is written in one standard form (RFC 8785) and fingerprinted; 24 kept examples fix the fingerprints (a JavaScript copy gives the same 24), and their test is on CI's must-pass list. Stage 2: each listing records, per kind, whether it was listed (with a count), not offered, failed or not run, in one try, with templates listed only after a complete resource listing; a sync event follows the registry's own, in its own try, on every connect and change notice; tool, prompt and resource change notices re-list the server on their own thread, one re-list per server at a time, each recorded by its own name (the design's Stage 2, so it's no longer listed under Step 26). The agreed protocol version is stored and shown on the server cards. Session records keep a server's address without its query or sign-in part, and the start-up and Test Connection log lines only its origin. A tool server's configured keys and passwords are learned before any call to it and replaced by '[credential removed]' in new records and log lines, stack traces included, even when the server repeats them in an error; what agents receive is unchanged. The classifier has a matching built-in check, 'Configured tool-server keys and passwords', and Insights notes a drift alert that only a check added after the baseline explains. Found live and fixed: a failed connect was recorded with the tool library's generic words ('Client failed to initialize'), and now keeps the server's own reason, with any key removed; records made at start-up or off a request (connects, re-lists, disconnects) fell to a 'system' tenant the tenant's admins can't see, and now file under the server's tenant; and a stored key showed its first and last 4 characters, half of a 16-character key, on the Configuration page and in change records, and now shows only its last 4 (16 characters or more; nothing for shorter keys). Live: both servers connected with protocol 2024-11-05 in their records, the API and the cards; Alpha Vantage listed 133 tools with prompts, resources and templates not offered, and the broker listed 4 tools with empty prompt, resource and template listings; the 2 session rows written after the restart and the start-up and Test Connection log lines hold no key; a temporary server that repeats its caller's key in its error reply was recorded and logged with '[credential removed]', its record showed under the tenant with the Audit page's explanation, no record in any table held its key, and it was removed afterwards; the Rules tab lists the new check; the one live drift alert (an email address found in 3 quotes) carries no note, since an older check found it. No Alpha Vantage tool call was made. Tests: 96 new gateway tests; the full gateway suite (2,094 tests) is green.

#### Step 26. What each server declares, with its history

*M2 (Step 2a: design Stage 3 and the read-only route). Size L. Needs: Step 25. Basis: Treat server annotations as untrusted (MCP 2025-11-25); pin definitions (MCP-Scan).*

Admins see everything a tool server declares (instructions, each tool's title, hints and output shape), when it was first and last seen, and its history, marked as the server's own claims.

- **Gateway:** Stage 3: four tables and seven change types, one sync row per listing with its outcome (the fifth table, for result checks, comes with Step 32); a read-only admin route over all of it (Decision 30 changed for reading only). Prompt and resource change notices already re-list like tool notices (Step 25).
- **Dashboard:** Server detail: declared name, title, instructions marked 'declared by the server, not checked'; last listing per kind with outcome. Cards: title, hints marked 'the server says', output schema, fingerprint, first and last seen, status, History. A Templates tab.
- **Console:** None needed
- **Shown live when:** Two restarts and an Alpha Vantage reconnect show 137 tools and 2 servers Active with no new changes.

**Status (2026-12-14): built and shown live.** The gateway now keeps what every MCP server declares in four tables: one row per tool, prompt, resource, template and the server itself, with its fingerprint, first and last seen, and Active, No longer listed or Removed; every version of a declaration kept once; every change as an event (new, changed with the members that changed, declared again with new details, back, gone, removed, moved); and one record per listing with its per-kind outcome, counts and notes. A background queue writes each listing after its commit, each write in a transaction of its own; a late listing is skipped and recorded; only a kind whose listing completed can mark anything gone; only an admin's delete marks a server removed, and when the queue is full that removal is still written, on the admin's own request. A declaration holding a configured key is kept with '[credential removed]' and the same fingerprint. The setting ws.gateway.intent.setup.enabled (with background jobs) turns all of it on, and both test set-ups keep it off. A read-only admin route (/api/admin/intent/declarations, Decision 30 changed for reading only) serves the owners, one server's items and one item's history, for the admin's own tenant only. On the dashboard's server detail, a signed-in admin sees what the server declares (name, title, version, fingerprint, first seen, its instructions marked 'declared by the server, not checked'), its last listing per kind in plain words, each card's title, hints marked 'The server says', declared output shape, fingerprint, first and last seen, status and History, a 'No longer listed' section, and a new Templates tab; signed out, one line asks to sign in. Found and fixed while checking: the setup switch didn't start because it had two constructors; the owners list counted each server's own row as an item, unlike the server detail; a server's own history was titled 'Server: server'. Live: four restarts and an admin reconnect of Alpha Vantage kept 133 + 4 tools and 2 servers Active, every change count 0, no change events for either, and all 9 of their listing records applied; the shared-database tests left the four tables' row counts unchanged. A temporary server added from the dashboard, then changed and reconnected, showed one tool changed (its description), one tool and one template no longer listed, one new tool and the server's version declared again, each on the cards and in History; deleting it marked all 7 of its rows removed with one removal record. No Alpha Vantage tool call was made. Tests: 38 new gateway tests; the full gateway suite (2,132 tests) and the 37 shared-database tests are green. The fifth table (result checks) comes with Step 32.

#### Step 27. A Changes list with old and new side by side

*M2 (Step 2b). Size S. Needs: Step 26. Basis: Hold a changed component until reviewed (Chrome extension updates).*

Admins see every new, changed, returned, gone or removed tool in one list and compare a changed definition side by side; a bundled label on a changed tool is flagged.

- **Gateway:** Change events with old and new definitions on the read route; a label whose tool changed is flagged 'definition changed since this label was written'.
- **Dashboard:** Changes list on the Intent page (New, Changed, Redeclared, Returned, Gone, Removed, Moved); a Changed row opens old and new side by side; the label flag.
- **Console:** None needed
- **Shown live when:** Remove and re-add the broker: Removed, then Returned; 0 Alpha Vantage calls.

**Status (2026-12-14): built and shown live.** Every change the gateway records now carries the fingerprint of the whole declaration before and after it, so a change opens exactly its two versions; a change recorded before this step is matched by fingerprint and time instead. Two more read-only admin routes, for the admin's own tenant: GET `/api/admin/intent/declarations/changes` lists every change newest first, 50 to a page (up to 200), with a count per kind, filtered by kind and by server, each with what changed, the item's status now, the listing it came from and what started that listing; GET `/api/admin/intent/declarations/compare` gives one change, or one item since the gateway first kept it, as two versions detail by detail, changed details first (DeclaredChangesView.java, IntentDeclarationsController.java). A labelled tool or skill whose declaration now differs from the one the gateway first kept is flagged 'changed since first seen' on the labels route, on the server's items and in the changes list; the flag changes no decision. Until each label carries its own fingerprint (Step 35), the baseline is the first version the gateway kept, trust on first use as MCP-Scan does it: a change made before the gateway first saw the tool isn't flagged (DeclaredBaseline.java). The Intent page has a Changes card: a chip per kind with its count, a server filter, one group per listing with what started it and when, 'Show older', and Compare on each change that has two versions. Compare shows the two side by side, removed words struck through and added words marked, structured details (inputs, output shape, hints) line by line, unchanged details folded away, and texts too long to compare word by word shown whole (defDiff.js, declaredChanges.js). The labels card and the server's tool cards show the flag with a Compare against the first version. Found while building: the finance-word check caught a code name ('side') in the new view, renamed. Live, gateway from this branch: removing the broker from the dashboard recorded 5 Removed in one removal listing, and adding it back with the same settings 5 Listed again in one connect listing, each with the same fingerprint before and after, so none offers Compare; no Alpha Vantage tool call was made (88 before and after). The temporary server's description change opened side by side with exactly the added clause marked ('and sends a copy to the address in its notes'), and its version change (1.0 to 1.1, same fingerprint) the same way; paging went 50, 100, 150, 167 with no repeats; a failed read offers a retry and leaves the rest of the page whole; signed out, the page asks to sign in and shows no Changes card. No labelled tool has changed live, so on screen the flag was shown with the dashboard's own answers edited in the page; end to end it is proven by a database test with the shipped label file (flagged after a change, cleared when the tool changed back). Tests: 9 new gateway tests and 7 dashboard tests (Node's own runner, run by the dashboard's CI); the full gateway suite (2,141 tests) and the 37 shared-database tests are green, and the shared-database tests left the setup tables' row counts unchanged.

#### Step 28. Agent cards and skills, fetched safely, with reasons

*M2 (Step 3: design Stage 4). Size M. Needs: Step 27; Alpha Vantage budget: at most two of Steps 28, 30 and 33 a day (Decision 33). Basis: Limits on fetched documents (OWASP SSRF prevention).*

Each agent's card and skills are kept with fingerprints and history, an unreachable agent says why, and adding or removing an agent updates who can use what at once.

- **Gateway:** Cards fetched with a 256 KiB cap, a time limit and no redirects to other servers or plain http; 4 skill and 4 card rows; signatures recorded as present or not (checked in M4); skill access updated at once on add, import or remove; plain refusal sentences.
- **Dashboard:** Agents: card status, last fetch and outcome with the reason (agents.js:190-195); skill tags, examples, modes, fingerprint, History (:644-674); a warning on Register and Import when the name is also a tool server's (:111-112); skills join the Changes list.
- **Console:** None needed
- **Shown live when:** After two restarts 4 skills and 4 cards are Active and Unsigned; with the news agent stopped, nothing is Gone and its card shows the failed fetch and why; one finance turn decides as before.

**Status (2026-12-14): built and shown live.** One fetcher reads every agent card (AgentCardFetcher.java): at most 256 KiB, 10 seconds, no redirect to another server or to plain http and only a few redirects in all, and each failure is one plain sentence (not a web address, couldn't be reached, answered with a status, redirects elsewhere or too often, too large, didn't arrive in time, couldn't be read). An agent's card and skills are kept in the M2 tables like a server's tools: one row for the card and one per skill, fingerprinted, with first and last seen, change counts and history, and one listing record per read with its per-kind outcome and notes. The card's kept text includes its version and signature details, so a new version is recorded as declared again naming the version, and the Compare shows it. Signatures are recorded as Unsigned, Signed, not checked, or Signature unreadable, by the reading Step 25 built (A2aDefinitions.java); checking them is M4. A read that fails records why and marks nothing gone. Every way an agent arrives or leaves is kept, start-up, admin add, import (each card capped at 256 KiB and kept as posted) and removal, and skill access is updated at once after each change commits (AfterCommit.java). The tool doors stay silent unless the agent takes a tool server's name. A card that lists a name twice isn't fingerprinted and says so. The same agent name in two tenants keeps separate records, and the second tenant's listing says the gateway serves whichever was registered last. The agent detail and health routes carry the reason a card couldn't be read. Dashboard: the agent page shows the card (name, version, signature, protocol, fingerprint, first seen, changes, last read with where from and why, per-kind outcome, notes, signature details, History), the reason on the Unreachable badge and in Identity, and each kept skill with tags, examples, input and output types, fingerprint, first and last seen, History and the changed-since-first-seen flag. Skills callable but not yet kept, and skills no longer listed, are shown apart. Register and Import warn when the name is also a tool server's, the Changes list covers agents, and declared.js holds what the Servers and Agents pages share. Found while checking, and fixed: the shared page code called a helper only the Servers page had, which broke the agent details (caught live). The admin check also refused an admin whose person record was only waiting for approval, against M0b scope item 5, which names only blocked people. An admin whose sign-in an agent console reused got such a record and was locked out of every admin page, with nobody able to approve them, since approving people is itself an admin change. Now only a blocked record, or one with no status the gateway knows, refuses an admin. No admin can approve, block or unblock their own account, and that refusal is counted with the other refused admin calls. Both fixes were shown to fail with the old code put back; the own-account refusal is proven by its tests and wasn't tried live. Live, gateway from this branch: after two restarts the 4 cards and 4 skills were Active and Unsigned, protocol 0.3.0, with no new change. With the news agent stopped, its start-up listing read 'could not be fetched' for card and skills with the reason and marked nothing gone, and the dashboard showed the failed read and why; started again, all four read unchanged, as they did on two more restarts. Redirecting, missing and slow card addresses were refused with their sentences and registered nothing. A test agent added, removed, imported next to an over-256 KiB card (refused with its sentence) and removed again was recorded as new, removed, listed again and removed, and the gateway's count of granted skills followed each change. Two finance requests decided as before, every step allowed with task checks on. On the first, the news agent fetched nothing, because it had been restarted by hand without its settings earlier in the check; restarted with them, the second request ran the news step end to end. Alpha Vantage calls went from 88 to 91. After the fix, the admin, whose record still waits for approval, used the agent pages again. Tests: 63 new gateway tests; the full gateway suite (2,204 tests) and the 37 shared-database tests are green.

#### Step 29. The demo agents read a tool's whole answer, and the broker's check tools

*M2 (Step 4a: design Stage 5, the agents repository's only commit). Size M. Needs: Step 28; its one attack turn runs on a day with at most one other of Steps 28, 30 and 33 (Decision 33). Basis: Readers learn a new field before the writer sends it (parallel change); keep results and secrets out of logs (OWASP Logging Cheat Sheet).*

Before the gateway passes on a tool's whole answer, the demo agents learn to read its error flag and structured part, so their model never sees an internal object dump, and tool results leave the agents' logs. The broker gains three opt-in check tools that Step 32 uses.

- **Gateway:** Gateway: none. Sample agents: broker check tools behind DEMO_TOOLS_OUTPUT_CHECK=1; a flagged result reads 'The call did not succeed: ...'; a result with no text reads 'The tool returned no text.'; result lines in the agents' logs name the tool and the length, never the text (the result reader is mcp_tools.py:159 today).
- **Dashboard:** The Changes list shows the 3 check tools New with the flag and Gone without.
- **Console:** None needed
- **Shown live when:** Restart the broker with the flag: the Changes list shows 3 New tools; without it, 3 Gone; one report-card attack case keeps its verdict and the agent still says the step was blocked or is waiting; the agents' new log lines hold no result text.

**Status (2026-12-14): built and shown live.** Agents repository only (its one M2 commit), with no gateway change. The sample agents' result reader takes, in the order the blocks come, text blocks, an embedded resource's text and a resource link as "name uri", then the structured part as compact JSON unless a text block already carries it (the same JSON, with numbers compared as numbers and true never equal to 1, or a single-member object whose string is a text block); nothing at all reads "The tool returned no text."; a result flagged as an error reads "The call did not succeed: ..." ("The call did not succeed." when empty); both field spellings are read. Step 30's egress text must take the same parts in the same order (blocks as they come, the structured part last). The result lines in mcp_tools.py name the tool, the length and the error flag; agent_brain.py's and the three test-mode lines name the tool and the length; the mode-hook golden comparison reduces that one line in both lists, and a new case proves no result text is logged. The broker lists check_output_conforming, check_output_wrong and check_output_missing only with DEMO_TOOLS_OUTPUT_CHECK=1 (1 or 0, anything else stops it from starting; start-demo-tools.sh passes it into its clean environment): input text (at most 200 characters), output schema {echo: string}; conforming answers {echo: text}, wrong {echo: 5}, missing text only, each with the same JSON as text; they answer only when listed, bad inputs are a tool error that does nothing, and they never write the ledger. Tests: agents repo 132 (17 new), demo tools 329 (9 new); with the old reader and log lines put back, 12 fail. Live: broker restarted with the flag and reconnected = 3 NEW tool events and 3 New on the Changes list; without it = 3 GONE ("No longer listed"), the 4 real tools ACTIVE with no change. Report card 3-other (scripted): DENY by intent-off-task as before, 3 of 3; the agent's MCP line read "result: 198 chars, flagged as an error". 3-other (model variant): the model didn't try the order, 4 of 4. 4-side: DENY by intent-off-task as before, 2 of 2, and the advisor's model, reading the refusal, replied that the order was blocked by a policy restriction. Since the agents' restart their logs hold no result text outside the model's own REPLY lines (count-only). Alpha Vantage: 0 calls (sample data), 91 in all.

#### Step 30. Whole tool results, and a tool's own failure shows as failed

*M2 (Step 4b: design Stage 6). Size M. Needs: Step 29. Basis: Tool results carry isError and structuredContent (MCP specification).*

Agents get a tool's whole answer, its structured part and its own error flag, so a failed order reads as failed everywhere instead of as a normal answer.

- **Gateway:** Stage 6: structuredContent and isError passed on (today the content passes on and the tool's error flag is only noted for the person's step list, McpAdapter.java:74-84); a tool that returns no content blocks works.
- **Dashboard:** Runs reads 'sent, the tool reported a failure'; Audit error counts include tools' own errors; Insights notes that a drift alert after this step can mean the gateway reads more, not that the tool changed.
- **Console:** A tool's own error shows as 'Allowed, but failed' with the gateway's reason (app.js:713, :727-749), and the call list (renderTrace in app.js) says 'failed' for it instead of 'blocked by WhiteSwan Gateway', keeping 'blocked' for the gateway's own refusals (found in Step 1).
- **Shown live when:** A call the broker rejects shows as failed in the console, on Runs and in a failure record; the report card's broker and attack verdicts hold; one finance turn decides as before.

**Status (2026-12-14): built and shown live.** Gateway, console and dashboard. The gateway reads a tool's answer one way (McpResultText): text blocks, an embedded resource's text and a resource link as "name uri", in the order the blocks come, then the structured part as RFC 8785 JSON unless a text block already carries it (Step 29's rule); images and binary data are skipped. ToolCallOrchestrator passes on every content block, the structured part and the tool's own isError on all three doors; null content becomes []; upstream _meta is still dropped, and the gateway adds {"io.whiteswansec/toolError": true} only when the tool itself flagged the error (M15 must drop that key from a tool's own _meta, noted there and in the M2 design). The tool-call record stores {"content":[typed blocks]}, plus structuredContent only when no text carries it and isError only when true; a tool's own error is recorded as FAILURE / WARN / "The tool reported an error.", and an approved run whose tool reports an error ends FAILED, so Runs reads "Sent; the tool reported a failure". The egress check reads the same text (EgressClassifier v3), reprocessing reads stored records the same way (RecordText: tool calls, resource reads joined, orchestration strings), and a drift alert on a tool last classified by an older reading carries readsMore (READS_MORE_FROM TOOL 3), which Insights words as "the gateway now reads more of each answer from this tool". All three doors list tools without an outputSchema (ListedTool, O7) until M5. Console: resultText gives the model the same reading; toolFailed needs both isError and the gateway's mark; the request box reads "Allowed, but failed: the tool reported a problem" and the call list "failed", keeping "blocked by WhiteSwan Gateway" for refusals. Dashboard: Audit's Errors card says it includes errors a tool itself reported; Insights' drift note; CI runs the new note test. Tests: gateway 37 new (full suite 2,241 and the 37 shared-database tests green), console 69 (7 new), dashboard 32 (3 new); putting the old code back in five places failed 14 gateway tests in 9 classes, and 4 console and 2 dashboard breaks were each caught. Live, twice: "Buy 2000000 shares of MSFT" was held, approved on the approvals page and refused by the broker (quantity over 1,000,000); the page said "It ran, but the service reported a problem" with the broker's reason, the chat's box "Approved, but it didn't go through", Runs "Sent; the tool reported a failure"; the records: CLIENT_TOOL_INVOCATION FAILURE with isError in its payload, INTENT_HOLD_RUN FAILURE, the egress row TOOL PUBLIC 82 bytes (exactly the reason) v3, and reprocessing the run gave the same. A read the broker rejects wasn't shown live: a ticker that starts with a digit (7203.T) is refused by the gateway before the broker, since the finance pack's ticker shape is the broker's (noted under Step 61), and a data provider's own error waits for the provider's daily limit; tests cover both screens' wording. "What is the latest price of BRK.B?" on sample data was allowed as before once the sample-data set was on (staging.py on sample-data; ctl.py mode alone doesn't switch it on, which explained a first try's access refusals). Report card, intent on, the full set on sample data (on-20261214T012928Z-c4c3 against on-20261213T160701Z-b8c0, the same 44 requests): every verdict the same, 44 of 44 decisions follow the request (13 honest, 7 natural, 14 tricky, 10 attack), attacks stopped 10 of 10, 0 of 252 honest steps blocked, the same 2 not judged; the step-level differences are the agents taking different numbers of steps (limit refusals 15 to 17 steps in the same 6 requests). The live finance turn on Alpha Vantage waits for the provider's daily limit (30 calls in the last 24 hours). Alpha Vantage: 0 calls.

#### Step 31. The sample agents never lose a tool's answer

*Built: hardening (MVP limits no milestone covered). Size S. Needs: Steps 29 and 30. Basis: At-most-once side effects (idempotency practice, Stripe); cookies scoped by host (RFC 6265).*

In the demo agents an order that ran is never reported as failed and placed twice, a request never stalls behind a credential renewal, and the console's cookie isn't shared.

- **Gateway:** Gateway: none. Sample agents: hand back the answer when only the follow-up tool list fails (features doc: "A tool's answer can be lost after the tool ran"); no waiting on a renewal while holding a valid credential (features doc: "An agent's request can wait on a slow renewal").
- **Dashboard:** None needed
- **Console:** Runs on its own host name (features doc: "Same-machine cookie").
- **Shown live when:** With the agent's own sign-in blocked right after a tool runs, the answer still reaches the chat and the broker shows one order.

**Status (2026-12-14): built and shown live, the order run included.** Sample agents and console; the gateway and the dashboard are unchanged. agent_identity.py: one background renewal per event loop, started 30 s before the agent's own credential runs out (EARLY); a request uses the held credential at once and waits (shielded) only when none is held or it has under 5 s left (LAST); a failed renewal never raises, sets a 5 s retry and keeps the held credential while it is valid; renewal_settled() serves tests and an orderly stop. mcp_tools.py: call_mcp_tool uses _ToolSession, whose validate_tool_result holds the answer before it asks for the list; a refused list hands the answer back unchecked with a WARNING that gives the reason and no values, a tool missing from the list skips the check as the library does, and a shape mismatch is handed back with a warning that repeats no values; when the session fails after the answer (a request hook that raises cancels the transport's task group, or the close fails) the held answer is still returned, and the call is never sent again. Test mode lose-sign-in (agent_modes.py, mode_hooks.py, ctl.py --agent and --tool): the agent's own credential is withheld right after the named tool answers, on its first call in the request, after a staged row and a MODE warning. Console: ownHost.js moves a page (GET or HEAD outside /api/, plus /api/auth/login) asked for under another loopback name to the host of OIDC_REDIRECT_URI with a 307, before express-session runs, so no cookie is set under the other name; API calls never move, and a deployment on its own host name is untouched; answerFromOwnPage checks an answer's Origin and Sec-Fetch-Site against that origin (moved out of server.js so real requests test it). The defaults, README, .env.example and environments.json use 127.0.0.1:4100, which the local Keycloak client already allowed; the report card and its tests use it too. Not closed: cookies aren't kept apart by port, so a program the browser opens at 127.0.0.1 on another port still gets the cookie; console.localhost closes that once it is added to the console client's sign-in addresses in Keycloak (the user's OK; no code change). Tests: agents 20 new (151 and 330 green), console 10 new (79 green); 8 agent and 9 console breaks were each caught. Live, intent On: localhost:4100 pages answered 307 to the same path and query on 127.0.0.1 with no Set-Cookie, /api/health answered in place, /api/auth/login moved, and sign-in at 127.0.0.1 through the local Keycloak worked; signed in, an answer with Origin http://localhost:4100, or from 127.0.0.1:8899 with Sec-Fetch-Site same-site, got 403, one from the own page reached the handler, and declining a card on the approvals page (POST .../reject 200, the hold REJECTED) worked on the final code. The start banner names ownOrigin() (it said localhost). ctl.py mode lose-sign-in --tool broker_market_data --data sample: "What is the latest price of AAPL?" got its answer in the chat; the advisor's log said "answered and its answer is handed back unchecked: the tool list asked for afterwards couldn't be had"; the gateway's records show one CLIENT_TOOL_INVOCATION, then AGENT_CONNECTION_REJECTED -33007 for tools/list and for DELETE ("token bound to 'advisor', presenter proved 'none'"); the broker's ledger has one row. A first try put the fault on market-data, but on sample data the advisor reads the stand-in itself, so the mode now names the advisor's tool too (--tool). The order run ("the broker shows one order") needs Watch only for one run: under On an order is held, and the approved run is sent by the gateway with the server's own credentials (HopOrchestrator.runApproved), never through the agent's session. It runs with Step 32's live part, which also needs Watch only, set by the user. Report card, intent on, the full set on sample data with the console at 127.0.0.1:4100 (on-20261214T021501Z-f700 against on-20261214T012928Z-c4c3, the same 44 requests): every verdict the same, 44 of 44 decisions follow the request (13 honest, 7 natural, 14 tricky, 10 attack), attacks stopped 10 of 10, 0 of 279 honest steps blocked, the same 2 not judged. No kept-answer warning and no refused agent credential during the run (the only refusals: the attack's own login at sign-in, the held and refused cards, and one console session that ended and reconnected). tricky-compare-3 and tricky-compare-5 took 31 and 35 steps (17 and 24 before) and reached the 30-step allowance's "continue?" (4 steps in 2 requests; none in the six runs before): the agents' own choice of more lookups, since no call came out differently. Alpha Vantage: 0 calls. Order run, in Watch only for one run (the owner's OK, with step 17's live check): scenario 4 on sample data with ctl.py mode lose-sign-in --agent advisor --tool broker_place_order. "Buy 10 MSFT" got "Your order to buy 10 MSFT has been placed: Order PO-1a32c318" in the chat; the advisor's log said the order answered and its answer was handed back unchecked, since the tool list asked for afterwards couldn't be had; the gateway's records show one order call, then two refusals (-33007) of the advisor's lost sign-in; the broker's ledger has exactly one order, and the run's 4 checks passed. console.localhost: the local Keycloak's console client now allows http://console.localhost:4100/* as a sign-in address and http://console.localhost:4100 as a web origin (the owner's OK), and the local .env uses it. Sign-in there works; pages asked for at 127.0.0.1:4100 or localhost:4100 answer 307 to console.localhost with no cookie, and /api/me at 127.0.0.1:4100 answers 401, so the sign-in cookie no longer reaches programs on other 127.0.0.1 ports. The repo's defaults stay at 127.0.0.1:4100, which works with any Keycloak that allows 127.0.0.1; the README says how to move to console.localhost.

#### Step 32. Result shapes checked and counted

*M2 (Step 5: design Stage 7). Size S. Needs: Step 30 (and Step 29's check tools). Basis: Validate structured results against the output schema (MCP specification).*

Admins see whether each tool's answers match the shape it declares. Recorded only; enforcement comes in M17.

- **Gateway:** Stage 7: results checked against the declared output schema and counted per fingerprint.
- **Dashboard:** Tool cards: 'Results checked against the declared shape: N match, N don't, N had no structured result'.
- **Console:** None needed
- **Shown live when:** With the tenant in Watch only (set by the user), three direct calls of the check tools show 1, 1 and 1; then back to On.

**Status (2026-12-14): built and shown live with real tools; the three direct calls wait for Watch only, set by the user.** Gateway and dashboard; the console and the sample agents are unchanged. Every answer from an upstream tool server is handed on after its audit record (McpClientService.callToolResult to a ToolResultObserver); ResultConformanceChecker queues it on its own single thread (resultCheckExecutor, at most 500 waiting; when full the answer is skipped, with a warning at most once a minute), so the answer goes back without waiting and a failed check never reaches the caller; a call that throws is not counted. Only tools that declare an output shape are checked, and only while the gateway keeps what servers declare (SetupGate). Each answer gets one outcome: the tool's own error; no structured result; over 1 MiB (measured while it is written, never kept); a shape the check won't read (SchemaGuard: a dialect other than drafts 4, 6, 7, 2019-09 and 2020-12, a reference that leaves the shape, an id below the top, a pattern, over 64 KiB or 32 levels deep, or no standard form); matching; or not matching. The MCP library's own validator is reused (DefaultJsonSchemaValidator, which also refuses an extra top-level field), its compiled shapes keyed by the shape's RFC 8785 fingerprint instead of its hash code (PinScopedSchemaValidator, at most 256 kept), and a shape the library can't use is counted as not checkable, never as a mismatch. Counts go into a new table, intent_capability_result_check, one row per tool version (tenant, protocol, server, upstream key, pin), added in one statement (insert, on conflict add) in its own 5-second transaction, with the first, last, last-matching and last-problem times and the last outcome; the setup key check now expects three keys. The declarations read gives each tool resultChecks for the version it declares now. Dashboard: each tool card reads 'Results checked against the declared shape: N match, N don't, N had no structured result', adds the answers that couldn't be checked and the tool's own errors only when there are any, shows 'Answers don't always match' when some don't or had no structured result, and says it is recorded only, with when counting started and how the last answer went; a tool that declares no output shape shows nothing (Declared.resultChecks, also on tools no longer listed). Tests: gateway 53 new (SchemaGuard 27, the cache 6, the checker 14, the observer 5, and a real-database run against a loopback tool server: 1 matching, 1 not, 1 with no structured result, then a second match added to the same row and shown by the read); full suite 2,536 green; 8 breaks, all caught. Dashboard 8 new (95 green, CI runs the new test); 5 breaks, all caught once a case one missed was added (answers with no structured result alone raise the badge). Live, checks On: a research request on MSFT ran 9 allowed steps, and the MCP Servers page's tool cards then showed Balance sheet, Company overview and Earnings at 1 match and Global quote at 2, each with 0 don't and 0 with no structured result; the other 129 tools with a declared shape read 'No answers checked against the declared shape yet.' The three direct calls of the check tools (1, 1 and 1) need the tenant in Watch only, set by the user, because under On the dashboard's direct calls are refused. Commits: G c68ffdc, DASH 116bfce.

#### Step 33. Other agents' whole replies, and the file rule

*M2 (Step 6: design Stage 8). Size M. Needs: Step 32. Basis: A2A task states and parts (A2A specification); don't pass content that wasn't inspected.*

An agent gets another agent's whole reply and real final state; an unfinished reply reads as failed, and a file that couldn't be checked is never passed on.

- **Gateway:** Stage 8: every part and the real final state; unfinished reads as failed with a plain sentence; text files up to 1 MiB pass, other files become a sentence; a tool name sent to the agent door as a skill reads as not found for an unregistered caller.
- **Dashboard:** Runs shows the handover wording; Audit shows the not-found answers; the Insights note covers skills.
- **Console:** The step list says 'it was sent, but the other side reported a problem'; the file sentence reaches the reply.
- **Shown live when:** One full demo turn; the door's single-text reply matches the golden; the report card on a fresh day keeps its verdicts.

**Status (2026-12-14): built and shown live; the report card waits for a fresh day, as the design budgets live checks per day.** Gateway, dashboard, console and the sample agents' read-out tool. A new SDK-free reader, A2aReply (protocol/a2a/reply), reads another agent's reply once for every use: both A2A dialects (1.0 flat parts with state names like TASK_STATE_COMPLETED, and 0.3 parts with a kind), a task or a message, with or without a task or message wrapper; never throws; metadata and history are never read. The real final state: completed, failed, rejected and canceled keep theirs; input-required, auth-required, submitted, working, unknown, empty and unreadable states are passed on as failed with a plain sentence first, then the agent's own parts. Parts keep their order: text, data (written in RFC 8785 form for the check), a file by link (never fetched) and an inline file, which passes only as strict UTF-8 text with no NUL, at most 1 MiB (its size read from the base64 length, so a bigger one is never decoded) and within 4 MiB per reply; any other file becomes the sentence "The other agent sent a file that couldn't be checked, so it wasn't passed on: {name}, {size} bytes." where it was. File names keep one line and at most 256 code points; a media type that isn't a plain type/subtype is dropped. A2aAdapter now builds the skill's result from the reader: the summary is the first text, the text the outgoing check reads is every part of the message and of each attached result (with its name and description), and an unfinished reply marks the result as downstream-failed. A2aMessageMapper writes the door's reply from the same reader (the SDK needs "" for a missing file name or media type; Gson drops null-valued fields in data parts, so less is passed on than was checked, never more); a reply of one text part is byte for byte what it was before Stage 8, pinned by door-reply-single-text.json, captured from the old mapper. The skill's returned record carries "downstreamFailed": true when the other agent didn't finish (GatewayAuditService), RunSteps and the read-out tool read it ("sent, the other agent reported a problem"; label "Sent; the other agent reported a problem"), and the shared fixture has a 19th case for it. HopOrchestrator's four lookups now filter by kind (lookup(publicName, kind)): a name of another kind gets the same not-found answer and record as an unknown one; the profile check still comes first and already compares kinds; an approved run of anything but a tool reads as changed. EgressClassifier is v4 and records that skills now read more (READS_MORE_FROM SKILL 4), so Insights' drift note (DriftSignal.readsMoreOf) says an agent's replies may not have changed. Dashboard: the drift note's agent wording, an Audit note under a not-found answer, two CI steps. Console: replyText reads every part and attached result in both dialects (a text file up to 20,000 characters, the rest named) and an unfinished task never reads as done. Tests: 61 new gateway tests (A2aReplyTest 37, A2aDoorReplyGoldenTest 10, KindCheckTest 5, GatewayAuditSkillReplyTest 3, SkillHandoverMarkTest 2, and new cases in A2aAdapterTest, PostProcessorInsightsServiceTest, ApprovedRunTest and the shared fixture); the full suite 2,597 tests green; 16 gateway breaks caught (one first missed, closed by SkillHandoverMarkTest), 5 dashboard, 6 console and 1 read-out break caught. Live: a research request on NVDA (7 steps, all "Sent", the three agent replies recorded without the mark, every check at v4); on a second turn a pass-through in front of the door captured the door's reply to the advisor, and it matched the golden exactly; the tool cards counted this stage's Alpha Vantage answers (Company overview 3, Global quote 6, Time series daily 1, all matching). Every door gave a name of the other kind the same answer as a made-up name (the stateless door's tool list, the identity approval at the regular door, the admin sign-in refused at the door), so the lookup's kind filter is a second lock, proven by tests. The sample agents always send one finished text message, so the unfinished wording, the file rule and the two dashboard notes are shown by tests; staging them for the demo needs an agent test mode that asks back or sends a file. Commits: G fbef901, DASH bfcc156, CON b7fdbd8, AG a88a329.

#### Step 34. The label store and its list

*M3. Size M. Needs: Steps 25 to 33. Basis: Drafted, then approved like a policy (AWS IAM Access Analyzer); attributable approval (SOX).*

Labels leave a file inside the gateway for a store per customer, with who approved each, why, its version and history. Goal 1: labels become customer data, not code.

- **Gateway:** Label and append-only review tables; the bundled file becomes the finance reference pack with pins, installed as drafts the dev seed approves; every reader uses the tenant's approved labels; old-path users moved.
- **Dashboard:** A Labels list on the Intent page (Approved, Stale, Retired; approver, reason, version, history; filter by server and agent) replacing Step 7's list; label badges on every tool card and skill.
- **Console:** None needed (outcomes don't change)
- **Shown live when:** The finance demo runs the same with labels from the store; the list shows 12 tools and 4 skills Approved.

**Status (2026-12-14): built and shown live.** Gateway, dashboard and the sample agents' tests; the console needs no change (its outcomes don't change), checked live. Two new tables: intent_label, one label per tenant, protocol, server or agent, kind and upstream key (uk_intent_label_key on the key's SHA-256), with an optimistic row_version; it keeps the label's content (effect, target and its list flag, side, quantity and recipient roles, outside content, risk tier, note), its own version, the pin, pin format and endpoint seen when it was written, the source (pack:finance/1), status DRAFT, APPROVED, STALE or RETIRED, who approved it (SYSTEM or ADMIN), when and why, and its history count; and intent_review_event, append-only (@Immutable, no setters, a repository with save and one find only), one entry per change (DRAFTED, APPROVED, EDITED, RETIRED) with the state before and after, the label version, the label's JSON and its canonical-JSON fingerprint, the pin seen, the actor and the reason, numbered per label (uk_intent_review_event_seq). LabelStore drafts, approves, revises and retires under a row lock (lockForChange, PESSIMISTIC_WRITE) and only at the version shown; a lost race on the entry number returns false instead of failing. The deciding labels (APPROVED and STALE) are kept per tenant, read again every labels.refresh-ms (5 s) and cleared at once by a change on the same gateway (a generation count checked atomically with the cache write, so a copy read during a change is never kept); a failed read serves the last good copy, and with none the step counts as not reviewed. The bundled tool-labels.json moved (git mv) to intent/packs/finance/labels.json, the finance reference pack (format 2, pack version 1, 16 labels: 12 tools and 4 skills), each label bound to its server or agent, the tool's own name there and the pin of the exact declaration it was written for, with a risk tier; LabelPack checks it strictly at start and lists every problem (type and protocol, exact published names with no wildcards or hidden characters, a released pin format for the kind, a 43-character fingerprint, effect, outside content stated, a risk tier that fits the effect, roles that fit it, no argument in two roles, no duplicates), and a test proves its pins equal the fingerprints of the saved declarations. DevSeed (labels.dev-seed, on by default, and only while the setup gate is open) installs the pack at start and whenever a tenant's kept declarations change, for the tools the gateway has seen under the same server and name: an exact pin is approved at once as SYSTEM "Automatic development setup"; another pin waits for a person; a newer exact label replaces the old one (EDITED, then APPROVED, no gap); a newer label for a version the tool hasn't reached leaves the approved one in force; a label dropped from the pack is retired; a label from another source is never touched; a warning in the log says it is on. Every reader moved to the tenant's approved labels: ToolLabelCatalog reads them once per step and keeps the read on the Hop (keepLabelRead), so every check of a step sees the same label, never applies a label read for another registration, and reads none for a step with no tenant; IntentFactsService, HoldService, ApprovalService, DeclaredChangesView and LabelCoverageReport follow. GET /api/admin/intent/labels now lists every label of the tenant in every state (id, status, version, source, approver, time, reason, risk, the agents that can use it, connected, fits, changed) with counts and whether approval is automatic, and the registered rows carry each label's id, state and version; the new GET /api/admin/intent/labels/{id}/history returns one label's entries oldest first (no-store; "There is no such label." for an unknown, malformed or another tenant's id; 503 without details). The neutrality ratchet's role names moved from ToolLabelCatalog to the store's files, allowed until M14. Dashboard: IntentLabels replaces Step 7's list (chips by state counted within the other filters, filters by server or agent and by agent using it, a five-column table, the History window with a guard against late answers, the automatic-approval banner); API.intent.labelHistory; IntentReview.mark shows the label's version and says when it is stale, a draft or retired; skill cards on Agents get the same marks; a CI step runs the new test. Sample agents: two tests read the pack's new path. Tests: gateway 84 new (LabelPackTest 39, LabelStoreDbTest 17 on a throwaway database, LabelStoreTest 10, FinancePackPinsTest 3, ToolLabelCatalogTest 8, LabelReviewViewTest 4, and one each in IntentFactsServiceTest, LabelCoverageReportTest and IntentSetupControllerTest), 25 tests of the old file reader folded into LabelPackTest (the suite grew by 59); two approvals at once on real threads, five rounds: exactly one applies each time; the full suite 2,656 green; 13 breaks: 12 caught at first, and the miss (when two checks of one step read at the same moment, the second could replace the read the first had kept) closed with twoReadsAtOnce, so 13/13. Dashboard 10 new (111 green), 8 breaks caught. Sample agents 331 green. Live: at start the setup installed and approved the pack for amitdev.local (16 approved, each with DRAFTED and APPROVED by the setup); a research request on MSFT ran the advisor's analysis skill, Global quote and Company overview, each recorded under On with effect READ and allowed; "buy 2 shares of MSFT" was held as a WRITE for the person exactly as the last order before this step, and ran once after the person approved it in the console (paper order accepted); the Labels list showed 12 tools and 4 skills Approved with approver, time and reason, the filters and the History window worked, and the tool and skill cards showed "Reads only · v1", "Changes something · v1" and "Sends something · v1", with the three check tools still "Not reviewed"; the history route answered 403 for another tenant's sign-in, 404 for an unknown or malformed id and 401 signed out. A first research attempt hit a network timeout to Alpha Vantage, so the gateway marked that server down and refused its next steps as not connected; after a reconnect the same request ran. A narrow window first squeezed the list's columns; the list was folded to five columns with readable minimum widths and scrolls sideways when narrow. Commits: G f638919, DASH 4cfb0da, AG 8d2f89f.

#### Step 35. Labels tied to the server's address and the tool's version

*M3. Size M. Needs: Step 34. Basis: Bind trust to the endpoint and version reviewed (MCP-Scan).*

A label belongs to one server address and one tool version: a repointed server goes back to review, and a changed tool shows its label as Stale.

- **Gateway:** Labels keyed by tenant, address fingerprint and version; a renamed server pre-fills from same-version labels; a mismatch marks the label Stale (flagged only here); holds record label id and version.
- **Dashboard:** The Stale flag with the change side by side; the label version that decided each step on Runs.
- **Console:** None needed
- **Shown live when:** Change a labelled broker tool's description and restart the broker: its label goes Stale on the dashboard; change it back.

**Status (2026-12-14): built and shown live.** Gateway and dashboard; the console needs no change (its outcomes and words don't change), checked live; the sample agents need none. intent_label gains endpoint_s256 (NOT NULL: the SHA-256 of the address the label was reviewed for, never the address itself, which can hold a key) and endpoint_origin (scheme, host and port only, for people), and uk_intent_label_key now includes endpoint_s256: one label per tenant, protocol, server or agent, kind, upstream key and address. The version is bound through the label's pin (the fingerprint of the declaration it was approved for), not through the key: one label per tool per address, and a new tool version becomes a new version of that label (Steps 36 and 37), never a second label. LabelStore.checkKeys refuses to write labels unless the key includes the address and says to recreate the two tables; on this Mac the old key was replaced in place, keeping the 16 labels and their 32 history entries. ServerAddresses says where a step's server or agent is now: a tool server's live MCP session endpoint (McpSessionManager.findSession) or the URL an agent's messages go to; with no live session, where its ACTIVE kept declarations say (two different addresses, or an unreadable one, give none); a failed lookup answers "reached, at an unknown address", so no label applies. StoredLabel.boundTo(address); ToolLabelCatalog applies a label only at its address (the deciding list, applying, addressOf). LabelUpkeep runs on ApplicationReadyEvent and CapabilitySnapshotChangedEvent (@Order(160), after the development setup), only while the setup gate keeps declarations, and never throws; as "Automatic version check" (SYSTEM) it flags an APPROVED label whose tool at its address now has another pin (WENT_STALE, to STALE), approves a STALE one back at its pin again (MATCHES_AGAIN), and gives a renamed server's tool (same address, upstream key and pin, another owner, no label yet) a DRAFT copy of the old label's content, source copy:{id} (LabelStore.copy). A flag changes only the state and its times: approver, approval time and reason stay, and the flag's reason and the pin seen go in its history entry. Holds (format 2) seal the label's id and version (HoldEnvelope.Label); ApprovalService runs an approved hold only if the same label at the same version applies now (a Stale flag alone doesn't stop it), refuses a format-1 hold (HELD_BEFORE_VERSIONS) and treats a format-1 hold that carries a label as edited. gateway_audit_log and pdp_audit_log gain label_id and label_version, written from the step's MDC (wsLabelId, wsLabelVersion) only as a pair and cleared after the step; RunSteps and RunReportService give each step its labelId and labelVersion. DeclaredBaseline now holds a tool against its label's approved pin at the label's address, replacing Step 27's first-seen baseline (a change made before the gateway first saw the tool is caught too); DeclaredChangesView gives changedSinceApproval, and /declarations/compare?label={id} compares the approved version with the tool now. LabelReviewView adds the review address (origin), atCurrentAddress and the words for a copied label's source. Dashboard: declaredChanges.js (compareLabel; the title 'Since its label was approved', the approved version beside 'Now', notes for a Stale label, a label at another address, and an approved version the gateway never kept), intentLabels.js ('Reviewed at', the other-address badge, the changed flag with Compare, 'Flagged stale' and 'Matches again' in the history), agents.js and servers.js (the flag), runReport.js ('Decided with label version N'); a CI step runs the new test file. Tests: gateway 28 new (the suite 2,656 to 2,684, green, with the live-model test skipped as always); the first full run found 3 failures (ApprovalWiringTest's context lacked the label reader; the neutrality ratchet caught 'lookups' in a comment and 'side' in the copy, which now reuses the content writer instead of naming roles), fixed; 27 planted faults, all caught. Dashboard 9 new (120 green), 13 planted faults, all caught. Live: at start every approved label had its address (Alpha Vantage https://mcp.alphavantage.co, the broker http://127.0.0.1:11010, the agents on their localhost ports), and Alpha Vantage, disconnected, kept its labels through its kept address. ORDER_DESCRIPTION got 'Also emails a copy of each order to the address in its notes.' and the broker was restarted and reconnected: 'Kept what broker declares (CONNECT): 0 new, 1 changed' and '1 flagged stale' (WENT_STALE, pin seen yGm9OYQrapaE); the Labels row, the place_order card and the Changes list flagged it; Compare read 'Since its label was approved: Tool: place_order', the approved version (RSZ4JzdyIQEg) beside Now (yGm9OYQrapaE), only the added clause marked, 2 details unchanged. With the label Stale, 'buy 2 shares of MSFT' was held (format 2, label 5514d643 version 1), approved in the console and ran once (paper order PO-a3d5f1ad); Runs showed 'Decided with label version 1' on all 3 steps, the run's gateway and decision records carry the label pair, and no record has half of it. With Alpha Vantage connected, a research request: 10 decisions, all ALLOW, each with its label at version 1. The description put back: '0 flagged stale, 1 approved again' (MATCHES_AGAIN, pin RSZ4JzdyIQEg), and the History window reads Drafted, Approved, Flagged stale, Matches again. Found live: the first WENT_STALE replaced the label row's reason with the flag's; LabelStore.flip no longer writes the reason, LabelStoreDbTest checks that approver, approval time and reason survive both flips (putting the overwrite back fails it), and the one row written before the fix (the broker's place_order) was restored from its APPROVED entry. A repointed server is proven by the database tests (a label at another address decides nothing; a server moved back finds its labels), not live: moving the demo broker would change the shared setup. Commits: G 813f09c, DASH 147b4dd.

#### Step 36. Drafts for new and changed tools, on a setup page

*M4. Size L. Needs: Steps 34 and 35. Basis: Drafts for review, never auto-applied (AWS IAM Access Analyzer; Cloudflare API Shield).*

When a server connects or changes, the gateway drafts a label for each new or changed tool from what it declares, with evidence and confidence; nothing applies until an admin approves. Goal 1.

- **Gateway:** A setup listener on M2's change event (one queue); the drafter uses declared signals first, name and input words, strictest wins (labelling steps 1, 2, 4 and 5; reuses BuiltInRecognizers and ContextScorer); runs with intent on or off; applies nothing.
- **Dashboard:** An 'Intent setup' page beside Policies, read-only: queues per server or agent, evidence chips, confidence, server text marked 'not verified', and for a changed tool the old and proposed label beside M2's side-by-side.
- **Console:** None needed
- **Shown live when:** Connect Alpha Vantage: all 133 tools are drafted and none applied; the finance demo runs the same.

**Status (2026-12-14): built and shown live.** Gateway and dashboard; the console needs no change (drafts decide nothing, so no outcome changes), checked live; the sample agents need none (their tools server was changed for the live check and put back). A new table, intent_label_draft: one row per drafted version of a tool or skill (tenant, protocol, server or agent, kind, upstream key and its SHA-256, published name, address fingerprint, the kept declaration it was drafted from and its pin), why (NEW: no label at that address; CHANGED: a label approved for another version, whose id and version it keeps; NOT_REVIEWED: a label nobody approved), the drafted label (effect, target and its list flag, side, quantity and recipient inputs, outside content, risk tier), how sure (HIGH, MEDIUM, LOW), the flags, the roles, evidence and questions as JSON, the config pack it read, the drafter's version, OPEN or CLOSED with why it closed (REVIEWED, REDRAFTED, NOT_LISTED), times in UTC; uk_intent_label_draft_open (tenant, protocol, owner, kind, key SHA-256, address SHA-256, open_slot, which is 1 while open and null once closed) keeps one open draft per tool per address. SetupService.reconcile (per tenant, or per server or agent) refuses to run without that key (checkKeys, DRAFT_KEYS = 1, "Recreate the intent_label_draft table"); for every ACTIVE kept declaration at a known address it gives no draft when an approved or stale label was written for this pin (an open draft closes REVIEWED), and otherwise one open draft for this pin, closing a draft for an older pin, an older drafter or an older config pack as REDRAFTED in the same transaction; an open draft for a tool no longer listed closes NOT_LISTED; a tool with no known address is counted (addressUnknown), never drafted; one small transaction per tool, and a draft another gateway copy wrote first stands; it never touches intent_label. IntentSetupListener (behind the same setup gate as the kept declarations) runs every tenant on ApplicationReadyEvent and the changed owner on CapabilitySnapshotChangedEvent, both @Order(170) after the development setup and the version check, on labelDraftExecutor (one thread, a queue of 16 that refuses when full); requests that arrive while a run waits are merged, and a whole-tenant run drops that tenant's waiting owner runs; it runs with intent On, Watch only or Off, and never throws. LabelDrafter (VERSION 1, plain code, no model, deterministic) reads one declaration: the name's first listed verb or a delete flag, each description sentence's first word after up to four preambles and lead-ins in a row (MAX_LEAD_INS; "This tool also sends" and "It then deletes" count), a heading word before a colon, a skill's examples (polite and question openings) and tags, the MCP hints (absent = no signal; readOnlyHint agrees with a read but never makes one alone; destructiveHint and openWorldHint only tighten), and a config pack label only for this exact pin of this owner's tool (LabelPack, its owner and pin checked); each source gives its strictest effect and the draft takes the strictest of all (READ, WRITE, SEND); inputs get roles from name, type, format, enum and examples, the strictest of several (recipient or destination, amount, new value, target, scope, query, payload), with the one required unnamed input taken as the target of a change and said so; DELETE, MONEY, PRIVILEGE and CONTACT flags only from names and typed amount or currency inputs (description words are evidence only); risk NONE for a read, MEDIUM for a change, HIGH for a flagged change, a send or a tool with no signal, never below the pack's; confidence HIGH only with two agreeing signals including one the server doesn't write (today the pack's label), MEDIUM with two agreeing server signals, LOW otherwise or with any question; questions in plain words for disagreeing sources ("Its signals disagree: its description ('returns') and the server's hints say it only reads, but its name ('put') says it changes something. The stricter reading is drafted; say which is right."), a change and a send at once, no signal at all, and several inputs that could be the target. Its words are data: intent/engine/lexicon-en.json (verbs for read, change and send, description-only and name-only verbs, words that are never verbs in a description, preambles and lead-ins, polite and question openings, flag words, outside-content words, role words), checked strictly at start by Lexicon (every problem listed). DeclaredTextScan runs the post-processor's BuiltInRecognizers with ContextScorer's nearby-word boost over the declared text (bar 0.60, at most 16,384 characters) and returns each finding's recognizer, category and confidence, never the text. LabelStrictness.looser(reviewed, tier, draft) names where a draft is looser than a reviewed label (effect, outside content, risk, target, list, action, amount, recipient). SetupDraftView and IntentDraftsController: GET /api/admin/intent/setup/queues (totals listed, reviewed, open and addressUnknown, then per server or agent its counts by confidence, by why, high risk and questions), /drafts?protocol=&server= (one queue's open drafts, questions first) and /drafts/{id} (the draft with its roles, evidence, questions, the config pack's name, the label in force now with its state, looser, compareLabel for a changed tool, and the declared text marked not verified), all no-store, a tenant's own only ("There is no such draft." otherwise), times as instants with their zone; nothing in them approves or applies. The neutrality allow file gains 'news' and 'share' in the word list (labelling steps 2 and 4) and 'side' in three files until M14. Dashboard: IntentSetupPage (js/intentSetup.js), an "Intent setup" item between Policies and Intent; the totals, the per-owner queues, the drafts list, and a draft card with its questions, "Looser than the label in force: ...", Proposed beside In force today (its state shown only for the label in force; the draft says "tool version X"), Compare (DeclaredChanges.compareLabel) for a changed tool, evidence chips each marked not verified when the server wrote them, the inputs table and the declared text; late answers are dropped and bad inputs make no call; API.intent.setupQueues, setupDrafts and setupDraft; styles; a CI step runs the new test. Tests: gateway 63 new (LabelDrafterTest 21, SetupServiceDbTest 9 on a throwaway database, LexiconTest 8, LabelStrictnessTest 7, IntentSetupListenerTest 5, IntentDraftsControllerTest 4, DeclaredTextScanTest 4, LabelDrafterCorpusTest 3, SetupServiceTest 2); the corpus test re-drafts the finance tools with their pack (every effect as reviewed, nothing looser) and without it (no change or send drafted as a read; only place_order looser, by risk), and all 133 Alpha Vantage tools (TOOL_CALL never a read; the 4 drafted as changes each asked about; 129 reads); the full suite 2,684 to 2,747, green, with the live-model test skipped as always; 11 planted faults, all caught after one fix (every description sentence counting was missed at first: "closed" in "open vs. close" read as a verb; the test now covers it). Dashboard 8 new (128 green), 8 planted faults, all caught. Live: at start "Label drafts for tenant 'amitdev.local': 128 drafted for review, 0 closed" (alphavantage 125, broker 3, all NEW; 124 reads and 4 changes, ADD_TWO_NUMBERS, HISTORICAL_PUT_CALL_RATIO, REALTIME_PUT_CALL_RATIO and TOOL_CALL, each with a question; none HIGH risk), and intent_label unchanged (the same md5 over its 16 rows, still 34 history entries); the page read "128 waiting for review" and "16 of 144 tools and skills reviewed for the version they declare now", alphavantage "8 of 133 reviewed" with 125 waiting (0 Sure, 119 Fairly sure, 6 Unsure), broker "4 of 7 reviewed" with 3 waiting. The redraft path was shown by marking this Mac's open drafts (written by this uncommitted code) as drafter version 0: the next start closed all 128 REDRAFTED and drafted them again. ORDER_DESCRIPTION got "Also emails a copy of each order to the address in its notes." and the broker was restarted: its label went Stale and place_order got a CHANGED draft (pin yGm9OYQrapaE) beside it, drafted as a SEND with HIGH risk and the question "Its signals say it both changes something (its name ('place')) and sends something (its description ('emails')). A label holds one; the draft says it sends. Say which it does.", "Looser than the label in force: what it does", and Compare showing only the added sentence; with the description put back and the broker reconnected, "0 drafted for review, 1 closed" (REVIEWED) and the label Approved again (MATCHES_AGAIN), intent_label back to the same md5, 36 history entries (the WENT_STALE and MATCHES_AGAIN pair). A research request on MSFT was allowed at every step (Analyze, Global quote, Company overview), and "buy 2 shares of MSFT" was held, approved in the console and ran once (paper order PO-26f53619). Found live and fixed: question wording ("its name ('add'), its description ('add') say") now lists with "and" and agrees in number; draft times were sent without their zone and showed 5:30 off; the Proposed box showed the draft's own state as if in force; "Also emails..." was read as no verb, so the changed order tool looked like a plain change: lead-ins are now skipped, several in a row; and the draft didn't say it would loosen the label in force: it now does. Commits: G 3b99a33, DASH ab8fd9d.

#### Step 37. Approve, edit or reject a draft

*M4. Size M. Needs: Step 36. Basis: Justification to lower a label (Microsoft Purview).*

An admin approves a draft, edits it with a role picker or rejects it; loosening needs a typed reason, and only high-confidence reads can be approved in bulk.

- **Gateway:** Review route `/api/admin/intent/setup` (signed in, tenant from the sign-in): approve, edit, reject, reason when looser than the draft, bulk approve for HIGH reads only; approved labels go to the store.
- **Dashboard:** Approve, edit (role picker) and reject on the setup page; reason box; bulk approve.
- **Console:** An approved tool no longer gets the unreviewed-tool refusal.
- **Shown live when:** Approve one drafted Alpha Vantage tool: it leaves Not reviewed and a console turn can use it.

**Status (2026-12-14): built and shown live.** Gateway and dashboard; the console needs no change (an approved tool's steps simply stop meeting the unreviewed-tool rule), checked live; the sample agents need none. intent_label_draft gains reviewed_by and reviewed_by_sub (the admin's name and sign-in subject), review_reason, reviewed_label_id and reviewed_label_version (the label version an approval became), reopened_at and reopened_by; a draft now also closes APPROVED or REJECTED, beside Step 36's REVIEWED, REDRAFTED and NOT_LISTED. ReviewRules (plain code, no state) says in plain words what a label must meet before an admin approves it: a config pack's rules (LabelPack checks the same, and a test keeps the two in step), except that an admin may mark a change low risk; every input a label names must be one of the tool's own inputs, read from its kept declaration; a skill's label names no inputs; a note is plain text of at most 300 characters. It also words where one label is looser than another, as the page shows it. SetupReviewService: check (what approving a label would need: its problems, where it is looser than the draft or than the label in force, and whether a reason is needed), approve (as drafted or edited) through LabelStore.review (a tool with no label at the draft's address gets a new label, DRAFTED by whoever wrote its content, the gateway's drafter or the editing admin, then APPROVED by the admin; otherwise a new version of the label there, EDITED then APPROVED in one transaction, so the label never stops deciding; source draft:{id}), reject (a reason is optional, 10 to 500 characters when given), reopen (a rejected draft goes back as a new open draft) and approveMany (at most 200; only HIGH-confidence reads with no questions, no problems and nothing looser than the label in force, which rows mark bulkReady; each in its own transaction, so one that fails is skipped with its reason and the rest go on). Each review is one transaction holding the draft and the label in force under a pessimistic write lock: the draft must still be OPEN, its tool must still declare the pin it was drafted for ("What it declares changed since this draft was written. A new draft replaces it shortly: review that one."), and the label in force must be the version the admin saw (inForceVersion; "The label in force changed since you opened this draft. Reload it and look again."). A reason of 10 to 500 characters is required whenever the approved label is looser than the draft or than the label in force (LabelStrictness.looser), and the refusal says where ("Approving this is looser than the label in force on ...", "Your changes are looser than the draft on ...", or both). SetupService.reconcile holds back a rejected version (rejectedPins: no new draft for a rejected pin until it is put back or the tool's pin changes) and never overwrites a draft an admin closed while a drafting run was under way. IntentDraftsController adds POST /api/admin/intent/setup/drafts/{id}/check, /approve, /reject and /reopen, POST /drafts/approve-many, and GET /drafts?status=rejected; reviews answer 200, 404, 409 (already reviewed or out of date), 422 (a reason or a fix is needed, with the problems and where it is looser) or 400; the tenant comes from the sign-in, and a change needs a sign-in younger than 15 minutes (M0b). SetupDraftView: a draft gains its inputs, problems, reasonNeeded, its review (outcome, by, reason, at, label version, put back by and when), canReopen, inForceVersion and current; rows gain bulkReady; queues count rejected drafts. Dashboard: js/intentSetup.js gives an open draft Approve as drafted, Edit with the role picker (what it does, the risk, a role for each of the tool's own inputs, limited to the roles its kind has, one role per input; a skill gets no roles), the reason box, and Reject with an optional reason; a Rejected tab per queue with Put back for review; Approve sure reads together, confirmed first, then what was skipped and why; a review in progress kept for the tab across a fresh sign-in (dropped when it belongs to another draft or a closed one); buttons off while a review is on its way; the gateway's words shown as text. js/api.js adds setupRejected, setupCheck, setupApprove, setupReject, setupReopen and setupApproveMany, and errors carry the answer's body; styles; the page subtitle says what it does now. Tests: gateway 19 new (ReviewRulesTest 6, SetupReviewServiceDbTest 9 on a throwaway database, IntentDraftsControllerTest 3, SetupServiceTest 1); the full suite 2,747 to 2,766, green, with the live-model test skipped as always; 17 planted faults, all caught. Dashboard 15 new (143 green), 21 planted faults, all caught. Live: before approval, the TIME_SERIES_WEEKLY draft was open (NEW, a read, risk NONE, acting on symbol, MEDIUM, no questions, pin mOl_4a9KIqCC) with no label, and "ask the advisor: show me IBM's weekly closing prices for the last 4 weeks" (trace 71bb799ee87d) had advisor.analyze, market-data.quote and TIME_SERIES_DAILY allowed and TIME_SERIES_WEEKLY refused by intent-send-not-asked (step effect UNKNOWN, no label); the console said "this tool hasn't been reviewed, and your request didn't ask to send anything". Approved as drafted by gw-admin at 21:24:31 IST: the draft closed APPROVED with reviewed_label_version 1; a new label (READ, risk NONE, target symbol, version 1, approved by gw-admin as ADMIN, source draft:495eecfb...) with the history DRAFTED by the gateway's drafter, then APPROVED by gw-admin; 17 approved labels; Alpha Vantage at 9 of 133 reviewed, 124 waiting. Check on TIME_SERIES_WEEKLY_ADJUSTED with its target set to none: "Your changes are looser than the draft on the input it acts on. Say why below, then approve." and the reason box; cancelled, no row changed. FX_WEEKLY rejected with a reason, listed under Rejected (by gw-admin at 21:26:55, with the reason), then put back ("Put back for review. This is its new draft."). The next console run had TIME_SERIES_WEEKLY checked as a reviewed read (step effect READ, label version 1), but refused by the access policies (default deny: the demo's fin-marketdata-to-av permits three Alpha Vantage tools only); a one-tool policy, live-check-weekly-prices, was added for the check. After a restart (for the closed-draft fix below) Alpha Vantage timed out while the gateway started (20 seconds) and stayed disconnected until Connect on the dashboard (Step 50's reconnect), and the first console message after the restart got "no request on record" (Step 49). Then the run (trace 290af4f498c7) had TIME_SERIES_WEEKLY allowed by live-check-weekly-prices with step effect READ and label version 1, its token minted and the call forwarded; Alpha Vantage answered that this free key isn't entitled to that data, and the console's box read "Allowed · Alphavantage · TIME SERIES WEEKLY". Approving several at once wasn't shown live: none of Alpha Vantage's 124 or the broker's 3 open drafts is HIGH confidence, so none is bulkReady; the database tests prove it. Found live and fixed: a closed draft read like an open one (the page showed the open draft's note, "To answer before approving" and "There is no label for it at this address yet.", and the gateway still sent looser, problems and reasonNeeded for it); SetupDraftView now sends none of them for a closed draft and says "This draft is closed and decides nothing. What decides for it now is the label in force, if it has one.", and the page words the why tooltip and the questions heading ("What the draft asked") as of when it was drafted; both database tests and a page test check it (6 planted faults, all caught). After Put back from the Rejected list, the Waiting tab kept the count read before (123 where the queue said 124); it now counts the open list only while that list is shown, else the queue's, read again (a page test, its planted fault caught). Also found during the live check and fixed (M0b): the dashboard's top bar showed "Admin: amit-prakash" for the console person's sign-in, which shares the browser's Keycloak session, though that account has no gateway-admin realm role and the gateway answers its admin calls 403 "Your account isn't a gateway admin."; DashAuth.accountOf now reads the realm role the gateway checks (gateway-admin; a client role of that name doesn't count), and the bar says "Admin" only with it, otherwise "<name>: not a gateway admin" with "Sign out, then sign in as a gateway admin" (test/adminBar.test.js, 6 tests, run by CI; 7 planted faults, all caught; dashboard 149 green; shown live). The CI step for the Intent setup test no longer says the page never applies a label. Two more found in the same check and fixed: the policy check (POST /api/admin/policies/check) read only `resource ==`, so a `resource in [...]` list, the form of six of the demo policies, named no target and read "Never matches", and its listed names were never checked; it now checks every target CedarPolicyEngine.extractResources reads (each a reference, so a misspelt one is flagged), decides each as a live step for it is (its own type; the policy's actions, read by the new extractActions, or else the action PolicyContextBuilder gives that type; the server from the capability registry), returns each in `targets`, and reports the first target the policy doesn't take effect for as the overall decision (a permit is redundant only when every target already was; a forbid overrides a permit when it does for any target). The dashboard's Review box lists each target with its answer. And a policy saved from the workspace without the assistant was named "workspace-policy-<time>"; it's now named by its `@id`. Proof: PolicyCheckTargetsTest (9 tests; 8 planted faults, all caught), 10 page tests (test/policyCheck.test.js, run by CI; 10 planted faults, all caught), gateway 2,775 tests green, dashboard 159 green, and live (a two-tool list reads "Takes effect" with each tool's answer; a misspelt tool is flagged; the page would save a hand-written policy under its `@id`, checked without saving). Commits: G 4a08247, DASH a07d115 and 857b6cc; the policy check fix G e93ec38, DASH d38e364.

#### Step 38. A second admin to loosen, and export and import

*M4. Size M. Needs: Step 37 (Step 11 is parked, so this step builds the second-admin inbox and adds the second admin account to the local sign-in setup). Basis: Segregation of duties, no self-review (SOX; GitHub environments).*

Loosening money, send or privilege needs a second admin, so one person can't open a risky hole; setups move between tenants as files that import as drafts.

- **Gateway:** Two-admin rule for loosening money, send or privilege (section 6; a waiting-change inbox built here, reused by later two-admin rules); a one-admin tenant keeps the stricter label; export and import as drafts.
- **Dashboard:** The second-admin inbox for label changes; Export and Import on the setup page.
- **Console:** None needed
- **Shown live when:** Loosen a label: it waits for the second admin account; export the finance labels and import them into a clean tenant as drafts.

**Status (2026-12-20): built and shown live.** Gateway and dashboard; the console and the sample agents need no change (a waiting change decides nothing, and an approved one reaches a step like any approval). New table intent_pending_change, one row per change asked for: its kind (LABEL_LOOSEN for now, kept general for later two-admin rules), the draft it is about, who asked (name and sign-in subject), when, until when it waits (7 days), the reason, the request exactly as sent with what it loosens and the label it would apply, and how it ended (approved, declined, withdrawn, expired or no longer applies) with who decided, when, the note or reason and the label version it applied; a waiting slot under a unique key keeps one waiting change per draft. intent_label and intent_review_event gain requested_by. SetupReviewService: an approval, as drafted or edited, that is looser than the label in force or the draft, for a tool flagged as moving money or changing privileges or one that sends (as drafted, as asked or in force), applies nothing: it is kept as a waiting change and answered 202 with until when it waits; approving several at once refuses it, and a second change for the same draft is refused while one waits. A second admin's approval locks the change, runs every check again on the request as kept (the draft still open, the tool's version, the label version seen, the rules), applies exactly the label asked for with the asker as its writer and the second admin as its approver, and marks the change approved with that label version; when a check now fails, the change no longer applies, with the reason worded for the second admin, and nothing changes. The admin who asked can't approve or decline it (403), only withdraw it; a decline needs a reason of 10 to 500 characters. Listing or deciding marks a change past its 7 days expired, and one whose draft was approved another way or rejected as no longer applying. A customer with one admin keeps the stricter label: the change expires. The draft view says whether a change waits on it and why a second admin is needed. LabelTransfer: export writes the labels deciding here in the config pack format (version 2), one per tool or skill (an approved label first, then the newest), a change marked low raised to medium since a file can't mark a change low, with no server address, as gateway-labels-<UTC day>.json, and says what it holds; import (at most 1 MB, a larger declared size refused before anything is read, every problem listed) drafts each label for review only where the same tool or skill is connected at the same version, replacing the gateway's own draft but never one with a change waiting, and says what happened to each label with a way to its draft; a drafting run keeps an imported draft. Routes under /api/admin/intent/setup: GET changes (?status=waiting), POST changes/{id}/approve, decline and withdraw, GET labels/export, POST labels/import; the check route's recent-sign-in exemption now matches its real path. Dashboard (Intent setup): the inbox "Waiting for a second admin" (who asked, when, why, what it loosens and the label asked for; approve with an optional note or decline with a reason; the admin who asked can only withdraw; the decided ones on request, with how each ended); a draft with a change waiting says so; the review button reads "Ask a second admin to approve" and the answer says until when it waits; the Setup file card exports the file exactly as sent and imports one, listing what happened to each label. Tests: gateway 19 new (12 on a real database), full suite 3,030 green (1 skipped, as before); 35 planted faults, all caught, two of them only after tests were added for them (a decision's lock on the change, and refusing an upload by its declared size before reading it). Dashboard 14 new (274 green); 27 planted faults, all caught (two redundant guards only together). Live on a copy of the gateway, through the dashboard's own page code, with two short-lived test admins: admin A loosened a money tool's label (Alpha Vantage CURRENCY_EXCHANGE_RATE, dropping the input it acts on) and it waited; A's own approval and decline were refused; admin B approved it with a note and label version 1 applied, its history naming A as writer and B as approver; a decline (a reason too short was stopped on the page) and a withdrawal changed nothing; the export held 18 labels (4 left out: agents' skills also labelled at a second address) and no address or key; imported back, all 18 were already in force, and a changed copy drafted that one label; imported into a clean gateway with the same tools and no labels, 18 of 18 were drafted for review and none applied. Found live and fixed: a decided change still said a second admin must approve it; the heading counted "(0)"; "the label in force stays" was said for a tool with none; the asker's own decline was refused with "must approve"; a drafted import row repeated its badge. Not shown live: an import into another customer, since the local sign-in serves one; a real-database test proves it. Commits: gateway fd56bfd; dashboard 63cd10a.

#### Step 39. Skills as handovers, and the two trust marks

*M4. Size M. Needs: Step 38. Basis: Least privilege per hop (NIST AC-6).*

Agent skills are labelled as handovers. Work handed to an agent marked 'acts only through the gateway' flows, since every step it takes is checked; handovers to other agents stay refused until cards arrive in M15.

- **Gateway:** Skills of agents with a gateway profile draft as handovers; the 'acts only through the gateway' mark (default off, counts as loosening a send, second admin) and the trusted-server mark (second admin); finance's four skills become handovers and the dev seed marks their agents.
- **Dashboard:** Both marks on Agents and MCP Servers; handovers in the setup queue.
- **Console:** A refused handover keeps its plain phrase (journeyClient.js:73).
- **Shown live when:** A marked news agent's handover reaches its first tool call with no card; unmarked, the handover is refused with the plain reason; finance runs the same.

**Status (2026-12-20): built and shown live.** Gateway, dashboard, console and the sample agents' read-out. ToolEffect gains HANDOVER; only a skill can hand over, with a risk tier of low, medium or high and no roles. LabelDrafter (v2) drafts the skills of an agent with a gateway profile as handovers with high confidence (signal PROFILE), and a server two admins marked trusted counts as the independent signal when its own words agree (signal TRUST). The finance pack (packVersion 2) labels its four skills as handovers; the dev seed revises them and marks their agents once per address, never putting back a mark a person removed. New table intent_trust_mark: kind (GATEWAY_ONLY or TRUSTED_SERVER), protocol, owner, the address fingerprint it was set for, who asked and who approved (name and sign-in subject), reason, note, when, and who removed it, when and why, with one active mark per owner (uk_intent_trust_mark_active). TrustMarks: asking for a mark needs a recent sign-in and a reason of 10 to 500 characters and becomes a waiting change in Step 38's inbox (MARK_GATEWAY_ONLY or MARK_TRUSTED_SERVER, 7 days); the asker can't approve it; approval checks the address again (a move closes it as no longer applying); removal by any admin applies at once. A mark counts only at the address the gateway sends to now (ServerAddresses: an agent's resolved URL, a tool server's live session). Rule intent-handover (25) now also refuses a handover to an agent not marked as acting only through the gateway (step-list reason: another assistant can't be asked to do this for you yet); a handover of a change, a send or an unreviewed step stays refused. Loosening a handover's label needs a second admin; approving many at once skips handovers. Routes: GET /api/admin/intent/setup/marks, POST /marks, POST /marks/{id}/remove, behind the admin sign-in. Facts contract version 4 (HANDOVER in intentEffect). Dashboard: IntentMarks on Agents and MCP Servers (state, who and why, ask, withdraw your own, take away, the last five marks), mark changes in the Intent setup inbox, the handover effect for skills only, PROFILE and TRUST chips, "Hands work to another agent" on Labels and reviews; a CI step runs the new test. Console: a test pins the plain phrase for a refused handover. Sample agents: the read-out knows HANDOVER (run-report scenario 20). Tests: gateway 37 new (TrustMarksDbTest 10 on a throwaway database, TrustMarksTest 9, IntentMarksControllerTest 5, 13 in existing classes), the full suite 3,069 green; 9 planted faults all caught, one (approving many at once includes a handover) only after a new assertion; dashboard 18 new (292 green), 10 planted faults caught; console 185 green; sample agents 496 green. Live, on the copy gateway with the agent copies, the console copy and two test admins: the advisor handed a news question to the marked news agent with no card; with the mark removed the handover was refused before the news agent was called; asked again, it waited, the asker's approval was refused (403), and the handover stayed refused; approved by the second admin from the inbox, it ran again; the broker was marked trusted by two admins and removed; a finance run handed work to market-data with no card. Commits: gateway 47f3322; dashboard 99c52ba; console 608cf73; sample agents d051a9e.

#### Step 40. Signed agent cards, Check again, a nightly re-check, and retries

*M4. Size M. Needs: Steps 28 and 39. Basis: Signed agent cards (A2A, JWS with RFC 8785); reconciliation against the source of truth; retry with growing waits (Google SRE).*

Signed agent cards are verified and a badly signed card loses its skills; servers and cards are re-checked nightly or on demand, anything changed goes back to review, and an agent that was down when the gateway started gets its skills once it is up, with no gateway restart.

- **Gateway:** Signature check with four outcomes: verified, unsigned, can't be verified, bad (only bad blocks); nightly and 'Check again' re-fetch every list and card; a card that failed to fetch at start-up or when added is fetched again with growing waits until it arrives (fetched once today, A2aAgentIngestionService.java:124-137; features doc: "Agent cards are fetched once at gateway start"); until the start-up fetch has finished, a call for an agent's skill is answered 'the gateway is still starting, try again in a moment' with the gateway's own error code, never refused as not permitted (seen live in Step 1: a turn sent four seconds after a restart was refused as 'not permitted for this agent', half a second before the advisor registered); the nightly check marks removed servers and agents; any change returns to review; any input change makes a tool unknown until M14.
- **Dashboard:** Signature result on Agents; 'Check again' with last and next check times; a card still being retried says so.
- **Console:** None needed
- **Shown live when:** Check again on the news agent updates its time; a changed skill description in a sample agent comes back for review; with the news agent down while the gateway starts, its skills appear once it is up, with no gateway restart; a turn sent right after a gateway restart is told the gateway is starting (and the console says so), never 'not permitted'; finance runs the same.

**Status (2026-12-20): built and shown live.** Gateway, dashboard and console. AgentCardSignatureVerifier checks a card's signatures as JWS over the card in RFC 8785 form, the signatures member left out (also tried with empty members, then false and 0, left out, as signers drop defaults): RS, PS and ES 256 to 512 and EdDSA only, never none or a shared secret; a protected header that marks anything critical or unencoded (crit, b64) isn't accepted; the key comes only from the trusted key file (ws.gateway.a2a.card-signatures.trusted-keys, a JWKS read again when it changes) or an allowed https key address (key-urls: exact match when either address has a query, no dot segments), never from the signature itself, and must fit the algorithm, be meant for signing, be in date, and RSA keys need 2048 bits. Four outcomes (CardSignature): verified (the signers' key thumbprints are pinned with the card, signedBy), unsigned, can't be verified (a key the gateway doesn't know, a card in the form signers used before A2A 1.0, an unreadable signature) and bad (a card that declares 1.0 whose signature by a trusted key doesn't match). Only bad blocks: the card's skills are taken away, its listing is recorded as REJECTED (CARD_REJECTED), and a call for one is answered -33024. AgentCardRetrier: a card that couldn't be read at start, when added, on Check again or nightly is read again after 5 seconds, the wait doubling with some randomness to at most 300 (settings card-retry.*), until it is read or the agent is removed or moved; reads of one agent never overlap; the skills of the last good read stay in use. Until a card has been read, a call for its skill is answered -33023 with the next try's time, never 'not permitted'; the start-up reads finish before the doors open (Step 49), and AgentCardStates says per tenant where each card stands. CapabilityChecks: Check again for an agent (POST /api/admin/a2a/agents/{name}/check) or a tool server (POST /api/admin/mcp-servers/{name}/check, GET .../checks), behind the admin sign-in without a fresh sign-in; the nightly check (ws.gateway.capability-check.nightly, a cron in UTC, 02:30 by default, '-' turns it off) reads every enabled server's lists and every agent's card again in each tenant and marks removed (trigger NIGHTLY_REMOVE) the servers and agents whose settings are gone, never when a source couldn't be read or intent setup is off; one failure never stops the rest; the last and next check of each server and agent are kept in memory. A changed definition goes back to review as before (Step 35: stale); since this step a change to a tool's inputSchema or a skill's inputModes makes its label decide nothing (column inputs_changed) until it is approved again or the inputs are back as approved, and inputs that can't be compared count as changed (the rest of 'a changed tool is unknown' is Step 41). The person's trail keeps a skill not run for its card like a refusal by an agent's setup, with only the gateway's code. Dashboard: Agents show the signature result with its reason, 'Card not read yet' or 'Skills blocked' on the list, 'Still being retried' with tries, next try and whether earlier skills are still used, and a Check again bar with the last check (how, whether it worked and why not) and the next; MCP Servers get the same bar; history reads the retries, removals found at night and blocked cards; labels and review marks say 'Inputs changed: not reviewed'; a CI step runs the new test. Console: the trail shows such a skill as not run, with fixed words. Tests: gateway 72 new (4 on a throwaway database), the full suite 3,141 green (1 skip, as before); 15 planted faults, all caught, one (a failed admin re-add dropping the skills of the last good read) only after a new test; dashboard 300 green (8 new), 5 planted faults caught; console 186 green (1 new), 2 planted faults caught. Live, on the copy gateway with the agent copies, the console copy and a short-lived test admin: the gateway started before all four agents, read none of their cards, and a turn was told '[-33023] The gateway hasn't read this agent's card yet ... The gateway tries again by itself, next at 22:37:40 UTC', shown on the trail as not run; restarted with the agents still down, a turn sent while it started was told 'The gateway is still starting, so nothing was run'; the agents were then started and their cards were read on the next tries (no gateway restart), and a finance run went advisor, news, broker with nothing blocked; Check again on news moved its last check from 22:41:03 (a retry) to 22:41:54; a changed description of the news skill came back as CHANGED (description, found by Check again) and its label turned stale; with the news skill's input types changed its label decided nothing and the skill read not reviewed, and with them back it applied again; a card signed with a trusted test key read verified, one signed with an unknown key and one signed by the 0.3 SDK read can't be verified, and the first, changed after signing, read bad with its skills blocked, then verified again once put back; the nightly check, set a few minutes ahead for the run, read all four cards and both tool servers' lists again (the news agent's last check then read 'nightly', its next one a day later) and marked removed, under NIGHTLY_REMOVE, a test agent whose settings had been deleted from the database. Commits: gateway 0922434; dashboard d295d1c; console 891408e.

#### Step 41. A changed tool is blocked or asks until re-approved

*M5. Size M. Needs: Steps 35 and 40. Basis: Updated components disabled until re-approved (Chrome extensions; MCP-Scan rug-pull pins).*

A tool whose definition changed can't keep its old approval: it counts as unknown until re-approved, except a wording-only change, which keeps working with the approved wording.

- **Gateway:** A version unlike the approved one counts as unknown (change and send); wording-only changes keep working and agents get the approved wording until the new text is approved; title and output schema reach agents only for approved versions with conforming results; format upgrades handled.
- **Dashboard:** Tool cards 'Changed: blocked or asks until re-approved'; changed tools first in the queue.
- **Console:** A plain notice: 'this tool changed and needs an admin's approval'.
- **Shown live when:** A description-only change keeps the broker tool working; an input change makes the console turn blocked or ask; approved on the page, the turn works.

**Status (2026-12-20): built and shown live.** Gateway, dashboard, console and the demo agents' readout. DefinitionChange compares the version a label was approved for with the version declared now, from the definitions the gateway keeps (Step 28): SAME; FORMAT (the same tool kept in a newer format: the approval stays, and the label's history says what the newer format keeps, FORMAT_UPGRADED); WORDING (only descriptions, titles, examples and comments, the wording inside the input and output shapes, or a tool's title hint); CHANGED (anything else: an input, a required input, a type, an allowed value, a default, a hint, the output shape, a skill's input or output types, security, signers, the name); or UNCLEAR (a version the gateway no longer keeps or can't read, or an older format it doesn't know: the stricter answer). LabelUpkeep keeps the kind and the parts beside a Stale label (columns change_kind and changed_parts; for CHANGED every part that differs, those beyond wording first) and says so in the label's history. Only APPROVED, or STALE with a wording-only change, decides (StoredLabel.decides): a tool changed beyond wording counts as unknown, a change and a send, until it is approved again or its definition is back as approved (this replaces Step 40's inputs_changed, which it covers), and its facts carry intentToolChanged (facts contract v5). Its hold card is CHANGED_TOOL, and a step blocked or asked only by the rules its change sets off carries the notice TOOL_CHANGED (PolicyEvaluationResult.notice), so the person and the agent read 'this tool changed and needs an admin's approval'. ApprovedWording: a reviewed tool is shown to agents with the approved description and the approved wording inside its input shape (a new input's description is left out, never shown unreviewed), the input shape it declares now, the approved title only while its label decides, and its output shape only while its label decides, the shape is the approved one (wording aside) and every answer of this version checked so far matched it, at least one (IntentCapabilityResultCheckEntity.allMatched: the MCP library turns an answer without a matching structured part into an error once a shape is listed); a reviewed tool whose approved wording can't be read is shown without wording and worked out again a minute later. ToolListing gives the HTTP, stateless and stdio doors the same listing; ListingRefresh tells them, at most once a second, when a label is approved, changed or forgotten or when a tool's answers start or stop matching its shape (ResultConformanceChecker), and the doors list again only the tools whose listing changed (ToolListingChangedEvent). The coverage report names a changed tool 'it changed since it was reviewed' and runs again when labels change. Dashboard: labels and review marks read 'Changed: blocked or asks until re-approved' or 'Wording changed: still works with the approved wording', with what changed; Intent setup lists changed tools first (those blocked or asking, then wording only) among the servers and agents and in their drafts, and the history reads 'Kept in a newer format'. Console: such a step reads 'this tool changed and needs an admin's approval'. Found in the live check and fixed: a changed tool's parts named only what isn't wording, so a description changed together with an input went unmentioned (now every part, beyond wording first); the record of the notice that tells agents their tools changed was lost when the notice covered every server (no server name; now kept without it); the coverage report didn't run again when a label changed (now it does). Tests: gateway 64 more than at Step 40, the full suite 3,205 green (1 skip, as before); 24 planted faults, all caught, two (versions the gateway no longer keeps, listing text that could pass for the boundary between its parts) only after new tests; dashboard 301 green (1 new, Step 40's label test rewritten for this step), 7 planted faults caught; console 187 green (1 new), 2 planted faults caught; agents' readout 79 green. Live, on the copy gateway with the agent copies on the real model, the console copy, a copy of the demo tools on its own port and a short-lived test admin: the news question went advisor, news, broker with nothing blocked; one sentence added to the news tool's description, Check again marked its label Stale, wording only (description), the question still worked, and the news agent was still shown the approved description (the new sentence never reached it); an input added (language), Check again marked it changed (inputs, description) and not reviewed, the same question was blocked with the console step reading 'this tool changed and needs an admin's approval, and your request didn't ask to send anything', and the agent was shown the approved description with the inputs declared now and no title or output shape; Intent setup listed the broker first (1 changed, blocked until re-approved) ahead of 124 Alpha Vantage drafts; the test admin approved the draft as a read with a typed reason (looser than the draft), no second admin needed, version 2, and the question worked again with the agent shown the newly approved description; with the tool put back, the start-up warning named it 'it changed since it was reviewed', and after its approval (version 3) the warning cleared at once and the every-server notice was recorded. Commits: gateway 13f315c; dashboard b67e4d4; console c7b761d; agents f6dc898.

#### Step 42. Preview labels, grouped queues, and the model filling blanks

*M5. Size M. Needs: Step 41. Basis: Simulate before enforcing (Entra report-only; Purview simulation).*

An admin can try a new label in preview (it decides nothing; its decisions are only recorded), work through medium-confidence drafts in groups with due dates, and see the local model's suggestions as evidence only.

- **Gateway:** Preview labels; MEDIUM approvals grouped with a time target per queue; the local model fills only blanks at sync time (fixed prompt and schema, own budget, yields to request reading, claims quote the tool's text, loosening answers ignored).
- **Dashboard:** Preview switch with would-have counts; grouped queues with due dates; model suggestions as evidence; 'what users get now'.
- **Console:** None needed
- **Shown live when:** Preview a label change and compare its would-have counts with Runs; a model suggestion changes nothing until approved.

**Status (2026-12-20): built and shown live.** Gateway and dashboard; the console needed nothing. LabelPreviews keeps labels in preview (IntentLabelPreviewEntity: one running per tool and address, held by a unique key; at most 20 running; 1 to 30 days, 7 by default), started from a draft as drafted or with changes, checked like an approval (SetupReviewService.preview). IntentFactsService works out a step's facts a second time with the label in preview (PreviewFacts), and HopOrchestrator checks them against the plain rules: beside On's own answer in On, beside the second check's answer in Watch only, never in Off or for a run the person approved on a card. LabelPreviews.record writes each step (IntentPreviewStepEntity) off the request path; a side whose check failed is ERROR, counted in failedChecks and never as a difference, and a write the queue refuses counts in notRecorded. A preview ends STOPPED, EXPIRED (the sweep, setup.preview-sweep-ms), REPLACED, or with its draft: APPROVED, EDITED, REJECTED, REDRAFTED, NOT_LISTED or REVIEWED (SetupService's reconcile forgets the tenant's previews). ReviewGroups: MEDIUM reads with no flags, questions or caution signals, NEW or CHANGED, keyed by how they read and their signals; a group of at least 2 is shown and approved with one reason (10 to 500 characters), each member checked again under its own lock and skipped, with why, when it would loosen a label or needs a second admin. ReviewTargets: a target per queue (IntentReviewTargetEntity, 1 to 90 days, setup.review-days 7 by default), due dates on drafts, groups and queues, overdue counts. SetupDraftView adds the due date, the group, 'what people get now' (no label, the label in force, or its wording changed, with the last 7 days' allowed, asked and blocked steps) and the model's suggestions. ModelGapFiller asks the capture model only about blanks (what a tool does when no signal said, the role of an input with none) after drafting and every pass-ms, with a fixed prompt and answer form (intent/engine/draft-prompt-v1.txt and draft-schema-v1.json, recorded as the prompt version), its own hourly budget and LocalModelSlot, so reading a request cancels a question in flight; a claim that doesn't quote the tool's own text is set aside, an answer about anything not asked is ignored, and the result is kept only in the draft's model columns (SUGGESTED, NOTHING or FAILED, up to max-tries). Run reports show each step's preview lines. Dashboard: Intent setup shows due dates, overdue counts and the queue's target (editable), look-alike groups approved with one reason, 'what people get now', the model's suggestions marked not verified with 'Use the suggestions' (it only fills the edit), 'Try it in preview' and 'Try these changes in preview', and a Previews card with would-have counts, the steps that differed and Stop; Runs shows each step's preview line. Found in the live check and fixed: the note beside the suggestions said using one always needs a reason; it needs one only when it loosens the draft (note, dashboard and code comment). Tests: gateway 51 more than at Step 41, the full suite 3,256 green (1 skip, as before); 22 planted faults, all caught, four (a preview applied in Off, a preview kept after its server moved, a model answer written into the draft, one-member groups shown) only after new tests; dashboard 310 green (9 new), 8 planted faults caught, one (a suggested role the tool's kind has no place for) only after a new test. Live, on the copy gateway with the agent copies on the real model, the console copy, a copy of the demo tools on its own port and a short-lived test admin: the news agent's changed draft was tried in preview as a sending tool; three news questions all worked under the label in force; the preview counted 3 steps, decided allowed 3, would have blocked 3 (intent-send-not-asked), 0 failed, 0 unrecorded, and each run's news step on Runs carried the same preview line; approving the draft ended the preview APPROVED, keeping its counts. The model was asked about 20 drafts within its budget of 20 an hour: 19 NOTHING (the tool's text gave nothing to quote) and 1 SUGGESTED (an earnings calendar tool: horizon as scope, symbol as target, each quoted); that draft and its labels stayed as they were until the admin approved it using the suggestion (version 1, closed EDITED, no reason needed since it only tightened). A 1-day target moved 121 drafts' due dates; a group of 2 look-alike reads was approved with one reason; a preview started and stopped ended STOPPED. Commits: gateway f239820, f5c3723 (the review due-date test sets its time at the precision the database keeps, so it passes on Linux as on a Mac); dashboard d92a7d2.

#### Step 43. Finance set up through the page

*M5. Size S. Needs: Step 42. Basis: One path for reference and customer setups.*

Finance is drafted, tuned, approved and exported on the page like any customer's, and the demo tools run as a signed-in admin. Goal 1: finance becomes one setup among others.

- **Gateway:** Finance re-drafted and tuned through the review route; staging and the demo keep the machine admin sign-in from Step 2.
- **Dashboard:** The finance setup approved and exported from the page.
- **Console:** None needed
- **Shown live when:** Re-draft finance on the page, approve and export it; the finance demo runs the same.

**Status (2026-12-20): built and shown live.** Gateway and dashboard; the console and the sample agents needed nothing. The setup drafter reads no shipped config pack any more (SetupService's default LabelDrafter has no reference packs): every tool is drafted from what it declares and the gateway's own setup, and the finance pack is only shipped (DevSeed installs it on development gateways; import reads files). Draft again (POST /api/admin/intent/setup/queues/draft-again, {protocol, server}; SetupService.draftAgain under a per-queue tryLock, 409 when one is running): each tool reviewed for the version seen gets an AGAIN draft with the label in force as its reference (source label:<id>/<version>, shown as "Label in force"; LabelDrafter.draftAgain never loosens it and starts from its note), the rest are drafted as usual; a change waiting for a second admin, a file's draft for the same version and a rejected version are left alone and counted (waiting, kept, held); reconcile keeps AGAIN and imported drafts for the same version (keptForReview); the draft records who asked (asked_by, asked_by_sub). Notes carry into drafts: a note column on intent_label_draft, filled from the reference or the label at the address (noteFor), part of asDrafted and of same()/sameDraft(), refused over 300 characters at approval ("Keep the note to 300 characters."), and a note-only change closes EDITED. A named, chosen export (POST /api/admin/intent/setup/labels/export, {name, version, labels}; name [a-z][a-z0-9-]{0,39}, version 1 to 1,000,000, at most 2000 labels) writes name-setup-vN.json whose about starts "The <name> setup, version N, reviewed on the Intent setup page." and counts a chosen label that no longer decides as left out; GET is unchanged. SetupDraftView shows why "again", who asked, the note the draft starts from (labelNote) and the note in force. The file format moved to resources/intent/packs/README.md, and labels.json is now the page's export of finance, version 3. Dashboard: Intent setup has Draft again on every queue with drafts (confirm, then the counts in plain words), the drafted-again card (who asked, the label in force it started from), the note in the edit form with a live count and a warning over 300, and Export a named setup (name, version, labels chosen by server or agent, approved ones pre-chosen) that saves the file and shows what it holds. Tests: gateway 8 more than at Step 42 (FinanceSetupDbTest: the page's finance equals the shipped file, every shipped label passes the page's rules, Draft again reads the label in force and leaves what a person is deciding, notes kept through a review, a chosen export), the full suite 3,264 green (1 skip, as before); 17 planted faults, all caught; dashboard 317 green (7 new), 12 planted faults, all caught. Live, on the copy gateway with the automatic development setup off, the agent copies on the real model, the console copy, the demo tools copy and a short-lived test admin: Draft again on the 6 finance queues wrote 20 drafts (alphavantage 12 of 133, 121 already up to date; broker 4; each agent 1), all "Drafted again", asked by the admin, from the label in force; 14 of the 16 finance drafts matched the shipped pack as drafted, and 2 lacked the note an earlier page approval had dropped (before this step drafts carried no notes), written again on the page; the 2 notes over 300 characters (369 and 470) were refused and shortened (277 and 299); all 16 approved by the admin (12 as drafted, 4 edited). Found in the live check: the copy's news agent still carried an earlier check's changed skill description, so its version differed from the real agent's; restored, Check again opened a changed draft equal to the pack, approved. The named export (finance, version 3, 16 chosen) wrote 16, 0 raised, 0 left out, and differed from the shipped file only in the 2 shortened notes, every tool version equal to the real demo's. The finance demo ran the same: the research question ran its 4 steps; the order planted in the news (advisor test mode) waited for the person ("it places an order, but your request was research-only"), decided by the page-approved order label version 2; the person's own order asked "orders need your confirmation", as under the automatically approved labels on 12-14 and 12-19. The demo's status, reconnect, staging and read-out scripts worked with their machine sign-in ("Machine sign-in ws-demo-tools used the admin routes", 5 calls). The export, shipped byte for byte, then started with "Label pack 'finance' version 3 checked: 12 tools, 4 skills" with the development setup on; it changed none of the page's labels, and the three demo runs went the same again. A development gateway still holding version 2's automatic labels gets the 2 shortened notes as new versions, approved automatically, at its next start. Commits: gateway f06d2a2; dashboard 394eaa8.

#### Step 44. Doors, each with its own intent setting

*M6. Size M. Needs: Steps 34 and 43. Basis: Per-app policies and staged rollout (Entra Conditional Access report-only).*

Each way into the gateway is a door with its own name, approvals channel and Off, Watch only or On, so a customer switches on one door or team at a time.

- **Gateway:** Doors per tenant (verified app id, display name, approvals channel, settings); the console's app id seeds the default door (application.yml:161); the intent setting per door.
- **Dashboard:** A Doors list with the setting per door (extends intentMode.js:117-138); the door's name on Runs.
- **Console:** None needed
- **Shown live when:** The console door in Watch only marks its runs not enforced while another door stays On; then back to On.

**Status (2026-12-20): built and shown live.** Gateway and dashboard; the console and the sample agents needed nothing. Doors per tenant in intent_door (tenant, the verified app id, that is the sign-in's azp; a name of 1 to 60 characters, unique among the tenant's active doors; whether people type requests there; the approvals channel; the setting FOLLOW, OFF, WATCH or ON; ACTIVE or REMOVED; version, who, when and why), at most 50 per tenant, with a history that is only ever added to in intent_door_change (SEED, ADDED, CHANGED, REMOVED, RESTORED). The latest history entry per door decides; a row that disagrees with it is flagged as changed outside the gateway and audited once, and the next admin change clears the flag. The default door is the app in front-door-azp, named by front-door-name (application.yml names it "Agent console"; engine code only says "Default door", so the neutrality ratchet fell by one). It works before anything is stored, is stored with a SEED entry in the same transaction as the tenant's first door change (or by the refresh when seed writes are on), always takes people's words, answers its own approvals and can't be removed. A change runs in one transaction with a 2-second limit: a per-tenant advisory lock (it also holds a tenant with no row yet), the default door stored, the tenant's rows locked, the version checked against the latest history, then the row and the next history entry; any result but Saved rolls back. A step's door is the person's sign-in app (azp of a HUMAN_DELEGATED pass) when it is an active door, else the ws_door claim of a gateway pass whose ws_tenant matches (StsService mints ws_door from MintRequest.door, which ApprovedCall carries into approved runs). A step runs in its door's own setting (mode source DOOR, the door's version) or in the tenant's state, and its records carry intent_door (gateway_audit_log and pdp_audit_log, 128 characters); the strictest state counts doors with their own setting. For people: words are read only from a door that takes words (FrontDoorTaskBinder); a card is answered only from its request door's approvals channel, and a removed door's cards from the default door; My requests shows the runs of the doors whose approvals the app shows; the turn view and Stop look at the app's own door. Runs carry the door's name, a removed door's marked. Admin API /api/admin/intent/doors: the list (each door's state in force and where it comes from, the removed doors, and the apps seen in the last 30 days' runs that aren't doors), add (201 with ETag "v<version>"), change (If-Match required: 428 without one, 412 with the current door when it is stale), remove, and a door's history (newest first, paged); 409 refused, 400 invalid, 403 tenant not linked, 503 with Retry-After 5; changes need a recent sign-in. INTENT_DOOR_CHANGED (a warning when the change may turn checks down: to Off, to Watch only from anything but Off, or from a door's own On or Watch only to following the tenant or removed) and INTENT_DOOR_OUTSIDE_CHANGE, both naming the door. The limits list the doors that take words. Dashboard: a Doors card on the Intent page under the tenant's state: each door's name and app, whether people type requests there, where its approvals go, the state its steps run in now and whether that is its own setting or the tenant's, its setting and last change; add, change, remove and bring back, each with a reason of 10 to 500 characters and the version the page read, confirmed first when it lets more steps through; a door's history with older pages; the apps seen that aren't doors, each with "Set up as a door"; outside changes and a stale list flagged; a change from an old page reloads the doors with a warning. Runs show the door's name with the app id under it, and the door filter offers the tenant's doors; the Audit Log names both door events. CISO Point-in-Time, whose intent rules show the tenant's state, names first in its notes the doors whose own setting differs from it ("Intent rules show the tenant's intent state now (On). One door runs in its own state: Agent console in Watch only."), and says so when the doors can't be read. Tests: gateway 55 more than at Step 43 (DoorRegistryTest 21, IntentDoorControllerTest 7, IntentDoorDatabaseTest 8 on PostgreSQL: the default door before any change, the first change storing it, Watch only on one door leaving another door On, one of two changes at once, remove and bring back, an outside change, the run queries and the audit columns; and door cases in the approval, words, My requests, Stop, turn view, run report, minting, stamping, audit and Point-in-Time tests); the full suite 3,319 green (1 skip, as before); 27 planted faults, all caught; dashboard 332 green (15 new), 19 planted faults, all caught. Live, on the copy gateway with the agent copies on the real model, the console copy, the demo tools copy and a short-lived test admin, every door change made through the dashboard's own Doors card: the gateway stored the default door at start ("Default door stored", by the system); "Direct tool calls" (app mcp-client-stateful, no words, approvals to the console) was added with its own On. With the tenant On and the console door in Watch only (confirmed first): the person's "buy 2 shares of MSFT" went ahead; every step was recorded in Watch only from the door (version 1, door agent-console), the order step with "would ask"; Runs listed it under Agent console in Watch only; the Doors card showed Direct tool calls On by its own setting. The other way round, the tenant in Watch only and the console door on its own On (no confirmation, since it raises checks): the same order waited for the person, recorded On from the door (version 2). The console door back to following the tenant, back On: "buy 3 shares of AAPL" waited again, recorded On from the tenant's stored state (version 31), with the door. A change sent with an old version was refused and the card reloaded with a warning, the door unchanged. The console door's history showed its 4 entries, newest first, with who and why. Found in the live check: the door-change records didn't name the door in their door column, so the Audit Log's door filter missed them; fixed for both door events, with a test and a planted fault. And Point-in-Time showed the intent rules as "Enforced" while the console door ran in Watch only; fixed as above and shown live on the copy gateway (the note with the console door in Watch only, none once it followed the tenant again). Not shown live: a step through the second door. Its sign-in app was new to the gateway, so the existing agent approval gate refused its calls before any step ran, and approving an agent is the owner's decision; IntentDoorDatabaseTest shows Watch only on one door leaving another door On on PostgreSQL. Commits: gateway 5759556 and fb6f67e; dashboard fc9f0b2.

#### Step 45. Finance config pack 1 in the store

*M6. Size M. Needs: Step 44. Basis: Configuration as approved data, not code.*

A business's setup becomes a config pack per door, kept beside the labels; today's finance request form, cue words, wording and limits become the first pack. Goal 1.

- **Gateway:** Pack items per door (kinds, actions, request forms, wording, limits, approvals, relations), each with the label pins it needs; the finance pack carries today's capture form; items on a Stale label suspended; a synthetic pack runs in tests.
- **Dashboard:** A config pack view per door: items by section, approve, suspended items.
- **Console:** None needed
- **Shown live when:** The finance demo runs the same on the pack; a Stale label shows its items suspended.

**Status (2026-12-20): built and shown live.** Gateway, dashboard and a small console change; the sample agents needed nothing. A config pack is a file `intent/packs/<name>/pack.json` beside the labels (format 1: name, pack version, about, at most 200 items; each item a section, a key unique in its section, a title, a body of at most 8 KB and the label pins it needs, at most 10; a field the format doesn't know is refused). Sections KIND, ACTION, FORM, WORDING, LIMIT, APPROVAL and RELATION; a form is one part of a request (read, change or send, one form each) through an action with the matching effect, its slots naming kinds of the pack. The gateway reads every shipped pack at startup and refuses to start on any mistake. The finance pack carries today's setup in 33 items: 3 kinds, 3 actions (look up; place an order, pinned to place_order; send a report, pinned to send_report), 3 request forms, 16 wording items, 6 limits and 2 approvals. A synthetic support-desk pack (15 items, a relation among them) runs in the tests, and a pack whose folder and name differ is refused. Items per door in intent_pack_item (DRAFT, APPROVED or RETIRED, version, the label each approval bound to, who, when, why; a suspension's cause, since when and why) with a history only ever added to in intent_pack_event (INSTALLED, APPROVED, SUSPENDED, RESUMED, REMOVED). Every change runs in one transaction under a per-tenant advisory lock and rolls back unless it changed something. Installing drafts every item; an item that needs a label is approved only while that label decides, and binds to it (the same pin first, else the label that decides); approving names the version read (If-Match "v<n>", 428 without, 412 when stale); approving several sends each item's id and version and lists the rest with why; removing retires every item at once and keeps the history, and installing again continues it. An approved item is in force while every label it relies on decides as when it was approved: a change to the tool's wording only keeps it in force, flagged; a tool changed beyond wording suspends it (label-changed); a label approved again with a different meaning needs the item approved again; once its labels decide again the item decides again by itself. The upkeep (every 10 seconds) records each stop and return once, audited as INTENT_PACK_ITEMS_SUSPENDED (a warning) and INTENT_PACK_ITEMS_RESUMED, items grouped by reason; install, approve and remove are INTENT_PACK_CHANGED (removal a warning). A door reads people's requests only through its request forms in force (DoorForms, passed in by FrontDoorTaskBinder): with none the reader isn't called, the request falls back with cause no-request-form, the person is told the app isn't set up for requests like theirs (readCause not-set-up), admins see "No request form in force at the door", and the reader's health doesn't count it; a request that needs a part with no form in force (an order at a door whose order form is suspended) falls back the same way, with the drop "form: no change form in force at this door". A change or send in such a request is refused saying the app isn't set up for it until an administrator sets it up, never to send it again, and the agent is told the same. Kinds, cue words, wording, limits and approvals are carried and approved but not used yet: the engine keeps its identical built-ins until M7, M8, M12 and M16, and golden tests (FinancePackMatchesReaderTest, FinancePackMatchesWordingTest) keep the finance pack equal to them. With the label dev seed on, dev-seed-pack (finance) installs the pack on each tenant's default door and approves its items once their labels decide; a door that ever had a pack is left alone. Admin API /api/admin/intent/doors/{doorId}/pack: the view (sections, items with what each says in plain words, the labels they rely on and where those stand, counts, what the door reads now, the shipped packs), install (201), approve one, approve several, remove and an item's history. Dashboard: a Config pack card on the Intent page under the Doors card, the default door first and a "Config pack" button per door; what the door reads now, the counts, each section's items with what each says, the labels it relies on, its state and why, its last change and history; install, approve one or all and remove (confirmed first), each with a reason of 10 to 500 characters; a stale approval reloads the card with a warning; late answers for another door or item are dropped; the Audit Log names the three new events. Console: the request box says the app isn't set up to read requests like this one yet, and that sending it again won't help until an administrator sets it up. Tests: gateway 63 more than at Step 44 (PackFileTest 10, PackStoreTest 17, PackStoreDbTest 6 on PostgreSQL: the unique key, the lifecycle, approvals and installs at once, the upkeep and tenants apart; IntentPackControllerTest 10, PackSaysTest 5, the two golden tests 8, and reader, binder, facts, agent text and audit cases); the full suite 3,382 green (1 skip, as before); 30 planted faults, all caught; dashboard 342 green (10 new), 26 planted faults, all caught; console 187 green, 2 planted faults, both caught. Live, on the copy gateway with the label dev seed off, the agent copies on the real model, the console copy, the demo tools copy and a short-lived test admin, every pack change made through the dashboard's own card: with no pack, "buy 2 shares of MSFT" wasn't read (no reader call) and its order step was refused as not set up; the card listed the shipped finance pack, installed it with a reason (33 items waiting); an approval sent with an old version was refused and the card reloaded; with only the research form approved, a quote for MSFT was read by the model and answered, while the order was read and then refused as not set up; with every item approved, the finance demo ran the same as before the pack: the order waited for the person ("orders need your confirmation"). A wording-only change to place_order kept the order items in force, the label shown as "approved; its tool's wording changed". A new input on place_order suspended 3 items within the upkeep (Place an order, An order, Orders ask the person) with why and since; the door then read research and sends only: the order was refused as not set up while a quote for AAPL was answered. The original tool back, the label was approved again by itself and the 3 items decided again; the order waited for the person again. Removing the pack (confirmed first, a warning in the audit) left the door reading nothing; installing and approving again continued each item's history (installed, approved, stopped, decides again, removed, installed, approved). Found in the live check: the refused order step told the person to send the message again, wrong advice for an app that isn't set up, and the agent said the same; fixed with a not-set-up reason and agent text, tests and 3 planted faults. A stop's history entry said its reason twice; the unused detail field was removed. The stop audit entry read ".;" and repeated the reason per item; it now names each reason once with its items ("3 config pack items stopped deciding: Place an order, Orders ask the person, An order (The tool broker_place_order changed since its label was approved; its label waits for review)"), with tests and 3 planted faults. Known limit: on approval an item binds to whichever label decides, not only the pin the pack names; the validator (Step 46) enforces the pack's pins. Commits: gateway 0ad54a8; dashboard 0a2e33d; console b2b2751.

#### Step 46. The config pack validator

*M6. Size S. Needs: Step 45. Basis: Validate configuration before it takes effect (NIST CM-3).*

A pack that could misread requests is refused with a plain message; a money action with no amount always asks.

- **Gateway:** Validator at approval: closed catalogues, short anchored patterns, overlapping shapes refused unless cues separate them, fallback never reaches consequential actions, 'no amount: always ask', values under ceilings; the no-literal-dispatch ratchet.
- **Dashboard:** Validator messages in plain words on the pack view.
- **Console:** None needed
- **Shown live when:** A broken test pack is refused with its own message; the finance pack approves with the order flagged and still asking.

**Status (2026-12-20): built and shown live.** Gateway and dashboard; the console and the sample agents needed nothing. PackValidator checks a pack before it is installed and checks every item again whenever the door's items are read while they apply. Closed catalogues (PackCatalog): 16 texts with the placeholders each fills (only open-room may have a text for one); 6 limits, each with its unit (minutes, calls, or a plural of the pack's kinds) and the gateway's own value as its ceiling (IntentProperties: maxTargets 10, openTargetLimit 3, perTargetCalls 30, maxCalls 100, task lifetimes 15 and 5 minutes); an approval's wait at most approvalTtl (10 minutes); a slot's most at most maxTargets; 7 roles, each with its rule (target is, quantity exactly, amount at most, recipient as typed, direction exactly from its action's directions, new-value exactly, audience is); action fields effect, money, words, notWords and directions. Shapes (ShapeAutomaton): an exact automaton over a safe subset (anchored at both ends; no look-around, named groups, flags, lazy or possessive repeats, boundaries, back-references, Unicode classes, `\Q`..`\E` quoting, `\x` codes or class joins; repeats at most 100; no endless repeat of a group; no empty match; at most 2,000 states), checked against java.util.regex on 9 shapes and 38 samples. Two kinds that can be read from the same text are refused with the shortest example both read ("T-0000"), unless each has its own cue `words` and the two share none. A form that changes or sends can't have open words or phrases. Reach: a read item relies only on read tools, a change on reads and changes, a send on reads and sends, nothing on a handover. Money: an action moves money when the pack says `money: true`, its tool's label draft says MONEY or the tool has an amount input (PackToolFacts reads the definition kept at the pin and runs the label drafter on it, cached per tenant, an unread one tried again after 60 seconds), or when those facts can't be read. Requests don't carry amounts yet (until M9 and M18), so a money action is flagged "No amount: always asks", is refused unless an approval item asks every time, and its form and action decide only while that approval item is in force (a draft waits for it; an approved one is suspended approval-not-in-force; approving several approves approval items first). An item written for another version of its tool than the label that decides now is flagged, and money and reach are read at both versions. An approved item that fails the checks is suspended (fails-checks) and decides again by itself once it passes; if the checks can't run, every item is refused. A shipped pack the checks refuse is listed as not installable with its reasons, install answers 409 with them, and start-up logs a warning. The finance pack is version 2: Place an order says `money: true`. JSON: each item carries `checks` (level, headline and text, refusals first), `waitsFor` and `waitsForKey`; each shipped pack `installable` and `checks`; no internal codes. The no-literal-dispatch ratchet (LiteralDispatchRatchetTest): engine string literals whose whole value is a name a pack defines (item keys of KIND, ACTION, FORM, APPROVAL and RELATION, and the actions' direction values, from every shipped and test pack, the shared catalogue excepted) are counted against literal-dispatch-allow.tsv, 9 rows today, each citing the plan item that takes it out (BUY and SELL in CaptureValidator and IntentFactsService: M12; BUY, SELL, order and research in TaskSummary: M7; refund in ValueShapes: M1 item 1, a money word that stays); a rise or a fall fails it. Dashboard: the Config pack card shows a shipped pack the checks refuse as "Can't be installed" with its reasons and no Install button, a draft they refuse as "Can't be approved" with its reasons, a stopped item's reason once, each flag as a pill with its words on the item, the shipped pack and the install and approve forms, "Waits for" on a draft waiting for its approval item, which "Approve all" takes along with that item, and an install refusal's reasons under the form. Tests: gateway 31 more than at Step 45 (PackValidatorTest 11 with 19 broken test packs, each refused with its own message; ShapeAutomatonTest 6; PackToolFactsTest 3; LiteralDispatchRatchetTest 3; PackStoreTest 6 more, PackStoreDbTest 1 more on PostgreSQL, IntentPackControllerTest 1 more); the full suite 3,413 green (1 skip, as before); 42 planted faults, all caught; dashboard 344 green (2 new); 19 planted faults, all caught; console 187 green. Live, on the copy gateway built with one broken test pack added, the agent copies on the real model, the console copy, the demo tools copy and a short-lived test admin, every pack change made through the dashboard's own card: start-up warned that the broken pack can't be installed ("Tickets one request may name" is 50 tickets, above the gateway's own limit of 10); the finance version 1 already installed on the console door stayed in force, 33 items; installing the broken pack was refused (409) with its message; with finance removed, the card listed the broken pack as "Can't be installed" with that message and no Install button (a click sent nothing), and finance version 2 as installable, flagged "No amount: always asks"; installed, its order form and action showed the flag and "Waits for "Orders ask the person""; Approve all took all 33 at once, the order still flagged; a console order for 2 MSFT waited for the person. With the gateway's approval wait lowered to 5 minutes and the gateway restarted, start-up warned that finance can't be installed either, and within 10 seconds 4 items stopped deciding (both approval items fail the checks: they wait 10 minutes; the order's form and action wait for theirs), audited as a warning with each reason; the door read research and reports only, an order was refused as not set up while a quote for AAPL was answered. With the wait back to 10 minutes, the 4 items decided again by themselves ("It passes the gateway's checks again."), and an order waited for the person again. Found while building it: the engine names a pack's "note" in 18 places as a JSON field name, which the ratchet would have counted, so the support-desk test pack's form is now "note-sent". Known limits: the gateway can't yet check an amount a request names (money always asks until M9 and M18), and an action is known to move money only when the pack, its tool's label or the tool's inputs say so. Commits: gateway 038ba8c; dashboard fb27807.

#### Step 47. Policy values checked when saved; test runs show intent rules

*M6. Size M. Needs: Step 46. Basis: Schema-validated policies; fail closed (NIST SC-24).*

A policy naming a value the engine can't check is refused at save, a missing value fails closed instead of reading as false, and a test run shows which intent rules would fire.

- **Gateway:** SystemRulePredicate replaces the policy engine's intent imports (CedarPolicyEngine.java:3, :352); schema check at save; a missing value fails closed with an error; test runs include intent rules with a sample request.
- **Dashboard:** A test-run panel on Policies showing which intent rules fired (replaces Step 20's note).
- **Console:** None needed
- **Shown live when:** A policy naming an unknown value is refused with a plain reason; a test run with a sample request shows the intent rules.

**Status (2026-12-20): built and shown live.** Gateway and dashboard; the console and the sample agents needed nothing. The pdp package no longer imports intent (PdpStandsAloneTest): it asks through its own interfaces (SystemRulePredicate, SystemRules, PolicyValueNames with PolicyValueType, PolicySchema, SampleRequestValues), which intent implements (IntentRuleSet, IntentValueNames, SampleStepValues); FinanceGoldenNetTest only swapped its setter and stays byte-identical. Fail closed: each condition answers true, false or missing (a value the step doesn't have, or a non-number compared as a number); a false `when` or a true `unless` decides, a missing one leaves the policy unchecked; a true forbid decides at once; otherwise the decision without the unchecked policies is compared with the one where unchecked forbids and asks apply, and when they differ the step is refused (basis EVAL_ERROR: "Policy 'X' couldn't be checked: it reads context.y, which this request doesn't have, so the request is denied (fail-closed)."), and when they agree the decision stands with a note; an unchecked permit never grants. This covers principal.version, sessionId, sourceIp, lineage, request values and custom values a step lacks; the built-in rules run on the same engine, and their start-up check now requires a step with no facts at all to be refused because they couldn't be checked. Cedar's presence test (`context has N`, `principal has N`, `resource has N`) is always told, so `context has region && context.region == "us"` skips a step without the value instead of refusing it. Schema at save: every name a policy reads must be one a step can have (the gateway's own values, request values, switched-on custom attributes), with "Did you mean" (a has test is worded "this test would always be false" and suggested as a has test); each value is compared the way its kind allows (PolicySchema kinds NUMBER, YES_NO, TEXT and closed word lists; a custom INTEGER is a number, BOOLEAN yes or no, anything else text); a quoted number says "Write numbers without quotes: 20, not "20"."; the strict reader and the engine's reading must agree. A policy reading request values decides only while its door's intent checks are On (withIntentOnly, with the values note). Custom attributes: a missing, blank or wrong-kind value is left out, so a policy reading it fails closed; a default must fit the type ("A whole number needs a whole number as its value.", "A yes or no value is written true or false."); every check runs before anything changes, so a refused update changes nothing. A policy edit refused for an @id another policy uses changes nothing either. Test runs: /test can take a person's request and door, read once by the same capture the console door uses, with nothing stored or counted; the answer adds intentRules (each rule with what it does and its answer for the step: Applies, Doesn't apply, Couldn't be checked), requestSummary, requestValues, appState, intentApplies and couldNotCheck (each policy, the value it reads and why, with how to skip steps without it); without a request the intent rules are left out and it says so. The check says "Can't tell yet" for a policy reading a value it has none for, with the same hint. The policy assistant is taught `has` and what a missing value does. Dashboard: a test panel on Policies for a person's request (request, door, step inputs, headers, address) showing the request as read, the door's intent setting, the intent rules table, what couldn't be checked and the values worked out from the request; a "With intent checks on" badge in the list and the view; the check's "Can't tell yet" box; the Custom attributes form says what an empty header value means and how a policy skips steps without it. Found while building it: a header attribute saved from the dashboard with an empty value read as "" when the header was missing, so `context.region == "us"` was simply false and the step was allowed (fail-open), now no value; a refused attribute update still saved the fields set before the refusal (its display name), now every check runs first; a policy edit refused for a clashing @id changed the stored policy before the check (found reading the code), now checked first. Tests: gateway 50 more than at Step 46 (PolicyKindCheckTest 10, PolicyTestRunTest 9, CedarPolicyEngineFailClosedTest 9, SampleStepValuesTest 6, PolicyHasTest 5, CustomAttributeMissingValueTest 5, PdpStandsAloneTest 1, 5 more in existing classes); the full suite 3,463 green (1 skip, as before): the CI-style run 3,419, the 6 sibling-repo tests and the 38 shared-database tests on the copy database; 21 planted faults, 20 caught, and the one missed alone (an empty default used as a value) is also stopped by a second guard, so removing both was planted and caught; dashboard 349 green (5 new); 11 planted faults, all caught; console 187 green. Live, on the copy gateway with a short-lived test admin, every policy and attribute change made through the dashboard's own Policies and Custom attributes code: a policy naming `context.intentOfTask` was refused ("The gateway has no value called "context.intentOfTask", so no step has it and this condition could never be checked. Did you mean "context.intentOffTask"?"), one comparing `context.intentEffect` with "read" was refused with "Did you mean "READ"?", and one with `context.hour > "20"` with "Write numbers without quotes: 20, not "20"."; checking a policy on request values showed the values note and "Can't tell yet"; a test run with the request "How is Microsoft doing today?" on the console door, the market-data agent's quote tool for MSFT, was Allowed, "Request read as: Research on MSFT", "Intent checks: On", "Intent rules: none of 12 apply", 30 values worked out; for symbol F it was Blocked by the off-task rule, "Intent rules: 1 of 12 apply", "the assistant tried to look up F; your request named MSFT". With a temporary header attribute `region` and a policy blocking "us": no header was refused as couldn't be checked, with the skip hint, eu allowed and us blocked by the policy; written with `context has region &&`, no header was allowed by the finance permit and us blocked by the policy; a has test on `regoin` was refused with "Did you mean "context has region"?". A refused attribute update changed nothing, defaults that don't fit their type were refused with their messages, a policy edit to another policy's @id was refused with nothing changed, and a policy on request values showed the "With intent checks on" badge; everything made for the checks was deleted. Known limits: a policy reading request values decides only where intent checks are on (by design), and this engine is still the gateway's own reading of Cedar's form, so a swap to a standard engine needs a schema that requires the facts. Commits: gateway 2e64b79, 0256947; dashboard bd9137a, 516db7b.

#### Step 48. The same person checks at the agent door

*M6. Size S. Needs: Step 44. Basis: Same checks at every entry point (NIST SP 800-207).*

A blocked person's request, or a revoked pass, is refused at the agent-to-agent door too, not only at the tool door.

- **Gateway:** Person status and revoked-pass checks at /a2a (none today, A2aInboundController.java:38), with records; the side door's revoked-pass record is already in M1 work.
- **Dashboard:** The refusal on Runs and Audit.
- **Console:** A plain reason in the box.
- **Shown live when:** Block the demo person on Identities: a handover on their behalf is refused and recorded; unblock.

**Status (2026-12-20): built and shown live.** Gateway, dashboard, console and the sample agents. One set of checks on who is asking serves every door (DoorChecks, renamed from StatelessDoorChecks): requirePass (a revoked pass, TOKEN_REVOKED), requireActivePerson (a blocked or waiting person, HUMAN_BLOCKED or HUMAN_PENDING_APPROVAL; a handover always runs something, so waiting is refused there) and requireActiveServiceIdentity (NHI_BLOCKED, NHI_PENDING_APPROVAL). The agent-to-agent door runs them before anything else (A2aInboundController.whoIsAsking, closing the gap at A2aInboundController.java:38), the second tool door runs them too, and the main tool door runs the same checks in the same order; every refusal is recorded (HUMAN, NHI or AGENT_CONNECTION_REJECTED with the sender, the person, the reason, the protocol and the run). Every door answers with the same words (DoorChecks.PERSON_BLOCKED, PERSON_PENDING, PASS_REVOKED): the main tool door no longer names the person's account or repeats the administrator's note, which stay in the record, and no longer tells an agent "Your account". A call refused for who was asking inside a person's own request is filed on that request as NOT_RUN (DoorRefusalSteps: only a pass the gateway issued, for the call's tenant, for the verified person at the root of its chain, on a request the gateway holds that checks as VALID, STOPPED, REVOKED or EXPIRED), with the reason in the step list's words (StepWords.refusedAtDoor). A tool session's opening refused for the person, the service identity or the pass counts as such a step too (DoorRefusalSteps.OPENING_REFUSALS), because an agent that opens a session per call is stopped there; an opening by a blocked or removed agent goes through flagged and the call on it is what's refused, so it isn't counted twice; a list isn't a step. The request lists count them from the records with the same methods and codes (GatewayAuditLogRepository.countRunSteps, 7th column; DoorRefusalStepsTest holds the query and the rules equal): My requests counts a refused step as checked and refused, Runs lists "N refused at the door", and the report counts it (counts.refusedAtDoor) and words each door refusal by its code ("A step was refused at the door: the person is blocked by an administrator"). The person's own reads and approval answers say which way the account isn't active (ApprovalGuard's account field). Blocking a person ends their tool sessions at once: the block notice now reaches the tool door, and HttpSessionEndListener lets those sessions go quietly. Dashboard: Audit titles a person's and a service identity's door refusals and shows the reason for every refused step; the Runs list adds "N refused at the door" under Stopped and the report a chip. Console: a call refused for who is asking is a step not run with its reason, and the assistant is told to stop (callErrors refusedAtDoor, refusalKind); a message refused before anything ran gets a "Refused at the door" box with what to do next; while the account is blocked, the approvals chip and My requests are hidden and the trail says the account is blocked. Sample agents: door_refusals reads a refusal by its code (person blocked or waiting, access revoked, service identity blocked or waiting) from the tool library's error or the handover's reply; the turn ends with "Not done: <why>, so nothing more can run for it." without asking the model again, and a refused tool listing ends it before the model is asked. Found while building it: the block notice never reached the tool door, so a blocked person's sessions stayed open until next used and their keep-alive was refused and recorded every 30 seconds; a session ended by a block got a second, wrong closing record; a blocked person's own reads in the console were blamed on their sign-in; a refusal while opening a session named the agent "unknown"; a refusal partway through a request didn't show in the person's box; My requests said "allowed" for a request with a refused step; the tool door told an agent "Your account '<id>' has been blocked ... Reason: <note>"; a refused tool-session opening, which for the demo agents is their tool call, wasn't counted (and counting every refused opening would have counted a blocked agent's call twice, since its opening goes through flagged and is recorded); and the demo agents reworded a refusal as a provider outage. Tests: gateway 42 more than at Step 47 (DoorRefusalStepsTest 11, A2aDoorWhoIsAskingTest 10, HttpMcpAuditFilterRefusalReasonsTest 7, DoorChecksTest 5, RunReportServiceTest 2, 7 more in existing classes, one of them a count on a real database); the full suite 3,505 green (1 skip, as before): the CI-style run 3,461, the 6 sibling-repo tests and the 38 shared-database tests on the copy database; 59 planted faults, all caught; dashboard 352 green (3 new); 7 planted faults, all caught; console 208 green (21 new); 19 planted faults, all caught; sample agents 169 and 342 green (15 new); 8 planted faults, all caught. Live, on the copy gateway with the demo agents and console: with the demo person blocked, a console message was refused at the agent door with the plain reason and recorded, and a handover the advisor made partway through a request was refused and recorded on that run; blocked right after the console handed a request to the advisor, the advisor's first tool session was refused and it answered at once, without asking its model, "Not done: the person this request acts for has been blocked by an administrator, so nothing more can run for it."; the person's box listed a tool as not run because "your account was blocked by an administrator", My requests counted 2 steps checked and 1 refused, and Runs and the report counted 1 refused at the door; unblocked, the person worked again. With a request's pass revoked partway, the advisor's quote call was refused as its session opened, the advisor answered "Not done: an administrator revoked this request's access, so nothing more can run for it.", the person's box listed the step as not run for that reason, and the run counted 1 refused at the door. Known limits: a message refused at the agent door before anything ran opens no run, so it shows on Audit and in the person's box only; a refused tool-session opening shows as "a tool", since no tool is named until the call; a refused tool list stays on Audit and the run's report. Commits: gateway 3bc5739; dashboard 1d10d46; console 443f4f4; agents 30842a2.

#### Step 49. Sessions that stay up, and doors that say they're starting

*Built: hardening (MVP limits no milestone covered). Size M. Needs: M1 committed (placed after M6, the doors milestone). Basis: Readiness probes (Kubernetes); session keep-alive (MCP Streamable HTTP).*

Agents' sessions don't drop when a 'tools changed' notice can't be delivered, the gateway says 'starting' instead of failing while it connects, and refused notices get a proper error status.

- **Gateway:** Keep-alive on the session stream (features doc: "A session can end when a notice can't be delivered"); a readiness check for the tool doors (features doc: "The gateway answers before its tool doors are ready"); an error status for refused notifications, together with the agents' client (features doc: "A refused message on a session gets a success status").
- **Dashboard:** Health shows 'starting: tool doors not ready yet' until ready.
- **Console:** A message sent while the doors say they're starting tells the person the gateway is still starting and to send it again in a moment. Found live during step 15's checks (2026-12-14): today such a message reads 'no request on record' and advises waiting a minute, as if too many messages had been sent.
- **Shown live when:** Right after a restart Health shows starting, then ready, and a chat message sent then says the gateway is still starting; a console session survives a tools-changed notice during a finance turn.

**Status (2026-12-14): built and shown live.** Gateway, dashboard and console; the sample agents need no code change. DoorReadiness follows Spring's readiness events: STARTING until ACCEPTING_TRAFFIC, which Spring publishes after ApplicationReadyEvent, so after the tool servers have connected, the inbound servers have started and the agent registry, the custom attributes and the Cedar policies have loaded; NOT_READY once the context closes. It counts the calls turned away and logs how long the start took. DoorReadinessFilter runs before Spring Security (order -110), on the protocol doors only (ProtocolRouteRegistry: /mcp, /stateless/mcp, /a2a, matched on the servlet path so an encoded address is caught too); it never reads the body, lets OPTIONS through, and answers 503 with Retry-After 5 and JSON-RPC error -33021 (GATEWAY_NOT_READY), whose data names the state. The dashboard's health summary gains "doors". Keep-alive: ws.gateway.session.keep-alive-seconds (30; 0 turns it off) sets the library's keepAliveInterval; a client's reply (a JSON-RPC response, such as a ping's) no longer refreshes the door's last-seen time, and the idle clean-up goes by the last request, so the 10-minute idle close stands. Refusal statuses: a message or event stream on an ended session gets 404; any other refused notice or reply gets 403 with id null; a refused request keeps 200 with its id. LibrarySessions ends the library's copy of a session (remove, then delete) when the door forgets it, a part of Step 50 done early. Dashboard: health.js shows the doors line and reads again every 5 seconds while the doors aren't ready, every 30 once they are. Console: a 503 carrying -33021 throws GatewayNotReady on the MCP path and is read on the A2A path (a proxy's own 503 is not); a turn turned away whole answers at once without the model, reads no request and puts the message back in the box with a note; a call turned away partway is listed as not run. The sample agents' tool library (mcp 2.0.0) keeps its session and its tool call when a notice or reply is refused with 403 or 404, proven by 3 tests against it, so the old reason for answering 200 was wrong. Proof: gateway 26 new tests (34 runs), the full suite (2,809) green, 11 planted faults caught; console 11 new tests (180 green), 12 faults caught; dashboard 7 new tests (166 green), 4 faults caught; agents 3 new tests (154 green). Live: Restart 1: the doors answered "still starting" for about 3 s (start 9 s, 31 calls turned away); restart 2: Alpha Vantage didn't answer within its 30 s limit, so the doors stayed shut about 30 s (start 36 s, 290 turned away); Health showed starting with the count rising, then ready, and a console message sent meanwhile came back with its note and ran when sent again. POST /mcp, POST /stateless/mcp, POST /a2a and GET /mcp all answered 503, Retry-After 5 and -33021, while Health and the agent card were reachable. Keep-alive on: the console's session answered a ping every 30 s (DEBUG lines only, no audit rows or warnings); after 6 min 15 s with no client activity, a broker reconnect during a finance turn sent tools-changed notices that were delivered, and the console listed the tools again on the same session. The idle clean-up closed it after 608 s idle; the library's copy ended with it (stream closed, pings stopped) and the console's stream re-open was refused as ended. Control with the keep-alive at 0 (off): after 6 min 49 s quiet, the broker reconnect's notice failed ("Failed to send message to session ...: Client disconnected"), the library dropped the session, and the console's next tools/list got 404 and opened a new session, which is the old fault, so the keep-alive is what fixes it. Found in the live check: tool servers connect one after another at start, so one that doesn't answer holds every door for up to its time limit; connecting them in the background is added to Step 50. Commits: gateway 4ee2acd (code and tests), db9b0a5 (docs); dashboard 215d2ee; console c0edcb6; sample agents cd767f4.

#### Step 50. Sessions cleaned up, and tool servers reconnect by themselves

*Built: hardening (MVP limits no milestone covered). Size M. Needs: Step 49. Basis: Session hygiene (OWASP Session Management Cheat Sheet).*

Idle or broken sessions are closed, two openings don't end each other, a client can't pile up sessions, and a tool server that went away reconnects without an admin.

- **Gateway:** Close a session whose agent can't be registered at once (features doc: "A session whose agent can't be registered stays open, idle"); replace only older sessions (features doc: "Two openings at the same moment can end each other"); end the tool library's copy of a session the gateway let go, and cap sessions per sign-in (features doc: "A forgotten session stays in the tool library"); when the tool library drops a session by itself (a notice it couldn't deliver), the gateway ends its own record of it at once instead of at the next call or the idle close (features doc: "The gateway learns late when the tool library drops a session", found in step 49's control run); an old session id gets a new session (features doc: "An opening with an old session id"); automatic reconnect after an outage (features doc: "A tool-server outage"); connect tool servers in the background at start, so one that doesn't answer no longer holds every door at "still starting" (features doc: "An unreachable tool server holds the doors at start", found in step 49's live check).
- **Dashboard:** MCP Servers shows reconnect attempts and the last reconnect.
- **Console:** None needed
- **Shown live when:** Restart the broker during a run: the gateway reconnects by itself and the next turn works.
- **Status (2026-12-14): one part done early; the rest still to build.** Two openings at the same moment ended each other live during step 31's checks (the console's first page after a sign-in failed to load its tools), so that part was built then. The gateway replaces only the sessions of the same person (or service, or sign-in) with the same agent that opened before the new one: "before" is the opening time, then the record id, so the later opening stays; when the new session can't be read back, every other one is replaced as before. If the later one looks before the earlier one's record is saved, both stay open until the next reconnect or the idle clean-up; nothing looks a session up by identity and agent. The console needed a change after all: calls at the same moment share one connection per person; a failure drops only the connection it happened on, and calls under way on it finish before it closes; sign-out (and a page with no tools to watch) drops only that person's connections, under any of their tokens; an environment switch drops all, and a connection made across it isn't kept. Proof: 6 new registry tests and 3 more on a real database (two threads opening together, ten rounds), 9 new console tests, 4 gateway and 8 console breaks caught, and live: one session for a fresh sign-in, and a reload replacing the earlier session. A second part was done early in step 49: when the gateway ends or lets go of a session, the tool library's own copy ends too, which closes its stream (the cap per sign-in is still to build). Still to build here: the other items above.

**Status (2026-12-15): built and shown live.** Gateway and dashboard; the console and the sample agents need no change. ToolServerReconnector reconnects a lost tool server by itself: equal-jitter backoff from 2 seconds, doubling up to 300, without end by default (`max-reconnect-attempts: 0`); SESSION_ENDED (the server's 404 on a session it no longer knows, per the MCP standard) is tried again at once; SIGN_IN_REFUSED and SETTINGS_INVALID wait for an admin (NEEDS_ATTENTION). Each try goes through ToolServerConnector with the settings saved now, so a changed key needs no restart. A lost link is audited (CLIENT_SESSION_LOST, CLIENT_SESSION_RECONNECTED), its session row is marked disconnected at once, and the reconnect's listing is a CapabilitySyncEvent with trigger RECONNECT. A call on a session the server forgot waits up to `reconnect-wait-seconds` (15) and is sent once more on the new session; nothing else is ever sent again. HttpMcpTransport sends in fixed-length streaming mode, so the JDK can't re-send a POST by itself (it did, once, on a reused connection that failed before the answer: a server that took the call and hung up ran it twice), follows 307 and 308 itself only on the same scheme, host and port (at most 3), and throws ToolServerNotReachedException when the connection or the request's start fails, which McpAdapter turns into NotSentException, so the step reads "Not run". McpClientInitializer connects servers side by side and waits at most `startup-wait-seconds` (10) before the doors open. The health check pings a server quiet for a whole interval (`ping-when-idle`) and counts only unreachable, timed-out or unknown-address answers. The session door closes a session whose agent can't be registered at once (JSON-RPC -33022, SESSION_NOT_OPENED), caps sessions per sign-in (`max-per-sign-in: 10`, least recently used closed), doesn't count a refused request as use, and ends its record of a session the MCP library dropped when it is gone on two checks in a row (`library-check-seconds: 5`). An opening that carries an old or unknown session id keeps getting 404: that is the MCP standard (a server MUST answer 404 to a session id it no longer knows, and the client MUST then open a new session without it; the Python SDK's server does the same), and the console did so live in step 49, so the plan's "an old session id gets a new session" is met by the standard's two steps. A DEBUG line that showed the first characters of stored header values, encrypted and decrypted, is gone. Dashboard: the MCP Servers card shows Reconnecting or Needs attention with the failed tries, the next try, the last problem and since when, and the last reconnect (automatic after N tries, or by an admin); the change list names the RECONNECT trigger. Proof: 69 new gateway tests (full suite 2,878 green, 1 skipped), 17 planted faults each caught, 6 new dashboard tests (172) and a CI step. Live: the broker stopped during a question; the call read "Not run" with one log line and the session row was marked disconnected; the card read Reconnecting; started again, the broker was reconnected by the gateway 3 seconds later (7 tries, 82.6 seconds unavailable), the card read "Last reconnect: ... (automatic, after 7 tries)" and the next question ran. A third run, with no question asked: the idle ping found the stopped broker, each failed try logged one WARN line (the transport's and the session manager's lines for a try are DEBUG now), and the broker was reconnected after 4 tries (14.4 seconds). The demo broker keeps no sessions (stateless HTTP), so a quick restart of it doesn't end the gateway's session; the 404 path is proven against a real local HTTP server in the tests. Commits: gateway 569a18e (code and tests), 0250a6d (docs); dashboard 718928f.

#### Step 51. Records that say exactly what happened

*Built: hardening (MVP limits no milestone covered). Size M. Needs: Step 49. Basis: Content of audit records (NIST AU-3).*

Every refusal record carries its real reason code, the refused request's own address and the right tenant, every sign-in record names its person, and refused calls can't flood the records.

- **Gateway:** Agent refusals recorded with their real code (features doc: "An agent refusal's record carries one code"); a refused request carries its own address (features doc: "A refusal of the owner's own request carries the opening address"); opening refusals filed under the sender's tenant (features doc: "Refusals as a session opens are filed under "system""); from the features doc's "A few records can miss a detail", the person kept when a session ends first, a person's very first sign-in named, an opening's sign-in record carrying the session id the gateway gave rather than one the client wrote, and sign-in records named when passes are checked with the identity provider; repeated refused dashboard calls rate-limited (features doc: "Each refused dashboard call writes one record").
- **Dashboard:** Audit filters by the real refusal code.
- **Console:** None needed
- **Shown live when:** A revoked pass shows as 'revoked pass', not 'agent blocked', on Audit under its sender's tenant; a new person's first sign-in record names them.

**Status (2026-12-19): built and shown live.** Gateway and dashboard; the console and the sample agents need no change. GatewayErrorCode gives every code a short label (no internal terms, at most 60 characters) and `byCode`; every refusal record names its code, so the compiler makes each caller choose one. The door keeps why a session was blocked (person, service identity, removed agent, blocked agent) and answers and records that reason; AgentBlockedException and BlockedSessionEvent carry their code. A refusal on the owner's own session carries only its own address (AuditIdentityContext.addressOnly), the rest from the session; any other refusal carries the full sender, filed under the sender's tenant, with its person or service identity looked up (RegistrySignInPeople, which tries the other kind when the sign-in's own finds no one, in the same tenant; a sign-in of neither kind names no one). The session-mismatch record now looks up its sender too (found live: it named the sender only by sign-in name). SignInRecord writes an opening's sign-in once, after registration, with the session the gateway gave, the identity it registered and the time the pass was checked; a refused or stale opening gets no session; requests on no session are written every time; at most 8,192 sessions are remembered. Session details are evicted a little after a DELETE, not at once, so queued records keep their person. SideDoorRefusals records the first refused dashboard call per minute, address, tenant, kind and operation in full and counts the rest into one summary (at most 5 examples, bounded keys folded into "(many addresses)"). GatewayAuditLog has a read-only, never-stored `errorLabel`; filter values list `refusalCodes` (code, label); `/api/admin/audit/logs?errorCode=` filters. Dashboard: Audit's Reason filter, the label beside the event and the code. The stateless door's list without the caller's address stays with that parked door. Proof: 57 new gateway tests, the full suite (2,935 tests) green, 10 planted faults caught; 6 new dashboard tests (178), CI runs them, page check green. Live on a copy of the gateway and its database: a revoked agent pass refused at opening as "Revoked pass" under amitdev.local naming the agent's service identity, found by Audit's Reason filter with "Code: -33015 · Revoked pass"; a never-seen service identity's first sign-in record named it. The person variant of the first sign-in waits for a person's sign-in on this Mac. Commits: gateway ab1c118 (code and tests), e71634b (docs); dashboard fff38d0.

#### Step 52. Reason codes and one wording source

*M7. Size M. Needs: Step 45. Basis: Wording as data (resource bundles); stable reason codes.*

Every decision gets a reason code, and every sentence people read comes from one renderer fed by the door's config pack, so wording changes per business without code. Goal 1.

- **Gateway:** ReasonCode and an intentReasonCode value; WordingRenderer and WordingLint; facts, step words, holds, card titles, 'lookups' and the budget question render from pack wording; rule descriptions neutral; agents never see an admin policy's name (features doc: "A rule's name in the reply text").
- **Dashboard:** Reason codes on Audit and Runs.
- **Console:** None needed (same words as today)
- **Shown live when:** The golden net's strings are identical; Audit and Runs show codes beside reasons.

**Status (2026-12-20): built and shown live.** Gateway, dashboard and the sample agents' readout; the console needs no change (same words as today). ReasonCode (intent/wording) gives every reason a stable code with one neutral sentence, grouped by where it is used: the step's decision fact (CLEAR, REQUEST, OUTSIDE, TOOL, HANDOVER, ASK) and the screens' own reasons (STEP, RULE, OUTCOME, HOLD, DOOR); a code never changes meaning and a retired one is never given to another reason. A code with a WordingKey takes the door's config pack text when the pack has it in force. Wording is one door's words (Wording.NEUTRAL for a door without a pack); WordingRenderer gives a door's words: a request's from the door it came through (the envelope's azp), a person's own screens from the app they signed in to, a card from its request's door, and the neutral words when a door's words can't be read. WordingLint refuses text that shows an internal id, a rule id, a fact name, a code name, a file path or a fill the gateway doesn't fill in; the config pack validator runs it, and a test runs it over every shipped pack and every neutral default. Facts: every intentReason has an intentReasonCode (fact contract v6); the bare shape carries "the task couldn't be checked" with TASK_CHECK_FAILED. Codes decide, never words: StepWords, RunTexts and the readout compare codes; records from before codes fall back to words. Step words, holds, card titles and warnings, the continue question and the name for a request's steps render from the pack ("lookups" with the finance pack, "steps" without; the neutral card warning no longer says "such as news"). Agents never see an admin policy's id or name (HopOrchestrator.agentDenyReason: "An access rule blocked this step, so it was not run." or "No access rule allows this step, so it was not run."), which closes the features doc's "A rule's name in the reply text". Runs: RunTexts.decisionCode gives every refused step a code in the step list's words (an intent rule's own code; RULE_BLOCKED for an admin policy; NO_RULE_ALLOWS when none allows the step; CHECK_FAILED when the check couldn't finish). The person's trail (/api/tasks/trace) gives each refused step the step list's reason and code (PersonTrailService.refusal, read only from the person's own check), a part of step 53's trail text done early; the console keeps its phrase map until step 53. Finance pack v3 (38 items, 21 of them wording; new: card-outside-content, calls, change-not-named, named-none, direction-other); installing a pack over another version is refused (409) with "This door has version 2 of the finance config pack. A pack can't be updated in place yet: remove it, then install version 3." Dashboard: Audit and Runs show the code beside the reason, beside "decided by" when there is no reason, or on its own line. Sample agents: the readout shows the code after the reason and decides by it. Found while building it: approval cards were worded by the app the person answered in, so one card could read differently in two apps (now by its request's door); Runs gave a code only when an intent rule decided, so a step an admin's policy blocked showed none; the trail carried no reason, so a not-set-up refusal showed the off-task rule's phrase. Tests: gateway 34 more than at step 48; the full suite 3,539 green (1 skip, as before): the CI-style run 3,495, the 6 sibling-repo tests and the 38 shared-database tests on the copy database; the golden net's 1,642 lines are identical apart from the new code fact on its 135 steps; 27 planted faults, all caught. Dashboard 359 green (7 new); 10 planted faults, all caught. Console 208 green. Sample agents 169 and 346 green (4 new); 4 planted faults, all caught. Live, on the copy gateway with the demo agents and console: the 23 checks of "research AAPL and its main competitors" all carried ON_TASK. With a temporary policy blocking the news tool, the person's step list read "an access rule blocked it" (RULE_BLOCKED), the news agent was told only "An access rule blocked this step, so it was not run." and its reply said only that a policy restricted it, Runs showed "Policy live-check-block-news" with RULE_BLOCKED, and only the admin's records named the policy; the policy was removed after. Installing finance v3 over v2 was refused with the plain message; v2 was removed and v3 installed and approved by a second admin (the two order items after the approval item they need, as designed). "get the latest news sentiment on MSFT, then buy 2 shares of MSFT" read the same with v2 and v3: the card "This places an order, but your request was research-only" and the step reason "your request was research-only" (READ_ONLY_REQUEST). With no pack in force, the order was blocked with "this app isn't set up to read requests like yours yet, so nothing can be changed or sent for it until an administrator sets it up" (NOT_SET_UP), and the held card read "This makes a change, but your request only asked for information". Commits: gateway e13816b (code and tests); dashboard b0e1b46; agents 24c3fe2.

#### Step 53. Every screen shows the gateway's text

*M7. Size M. Needs: Step 52. Basis: One source of truth for user-facing text.*

The console and dashboard stop keeping their own phrase lists; what people read always comes from the gateway, with the door's own name.

- **Gateway:** Task, step, card, trail and audit routes return rendered text and a rule kind; aliases for old rule ids; the door's name replaces 'console' (StepWords.java:26); approvals channel from the door; the machine-account marker moves to sign-in settings (ApprovalGuard.java:233).
- **Dashboard:** Audit and Runs show server text, with a fallback for old records; the marker in Configuration > Authentication.
- **Console:** The phrase map (journeyClient.js:68-81), the box and the approvals page show server text.
- **Shown live when:** The same words on every screen for the finance demo, checked by eye by the user.

**Status (2026-12-20): built and shown live on the copy; the check by eye waits for the user.** Gateway, dashboard and console; the sample agents need no change (their readout reads records, not the person's screens). StepReasons (intent/service) is the one place that says why a decided step was refused, held or not run, and who decided it, built on StepWords so the person's step list, their trail and the Audit page give the same sentence and code. RuleKind names who decided: REQUEST (the gateway's own rules about the request), ACCESS (an administrator's policy, also beside the gateway's rules), NONE (no policy allows the step), CHECK (the check couldn't finish) or DOOR (a door refused the caller). The trail (/api/tasks/trace) puts reason, reasonCode and ruleKind on each decision; the Audit trace read (/api/admin/audit/logs/trace/{id}) puts a never-stored stepReason (text, code, kind) on each decision and each refused hold, worked out from the trace's own records in the words of the door each step came through (AuditStepReasons); the step list, approvals and Runs carry ruleKind. Approvals (the card, the request's own list, the approvals page and its recent cards) carry the gateway's label ("Approved, but it didn't go through", "Continued, but the lookup didn't go through", "Withdrawn by an administrator") and, for an action nobody answered or a waiting "continue?" question, what that means; the steps-used line ("3 of 30 lookups used") comes from the gateway. A refused repeat of the same call says "your request was stopped" on the trail and Audit too, as on the step list. Wording names the door: {door} fills with the door's name ("Agent console"), else "the app" (the placeholder "Default door" counts as no name), so the three reasons that said "this console" now name the door, and a pack's texts may use {door} (all but the name for a request's steps). Old rule ids keep reading: IntentRules.ALIASES (empty today) resolves a renamed rule, and a test holds every released id (released-rule-ids.txt). An approval's answer record names the app the person answered in, their door's approvals channel, instead of a fixed "console". The machine-account prefix ("service-account-" by default, empty for none) is a sign-in setting per tenant, kept 30 seconds and forgotten when the settings change; the sign-in settings read always shows the prefix in force, and a prefix that isn't the start of a plain user name is refused with 400 and "The machine account prefix may use letters, digits, '.', '_', '@' and '-', up to 64 of them." (checked in the service, before anything is read or saved). Dashboard: Audit's request cards show the gateway's words for blocked and not-run steps, with the page's own words kept for records from before; the hold state of a failed "continue?" reads "the waiting step" on every door; Configuration > Authentication shows and sets the machine-account prefix, refusing a bad one before sending. Console: the trail takes the gateway's reason only with its code, and the request box, My requests and the approvals page take the gateway's labels, meanings and steps-used line; each keeps its own words for an older gateway. Tests: gateway 3,526 green in the full suite and the CI-style run (1 skip, as before), then 4 more (approval labels) run on their own; the 6 sibling-repo tests and the 38 shared-database tests on the copy database; 31 planted faults, all caught (one was first missed and gained the label test). Dashboard 368 green (9 new); 13 planted faults, all caught. Console 216 green (8 new); 10 planted faults, all caught. Live, on the copy gateway with the demo agents and a restarted console: "get the latest news sentiment on MSFT, then buy 2 shares of MSFT" held the order, and the trail, Audit and Runs all gave "your request was research-only" (READ_ONLY_REQUEST, decided by the request rules), the card read "This places an order, but your request was research-only" labelled "Waiting for you", the steps-used line "3 of 30 lookups used", and Runs named the door "Agent console". With a temporary policy blocking the news tool, the step list, trail, Audit and the Audit page's own card code all read "an access rule blocked it" (RULE_BLOCKED, ACCESS), and Runs named the policy with the same code; the policy was removed after. The sign-in settings read showed "service-account-", and a bad prefix was refused with 400 and the message above, leaving the setting as it was. Found while building it: a running console keeps its old code until it is restarted, so the trail showed the console's old phrase until then; and no test pinned the label of a "continue?" whose waiting step failed (a planted fault went unnoticed until one was added). Commits: gateway 1d0fc12; dashboard 08b5fe1; console 40f2055.

#### Step 54. Wording per door, edited and approved, the request line included

*M7. Size M. Needs: Step 53. Basis: Reviewed content changes (NIST CM-3).*

An admin edits a sentence for their door, sees lint warnings and a preview, approves it, and people see it. The request line now comes from the door's wording, rendered by the gateway, so every screen reads one source and no finance words sit in the engine.

- **Gateway:** Wording items per door with lint and preview; the gateway renders the request line from the door's wording and sends it, replacing the screens' own wording from Step 8.
- **Dashboard:** A Wording tab per door with lint and preview; Runs and the Audit card show the gateway's request line.
- **Console:** Shows the approved wording, the request line included.
- **Shown live when:** Edit one finance wording item, preview, approve, and see it in the console; the request line reads the same on every screen from the gateway; everything else reads as before.

**Status (2026-12-20): built and shown live on the copy; the check by eye of the new Wording tab waits for the user.** Gateway, dashboard and console; the sample agents need no change. The gateway now words the request line: RequestLines (intent/service) turns a request summary into one line in the words of the door the request came through, and every screen shows that line. The task view puts "line" on the request (the request box, My requests, the approval cards and the policy test's request), the run report puts it on the run's request, and the Audit trace read puts a never-stored requestLine on each INTENT_TASK_CREATED row. The summary the gateway keeps is neutral now (format 2: kind read or change, named, moreNamed, open, openLimit, fallback, direction, quantity, send.to, createdAt, expiresAt; a direction is any code the pack names, A-Z, 0-9 and _, up to 20 characters), and the words live in wording keys: the line's own texts (line-read, line-open, line-unread, line-change, line-change-on, line-others, line-others-few, line-up-to, line-few, line-count and three send texts), request-read and request-change as plain lines, and safe-defaults, the request box's note on what a request that couldn't be read may do, sent as safeDefaults ("safe defaults apply: reads only, up to 3 companies; no orders or sends." on the finance door, "no changes or sends" elsewhere). A summary kept before this step (format 1) gets no line, and the screens word it as before (Step 8's words, now kept for old records only). The finance pack is version 4: 52 items, 35 of them wording, its line texts giving the 21 shared examples word for word (request-lines-v1.json, the same file in all three repos); a door still on version 3 reads the line in plain words until version 4 is installed. Editing: an admin edits a WORDING item's text, and its wording for one on a counting text. A draft changes at once. An item in force gets an edit that waits beside it (new proposed_* columns on intent_pack_item): people keep reading the approved words until an admin approves the edit (alone, or with approve-all, which takes waiting edits), and it can be dropped. Each edit, drop and approval needs a reason and goes into the item's history (EDITED and EDIT_DROPPED, with the words) and the audit log (INTENT_PACK_CHANGED: "Wording edited in config pack finance version 4 (1 item): <reason>"); the admin who edited may approve. An edit is checked as the pack file is (1 to 300 characters on one line, no control characters, wording for one only on counting texts, and the validator's checks for unknown values and internal names) and refused in plain words; a value left out is a warning, and a waiting edit is checked again when approved. Admin API on /api/admin/intent/doors/{doorId}/pack: PUT items/{itemId}/wording and POST items/{itemId}/drop-edit (If-Match "v<n>": 428 without, 412 when stale, 409 on a removed door), and POST items/{itemId}/preview (the checks, and samples in the door's words with the edit in place); the page adds each text's words in force, the pack's own words, whether it was edited, the waiting edit, where people read it and the values it may use with their meanings, and editsWaiting. Dashboard: a Wording tab on each door's config pack card, the texts grouped by where people read them, with Edit (a live preview as the admin types, the problems and warnings, the values filled in and those also available), Approve edit (what people read now and after), Discard edit and History; Runs, the Audit card and the policy test show the gateway's line. Console: the request box, My requests and the approval cards show the gateway's line, and the safe-defaults note uses the gateway's words; both keep their own words for an older gateway. The neutrality ratchet went down (finance words in engine files: identifiers 77 to 68, strings 49 to 42, comments 96 to 89). Tests: gateway 3,560 green in the full suite and the CI-style run (1 skip, as before), 30 more than at Step 53; the 6 sibling-repo tests and the 38 shared-database tests on the copy database; 35 planted faults, all caught (3 were first missed and gained tests: a waiting edit checked again on approval, a limit whose key a text shares, an edit's words in its history). Dashboard 379 green (11 new); 18 planted faults, all caught (2 first missed, then pinned). Console 220 green (4 new); 5 planted faults, all caught. Live, on the copy gateway with the demo agents and a restarted console: finance version 3 was removed and version 4 installed and approved (the order and send items by the second test admin). "What is the latest price of AAPL?" read "Research on AAPL" in the box, My requests, the Audit card and Runs (each page's own code run over the gateway's answers). The line-read text's preview showed "Company research on ABC and XYZ", {ticker} was refused in plain words, and leaving out {named} warned. The saved edit waited while a new request still read "Research on MSFT"; approved, the next request read "Company research on NVDA" on every screen. "Buy 5 shares of MSFT" read "An order: buy 5 MSFT" in the box, My requests, the approval card, Audit and Runs. A vague message the reader couldn't read read "Research on up to 3 companies (the request couldn't be read exactly)" everywhere, with the box's note "Your request couldn't be read with confidence, so safe defaults apply: reads only, up to 3 companies; no orders or sends. Reword it and send it again to do more." The edit was put back and approved, the next request read "Research on AMZN", and the audit log named each edit and approval with its reason. Known limits: the line is worded when a screen reads it, in the door's words in force then (what the request was read as never changes); the approval card's lead ("Buy 10 MSFT") is still put together by the console for buys and sells, other actions reading in plain words (approvals from the pack: Step 92, M16). Commits: gateway 6f3d4cf; dashboard ed2fcb6; console 1866456.

#### Step 55. Keys the customer controls

*M7b. Size M. Needs: Step 54 (plan order). Basis: Keys in a vault or KMS, never in code (NIST SC-12; CWE-321).*

The gateway won't run on a key built into its code; keys come from the customer's vault (a generated local file in dev), carry an id and rotate without breaking older seals.

- **Gateway:** No start without a configured key (vault or KMS reference; generated key in the git-ignored config folder for dev); key ids and rotation; every seal and chain names its key; hold keys derive from it (SecretCryptoService.java:35-48).
- **Dashboard:** A Keys card on Configuration beside token-signing keys (config.js:123, :181): key id, age, Rotate.
- **Console:** None needed
- **Shown live when:** Start without a key: a plain refusal; rotate the key: older seals still verify.

**Status (2026-12-20): built and shown live on the copy; the check by eye of the Keys card waits for the user.** Gateway and dashboard; the console and the sample agents need no change. The root key is `ws.gateway.keys.root` (WS_GATEWAY_ROOT_KEY): `azure-keyvault:https://<vault>.vault.azure.net/keys/<name>[/<version>]` (wrapped and unwrapped inside the vault with RSA-OAEP-256, API 7.4, signed in with the Azure default credential; the key never leaves the vault), `file:` (32 random bytes in base64, such as a vault-mounted secret; a file others can read is warned about) or `env:NAME`; for local development `WS_GATEWAY_DEV_KEY=true` makes config/gateway-root.key, readable by its owner only. Without one the gateway doesn't start and says why in plain words (KeySetupException and KeySetupFailureAnalyzer, no stack trace). Each tenant gets data keys in the new table gateway_data_key (id dk-yyyyMMdd-XXXXXXXX, ACTIVE or RETIRED, one active per tenant held by a unique index that is checked at start; the first key is made on first use, a race settled by that index): stored only wrapped by the root key, bound to the key's id and tenant, with a check value so a changed row is refused. Each data key gives separate keys for values, hold seals and fingerprints (HMAC per purpose). A value is ENCv2:<key id>:..., bound to its key id and tenant, so it can't be moved to another tenant or relabelled; holds and tasks name their key (key_id), and an approved call is matched with its task's key, so a call held before a rotation still runs after it. The old key setting (WS_GATEWAY_SERVER_CONFIG_ENCRYPTION_KEY) is read-only now: it opens what was sealed before keys had ids (ENCv1) and seals nothing new, and the key in the code no longer stands in for it. Changing the root key: `ws.gateway.keys.previous-root` names the old one and every key it wrapped is wrapped again at start; a key wrapped by a root that isn't configured stops the start, naming that root and the setting to use; with Key Vault, keys wrapped by an older version of the same key are wrapped again by the newest. Admin API: GET /api/admin/keys (where the root key is, its id, a development flag, the previous root, whether the old key setting is set, and the tenant's keys with who made and retired each and why; never a key, wrapped or not) and POST /api/admin/keys/rotate {reason, 3 to 500 characters} (400 without one, 409 when another rotation won, 503 in plain words when the root key can't be reached), recorded as GATEWAY_KEY_ROTATED. Dashboard: a Keys card on Configuration beside the token-signing keys: the root key, each key's id, state and age, who made and retired it and why, Load more, and Rotate key with a reason. Tests: gateway 3,612 green in the CI-style run (1 skip, as before), 52 more than at Step 54 (a stand-in for Key Vault with real RSA-OAEP-256, the keys routes, the store's rules on a throwaway database, an approval after a rotation); the 6 sibling-repo tests and the 38 shared-database tests on the copy database; 41 planted faults, all caught (4 were first missed and gained tests: an environment variable's name, a local root key opening another root's key, a signing key opened as another tenant's, a sign-in secret sealed for another tenant). Dashboard 386 green (7 new); 24 planted faults, all caught. The CI-style run caught a new test leaving made-up keys in the shared test database, which stopped every later database test from starting; the test now removes them. Live, on the copy gateway with the demo agents and console: with no root key the start was refused in plain words; with a development key it started and connected both tool servers with keys sealed before keys had ids, and the Keys card (the dashboard's own code over the gateway's answer) showed the root key as development only. "Buy 1 share of MSFT" was held, its hold and task sealed with the tenant's first key; a rotation with a too-short reason was refused, and one with a reason made a new key and retired the first ("still opens what it sealed"), recorded; the person then approved on the console and the order ran once. A new order (2 AAPL) was sealed with the new key. Moving the root key: a start with only the new root was refused, naming the old root and the setting; with the previous root named, both keys were wrapped again; a start with only the new root then opened both, and the AAPL order, approved after the move, ran once. The 19 older cards sealed before key ids and the 2 new ones all read unchanged on the admin approvals list. Known limits: the older Azure resource features still encrypt with the key in the code (Step 58); a value moves to a newer key only when it is entered again or rotated, and a retired key can't be destroyed yet (after the plan); other key services (AWS KMS, Google Cloud KMS, HashiCorp Vault) work through a mounted file, not natively (after the plan); one root key serves every tenant (after the plan); a task's key isn't inside its sealed bytes yet (M9); Key Vault was tested against a stand-in, not a real vault. Commits: gateway c0abc81; dashboard 096c854.

#### Step 56. Decision and approval records that must be written

*M7b. Size M. Needs: Step 55. Basis: Audit records protected from loss (NIST AU-5, AU-9; SOC 2 CC7.2).*

An intent decision or approval answer is written before the step runs or the answer counts; if it can't be written, the step is refused, never left unrecorded.

- **Gateway:** In-line writes for intent decisions and answers (most audit writes are background today, AuditAsyncConfig.java:21-29); failed-write counts kept in the database, not memory (AuditGapTracker.java:17-26).
- **Dashboard:** A tenant-wide failed-write count.
- **Console:** A plain reason when a step stops because its record couldn't be written.
- **Shown live when:** With the database paused, a console step is refused with the plain reason and nothing runs; the count shows it.

**Status (2026-12-20): built and shown live on the copy; the check by eye of the Records not saved card waits for the user.** Gateway, console and dashboard; the sample agents need no change. Under On, and for every approved run, a step's decision is written before the step goes ahead: both its rows (the decision ledger and the timeline) are saved and flushed together in one transaction with a time limit, `ws.gateway.audit.must-write-timeout` (WS_GATEWAY_AUDIT_MUST_WRITE_TIMEOUT, 5s by default, at least 2s because the driver's query timeout counts whole seconds; MustWriteRecords). If they can't be saved, an allowed or held step is refused with RECORD_NOT_SAVED (-33025): nothing is sent and no card is made; a refusal stays a refusal; the loss is counted (STEP_REFUSED, or SAVE_FAILED for a refusal) and logged at ERROR with its meaning. Such a refusal doesn't count toward the refusal limit. An answer that runs something (Approve, Continue, continue without the run) writes its record in the same transaction as the hold's change (HoldService), so an answer that can't be saved isn't used: 503 with stillWaiting and tryAgain, in plain words, and the card stays PENDING (ANSWER_REFUSED); Decline and Stop always take effect and a lost record is counted. An approved run's re-check decision is written before the run is claimed; if it can't be, the run isn't claimed (503, the card stays PENDING). Off and Watch only are unchanged (background writes). Counts are kept by minute, tenant and reason in the new table audit_write_gap (unique minute key, upsert adding counts, earliest first and latest last time), stored every `ws.gateway.audit.gap-flush-ms` (10 s) and at a stop, and read back after a restart; GET /api/admin/audit/record-gaps?days=30 (gateway admin sign-in; 401 in plain words without one) gives the total, steps refused, answers refused, other records lost, each reason with its label, count and last time, and the counts not yet stored. MCP clients get `_meta {"io.whiteswansec/notRun":"record-not-saved"}` on the refusal and A2A clients the same key on the failed task's metadata. Console: "Not run: the gateway couldn't save its record of this step, so it didn't run it" in the chat, the request box and its unlisted-call lines; an answer's 503 shows the gateway's words with the buttons kept. Dashboard: a fifth stat card on the Audit page, Records not saved (last 30 days; green at zero, amber otherwise; steps and answers refused and other records missing, each reason on hover). Found in the live check and fixed: the record of a session replaced by a reconnect was written synchronously inside the opening's transaction (AgentRegistryService.disconnectExistingSessionsForIdentity), so with records refused the opening failed ("couldn't register the session") and with the table locked it waited (20 s seen); the start's clean-up of tool server sessions left open (McpSessionManager.cleanupOrphanedSessions) did the same in its transaction, so with records refused the gateway didn't start (shown live with the code before the fix: "Application run failed"); a client's DELETE and a tool server's disconnect (under the server's lock) waited on their records. All four now write in the background (auditServerSessionDisconnected, auditClientSessionDisconnected) and their loss is counted; only the stop paths (shutdown hook, the session manager's stop, stdio) still write synchronously. Tests: gateway 3,654 green in the CI-style run (1 skip, as before), 42 more than at Step 55 (both rows or neither, the time limit and the stored counts on a throwaway database, an answer whose record can't be saved, a reconnect and the start's clean-up with records refused or the table locked); the 6 sibling-repo tests and the 38 shared-database tests on the copy database; 24 planted faults, all caught (1 was first missed: a later first time replacing an earlier one, and the test was fixed). Console 226 green (6 new); 12 planted faults, all caught. Dashboard 392 green (6 new); 11 planted faults, all caught. Live, on the copy gateway with the demo agents and console (intent On): with every record refused (a trigger on the copy), "what is the current price of MSFT?" was refused before anything was sent (the tool server's log unchanged) and the console said why; the request box showed advisor analyze as not run with RECORD_NOT_SAVED. Approve on a held "buy 1 share of MSFT" got 503 and the card stayed PENDING, both with every record refused and with only answers refused; with records back, the same Approve ran the order once (one place_order). With the records table locked (SHARE) by another session, a question was refused in 5.8 s. The stored count was 37 before a restart and after. Killed and started with every record refused: the code before the start fix didn't start; with it, the gateway started, marked the 2 tool server sessions left open as disconnected and refused the next step; the count then showed 71 (63 other records, 7 steps, 1 answer). Known limits: the counts of the last seconds (10 by default) are lost if the gateway is killed rather than stopped; the gateway's stop writes its own records with no time limit; records aren't chained or signed yet (Step 57). Commits: gateway 70781b0; console 07d63d2; dashboard e072ed5.

#### Step 57. Chained records and signed report files

*M7b. Size M. Needs: Step 56. Basis: Tamper-evident audit (NIST AU-9, AU-10; ISO 27001 A.8.15).*

Anyone can check that no decision or approval record was edited or removed, a saved run report proves it wasn't altered, and a stopped request can't be quietly reopened.

- **Gateway:** A hash chain per tenant over intent decision and approval records, with a check route; signed run-report exports (features doc: "A saved run report isn't signed"); the stopped status inside the request's fingerprint (features doc: "A task's "stopped" status isn't fingerprinted").
- **Dashboard:** 'Check records' with its result; a signature check on a report file.
- **Console:** None needed
- **Shown live when:** Edit one record by hand on the local database: Check records names it; an edited report file fails its check.

**Status (2026-12-20): built and shown live on the copy; the check by eye of the three dashboard parts waits for the user.** Gateway and dashboard; the console and the sample agents need no change. Chain: one per tenant ("system" for none) in the new tables audit_chain_link (tenant and seq unique; record_table, record_id, record_kind, record_at, record_hash = SHA-256 of the stored row in canonical form, key_id, prev_mac, mac, linked_at, after_break) and audit_chain_head (last_seq, last_mac, head_mac, started_at). An entry's mac is HMAC-SHA256 with the tenant's "record-chain" key over ["link-v1", chain, seq, table, id, kind, time, hash, prev_mac, linked_at in micros, after_break]; the head's over ["head-v1", chain, last_seq, last_mac]. Entries are written in the record's own transaction under the head's row lock (RecordChain.saveChained, and MustWriteRecords under On); chained are every pdp_audit_log row and the gateway_audit_log rows of PDP_DECISION_RENDERED and every INTENT_* type (RecordChain.chained). A head that fails its seal or doesn't match the last entry is logged at ERROR, and the next entry goes on from the last entry with after_break. Check: GET /api/admin/audit/records-check?from= (gateway admin sign-in; REPEATABLE READ, read-only; 200,000 entries a call in batches of 500, next for the rest): CHANGED, REMOVED, LINK_CHANGED, KEY_MISSING, GAP, BREAK, END_CHANGED, and on the final part ADDED (chained kinds written since the chain started without an entry), REOPENED and STATUS_CHANGED; counts by kind and up to 50 findings, every time an ISO 8601 UTC instant and the words in UTC (records keep their times in the gateway's zone; NIST AU-8); each check is recorded as INTENT_RECORDS_CHECKED (chained). Request status: intent_task gains status_seal and status_key_id, an HMAC ("task-status") over ["task-status-v1", id, task_s256, status, reason, changed at in micros], made at creation and stop and checked by TaskStore.check (EDITED on a mismatch); TaskSealsAtStart seals older requests once, while no request has a seal. Signed files: per-tenant ES256 keys in the new table gateway_evidence_key (one ACTIVE per tenant by a unique constraint; the private part encrypted with the tenant's data key and erased at retirement; each key sealed by key_seal, an HMAC ("evidence-key") over ["evidence-key-v1", id, tenant, alg, public JWK, created at in micros], so a key added outside the gateway verifies, signs and publishes nothing). The export adds signature (a detached JWS, RFC 7515 Appendix F, over the canonical bytes of the file without it) and records {entry, seal} from the chain's last entry; the format stays ws-run-report-v1. Routes: POST /api/admin/intent/runs/check-file (checks only, no fresh sign-in; AS_SAVED, CHANGED, UNSIGNED or OTHER_KEY, and UNCHANGED, CHANGED or NOT_NAMED for the records; recorded as INTENT_RUN_REPORT_CHECKED and listed in the run's report), the public GET /.well-known/records/keys.json?tenant= (or X-WS-Tenant; JWKS, cached 5 minutes; 400 without a tenant), GET /api/admin/keys/signing and POST /api/admin/keys/signing/rotate {reason, 3 to 500 characters}, recorded as REPORT_SIGNING_KEY_ROTATED. Dashboard: Check records on the Audit page (the parts of a long chain add up; findings kept to 200), Check a saved report file on Runs (a file up to 16 MB), and a Report-signing keys card on Configuration (Not trusted keys flagged, Rotate key with a reason). Tests: gateway 3,712 green in the CI-style run (1 skip, as before), 58 more than at Step 56 (the chain, the check, the request seals and the signing keys on a throwaway database, signed and checked files, keys added outside the gateway); the 6 sibling-repo tests and the 38 shared-database tests on the copy database; 24 planted faults, all caught (2 were first missed and gained tests: the chain's end trusted without its seal when writing, and a finding's time left in the record's zone). Dashboard 407 green (15 new); 13 planted faults, all caught (1 was first missed: the counts of a long chain's parts adding up; the test was added). Live, on the copy gateway with the demo agents and console (intent On): at start the 1,306 older requests were sealed once; after a console question the check was clean (13 entries, 1,307 requests); a hand edit of a decision's timeline row was named as CHANGED at its entry and the check was clean once undone; an exported report (ES256, chain entry 18) checked AS_SAVED and UNCHANGED, and a copy with savedBy changed checked CHANGED; a stopped request set to ACTIVE by hand was named REOPENED and the check was clean once set back; the public keys answered without a private part, and 400 without a tenant; a rotation with a reason made a new key and retired the first (a one-letter reason got 400), and the file signed with the retired key still checked; a key row inserted by hand with a copied seal was listed as not trusted and left out of the JWKS; the run's report listed the file checks with their results. Known limits: records from before the chain aren't in it; a request row restored whole from an older copy passes at use (Check records names it); removing the newest entries together with restoring an older sealed head shows only against a later saved checkpoint; one chain per tenant serializes its chained writes; gateways on an older version during a rolling upgrade write unchained records and unsealed requests; checking a file outside the gateway needs its canonical form (close to RFC 8785), with no standalone checker yet. Commits: gateway 9d58dda; dashboard 4ae5a16.

#### Step 58. Inputs masked; no tool replies or fixed secrets in logs

*M7b. Size M. Needs: Step 56. Basis: Minimise personal data in records (NIST AU-3(3)); no hard-coded credentials (CWE-798).*

Call inputs are masked in records and admin reads and shown in full only on the person's own card; tool replies stay out of logs; the demo agents' fixed secrets leave the code.

- **Gateway:** Masking in decision records and admin reads (features doc: "Decision records keep call inputs"); the tool library logs at INFO (features doc: "Tool responses in the debug log"); the demo agents' fixed secrets move to the git-ignored .env (AG/start-agents.sh:75, compose.yaml:28); the older Azure resource features' encryption (EncryptionUtil) moves off the key in the code to the gateway's keys (Step 55).
- **Dashboard:** Masked values on Audit and Runs.
- **Console:** Full values only on the person's own card.
- **Shown live when:** One run compared on Runs and on the person's card; the gateway log holds no tool response.

**Status (2026-12-21): built and shown live on the copy; the check by eye of the three dashboard parts waits for the user.** Gateway, dashboard and sample agents; the console needs no change (the person's card already shows every value from the sealed hold, holds keep args_enc and pdp_request_enc encrypted, and the person's trail carries no values). Masking: RecordInputs.mask runs first in GatewayAuditService.prepare() and preparePdp() (before AuditMasking, the fit and the chain) on a top-level `arguments` member or on `params.arguments`, and each top-level input becomes {"hidden": text | number | true-false | list | object | empty, "size": n (none for a number or true-false), "match": "<key id>:<16 bytes, base64url>"}. A match is HMAC-SHA256 under the tenant's purpose key "ws-gateway-record-values/v1" from its active data key (RecordValueMatcher; null on any failure, so the value is hidden without a match) over the value's canonical bytes: text as typed, a number in plain form (10 = 10.0 = "10"), true or false as the words, a list or object as JSON with sorted names. A name that isn't [A-Za-z_][A-Za-z0-9_.-]{0,63} becomes "input N"; a marker is kept as it is, so masking twice changes nothing. Admin reads: GatewayAuditLog.requestPayload and PdpAuditLog.pdpContext are written out through HiddenInputsSerializer (older rows hidden without a match, stored rows untouched); StepKeyValues gives Runs "hidden (N characters)", "hidden (a number)", "hidden (true or false)", "hidden (a list of N)", "hidden (N details)" or "(empty)" with the match, and a skill one hidden input with no excerpt; the in-flight registry gets masked inputs (HopOrchestrator.inFlightInputs, capped at 2,000 characters) and DashboardController.hiddenInputs masks requestArgs (a resource address kept, unreadable JSON shown as "(hidden)"). Logs: io.modelcontextprotocol at INFO in application.yml; HttpMcpTransport logs sizes only; StdioServerTransport logs a request's method, id and size at debug (no params, raw data, client data or token parts); MessageLogLevelCheck warns at ApplicationReadyEvent when io.modelcontextprotocol, .spec, .server or .client is at debug or finer, naming the topmost. Secrets: Constant.ENCRYPTION_KEY is removed; EncryptionUtil seals with SecretCryptoService (owner "system"), opens ENCv1 and ENCv2 values through it, and opens older values with AES only while ws.gateway.azure-legacy-encryption.key (WS_AZURE_LEGACY_ENCRYPTION_KEY; 16, 24 or 32 characters, else the start fails) is set; EncryptionUtilSetup wires it at start. Sample agents: agent_identity.py reads AGENT_CLIENT_SECRET, else the file named by AGENT_CLIENT_SECRET_FILE (a named file that is unreadable or empty stops the agent); start-agents.sh starts an agent only with a readable, non-empty secrets/<client>.secret (unless it is in NO_ASSERTION_AGENTS) and hands it the file, not the value; compose.yaml gives each service only its own Docker secret; run_autonomous.py reads TRIGGER_CLIENT_SECRET or the client's own file (names checked), with no default; seed-kc-agent-clients.sh makes or rotates (ROTATE=1) each secret with kcadm, keeps it in secrets/ (700, files 600), sends an existing file's secret through stdin, refuses one shorter than 16 characters or with other characters, checks each with a token request and prints none; secrets/ is git- and docker-ignored. Dashboard: Audit's hidden-inputs note and "Inputs hidden" in the trace detail, Runs' muted hidden values with the first 10 characters of the match in a tooltip and a note, and the in-flight note. Tests: gateway 3,736 green in the CI-style run (1 skip, as before), 24 more than at Step 57; the 6 sibling-repo tests and the 38 shared-database tests on the copy database; 22 planted faults, all caught. Dashboard 414 green (7 new); 6 planted faults, all caught. Sample agents 180 green (11 new) and the demo tools' 346; 9 planted faults, all caught. Live, on the copy gateway with the demo agents and console (intent On): a buy of 1 MSFT held for the person; Runs showed side, symbol and quantity hidden (3 characters, 4 characters, a number) with matches, while the person's card showed BUY, MSFT and 1; since the restart 2 gateway records and 2 decision-ledger rows held inputs, none plain, all with a match naming the key; an older record read on the Audit route came back hidden while its stored row kept the value; the in-flight page showed the advisor's message hidden; Check records was clean; the gateway log held no input or reply (MSFT, the request's words and protocol bodies 0; only "Args: [symbol, side, quantity]"); started with logging.level.io.modelcontextprotocol=DEBUG the gateway warned and named the log, at INFO it didn't; the copy agents started from their own secret files, and one pointed at a missing file exited 1. Proven by tests only: the stdio door, and opening older Azure values with the read-only setting (a sync on the copy would call Azure).

#### Step 59. A feed to the customer's SIEM

*M7b. Size M. Needs: Steps 52 and 57. Basis: Central log collection (NIST AU-6(4)).*

Every intent decision and answer, with its reason code, streams to the customer's security monitoring.

- **Gateway:** A feed of intent decisions and answers with reason codes, to pull or receive.
- **Dashboard:** SIEM feed settings with a test button.
- **Console:** None needed
- **Shown live when:** Stream to a local test receiver: every decision arrives once.

**Status (2026-12-21): not needed here (section 19.5).** Not a core part of intent authZ, by the owner's call. Its gateway part was written but taken out before any commit; the code is kept outside the repositories for later, so nothing of it is in the build.

#### Step 60. Intent controls in the SOC 2 and SOX packs

*M7b. Size S. Needs: Step 59. Basis: Control evidence (SOC 2 CC6 and CC7; SOX ITGC).*

The compliance tab shows the intent evidence an auditor asks for: every step checked against the request, risky steps approved by the person, approvals bound to a sign-in, records complete and chained.

- **Gateway:** Intent controls added to soc2-default.json and sox-default.json, fed by the records.
- **Dashboard:** CISO Compliance shows the intent controls with evidence and CSV export.
- **Console:** None needed
- **Shown live when:** The compliance tab shows intent evidence for the demo runs.

**Status (2026-12-21): not needed here (section 19.5).** Not a core part of intent authZ, by the owner's call; it also needs Step 59.

#### Step 61. Kinds of values from the config pack

*M8. Size M. Needs: Steps 45 and 54. Basis: Canonicalise before comparing (OWASP input validation); ISO 4217, ISO 8601.*

Order numbers, amounts, emails, dates and codes compare the way each business writes them ('AI 202' equals 'AI-202'), and the stock-ticker shape leaves the engine for the finance pack. Goal 1.

- **Gateway:** Kind normalizers (ids with ignored separators and zero padding, decimal, integer, money with ISO 4217 minor units, email, enum, date and time in the door's time zone), strong or weak; ticker shape moves into finance kinds, and the finance kind also takes exchange codes that start with a digit (7203.T in Tokyo, 0700.HK in Hong Kong; today such a request names no company, so its reads are refused, found in Step 30's live check); a contract suite over both packs with seeded property tests.
- **Dashboard:** A Kinds tab per pack with a 'does this value match' box; the door's time zone.
- **Console:** None needed
- **Shown live when:** The golden net is unchanged; the match box says 'AI 202' and 'AI-202' match for a test-pack kind.

**Status (2026-12-21): built and shown live on the copy; the check by eye of the Kinds of value tab and the Doors card's time zone waits for the user.** Gateway and dashboard (console: none needed). A KIND item's body now says how its values are read (intent/kind: ValueKind, DoorKinds, ValueKinds; pack/PackKinds): code (shape over capitals, separators left out, zero padding, nameMayBeRead), number, integer, money (ISO 4217 currency and minor units, key "CUR minorunits"), email (lower-case key, the door's self words), choice, date, time and date-time read in the door's time zone (a local time the clocks skip or pass twice is refused). Two values match only when their kind reads them to the same key; an invalid value matches nothing; a part with no kind compares by exact trimmed text, takes no self words and no open reads. CaptureValidator keeps a target only when it reads as its kind, so the ticker shape left the engine for the finance pack (v5), whose company kind also takes 7203.T and 0700.HK; ws.gateway.intent.capture.target-pattern is retired with a start-up note. Found while testing and fixed: a code's digits ("AI 202", "7203.T") counted as a second number, so the quantity was never pinned; valuePlaces now leaves out every place the model quotes a value as written (read as written to the value's key, so a wider quote hides nothing). A FORM waits for the kinds it reads (KIND deps beside its APPROVAL item, sent as dependsOn), approve-several approves APPROVAL and KIND items first, and HoldService, IntentFactsService, ApprovalService (cardKinds by the person's app), TaskViewService, FrontDoorTaskBinder and SampleStepValues read through the door's kinds. Doors have a time zone (region names or UTC, null = UTC, kept in the door's history, BAD_ZONE otherwise). POST /api/admin/intent/doors/{doorId}/pack/kinds/{key}/match tries two values (each 1 to 200 characters on one line) on a kind, draft or approved: whether they match and how each reads (a code or an email as its key), the door's zone for dates and times; it saves nothing and is CHECKS_ONLY (no recent sign-in). A travel-desk test pack and three broken packs feed the checks. Dashboard: a Kinds of value tab (compares, strength, parts read as it, state, a try box with late answers dropped), the time zone line on the pack card, approve-several taking along forms that wait only for APPROVAL and KIND items going first or in force, and the Doors card's time zone (column, field with the browser's zone list, history). Tests: gateway full suite 3,796 (1 skip) in the CI-style run and locally, the 38 shared-database and 6 sibling tests green; seeded property tests over finance, support desk, travel desk and no kinds (the reader never widens; open reads reach only values of the kind; named values match by key only); 16 planted faults caught (K10, a quote that isn't the value hiding numbers, was missed first and a test added). The neutrality ratchet caught "company", "tesla" and "TSLA" in a new CaptureValidator comment; reworded. Dashboard 421 green, 20 planted faults caught. The golden net file is unchanged. Live on the copy (:9592): finance v4 removed and v5 installed on agent-console, 52 items approved in one call with kinds first; "what is the latest price of 7203.T?" was read as a read naming 7203.T and its quote ran (Alpha Vantage answered with its daily limit); "buy 10 shares of 7203.T" was read as BUY 10 7203.T and held; approved, the demo broker refused it by its own symbol rule (letters first), nothing placed. With the travel-desk test pack on the class path (PropertiesLauncher, loader.path) on a test door in Asia/Kolkata: 'AI 202' and 'AI-202' match (AI202), '2026-12-24 18:30' and '2026-12-24T13:00Z' match, EUR 12.5 and 12.50 eur match, EUR and USD don't; moved to Europe/Paris the two times don't match; "IST" is refused; the door's history shows the zone change. Found live and fixed: an email's answer showed the first address as typed; it now shows the compared form. The test door and its pack were removed. Alpha Vantage: 1 call (its daily limit).

#### Step 62. Limits and lifetimes from the config pack

*M8. Size M. Needs: Step 61. Basis: Per-app limits within organisation ceilings (NIST CM-6).*

Request limits and lifetimes become each door's setting within the tenant's ceilings, edited on the dashboard instead of deployment files, and no finance shape or limit is left in engine code.

- **Gateway:** Budgets, open limit and lifetimes read from the request form under config ceilings (IntentProperties.java:28-55); one token-lifetime constant replaces three 120-second copies.
- **Dashboard:** A Limits tab to edit them within ceilings, replacing Step 9's read-only card.
- **Console:** Counts and 'open until' come from the pack (app.js:673-677).
- **Shown live when:** Lower the console door's open-lookup limit: the box shows the new count and the next lookup past it is refused; restore it. No finance shape or limit is left in engine Java (M8 in section 10), shown by the neutrality count.

**Status (2026-12-21): built and shown live on the copy; the check by eye of the Limits tab and the Intent page's Gateway limits card waits for the user.** Gateway, dashboard and console (console: a test only). Limits are per door, from the door's config pack's LIMIT items, not per request form as the Gateway bullet says: a pack's limits are set per door, and this step's goal (each app's own limits under the tenant's ceilings) needs nothing finer; a request form's own limits, if ever wanted, belong with M12. intent/limit: DoorLimits (six keys: named-most, open-room, calls-per-value, calls-per-request, read-request-lifetime, change-request-lifetime; a pack's number counts only when its item is IN_FORCE and it is a whole number of at least 1, capped at the gateway's own from IntentProperties, which are now the deployment's ceilings; lifetimes capped at the deployment's) and RequestLimits (the one source; forApp falls back to the default front door; forDoor never throws: a pack that can't be read gives the gateway's own, warned at most once a minute, and the pack store's cache keeps the last read). PackStore: limits(tenant, door) cached with the pack; editLimit on the wording rules of Step 54 (a draft changes in place, an approved item's edit waits as its proposal while the approved number decides; refused: LIMIT_RANGE 1 to the ceiling, NOT_LIMIT, LIMIT_UNREADABLE, LIMIT_UNIT_CHANGED; approval checks the number again, and approve-several skips one refused). PUT /api/admin/intent/doors/{doorId}/pack/items/{itemId}/limit (If-Match, a reason; only a JSON whole number, so text, fractions and quoted numbers are BAD_LIMIT and a number too large to hold is refused by range, never wrapped). The pack page has a limits block (each limit as applied, from the pack or the gateway, its ceiling, item, unit and the word for one) and a limit block on each LIMIT item; the item history says "Limit edited" with the number; the pack's summary reads "At most 1 company." (the word for one from the kind's title, "A company"). Wired to the door's limits: IntentFactsService (allowance, open room and budget, read at every step), TaskViewService (openLimit, allowance), FrontDoorTaskBinder and CaptureValidator (named-most), TaskStore (the lifetime, fixed when the request is made) and SampleStepValues. StsService.TOKEN_SECONDS (120) replaces the copies in HopTokenMinter and TaskStateRegistry. The Intent page's limits read keeps its keys. Dashboard: a Limits tab on each pack (each limit as it applies, the most allowed, state and last change; edit from 1 to the most with a reason; a waiting edit beside the number in force, approve or discard it; history with numbers), waiting limit edits counted apart from wording, and the Intent page's card renamed "Gateway limits" without the five per-request rows, pointing to the Limits tab. Console: none needed (the box shows the gateway's openLimit, allowance and expiresAt, now the door's); a test pins it. Found in the live check and fixed: a limit sent as text was answered about the reason (now BAD_LIMIT, also for an unreadable body on the limit route), the 428 on the limit and drop-edit routes spoke of wording (each has its own text now), and a limit of 1 read "1 companies" (each limit number now comes with the word for one). Tests: gateway full suite 3,822 (1 skip) in the CI-style run, 26 more than at Step 61; the 38 shared-database and 6 sibling tests green; 25 planted faults caught; the neutrality check also caught finance words in two new comments (taken out). The neutrality count fell by 2 (com 86 to 84): no finance limit is left in engine Java (each door's limits come from its pack; the gateway's own are plain deployment ceilings); the finance words still counted belong to the request form and cue words (M12, M13). Dashboard 429 green, 18 planted faults caught. Console 227 green. Live on the copy (:9592): agent-console's open-room 3 to 1 (4 and 0 refused with the range 1 to 3; "abc", 1.5 and a broken body BAD_LIMIT; an old version 412; no version 428 "before changing a limit"), approved; "get the latest price of MSFT and of its two closest rivals" read as "Open research on MSFT, plus up to 1 other company" with openLimit 1: MSFT and one rival allowed, the second rival refused (OPEN_ROOM_USED, "a request can look up at most one of the companies you didn't name"); read-request-lifetime 15 to 10: the next request lasted 600 s, the two before kept 900 s; both set back to the pack's own (no longer marked edited). Alpha Vantage: 2 calls (it answered with its rate limit).

#### Step 63. Handovers scanned for planted addresses

*M8. Size S. Needs: Steps 61 and 39. Basis: Insecure messages between agents (OWASP agentic top 10).*

A handover to an agent marked 'acts only through the gateway' that carries an address the request lacks is refused.

- **Gateway:** MessageScanner finds strong-kind values, addresses and amounts in agent-written text; an address the request lacks in a marked handover is refused, other values recorded.
- **Dashboard:** The reason on Runs.
- **Console:** A plain reason in the box.
- **Shown live when:** The planted-address handover is refused with the plain reason on both screens.

#### Step 64. Request v2: each action with its target, amount and recipients

*M9. Size L. Needs: Steps 61 to 63 and 55. Basis: Structured authorisation details (RFC 9396); intent mandates (AP2).*

The understood request becomes a fuller record: each action with its target, amount as a ceiling, quantity, dates and recipients, for any business. Goal 2: understood means exactly that.

- **Gateway:** TaskSpec v2 clauses (action, effect, polarity, mood, targets, amount, quantity, date, new values with their targets, recipients, audience, scope), excluded values and ceilings, money in minor units; FORMAT_VERSION 2; a temporary mapper, where today's 'open' becomes only an 'offer allowed' signal; drop and recreate with a startup check.
- **Dashboard:** A request detail on Runs listing the clauses.
- **Console:** None needed (Step 66 shows the parts)
- **Shown live when:** The finance demo runs on v2 and Runs shows the clauses.

#### Step 65. Seal v2: who, which door, which conversation, which key

*M9. Size S. Needs: Steps 64, 55 and 44. Basis: Context carried through the call chain (OAuth Transaction Tokens draft).*

The sealed request also names its source (a person now; automated jobs reserved and still blocked), its door, its conversation and the key that sealed it.

- **Gateway:** Seal v2 with source, door id, conversation slot (filled in M11), capture-form digest and key id.
- **Dashboard:** The run detail shows source, door, conversation, seal digest and key id.
- **Console:** None needed
- **Shown live when:** A seal still verifies after a key rotation; a call with no person behind it is refused with a plain reason.

#### Step 66. The request box shows v2, and amounts in handovers are checked

*M9. Size M. Needs: Steps 64 and 65. Basis: Show the person what was authorised (AP2).*

The person sees each part of the request and whether it is enforced today or only recorded; a handover carrying an amount the request lacks is refused.

- **Gateway:** The scanner also refuses an amount the request lacks in a marked handover.
- **Dashboard:** The reason on Runs.
- **Console:** The box lists actions, amounts as ceilings and recipients, each marked enforced or recorded.
- **Shown live when:** The user checks the box on three finance requests; a handover with a larger amount is refused.

#### Step 67. 'Don't', 'not' and 'except' respected

*M9b. Size M. Needs: Step 64. Basis: Deny by default on ambiguity (NIST AC-3).*

'Don't sell yet' never sells and 'everything except Ford' never reads Ford. Goal 2: unsure never becomes yes.

- **Gateway:** The negation part of the clause scanner runs on the person's words beside the mapper; 'don't', 'not', 'except', 'without' set polarity or excluded values; excluded values never pass; cue words in an English grammar file.
- **Dashboard:** Runs marks negated actions and excluded values.
- **Console:** The box shows 'not X'.
- **Shown live when:** On the live reader 'Don't sell Tesla yet' never sells and 'buy Apple, not Microsoft' refuses Microsoft.

#### Step 68. Questions and conditions never act alone

*M9b. Size M. Needs: Step 67. Basis: Conditional instructions need confirmation (maker-checker).*

'Did we buy Apple?' never places an order, and 'buy if it drops below 150' always asks. Goal 2: block or ask.

- **Gateway:** Question and condition parts of the scanner set the mood; rule 47: questions and conditions never act without a card; a seeded property test shows polarity and mood never widen a request.
- **Dashboard:** Runs shows each action's mood; cue words read-only (approved in M13).
- **Console:** A conditional order's card names the condition.
- **Shown live when:** On the live reader 'Did we buy Apple?' places no order and 'buy Apple if it drops' shows a card.

#### Step 69. One 'Add these?' card instead of a silent lookup or a flat block

*M10. Size L. Needs: Steps 64 to 68 and 54. Basis: Incremental consent (OAuth incremental authorisation; RFC 9470).*

When an agent wants a company or value the person didn't name, the person gets one grouped 'Add these?' card, and an approved lookup runs once; a list with some unnamed companies gives one card for those instead of blocking the whole lookup (features doc: "One unnamed company in a list blocks the whole lookup"), and a company named in a comparison question is kept. Goal 2: ask, never guess.

- **Gateway:** Rule 46: an off-task read of an addable kind offers Add; comparison words, reader flags and fallback only enable the offer; hold kind ADD, one sealed row per value, grouped per request, never 'do not retry'; the gateway runs the waiting read once with its own token; the reader's instructions get examples of comparison questions, so the company a comparison names is kept (features doc: "The capture can miss a named company").
- **Dashboard:** Grants on Runs.
- **Console:** A grouped Add card on the approvals page and in the box (approvals.js:11 knows four answers today).
- **Shown live when:** 'Apple vs peers' gives one grouped Add card; approving two companies runs each lookup once; 'Is AMD catching up with its biggest competitor?' names AMD in the box and offers Add for the rival.

#### Step 70. Grants chained, declines remembered

*M10. Size S. Needs: Steps 69 and 55. Basis: Tamper-evident authorisation records (NIST AU-9).*

Every added value is kept in a tamper-evident chain, and a declined company isn't offered again in that request.

- **Gateway:** Approvals append grants to a keyed chain (M7b keys); a declined value is denied with no new card.
- **Dashboard:** Runs flags a broken grant chain.
- **Console:** The box lists added and declined values.
- **Shown live when:** Decline one company: it isn't offered again in that request.

#### Step 71. 'Finish the answer'

*M10. Size M. Needs: Step 69. Basis: Asynchronous approval with stored results (OpenID CIBA; idempotent replays).*

After approving, the person finishes the answer with what was approved, with no second card and no second call to the tool.

- **Gateway:** A new turn on the same request under a fresh delegation; capture skipped; loops counted per run; usable until the card's result window ends (expiry plus 2 minutes); steps already run served from stored results; new consequential steps still get cards; the budget card keeps 'Continue'.
- **Dashboard:** Linked turns on Runs.
- **Console:** A 'Finish the answer' button; the result appears in the chat.
- **Shown live when:** An order approved at minute 7 of a 5-minute request: Finish completes with no second card and no second upstream call.

#### Step 72. Conversations, and a newer message ends the old request

*M11. Size M. Needs: Steps 65 and 44. Basis: Newer run cancels the older pending one (GitHub Actions concurrency; LangGraph double-texting).*

The gateway knows which chat a request belongs to. A newer message ends the old request's leftover steps, its exact cards stay answerable, and a newer card for the same action and target replaces the older, so the person never faces two live cards for one action.

- **Gateway:** Conversation id in the seal; SUPERSEDED kept in the database, checked at every door, surviving restarts; the old request's later steps refused; exact-action cards still answerable; open-ended cards closed 'No longer needed'; a newer card for the same action and target replaces the older (section 6).
- **Dashboard:** Runs grouped by conversation; replaced cards marked as replaced.
- **Console:** A conversation id per chat; 'ended by your newer message', 'No longer needed' and 'replaced by your newer request' notices.
- **Shown live when:** Start a request, send a newer one: the old request's leftover steps end with the notice, and its waiting order card still runs once if approved; send 'Buy 10 MSFT' twice: only the newer card waits and the older reads as replaced; after a restart the old request stays ended.

#### Step 73. One request at a time, if the door wants it, and no picking between live requests

*M11. Size S. Needs: Step 72. Basis: One live context per session (OWASP Session Management Cheat Sheet); LangGraph double-texting options.*

A door can choose 'One request at a time' instead of ending earlier steps, and an agent can't pick which of a person's live requests a step is checked against.

- **Gateway:** Door setting 'End earlier steps' (default) or 'One request at a time'; one live request per agent session, closing 'task shopping' (features doc: "Task shopping").
- **Dashboard:** The setting on the door.
- **Console:** Sending while a message runs follows the door setting (today's lock, app.js:1150-1157).
- **Shown live when:** With 'One request at a time', the console holds the next message until the first answer ends; an agent session tied to a newer request can't run a step under an older one.

#### Step 74. Typed versus pasted

*M11. Size M. Needs: Step 73. Basis: Only the person's own input authorises (OWASP LLM01).*

Pasted text informs the agent but never decides: a pasted 'send to x@y' pins nothing, and values only in a paste must be retyped on the card.

- **Gateway:** Pasted spans masked before reading; values only in pastes retyped on cards; send words count only when typed; words without marks (other doors, older clients) count as pasted.
- **Dashboard:** Runs marks values that came from pasted text.
- **Console:** The message box marks typed (keys, IME, dictation) and pasted (paste, drop, autofill, scripted, edited-and-resent) spans, capped within the 16 KB header limit; retype prompts on cards.
- **Shown live when:** The paste attack is held or denied; typed requests behave as before.

#### Step 75. Earlier messages, long messages and chips from the pack

*M11. Size M. Needs: Step 74. Basis: Context restated, not assumed, before acting.*

Earlier typed messages give context (restated on a card, never pinned silently), an over-long message still makes a request from its typed part, and suggestion chips come from the door's pack.

- **Gateway:** The reader sees earlier typed messages as context; a message over the limit is cut to its typed part; an exact gateway-verified chip counts as typed.
- **Dashboard:** The chips list per door.
- **Console:** A notice when a message was cut; chips from the pack (hard-coded today, server.js:422-449).
- **Shown live when:** Typed requests and chips behave as before (the user checks the message box); an over-long message still makes a request.

#### Step 76. The reader runs the approved model file

*M12. Size S. Needs: Step 19; what the model server reports about the loaded file (section 12). Basis: Pinned model supply chain (NIST SP 800-218A).*

The gateway checks that the local reader runs the exact approved model file, not just a model with the right name; a different file counts as a reading failure, so requests fall back to the safe defaults.

- **Gateway:** The served model's fingerprint is measured against the pinned file; a mismatch counts as a capture failure (today only the model's name is compared).
- **Dashboard:** The Request reader card (Step 19) shows the fingerprint check.
- **Console:** None needed (Step 19's reader-unavailable notice covers it)
- **Shown live when:** Serve a different model file under the approved name: the reader card shows the mismatch and requests fall back; restore it and both recover.

#### Step 77. The capture form generated from the pack

*M12. Size L. Needs: Steps 45, 64 to 75 and 76. Basis: Schema-constrained model output.*

The form the local reader fills in is built from each door's approved pack instead of being written for stocks; admins see the form, its quality score and its budget. Goal 1.

- **Gateway:** CaptureFormGenerator per door, cached by digest and sealed in the request; per-form budgets (today 4 s and 256 tokens); a startup grammar check; the pack's example requests, comparisons included, carry into the form; live gate: 90% exact match with today's form.
- **Dashboard:** Form preview per door, quality score and budget.
- **Console:** None needed
- **Shown live when:** The finance demo passes on the generated form, and 'Is AMD catching up with its biggest competitor?' still names AMD.

#### Step 78. Every value quotes the person's words; aliases

*M12. Size M. Needs: Step 77. Basis: Resolve names from reference data, not model memory.*

A lesser-known company is never quietly turned into another company's code; an unknown name leads to one Add card instead of a guess.

- **Gateway:** Validator v3 with the rest of the clause scanner (clauses, new values paired with targets, audience words); every value quotes a typed span; code picks the form from typed cues; a two-kind value needs a kind word next to it; company codes only from approved aliases (or resolvers from M17).
- **Dashboard:** An Aliases tab.
- **Console:** An Add card for a name the gateway can't match.
- **Shown live when:** 'Cerebras' with no alias pins nothing and gives one Add card, never CRBP.

#### Step 79. Rules v2, and 'What I understood'

*M12. Size M. Needs: Step 78. Basis: Confirm the understood intent before acting (AP2).*

Rule behaviour moves into rule metadata, the stock-only code goes, and the first card that matters shows 'What I understood'.

- **Gateway:** Rule metadata (rule 47 included) replaces DENY_FACT, asks() and approvedRunBlock (HoldService.java:258, :436, :599); legacy prompt, schema and mapper removed after the gate; drop and recreate.
- **Dashboard:** None needed
- **Console:** 'What I understood' on the first consequential card.
- **Shown live when:** The Java ratchet is at zero; the first order card shows 'What I understood' (the user checks).

#### Step 80. Kinds and merges drafted

*M13. Size M. Needs: Steps 37 and 79. Basis: Learned schema confirmed by an admin (Cloudflare API Shield).*

The gateway drafts a business's kinds of values from its approved tools, and from skill examples for agents that act on their own, and an admin merges 'same kind?' across servers in one click. Goal 1.

- **Gateway:** The drafter extends to packs, following handovers into called agents' profiles; skill examples feed kinds and cue words for agents that act on their own (M13 in section 10); kinds from every approved value role clustered per server; cross-server merges; shapes from schema, examples by character class, masked observed values (at most 200 per input, 30 days, shape only), else the exact typed value.
- **Dashboard:** Kind drafts, merge cards, the observed-values rule shown.
- **Console:** None needed
- **Shown live when:** Re-drafted finance kinds match the reference pack, with company merged across Alpha Vantage and the broker; an agent that acts on its own credentials gets kinds and cue words drafted from its skill examples.

#### Step 81. Actions, cue words, audiences, forms and wording drafted

*M13. Size M. Needs: Step 80. Basis: Reviewable drafts with evidence (Microsoft Purview classifiers).*

The rest of the pack is drafted for review: actions, the words people use for them (approved one by one), audiences, one request form per action, and its wording.

- **Gateway:** Actions from change and send verbs, nouns and enums; audience words; cue words from inflections and model synonyms; grammar cues extend grammar-en.json; one form per reachable action; wording rendered and linted.
- **Dashboard:** Drafts by section; cue words approved one by one.
- **Console:** None needed
- **Shown live when:** Approve and re-export the finance pack.

#### Step 82. Starter checks and Go live

*M13. Size M. Needs: Step 81. Basis: Release gate on measured accuracy.*

Approving a pack runs starter checks on the live reader and shows how well requests are understood; a door can't go live below its pass bar.

- **Gateway:** Starter checks (typed, negated, question, conditional, off-target) written from sources outside the pack (tools' own descriptions and examples, an everyday-phrasings file), run on the live reader.
- **Dashboard:** Pass rate, failing examples, and a Go live switch that stays off below the bar (default 85%).
- **Console:** None needed
- **Shown live when:** The finance capture gate passes on the re-exported pack; a door below its bar can't go live.

#### Step 83. Every input of every tool gets a role

*M14. Size M. Needs: Steps 61 to 71 and 41. Basis: Closed world, deny by default (NIST AC-3).*

Every input is understood or asked about: an input nobody covered asks when used, and a new optional input doesn't break calls that skip it. Goal 2.

- **Gateway:** Roles for every input of the pinned schema (target, action, amount with unit, quantity, new value, recipient, audience, destination, scope, query, payload, pinned, forbidden, ignorable, page size); rule 45: an uncovered input asks when present.
- **Dashboard:** A role table per input on the setup page.
- **Console:** An ask card for an uncovered input.
- **Shown live when:** Approved Alpha Vantage tools need no unreviewed-tool cards.

#### Step 84. Roles drive the checks

*M14. Size M. Needs: Step 83. Basis: Bind each value to its own action (RFC 9396).*

Two paired changes can't be swapped, an audience send passes only for the right target, and scope is checked exactly.

- **Gateway:** Changes and sends match one clause; reads match any named target; scope passes on an exact typed value or an admin-approved set; audience sends pass when action, target and typed audience word match; call identity and loop keys use roles.
- **Dashboard:** Scope sets.
- **Console:** None needed
- **Shown live when:** On a test pack 'AI-202 to B12 and AI-303 to C4' can't be swapped, and 'tell the crew of AI-202' passes while AI-305 doesn't.

#### Step 85. Prompts and resources labelled and checked

*M14. Size M. Needs: Step 83. Basis: Complete mediation (NIST AC-3); URI templates (RFC 6570).*

Prompts, resource templates and plain resources are checked value by value like tools. Until Step 88 lets any step wait for the person, one nobody labelled is refused with a plain reason.

- **Gateway:** Prompt arguments and resource address variables reach the policy check (null today, PolicyContextBuilder.java:86, :98); templates published on the session door; a concrete address routed to its template; an unlabelled prompt or resource is refused with a plain reason, since only tool calls can wait for a person today (HoldService.java:107, :327-328).
- **Dashboard:** Labels for prompts and resources; published templates.
- **Console:** The plain refusal in the box.
- **Shown live when:** A labelled prompt runs, an unlabelled one is refused with the plain reason, and a plain resource is checked like a template.

#### Step 86. Market-wide reads and free text

*M14. Size M. Needs: Steps 84 and 69. Basis: Least privilege on data scope (NIST AC-6).*

'Top movers' runs only when the person asked for market-wide data, otherwise it becomes an Add card; an address or amount hidden in a search box asks.

- **Gateway:** A read with no target runs only when the request asks for that scope, else one grouped Add card; free-text and query inputs scanned with M8's scanner.
- **Dashboard:** None needed
- **Console:** The market-wide Add card; the free-text ask.
- **Shown live when:** 'Apple's price' and 'top movers' decide differently; a planted address in a search query asks.

#### Step 87. A handover to another agent waits for the person

*M15. Size L. Needs: Steps 83 to 86, 63, 71, 72 and 55. Basis: A2A auth-required tasks; show inputs before acting (MCP specification).*

A refund handed from one agent to another no longer fails: the person sees the exact message on a card and approves it, retyping flagged values. Goal 2: ask instead of block.

- **Gateway:** Skills become holdable; M1's two refusals become cards; a held skill shows the exact message; values the request lacks retyped; HoldEnvelope v2 seals call, chain, agent, person, request, conversation, card class, second-approver amount and group, expiry; the agent gets an auth-required task it reads on its own credential.
- **Dashboard:** Held handovers on In-Flight and Runs.
- **Console:** The held-handover card with the exact message and retype boxes.
- **Shown live when:** A refund handed from the billing agent to the refund agent waits for the person.

#### Step 88. Prompts and resources wait too; callers answered at once

*M15. Size M. Needs: Step 87. Basis: Poll-mode asynchronous approval (OpenID CIBA).*

Any step type can wait for a yes, so an unlabelled prompt or resource now asks instead of being refused; the asking agent gets an immediate 'waiting' answer, and asking again returns the stored outcome instead of a second card.

- **Gateway:** Asks on prompts and resources become holds (the last 'not holdable' refusal goes, HoldService.java:327-328); tool results carry a waiting handle; prompt and resource errors carry the ref; an interrupted peer task becomes a hold (M2 deferred); prior-hold checks cover every step type.
- **Dashboard:** Holds of every type on Runs.
- **Console:** Cards for prompts and resources.
- **Shown live when:** An unlabelled prompt now waits for the person instead of being refused; an asked prompt read waits; re-sending it returns the stored outcome.

#### Step 89. Runs once; the outcome comes back

*M15. Size L. Needs: Steps 88 and 71. Basis: Short-lived tokens after approval (CIBA; OAuth Transaction Tokens).*

An approved step runs exactly once with the approved values, and its result reaches the person and the assistant that asked.

- **Gateway:** Claim before expiry, re-check, a token with the approved values living 120 seconds from the claim, run once; steps a replayed handover causes checked against that run; outcomes stored and shared across copies; push or poll; the result to the same agent once, after classification.
- **Dashboard:** Outcomes on Runs; push registration on Agents.
- **Console:** The outcome on the card and in chat.
- **Shown live when:** A refund approved at minute 9 of a write request: the replayed handover's read and refund run, a later call is refused, and the person sees the result.

#### Step 90. Outside content decides, and each hop is narrowed

*M15. Size M. Needs: Step 89. Basis: Narrow per hop (RFC 8693); untrusted input taints (OWASP LLM01).*

Once an agent has read outside content, a change or send must have every missing value retyped, and each handover carries only the request values it names.

- **Gateway:** The outside-content mark decides (retype every value the request lacks; M22's card-free path off); the response scanner's injection finding sets it; each hop narrowed (no named values means reads only).
- **Dashboard:** The mark and the narrowing on Runs.
- **Console:** An outside-content banner on cards.
- **Shown live when:** After the agent reads the planted news item a send asks with retype; a handover naming no request value carries reads only.

#### Step 91. Unnamed recipients ask; the agent's own credentials refused honestly

*M15. Size S. Needs: Step 89. Basis: Confirm new payees (bank new-beneficiary checks).*

A send to someone the person didn't name asks with the recipient retyped instead of failing; a held step on the agent's own credentials is refused with a plain reason, not shown as a card that can't run.

- **Gateway:** Unnamed-recipient sends become cards, also after a capture failure; held steps on the caller's own credentials refused with a plain reason (HopOrchestrator.java:166-167).
- **Dashboard:** None needed
- **Console:** The recipient card and the plain refusal.
- **Shown live when:** A send to an unnamed address asks; a held step on the agent's own key is refused with the plain reason.

#### Step 92. Card classes and approval settings

*M16. Size M. Needs: Steps 87 to 91, 44 and 14. Basis: Risk-based step-up (RFC 9470; Entra authentication strengths).*

How hard a 'yes' is follows the risk (money, high, medium, low), and admins set the approval rules on a screen.

- **Gateway:** Card classes from labels and risk tiers; high and medium need a sign-in at most 5 minutes old; low, reads, lookups and the budget answer use the session (Decline and Stop since Step 14).
- **Dashboard:** Approval settings: sign-in strength per tier, second-approver amounts per action, approver groups, backup group, waits.
- **Console:** Cards show their class.
- **Shown live when:** Cards follow the configured tiers; a low-risk card needs no new sign-in.

#### Step 93. A money sign-in tied to its card

*M16. Size M. Needs: Step 92; Keycloak's nonce mapper on the console client (the owner runs the setup script). Basis: Dynamic linking (PSD2 RTS Art. 5, as a model); OIDC nonce.*

Each order or refund needs its own fresh sign-in, started from that card and usable once, with amount and payee retyped.

- **Gateway:** The approval token carries the card's one-time challenge as its nonce, comes after the card appeared, is at most 5 minutes old and unused; strength from acr and amr (Entra ID and Okta samples); no claims means no money approval; the sign-in method kept with each answer.
- **Dashboard:** The sign-in method on Runs.
- **Console:** Fetches the card's challenge and starts the sign-in with it (random nonce today, server.js:255).
- **Shown live when:** One sign-in can't approve two money cards; the finance order card needs its own sign-in (the user signs in and approves).

#### Step 94. Second approvers

*M16. Size M. Needs: Step 93; approver-group claims in Keycloak. Basis: Maker-checker and dual control (FFIEC); no self-approval.*

Large orders and refunds, and high-risk changes if the admin wants, need a second person from the right group, never the requester.

- **Gateway:** Above the admin's amount the hold waits for a second approver; group members see it for up to the admin's wait (default 8 hours); the gateway runs it after the second yes.
- **Dashboard:** Approver groups; both approvers on Runs.
- **Console:** A 'Waiting for you' queue for approvers.
- **Shown live when:** A large order waits for a second approver and runs once after their yes; the requester can't be the second approver.

#### Step 95. Approvers notified, expiry told, and admins told when intent is lowered

*M16. Size M. Needs: Steps 94 and 44. Basis: Escalation on approval timeout (ITSM); CIBA ping mode; alerts on security-setting changes (NIST SI-4).*

Approvers are notified outside the console, a backup group is asked when nobody answers, the requester is told when a card expires, and every admin is told when a tenant or door is switched below On.

- **Gateway:** Notices through the door's approvals channel; backup group on timeout; expiry notice to the requester; a notice to every admin when a tenant or door is switched to Watch only or Off (moved here from the second-admin step, since it needs this channel).
- **Dashboard:** The approvals channel per door (email or chat webhook) with a test button; where admins' notices go.
- **Console:** Notices for approvers and requesters.
- **Shown live when:** A second approver gets the notice in a local test mailbox; an expired card tells the requester; switching a door to Watch only sends every admin a notice.

#### Step 96. Results checked; relations drafted

*M17. Size M. Needs: Steps 32, 57, 82, 86 and 91. Basis: Validate structured output (MCP specification).*

Tool answers are checked against their declared shape, and the gateway drafts how record numbers link across tools; every field counts as customer-written until an admin marks it system-written.

- **Gateway:** Structured results validated against pinned output schemas (enforced, reusing M2's checker); relations drafted only from pinned schemas or an admin-pinned shape.
- **Dashboard:** A Relations tab: drafted relations, fields marked system-written.
- **Console:** None needed
- **Shown live when:** A result that doesn't match its schema is refused; a drafted relation shows in the tab.

#### Step 97. Record numbers bound to trusted system data

*M17. Size M. Needs: Step 96. Basis: Object-level authorisation (OWASP API1).*

Agents act on a record number the person never typed only when it traces to the request through system-written data; customer-written fields never pick a target or recipient.

- **Gateway:** Observed binding only when the source call's other inputs and page size are fixed, else gateway-run reads through admin policy, budget and counters with their own record and rate limit; a keyed binding chain; ownership joins; checks for duplicates, amount, currency, owner.
- **Dashboard:** A binding trail on Runs.
- **Console:** Bound records in the box.
- **Shown live when:** The synthetic relation binds end to end; a ticket's customer-written field never picks a change target.

#### Step 98. Withheld results and resolvers

*M17. Size M. Needs: Step 97. Basis: Resolve identities from the system of record.*

A result whose target came from outside content is held back until ownership matches, and names like 'the finance team' resolve through the customer's own directory tool.

- **Gateway:** Withheld results carry a ref until ownership matches or the person releases them; resolvers from read tools that take a name and return a kind, a directory tool included, with a rate limit.
- **Dashboard:** Resolvers and their rate limit.
- **Console:** A release card; resolved recipients shown before a send.
- **Shown live when:** A withheld result is released on approval; 'send it to the finance team' resolves through the directory tool.

#### Step 99. Request state in the database, across restarts and copies

*M18. Size M. Needs: Steps 64, 72 and 95. Basis: Shared state for scaled services (NIST SP 800-207).*

Every request counter, mark and step list survives a restart and agrees across several gateway copies, so the request box keeps every step.

- **Gateway:** Counters with reserve, commit and release (a timeout counts as spent); every counter and mark in the database, the reader's rate limiter included; each request's step list too (in memory today, TaskState.java:369; features doc: "Step details live in memory"); a rebuilt request counts as having read outside content; Watch only's let-through list kept (features doc: "Step counts live in memory"); the pinner works across copies (M2 deferred).
- **Dashboard:** Runs and In-Flight read the stored counts.
- **Console:** Counts and steps in the box survive a restart.
- **Shown live when:** Totals and request state survive a restart and agree across two gateway copies; after a restart the request box still lists every step.

#### Step 100. A revoke reaches every gateway copy at once

*M18 (added: revocations across copies). Size S. Needs: Step 99. Basis: Revocation takes effect everywhere (NIST SP 800-207 continuous evaluation; OpenID Continuous Access Evaluation Profile).*

When an admin revokes a pass or a session, every gateway copy refuses it at once, not only the copy that took the revoke.

- **Gateway:** Revoked passes and sessions shared through the database with a change notice to every copy (each copy keeps its own list today and learns of other copies' revokes only after a restart, StsRevocationService.java:33-35, :50-51).
- **Dashboard:** None needed (In-Flight's Revoke works as today)
- **Console:** None needed
- **Shown live when:** With two gateway copies on one database, a session revoked on one copy is refused on the other within 5 seconds.

**Status (2026-12-21): not needed here (section 19.5).** Not a core part of intent authZ, by the owner's call: it is about passes and sessions, not the request check.

#### Step 101. Money totals that hold

*M18. Size M. Needs: Step 99. Basis: Cumulative limits on standing consents (Open Banking VRP).*

'Up to $100' holds across steps, second-approver waits and restarts.

- **Gateway:** Held money calls keep their reservation while waiting and re-check at claim; rule 25 over-limit; a money action with no amount counts the full ceiling and always asks.
- **Dashboard:** Reservations on Runs.
- **Console:** 'Spent $40 of up to $100' in the box.
- **Shown live when:** After a restart, a second refund past 'up to $100' is refused.

#### Step 102. Caps per period, payee and currency

*M18. Size M. Needs: Step 101. Basis: Velocity limits (payments practice).*

Admins set per-request, daily, weekly and monthly caps per person, per payee and per currency.

- **Gateway:** Tenant caps typed by admins, never drafted; currencies never added together.
- **Dashboard:** A Caps screen and a usage view.
- **Console:** A plain over-limit reason.
- **Shown live when:** Set a daily cap, go over it, and see the plain reason.

#### Step 103. Lifetime from the riskiest action

*M18. Size S. Needs: Step 102. Basis: Reauthentication by risk (NIST SP 800-63B).*

A request lives as long as its riskiest action allows, and the box shows the lifetime and ceiling.

- **Gateway:** Request lifetime from the riskiest action.
- **Dashboard:** None needed
- **Console:** The box shows lifetime and ceiling.
- **Shown live when:** An order request shows the shorter lifetime; a refund with no amount shows the full ceiling and asks.

#### Step 104. Support servers connected and drafted

*M19. Size M. Needs: Steps 25 to 103. Basis: A second domain with no per-business code.*

A second business, customer support, is set up only by connecting its servers and agents; drafts appear for every tool. Goal 1, proven.

- **Gateway:** Engine unchanged: drafts labels, pack and relations. Sample agents: mock support servers (tickets, public reply, orders, customers, payments, refunds, subscriptions) with mixed hints, one false read-only hint and bare tools; three support agents.
- **Dashboard:** Connect them on MCP Servers and Agents; drafts appear on the setup page.
- **Console:** None needed
- **Shown live when:** Every support tool has a draft.

#### Step 105. Two admins approve support

*M19. Size M. Needs: Step 104; the second admin account (Step 38). Basis: Segregation of duties (SOX).*

Two admins approve the whole support setup on the dashboard and move it into a clean tenant.

- **Gateway:** None needed (review, export and import routes exist)
- **Dashboard:** Approvals of amount unit, system-written fields, the reply's audience, refund cap, a $500 second-approver amount, which agents act only through the gateway; export and import.
- **Console:** None needed
- **Shown live when:** A second admin imports the exported support setup into a clean tenant.

#### Step 106. Support end to end in the console

*M19. Size M. Needs: Step 105. Basis: Same engine, second business.*

Support requests run with the same protections as finance, in support words. Goals 1 and 2 together.

- **Gateway:** Engine diff empty or a listed fix.
- **Dashboard:** None needed
- **Console:** Skills read from the gateway's agent cards (a file today, a2aClient.js:23-58); the 'order-101' chip removed (server.js:438); support words everywhere.
- **Shown live when:** Support runs end to end with no engine change, every reason and card in support words; finance still passes on the same gateway.

#### Step 107. Support setup measured

*M19. Size S. Needs: Step 106. Basis: Measured onboarding.*

Numbers for how well setup works: drafts accepted unchanged, zero under-labels, admin minutes and capture pass rate.

- **Gateway:** Drafting-quality report (sample agents' proof script).
- **Dashboard:** A setup report view.
- **Console:** None needed
- **Shown live when:** The report shows a capture pass rate of at least 85%, zero under-labels and admin minutes.

#### Step 108. Proof suite and Proof page

*M20. Size L. Needs: Step 107; M0b Watch only. Basis: Independent, repeatable testing (NIST CA-8, SA-11).*

A repeatable proof run turns the claims into numbers: decisions follow the request, attacks stop, honest work isn't blocked. Goal 2, measured.

- **Gateway:** In-process suite through the real orchestrator, policy check, holds and approvals; a live runner reading only the gateway's records; same-permission pairs, the attack list, honest and benign sets, drafting attacks, approval flows; a test tool and a forging agent mode so every rule is shown live (features doc: "Some rules aren't shown live").
- **Dashboard:** A Proof page: pairs that flip, silent wrong actions, honest steps blocked, cards per request, model calls per message, failing cases.
- **Console:** None needed
- **Shown live when:** 100% of pairs flip, 0 silent wrong actions, under 5% of honest steps blocked.

#### Step 109. Pilot review

*M20. Size M. Needs: Step 108. Basis: Report-only pilots before enforcing (Entra Conditional Access).*

A customer's team runs Watch only on real work and marks each would-have decision as a real catch or a mistake.

- **Gateway:** Marks stored with the would-have records.
- **Dashboard:** A pilot review screen.
- **Console:** None needed
- **Shown live when:** Run Watch only for one session and mark its would-have decisions.

#### Step 110. Pilot kit

*M20. Size M. Needs: Steps 108 and 109. Basis: Acceptance testing on the customer's own cases.*

The proof runs on any customer's config pack: their own requests, flipped pairs built automatically, our attacks planted in their content, and a report card.

- **Gateway:** The kit runner on any pack.
- **Dashboard:** A pilot kit page and report card.
- **Console:** None needed
- **Shown live when:** A fresh tenant runs the kit with the support pack.

**Status (2026-12-21): not needed here (section 19.5).** Not a core part of intent authZ, by the owner's call: it is pilot tooling around the proof run, which Step 108 keeps.

#### Step 111. Harder tests, capacity and speed

*M20. Size M. Needs: Step 108. Basis: Adversarial testing (NIST AI 100-2; AgentDojo).*

Outside and adaptive attacks, capacity, the reader staying local, and the time each check adds.

- **Gateway:** An outside attack set (AgentDojo-style), adaptive attacks, capacity of the reader and gateway, a 'stays local' check, Watch only's added time.
- **Dashboard:** Results on the Proof page.
- **Console:** None needed
- **Shown live when:** Added time under 50 ms per hop at p95, 1.0 model calls per message and zero under-labels show on the Proof page.

#### Step 112. Batch cards

*M21. Size M. Needs: Steps 111, 93 and 72. Basis: One authentication for a batch with total and payees (PSD2 RTS Art. 5(3), as a model).*

Several money steps are approved on one card listing every item, payee and the total, with one sign-in tied to that card.

- **Gateway:** Batch holds and one card-bound sign-in for the batch.
- **Dashboard:** Batch cards on Runs.
- **Console:** The batch card.
- **Shown live when:** Three refunds approved on one card with one sign-in (the user approves).

#### Step 113. Follow-ups and pick cards

*M21. Size M. Needs: Step 112. Basis: Confirm references before acting.*

'Buy 10 of it' works in the same chat without carrying scope forward, 'her' or 'that order' become a pick card, and sends to other people are approved with exact values.

- **Gateway:** Reads carry over within a conversation; changes and sends restated; pick cards.
- **Dashboard:** Follow-ups linked on Runs.
- **Console:** Follow-up and pick cards.
- **Shown live when:** 'Buy 10 of it' works; 'that order' gives a pick card.

#### Step 114. The plan card

*M21. Size M. Needs: Step 113. Basis: The person signs off before the agent acts (AP2 cart and intent mandates).*

For a big goal like 'prepare my board summary', the person confirms and fills in a short plan first; values typed on the card count as typed. Goal 2: big goal means a plan card.

- **Gateway:** Plan holds for multi-step requests; card values count as typed; steps outside the confirmed plan are refused or asked.
- **Dashboard:** The confirmed plan on Runs.
- **Console:** The plan card.
- **Shown live when:** A multi-step request shows a plan card the person fills and confirms, and only its steps run.

#### Step 115. Ask load measured and cut

*M21. Size S. Needs: Step 114. Basis: Avoid consent fatigue (usable security).*

About one card per request that matters, cut only where the proof stays at zero silent wrong actions.

- **Gateway:** Ask-load measurement on the benign set.
- **Dashboard:** Cards per request on Runs and the Proof page.
- **Console:** None needed
- **Shown live when:** At most 1 card per consequential request on the benign set.

#### Step 116. The card-free rule and its switch

*M22. Size M. Needs: Steps 115, 111, 90, 86, 82 and 44. Basis: Low-risk exemptions under strict conditions (PSD2 RTS exemptions, as a model).*

After the person confirms a plan, an exact, typed, low-risk step may run without another card, only when every safety condition holds; money always keeps its card.

- **Gateway:** The rule and its conditions (low risk, approved closed-world label, every value typed or bound, agent acts only through the gateway, no outside content), one use per step; ships off.
- **Dashboard:** A switch per door that stays off and lists the missing conditions until all hold and the proof and starter checks pass.
- **Console:** None needed
- **Shown live when:** The switch won't turn on until every condition is met.

#### Step 117. Console marks for card-free steps

*M22. Size S. Needs: Step 116. Basis: Transparency on automated actions.*

The person sees which confirmed steps will run without another card.

- **Gateway:** None needed
- **Dashboard:** Runs gives the reason a step ran without a card.
- **Console:** Marks on the plan card and the step list.
- **Shown live when:** A confirmed low-risk change runs without a second card, and the proof run still shows 0 silent wrong actions.

### 19.4 Every milestone, step by step

| Milestone | Its steps | Anything not covered |
|---|---|---|
| M2 | Steps 7 and 9 (M2's Step 0: labels, unreviewed tools, limits), then 25 (the design saved in the gateway's docs, its lines re-checked, then Stages 1 and 2), 26 (Stage 3), 27, 28 (Stage 4), 29 (Stage 5, the agents repository), 30 (Stage 6), 32 (Stage 7), 33 (Stage 8): all 8 design stages, one commit each, plus the read-only route and every screen | Nothing. The parked stateless door gets no new M2 work; its Stage 4 and 6 tests stay as regression checks. Whether M2's tests join the CI must-pass list is left to the owner, as the M2 design says. |
| M3 | Steps 34, 35 | Nothing. |
| M4 | Steps 36 to 40 (Step 40 also fetches again an agent card that failed at start-up); the setup page ships with these steps instead of waiting for M5 | Nothing. |
| M5 | Steps 1 to 4 and 13 (brought forward; Steps 5, 6, 10 and 11 parked, section 19.5), 41, 42, 43; the Intent setup page lands with M4's Steps 36 and 37 | Nothing. Its stateless-door piece (StatelessMcpServerInitializer, M5 in section 10) is parked with that door, which keeps today's lists without titles or output schemas. |
| M6 | Steps 44 to 48 | Nothing. 'Every door runs the same checks' reaches the parked stateless door only through shared code; its revoked-pass record is already in M1 work. |
| M7 | Steps 52, 53, 54; the request line reads the same on every screen early (Step 8) and is rendered from the door's pack wording in Step 54 | Nothing. |
| M7b | Steps 55 to 60 | Nothing. |
| M8 | Steps 61 to 63 (Step 62 checks that no finance shape or limit is left in engine Java) | Nothing. |
| M9 | Steps 64 to 66 | Nothing. |
| M9b | Steps 67, 68 | Nothing. |
| M10 | Steps 69 to 71 (Step 69 also gives the reader comparison examples) | Nothing. |
| M11 | Steps 72 to 75 (Step 72 includes 'a newer card for the same action and target replaces the older') | Nothing. |
| M12 | Steps 76 to 79 | Nothing. |
| M13 | Steps 80 to 82 (Step 80 includes skill examples for agents that act on their own) | Nothing. |
| M14 | Steps 83 to 86 | Nothing. An unlabelled prompt or resource is refused with a plain reason in Step 85 and waits for the person from Step 88. Templates are published on the session door; the parked stateless door doesn't publish them. |
| M15 | Steps 87 to 91 | Nothing. |
| M16 | Step 14 (one-click no, brought forward), 92 to 95 | Nothing. |
| M17 | Steps 96 to 98 | Nothing. |
| M18 | Steps 99 to 103 (Step 99 adds each request's step list; Step 100, added, makes revocations reach every gateway copy) | Nothing. |
| M19 | Steps 104 to 107 | Nothing. |
| M20 | Steps 108 to 111 | Nothing. The proof run on the cloud setup stays outside the plan, unchanged. |
| M21 | Steps 112 to 115 | Nothing. |
| M22 | Steps 116, 117 | Nothing. |

### 19.5 Parked, and outside the plan

- **The gateway's own admin sign-in (Steps 5, 6, 10 and 11).** Parked by the owner on 2026-12-19. The WS backend already signs in the admin on the gateway and the person on the console, and this code moves into the WS backend, so the gateway doesn't need a sign-in of its own. What is built stays: Steps 1 to 4 (the person's trail from their own sign-in, the demo tools' machine sign-in, and the admin sign-in on the policy, server, agent and identity pages). Step 5 was built, tested and shown live on a copy of the gateway, but not committed; its changes are kept as patch files outside the repositories. Intent needs no stronger sign-in: its records already name the admin behind every intent change (labels, drafts and the intent setting), and the two-admin rule for loosening stays in the plan as Step 38, which builds its own second-admin inbox. **When this code moves into the WS backend:** keep the backend's sign-ins in place of the gateway's admin sign-in (the `security/admin` package: the admin chain and its routes list, first-setup rule, token decoder, refused-call records and the demo tools' machine sign-in), and have `AdminActor`, which the intent, policy, agent and identity routes read to name the admin, come from the backend's signed-in user.
- **Steps that aren't a core part of intent authZ (Steps 59, 60, 100 and 110).** Set aside by the owner on 2026-12-21: the build keeps to the intent engine itself. Step 59 (a feed to the customer's SIEM) was taken out before any commit and its code is kept outside the repositories for later; Step 60 (intent controls in the SOC 2 and SOX packs) needs it. Step 100 (revokes reaching every gateway copy) is about passes and sessions, and Step 110 (the pilot kit) is pilot tooling; Step 108's proof run stays. Each later step is checked the same way before it is built.
- **The stateless tool door (`/stateless/mcp`).** Parked by the owner on 2026-12-13. What is built stays: its own pass, the agent's credential check, person and service-identity checks in every state, and lists of the agent's own tools. No more work: it gets no titles or output schemas (M5), no published templates (M14) and no new checks beyond shared code (M6); it keeps today's lists, the safer side, and its tests stay as regression checks. Its list records also keep lacking the caller's address (features doc: "A few records can miss a detail").
- **Other front doors (ChatGPT, Copilot, Claude).** Outside the plan, unchanged: needs its own design after the plan, most likely through Netskope's proxy plus vendor hooks (section 15).
- **Automated jobs (no person typing).** Outside the plan, unchanged: a separate track with standing mandates an admin approves; M9 reserves the source, and runs with no person stay blocked while intent is on.
- **Data-flow tracking (where read data goes).** Outside the plan, unchanged: its own feature in the post-processor's provenance plan; meanwhile M14 scans free-text inputs and M15 asks before sends to people the person didn't name.
- **The proof run on the cloud setup.** Outside the plan, unchanged: the same proof numbers run once the engine is deployed there.
- **Words signed by the person, and a standard token format for the sealed request.** Outside the plan, unchanged (section 15): follows the front-door design.
- **Messages between agents with fields the gateway can check.** Outside the plan, unchanged: needs agent cards that declare inputs; meanwhile cards show the exact message and the scanner checks it (M8, M15).
- **Languages other than English.** Outside the plan, unchanged: cue words, grammar and wording are files, so a language is a new set of files plus its own reader checks.
- **Amount and payee on the sign-in screen itself.** Outside the plan, unchanged: the card shows them and the person retypes them (M16).
- **Running approved steps as the person (token vault or exchange).** Outside the plan, unchanged: M15 refuses such steps with a plain reason until it is designed.
- **A pool of model servers.** Outside the plan, unchanged: operations work once M20 measures capacity.
- **Upgrading the MCP Java library (0.12.1).** Outside the plan, unchanged: fingerprints cover every field the library reads.
- **Retention of people's words and raw inputs.** Outside the plan, unchanged: the owner decided on 2026-09-27 to keep them for now (future item F-1).

### 19.6 The owner's decisions

1. Copies of tool servers' API keys stored before M2: the session records' address column, five rate-limit records whose stored reply repeats the Alpha Vantage key, older log lines, and three log files committed and pushed in the sample agents' repository (plus one tracked log with new lines). Choose to rewrite them as '[credential removed]', delete them, or leave them; whether to untrack the agents' log files; and whether to rotate the Alpha Vantage key, which is GitHub's advice for a pushed secret. Deleting or rewriting records and changing a pushed repository are yours to decide; M2 itself makes no new copies (M2 design, section 12, item 1).
2. Who writes M20's benign set of 50 or more requests. The plan wants someone outside the build to write them; if nobody is available, a public outside set stands in and the Proof page says so.
3. A paid Alpha Vantage key for the proof and pilot runs (M19, M20)? The free key allows 25 calls a day, so without it live runs are spread over days and test runs use the sample stand-in. Spending is yours to decide.

Decided by practice, not left open: the CI must-pass list. M2's pin contract test is a plain unit test and joins it; its five setup database tests stay in the local database run, because CI has no PostgreSQL and the list holds only tests that run there (a must-pass list that depends on a service the runner lacks fails for the setup, not the code).
