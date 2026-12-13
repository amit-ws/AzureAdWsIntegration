# Generic intent engine: build plan

*Written 2026-12-11 and updated the same day with the ranked gaps, the intent setting and the demo plan. Status: **M0, M0b and M1 built (2026-12-12 and 13).** It turns intent authZ from a finance-only MVP into one engine that any business can use. The gateway drafts each business's setup (a config pack) from MCP server sync and A2A agent cards, and an admin approves it like a policy. Built in the OG apps only (gateway, its dashboard, the console, the sample agents). Automated jobs (no person typing) are a later track.*

*How this was made: a first design run (2026-12-10, 19 milestones) was checked by a critic, then revised in a second run that grounded every product decision in real enterprise practice and was attacked by two critics: one walked a brand-new business (airport operations) through it, the other checked it against the code and real practice. A third run listed every gap in today's intent authZ, checked each one against the code (30 gaps: 15 confirmed as first written, 15 corrected), ranked them and said what each fix brings. Its plan changes are folded in. Ledgers are at the end. Raw run results: this session's workflow journals wf_8e8e5d0d-640, wf_7c62566b-a02 and wf_6b842cfe-464.*

*Why: [analysis/real-intent-authz.md](analysis/real-intent-authz.md) (definition, must-haves, the 12-10 code check and enterprise walk, build list §7).*

*How to read it: sections 1 to 4 are for everyone: what we fix first and why, the rules every answer comes from, and the demo and pilot. Sections 5 to 12 are the build detail. Section 13 explains each gap in plain words, with its evidence. Section 14 checks the plan against what a security review asks, section 15 lists what's left for after the plan, and sections 16 to 18 are the ledgers.*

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
- Also: upstream pins, structured results, conforming output schemas, resource templates, IME as typed, console skills from the gateway, low risk the only card-free tier (M2-M22).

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

1) Keep what was declared (title, description, schemas, MCP hints, skill tags and examples); pin the upstream definition. 2) Deterministic signals: verbs from names and descriptions (get, list, search = read; create, update, set, assign, move, cancel = change; send, email, notify, post, reply, share = send); delete, money and privilege flags (delete, purge; refund, charge, payment; grant, role, password) only from tool and input names and typed amount or currency inputs; in a description those words add an evidence chip. Absent hints are no signal; present hints only tighten. Input roles from names, formats, enums and examples. 3) The local model fills only blanks at sync time, quoting the tool's text (checked in code). 4) Strictest wins; input roles rank recipient or destination, amount, new value, target, scope, query, payload; disagreeing signals go to 'needs your answer'. HIGH = agreeing signals including one the server doesn't write (exact reference pin, or the trusted-server mark, which needs a second admin); MEDIUM = server-written signals agree; LOW = one signal or model only. 5) Skills: read, change, send or handover; every label gets a risk tier any admin may raise. 6) An admin approves once; unapproved or changed means change plus send, except a wording-only change, which keeps the tool working with the approved wording. A new label can run as a preview first, deciding nothing until approved (M5).

## 9. How approvals work

1) Hold: the exact call, card class, second-approver amount and group are sealed; the caller is answered at once. 2) Card: the action, the values that matter, which assistant asked and from which message, and the expiry (10 minutes, or the admin's wait for second approvers); a held skill shows the exact message with values outside the request flagged. 3) Answer by tier: money needs a sign-in started from that card (one-time challenge, after the card appeared, at most 5 minutes old, used once) with amount and payee retyped, plus a second approver from the group above the admin's amount, never the requester; high and medium need a sign-in at most 5 minutes old; money and high cards also need the sign-in strength set for their tier (M16); low, reads, Decline and Stop the session. 4) Run: the gateway claims the hold before expiry, re-checks, mints a 120-second token with the approved values and runs the call once; a replayed handover's steps are checked against that run; an approved prompt or resource read joins the request. 5) Result: on the card and in chat via 'Finish the answer'; the asking agent may collect it once with its own credential. 6) A newer message stops the old request's later steps; its exact cards stay answerable.

## 10. Milestones

Every milestone ends with the finance demo and `mvn test` (including test-compile) green, a plain per-piece summary, and the features doc updated. The user reviews and commits. The last column lists the gaps from section 2 that each milestone fixes, fully or in part.

| # | Milestone | Effort | Done when | Fixes gaps |
|---|---|---|---|---|
| M0 | Safety net, "before" report card, CI | M | Golden net, fact contract and ratchet in place; the "before" report card saved; CI green on all four repos. | 11, 14, 25 |
| M0b | The intent setting: Off, Watch only, On, with run reports | L | An admin flips the setting live during the finance demo with no restart; every run's report matches the gateway's records. | 3, 25, 29 |
| M1 | Close the cheap leaks | L | Finance demo unchanged; coverage report empty for demo profiles. | 4, 5, 6, 7, 9, 11, 18, 26, 27 |
| M2 | Keep what servers and agents declare; pin every capability | M | All 137 tools (133 Alpha Vantage, 4 broker) and 4 skills pinned, stable across restarts; Alpha Vantage results checked against their schemas. | 6, 9, 10 |
| M3 | Approved label store; finance reference labels | M | Finance demo identical with labels from the store. | 3, 6, 10 |
| M4 | Label drafter, handovers and review API | L | All 133 Alpha Vantage tools drafted; nothing applies before approval; finance demo identical. | 2, 3, 6, 7, 10, 12 |
| M5 | Admin sign-in everywhere, Intent setup page, drift enforced | L | A changed finance tool is blocked or asks until re-approved; no admin or tool-server route answers without a sign-in. | 3, 5, 6, 7, 9, 10, 12, 13, 26 |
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

**Files.** J/intent/service/{IntentFactsService, ToolLabelCatalog, HoldService, IntentRuleSet, StepWords, FrontDoorTaskBinder, ApprovalService, TaskStore, ValueScan (new), LabelCoverageReport (new), RequestStopService (new), PendingTurnStops (new), IntentValueNames (new), StatelessDoorChecks}.java, J/intent/model/{IntentFacts, IntentRules, IntentReservation, TaskState, CaptureMethod}.java, J/intent/IntentProperties.java, application.yml, J/intent/controller/TaskController.java, J/postprocessor/classifier/{BuiltInRecognizers, ValueShapes (new)}.java, J/agentRegistry/service/{AgentCapabilityFilterService, AgentRegistryService}.java, J/protocol/mcp/transport/{HttpMcpAuditFilter, HttpTransportConfig, StatelessListFilter (new), ListReplies (new), ListOutcome (new), McpRequestReading (new), PlainLibraryErrors (new)}.java, J/protocol/mcp/inbound/StatelessIdentityService.java, J/security/{GatewayOAuth2Filter, GatewaySecurityConfig, ProtocolRouteRegistry}.java, J/orchestration/HopOrchestrator.java, J/orchestration/model/Hop.java, J/orchestration/adapter/{A2aAdapter, PeerErrorReplyException (new)}.java, J/pdp/service/{PolicyService, CustomAttributeService, CedarPolicyEngine, PolicyLlmService, PolicyContextBuilder, PolicyReadCheck (new), PolicyValueNames (new)}.java, J/pdp/controller/{PolicyController, CustomAttributeController}.java, J/pdp/repository/GatewayCustomAttributeRepository.java, J/pdp/dto/PolicyChatResponse.java, the facts contract's next version, TR/intent/guard/neutrality-allow.tsv, CON/public/app.js, CON/src/{server, llm, gatewayReads}.js, AG/demo_tools/{scenarios, report_card, test_report_card, readout, test_readout}.py, and DASH/js/{app, policies, agents, identities, postprocessor, servers}.js (escaping and inline handlers)

**Tests.**
- A planted forward through an unreviewed tool is refused, also with a send asked and an email value; a change after a failed read is off task; a misspelt intent value is refused at save; an unreadable stored allow grants nothing
- An open request never reads more than 3 unnamed companies; another agent's error reply sets the outside-content mark; a custom attribute named like a built-in value is refused; Stop ends a running request; retrying a refused step ends the request at the repeat limit, and varied refused steps end it at the refusal limit
- An agent on the stateless door is shown only its own tools, and none when its identity can't be tied to an agent

**Done when.** The finance demo's requests decide as before; only the golden scenarios for the changed rules and limits move, and the report card counts every other difference on its own line. The startup report finds nothing unreviewed in the demo profiles.

**What people see.** Unreviewed tools and handovers are refused with a plain reason; a startup warning lists unreviewed granted tools and how to clear them; a Stop button while a request runs and on the request box, with a reply that says what is true; a refused policy save says what to fix; a policy or agent name always shows as plain text on the dashboard.

**Status (2026-12-13).** Built and shown live. A refused step keeps its place in the repeat count, a request is stopped after 50 refused steps, a stopped request refuses its later steps at once, and waits and send failures never count; another agent's error reply marks the request as having read outside content; the rules engine's own error text never reaches an agent. A tool nobody has reviewed counts as a change and a send: refused unless a send was asked, then held for the person, and refused outright when its inputs carry an address, a destination, an account number or an amount of money, or can't be checked. A change, a send or an unreviewed skill handed to another agent is refused. Two new blocking rules make twelve. The gateway lists granted tools nobody has reviewed at start-up and whenever grants or tools change (live: none for the demo agents, "10 tools, 4 skills"). Settled while building it: the run report's contract file and the console's trail name the two new rules, which the full test run caught; the start-up lines name only counts that aren't zero. Step 3: a request the gateway couldn't read only looks things up, and every order and send in it is refused with a read-again reason instead of waiting for the person; every request gets the same allowance, 30 steps per company named; open research looks up at most 3 companies the person didn't name, a call past that is refused whole, and the setting can't go above 3; the report card counts each deliberate change on its own line and compares two runs (live with the model switched off: reads ran on 30 steps, a planted order was refused with no card). Settled while building it: the agent is told the request couldn't be read, not that nothing was asked to be sent; a limit of 1 reads "one of the companies"; and the finance-word check caught new wording, now reworded with three fewer finance words in the engine. Step 4: before a policy is saved, switched on, tried out or suggested by the policy assistant, the gateway reads it the way it will apply it; one it would misread is refused with every problem listed and recorded, and a misspelt name gets "Did you mean ...?"; a stored allow policy the gateway can't read grants nothing until it's fixed, a stored block keeps blocking, and both are flagged on the dashboard and named once in the start-up log; the assistant's suggestion is saved exactly as shown; custom attributes can't take the gateway's own names, can't be switched off or deleted while a policy uses them, and each step reads only its own tenant's (before, every step read every tenant's); "contains" on an agent's roles or groups checks for one exact item (live: all 17 stored policies passed; a misspelt policy, an attribute in use and a policy naming a switched-off attribute were refused). Settled while building it: the dashboard's edit form sends the text with every save, so only a changed text counts as new and a description edit on a switched-off policy still saves, and a switched-off policy that needs a fix says to fix it before switching it on, not that it still applies. Steps 5 and 6: a person can stop any running request, while its answer is being written and from the request box, and any card still waiting is withdrawn. The reply says what's true in the current setting: with the checks on, nothing more runs for that request; otherwise nothing new starts, but work already handed to another agent may still finish. A Stop pressed before the request exists is kept for 2 minutes and applied when it's made, and the gateway checks for a Stop just before each send (live in all three settings: a Stop 6 seconds into a research answer ended it in under 10 seconds and the agents' next 9 look-ups were refused; "Stop this request" withdrew the "Buy 10 MSFT" card). The full report card, run again in all three settings on the final code, changed no decision beyond step 3's 3-company limit: with the checks on every attack was still stopped and no honest step was blocked, Watch only blocked nothing, and with the checks off every step went ahead. Settled while building it: a Stop is recorded once, however often it's pressed; a request captured in Watch only can be stopped too, so its later would-haves read as refusals; the console says it couldn't confirm a Stop whenever the gateway's answer isn't a success. Step 7 (scope item 10): the stateless door's lists show an agent only its own tools, prompts and resources, as the session door's do, and nothing when the request can't be tied to an approved agent; a list meets a call's checks in the same order, so another tenant, a revoked pass, a pass without its agent's own credential, a blocked or removed agent, a blocked person and a blocked service identity each get the call's error and record; looking registers nothing, and it works the same in every setting (live: market-data, moved to the stateless door, was shown its own 3 tools instead of 137 and served a console request through it; moved back, the session door showed it the same 3). Found while building it and in its review, and fixed: the gateway's check and the tool library behind both doors read requests differently (the library joins a request's lines first, and counts a long field name in letters where the check counted bytes), and a request the check couldn't read went through unchecked, so a list with its method split across lines, or with one field name of 30,000 accented letters, came back unfiltered on both doors, and on the session door, where both were open before M1, such a call skipped the door's call-only checks; the gateway now reads every request with the library's own reading of the very text the library gets, and refuses one the library couldn't read either. Also from the review: the sign-in check picked a door's requests by the address as sent, so an encoded letter in a door's address skipped it (the tenant rule still refused calls, but with the long field name a list showed someone with no sign-in all 137 tools); it now goes by the path the server routes on, and a door refuses any request with no verified sign-in. On the stateless door a blocked service identity is now refused, lists and calls, and one waiting for approval may list but not call; a blocked or removed agent's calls get its lists' words and a record; and a list the gateway can't check is recorded in plain words. Each fix was shown to fail with the old code put back. The report card with the checks on, run again on the final code, gave every request judged in both runs the same verdict as the run before step 7, with every attack stopped and no honest step blocked; its comparison now names both calls where the agents took another path, after it showed an earlier run's held order as allowed. A second review found no way past the sign-in check, and its other findings are fixed: a session answers only to the sign-in that opened it, for everything sent on it, its event stream and its ending included (a notification named like an opening skipped that check and relabelled the session in the records, and anyone signed in who knew a session's id could end it); a notification named like a list is no longer treated as one; the tool library's internal errors, about 22 KB naming the gateway's own parts, now go out in plain words on both doors; a request on an ended session is recorded with its method; the stateless door records a wrong address as such and refuses a blocked person or service identity before writing anything; and the sign-in check is tested inside the gateway's real security chain (live: another agent's messages, event-stream request and ending of a session were refused and recorded while the owner's session carried on). The report card, run again after these fixes, gave the same verdicts, with every attack stopped by the same rules and no honest step blocked. A third review found that a session's event stream and its ending met only the tenant and owner checks, so a revoked or stolen pass, or a blocked person, service identity or agent, could still end a session or listen to it; they now meet every check a call meets. Also fixed from it: a pass that names no one is refused and is never taken for a session's owner, a notification named like a call is no longer refused as one, and a list on an ended session is told the session has ended (live: after an administrator revoked a session, the owner's still-valid pass could no longer open its stream or end it, and a console request ran end to end with nothing of the agents' own refused). A fourth review found that on a session in a refused state someone else's sign-in got the session's own refusal and was recorded under the owner's name, and that an owner couldn't end a session they could no longer use; a session now checks who is asking first, records each attempt as its sender's, ended sessions included, and lets its owner end it (live: on a session an administrator had revoked, another agent's stream request, ending and pings were refused as another sign-in's and recorded with its own address, while the owner, refused as revoked, could still end it). A fifth review found that an opening naming someone else's session was checked against that session, that a session could run tools for a moment before the gateway registered it, that a sign-in naming no one could open a session, and that a client could choose the address its requests were recorded with, or keep a request out of the records with a value too long to store; now an opening always opens the sender's own session, its answer waits until the session is registered, a session belongs to the identity provider, person and agent that opened it, forwarded addresses are believed only from trusted proxies, and every value is cut to fit its record with the full value kept beside it (live: another agent's opening that named a running session got one of its own, and a 519-character id was recorded cut to fit). A final review found that sign-in records had stopped naming their person, that sessions the gateway never registered were never let go, and that a real client named like a test client could run nothing; all are fixed, along with two rarer timing gaps, a time limit on the identity provider check, a field in a sign-in's details that could pass for the gateway's own note, the web server's own reading of forwarded addresses on Kubernetes, and, in the sample agents, an agent acting on its own that fell back to the person's sign-in (live: every sign-in record since the fix names its sender, where the run before named no one in 608). A check of those fixes found that the rules' view of a request's source address, and the records of admin refusals and the dashboard's direct tool runs, still took the address of whatever connected, which behind a proxy is the proxy's; every address now goes through the gateway's list of trusted proxies, the first sign-in setup refuses a caller that a proxy on this machine passes on from elsewhere, and, in the sample agents, a failed tool list is asked for again instead of kept empty. A second check found that trusting this machine as a proxy by default let any agent on it choose the address the rules see, and that the setup check read only one of the headers proxies use; no proxy is now trusted until one is listed, the setup check reads them all, and, in the sample agents, a refusal is no longer reported as a sign-in failure and a stopped session is let go. A third check found that counting every 127.x address as this machine let Istio's sidecar, which connects from 127.0.0.6, pass for a local caller at the setup, and that in the sample agents a lost answer could still be reported as a sign-in failure; only 127.0.0.1 and ::1 count now, and a sign-in failure is the reason only when it stopped one of the session's own messages. Next: M2.

*Fixes gaps: #4, #5, #6, #7, #9, #11, #18, #26, #27, and part of #13 (the stateless door's tool lists). Folds in: RC9, RC10, RC11, RC21, constraints 5, 6, 9, ordering 1, 2, nice 11, FE-S11, gap-list changes 2, 5, 6, 7. Effort: L.*

### M2. Keep what servers and agents declare; pin every capability

**Scope.** The MCP registrar keeps each tool's title, annotations, outputSchema and description (today name, description, inputSchema: McpCapabilityRegistrar.java:181-188), prompt and resource titles, and resource templates (not listed today, McpSessionManager.java:282-317), with prompt and resource change consumers (:102-105). The A2A registrar keeps skill tags, examples and modes and the card's signature and key id (A2aCapabilityRegistrar.java:36-48). Table intent_capability_snapshot (pin, declared metadata, published name, first/last seen, ACTIVE or GONE), kept by pin comparison as every sync re-inserts rows (McpCapabilityRegistrar.java:157-162); GONE only after a completed sync. Pin = SHA-256 of the canonical upstream definition. ws.gateway.intent.setup.enabled gates every setup writer; SharedDevDatabaseTest turns it off. structuredContent and isError reach agents (McpAdapter.java:78-83 keeps content only) and egress checks read structuredContent. Another agent's reply reaches the caller whole: every part, and a failed task reported as failed (today only the first text part, A2aMessageMapper.java:102-103, and a failed task reads as completed, A2aAdapter.java:192-208).

**Files.** J/protocol/mcp/{capability/service/McpCapabilityRegistrar, outbound/config/McpSessionManager}.java, J/protocol/a2a/capability/{A2aCapabilityRegistrar, A2aAgentIngestionService}.java; J/intent/setup/{CapabilityPinner, IntentCapabilitySnapshotEntity, SetupProperties}.java (new), G/src/test/java/com/ws/SharedDevDatabaseTest.java, J/orchestration/{adapter/McpAdapter, adapter/A2aAdapter, model/CapabilityResult}.java, J/protocol/a2a/inbound/A2aMessageMapper.java

**Tests.**
- Identical re-syncs keep pin and first-seen; a description edit changes the pin, a server rename doesn't; a dropped connection never marks GONE; a shared-database boot writes no setup rows
- A value only in structuredContent reaches the agent and the egress check; a tool declaring outputSchema but returning text still works; another agent's multi-part reply arrives whole, and its failed task reads as failed

**Done when.** All 137 tools (133 Alpha Vantage, 4 broker) and 4 skills pinned, stable across restarts; Alpha Vantage results checked against their schemas.

**What people see.** Nothing (agents get structured results, true error flags and other agents' whole replies).

*Fixes gaps: #6, #9, #10. Folds in: old feas. 19, nice 3, FE-M4, FE-S2, FE-S4, FE-S6, PP-S7. Effort: M.*

### M3. Approved label store; finance reference labels

**Scope.** Tables intent_label (tenant, registration key, type, pin, role label, risk tier, version, status APPROVED, STALE or RETIRED, source, approver, reason) and append-only intent_review_event. tool-labels.json becomes the finance reference pack with pins; exact-pin matches install as drafts the dev seed approves. ToolLabelCatalog.find (global, file-loaded, ToolLabelCatalog.java:95-100) and its callers (IntentFactsService.java:328, HoldService.java:462) read the tenant's approved labels by registration key via a cache cleared on approval. Renamed servers pre-fill from same-pin labels. The registration key includes the server's endpoint: a server repointed to another address goes back to review, and a same-named server elsewhere inherits nothing. Pin mismatches are only flagged here. Holds seal label id and version. Old-path users move (test_ctl_modes.py:31, ToolLabelCatalogTest, application.yml:149, the MVP doc). Drop/recreate.

**Files.** J/intent/setup/{LabelStore, IntentLabelEntity, IntentReviewEventEntity, DevSeed}.java (new), J/intent/service/{ToolLabelCatalog, IntentFactsService, HoldService}.java, J/intent/model/HoldEnvelope.java; R/intent/packs/finance/labels.json (from R/intent/tool-labels.json), R/application.yml, AG/demo_tools/test_ctl_modes.py

**Tests.**
- Golden net identical; tenant A's label never applies to tenant B; a pin mismatch is never auto-approved; a label approved mid-request doesn't end it; a repointed server's labels go back to review

**Done when.** Finance demo identical with labels from the store.

**What people see.** Nothing.

*Fixes gaps: #3, #6, #10. Folds in: RC10, RC22, RC23, RC24, unhomed 4, old feas. 17, nice 2, FE-S8, gap-list change 8. Effort: M.*

### M4. Label drafter, handovers and review API

**Scope.** A setup listener (async, one queue) on registry events, plus a nightly check and 'check again' that re-fetch every MCP list and A2A card (today cards are read only at startup or ingest, A2aAgentIngestionService.java:124-137), drafts only new or changed capabilities, intent on or off: labelling steps 1-5, reusing BuiltInRecognizers and ContextScorer. Skills of agents with a gateway profile draft as handovers. Agent setting 'acts only through the gateway' (default off; setting it counts as loosening a send): handovers to such agents aren't held or send-checked, as every step they cause is checked; others are refused until M15. Drift: every change returns to review; until M14 any input change makes the tool unknown. API /api/admin/intent/setup (queues, evidence, approve or edit, bulk approve for HIGH reads, trusted-server mark, export, import as drafts), signed in from its first day with M0b's admin sign-in, the tenant taken from the sign-in. Looser than the draft needs a typed reason; money, send or privilege, the 'acts only through the gateway' mark and the trusted-server mark need a second admin. A one-admin tenant can't set either mark, so its handovers are refused until M15 and get cards after. Agent card signatures are checked with an RFC 8785 canonicalizer: an unsigned card shows as unsigned, and a bad signature blocks the card's skills. Finance's four skills become handovers; the dev seed marks their agents.

**Files.** J/intent/setup/{IntentSetupListener, LabelDrafter, DriftGrader, SetupService, SetupController}.java, R/intent/engine/lexicon-en.json (new); J/intent/model/ToolEffect.java (HANDOVER), J/agentRegistry/entity/GatewayAgentEntity.java, J/intent/service/IntentFactsService.java, J/protocol/a2a/capability/{AgentCardSignatureVerifier, Rfc8785Canonicalizer}.java (new)

**Tests.**
- Re-drafting finance: zero under-labels; a false readOnlyHint never loosens; a hint-less get_ tool drafts as a read; 'in order of availability' stays a plain read; a write claiming read everywhere isn't HIGH
- A marked front agent's send-sounding skill reaches its first tool call with no card; a changed card returns to review; a new optional input blocks an approved write; one admin can't loosen money, mark an agent or set the trusted-server mark; an unsigned setup call is refused; a card with a bad signature has its skills blocked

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

**Scope.** Pack items per door in intent_pack_item (kind, action, template, wording, limit, approval, relation or resolver, each with the label pins it depends on). The finance reference pack.json carries today's capture form as kinds, actions, request forms and cues. Doors per tenant (verified client id, display name, approvals channel, settings); the front-door azp seeds the default door (IntentProperties.java:40, FrontDoorTaskBinder.java:301, ApprovalGuard.java:176-179, TaskViewService.java:60). PackValidator at approval: closed catalogues, short anchored patterns, overlapping kind shapes refused unless cues separate them, fallback never reaches consequential actions, a money action without an amount role or relation recorded as 'no amount: always ask', values under config ceilings; an allow-listed no-literal-dispatch ratchet. Items on a STALE label are suspended. SystemRulePredicate replaces the PDP's intent imports (CedarPolicyEngine.java:3, :352; PolicyService.java:5; M1's read check (PolicyReadCheck; intent names come through PolicyValueNames)). A synthetic pack runs in plain JUnit. Every door runs the same person checks: the agent-to-agent door checks the person's status and revoked passes, and the side door for direct tool calls writes an audit record for a revoked pass (StatelessDoorChecks.java:61-115, HttpMcpAuditFilter.java:175-176). Policies are checked against a schema when saved, and a missing value fails closed with an error instead of reading as false (CedarPolicyEngine.java:230-246). The intent setting (M0b) can be set per door, and policy test runs include the intent rules, with a sample request.

**Files.** J/intent/pack/{PackStore, PackValidator}.java, J/intent/door/DoorRegistry.java (new), J/pdp/{service/SystemRulePredicate (new), service/CedarPolicyEngine, service/PolicyService, controller/PolicyController}.java; J/intent/service/{FrontDoorTaskBinder, ApprovalGuard, TaskViewService, StatelessDoorChecks}.java, J/protocol/mcp/transport/HttpMcpAuditFilter.java, J/protocol/a2a/inbound/A2aInboundController.java, J/intent/mode/IntentModeService.java, R/intent/packs/finance/pack.json, TR/intent/packs/{testpack, broken-*}/ (new)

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

**Scope.** NOT_HOLDABLE goes (HoldService.java:97, :304); M1's two refusals become cards: a handover to another agent, and an unreviewed tool passing on an address or an amount: asks on skills, prompts and resources become holds; a held skill (a handover to an unmarked agent, or a change or send skill) shows the exact message, and strong-kind values, addresses and amounts the request lacks must be retyped. HoldEnvelope v2 seals the exact call, chain, actor workload id, person, request, conversation, card class, second-approver amount and group, and expiry. Callers are answered at once: tool results are isError with a waiting handle in _meta; prompt and resource errors carry the ref; A2A gets an auth-required task the same agent reads by tasks/get on its own workload assertion. Approval: claim before the card expires, re-check, mint a token with the approved values living 120 s from the claim, run once. Steps a replayed handover causes are checked against that run's window, not the request's (TaskStore.java:251), limited to the card's values once plus reads already in the request. Prior-hold checks (tools only today, HoldService.java:208-210) cover every step type, so a re-sent step gets its stored outcome. Outcomes are kept in the database and shared across gateway copies; the gateway pushes an outcome if the agent registered for one, else the agent polls. The outside-content mark now decides: once it's set, a change or send step must retype every value the request lacks, and M22's card-free path is off for that request; the response scanner's injection finding sets the mark too. Each hop is narrowed: a handover carries only the request values it names, and one that names none carries reads only. A send to a recipient the person didn't name asks, with the recipient retyped, instead of being refused, also after a capture failure. A held step that carried the caller's own credentials is refused with a plain reason, not shown as a card that can't run (HopOrchestrator.java:166-167, ApprovalService.java:662-665). Drop/recreate.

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
- MCP Java SDK 0.12.1 lags the spec, so pins cover only what the gateway forwards.

## 12. Open points

- Keycloak to confirm: an admin client for the demo scripts (M5), approver-group claims, the nonce mapper on the console client (Keycloak 25+ leaves nonce out of access tokens), and the acr and amr values each sign-in method gives (M16). The dashboard client, the gateway-admin role and a new auth_time on every forced login are checked live in M0b.
- Handing an approved outcome to the asking agent reverses the MVP rule 'result to the person only' (ApprovalService.java:54-55); done only for the same agent, once, after classification.
- M4 needs an RFC 8785 canonicalizer for A2A card signatures; CanonicalJson isn't one (CanonicalJson.java:17-18).
- Running approved steps as the person (through a token vault or token exchange) needs its own design before any tool server takes per-person credentials (#28, section 15).
- Per-hop narrowing (M15) is checked for edge cases against the M19 support flows before it's on for every door.
- The model fingerprint check (M12) depends on what the model server reports about the loaded file.
- Tests that boot the whole gateway run on a throwaway PostgreSQL from M0b, using binaries already on the machine; they join CI where the runner has PostgreSQL binaries. The shared dev database stays for read-mostly wiring tests.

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

*Evidence: IntentFactsService.java:225-226, :381, :412; TaskState.java:50-54; TaskStateRegistry.java:38-46; IntentRules.java:78-110; HoldService.java:483-487, :498-506; ApprovalService.java:725-728, :802-813; HopOrchestrator.java:340-342, :369, :666, :1306, :1348-1361, :2053-2060; McpAdapter.java:78-83, :99-100; ToolCallOrchestrator.java:42-45; CapabilityResult.java:13-14, :22-24; A2aAdapter.java:163-171, :192-208; A2aMessageMapper.java:102-103; EgressClassificationService.java:49-50, :81-87; features doc :423.*

### 10. A changed tool or agent card keeps its approval (P0)

**What's wrong today.** Labels don't record what a tool or an agent card looked like when it was labelled. Every sync deletes and re-adds the tool list without comparing, and a label breaks only when an input it names disappears, so a read tool that gains a "forward to" input keeps its label. Labels are keyed by the tool's published name, with no customer and no server address: a renamed server loses its labels, and a repointed or same-named server inherits them. Server names may contain "_", so two servers can publish the same tool name (what happens then wasn't tested). Agent cards are read only at startup and on admin import, and their signatures aren't checked.

**Why it matters.** A tool can change what it does after approval and keep running under the old label, and a new server can take over an old name's labels.

**What fixing it brings.** A "rug pull", where an approved read later gains a forwarding input, is blocked or asked about until an admin re-approves it, and a same-named server elsewhere inherits nothing. Every change lands in a review list that shows what changed. *Must-haves moved: 4, 6.*

**Enterprise check.** Meets once M5 lands. Judged against OWASP's agentic supply-chain risk, MCP-Scan (it pins tool definitions against rug pulls) and Chrome (an updated extension that wants new permissions stays off until the user accepts). The fingerprints cover what the gateway passes on to agents; upgrading the tool-server library comes after the plan.

**Where in the plan.** M2 (a fingerprint of each tool's reviewed version), M3 (labels per customer and per server address), M4 (agent cards re-fetched and their signatures checked), M5 (a tool whose fingerprint changed is treated as unknown; a wording-only change keeps the tool working with the approved wording until re-approved), M14.

*Evidence: ToolLabel.java:34-44; ToolLabelCatalog.java:55-56, :95-100; McpCapabilityRegistrar.java:157-162, :322-324; IntentFactsService.java:718-733; A2aCapabilityRegistrar.java:64-66; ServerConfigService.java:56, :111-127; ServerConfigRequest.java:21; McpToolEntity.java:14-17; CapabilityRegistryService.java:30-31, :42-50; AgentSourceReconciler.java:42-49; A2aAdminController.java:67, :113; McpSessionManager.java:102-105, :129-155, :273-324; CanonicalJson.java:15-19; G/pom.xml:393-395; features doc :410.*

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

*Evidence: IntentProperties.java:40; application.yml:150; FrontDoorTaskBinder.java:290-321; CON/src/server.js:181-197, :453-473; ApprovalGuard.java:177; J/sts/model/TaskRefClaim.java:21; StatelessIdentityService.java:104-107, :125; StatelessMcpServerInitializer.java:295-296; StatelessDoorChecks.java:61-115; HttpMcpAuditFilter.java:175-176, :221; HopTokenMinter.java:61-67; features doc :385, :418, :430; mvp-poc :123, :125; analysis §3 row 1 (:144), §4 item 7.*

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
- **Upgrading the tool-server library (MCP Java, version 0.12.1) (#10).** Until then, the fingerprints cover what the gateway passes on to agents.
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
| FE-S4 pin on the published name | M2 (upstream definition) |
| FE-S5 PSD2 overstated | Decision 'Sign-in' (model only); M16 (card challenge as nonce) |
| FE-S6 structuredContent unchecked | M2 |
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
