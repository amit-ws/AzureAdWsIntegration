# What real intent-based authorization means, and where ours stands

*Written 2026-12-02, after the Netskope call. A manager there said nobody does "real" intent-based authorization:
under the hood it's access control with a new name. He's mostly right about the market. This note starts from what
the term should mean, before looking at any build, then checks ours against it.*

## 1. What it means

**The problem.** When a person hands a task to an AI agent, the agent acts with permissions much wider than the task.
So it can do things that are allowed but were never asked for: it misread the task, text it read told it to (prompt
injection), or it was compromised. Access control can't stop any of these, because the action *is* allowed. It's the
old "confused deputy" problem: a helper holding your authority gets tricked into using it for someone else.

**The definition.** An agent's action runs only if both are true:
1. the agent, acting for this person, is allowed to do it (access control), and
2. it is part of doing what the person asked for in this request (intent).

Access control asks whether the agent *can*. Intent authorization also asks whether the person *asked for it*.

**A picture.** You give a plumber your house key. The key opens every door: that's access control. The work order
says "fix the kitchen sink": that's intent. If he opens your safe, the work order stops him even though the key fits.
That only works if you write the work order, not the plumber; he can't edit it; every door checks it, his helpers'
doors too; and when he needs something it doesn't cover, like the basement water valve, he calls you.

**The must-haves.** Each follows from the definition. A product missing one isn't doing the full thing.
1. **From the person.** The intent comes from the person's own request. Not from the agent saying what it's doing (a
   tricked agent says whatever fits), and not from a purpose written once per agent at setup.
2. **Per request.** It changes with every request. A purpose that's the same every day is just a role.
3. **Can't change on the way.** Nobody downstream can edit or widen it. It travels with every handover of authority.
4. **Every action is checked.** Every step that does something, at every hop, by every agent, with no side path.
5. **Checks the content, not just the tool.** Which company, read or change, how much, to whom, where the data ends
   up. "This tool is allowed" is access control; "this call, with these inputs, is part of the request" is intent.
6. **Can't be talked out of it.** The text the agent reads can't steer the decision. So the judge can't be another AI
   reading the same poisoned text.
7. **Asks when unsure.** Language is vague. When it isn't clear a step belongs to the request, the person is asked;
   the riskier the step, the stricter.
8. **Ends with the request.** It can't be reused for the next one.
9. **Explains itself** in the person's terms: "blocked: you asked about Tesla, this was Ford."

**The test.** Keep the agent, the tool and the permissions the same, and change only what the person asked. If the
decision can change, it's intent authorization. If it never can, it's access control with a new label.

**How it's meant to work.**
1. Capture: the request becomes a short mandate: what, which, how much, to whom, and what wasn't asked.
2. Confirm when it matters: the person sees "here's what I understood" before anything risky.
3. Bind: the mandate is attached to the authority handed to the agent, and to every agent it calls.
4. Check every step: inside the mandate it runs, clearly outside it's stopped, unclear or risky waits for the person.
5. Close: when the request ends, so does the mandate.

**Why it's hard** (where he's right):
- **Words to mandate.** People leave most things unsaid. "Buy Tesla" quietly includes checking the price; "prepare my
  board deck" could include hundreds of reads. Where "needed" ends and "not asked" begins is fuzzy.
- **Calls to meaning.** You have to know what a call does: which input is the company, where the data goes. Tools
  don't say, and their descriptions can lie.
- **Open tasks.** For "help me get ready for the board meeting" the mandate is so wide it allows almost anything.
- **Harm in combinations.** Reading a secret is fine and sending a report is fine; reading then sending is the leak.
  Checking calls one by one misses it.
- **The judge can be fooled.** An AI judge reading the same text as the agent can be tricked the same way.
- **Who hears the person.** Only whoever owns the front door (the chat app) gets the person's words with a trusted
  link to what the agent does next. A network product can see the prompts it inspects, but it can't tie a prompt to
  the agent's later calls on its own. That's a big reason vendors judge the action instead of the request and call it
  intent. (Corrected 2026-12-10: the first version said a network product never sees the words.)

**So, is it achievable?** Perfect understanding of any goal: no, and nobody should claim it. Enforcing every request
as tightly as it can be pinned down, asking the person about the rest, and never letting an agent widen it: yes.
How tight depends on the request:

| Kind of request | What can be pinned down | Strength |
|---|---|---|
| Exact ("pay Bob $50", "buy 10 TSLA") | everything | strong, exact |
| Bounded ("research Tesla") | companies, read-only, no sends | strong on scope |
| Open ("prep my board deck") | read-only, nothing leaves, nothing changes without asking | coarse, still real |

That's the goal: precise where the request is precise, a question where it isn't, and no way for an agent to stretch it.

## 2. Two questions

### "The next agents never see the person's words. Is that a hole?"
Only the gateway gets the person's exact words. The advisor gets the console AI's phrasing, and every agent after it
gets only the previous agent's instructions.

That's what the definition needs, not a hole. The mandate has to travel with the authority, where agents can't touch
it, not inside the agents' messages:
- an agent passing the words on could change them ("the person asked to buy 1000");
- each agent would have to police itself, which is the thing we can't trust;
- the person's words would spread to every agent and every vendor behind it.

What has to hold is that the checker knows the original request at every hop. Ours does: the gateway reads the words
once per message, seals the request into every token it issues, agent to agent, and checks every step against it.
Proven live: the same request id was inside all 4 agent tokens, and none of the agents' steps carried the words.
(Products that use an AI judge need the words at every hop, because they re-judge the meaning each time. A sealed
mandate needs them once.)

Three real gaps sit behind the question:
1. **Detail is lost at capture, not on the way.** The words become a few fields: read or order, companies, buy/sell,
   quantity, send, recipient. Anything else ("only below $400", "max $5,000", "don't touch my retirement account")
   isn't enforced at any hop. Every order and send still waits for the person, which covers the risky steps today.
   Fix: a richer record, and "a condition I couldn't record → ask".
2. **Agents plan blind.** They don't know the request, so an honest agent wanders (rival lookups) and gets blocked.
   Fix: give each agent a signed, read-only copy of its part of the request. That improves behaviour; security stays
   at the gateway.
3. **Agent-to-agent text isn't checked.** An off-task instruction is caught only when it becomes a tool call, one hop
   late. That's enough while every action passes the gateway. Fix: agents pass the company as a typed field (A2A
   messages can carry structured data), labelled like a tool input, so handovers are checked the same way, with no AI.

### "With no Ford policy the gateway blocks Ford anyway. Where's the intent?"
There is no company-specific policy. The access rule says "the market-data agent may call the price tool", for any
company, so Ford and Tesla are both allowed by it. Proof: with the intent switch off, the compromised agent's Ford
lookup went straight through. With it on, it was blocked: "the assistant tried to look up F; your request named TSLA".

Could an admin write a "Tesla only" rule? It would be wrong tomorrow, when the person asks about Apple. You'd need a
new rule for every message, written by someone who read it. That is intent authorization: the rule written for you,
from your own words, for as long as the request lasts.

**How do we know what the original intent was?**
- Only the person's own sign-in through the console can start a request; words from anywhere else are refused.
- The local model has to quote the person's words for every company, and code checks each quote really is in them.
  Code does not check the ticker the model picked for that quote ("tesla" → TSLA is the model's own knowledge).
- When unsure, it opens up for reads and asks for orders. A wrong ticker would narrow to the wrong company; the person
  sees it under the answer, but only after the steps ran.
- It's sealed: fingerprinted, inside tokens only the gateway signs.
- The person sees it under each answer: "Research · TSLA · read-only".
- Gap: the person doesn't confirm it before reads start, only before orders and sends; and the company name → code
  mapping is the model's own knowledge.

**What if Ford really is needed?**
- If the person's words invite it ("Tesla vs Ford", "against its rivals"), it's part of the request and it's allowed.
  Ours does this: comparison words open lookups to up to 10 companies (orders and sends still need a named one).
  Proven live: comparison questions ran with nothing blocked.
- If the agent decides on its own, that's exactly the moment this exists for: "helpful" and "hijacked" look the same
  to the gateway. The definition says ask, graded by risk: a lookup asks the person ("it also wants Ford's price,
  OK?"), an order or a send is blocked. Ours blocks every off-task company today, with no card. That's stricter than
  the definition; "Add F?" is the planned fix.
- And the person can always just ask for Ford.

**"Every step checked against the original request: so complex!"** That part is cheap: comparing five fields per
call, like checking a token on every call. The hard parts are getting the request right once, knowing what each
tool's inputs mean, and deciding what to do with "outside, but maybe fine".

## 3. Ours against the must-haves

| Must-have | Ours today |
|---|---|
| 1. From the person | Yes. Console sign-in only; words from anywhere else refused. Needs our console as the front door |
| 2. Per request | Yes. One request per message; ends after 5 or 15 minutes |
| 3. Can't change on the way | Yes. Sealed in every gateway-signed token. Not yet narrowed per agent |
| 4. Every action checked | Yes, through the gateway (4 decision points, side doors closed). An agent with its own API key goes around any gateway |
| 5. Checks the content | Partly. Company, read/order/send, side, quantity, recipient on tool calls; not handovers, conditions or where data goes |
| 6. Can't be talked out of it | Yes. Plain code decides every step; the model only reads the person's words |
| 7. Asks when unsure | Partly. Orders and sends ask; off-task lookups are hard-blocked |
| 8. Ends with the request | Partly. A request ends when it expires (5 minutes for a change or send, 15 for reads), when the same call from the same agent has already gone through 5 times and comes a 6th time (a held or refused call gives its count back, so retrying one call after another never ends the request, though six identical calls sent at once can; engine plan M1 changes that), or when the person presses Stop on the "continue?" card. A new message doesn't end the one before, so agents can keep working under it until it expires. Approved actions run once |
| 9. Explains itself | Yes. Plain reasons under every answer |

*Row 8 corrected 2026-12-12: the first version said "Yes", while section 5 lists the leak.*

The mechanism is real. What's narrow is how much of a request we understand, and that's a widening job (more fields,
labels, data flow), not a redesign.

## 4. Kept from the first pass

### Where the critique bites us
1. **The intent is shallow:** companies, read vs order vs send, side, quantity, recipient. A small checkable
   contract, not an understanding of goals. "Prepare my board summary" has no enforceable shape.
2. **One domain, labelled by hand:** 16 tools and skills carry hand-written labels. A new domain (HR, CRM, cloud)
   needs new labels; an unlabelled tool asks.
3. **Agent-to-agent text isn't understood:** off-task asks are caught only when they become a tool call.
4. **Single-turn:** "buy 10 of it" loses its context and is blocked.
5. **No tracking of where data goes** after it's read.
6. **Thin proof:** our demo and scripted attacks. No benchmark yet (AgentDojo, adaptive attacks), and natural drift
   almost never happened.
7. **Front-door dependency:** we get the person's words only through our console. Enterprises use Copilot, ChatGPT,
   Claude and others, so we'd need their hooks.
8. **Not yet tested end to end in the cloud.**

### How to prove it, honestly
1. **Accept the point and set the bar in public:** the definition and the test above.
2. **Show the test live:** same agent and tool, TSLA allowed and F blocked; a planted order held for the person; a
   forged request refused; switch it off and everything is allowed.
3. **Close the gaps that make it general,** in this order: the gateway proposes tool labels itself; data-flow
   tracking; multi-turn requests; a request the person signs (AP2-style), carried in standard tokens; published
   benchmark numbers, adaptive attacks included.

## 5. After the code check (2026-12-10)

We had every claim above checked against the code. A second pass tried to knock each one down.

**What holds.** Take a request that names only Apple. A lookup of any other company through a labelled tool is denied at any hop, even though the permit allows it. With intent off, the same lookup is allowed. The seal is a reference (task id plus fingerprint) inside tokens only the gateway signs. It rides on agent-to-agent hops, and tool servers never see it. Every step re-reads and re-checks the task. Agents can't create, swap or widen one.

**Where it leaks:**
- Comparison words, even "Apple vs last week", or any capture failure open reads to 10 unnamed companies without asking.
- Agent-to-agent text, MCP resources and prompts, free-text inputs and tools with no company input are never checked for company.
- Nothing checks the ticker the model picks.
- A new message doesn't end the previous task.

So "7 of 9" in section 3 was generous, and row 8 now says "Partly". Read it as "real but narrow", not as a score.

**Candidate fixes.** We'll pick the best few for the working MVP and grow from there.
1. Comparison words and capture failures ask instead of opening reads, and an off-task read gets an "Add Microsoft?" card.
2. Company checks on agent handovers (typed A2A fields) and on MCP resources.
3. Foundations: admin login, a pinned sign-in provider, real TLS to it, a required encryption key.
4. Shared state across gateway instances and a real model service.
5. A label proposer.
6. Words from network traffic as a front door, and tasks for autonomous agents.
7. Standard tokens and a task the person confirms.
8. Proof with numbers, run on the live stack and read from the gateway's own records. Measure:
   - how often the same-permission test passes;
   - attacks blocked or held;
   - honest steps blocked by mistake;
   - approval cards per task;
   - capture accuracy on a labelled set of requests;
   - capture time and per-step time.

**Kept on the side for a merger (not the MVP goal):**
- per-instance counters, rate limits and revocations;
- one local model with one slot, which no repo deploys;
- one global on/off switch;
- two copies of the code that have drifted apart;
- a gate that relies on our engine treating a missing value as false (real Cedar needs a `has` guard);
- no CI (added in M0, 2026-12-12; tests that start the whole gateway aren't in it yet).

## 6. Enterprise playbook test (2026-12-10)

We walked four real enterprise workflows through the code on paper, step by step, assuming every tool and skill had the best label today's design allows:
- an IT service desk, including a version that a new ticket starts on its own;
- support refunds;
- incident response;
- an office assistant.

A separate reviewer then attacked each walk.

**Today, outside finance, it isn't intent authZ yet.** Of 114 steps, 48 were right, 40 honest steps were blocked, 14 wrong steps got through and 12 weren't handled. The capture form only knows stocks, so every request becomes "open, read-only". With the labels the walk assumed, reads pass whatever was asked, and changes and sends are blocked whatever was asked. Without them, which is the code today, only the 16 finance tools and skills have labels: any other tool step stops at the same "a tool nobody has reviewed" card whatever was asked, any other skill is refused, and prompts and resources pass as reads. Either way the decision doesn't follow the request, so it fails our own test in all four. On 19 ops requests, the real capture model pinned the named service in 0 of the 17 that named one. With a draft ops form, the same model did find the named service, but a reviewer's re-run still caught mistakes ("all pods" taken as a target, a missed "don't", scope taken from pasted text). So the code check and the one-time confirmation stay.

**What carries over unchanged:**
- words only from the front door;
- one capture per message, checked by code;
- the sealed task, re-checked at every hop;
- intent that only narrows;
- approved actions that run once;
- the send-not-asked block, which stopped the planted "forward this" in all four;
- no AI judge anywhere.

**The principles, restated:**
1. Two locks: access control AND this request. The second can only take away.
2. Only the person's typed words make the task. Pasted emails, tickets and alerts inform the work but never decide what's allowed.
3. A model drafts the task once and code checks it. The person sees what was understood before anything consequential runs.
4. The task is sealed and travels with every handover. Nobody downstream widens it.
5. Every step is checked on its content (which thing, what action, how much, to whom), not on the tool's category.
6. Everything an agent acts on traces back to the words. Either the person typed it, or the gateway looked it up from trusted system fields through a known link ("the payment of order 10482").
7. The gateway must understand every tool it checks. Labels name every input that carries authority, any other input asks, and an unknown or changed tool counts as risky.
8. When a step can't be pinned, ask with the exact values, more strictly for riskier steps.
9. The task ends with the request.

**Best picks for the real MVP, in order:**
1. Task templates instead of the stock form, closed by default. Finance becomes one template.
2. Labels v2 that name every input carrying authority.
3. Typed-vs-pasted marking, plus a one-time "here's what I understood" confirmation.
4. The gateway itself links names and IDs back to the words. This is the keystone.
5. Asks that fit real work: "Add X?" grants, the agent carries on after an approval, batch cards, follow-ups.

**Stays hard, for anyone.** These stay on the approval card:
- what a free-text body says;
- judgement calls;
- "only if" conditions on business data;
- open requests;
- whether the requester is genuine;
- raw shell or SQL;
- agents that hold their own credentials.

Playbooks that start on their own need a mandate that admins approve. That's purpose-based authorization, so report it apart from intent.

**Biggest practical risk: too many asks.** Cut them only after picks 1–4 are in.

**Prove it on support refunds.** Setup: a rep using our console, with mock tools in the style of Zendesk, an orders service and Stripe. Pass bar:
- Same-permission pairs flip every time with intent on and never with it off.
- The scripted attacks cause zero silent wrong actions.
- Under 5% of honest steps are blocked, with about one card per consequential request.
- Capture is checked on about 100 labelled support requests.
- Every reason and card is in support words.

## 7. Build list and the no-hardcoding rule (2026-12-10)

**The rule.** The engine works like a calculator: it behaves the same whatever domain we feed it.
- Everything about finance moves out of the code into a finance pack: stock slots, buy/sell, cue words, "place an order" wording, order cards.
- A new domain is a new pack, not new code. A pack holds a task template, labels for its tools, a few declared links and its own wording.
- Pieces every domain needs are engine code written once: money amounts, recipients, following "order → payment" links, parsers for query languages.

We won't build every playbook. Finance is pack 1. One small second pack, support refunds on mock tools, exists only to prove the engine has no finance baked in.

**Build list, in order:**
0. **Split the engine from the domain.** Finance becomes pack 1 and every current test still passes. A check fails the build if finance words show up in engine code.
1. **Generic task template, closed by default.** Capture failures and comparison words never open up reads.
2. **Labels v2.** Every input that carries authority is named, and any other input asks. An unknown or changed tool counts as both a change and a send. Prompts and resources get labels too.
   - **Labels are drafted automatically.** On each MCP sync, the gateway proposes labels and template entries from the tools' names, descriptions and input schemas. An admin approves them once, and a changed tool goes back for review. A tool's own description is never trusted alone; the MCP spec itself calls tool annotations hints that shouldn't drive decisions for untrusted servers.
3. **Typed vs pasted marking, plus one "here's what I understood" confirmation.** Ships together with item 1.
4. **Binding.** The gateway itself links IDs to the person's words through trusted system fields.
5. **Asks that fit real work:**
   - "Add X?" answers are added to the sealed task, and the agent carries on after a yes;
   - batch cards;
   - follow-ups;
   - holds on agent-to-agent calls too.
6. **Agent-to-agent calls.** Skills that act outside gateway tools get typed inputs. Agents that hold their own credentials are flagged, and their risky skills are held.
7. **Proof.** The second pack, plus the numbers from item 8 in §5, run as tests on both packs.
8. **Later track: runs that start on their own.** These are alerts, sensors and schedules, common in manufacturing and airport operations. They have no person's words, so they need an admin-approved playbook with limits, reported apart from intent. The engine keeps a slot for it now: a task can come from a person's words or from an approved playbook, and everything after that is the same. Until that track is built, runs with no person stay blocked while intent is on.

**Agent-to-agent calls today (checked in code 2026-12-10, corrected 2026-12-12).**
- **Intent runs on them,** just as on tools, prompts and resources. `HopOrchestrator.handleSkillInvocation` binds the task and adds intent facts before the policy check.
- **What it checks:** a valid task from a real person rides on the call, and the skill's label fits the request. A skill label can't name a company or a recipient. So whenever the local model captured the request, a skill labelled as a change is blocked as off the request, even when the person asked for an order. A skill labelled as a send is always blocked: either the person didn't ask to send anything, or the skill can't show the recipient they asked for. Only after a failed capture does a change skill ask instead, and that ask is refused (below), as is the ask for a skill with no label. All four skills labelled today are reads, so the demo never hits these cases.
- **What it doesn't check:**
  - The message itself, its text or any structured arguments. A skill label can't name an input (`ToolLabelCatalog`: "a skill carries only free text").
  - An ask can't wait for a person on an agent call. It's refused, because `HoldService` holds tool calls only. The one exception is the step allowance: when it's the only reason to ask, the person still gets the "continue?" card, but the skill step doesn't run, and the agent has to send it again once they continue.
- **Downstream,** the next agent's tool calls are still checked against the same sealed task.
