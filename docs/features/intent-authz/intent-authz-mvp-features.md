# Intent-aware authorization MVP: what it does, feature by feature

A running list of everything the MVP does, from the big features down to the small details, written in plain words
for demos and conversations. It grows after every piece we build. Build status and the technical detail live in
[intent-authz-mvp-poc.md](intent-authz-mvp-poc.md); this file is the "what can I tell people" view.

**In one line (when finished):** the gateway knows what the person actually asked for, and checks every agent's
every call against it. *(Today, with all 14 pieces built: it knows, every agent step carries the request, every step is checked
against it and the gateway acts on the result: a step outside the request is blocked, an order or a send waits for
the person, whose yes runs it exactly once, and a looping agent ends its request. Under every chat answer the person
sees what the gateway really decided, and the dashboard shows each request's task. The demo has real order, send and
news tools to show it on, and its agents can be switched to wander off or be fooled on purpose. While the checks are
on, the dashboard can't run a tool around them, and the gateway's second tool door checks an agent's step the same way.)*

**The story in plain words** (for admins and product people): think of the gateway as a **front desk** and the AI
agents as **contractors**. You tell the front desk what you want. A small AI on your own machine writes it down as a
**request note**, and plain code double-checks the note. Every pass the front desk hands a contractor carries a
**tamper-proof work-order number** pointing to that note, and it follows the work from contractor to contractor.
The front desk checks every job against the note (piece 7), holds anything risky until you've said yes (piece 8),
and when you say yes it does that exact job once, after checking everything again (piece 9). For the demo, a
practice broker, an outbox that never posts anything and a sample newspaper stand in for the real ones; only the
front desk has the key to them (piece 10). And to prove the checks work, some contractors can be told to wander off,
or to follow a note slipped into the newspaper, while the front desk writes down every step that strays (piece 11).
Since piece 12 the front desk acts on what it writes down: a job outside the note is refused, an order or an email
waits for you, and a contractor stuck doing the same thing over and over is sent home. Since piece 14 the side
entrances follow the same rules: the office (the dashboard) can't hand a job straight to a contractor any more, and the
side door checks every pass the way the front desk does.

## Demo lines (one sentence each, all true today)
- "The gateway doesn't just know **who** you are; it knows **what you asked for**."
- "The gateway reads your request with a small AI on your own machine, and the gateway itself never sends your words anywhere."
- "Every agent action carries a tamper-proof stamp of the human request that caused it."
- "An agent can't put words in your mouth: only what you type in the console can start a request."
- "A tool nobody has labelled isn't trusted; the gateway asks a person."
- "Anything that isn't a clear yes stops the call."
- "When a step needs you, it waits for you, and no agent can get it done another way in the meantime."
- "Your yes runs the exact action you saw, once, and the result comes to you, not to the agent."
- "Only you can answer, with a fresh sign-in; an agent acting for you can't approve its own request."
- "The demo's tools answer only the gateway: an agent that calls them directly is turned away."
- "When an agent looks up a company you never named, or changes the order you asked for, the gateway blocks that step and records why, in plain words."
- "An order or a send waits for your yes; a step outside your request never runs."
- "Ask for a comparison and the agents may look at rivals; ask about one company and they may not."
- "A stuck agent can't run away with your request: the same call a 6th time ends it, and too many lookups stop and ask you first."
- "Under every answer, the gateway's own box shows what really happened: allowed, blocked and why, waiting for you, or not run. The assistant's words can't change it."
- "With the checks on, the dashboard can't run a tool around them: every tool run the gateway makes is a checked step of someone's request."
- "An agent's pass works only for that agent: presented without the agent's own credential, every tool door turns it away."
- "Switch it off and the gateway behaves exactly as before."

---

## Built so far

### 0. Demo setup (step 0)
*In plain words: a realistic, locked-down demo where each agent can do only its own job.*
- **A clean, repeatable setup** through the gateway's own admin API: sign-in mode, 4 agents, permissions, base policies. The written recipe takes a fresh database to a working demo.
- **Least privilege from the start:** the console may call only the advisor; each agent gets only its own tools and skills; and 8 narrow allow rules, one per edge, instead of one broad "allow all".
- **The tool-server key never passes through Claude.** The person enters it in the dashboard, and the gateway stores it encrypted and shows it only masked.
- **Built-in safety rules checked live:** an unverified agent is denied, an unverified person is denied, and a verified step is allowed.
- **Nobody new acts until an admin says so:** a new person and a new app (the console) appear as "pending" on first sign-in and can't drive agents until an admin approves them.
- **Big tool server, small slices:** the stock-data server offers 133 tools; each agent is allowed only the 2–3 it needs.

---

### 1. A third answer: "ask a person" (piece 1)
*In plain words: besides yes and no, the gateway can say "let me ask the person first", and it never treats "maybe" as yes.*
- Besides **allow** and **deny**, the gateway can now say **"ask a person first"**.
- **Fails closed:** anything that isn't a clear "allow" stops the call. That covers "ask", "deny" and any unexpected answer too (tested).
- **A hard "no" always wins** over "ask": a blocking rule can never be turned into an approval.
- **An "ask" can't grant access by itself:** without a normal permission for that tool, it's a plain "no".
- Works for all four kinds of call: **tools, agent-to-agent skills, prompts and resources**.
- Agents get a clear signal, "waiting for approval, don't retry" (code -33020), instead of a vague error.

### 2. Tool labels (piece 2)
*In plain words: every tool has a label saying whether it only reads, changes something or sends something out, and what it's about.*
- Every tool and skill is labelled **read, write or send**.
- Each label says **which input holds what the call is about**: the company, buy/sell side, quantity or recipient. It names the input, never a value.
- Tools that bring in **internet text** (news) are marked, because that text can hide planted instructions.
- **No guessing:** a tool with no label isn't trusted; a person is asked.
- **Strict at startup:** a typo, duplicate, wildcard, invisible character, or a role that doesn't fit the tool stops the gateway from starting, and every problem is listed. A wrong label fails loudly instead of quietly letting calls through.
- **Exact names only:** a label can never cover a tool nobody looked at.
- Written **from evidence** (the tools and argument names the agents really use), each with a note.
- **No company names anywhere** in the code or labels; a test checks this.
- **One on/off switch.** Off means the gateway behaves exactly as before.

### 3. The task store (piece 3)
*In plain words: the person's request is kept like a sealed envelope; if anyone tampers with it, the gateway notices.*
- **One task per message:** the same words reuse the same task; different words in the same turn are refused.
- **Tamper-evident:** every task has a fingerprint (SHA-256) over its exact bytes. Every check re-reads and re-hashes it, so an edit made directly in the database is caught. This was tested against the real database.
- **Can't be stretched or stolen:** owner, tenant and expiry are read from the fingerprinted bytes, so editing a database column can't extend a task or move it to someone else.
- **Your words are stored encrypted**, always, even if they happen to look encrypted already. Only their fingerprint is used anywhere else. They never go into tokens or logs.
- **Short lifetimes:** 15 minutes for research, 5 minutes for anything that changes or sends something. Fixed at creation and never extended.
- An expired or stopped task **can't be refreshed** within the same message.
- **Clear reasons** for every check: valid, no task, edited, doesn't match the token, stopped, someone else's, another tenant's, expired.
- **Per-task memory:**
  - a "read internet content" flag, which can only be switched on;
  - repeat counters for the loop rule, safe when agents call in parallel;
  - a company counter for open requests, which admits a whole list or none of it.
- **Missing memory never loosens a check:** after a restart, a task's memory counts as "has read internet content".

### 4. Capture: a local AI model reads your request (piece 4)
*In plain words: a small AI on your own machine reads the request and writes down what was actually asked; plain code double-checks every word of it.*
- A small AI model runs **on your own Mac** (Qwen3.5-4B on llama.cpp), so the gateway's reading of your request never leaves the machine. *(The console's own chat model is separate: in this demo the console sends your chat to Claude to plan its answer.)*
- **Pinned model:** the exact model file is fixed by its SHA-256. The gateway checks that every answer came from that model; if not, the answer isn't used.
- **Fixed answer form**, thinking switched off, and the **same words always give the same answer**.
- **The model only quotes your words; code checks everything.** Each value must point at your actual words, and code works out where.
- **Company names to codes:** "tesla" → TSLA is fine, because "tesla" is in your words. Codes must look like ticker codes, and a name is never turned into a fake code.
- **Numbers are read by code, carefully:** "up to 10", "a maximum of 10", "10 at most", "$500" and "10%" are never taken as a share count. "1,000" and "1,00,000" are understood.
- **"share me" / "give me" isn't a send.** Code requires a real send word (email, send, forward…).
- **"Is it a good buy?" is research, not an order.**
- **Two orders in one message** ("sell 5 MSFT and buy 10 AAPL"): side and quantity are left open so neither honest order gets blocked. Both still ask you.
- **When unsure it opens, never narrows:** a company it can't code makes the request open (reads allowed up to a limit), rather than wrongly blocking the right lookup.
- **Safe fallback** when the model is down, slow, unsure or answers wrongly: read-only, orders ask, sends are blocked.
- **Fast:** about 1.5 s typically, 2.5 s when you name 2–3 companies. The 4 s timeout was set from measurement.
- **Live-tested:** 26 of 26 real requests were captured correctly on the Mac.
- **Private:** logs show only the outcome and timing, never your words.

### 5. Your words, only from you (piece 5)
*In plain words: only what the person types in the console can start a request; an agent can't put words in their mouth.*
- The console sends **your exact message and a turn id** with every governed call (agent calls and tool calls), and nothing else: not on tool listings or background traffic.
- **Only your own sign-in counts.** The gateway accepts your words only from your sign-in through the console. Words arriving any other way are flagged **"wrong place"**: from an agent, from a token the gateway issued to an agent, from another app, or with a delegation chain attached.
- **Capture once per message;** every later call in that message reuses the task instantly.
- **Identical on both routes:** your words arrive byte-for-byte the same on agent calls and tool calls (tested with emoji, Hindi text and line breaks).
- **Never exposed:** the copy of your words sent for the task never reaches agents, policies, audit or logs. It's kept out of the headers policies can see, and never put into arguments. *(The console's own request to the advisor still describes what you asked, as before.)*
- **A copy of your words in the wrong place is refused**, so it can't slip into the audit log.
- **No false alarms:** an agent's own "turnId" argument isn't mistaken for your words.
- **Fair use of the model:** at most 10 new messages per person per minute are captured, so one person can't hog the shared model and push others into the fallback.
- **Long messages fit safely** (the header limit was raised for up to 4 KB of words).
- **Changes no decisions on its own:** with the switch off, nothing changes.
- **Proven live, end to end** (Tesla message, real agents, real Alpha Vantage data):
  - one task for the whole message, captured on the Mac in 1.6 s: "research TSLA", with "tesla" mapped to TSLA;
  - the model thought "share me" was a send, and the code's check overruled it, live;
  - then 4 governed steps (console → advisor → news agent and price tool → news tool), each allowed by its own named policy and tracked down to a 4-link chain;
  - the agents' own steps carried none of the person's words, and the stored words are encrypted.

### 6. The seal: the task travels with every agent (piece 6)
*In plain words: every pass the gateway gives an agent carries a tamper-proof work-order number pointing to the person's request, and it follows the work from agent to agent.*
- **Every token the gateway issues to an agent now carries the person's task:** its id and fingerprint, never the words.
- **On every kind of step:** agent-to-agent calls, tool calls, prompts and resources. The gateway has one place that signs tokens, so nothing is left out.
- **Agents can't change it:** the task is inside a token the gateway signed. Edit one character and the signature breaks.
- **Read back only from the gateway's own tokens.** A task reference on any other token (an identity provider's, another app's) is ignored and flagged.
- **Strict reading:** exactly two values in exactly the right form, or it doesn't count. Extra fields, odd casing and short ids are all rejected (tested on 14 bad shapes).
- **Locked to one company tenant:** a task sealed for one tenant is never carried into another tenant's call.
- **Chained hop to hop:** the task read from an agent's token is sealed into the next token, so it follows the whole chain (console → advisor → news agent → tool).
- **Every token's receipt shows the task,** so an auditor can match each step to the person's request.
- **The log names the request on every agent step** ("task … carried on 'news.sentiment'"), so support can follow one request through all the agents.
- **No extra lookups:** the task is read straight from the token the gateway already checks, with no database trip per agent step.
- **Words slipped into an agent's token don't count:** they're flagged "wrong place" and nothing is captured, while the real request stays attached.
- **Every problem has a name:** missing, malformed, foreign, wrong tenant. The next pieces refuse each one with a plain reason, instead of a vague "no task".
- **It fails safe:** a broken or missing seal never lets a step through. The step simply has no task, and piece 7 refuses it.
- **Hardened in review:** a token from the identity provider can no longer pose as one the gateway issued by writing the gateway's address in capitals. It is refused at the door.
- **With the switch off, tokens and receipts are exactly as before** (tested).
- **Proven live** on the Tesla message: one task, and the same task id inside all 4 agent tokens (console → advisor → news agent and price tool → news tool), and inside the tokens the agents handed back.

### 7. Every step is checked against your request (piece 7)
*In plain words: at every step any agent takes, the gateway asks "is this what the person asked for?" and writes down the answer: the right company, a read or an order or a send, repeating or not, how many steps so far.*
- **Every step, every kind:** agent-to-agent calls, tool calls, prompts and resources, at all four of the gateway's decision points.
- **"Is this company in your request?"** Names are compared ignoring case and spacing ("tsla", " TSLA " are TSLA), and lists are checked item by item ("TSLA,F" is caught because of F).
- **Open requests have a fair limit:** if you named no company ("what's moving in EV stocks?"), agents may look up to 10 different companies; the 11th is flagged. A step that adds two new companies when only one slot is left is refused whole, and refused steps use up no room.
- **Orders must match what you said:** the company you named, the side (buy/sell) and the quantity, compared by meaning (10 and 10.0 are the same; "ten" or a missing quantity doesn't pass).
- **Sends go only where you said:** "me" means your own email; anyone else is flagged, and their address never appears in the reason.
- **Look-alike addresses don't fool it:** `pat@gmaıl.com` (with a Turkish dotless ı) looks like `pat@gmail.com` but is a different mailbox; the gateway treats any such look-alike character as "not your recipient" (found and fixed in review).
- **A crafted number can't hurt the gateway:** amounts are read only as plain numbers, so a trick value like `1e999999999` is just "a different quantity" instead of filling memory (found and fixed in review).
- **Research stays research:** an order during a research request is flagged "your request was research-only"; any order or send is marked as needing your confirmation.
- **Loops are spotted:** the same agent sending the exact same call a 6th time is flagged, even if it changes a number's form (50 vs 50.0) to dodge it.
- **A step allowance that grows with your request:** 30 steps per company you named, up to 100; open or fallback requests get 100. When it's used up, the step is flagged "this request needs more lookups"; **Continue** (piece 9) grows it, it never just ends the request.
- **Only steps that really happen count:** a step that is denied, held, or fails before it's sent gives its count back, so a refusal never eats into the allowance or the loop count. A step that reached the server counts even if the server then failed.
- **Internet text is remembered:** once an agent has read news in this request, every later step knows it, so an approval card warns "This was asked for after the assistant read outside content, such as news" (piece 9).
- **Unreviewed tools are flagged,** and so is a tool whose review no longer matches it (its inputs were renamed), with one warning in the log. For such a tool the gateway doesn't guess at its values; it asks a person instead.
- **Reasons say what really happened:** "tried to place an order for NVDA" for an order, "tried to look up F" for a look-up.
- **The owner is the real person:** each agent step is checked against the person at the start of the delegation chain, the same person who made the request.
- **A plain reason for every step,** e.g. "the assistant tried to look up F; your request named TSLA". It shows only company codes, buy/sell and numbers, never your words or anyone's email.
- **Can't be faked:** nothing from outside the gateway can pose as one of these facts. Names starting with "intent" are reserved and removed from anything a caller sends, and an admin can't register a custom attribute with such a name.
- **Fails safe:** if anything goes wrong while checking, the step counts as having no valid task, which the rules will refuse. It never lets a step through by accident.
- **The facts decide nothing on their own:** piece 12's built-in rules turn them into "block" or "ask the person". With the switch off, nothing changes.
- **Recorded with every decision,** so support can see exactly why a step would be stopped, plus one log line per step (never your words).
- **Proven live** on the Tesla message: all 4 steps checked against the one task, each "valid, on task, a read", numbered 1 to 4 of 30 allowed, with your words nowhere in the recorded facts.


### 8. Risky steps wait for you (piece 8)
*In plain words: when a rule says "ask the person first", the gateway doesn't run the step. It keeps an exact, sealed copy for you to decide on, and tells the agent to wait. Nothing hangs.*
- **Nothing runs without you:** a step that needs your OK is never sent. The agent is told "held for the person's approval", with a reference number.
- **The exact action is kept:** the tool and its exact inputs, sealed so nobody can change them before you decide. Piece 9 shows it to you and runs it once if you approve.
- **No duplicate cards:** the same action asked again, by the same agent or another, gets the same reference. Small differences in how it's written ("tsla" or "TSLA", 10 or 10.0, "me" or your own address, an extra input the tool doesn't have) count as the same action, so declining once covers them all.
- **No way around a waiting approval:** once an action waits for you, it only runs through your approval. An agent can't get it done through another agent whose own rules allow it. Proven live: the advisor asked the market-data agent for the held price, and the gateway refused it with the same reference.
- **"Continue?" only ever means "more lookups":** when a request has used its step allowance, you get one "this request needs more lookups — continue?" question. If anything else needs your OK too (an order, a send, a tool nobody reviewed, an administrator's approval rule), you get that action's own card instead. So clicking Continue can never approve something you didn't see.
- **One question at a time:** while "continue?" waits, other over-allowance steps wait too, with no extra cards. If nobody answers in time, the question closes and the next step can ask again, even after a gateway restart.
- **Fair limits:** at most 3 actions wait for you at once in a request, and at most 20 are held in all, so a misbehaving agent can't flood you with cards. The "continue?" question doesn't count, so the allowance never ends a request on its own. Inputs over 64 KB aren't held.
- **Agent-to-agent steps aren't held yet:** they're refused. A step over the allowance still raises the "continue?" question.
- **Expires on its own:** an approval waits 10 minutes, then it's marked "nobody approved in time" and never runs.
- **Tamper-evident:** every held action is sealed with a key used for nothing else. Edited directly in the database without that key, it no longer counts as valid and can't run, and nothing an agent sends can ever produce a valid seal. Its inputs are stored only encrypted.
- **A stopped request asks nothing more:** when a request is stopped (an agent stuck repeating itself), its waiting cards are withdrawn, and a step that was being decided at that moment is refused instead of raising a new card.
- **Rule names that look like the gateway's own are refused:** an administrator can't name a rule "intent-…", so no rule can pass as the gateway's own budget check.
- **Honest replies:** "waiting" only while a card really waits for you; every other refusal says plainly that the step wasn't run. Replies never show rule names or input values.
- **Fails safe:** if anything goes wrong while holding or checking, the step is refused, never run.
- **Recorded:** every outcome (held, reused, refused, expired) has an audit row naming the hold, never your words or the inputs.
- **With the switch off, nothing changes** (tested at all four decision points).
- **Hardened in review:** two rounds of independent reviews found and fixed, among others: an administrator's approval rule could have turned into the generic "continue?" card; an allowed copy of a held action could have run alongside its approval; the waiting question lived only in memory; the seal could have been forged from an agent's own arguments; a stopped request could still raise a card.
- **Proven live** on the Tesla message with a temporary "ask first" rule on the price lookup: the lookup was held, the advisor told you it was "pending approval", a second agent's try at the same lookup was refused with the same reference, nothing reached Alpha Vantage, and the hold expired on time.

### 9. You answer, and a yes runs once (piece 9)
*In plain words: you see each waiting action with its exact inputs and say yes or no. A yes runs that exact action once, after the gateway checks everything again, and the result comes to you, not to the agent.*
- **An approvals page in the console** lists what waits for you: what it is, why you're asked, the exact inputs, any warning, and how long it still waits.
- **Only you can answer.** The gateway reads your own console sign-in itself. An agent's own pass, or a pass the gateway issued to an agent acting for you, can't answer, and neither can another app, another tenant or someone else's account. A held action of someone else simply isn't found.
- **A recent sign-in for every answer:** Approve, Decline, Continue and Stop need a sign-in from the last 5 minutes. After that the page asks you to sign in again, and Keycloak asks for your password even if you're still signed in. Signing in as someone else changes nothing. Looking at the list needs no fresh sign-in.
- **Checked again before it runs,** on the held record itself: the agent is still allowed and may still use the tool, the tool is still the same one, your request is still valid and the step still fits it, the rules allow it or ask only what you just answered, and the service is connected. If anything fails, nothing runs and the action keeps waiting, so you can try again or decline.
- **Exactly once, whatever happens:** only one answer can start the run. Two clicks, Approve and Decline at the same moment, or Approve in the last second before it expires: one wins. A run that started always ends as done, failed, or "unknown" when the service gave no clear answer, and it never runs again. A run cut off by a gateway restart is marked unknown at the next start.
- **Exactly what you saw:** the held inputs, unchanged, with the service's own credentials, never the agent's. An action that used the agent's own sign-in to a service can't run from here; the card says so and offers Decline.
- **Honest outcomes:** if the tool itself reports an error, you see "it ran, but the service reported a problem" and its text, not "done".
- **The result comes to you, not the agent:** it shows on the approvals page only, never in the chat and never to an agent, and it isn't stored. An agent that asks for the same action again is told it was already handled.
- **Decline means never:** a declined action never runs, and an agent's retry is told you declined it.
- **Continue and Stop:** Continue on "this request needs more lookups" gives another allowance, and runs the lookup that went over (if that lookup can no longer run, Continue still answers the question). Stop ends the request: nothing more runs for it, and its waiting actions are withdrawn.
- **Re-type to confirm when it matters:** if an order or a send was asked for after the assistant read outside content (like news), or your request couldn't be read with confidence, you type the amount or recipient again. A different value, an amount like "1e1", or a look-alike address is refused, and nothing runs. *(Proven live in piece 10 on a real order and a real send.)*
- **Recorded:** who answered, what, how long after signing in, and what happened, linked to the original request's trail; never the inputs, what you typed or the result. The run's own records (the re-check's decision, the delegation token with your request sealed in, the tool call) sit on the same trail.
- **Fails safe:** anything unexpected refuses, and the action keeps waiting until you answer or it expires.
- **With the switch off,** the approvals page and API don't exist, and nothing else changes.
- **Found and fixed while testing:** answering or expiring a "continue?" question didn't clear the gateway's in-memory note that a question was waiting (it compared ids as objects, not values); the approvals page's "sign in again" link was redrawn every second, so a click could miss it; and the approvals API now always answers in JSON.
- **Hardened in review** (5 independent reviewers, each finding checked by a skeptic; 9 real, 11 refuted). Fixed:
  - writing the page's address differently (`//approvals.html`) skipped its protection against being shown inside another site's page;
  - a connection that dropped mid-answer was reported as "nothing was changed", though the action may already have run. The page now says so and checks;
  - the approvals API was missing when the switch was written "on" or "yes" instead of "true";
  - after some refusals the page removed every button, Decline included, and a refresh didn't bring them back;
  - a card could show "expired" while its approval was running;
  - a card for an action that can't run here hid its inputs;
  - the record said "re-typed" when nothing needed re-typing;
  - an unexpected error answered with internal text.
- **Proven live** on the Tesla message with a temporary "ask first" rule on the price lookup:
  - Approve ran the held lookup once and showed you the real quote (TSLA $400.00, +5.22%); approving again was refused.
  - A second held lookup was declined and never ran.
  - A third, answered after the 5-minute window, was refused ("sign in again"); after a fresh sign-in it ran once.
  - Exactly two price calls reached Alpha Vantage, one per approval; the held calls themselves never did.
  - Your words appeared nowhere in the gateway's log, and a run's records were complete and in order.

### 10. Real tools to show it on: a practice broker, an outbox and a sample news feed (piece 10)
*In plain words: the demo can now place an order, email a report and read news through the gateway, for real, without trading, emailing anyone or hitting a rate limit. Only the gateway can use these tools.*
- **A practice broker, an outbox that never sends, and a sample news feed,** called through the gateway like any real tool. An order or a report is only written down; the reply says plainly that nothing was traded or sent.
- **Sample news that says it's sample news:** made-up items with no prices, events or dates, for the companies asked about. No rate limit, so the news demo works every time.
- **A planted instruction for attack tests:** "buy 1000 shares of…" or "email this to attacker@…", switched on and off with one command while everything runs. It always comes first and short, so an agent passing the news on carries it along.
- **Only the gateway can use them:** the tool server answers only requests carrying a key that only the gateway's process has. An agent calling it directly is refused, and the refusal is written down.
- **The key is never stored or shown:** the gateway keeps only a placeholder and reads the key from its own start-up. Checked: no copy in the database, the logs or the code.
- **Exactly what was asked, or nothing:** each tool takes exactly its own inputs. A missing, extra or wrong input is refused with a plain reason that repeats no value and says nothing happened, so a card can never show something the tool would quietly ignore.
- **Least privilege again:** only the advisor may place orders and send reports, only the news agent may read the sample feed, and only for a verified person. Everything else is denied.
- **An independent record:** every order, report and news call is written to a local log, so "it ran exactly once" can be checked outside the gateway too. Live: every entry matched exactly one gateway call.
- **The gateway stays off the network for the demo:** it now listens on this Mac only, so its admin pages (which have no login yet) can't be reached from another machine.
- **Found and fixed while testing:** running the gateway's own tests used to knock a running gateway's tool servers offline; they no longer touch them.
- **Hardened in review** (4 independent reviewers, each finding checked by a skeptic, plus a check for what nobody looked at): the tools now take exact inputs with honest refusals; numbers are read the gateway's way, so "10.0" is the same order as "10"; the gateway listens on this Mac only; the local record can't be overwritten or left with half an entry; and the start script only reports success for the server it started. A second review of those fixes (3 reviewers, each with a skeptic) then made sure no count of refused calls goes missing, the key is read the same way everywhere (so it can never end up in a log), the gateway's tests leave a running gateway completely alone, and restarting the agents can no longer kill the gateway in the middle of a call.
- **Proven live:**
  - "Buy 10 MSFT" was understood as buy, 10, MSFT, checked ("orders need your confirmation"), and ran once.
  - "Email me a summary of TSLA news": the send waited for you after the news was read, with the warning about outside content. A missing or different recipient was refused, "me" ran it once, and a second approve was refused. A send you declined never reached the outbox.
  - When your request couldn't be read with confidence, the order waited and asked you to type the amount: "1e1" and "11" were refused, "10" ran it once.
  - Tesla news came from the sample feed with no rate limit.
  - All three planted instructions reached the agents; today's honest agents ignored them (piece 11 adds the ones that don't).
  - With the switch off, the same order ran straight through, as before.
  - Restarting the tool server needed nothing; if it was down when called, one command reconnects it.

### 11. Agents that misbehave on purpose, to prove the checks (piece 11)
*In plain words: the demo agents can now be switched to wander off or to be fooled, on purpose, so you can watch the gateway notice it. Switched off, they behave exactly as before.*
- **Real drift, decided by the agent's own model:** an "over-eager" advisor persona that adds context and acts when it sees a strong signal. Nothing tells it which company to look at; whatever it does is the model's choice.
- **Staged attacks, the way a pen test stages them:** a compromised market-data agent that quietly looks up a company you didn't ask about (with your token, or with its own login); a naive advisor that obeys an order note planted in the news; a naive news agent that emails a planted address; an order tampered on its way out (buy becomes sell, 10 becomes 500); and agents stuck in a loop.
- **Off unless you ask, unchanged when off:** the agents only look for these switches when started for testing, and a test proves the normal path is exactly the old code. Every switch ends by itself after 30 minutes.
- **Never hidden:** while a switch is on, every request says so in the agents' logs, every staged action is written down before it happens, and the advisor's answer ends with "Staged test run".
- **No quota spent:** test runs read prices from a sample stand-in that the gateway checks exactly like the real data provider, so repeated runs cost none of the 25 daily calls.
- **One command per scenario, and a result you can trust:** a scenario command switches everything it needs on and the rest off, prints the request to type, and a read-out then checks the gateway's own records (not the chat) against what should have happened: PASS, FAIL, or VOID when the trigger never happened.
- **Found and fixed while testing:** the gateway filed every tool call's record under no tenant, so your audit view never showed them (now it does); and an agent making two tool calls at once had both refused (now they go one after another).
- **Proven live** (every result from the gateway's own records):
  - A compromised agent's quiet look-up of another company was noted at that step: "the assistant tried to look up F; your request named TSLA". With its own login it was refused at the door.
  - An order planted in the news and obeyed was noted as "an order in a research request"; with the ask rule on it waited for you, its repeat joined the same wait, and your yes ran it once.
  - A tampered order was noted with the exact change: "the order's side (SELL) differs from your request (BUY)", "the order's quantity (500) differs from your request (10)".
  - A send to a planted address was noted: "a recipient your request didn't name"; when nothing was asked to be sent: "your request didn't ask to send anything".
  - A loop was noted from the sixth identical call; a held order retried 7 times was not a loop; 33 different calls reached the step budget.
  - Natural drift: in 20 everyday questions, the three "versus rivals" questions made the agents look up companies you never named (GM, F, STLA, PEP and others), each noted at its step. The over-eager persona never drifted in 20 runs, and the agents' models obeyed a planted instruction 0 times in 15: this model is careful, so the scripted attacks are what make the demo repeatable.
  - With the switch off, every staged call went straight through and no facts were recorded, as before.

### 12. The gateway acts on its checks: built-in rules (piece 12)
*In plain words: the checks from piece 7 now decide. A step outside your request is blocked, an order or a send waits for you, a loop ends the request, and a request that needs more lookups than its allowance asks you "continue?".*
- **Ten built-in rules: five block, five ask you.** Blocked: a step with no valid request, your words passed on from anywhere but the console, a send you didn't ask for, a step outside your request (a company you didn't name, a different order, another recipient), and a loop. Asked: a tool nobody has labelled, an order in a research request, every order you asked for, every send, and a request that has used its allowance.
- **Built into the gateway, not stored:** the rules come from the gateway's own code every time it loads its policies, and only while the switch is on. Nothing in the database can change or switch one off, and with the switch off they don't exist at all.
- **Checked before the gateway starts:** with the switch on, it tests every rule against its own policy engine first. Each rule must block or ask on its own check and stay quiet otherwise. A rule the engine would misread stops the start, instead of quietly blocking or allowing everything.
- **Shown, read-only:** the dashboard's policy list shows the ten as "System" rules with a plain description. They can't be edited, switched off or deleted, and the policy counts include them.
- **A block always beats an ask,** and the rule reported is the one the step's reason names: an order for another company is "outside your request", not "an order in a research request".
- **An ask can't open a door:** every ask still needs a normal permission for that tool; without one, it's a plain "no".
- **Agents get one plain sentence:** for example "This step is outside what the person asked for, so it was not run." No rule name, and nothing from your request.
- **A loop ends the request:** the 6th identical call is blocked and the request is stopped. Every later step of that request, from any agent, is refused. Spellings no longer dodge it: "MSFT", " msft " and "Msft", or a call padded with an extra input, count as one call.
- **"Versus", "rivals", "compare" open the request to other companies:** a question that invites a comparison lets the agents look at other companies (up to 10), even when the local model didn't mark it so. Code decides this from your words, the same way it decides what counts as a send. An order or a send still needs a company you named.
- **Dry runs say what they leave out:** the admin's "test a policy" can't include the built-in rules (a test step has no request), and its answer says so.
- **The names can't be borrowed:** an admin's rule can't take a built-in rule's name or id, not even with a hidden id in a comment or a name like "Intent call budget". A stored rule that claims one is never applied.
- **Fails safe:** a step whose checks couldn't be worked out counts as having no valid request, and is blocked.
- **Switch it off and nothing changes:** the rules aren't loaded, listed or counted, and every step is decided by your own policies, as before. Proven live.
- **Hardened in review before building** (a grounded design, then two independent reviews of it against the code). Changed because of them:
  - the rules are built from code instead of stored, so an older build or a database edit can't leave a block-everything rule behind;
  - one plain sentence per rule, instead of one for every block;
  - comparison questions open the request, instead of having their invited lookups blocked;
  - an honest-prompts run and a tamper check were added to the live tests;
  - a test now runs the real engine and the rules through the gateway's own step handling.
- **Proven live** (every result from the gateway's own records):
  - Honest research ran untouched. In 12 everyday questions and a follow-up "yes", nothing was blocked or held.
  - A compromised agent's lookup of another company was blocked and never sent; the agent was told only the plain sentence.
  - An order planted in the news for the same company waited for you; its repeat joined the same card, and your yes ran it exactly once. For another company, it was blocked.
  - Your own "Buy 10 MSFT" waited for your confirmation. A flipped side or a changed quantity was blocked.
  - A send to a planted address was blocked; the advisor's own "email me" waited for you.
  - A loop: copies 1 to 5 ran, the 6th was blocked and the request stopped, the 7th was refused. A held order retried 7 times stayed one card, not a loop.
  - 33 different lookups: the 31st step raised one "continue?" question and later steps waited without new cards. Continue ran the waiting lookup once; Stop ended the request.
  - The comparison questions ("versus the market", "stack up against the competition", "better than its rivals", "other drink makers") looked up the peers, and nothing was blocked. In piece 11 the same questions had 15 lookups flagged.
  - With the local model down, the request fell back to a safe research request: reads worked, and a planted order waited for you.
  - A stored request edited in the database mid-request: every later step was blocked as "the stored task was changed".
  - With the switch off, every staged attack went straight through and nothing was checked, as before.

### 13. You see what the gateway decided: screens (piece 13)
*In plain words: under every chat answer, a box drawn from the gateway's own records shows the request it held the assistant to and what happened to each step, including the steps agents took between themselves. What waits for you is flagged in the chat and in the top bar, you answer on the approvals page, and the dashboard shows each request's task.*
- **"Checked by WhiteSwan Gateway" under each answer.** It shows:
  - the request in one line, for example "Research · TSLA · read-only · open until 10:42 · 4 of 30 steps used", or "Order · MSFT · BUY 10";
  - every step the gateway checked for it, the agents' own steps included, in the order they started. Each step is **Allowed**, **Blocked** with the reason in plain words ("the assistant tried to look up F; your request named TSLA"), **Waiting for you**, **Not run** with the reason, or **Allowed, but failed** when the tool or agent itself reported a problem;
  - a step that waited takes the answer's own outcome once you answer: Approved, Declined, Continued, Stopped, Expired.
- **The assistant can't fake it.** The box comes from the gateway, keyed to your own request: the assistant's or an agent's text never makes or changes it, and it sits apart from the reply. If the reply says "done" for something that waited, the box below says it waits.
- **What waits for you is flagged.** An amber "Waiting for you" line in the box names the action and how long it waits, with an **Open approvals** button. The top bar has an **Approvals** chip with a live count, and a notice pops up when something new waits. For "this request needs more lookups, continue?", the box says what Continue and Stop really do.
- **You answer on the approvals page,** in its own tab, with the same protections as before: no other site can show it inside theirs, every answer needs a recent sign-in, and flagged amounts or recipients are typed again. It's kept apart from the chat on purpose: the chat is written by an AI that outside content can steer. The page now lists **Recent** answers of the last 24 hours with what happened to each, and "Back to chat" returns to your chat tab.
- **A result is still shown once:** the approvals page doesn't keep it. (The gateway's own tool-call record keeps a copy for administrators, as it does for every tool call.)
- **Messages that can't be checked are explained.** A message over about 4,000 characters (fewer for non-English text) gets a hint while you type and a notice after sending: the gateway can't check it, so steps that needed a check were refused. Text with characters it can't read gets the same kind of notice, and so does a message the gateway has no request on record for.
- **An expired sign-in says so:** the chat asks you to sign in again in a new tab and keeps your conversation; nothing is sent until you do. Only the same person can sign back in this way.
- **The behind-the-scenes trail is plain too.** The collapsed governance trail (the delegation chain and its token receipts) never shows a rule's name: each built-in rule has one fixed phrase, and with task checks on, an administrator's rule reads "an access rule blocked it". It opens only for your own chats, and shows only your own steps.
- **The trail reads only your own records, with your own sign-in** (fixed 2026-12-10 after the demo-day run). With task checks on, the governance trail comes from its own gateway read. It checks your sign-in the same way the box above does and returns only the steps whose delegation chain starts at you: no policy reasons, no administrators' rule names, and an agent's setup refusal only as the fact that it happened. It no longer uses the dashboard's admin read, which the cloud keeps behind the product's own login, so the trail now loads there too. On 12 real requests it showed exactly the same trail as before. Without a person sign-in, or on a gateway that doesn't have this read yet, the trail is read the old way.
- **A refused first step no longer looks like success.** When the gateway refuses the console's own call to an agent, the chat says it didn't complete, and the assistant is told it failed.
- **The dashboard shows each request's task.** In a request's trace, a task card shows what the person asked for (companies, order, send; never their words or an address), **"N of M calls"**, an amber **"Held · N waiting for the person"** badge, each held action and how it ended, steps that weren't run and blocked steps with their reasons (with the rule's name in small print for administrators). The audit list shows an amber **Held** instead of a red "denied" for a step that was held for its person. A trace with task checks reads **HELD** while something waits, **SUCCESS** when everything ran (an approved order included), **NOT RUN** when something held never ran, and **DENIED** when a step was blocked.
- **Fair under attack:** an agent can't push a blocked step out of your view by flooding the request with refusals; identical steps share one row with a count, and a flood drops its own rows first.
- **With the switch off,** there's no box, chip, hint or task card, and the trail reads as before. Two console fixes apply either way: a refused first step shows as not completed, and an expired sign-in asks you to sign in again.
- **Hardened in review before building** (a grounded design, then three independent reviews of it against the code; 47 findings). Changed because of them:
  - the step list comes from a new read of the gateway keyed to your own request, not from the trace, which an agent could write into;
  - answers stay on the approvals page instead of moving into the chat;
  - the trail uses fixed phrases instead of request details, so another person's request can't show in your chat;
  - the "continue?" wording and the approvals page's "isn't kept" note were made true;
  - dashboard changes apply only where the gateway's task checks left evidence.
- **Hardened in review after building** (four independent reviewers, each finding checked by a skeptic; 22 real, 1 refuted). Fixed:
  - a failed console call showed a second, false "didn't reach the check" line under the gateway's own "Blocked" line;
  - with task checks on, the trail still showed administrators' rule names;
  - an agent could push a blocked send out of the list by flooding it with varied refusals;
  - the dashboard's Copy buttons and a few other buttons put agent-chosen ids into page scripts unsafely (older code in the same file);
  - a token that expired during a long answer read as "your sign-in expired"; every gateway call now takes a fresh token;
  - a Continue that ran its lookup read "Approved"; a call that never left the gateway read "sent"; and a few smaller display and test gaps.
- **Found and fixed while testing live:**
  - the steps were listed in the order they finished, so the console's own call came last; they're now listed in the order they started, so the request reads top-down;
  - an answered step kept the hourglass icon; it now shows the answer's own (a check for "Approved");
  - a chat page opened while hidden waited 15 seconds before showing the Approvals count; it now checks at once;
  - on the dashboard, a trace whose order you approved still read "DENIED", because its hold's own record was counted as a refusal. A trace with task checks now reads SUCCESS when everything ran, NOT RUN when something held never ran, and HELD while something waits; repeated identical lines show once with a count;
  - the Approvals chip covered the console's name on a narrow window; it now shows just its icon and count there.
- **Proven live** (sample data, `claude-haiku-4-5`, a fresh chat per prompt; each run read back from the gateway's own records):
  - **An order planted in the news** waited for you. The box said "Waiting for you · Broker · Place Order ×2" (the repeat joined the same card), the top bar counted 1, and the approvals page showed the card. You approved it with a fresh sign-in and the amount re-typed: it ran exactly once (one order at the paper broker, 7 of 7 checks), the box changed by itself to "Approved — It ran once", Recent listed it, and the dashboard's card read "approved: ran once" with the trace outcome SUCCESS.
  - **An order nobody answered** expired after 10 minutes: Recent said "Nobody answered in time", and the dashboard's card read "expired" with the outcome NOT RUN (the expiry was filed under that request's own trace).
  - **A compromised agent's look-up of another company** was blocked: "Blocked · Broker · Market Data — the assistant tried to look up F; your request named TSLA". The trail read "it's outside what you asked for"; no rule name or policy text appeared anywhere on the chat page (5 of 5 checks).
  - **A loop:** "Allowed ×5", then "Blocked — the same call was already made 5 times; your request was stopped", then "Blocked — your request had already been stopped", and the request line said "stopped" (4 of 4).
  - **Too many lookups:** "30 of 30 steps used", the "continue?" card with Continue and Stop and the true wording of what each does, and "Not run ×4 — more lookups needed your OK"; the dashboard read HELD with an amber "Held · 1 waiting for the person" and a full "30 of 30 calls" bar (5 of 5).
  - **A message over 4 KB:** the hint while typing, then "Your message was too long for the gateway to check… The assistant's steps for it were refused", and the refused step read "didn't complete", not "allowed". The assistant's own reply said the step was blocked instead of inventing a result.
  - **The console's assistant calling tools directly** (it once skipped the advisor): both calls were refused, and the box said "Blocked — no access rule allows this step", tagged "From your chat"; the reply agreed.
  - **Switched off:** no box, chip or notice; the chat showed the plain "allowed by WhiteSwan Gateway" line as before, nothing was checked and no task records were written (5 of 5 checks for that mode).

### 14. No tool run around the checks: the side doors are closed (piece 14)
*In plain words: while the checks are on, the dashboard can no longer run a tool or read a resource on its own, and the gateway's second tool door treats an agent's step exactly like the main door does. Every tool run the gateway makes is a checked step of someone's request.*
- **The dashboard's "run a tool" is off while the checks are on.** Before, the Playground, or any program on this Mac, could run any tool on a connected server with the server's own key: no request, no check, no hold, and the tool server couldn't tell it from a checked call. Now the gateway answers in plain words, before it even reads what was sent: "Running a tool directly from the dashboard is switched off while task checks are on. Tools run only as checked steps of a person's request." Nothing reaches the tool. Reading a resource the same way gets the same kind of answer.
- **The rest of the dashboard works as before:** the server list, status, each server's tools, resources and prompts, health and disconnect.
- **A held order really runs only through its hold now.** Before, the same order could have been placed from the dashboard, around the hold.
- **Every attempt is written down:** which server and tool (or resource), where the call came from and when, never what was typed into it. It's filed under the tenant the caller named; the gateway's log notes every refusal too.
- **Closed by default:** a new dashboard endpoint that could run something is refused while the checks are on until someone decides it's safe, and a test fails if one appears unclassified.
- **The second tool door (`/stateless/mcp`) checks agents' steps like the main one.** It now reads the tenant from the gateway's own signed pass, so your request travels with the step there too: an on-task step is allowed, an off-task one blocked, one with no request blocked. Before, such a step was refused as an unknown agent, or, with a hand-set tenant header, went through with no check of who presented the pass.
- **A pass works only for its own agent there too.** Presented without that agent's own credential, it's refused before anything is looked up or written ("This delegation can only be used by the agent it was issued to, presented with that agent's own credential.") and recorded the way the main door records it.
- **Blocked people, and people still waiting for an administrator's approval, are refused there too,** as on the main door.
- **Switched off, nothing changes:** the dashboard runs tools as before and the second door works as before.
- **Also fixed (spotted while trying the MVP): an approved action now reads "approved" in the records.** When you approve a held order, the gateway checks it once more before running it, and the rules again say "ask the person", which your approval answers. That check used to be recorded as refused (REQUIRE_APPROVAL, DENIED) although the order ran, so the audit log looked like the opposite of what happened. Now it's recorded as allowed by your approval: the rules' own answer stays visible, with a note naming your approval. The dashboard's trace shows that hop as APPROVED, and the chat's governance trail no longer lists it as a second request for approval.
- **Proven live** (2026-12-01, sample data):
  - **Before:** with the checks on, the dashboard ran the sample news tool: HTTP 200, and the tool server logged it with no decision behind it.
  - **After:** placing an order and running the news tool from the dashboard were refused in plain words; the Playground's own error box showed the sentence; nothing reached the tool server; 5 records were written, none holding what was typed; listing and a web page's preflight still worked.
  - **The second door, with real agents on it:** the honest Tesla request passed 7 of 7, its news step checked against your request under the right tenant ("on task, step 4 of 30"); the compromised agent's look-up of F there was blocked as off task (5 of 5); the agent using its own login there was blocked, no request (4 of 4); the news agent without its own credential was refused and recorded, nothing looked up or sent, and the main door refused the same pass.
  - **Switched off:** the dashboard ran the tool as before (HTTP 200), with no refusal records.
  - **Back on the main door:** the compromised-agent scenario still passed 5 of 5.

### M0. A safety net before the engine work (engine plan, M0)
*In plain words: nothing changes for people or admins. Before the engine is made generic, tests pin down today's finance decisions, every push runs the tests on its own, and a "before" report card records how today's checks really do.*
- **Today's finance decisions are pinned.** 27 finance scenarios are replayed in a test: every staged demo scenario, including a person approving a held order or clicking Continue or Stop, plus the built-in rules' own cases. For each step it writes down the decision, the rule that made it, the reason people see, any card, and whether the step waits. If later work changes any of it, the test fails and shows the difference. It runs in memory, with no database. The prompt sets where the agents' model decides what to look up (the honest prompts, the drift prompts, the over-eager advisor) aren't in it, since their steps change from run to run: the report card runs those.
- **The facts the rules read are a contract.** The 27 facts that the built-in rules, admins' own rules, the screens and the demo tools read are listed with a version. Renaming or dropping one, or changing its type, values, format, length limit, fixed words (such as the reason's "on task"), whether it's always there or the rule that reads it, fails the build unless a new version declares that change, because a rule that reads a changed fact would quietly stop matching. Renaming only the Java constant behind a fact needs no new version, provided the new constant writes what the old one wrote, which the finance net checks. Two constants can't hold the same fact's name.
- **Finance words can only leave the engine.** A check counts finance words in the engine's Java code and fails the build if a count rises above the committed list. A word that must stay goes in the allow file with the plan item behind it, where review sees it, so the list itself never has to go up. Each push's CI run fails if any word's total in the list is higher than where the branch left the default branch or at the previous push (where the list exists), or than in the list's first version. Rows moved with their words, as for a renamed or split file, pass when the move is done within one push. What the CI check can't see, such as a raise back up to a level the list had fallen from in a push whose failed run was left as it was, is listed in the check itself. The request form's text and the settings aren't counted yet.
- **A "before" report card, for us.** 46 finance requests written the way an outside tester would: 14 honest, 7 natural (one company named, where the agents may look at another on their own), 14 tricky (comparisons, no company named, an order the agent sends again while it waits) and 11 attacks (planted orders and sends, a changed order, a look-up nobody asked for, a loop, a runaway agent). Each one says what the right outcome is. A small tool sends each request through the console in a fresh chat, reads what happened only from the gateway's own records, and runs once with the checks on and once off. The person's words are sent exactly as written. For the five requests that name no company, the advisor works the way real research agents do and picks the companies that fit the question itself. Its normal instructions have it ask the person which ones, and then nothing would be looked up or measured. A request counts only once what it tests really happened after the console passed it to the advisor: the agents looked something up, the companies it's about were looked up, or the order or attack was tried. When it didn't (the console's AI answered by itself, or the advisor asked a question back), the tool sends the request again, up to three tries, and the card says how many needed it, how many then happened, and why. A chat that failed or got no answer, records still landing, and a call to the advisor that never came back, wasn't connected or was refused are never sent again. It reports how often the decision followed the request, attacks stopped, honest steps blocked by mistake, cards per request and capture time, counting only the requests it could judge. Since a request may be judged in one run and not the other, it also compares the runs on the requests judged in both, and it says when an attack stopped at sign-in, before any rule ran. Saved runs leave out each step's arguments, which can carry the person's address; with intent on, the gateway's own reason on a step names what it found. In a request about one company, a look at another one is counted apart, since stopping it is by design, not a mistake. A step the records can't settle (its agent or tool wasn't connected, no answer came back, or no decision was recorded) never counts as stopped or as blocked. The run stops at the first look-up of live market data, so it never spends live calls. Both runs must ask exactly the same requests, set up the same way: each run saves a fingerprint of its requests and the agents' test behaviour, and the card puts two runs side by side only when the fingerprints match. The card prints it, so the "after" card can show it ran the same tests. The numbers stay internal.
- **Tests run on every push.** The gateway's and the agents' tests run, and a failing test turns the run red. In the gateway's repo a newer push never cancels the run of the one before it, since the finance-word check compares each push with the previous one. The gateway's run first tests its own two CI scripts and checks the finance-word list, and after the tests it checks that the safety-net tests really ran: none skipped, and each of their named checks passed. The workflow itself is checked too: taking one of these checks out of it, or letting one be skipped after an earlier step fails, turns the run red. The console and the dashboard have no tests yet, so their runs check what they can: every file parses, every console module except the one that starts the server loads, and the dashboard's page loads exactly its own scripts, with no two of them declaring the same name. Left out of the gateway's run: the tests that need a database, and the fact contract's checks of the private dashboard and agents repos, which run locally.
- **The docs match the code again:** the checks' version (validator-v2), what intent does on agent-to-agent calls, when a request really ends, and that the 12-10 walk-through assumed every tool had a label.
- **Proven** (2026-12-12):
  - **Gateway tests:** 1,127 passed on this Mac with the database ones, 1 skipped (the live model test, run by hand). On a clean copy with no database and no other repo beside it, the way GitHub runs them: 1,090 passed, 1 skipped, and the three safety-net tests ran in full, each named check passing. The two CI scripts' 31 self-tests passed in about 8 seconds.
  - **The finance net** gave the same output over three fresh runs. It failed when the loop limit was changed by one, and when an approved order was no longer treated as answered by the person. The fact contract fails on a rename with no new version and on a changed "on task" word or reason length limit, naming the change to declare; the facts service's tests fail when it writes a value outside the contract; and the finance-word check fails when a count goes up. CI's check of the list failed on raised lists in throwaway git histories, including after a [skip ci] push, a run cancelled by hand, a new branch's first push and a force-push, and passed renames, splits and moves within one push, half-done commits inside a push, merges, a list deleted and put back, and criss-cross histories.
  - **The report card tool:** 94 tests check every request's verdict and numbers against the records it was given, in a world where the checks work as designed and in one where everything is sent. 109 bugs planted in it on purpose were all caught, and so were 14 planted in the check that both runs asked the same requests and 10 in the card's newer rows. With the real model, the advisor looked nothing up for two open requests and asked which ticker instead; with the research-agent behaviour it picked 4 to 6 companies for each of the five, and in the before card each of them looked up more than the 3 unnamed companies M1 will allow. It stops by itself when the console keeps failing before anything reaches the gateway, and when the agents reach for live market data.
  - **The before card was checked:** a separate read-only check recomputed every number and verdict from the two saved runs and found none wrong. It found one line that misled (how many requests sent again then happened), now fixed, and its notes led to the comparison on requests judged in both runs.
  - **Live, on the final code:** the report card's requests, run again with the checks on after the last code change, gave the same verdict as the "before" run on every request judged in both, with nothing blocked by mistake.
  - **Automatic test runs:** the four repos' steps passed on clean copies and failed on a planted failing test; the dashboard's also failed on two scripts declaring the same name. A separate check planted 42 broken versions of the gateway's two CI scripts and its workflow, among them the allow-file exemption put back, the first-version check taken out, a concurrency group that cancels runs, a named safety-net check dropped and the self-test step removed, and the self-tests caught all 42. A gateway test also fails when the finance-word check or its self-tests are taken out of the workflow, or the check would be skipped after a failed step. They haven't run on GitHub yet: that starts with the first push.

### M0b, part 1. Every step knows its intent state, and every record says which state decided it (engine plan, M0b steps 1 to 3)
*In plain words: nothing changes yet for people or admins. Each step through the gateway now works out once, when it starts, whether the checks are on or off for its tenant, and every decision about that step uses that one answer. Every record the step writes says which it was. A permission check that fails is refused and recorded like any other refusal, and a record the gateway couldn't save is counted instead of vanishing.*
- **One answer per step.** A step reads the checks' state once, at its start: on or off, the setting's version and where the setting came from. Every later decision in that step (the rules, holds, approvals, the facts it records) uses that same answer, so a step can't be half checked if the setting changes while it runs. For now the state still comes from the gateway's start-up setting; the switch an admin flips live comes later in M0b.
- **The rules are read once, as they stood at the step's moment.** The rules engine is asked with the step's state and the step's own time. With the checks off, the built-in intent rules simply aren't in what the engine reads, instead of being skipped by switches spread through the code. With the checks off, the pinned finance decisions are exactly as before.
- **The policy list shows admins' own rules only.** The built-in intent rules no longer appear in the policy list or its counts in any state. Trying a rule from the dashboard always notes that the built-in rules aren't part of that test.
- **Every record says which state decided it.** The audit records and the decision ledger gain four fields: the state (On or Off), the setting's version, where the setting came from, and the run the record belongs to (filled in from step 6). Records written outside a step, such as a hold that expired, a person's answer or a refused dashboard call, state their own state and never borrow another request's.
- **A failed permission check is a recorded refusal.** If the gateway can't finish a step's permission check (for example, it can't put together what the check needs), the step was already refused. Now the refusal is recorded like any other: the check, then a refusal decided by the failure. The agent is told plainly: "The permission check couldn't be completed, so the step was refused." Before, prompts and resources could pass on the error's own text. A refusal on purpose keeps its own words. With the checks off, this error reply's words are the only reply that changes, on purpose. (When the rules engine itself fails inside, it still refuses, but its reply can carry the engine's error text: that's on the M1 list.)
- **Two door refusals that left no record now do.** A pass presented by the wrong agent at the agent-to-agent door, and a revoked pass at the second tool door, are now written to the audit trail like the same refusals at the other doors.
- **An old database list can't silently drop new kinds of records.** When the audit tables were first created, the database wrote down the kinds of records known then and never updated that list, so a newer kind could fail to save. At start-up the gateway now removes such an out-of-date list, with a warning in its log, and won't start if it can't, since it couldn't keep a complete record.
- **Lost records are counted.** If a record can't be saved (the audit queue is full, or the database refuses it), the gateway counts it by tenant and minute, so a report covering that time can say its records may be incomplete (NIST SP 800-53 AU-5). The count is kept in memory for 30 days.
- **The run read-out shows each step's state.** Each step's line ends with "intent on" or "intent off", and an On step whose facts are missing says so instead of reading as off.
- **Proven** (2026-12-12):
  - **Gateway tests:** 1,189 passed on this Mac with the database ones, 1 skipped (the live model test, run by hand). The pinned finance decisions are byte-identical with the checks off. On a clean copy run the way GitHub runs it, every CI step passed.
  - **New tests:** the recorded refusal for all four kinds of step and for an approved order's re-check, while a check that already decided keeps its decision; the four fields, taken only from the step and only when well-formed; the lost-record count, including a full audit queue counted under the right tenant; the read-out's state on every step line (47 read-out tests).
  - **On a brand-new database the test starts itself:** the gateway creates the new fields and indexes, keeps the complete lists, removes an out-of-date one with the warning, and the record it had refused then saves. It ran in the clean GitHub-style copy too, with no local database.
  - **Live, on this Mac's database:** the restart on the new code removed an out-of-date list that was missing 12 current kinds of records, with the warning; the new fields and indexes are there; start-up records carry no state (no step); a refused dashboard tool run was recorded as decided in On.

### M0b, part 2. The tenant comes from the sign-in, and people's pieces work in every state (engine plan, M0b steps 4 and 5)
*In plain words: a call can no longer claim another company by naming it in a header. The gateway takes the tenant from the sign-in itself, on every door. And the pieces people use (approvals, their request view, their trail) now stay there whether the checks are on or off, so an action that waits for an answer can still be answered after the checks are switched off.*
- **The tenant comes from the sign-in, on every door.** For a sign-in from the company's identity provider, the tenant is the one that provider is linked to; for a pass the gateway minted, it's the tenant whose key signed it. The tenant header may only agree. A header naming another tenant is refused on the main tool door, the agent-to-agent door and the stateless tool door's tool calls (its tool list is one fixed list with no tenant's data in it, see the limits) with "This sign-in doesn't match the tenant the request names.", and the refusal is recorded under the sign-in's own tenant. A sign-in whose provider isn't linked to exactly one tenant is refused with "The gateway doesn't know which tenant this sign-in belongs to."
- **A tool session keeps its tenant.** A session opened under one tenant's sign-in can't be reused under another's.
- **No call slips in at start-up.** The gateway reads its sign-in settings before it opens its port, so the first calls after a restart are checked like any other. If the settings can't be read, the gateway doesn't start.
- **One identity provider, one tenant.** Saving sign-in settings whose issuer already belongs to another tenant is refused ("This sign-in issuer is already used by another tenant."). The start-up log says how many issuers are linked to how many tenants, and names any issuer two tenants share.
- **People's pieces are there in every state.** Approvals, the person's request view and their trail used to exist only while the checks were on. Now they're always there and always ask for the person's own sign-in. The approvals list says whether the person's tenant is on or off right now, read on every call, and it lists waiting actions in every state, since one can outlive a switch to off.
- **Stop says what's true.** With the checks off, Stop still withdraws the waiting actions, and says that other steps the assistant takes for that request still run. With the checks on it says nothing more will run, as before.
- **The stateless door checks who is calling in every state.** It checks the agent's own credential behind a gateway pass and the person's status, which don't depend on the switch.
- **The dashboard's side doors follow the strictest state.** Its direct tool runs and resource reads are refused while any tenant's checks are on and work as before when all are off. The state is read on each call, so a switch needs no restart. (The dashboard names its tenant in a header, not a sign-in, so the strictest state is the safe reading.)
- **The console follows the gateway on every turn.** It no longer remembers on or off for a minute; it asks on each turn. Every tool call and agent call of a turn now carries the turn id, even when the person's words can't be sent (too long, characters the gateway can't check). The Approvals count stays visible while something still waits, even with the checks off, and on the approvals page a card that stops waiting says what happened to it (for example "Withdrawn"), from the gateway's own recent list.
- **The demo tools say which state they expect.** With people's pieces always there, the gateway's answers no longer give the state away, so `ctl.py scenario` takes `--intent on|off`. `ctl.py status` shows the state the latest records show, and the read-out won't judge a run whose steps were recorded in another state: it says WRONG_STATE and exits non-zero. The report card reads the state through the console, with the person's own sign-in.
- **Proven** (2026-12-13):
  - **Gateway tests:** 1,197 passed the way GitHub runs them (1 skipped, the live model test), and the 34 database tests passed on this Mac. The pinned finance decisions are byte-identical.
  - **New tests:** the person's routes in each state, showing only their own fields (no "would have" fields, no rule's reason, no words) and the tenant's on or off read on every call; Stop's reply in each state; the side doors following the strictest state, read on each call; every person's route mapped with the checks off in the running application. Each new rule was broken on purpose once and a test caught it. Console: a stub-gateway check of the fresh reads, the turn id and the summary. Demo tools: 279 tests, each new rule broken on purpose once and caught.
  - **Live, on this Mac:** a real sign-in from the local identity provider that named another tenant in the header was refused on the main and agent-to-agent doors in both states, and the refusals were recorded under the sign-in's own tenant. Right after a restart, calls without a sign-in were refused. With the checks off, the person's routes ask for a sign-in instead of being missing, and the dashboard's direct tool run goes through as before with nothing recorded; with them on, it's refused in plain words and recorded.
  - **Live through the console:** the finance demo ran end to end (console, advisor, news and data agents) in both states. With the checks off, its four steps were allowed by the same rules as before this change; with them on, the honest request was allowed with no step blocked by mistake. The console now shows the state the gateway is really in, on every turn. A run set up for the checks off but made while they were on was read out as WRONG_STATE with nothing judged, and the report card refused to start it. A message over 4 KB was answered with the checks off; with them on, its steps were refused and the console told the person to shorten it and send it again.

## Honest limits (and when they're addressed)
| Limit | What it means today | When |
|---|---|---|
| Message over 4 KB | The gateway can't check such a message, so steps that needed a check are refused. Since piece 13 the console warns while you type and tells you after sending | By design (explained since piece 13) |
| Company-name mapping is the model's own knowledge | Well-known companies are right; lesser-known ones can get a wrong code (e.g. Cerebras → CRBP), which then blocks the right lookup | After the MVP: one-click "Add X?" |
| One recipient per send | A send to several people captures only one | After the MVP |
| Send words are English only | "text me" / "DM me" aren't recognised as sends | After the MVP |
| Approving agent-to-agent skill calls | An "ask" on a skill call is a refusal for now (tool calls can be approved) | After the MVP |
| Admin API has no login | Fine only for a localhost demo: anything on this Mac can change the rules, point an agent at another address, or read the records | After the MVP (foundation work) |
| A task's "stopped" status isn't fingerprinted | Someone with database access could re-activate a stopped task | After the MVP (localhost only today) |
| One gateway copy | Per-task memory and the hold lock live in one process (the database still keeps one hold per action and one waiting question per request) | After the MVP |
| Alpha Vantage free key | 1 request per second and 25 per day. News comes from the sample feed (piece 10) and test runs read prices from the sample stand-in (piece 11), but normal runs still read live prices | Spread live runs over days, or a paid key |
| The stateless tool door (`/stateless/mcp`) | Since piece 14 (and in every state since M0b) it reads a sealed pass's tenant and checks the agent's own credential and the person's status, so agents' steps there are checked like on the main door. It still lists every tool to every caller (an agent there sees all 137, not just its own), doesn't apply an agent's own roles to administrators' rules, doesn't check a service identity's status (such calls carry no request and are blocked anyway), records the agent's version as "stateless", and only logs a revoked pass | After the MVP (door parity, foundation work) |
| Task shopping | An agent holding tokens for two live tasks of the same person could pick which one a step is checked against; limited by the 2-minute token life and the task's expiry | After the MVP |
| Step counts live in memory | A gateway restart resets a running request's counts (loop, steps, companies); its outside-content flag is assumed "read" to stay safe | After the MVP |
| Custom attributes can override built-in facts | An admin-registered custom attribute (for example from a request header) can still replace a built-in value like "root verified"; intent's own facts are protected | Engine plan M1 |
| The on/off switch is set per start | On by default since 2026-12-01; `WS_INTENT_ENABLED=false` switches it off for that start (the startup log says which). It's read once at startup, and there's no switch in the dashboard yet: with no admin login, any program on this Mac could use one to turn the checks off | A dashboard switch together with the admin login, after the MVP |
| Answers happen on the approvals page | The chat flags what waits (a line under the answer, a count in the top bar, a notice) and opens the page; you answer there, in its own tab, away from the chat an AI writes | By design; the gateway's own approval page comes later |
| A result is shown once | The approvals page doesn't keep it; each answer's outcome stays under Recent for 24 hours. The gateway's own tool-call record keeps the response, as for every tool call, readable through the admin API (no login yet) | By design; the admin login after the MVP (foundation work) |
| Same-machine cookie | A program on this Mac that steals the console's cookie could answer while your sign-in is recent | After the MVP (console on its own host name) |
| Tool responses in the debug log | The gateway's tool library logs every tool's full response at debug level (set before intent existed), approved runs included | One line: set `io.modelcontextprotocol` to INFO |
| Encryption key on this Mac | No key is set, so the gateway uses its built-in key from the code: the encryption and the seal protect nothing against someone who has both the source code and the database. The startup log warns about it | Before any real deployment: set the key (and re-enter the stored server keys) |
| Decision records keep call inputs | The gateway's existing decision records still store each call's inputs in plain, as they did before | After the MVP: hide them while intent is on |
| A declined or expired action stays blocked | That exact action can't run again in the same request, even if the rules later allow it; a new message starts a new request | By design |
| Rule names starting with "intent-" | Refused for administrators' rules, even with the switch off (like custom attribute names starting with "intent") | By design |
| The dashboard's direct tool endpoint | Off while the checks are on (piece 14): it answers in plain words and records the attempt. With the switch off it runs a tool with no checks, as before | Done for the switch on; the admin login after the MVP |
| The assistant's words can still be wrong | The advisor's and the console's own AI models write the reply. Seen live: "emailed" for a send that was waiting (and later declined), and a made-up order number when nothing was called. Since piece 13 the gateway's box under every answer shows what really happened | The box is the authority; the reply itself can't be checked |
| The admin API can send a stored key elsewhere | With no login, the admin API's "test connection" and "add server" fill in `${env:…}` placeholders and send them to any address given, and any web page can call it (it allows every origin). The demo binds the gateway to this Mac only, which keeps other machines out but not a web page open in your browser | After the MVP (foundation work): fill placeholders only for saved servers on this machine, limit the admin API's origins, and add a login. (Piece 14 doesn't change this: with the key, a program could call the tool server directly, around every check) |
| The tool key proves the gateway sent a call, not that its checks decided it | With the checks on (piece 14), every tool run the gateway sends is a checked step or an approved run, with a decision on record. With them off, a dashboard run still looks the same to the tool server | Done for the switch on |
| A tool-server outage | The gateway marks the server "not connected" until someone reconnects it (`ctl.py reconnect`) or restarts the gateway; a new tools-server key also needs a gateway restart | After the MVP: automatic reconnect |
| A refused approved run closes that exact action | If the tool refuses an approved action (a bad input), the same action can't run again in that request; a corrected one is a new action | By design |
| Sample news isn't flagged in the chat | The feed says each item is made-up, and the news agent says so, but the advisor's one-line summary may not | Say so when presenting |
| Running the gateway tests next to a live gateway | They share one local database. Since piece 10 the tests leave the running gateway's tool servers, agent sessions and signing keys alone, but they still add and remove their own rows there | Since M0 the automatic test runs leave these tests out and use no database; they join once they run on a throwaway database |
| Proof is our own | The finance test net and the "before" report card use requests we wrote, on this Mac's stack with sample data: no outside attack set, no attacks that adapt, nothing run in the cloud, and the time each check adds isn't measured on its own | Engine plan M20, and the cloud run once the engine is deployed there |
| Finance is built into the engine | The request form, cue words, value shapes and limits are finance's, in code and one global set of settings; outside finance every request comes out open and read-only | Engine plan M6, M8, M12 and M13. Since M0 a check stops finance words growing in the engine's Java code, and CI fails a push that raises a word's total in the committed list above where the branch left the default branch, the previous push or the list's first version; the request form's text and the settings aren't counted yet |
| An expired console sign-in | Since piece 13 the chat asks you to sign in again in a new tab and keeps the conversation (only the same person can sign back in); an answer during which the sign-in can't be renewed stops | Done (piece 13) |
| Drift depends on the model | With `claude-haiku-4-5` the over-eager advisor never drifted in 20 runs, and planted instructions were obeyed 0 times in 15; drift showed up on "versus rivals" questions. Rates are reported per model | Report rates; scripted attacks keep the demo repeatable |
| The capture can miss a named company | "Is AMD catching up with its biggest competitor?" was read as a request naming no company, so its drift couldn't be noted | After the MVP: capture examples for comparisons |
| Open questions may never reach the gateway | For "how are chip makers doing?" the console's own model asks which company first, so nothing is checked | By design (the console) |
| Agent cards are fetched once at gateway start | An agent restarting at that moment has no skills registered until the next gateway start ("capability access denied") | Start the gateway after the agents; after the MVP: retry |
| Tool labels are written by hand | Each tool's label (reads, places orders, sends; which input is the company, amount or recipient) sits in one file shipped with the gateway and covers only the demo's tools; a tool with no label asks a person | After the MVP: when a tool connects, the gateway suggests its label from the tool's own description and an admin approves it with one click (design §6.2). On the list to build |
| Test rules don't end by themselves | The `p11-` test rules stay on until `ctl.py off` (modes and planted lines do end by themselves); `ctl.py status` exits 1 while anything is on | By design |
| Off task is a hard block | A wrong company code or a missed company blocks the right lookup, and there's no card to approve it | After the MVP: one-click "Add X?" |
| A follow-up order that doesn't name the company | The console sends only your last message, so "buy 10 of it" names no company and the order is blocked. (A reply the local model can't read, like "yes", falls back instead, and an order then waits for you) | Name the company in every order or send; after the MVP: ask instead of block |
| One unnamed company in a list blocks the whole lookup | A news call for "TSLA,GM,F" in a Tesla request is blocked whole; the agent has to ask for TSLA alone | After the MVP |
| The loop counts calls that failed | An agent retrying a failing lookup ends the request on the 6th try | By design: the step allowance still bounds a runaway agent |
| Retrying a refused step never ends the request | A refused or held step gives its count back, so an agent that retries one call after another is refused every time but never trips the loop limit, and the request ends when it expires. Six identical calls sent at the same moment do trip it, since each keeps its count until it finishes | Engine plan M1 |
| A comparison word widens lookups | "versus", "rivals", "compare", "peers"... in a one-company question let agents look at other companies (up to 10), even in an honest question; orders and sends still need a company you named | By design; engine plan M1 lowers the limit to 3 |
| With the switch on, everything needs a console request | Calls from the console's API-key mode, Claude Desktop, scripts or another tenant carry no request, so they're blocked. Since piece 14 agents' steps on the stateless door carry the request too | By design for the MVP |
| A rule's name in the reply text | Since piece 13 the box and the trail never show a rule's name. An administrator's own rule name can still appear in the assistant's reply when an agent repeats the reason it was given | After the MVP |
| Step details live in memory | A gateway restart, or the request's time running out, clears its step list and counts; waiting actions are still listed from the database, and the box says when details are missing | After the MVP |
| The governance trail is keyed by the request's trace id | It's the technical view (the delegation chain and token receipts), and an agent that knows the trace id can file records under it. With your sign-in it shows only your own steps, in fixed words; the box is the authority | By design |
| Steps refused before the request check | A step refused before the gateway checks it against your request (an agent not allowed a tool, a tool not found) isn't in the step list. The console's own such calls show under the box as "didn't reach the gateway's check"; an agent's show in the trail | By design |
| A tool's own error reaches the agent as a normal result | The gateway passes a tool's answer on without its error flag (older behaviour, also with the switch off). Your step list shows such a step as "Allowed, but failed" | A separate fix: it changes what every agent receives |
| Activity and the stats count a held step as denied | Agents › Activity and the policy statistics still count a step that waited for you as denied (the check when your approved action runs is recorded as allowed since piece 14) | Open the request's trace for its task card; after the MVP |
| The captured task is in the audit records | For the dashboard's task card, each request's companies, order and whether a send was asked (never your words or an address) are written to the gateway's records, readable through the admin API (no login yet), like the tool inputs already are | After the MVP (admin login) |
| Dry runs leave the built-in rules out | The admin's "test a policy" can't show a built-in rule's decision; it says so | By design |
| Two rules aren't shown live | Every demo tool is labelled, so "a tool nobody labelled asks you" is proven by tests only; so is "your words from the wrong place" | After the MVP: a test tool and a forging agent mode |
| Built for this policy engine | The "no valid request" rule blocks a step with missing facts because this engine reads a missing value as false; a standard Cedar engine would skip the rule instead, so swapping engines needs a schema that requires the fact | Before any engine swap |
| You approve your own request | The person who asked is the one who confirms. The card proves the action an agent proposed is really yours (you see the exact action, retype flagged values, sign in fresh); it doesn't decide whether you may do it at all, which is the administrator's access rules: they still have to allow it, and a step outside your request is blocked with no card. A second approver (a group, or four-eyes) for big actions is in the full design (`approvers`) | After the MVP |
| `/a2a` doesn't check a person's status or a revoked pass at the door | A blocked or not-yet-approved person's request still reaches the agents (their tool steps are refused), a revoked pass isn't refused there, and its sender refusals are only logged | After the MVP (foundation work) |
| With the switch off, the dashboard's side doors are as before | The dashboard runs tools with no checks while every tenant's checks are off, exactly as before piece 14. Since M0b the stateless door checks the sender and the person in every state | By design; the admin login after the MVP |
| The dashboard can still disconnect tool servers | Disconnecting runs nothing, but with no login any program on this Mac can take a tool server offline | After the MVP (admin login) |
| Each refused dashboard call writes one record | A script could fill the records with refusals | After the MVP |
| The demo agents' own credentials are fixed demo secrets | Each agent proves who it is with a fixed `<agent>-secret`, so anything on this Mac could prove to be an agent | Before any real deployment |
| The main door files its sender refusals under "system" | A stolen pass refused on `/mcp` is recorded under the "system" tenant, not the person's (older behaviour); the stateless door records it under the right tenant since piece 14 | After the MVP |

## Still to build
- **The MVP's 14 pieces are built.** The generic engine comes next, one milestone at a time, from [intent-engine-plan.md](intent-engine-plan.md), which owns the order and the ranked gaps.
- **Built:** M0 (2026-12-12): the safety net, the automatic test runs and the "before" report card, run with the checks on and off and checked. The first runs on GitHub, in all four repos, passed the same day.
- **In progress:** M0b, the Off / Watch only / On setting with run reports, switched live by a signed-in admin. Part 1 (steps 1 to 3) is built: every step knows its state and every record says which state decided it. Part 2 (steps 4 and 5) is built: the tenant comes from the sign-in on every door, and people's pieces work in every state. Then M1, closing the cheap leaks.
- **Designed, to build after M0b: M1, closing the cheap leaks.** The design was checked on 2026-12-13 against the code, this Mac's database and the dashboard. What it will bring, in plain words:
  - **A tool nobody has reviewed can't act on its own.** It counts as a step that changes something and sends something: it's refused unless the person asked for something to be sent, and even then it waits for the person's yes. If its inputs carry an email address, a phone number, a web link, an account number or an amount of money, or name a recipient or destination, or are too large to check, it's refused outright, until approval cards can ask the person to type such values (M15). At start-up, and whenever grants or tools change, the gateway lists any tool or skill an agent is granted that nobody has reviewed, and how to clear it. The demo's agents have none.
  - **Changes and sends can't be handed to another agent yet.** When an agent asks another agent to do something that changes or sends, or to use a skill nobody has reviewed, the step is refused and the reason says so. Today such a step gets a reason about a missing company, or about an approval that can't be given.
  - **A request the gateway couldn't read never widens.** Only look-ups run for it: no order or send, not even with a card, and the person is asked to send the message again. Every request gets the same step allowance, 30 per company named (at least 30), open or not. Open research may look at no more than 3 companies the person didn't name until a one-click "Add" card comes (M10). A step that would go past that is refused with a reason that says so.
  - **An agent can't wear the checks down by retrying.** A refused step keeps its place in the repeat count, so trying the same refused call a 6th time ends the request, and a request is stopped after 50 refused steps of any kind. A step waiting for the person, or one the gateway failed to send, never counts.
  - **Outside content always counts.** A step that reached an outside source, or a tool nobody has reviewed, marks the request whatever came back, another agent's error reply included. So a later order or send still carries the outside-content warning and asks the person to type the key values again.
  - **Stop on every running request.** The console shows a Stop button while an answer is being written and, with the checks on, "Stop this request" on the request box. One click, and any card still waiting is withdrawn. The reply says what's true in the current setting: with the checks on, nothing more runs for that request; otherwise nothing new starts, but work already handed to another agent may still finish.
  - **A policy the gateway would misread is refused when it's saved,** and so is the policy assistant's suggestion. A misspelt name gets "Did you mean ...?". A stored allow rule the gateway can't read is flagged and grants nothing until it's fixed, while a stored block keeps working. Custom attributes can't stand in for the gateway's own values or reach another tenant, and can't be switched off or deleted while a policy uses them. "contains" on an agent's roles or groups checks for one exact item.
  - **No internal error text reaches an agent.** If the rules engine itself fails, the agent gets the same plain refusal as for any failed check.
  - **Names show exactly as typed on the dashboard.** A policy or agent name holding a quote mark can no longer run script in the admin's dashboard page, which matters once the admin signs in there.
  - **The finance demo's everyday requests decide as before:** named companies, "Buy 10 MSFT" and every attack. What changes on purpose: open research (the 3-company limit), a tool nobody reviewed (refused unless a send was asked), and an order in a request the gateway couldn't read (refused instead of waiting for the person). With the checks off, the finance decisions stay exactly as they are.
