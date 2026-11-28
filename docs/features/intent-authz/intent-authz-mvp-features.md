# Intent-aware authorization MVP: what it does, feature by feature

A running list of everything the MVP does, from the big features down to the small details, written in plain words
for demos and conversations. It grows after every piece we build. Build status and the technical detail live in
[intent-authz-mvp-poc.md](intent-authz-mvp-poc.md); this file is the "what can I tell people" view.

**In one line (when finished):** the gateway knows what the person actually asked for, and checks every agent's
every call against it. *(Today, after piece 6: it knows, and every agent step carries the request; the checking starts
in piece 7.)*

**The story in plain words** (for admins and product people): think of the gateway as a **front desk** and the AI
agents as **contractors**. You tell the front desk what you want. A small AI on your own machine writes it down as a
**request note**, and plain code double-checks the note. Every pass the front desk hands a contractor carries a
**tamper-proof work-order number** pointing to that note, and it follows the work from contractor to contractor.
Next, the front desk will check every job against the note (piece 7), and call you before anything risky happens
(pieces 8–9).

## Demo lines (one sentence each, all true today)
- "The gateway doesn't just know **who** you are; it knows **what you asked for**."
- "The gateway reads your request with a small AI on your own machine, and the gateway itself never sends your words anywhere."
- "Every agent action carries a tamper-proof stamp of the human request that caused it."
- "An agent can't put words in your mouth: only what you type in the console can start a request."
- "A tool nobody has labelled isn't trusted; the gateway asks a person."
- "Anything that isn't a clear yes stops the call."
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

## Honest limits (and when they're addressed)
| Limit | What it means today | When |
|---|---|---|
| Message over 4 KB | No task, so the steps are blocked; you aren't yet told the reason is length | Piece 13: the console will say so |
| Company-name mapping is the model's own knowledge | Well-known companies are right; lesser-known ones can get a wrong code (e.g. Cerebras → CRBP), which then blocks the right lookup | After the MVP: one-click "Add X?" |
| One recipient per send | A send to several people captures only one | After the MVP |
| Send words are English only | "text me" / "DM me" aren't recognised as sends | After the MVP |
| Approving agent-to-agent skill calls | An "ask" on a skill call is a refusal for now (tool calls can be approved) | After the MVP |
| Admin API has no login | Fine only for a localhost demo | After the MVP (foundation work) |
| A task's "stopped" status isn't fingerprinted | Someone with database access could re-activate a stopped task | After the MVP (localhost only today) |
| One gateway copy | Per-task memory lives in one process | After the MVP |
| Alpha Vantage free key | 1 request per second and 25 per day, so live news calls are often rate-limited | Piece 10: the demo's news comes from a fixture tool |
| The stateless tool door (`/stateless/mcp`) | It doesn't read a sealed token's tenant, so sealed agent steps there are refused (fails safe); the demo doesn't use it | Piece 14 |
| Task shopping | An agent holding tokens for two live tasks of the same person could pick which one a step is checked against; limited by the 2-minute token life and the task's expiry | After the MVP |
| The on/off switch is set per start | A gateway started without `WS_INTENT_ENABLED=true` runs with intent off (the startup log says so) | Demo checklist; a fixed setting after the MVP |

## Still to build
- **7. Check every step:** compare each call with the task. This includes the call allowance (a "continue?" check-in, never a hard stop).
- **8. Hold:** risky calls wait, nothing hangs.
- **9. Approve or reject, and run once.**
- **10. Demo tools:** paper broker, news with one planted line, an outbox that never sends.
- **11. Agent modes:** an over-eager advisor, plus attack switches.
- **12. Rules.**
- **13. Screens:** task chip, approvals panel, "blocked / waiting", dashboard task card.
- **14. Close the side doors.**
