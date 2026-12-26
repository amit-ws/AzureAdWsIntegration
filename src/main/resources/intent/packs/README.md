# Setup files shipped with the gateway

Each folder here holds one reference setup in two files:

- `labels.json`: the tool and skill labels, exported from the dashboard's Intent setup page after an admin drafted,
  tuned and approved them there, exactly as a customer would. The gateway ships the file as it was exported; it is
  never written by hand.
- `pack.json`: the config pack, the business's setup for the requests people make at a door (see "Config packs"
  below).

`finance/` is the finance demo's setup: one label per tool or skill of the finance demo, and its config pack (version
14; placing an order moves money, so it asks the person every time; "prepare my board summary" shows a plan to fill in
first).

`support/` is the customer support setup (build order step 104), a second business set up with no engine change. Its
twelve labels are the ones the gateway drafted once the support samples' three servers (help desk, commerce, billing)
and three agents were connected, approved as drafted and exported. Its config pack (version 4) is written by hand while
drafting packs waits (build order steps 80 to 82); version 4 adds the plan for handling a return (build order step 114)
and version 2 shows the request reader a refund and a reply in one request, each record
named (build order step 106: shown only one-part requests, the reader left out the ticket a reply was about). It reads requests about the tickets, orders, payments,
subscriptions and customers a person names by their numbers, a search across tickets, a refund of a payment (it moves
money, so it asks the person every time; a refund's reason is the way it goes) and a public reply on a ticket to its
requester or to everyone copied on it (asked every time). A door reads at most one form for each part of a request, so
the pack's one change is the refund: a change to a plan or to a customer's details has no form at this door and is
refused there. The refund's currency input has no role yet (two admins set an amount's unit, build order step 105), so
a refund's card also says it uses an input nobody has reviewed.

## What a file holds

- `version`: the format of the file.
- `pack` and `packVersion`: the setup's name and version, given when it was exported.
- `about`: what the file holds, written by the export.
- `labels`: one label per tool or skill.

Each label is bound to the server or agent it belongs to (`owner`), the tool's or skill's own name there (`key`) and
the exact version it was written for (`pinFormat` and `pin`, the fingerprint the gateway keeps of that tool's
declaration). `name` is the public name the gateway gives it, `<server>_<tool>` for MCP tools and `<agent>.<skill>` for
A2A skills, and must match.

A label says what the tool does (`effect`: a read, a change, a send, or for a skill a handover of work to another
agent), names which input holds each role (what it acts on, which way a change goes, how much, who receives it) and
never holds a value. `riskTier` is none for reads, medium or high for changes and handovers, and high for sends; a file
can't mark a change or a handover low (only an admin can, on the page). `note` is up to 300 characters.

A skill of an agent that acts through the gateway hands work to it (a handover): work handed over runs only once two
admins mark that agent as acting only through the gateway, since the gateway then checks every step it takes.

## How the gateway uses a file

- The gateway checks the finance file at startup and refuses to start on any mistake; tests check every shipped file,
  and that each pin in it is the one the gateway works out from what its servers and agents declare.
- Drafting never reads a shipped file. The gateway drafts every tool and skill from what it declares and the gateway's
  own setup; an admin reviews each draft on the Intent setup page.
- Importing a file on the page drafts each of its labels for review, only for a tool or skill connected under the same
  server or agent and name, at exactly the version the label was written for. A draft decides nothing until an admin
  approves it.
- With the development setup on, the finance file's labels written for the exact version the gateway sees are approved
  automatically and recorded as such; a label for another version is never approved automatically, and a label a
  person approved is left alone.

## Changing a shipped setup

Change it on the page, never in the file: draft the server's or agent's tools again ("Draft again"), tune and approve
the drafts, then export the setup's labels under its name with the next version ("Export a named setup"), and replace
the file with the export.

## Config packs (`pack.json`)

A config pack is what a business sets up for the requests people make at one door: which values a request names, what
people can ask for, which parts of a request the gateway reads, what people read, the limits and which actions ask the
person. It is data, approved item by item; the engine's code holds none of it.

The file has `version` (the format, 1 today), `pack` (the name, lower case), `packVersion`, `about` (one paragraph for
the admin who installs it) and `items` (at most 200). Each item has a `section`, a `key` unique in its section, a
`title` people read, a `body` (at most 8 KB) and `needs`: the labels it relies on, each pinned the way `labels.json`
pins a label (`protocol`, `owner`, `key`, `pinFormat`, `pin`), at most 10. A field the format doesn't know is refused,
so a typo never passes silently.

The sections:

- `KIND`: a kind of value people name, with its `shape` (a pattern from `^` to `$`) or a `format` (`number`, `email`),
  and how it is read (`capitals`, `nameMayBeRead`, `digitsBeforePointMost`, `selfWords` such as "me", and `words`
  people put next to its values, which tell it apart from a kind of the same shape). `valueName` says how the request
  reader writes its values (for example "stock ticker symbol").
- `ACTION`: something people can ask for, with its `effect` (`READ`, `CHANGE` or `SEND`), `money: true` when it moves
  money, the `words` that ask for it and the `notWords` that look like asking but don't, and `directions`: the words
  for each of its ways (for an order, the buy and sell words).
- `FORM`: one part of a request the door reads (`read`, `change` or `send`, at most one form each), through one of the
  pack's actions with a matching effect. Its `slots` say which roles it keeps, of which kind, and how (`is`,
  `exactly`, `as typed`, `at most`); `openWords` and `openPhrases` let a read reach values the request doesn't name.
  A slot may also say how a plan's card asks for it: its `label` there, and the `type` of its kind it must be.
  `wideWords` are the words that ask for data about no one value (the finance pack's "top movers" and "markets"): a
  read that reaches no value runs only in a request the person typed one of them in; otherwise it becomes one row on
  the request's "Add these to your request?" card. Only a read form may list them, and a word so common it also
  appears in requests about one value ("market" in "Apple's market cap") doesn't belong in the list.
- `WORDING`: a text people read (`text`, and `textOne` for one of something).
- `LIMIT`: a number (`value`, `unit`). A pack may lower the gateway's own limits, never raise them. `read-seconds` and
  `read-tokens` are the request reader's budget for one message: how long it may take and how much it may write.
- `APPROVAL`: an action that asks the person (`asks`) and how long its card waits (`waitMinutes`).
- `RELATION`: which tool returns which kind of value, and in which field.
- `SUGGESTION`: a request people can start from (`text`, a `note` on what it does, and its `place` in the list).
- `EXAMPLE`: a request (`words`, at most 300 characters) and how it reads (`reading`): its `mode` (`read`, `change` or
  `unclear`), the `values` it names (at most 12), each with its `role` (`target`, `direction`, `quantity` or
  `recipient`), its `quote` from the words exactly as written and, for a target or a direction, the `value` the reader
  writes; `unnamed` when it reaches values it doesn't name, and `send` when it asks for something to be sent. At most
  16 per pack. The request reader is shown them (see "The request form" below).
- `ALIAS`: the names people use for one value of a kind whose names may be read as values (`kind`, the `value` as the
  kind writes it, and 1 to 12 `names`). A request takes such a value only from a name an alias in force lists, or from
  the value itself as typed; the value the request reader writes for a name is never taken on its own. Names compare in
  any case, with any run of spaces as one and signs around them left out; a name typed with a trailing "'s" is looked
  up without it, and each value is also one of its own names. A name the person typed that no alias matches gives
  nothing: the request keeps it, and a card that asks to add a value says so.
- `PLAN`: the steps a big goal takes (build order step 114): the `words` that ask for it ("board summary") and its
  `steps` in order, each one a request form of the pack (`form`) with the line its card shows (`text`); a step with
  `optional: true` may be left out by the person. At most 12 per pack. When a typed message has one of a plan's phrases
  and leaves out something a step needs, nothing runs until the person fills in the plan's card and confirms it; what
  they type on the card counts as typed. A message that names everything needed gets no card. The gateway takes plans
  only from a pack an admin approved; the assistant never writes one.

### What the gateway checks

Before a pack is installed, and again whenever an admin approves an item and while items are in force, the gateway
checks it. A pack that could misread requests is refused with a plain message naming what to fix:

- Only names the gateway knows: its texts (and the placeholders each fills in), its limits and their units, the parts
  of a request a form may read and the rule each is read by, and the fields of an action.
- Shapes from a safe set: anchored, short, with no look-around, back-references or repeats of a group without end.
- Kinds that can be read from the same text (for example "T-0000" for a ticket and a case) are refused unless each has
  its own `words` and they share none.
- A form that changes or sends never reaches values the request doesn't name: only a read may be open.
- An item may rely only on tools whose labels say they do no more than it says: a read relies on reads only, a change
  on reads and changes, a send on reads and sends, and nothing relies on a tool that hands work to another agent.
- A pack may only lower the gateway's limits, shorten its wait for the person and narrow how many values one request
  names.
- An example reads only as the pack's forms read: a change or a send only with a form for it, each value in a part a
  form reads, of that part's kind, quoted from its words, and the way a change goes in the action's own words.
- An alias is for a kind whose names may be read as values, and gives a value written as that kind writes it. No name
  may mean two values, and an example that reads a name as such a value needs an alias that gives it that value.
- No two plans may be asked for with the same words, and a plan is offered only while every request form its steps use
  is in force.
- An action that moves money (the pack says so, or what its tool declares does, or that can't be read) asks the person
  every time: the gateway doesn't check the amount a request names yet, so the pack needs an approval for it that asks
  every time, and its form and action decide only while that approval is in force. Such an action is flagged
  "No amount: always asks".
- An item written for another version of a tool than its label decides for now is flagged, and checked against what
  both versions declare.

A shipped pack the checks refuse is listed as one that can't be installed, with its messages. An approved item that
stops passing stops deciding, and decides again by itself once it passes; each stop and return is in its history. If
the checks can't run at all, nothing decides until they can.

### How the gateway uses a pack

- The gateway reads every shipped pack at startup and refuses to start on any mistake.
- Installing a pack on a door (dashboard, Intent page, Config pack card) drafts every item for review. Nothing in it
  applies until an admin approves it; an item that relies on a label can be approved only while that label decides.
- A door reads people's requests only through its request forms in force. With none, or none for what was asked (an
  order at a door whose order form isn't in force), the request isn't read: the person is told the app isn't set up
  for requests like theirs, and every change or send in it is refused.
- When a tool changes beyond its wording, the items that rely on its label are suspended until the label is approved
  again, and decide again on their own once it is. A change to the wording only leaves them in force, flagged. A label
  approved again with a different meaning needs the item approved again.
- Every install, approval, removal, stop and return is kept in the item's history and the audit trail.
- With the development setup on, `dev-seed-pack` installs the named pack on each tenant's default door and approves
  its items once their labels decide. A door that ever had a pack is left alone.

The gateway reads people's requests through the forms, checks them with the door's kinds and actions, shows people
its wording and suggestions and holds requests to its limits. The approvals are carried and approved, but the engine
still uses its own identical built-ins for them, and tests keep the finance pack equal to those built-ins.

### The request form

- The request reader reads each message at a door with a form built from the door's items in force: its kinds, its
  actions and their words, its forms and their slots, its examples, and its `read-seconds` and `read-tokens` limits as
  the form's budget (never more than the gateway's own `ws.gateway.intent.capture.timeout` and `max-output-tokens`).
  Each request records which form read it.
- An example the form can't show (its part has no form in force, it names more values than one request may, or a value
  is longer than the form allows) is left out, and the reason is shown with the form.
- The gateway checks the form of every shipped pack as it starts and refuses to start on one the reader's server
  wouldn't enforce in full. A door whose form can't be used reads nothing: the person is told the app isn't set up for
  requests like theirs.
- Admins see each door's form on its Config pack card ("Request form"): the parts it reads and those it doesn't, the
  examples it shows and leaves out, its instructions, its budget and its quality: how many of its examples it reads
  right when each is left out of the form, measured on the reader on request, behind people's requests.
- Every door is read this way: the gateway has no built-in form of its own to fall back to, so a door with no request
  form in force reads nothing.
