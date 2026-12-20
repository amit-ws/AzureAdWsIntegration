# Setup files shipped with the gateway

Each folder here holds one setup file: the tool and skill labels of one reference setup, exported from the dashboard's
Intent setup page after an admin drafted, tuned and approved them there, exactly as a customer would. The gateway
ships the file as it was exported; it is never written by hand.

`finance/labels.json` is the finance demo's setup: one label per tool or skill of the finance demo.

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

- The gateway checks every shipped file at startup and refuses to start on any mistake.
- Drafting never reads a shipped file. The gateway drafts every tool and skill from what it declares and the gateway's
  own setup; an admin reviews each draft on the Intent setup page.
- Importing a file on the page drafts each of its labels for review, only for a tool or skill connected under the same
  server or agent and name, at exactly the version the label was written for. A draft decides nothing until an admin
  approves it.
- With the development setup on, a shipped file's labels written for the exact version the gateway sees are approved
  automatically and recorded as such; a label for another version is never approved automatically, and a label a
  person approved is left alone.

## Changing a shipped setup

Change it on the page, never in the file: draft the server's or agent's tools again ("Draft again"), tune and approve
the drafts, then export the setup's labels under its name with the next version ("Export a named setup"), and replace
the file with the export.
