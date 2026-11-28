# Vendor update, 2026-11-28: Netskope Agent Action Control and Saviynt IARA

An addendum to [vendor-landscape.md](vendor-landscape.md) (2026-09-26), which didn't cover these two. **Public sources only.** Labels: **[V-doc]** = the vendor's technical docs say this; **[VC]** = vendor marketing; **[I]** = our inference.

## Netskope Skylight Agent Action Control

- **What it is:** a policy type in Netskope's inline Real-time Protection. It sorts every action an AI agent attempts into one of nine fixed risk categories and gives it a risk level (Low to Critical), and the admin maps that to Alert / Allow / Block / User Alert. Block can show a coaching message. It runs on traffic Netskope already inspects. The docs list about 80 cloud apps and 70 agent profiles, including Claude Code, Cursor, Copilot and about 45 MCP servers [V-doc].
- **The nine categories:** access control change, configuration change, credential and secret manipulation, data destruction, infrastructure provisioning, potential data exfiltration, potential external communication, remote code execution, source code changes. The docs say whether data really leaves, or whether a recipient is external, is "not evaluated at classification time" [V-doc].
- **Status:** announced 2026-09-15 [VC]. Netskope's October 2026 monthly update lists "Agent Action Control – GA (formerly Agent Guardrails)" [VC].
- **"Intent" here** means the category of the action, not the person's task. Nothing found shows it captures or compares against the person's request [I]. A wrong read inside an allowed category (MSFT instead of AAPL) passes [I].
- **Not found:** an approval or hold step, A2A support, delegation-chain awareness, or how actions are classified (rules, ML or LLM).
- **Related Netskope products:** an MCP Gateway (part of its AI Gateway) with allow/block per server, tool, resource or prompt, DLP on tool arguments and results, and rate limits; and an Agentic Broker for remote MCP traffic [V-doc]. No doc links them to Agent Action Control.
- **Sources:** https://docs.netskope.com/en/agent-action-control/ · https://docs.netskope.com/en/agent-action-control-profile/ · https://docs.netskope.com/en/create-an-agent-action-control-policy-for-real-time-protection/ · press release via https://www.financialcontent.com/article/gnwcq-2026-9-15-netskope-enables-security-teams-to-stop-risky-ai-agent-actions-before-they-execute · https://community.netskope.com/monthly-updates-hub-147/monthly-updates-october-2026-9042

## Saviynt Intent-Aware Runtime Authorization (IARA)

- **What it is:** part of Saviynt's Agent Access Gateway (marketed as "Zuma Access" since July 2026). It's an MCP-facing proxy that checks each tool call before forwarding it [VC]. Press release dated 2026-06-15 [VC].
- **Five layers** [VC]: the agent platform's own guardrails; lifecycle rules (owner, status, approved model); Rego policies on identity, agent, tool and context; "intent deviation"; anomaly baselines. "A denial at any layer blocks the request."
- **"Intent" here** is a purpose declared per agent at registration, plus the tool's description and the call arguments [VC]. One launch blog lists "agent intent and task context" as an input but doesn't say how it is captured [VC]. Nothing found shows it uses the person's own words for each request.
- **Who decides:** their decision service (Rego plus an intent-deviation verdict plus baselines). How the intent verdict is made isn't published [VC/I].
- **Outcomes:** the Google Cloud how-to shows only ALLOW and DENY. "Escalate", "request additional verification", task-scoped tokens and a downgrade to read-only tools appear in marketing or as "an incremental implementation path" [VC]. A2A support is listed as "future" [VC].
- **Sources:** https://saviynt.com/press-release/saviynt-expands-identity-security-for-ai-solution-with-intent-aware-runtime-authorization-for-ai-agents · https://saviynt.com/blog/defense-in-depth-ai-agents-five-layers · https://saviynt.com/blog/closing-ai-agent-authorization-gaps · https://saviynt.com/blog/ai-agent-runtime-authorization-google-cloud · https://saviynt.com/blog/google-agent-cloud-launch-partner

## What it means for us

- **Neither shows what our MVP demo shows:** an off-task read caught inside an allowed tool, and an approval that runs the exact action once [I].
- **Netskope is now the parent company.** Position ours as the task-aware layer that sits beside their action-risk floor, not as a rival [I].
- **Saviynt now owns the phrase "intent-aware runtime authorization".** Describe ours as "checked against the task from the person's own words, on every request".
- **Don't say** that Netskope is "task-blind", that Saviynt "lets an LLM decide", or that "only we have approval" (Saviynt markets escalation, and Reva has a defer option).
- **Ideas worth keeping:**
  - a category tag on every decision row, so the security team can filter;
  - a plain-language deny message (design §2.5 rule 9);
  - the design's `approval_classes` (§2.2) as our version of a risk floor. Netskope's nine categories can map onto our five classes when tools are labelled.
