package com.ws.wsAgenticSecurityGateway.audit.dto;

import java.time.LocalDateTime;
import java.util.List;

/**
 * The 360° activity picture for one agent, aggregated from the audit trail — the answer to "what did this
 * agent do". OUTBOUND = calls this agent made (to other agents over A2A, to MCP servers over MCP). INBOUND =
 * calls other agents made TO this agent (its own skills invoked). Each edge carries the governed outcomes (allowed,
 * denied, held for the person's approval, and the runs of held steps the person approved, each counted once), the
 * peer, the capability, a call count and when it was last seen. One tenant's records only.
 */
public record AgentActivitySummary(
        String agentKey,
        List<Edge> outbound,
        List<Edge> inbound,
        Totals totals) {

    /** One rolled-up relationship: protocol, the peer (target for outbound / caller for inbound), the
     *  capability, total calls, the calls by outcome, and the most recent timestamp. A held step is never denied. */
    public record Edge(
            String protocol,     // "A2A" | "MCP"
            String peer,
            String capability,
            long calls,
            long allowed,
            long denied,
            long held,
            long approvedRuns,
            LocalDateTime lastAt) {}

    public record Totals(long calls, long allowed, long denied, long held, long approvedRuns, int peers) {}
}
