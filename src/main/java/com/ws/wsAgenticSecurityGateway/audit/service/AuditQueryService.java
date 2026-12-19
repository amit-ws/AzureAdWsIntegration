package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.dto.AgentActivity;
import com.ws.wsAgenticSecurityGateway.audit.dto.AgentActivitySummary;
import com.ws.wsAgenticSecurityGateway.audit.dto.IdentityGraph;
import com.ws.wsAgenticSecurityGateway.audit.dto.TraceGraph;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogSpecification;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.*;
import java.util.stream.Collectors;

@Service
@Slf4j
public class AuditQueryService {

    private final GatewayAuditLogRepository auditRepo;
    private final PdpAuditLogRepository pdpAuditRepo;

    public AuditQueryService(GatewayAuditLogRepository auditRepo,
                             PdpAuditLogRepository pdpAuditRepo) {
        this.auditRepo = auditRepo;
        this.pdpAuditRepo = pdpAuditRepo;
    }

    public Page<GatewayAuditLog> queryLogs(AuditModule module, AuditEventType eventType,
                                        AuditStatus status, AuditSeverity severity,
                                        String serverName, String capabilityName,
                                        String correlationId, String traceId, String sessionId,
                                        String agentName, String tokenType,
                                        String userIdentity, String sourceIp,
                                        String search,
                                        LocalDateTime fromDate, LocalDateTime toDate,
                                        String protocol, String capabilityType,
                                        PageRequest pageRequest) {
        return queryLogs(module, eventType, status, severity, serverName, capabilityName, correlationId, traceId,
                sessionId, agentName, tokenType, userIdentity, sourceIp, search, fromDate, toDate, protocol,
                capabilityType, null, pageRequest);
    }

    /** As above, also by the code a request was refused or failed with ({@code null}: any), Step 51. */
    public Page<GatewayAuditLog> queryLogs(AuditModule module, AuditEventType eventType,
                                        AuditStatus status, AuditSeverity severity,
                                        String serverName, String capabilityName,
                                        String correlationId, String traceId, String sessionId,
                                        String agentName, String tokenType,
                                        String userIdentity, String sourceIp,
                                        String search,
                                        LocalDateTime fromDate, LocalDateTime toDate,
                                        String protocol, String capabilityType, Integer errorCode,
                                        PageRequest pageRequest) {
        return queryLogs(module, eventType, status, severity, serverName, capabilityName, correlationId, traceId,
                sessionId, agentName, tokenType, userIdentity, sourceIp, search, fromDate, toDate, protocol,
                capabilityType, errorCode, null, pageRequest);
    }

    /**
     * As above, also by run (build order step 22; {@code null} or blank: any): the run's own records and every record
     * on the correlation ids of its steps, as its report reads them (a hold's records once written without the run
     * included). A run id that isn't one matches nothing.
     */
    public Page<GatewayAuditLog> queryLogs(AuditModule module, AuditEventType eventType,
                                        AuditStatus status, AuditSeverity severity,
                                        String serverName, String capabilityName,
                                        String correlationId, String traceId, String sessionId,
                                        String agentName, String tokenType,
                                        String userIdentity, String sourceIp,
                                        String search,
                                        LocalDateTime fromDate, LocalDateTime toDate,
                                        String protocol, String capabilityType, Integer errorCode,
                                        String runId, PageRequest pageRequest) {
        var spec = GatewayAuditLogSpecification.build(
                module, eventType, status, severity,
                serverName, capabilityName, correlationId, traceId, sessionId,
                agentName, tokenType, userIdentity, sourceIp,
                search, fromDate, toDate, TenantContext.get());
        // protocol + capabilityType columns exist on the row (A2A vs MCP, SKILL vs TOOL) — filter
        // case-insensitively so ?protocol=a2a and ?protocol=A2A both work.
        if (protocol != null && !protocol.isBlank()) {
            String p = protocol.trim().toUpperCase();
            spec = spec.and((root, q, cb) -> cb.equal(cb.upper(root.get("protocol")), p));
        }
        if (capabilityType != null && !capabilityType.isBlank()) {
            String ct = capabilityType.trim().toUpperCase();
            spec = spec.and((root, q, cb) -> cb.equal(cb.upper(root.get("capabilityType")), ct));
        }
        if (errorCode != null) {
            spec = spec.and((root, q, cb) -> cb.equal(root.get("errorCode"), errorCode));
        }
        if (runId != null && !runId.isBlank()) {
            Optional<UUID> run = runUuid(runId.strip());
            if (run.isEmpty()) {
                spec = spec.and((root, q, cb) -> cb.disjunction());
            } else {
                UUID id = run.get();
                String tenant = TenantContext.get();
                spec = spec.and((root, q, cb) -> {
                    jakarta.persistence.criteria.Subquery<String> steps = q.subquery(String.class);
                    jakarta.persistence.criteria.Root<GatewayAuditLog> r = steps.from(GatewayAuditLog.class);
                    List<jakarta.persistence.criteria.Predicate> where = new ArrayList<>();
                    where.add(cb.equal(r.get("runId"), id));
                    where.add(cb.isNotNull(r.get("correlationId")));
                    if (tenant != null) {
                        where.add(cb.equal(r.get("wsTenantName"), tenant));
                    }
                    steps.select(r.get("correlationId")).where(where.toArray(new jakarta.persistence.criteria.Predicate[0]));
                    return cb.or(cb.equal(root.get("runId"), id), root.get("correlationId").in(steps));
                });
            }
        }
        Page<GatewayAuditLog> page = auditRepo.findAll(spec, pageRequest);
        flagOboReceipts(page.getContent());
        return page;
    }

    /**
     * Mark every row whose leg ({@code correlationId}) minted an OBO token, so the dashboard shows the "OBO
     * Receipt" button on all events of that leg — not only the mint row. One batched query over the page's
     * correlation ids (already tenant-scoped by the page they came from).
     */
    private void flagOboReceipts(List<GatewayAuditLog> rows) {
        List<String> correlationIds = rows.stream()
                .map(GatewayAuditLog::getCorrelationId)
                .filter(Objects::nonNull)
                .distinct()
                .toList();
        if (correlationIds.isEmpty()) {
            return;
        }
        Set<String> mintedLegs = new HashSet<>(
                auditRepo.findCorrelationIdsWithEventType(AuditEventType.STS_TOKEN_MINTED, correlationIds));
        for (GatewayAuditLog row : rows) {
            if (row.getCorrelationId() != null && mintedLegs.contains(row.getCorrelationId())) {
                row.setHasOboReceipt(true);
            }
        }
    }

    public Optional<GatewayAuditLog> findById(UUID id) {
        return auditRepo.findById(id)
                .filter(entry -> {
                    String tenant = TenantContext.get();
                    return tenant == null || tenant.equals(entry.getWsTenantName());
                });
    }

    private static Optional<UUID> runUuid(String text) {
        try {
            UUID id = UUID.fromString(text);
            return id.toString().equalsIgnoreCase(text) ? Optional.of(id) : Optional.empty();
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    public List<GatewayAuditLog> getCorrelationChain(String correlationId) {
        List<GatewayAuditLog> records = new ArrayList<>(auditRepo.findByCorrelationId(correlationId));

        Set<AuditEventType> existingPdpTypes = records.stream()
                .filter(r -> r.getModule() == AuditModule.PDP
                        && (r.getEventType() == AuditEventType.PDP_EVALUATION_REQUESTED
                            || r.getEventType() == AuditEventType.PDP_DECISION_RENDERED))
                .map(GatewayAuditLog::getEventType)
                .collect(Collectors.toSet());

        List<PdpAuditLog> pdpRecords = pdpAuditRepo.findByCorrelationId(correlationId);
        Map<AuditEventType, PdpAuditLog> pdpByType = new HashMap<>();
        for (PdpAuditLog pdp : pdpRecords) {
            pdpByType.putIfAbsent(pdp.getEventType(), pdp);
            if (!existingPdpTypes.contains(pdp.getEventType())) {
                records.add(toChainEntry(pdp));
            }
        }
        // Merge the authoritative deciding-policy + reason (from the pdp_audit_log ledger) onto the gateway PDP
        // timeline markers, which keep their eventSequence for ordering but don't persist that detail.
        enrichPdpRows(records, r -> pdpByType.get(r.getEventType()));
        flagOboReceipts(records); // OBO-receipt button on every row of an OBO-minting leg, not just the STS row

        records.sort(Comparator
                .comparing(GatewayAuditLog::getEventSequence,
                        Comparator.nullsLast(Comparator.naturalOrder()))
                .thenComparing(GatewayAuditLog::getTimestamp));
        return records;
    }

    /** Copy the ledger's {@code pdpPolicyId}/{@code pdpReason} onto each PDP chain row (display-only; the rows are
     *  detached query results, so this never writes back). {@code lookup} finds the matching ledger row. */
    private void enrichPdpRows(List<GatewayAuditLog> records,
                              java.util.function.Function<GatewayAuditLog, PdpAuditLog> lookup) {
        for (GatewayAuditLog r : records) {
            if (r.getModule() != AuditModule.PDP) {
                continue;
            }
            PdpAuditLog pdp = lookup.apply(r);
            if (pdp != null) {
                if (r.getPdpPolicyId() == null) r.setPdpPolicyId(pdp.getPdpPolicyId());
                if (r.getPdpReason() == null) r.setPdpReason(pdp.getPdpReason());
                if (r.getPdpDecision() == null) r.setPdpDecision(pdp.getPdpDecision());
                // Watch only (M0b): what On would have done, from the ledger, on the decision marker.
                if (r.getWouldDecision() == null) r.setWouldDecision(pdp.getWouldDecision());
                if (r.getWouldPolicyId() == null) r.setWouldPolicyId(pdp.getWouldPolicyId());
                if (r.getWouldReason() == null) r.setWouldReason(pdp.getWouldReason());
                if (r.getWouldDurationUs() == null) r.setWouldDurationUs(pdp.getWouldDurationUs());
                if (r.getWouldHold() == null) r.setWouldHold(pdp.getWouldHold());
                if (r.getWouldCard() == null) r.setWouldCard(pdp.getWouldCard());
            }
        }
    }

    /**
     * The full OBO (on-behalf-of) token receipt for a leg — the response payload of the
     * {@code STS_TOKEN_MINTED} event for the given {@code correlationId} (jti, aud, scope, ttl, act_chain,
     * issued/expiry, …). Empty when no OBO token was minted for that leg (e.g. an agent-provided or
     * config-based token was used instead).
     */
    public Optional<JsonNode> getOboReceipt(String correlationId) {
        return auditRepo.findByCorrelationId(correlationId).stream()
                .filter(r -> r.getEventType() == AuditEventType.STS_TOKEN_MINTED)
                .map(GatewayAuditLog::getResponsePayload)
                .filter(Objects::nonNull)
                .findFirst();
    }

    /**
     * The full lifecycle of a request by {@code trace_id} — the umbrella that spans every leg (and every
     * {@code correlationId}) of the request, single- or multi-hop. Mirrors {@link #getCorrelationChain} but
     * trace-scoped, bridging to PDP-only records (which carry no trace_id) via the correlation ids seen.
     */
    public List<GatewayAuditLog> getTraceChain(String traceId) {
        List<GatewayAuditLog> records = new ArrayList<>(auditRepo.findByTraceId(traceId));

        Set<String> correlationIds = records.stream()
                .map(GatewayAuditLog::getCorrelationId)
                .filter(Objects::nonNull)
                .collect(Collectors.toSet());
        Set<String> existingPdpKeys = records.stream()
                .filter(r -> r.getModule() == AuditModule.PDP
                        && (r.getEventType() == AuditEventType.PDP_EVALUATION_REQUESTED
                            || r.getEventType() == AuditEventType.PDP_DECISION_RENDERED))
                .map(r -> r.getCorrelationId() + "|" + r.getEventType())
                .collect(Collectors.toSet());
        Map<String, PdpAuditLog> pdpByKey = new HashMap<>();
        for (String corrId : correlationIds) {
            for (PdpAuditLog pdp : pdpAuditRepo.findByCorrelationId(corrId)) {
                pdpByKey.putIfAbsent(corrId + "|" + pdp.getEventType(), pdp);
                if (!existingPdpKeys.contains(corrId + "|" + pdp.getEventType())) {
                    records.add(toChainEntry(pdp));
                }
            }
        }
        // Merge the authoritative deciding-policy + reason from the ledger onto the gateway PDP markers.
        enrichPdpRows(records, r -> r.getCorrelationId() == null
                ? null : pdpByKey.get(r.getCorrelationId() + "|" + r.getEventType()));
        flagOboReceipts(records); // OBO-receipt button on every row of an OBO-minting leg, not just the STS row

        records.sort(Comparator
                .comparing(GatewayAuditLog::getEventSequence,
                        Comparator.nullsLast(Comparator.naturalOrder()))
                .thenComparing(GatewayAuditLog::getTimestamp));
        return records;
    }

    /**
     * Roll up an agent's audit events into per-request "activities" (one per {@code traceId}), newest first.
     * This is the transport-agnostic replacement for the session list: it works for stateless requests (which
     * have no session row) and surfaces the human each request acted for. Paginated over distinct traces.
     */
    /**
     * The 360° activity summary for one agent — outbound calls it MADE + inbound calls it RECEIVED — rolled
     * up from PDP decision rows. Answers "what did this agent do": which peers (agents over A2A, servers over
     * MCP), which capabilities, how many calls, allowed vs denied, last seen.
     */
    public AgentActivitySummary getAgentActivitySummary(String agentKey) {
        String tenant = TenantContext.get();
        List<AgentActivitySummary.Edge> outbound = mapActivityEdges(auditRepo.agentOutboundOutcomes(tenant, agentKey));
        List<AgentActivitySummary.Edge> inbound = mapActivityEdges(auditRepo.agentInboundOutcomes(tenant, agentKey));
        long calls = outbound.stream().mapToLong(AgentActivitySummary.Edge::calls).sum();
        long allowed = outbound.stream().mapToLong(AgentActivitySummary.Edge::allowed).sum();
        long denied = outbound.stream().mapToLong(AgentActivitySummary.Edge::denied).sum();
        long held = outbound.stream().mapToLong(AgentActivitySummary.Edge::held).sum();
        long approvedRuns = outbound.stream().mapToLong(AgentActivitySummary.Edge::approvedRuns).sum();
        int peers = (int) outbound.stream().map(AgentActivitySummary.Edge::peer).distinct().count();
        return new AgentActivitySummary(agentKey, outbound, inbound,
                new AgentActivitySummary.Totals(calls, allowed, denied, held, approvedRuns, peers));
    }

    /** What a decision record's outcome (see {@link GatewayAuditLogRepository#OUTCOME}) counts as. */
    static final String OUTCOME_ALLOWED = "ALLOWED";
    static final String OUTCOME_DENIED = "DENIED";
    static final String OUTCOME_HELD = "HELD";
    static final String OUTCOME_APPROVED = "APPROVED";
    static final String OUTCOME_OTHER = "OTHER";

    /**
     * What a decision record says happened to its step, as {@link GatewayAuditLogRepository#OUTCOME} works it out in
     * the database: the decision decides (the status only when the decision is missing); a step held for the person
     * is HELD, though its record's status reads DENIED; and the run of a step the person approved (its request id
     * starts with "hold:") is APPROVED unless its check blocked it.
     */
    static String decisionOutcome(String requestId, String pdpDecision, AuditStatus status) {
        String decision = pdpDecision != null ? pdpDecision.trim().toUpperCase(Locale.ROOT)
                : status == AuditStatus.SUCCESS ? "ALLOW" : status == AuditStatus.DENIED ? "DENY" : null;
        if (requestId != null && requestId.startsWith("hold:") && !"DENY".equals(decision)) {
            return OUTCOME_APPROVED;
        }
        if ("ALLOW".equals(decision)) {
            return OUTCOME_ALLOWED;
        }
        if ("DENY".equals(decision)) {
            return OUTCOME_DENIED;
        }
        if ("REQUIRE_APPROVAL".equals(decision)) {
            return OUTCOME_HELD;
        }
        return OUTCOME_OTHER;
    }

    /** Merge raw [protocolMethod, peer, capability, outcome, calls, lastAt] rows into rolled-up Edges,
     *  summing the calls by outcome per (protocol, peer, capability). */
    private List<AgentActivitySummary.Edge> mapActivityEdges(List<Object[]> rows) {
        Map<String, long[]> counts = new LinkedHashMap<>();   // key -> [calls, allowed, denied, held, approved runs]
        Map<String, Object[]> meta = new HashMap<>();         // key -> [protocol, peer, capability, lastAt]
        for (Object[] r : rows) {
            String protocol = protocolLabel(asStr(r[0]));
            String peer = asStr(r[1]);
            String capability = asStr(r[2]);
            String outcome = asStr(r[3]);
            long count = r[4] == null ? 0L : ((Number) r[4]).longValue();
            LocalDateTime lastAt = asDateTime(r[5]);
            String key = protocol + " " + peer + " " + capability;
            long[] c = counts.computeIfAbsent(key, k -> new long[5]);
            c[0] += count;
            if (OUTCOME_ALLOWED.equals(outcome)) c[1] += count;
            else if (OUTCOME_DENIED.equals(outcome)) c[2] += count;
            else if (OUTCOME_HELD.equals(outcome)) c[3] += count;
            else if (OUTCOME_APPROVED.equals(outcome)) c[4] += count;
            Object[] m = meta.get(key);
            if (m == null || (lastAt != null && (m[3] == null || lastAt.isAfter((LocalDateTime) m[3])))) {
                meta.put(key, new Object[]{protocol, peer, capability, lastAt});
            }
        }
        List<AgentActivitySummary.Edge> edges = new ArrayList<>();
        for (Map.Entry<String, long[]> e : counts.entrySet()) {
            Object[] m = meta.get(e.getKey());
            long[] c = e.getValue();
            edges.add(new AgentActivitySummary.Edge(
                    (String) m[0], (String) m[1], (String) m[2], c[0], c[1], c[2], c[3], c[4], (LocalDateTime) m[3]));
        }
        edges.sort((a, b) -> Long.compare(b.calls(), a.calls()));
        return edges;
    }

    private static String protocolLabel(String method) {
        if (method == null) return "-";
        if ("skillInvocation".equalsIgnoreCase(method)) return "A2A";
        if ("toolCall".equalsIgnoreCase(method)) return "MCP";
        return method;
    }

    private static String asStr(Object o) {
        return o == null ? null : o.toString();
    }

    /** A native query's timestamp arrives as {@link java.sql.Timestamp} (or {@link LocalDateTime}): accept either. */
    private static LocalDateTime asDateTime(Object o) {
        if (o instanceof LocalDateTime ldt) return ldt;
        if (o instanceof java.sql.Timestamp ts) return ts.toLocalDateTime();
        return null;
    }

    public List<AgentActivity> getAgentActivities(String agentKey, int page, int size) {
        if (agentKey == null || agentKey.isBlank()) {
            return List.of();
        }
        List<String> traceIds = auditRepo.findDistinctTraceIdsByAgentKey(
                agentKey, TenantContext.get(), PageRequest.of(Math.max(0, page), Math.max(1, size)));
        if (traceIds.isEmpty()) {
            return List.of();
        }

        // Group all events of the paged traces, preserving the (newest-first) trace order.
        Map<String, List<GatewayAuditLog>> byTrace = new LinkedHashMap<>();
        traceIds.forEach(tid -> byTrace.put(tid, new ArrayList<>()));
        for (GatewayAuditLog row : auditRepo.findByTraceIdInOrderByTimestampAsc(traceIds)) {
            List<GatewayAuditLog> bucket = byTrace.get(row.getTraceId());
            if (bucket != null) {
                bucket.add(row);
            }
        }

        List<AgentActivity> activities = new ArrayList<>(byTrace.size());
        for (Map.Entry<String, List<GatewayAuditLog>> e : byTrace.entrySet()) {
            if (!e.getValue().isEmpty()) {
                activities.add(summarizeActivity(e.getKey(), e.getValue()));
            }
        }
        return activities;
    }

    /** Collapse one trace's events (sorted oldest-first) into a single activity summary. */
    private AgentActivity summarizeActivity(String traceId, List<GatewayAuditLog> events) {
        String sessionId = firstNonNull(events, GatewayAuditLog::getSessionId);
        String transport = (sessionId != null && sessionId.startsWith("stateless-")) ? "STATELESS" : "SESSION";
        LocalDateTime startedAt = events.get(0).getTimestamp();
        LocalDateTime endedAt = events.get(events.size() - 1).getTimestamp();

        // Split capabilities by their authoritative type (the gateway knows this — the FE must not
        // reverse-engineer it from name shapes): A2A skills arrive via skillInvocation, MCP tools via
        // toolCall/tools-call. Fall back to the name shape only when the protocol method is absent.
        Set<String> skillCaps = new LinkedHashSet<>();
        Set<String> mcpCaps = new LinkedHashSet<>();
        boolean denied = false, errored = false, allowed = false;
        int held = 0, approvedRuns = 0;
        for (GatewayAuditLog ev : events) {
            String cap = ev.getCapabilityName();
            if (cap != null && !cap.isBlank()) {
                (isSkillCapability(ev, cap) ? skillCaps : mcpCaps).add(cap);
            }
            AuditEventType et = ev.getEventType();
            if (et == AuditEventType.PDP_DECISION_RENDERED) {
                switch (decisionOutcome(ev.getRequestId(), ev.getPdpDecision(), ev.getStatus())) {
                    case OUTCOME_DENIED -> denied = true;
                    case OUTCOME_HELD -> held++;
                    case OUTCOME_APPROVED -> approvedRuns++;
                    case OUTCOME_ALLOWED -> allowed = true;
                    default -> { }
                }
            } else if (et == AuditEventType.CAPABILITY_ACCESS_DENIED) {
                denied = true;
            } else if (et == AuditEventType.ORCHESTRATION_ERROR || et == AuditEventType.SYSTEM_ERROR) {
                errored = true;
            } else if (et == AuditEventType.STS_TOKEN_MINTED) {
                allowed = true; // token minted ⇒ policy was passed
            }
        }
        // A held step the person hasn't approved (still waiting, declined or expired) leaves the request held; when
        // every held step was approved and ran, the request went ahead on the person's approval.
        String outcome = denied ? "DENIED" : errored ? "ERROR" : held > approvedRuns ? "HELD"
                : approvedRuns > 0 ? "APPROVED" : allowed ? "ALLOWED" : "UNKNOWN";

        return new AgentActivity(
                traceId,
                sessionId,
                transport,
                startedAt,
                endedAt,
                firstNonNull(events, GatewayAuditLog::getAgentName),
                firstNonNull(events, GatewayAuditLog::getAgentClientId),
                firstNonNull(events, GatewayAuditLog::getHumanUserId),
                firstNonNull(events, GatewayAuditLog::getUserIdentity),
                firstNonNull(events, GatewayAuditLog::getTokenType),
                firstNonNull(events, GatewayAuditLog::getWsTenantName),
                dedupeAliases(skillCaps),
                dedupeAliases(mcpCaps),
                firstNonNull(events, GatewayAuditLog::getServerName),
                outcome,
                events.size());
    }

    /**
     * Is this event's capability an A2A skill (vs. an MCP tool)? Prefer the authoritative protocol method
     * ({@code skillInvocation} ⇒ skill, {@code toolCall}/{@code tools/call} ⇒ tool); fall back to the name
     * shape (A2A skills are dot-named like {@code market-data.quote}; MCP tools are namespaced like
     * {@code alphavantage_GLOBAL_QUOTE}) when the method is absent.
     */
    private static boolean isSkillCapability(GatewayAuditLog ev, String cap) {
        String pm = ev.getProtocolMethod();
        if (pm != null) {
            String m = pm.toLowerCase();
            if (m.contains("skill")) return true;
            if (m.contains("tool")) return false;
        }
        return cap.contains(".");
    }

    /**
     * De-duplicate capability alias noise: the same call is logged under several name forms across a trace's
     * events (e.g. {@code quote} ⊂ {@code GLOBAL_QUOTE} ⊂ {@code alphavantage_GLOBAL_QUOTE}). Keep the most
     * qualified form by dropping any name that is a case-insensitive suffix of a longer kept name, then sort.
     */
    private static List<String> dedupeAliases(Collection<String> caps) {
        List<String> byLenDesc = caps.stream()
                .distinct()
                .sorted(Comparator.comparingInt(String::length).reversed())
                .toList();
        List<String> kept = new ArrayList<>();
        for (String c : byLenDesc) {
            String lc = c.toLowerCase();
            boolean aliasOfKept = kept.stream().anyMatch(k -> {
                String lk = k.toLowerCase();
                return !lk.equals(lc) && lk.endsWith(lc);
            });
            if (!aliasOfKept) {
                kept.add(c);
            }
        }
        kept.sort(String.CASE_INSENSITIVE_ORDER);
        return kept;
    }

    private static <T> T firstNonNull(List<GatewayAuditLog> events, java.util.function.Function<GatewayAuditLog, T> getter) {
        for (GatewayAuditLog ev : events) {
            T v = getter.apply(ev);
            if (v != null) {
                return v;
            }
        }
        return null;
    }

    // ── Identity graph ────────────────────────────────────────────────────────────────────────
    // Who acts through whom, and what they invoke — a read-model built entirely from audit rows.

    /**
     * Build the identity graph (human → agent → tool) from the audit trail, tenant-scoped, over the last
     * {@code hours} (null ⇒ effectively all-time). Nodes carry a request weight for sizing; the agent→tool
     * links carry allow/deny counts. Node/link counts are DISTINCT-trace based, so they read as "requests".
     */
    public IdentityGraph getIdentityGraph(Integer hours) {
        String tenant = TenantContext.get();
        int windowHours = (hours != null && hours > 0) ? hours : 24 * 365; // ~1y default ≈ all-time
        LocalDateTime since = LocalDateTime.now().minusHours(windowHours);

        Map<String, String[]> nodeMeta = new LinkedHashMap<>();   // id -> [type, label, sublabel]
        Map<List<String>, long[]> linkAcc = new LinkedHashMap<>(); // [source, type, target] -> [count, allowed, denied, held]

        // human → agent
        for (Object[] r : auditRepo.aggregateHumanAgentEdges(tenant, since)) {
            String userIdentity = (String) r[0];
            String humanUserId = (String) r[1];
            String agentName = (String) r[2];
            String agentClientId = (String) r[3];
            long count = ((Number) r[4]).longValue();

            String humanLabel = userIdentity != null ? userIdentity : humanUserId;
            String humanId = "human:" + humanLabel;
            String agentKey = agentClientId != null ? agentClientId : agentName;
            String agentId = "agent:" + agentKey;

            nodeMeta.putIfAbsent(humanId, new String[]{"HUMAN", humanLabel, "human"});
            nodeMeta.putIfAbsent(agentId, new String[]{"AGENT", agentName != null ? agentName : agentKey, agentClientId});
            accumulateLink(linkAcc, humanId, "acts-through", agentId, count, 0, 0, 0);
        }

        // agent → tool: a step that went ahead (allowed, or run on the person's approval) counts as allowed; a step that
        // waited for the person is held, never denied.
        for (Object[] r : auditRepo.agentToolEdgeOutcomes(tenant, since)) {
            String agentName = (String) r[0];
            String agentClientId = (String) r[1];
            String capability = (String) r[2];
            String serverName = (String) r[3];
            String outcome = asStr(r[4]);
            long count = ((Number) r[5]).longValue();

            String agentKey = agentClientId != null ? agentClientId : agentName;
            String agentId = "agent:" + agentKey;
            String toolId = "tool:" + capability;

            nodeMeta.putIfAbsent(agentId, new String[]{"AGENT", agentName != null ? agentName : agentKey, agentClientId});
            nodeMeta.putIfAbsent(toolId, new String[]{"TOOL", capability, serverName});
            long allowed = OUTCOME_ALLOWED.equals(outcome) || OUTCOME_APPROVED.equals(outcome) ? count : 0;
            long denied = OUTCOME_DENIED.equals(outcome) ? count : 0;
            long held = OUTCOME_HELD.equals(outcome) ? count : 0;
            accumulateLink(linkAcc, agentId, "invoked", toolId, count, allowed, denied, held);
        }

        // Node weight = number of requests the node actually owns. Weight each node by the leg it owns,
        // NOT by both endpoints of every edge (which would double-count agents: their human→agent leg AND
        // their agent→tool leg). Humans own the acts-through leg they initiate; agents own the invoked leg
        // they make; tools own the invoked leg that lands on them.
        Map<String, Long> weight = new HashMap<>();
        List<IdentityGraph.Link> links = new ArrayList<>(linkAcc.size());
        for (Map.Entry<List<String>, long[]> e : linkAcc.entrySet()) {
            List<String> k = e.getKey();
            String source = k.get(0), type = k.get(1), target = k.get(2);
            long[] v = e.getValue();
            links.add(new IdentityGraph.Link(source, target, type, v[0], v[1], v[2], v[3]));
            if ("invoked".equals(type)) {
                weight.merge(source, v[0], Long::sum); // agent — the request it made
                weight.merge(target, v[0], Long::sum); // tool — the request that hit it
            } else {
                weight.merge(source, v[0], Long::sum); // human — the request it initiated
            }
        }

        List<IdentityGraph.Node> nodes = new ArrayList<>(nodeMeta.size());
        for (Map.Entry<String, String[]> e : nodeMeta.entrySet()) {
            String[] m = e.getValue();
            nodes.add(new IdentityGraph.Node(e.getKey(), m[0], m[1], m[2], weight.getOrDefault(e.getKey(), 0L)));
        }
        return new IdentityGraph(nodes, links);
    }

    private static void accumulateLink(Map<List<String>, long[]> acc, String source, String type, String target,
                                       long count, long allowed, long denied, long held) {
        long[] v = acc.computeIfAbsent(List.of(source, type, target), k -> new long[4]);
        v[0] += count;
        v[1] += allowed;
        v[2] += denied;
        v[3] += held;
    }

    /**
     * Build the trace-scoped delegation DAG (human → agent(s) → tool(s), agent→agent delegation included) from
     * one trace's PDP decisions. Additive read-model for the dashboard "View DAG" — the flat
     * {@link #getTraceChain} is untouched. Edge rule: a target that is itself a caller in this trace is an
     * AGENT (delegation); otherwise it hosts a TOOL (invocation). Node level = longest path from the human root.
     */
    public TraceGraph getTraceGraph(String traceId) {
        List<GatewayAuditLog> events = getTraceChain(traceId);

        List<GatewayAuditLog> decisions = new ArrayList<>();
        for (GatewayAuditLog e : events) {
            if (e.getEventType() == AuditEventType.PDP_DECISION_RENDERED) decisions.add(e);
        }

        // Every distinct caller (version suffix stripped) is an agent identity within this trace.
        Set<String> agents = new LinkedHashSet<>();
        for (GatewayAuditLog e : decisions) {
            String c = normalizeAgent(e.getAgentName());
            if (c != null) agents.add(c);
        }

        String human = resolveTraceHuman(events);
        String humanId = human != null ? "human:" + human : null;

        Map<String, TraceGraph.Node> nodes = new LinkedHashMap<>();
        Map<String, TraceGraph.Edge> edges = new LinkedHashMap<>();
        List<TraceGraph.Blocked> blocked = new ArrayList<>();
        Set<String> delegationTargets = new LinkedHashSet<>();

        if (humanId != null) nodes.put(humanId, new TraceGraph.Node(humanId, "HUMAN", human, null, 0));

        for (GatewayAuditLog e : decisions) {
            String caller = normalizeAgent(e.getAgentName());
            String target = e.getServerName();
            String cap = e.getCapabilityName();
            String dec = e.getPdpDecision();
            if (caller == null || target == null) continue;

            String callerId = "agent:" + caller;
            nodes.putIfAbsent(callerId, new TraceGraph.Node(callerId, "AGENT", caller, null, 0));

            if (agents.contains(target)) {                          // delegation: agent → agent
                String targetId = "agent:" + target;
                nodes.putIfAbsent(targetId, new TraceGraph.Node(targetId, "AGENT", target, null, 0));
                delegationTargets.add(target);
                putTraceEdge(edges, callerId, targetId, cap, dec);
            } else {                                                 // invocation: agent → tool (host = target)
                String toolId = "tool:" + cap;
                nodes.putIfAbsent(toolId, new TraceGraph.Node(toolId, "TOOL", cap, target, 0));
                putTraceEdge(edges, callerId, toolId, cap, dec);
                if ("DENY".equalsIgnoreCase(dec)) {
                    blocked.add(new TraceGraph.Blocked(caller, cap, e.getPdpPolicyId(), e.getPdpReason()));
                }
            }
        }

        // human → the entry agents (callers that are never themselves delegated-to)
        if (humanId != null) {
            for (String a : agents) {
                if (!delegationTargets.contains(a)) putTraceEdge(edges, humanId, "agent:" + a, null, "ALLOW");
            }
        }

        // level = longest path from the root(s); relaxation converges since a delegation trace is acyclic.
        Map<String, Integer> level = new HashMap<>();
        for (String id : nodes.keySet()) level.put(id, 0);
        for (int pass = 0; pass < nodes.size(); pass++) {
            boolean changed = false;
            for (TraceGraph.Edge ed : edges.values()) {
                int cand = level.getOrDefault(ed.source(), 0) + 1;
                if (cand > level.getOrDefault(ed.target(), 0)) { level.put(ed.target(), cand); changed = true; }
            }
            if (!changed) break;
        }

        List<TraceGraph.Node> nodeList = new ArrayList<>();
        for (TraceGraph.Node n : nodes.values()) {
            nodeList.add(new TraceGraph.Node(n.id(), n.type(), n.label(), n.sublabel(), level.getOrDefault(n.id(), 0)));
        }
        return new TraceGraph(traceId, nodeList, new ArrayList<>(edges.values()), blocked);
    }

    /** Strip a registry version suffix (" v1.0.0") so "advisor v1.0.0" and "advisor" are the same node. */
    private static String normalizeAgent(String name) {
        if (name == null || name.isBlank()) return null;
        int i = name.indexOf(" v");
        return i > 0 ? name.substring(0, i) : name;
    }

    /** Insert/merge a directed edge; a DENY on the same source→target wins over ALLOW. */
    private static void putTraceEdge(Map<String, TraceGraph.Edge> edges, String src, String tgt,
                                     String cap, String dec) {
        String key = src + " -> " + tgt;
        TraceGraph.Edge cur = edges.get(key);
        if (cur == null) {
            edges.put(key, new TraceGraph.Edge(src, tgt, cap, dec));
        } else if ("DENY".equalsIgnoreCase(dec) && !"DENY".equalsIgnoreCase(cur.decision())) {
            edges.put(key, new TraceGraph.Edge(src, tgt, cur.capability(), "DENY"));
        }
    }

    /** The human at the root of the trace — from userIdentity, else a mint's act_chain[0] username/id. */
    private String resolveTraceHuman(List<GatewayAuditLog> events) {
        for (GatewayAuditLog e : events) {
            if (e.getUserIdentity() != null && !e.getUserIdentity().isBlank()) return e.getUserIdentity();
        }
        for (GatewayAuditLog e : events) {
            if (e.getEventType() == AuditEventType.STS_TOKEN_MINTED && e.getResponsePayload() != null) {
                JsonNode ac = e.getResponsePayload().get("act_chain");
                if (ac != null && ac.isArray() && !ac.isEmpty()) {
                    JsonNode root = ac.get(0);
                    if (root != null) {
                        JsonNode u = root.get("username");
                        if (u != null && !u.asText().isBlank()) return u.asText();
                        JsonNode id = root.get("id");
                        if (id != null && !id.asText().isBlank()) return id.asText();
                    }
                }
            }
        }
        return null;
    }

    public Map<String, Object> getStats(LocalDateTime since) {
        String tenant = TenantContext.get();
        Map<String, Object> stats = new LinkedHashMap<>();

        long errorCount;
        Double avgDuration;
        Map<String, Long> byModule = new LinkedHashMap<>();
        Map<String, Long> byStatus = new LinkedHashMap<>();
        Map<String, Long> bySeverity = new LinkedHashMap<>();

        if (tenant != null) {
            long totalEvents = auditRepo.countByTimestampAfterAndWsTenantName(
                    LocalDateTime.of(2000, 1, 1, 0, 0), tenant);
            errorCount = auditRepo.countByStatusAndWsTenantName(AuditStatus.ERROR, tenant)
                    + auditRepo.countByStatusAndWsTenantName(AuditStatus.FAILURE, tenant);
            avgDuration = since != null
                    ? auditRepo.findAverageDurationMsSinceByTenant(since, tenant)
                    : auditRepo.findAverageDurationMsByTenant(tenant);
            stats.put("totalEvents", totalEvents);
            stats.put("errorCount", errorCount);
            stats.put("errorRate", totalEvents > 0
                    ? Math.round((double) errorCount / totalEvents * 10000.0) / 100.0
                    : 0.0);

            for (AuditModule m : AuditModule.values()) {
                long count = auditRepo.countByModuleAndWsTenantName(m, tenant);
                if (count > 0) byModule.put(m.name(), count);
            }
            for (AuditStatus s : AuditStatus.values()) {
                long count = auditRepo.countByStatusAndWsTenantName(s, tenant);
                if (count > 0) byStatus.put(s.name(), count);
            }
            for (AuditSeverity s : AuditSeverity.values()) {
                long count = auditRepo.countBySeverityAndWsTenantName(s, tenant);
                if (count > 0) bySeverity.put(s.name(), count);
            }
        } else {
            long totalEvents = auditRepo.count();
            errorCount = auditRepo.countByStatus(AuditStatus.ERROR)
                    + auditRepo.countByStatus(AuditStatus.FAILURE);
            avgDuration = since != null
                    ? auditRepo.findAverageDurationMsSince(since)
                    : auditRepo.findAverageDurationMs();
            stats.put("totalEvents", totalEvents);
            stats.put("errorCount", errorCount);
            stats.put("errorRate", totalEvents > 0
                    ? Math.round((double) errorCount / totalEvents * 10000.0) / 100.0
                    : 0.0);

            for (AuditModule m : AuditModule.values()) {
                long count = auditRepo.countByModule(m);
                if (count > 0) byModule.put(m.name(), count);
            }
            for (AuditStatus s : AuditStatus.values()) {
                long count = auditRepo.countByStatus(s);
                if (count > 0) byStatus.put(s.name(), count);
            }
            for (AuditSeverity s : AuditSeverity.values()) {
                long count = auditRepo.countBySeverity(s);
                if (count > 0) bySeverity.put(s.name(), count);
            }
        }

        stats.put("avgDurationMs", avgDuration != null ? Math.round(avgDuration * 10.0) / 10.0 : 0.0);
        stats.put("byModule", byModule);
        stats.put("byStatus", byStatus);
        stats.put("bySeverity", bySeverity);

        return stats;
    }

    public List<Map<String, Object>> getTimeline(int hours) {
        LocalDateTime since = LocalDateTime.now().minusHours(hours);
        String tenant = TenantContext.get();
        List<Object[]> raw = tenant != null
                ? auditRepo.countByHourSinceByTenant(since, tenant)
                : auditRepo.countByHourSince(since);

        return raw.stream().map(row -> {
            Map<String, Object> point = new LinkedHashMap<>();
            if (row[0] != null) {
                point.put("timestamp", row[0].toString());
            }
            point.put("count", ((Number) row[1]).longValue());
            return point;
        }).collect(Collectors.toList());
    }

    public Map<String, Object> getFilterValues() {
        String tenant = TenantContext.get();
        Map<String, Object> filters = new LinkedHashMap<>();
        filters.put("modules", Arrays.stream(AuditModule.values())
                .map(Enum::name).collect(Collectors.toList()));
        filters.put("eventTypes", Arrays.stream(AuditEventType.values())
                .map(Enum::name).collect(Collectors.toList()));
        filters.put("statuses", Arrays.stream(AuditStatus.values())
                .map(Enum::name).collect(Collectors.toList()));
        filters.put("severities", Arrays.stream(AuditSeverity.values())
                .map(Enum::name).collect(Collectors.toList()));
        if (tenant != null) {
            filters.put("serverNames", auditRepo.findDistinctServerNamesByTenant(tenant));
            filters.put("capabilityNames", auditRepo.findDistinctCapabilityNamesByTenant(tenant));
            filters.put("agentNames", auditRepo.findDistinctAgentNamesByTenant(tenant));
            filters.put("userIdentities", auditRepo.findDistinctUserIdentitiesByTenant(tenant));
        } else {
            filters.put("serverNames", auditRepo.findDistinctServerNames());
            filters.put("capabilityNames", auditRepo.findDistinctCapabilityNames());
            filters.put("agentNames", auditRepo.findDistinctAgentNames());
            filters.put("userIdentities", auditRepo.findDistinctUserIdentities());
        }
        filters.put("tokenTypes", List.of("HUMAN_DELEGATED", "AUTOMATED_AGENT"));
        // The reasons a request can be refused or fail with, each in plain words (Step 51).
        filters.put("refusalCodes", Arrays.stream(com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode.values())
                .map(c -> {
                    Map<String, Object> reason = new LinkedHashMap<>();   // code first, then its label
                    reason.put("code", c.getCode());
                    reason.put("label", c.getLabel());
                    return reason;
                })
                .collect(Collectors.toList()));
        return filters;
    }

    public long countRecentEvents(LocalDateTime since) {
        String tenant = TenantContext.get();
        if (tenant != null) {
            return auditRepo.countByTimestampAfterAndWsTenantName(since, tenant);
        }
        return auditRepo.countByTimestampAfter(since);
    }

    public long countRecentErrors(LocalDateTime since) {
        String tenant = TenantContext.get();
        if (tenant != null) {
            return auditRepo.countByStatusAndTimestampAfterAndWsTenantName(AuditStatus.ERROR, since, tenant)
                    + auditRepo.countByStatusAndTimestampAfterAndWsTenantName(AuditStatus.FAILURE, since, tenant);
        }
        return auditRepo.countByStatusAndTimestampAfter(AuditStatus.ERROR, since)
                + auditRepo.countByStatusAndTimestampAfter(AuditStatus.FAILURE, since);
    }

    public Double findAverageDurationSince(LocalDateTime since) {
        String tenant = TenantContext.get();
        if (tenant != null) {
            return auditRepo.findAverageDurationMsSinceByTenant(since, tenant);
        }
        return auditRepo.findAverageDurationMsSince(since);
    }

    public List<Object[]> findLatencyPercentilesSince(LocalDateTime since) {
        String tenant = TenantContext.get();
        if (tenant != null) {
            return auditRepo.findLatencyPercentilesSinceByTenant(since, tenant);
        }
        return auditRepo.findLatencyPercentilesSince(since);
    }

    public List<Object[]> findLastActivityPerServer() {
        String tenant = TenantContext.get();
        if (tenant != null) {
            return auditRepo.findLastActivityPerServerByTenant(tenant);
        }
        return auditRepo.findLastActivityPerServer();
    }

    public long countByModuleAndTimestampAfter(AuditModule module, LocalDateTime since) {
        String tenant = TenantContext.get();
        if (tenant != null) {
            return auditRepo.countByModuleAndTimestampAfterAndWsTenantName(module, since, tenant);
        }
        return auditRepo.countByModuleAndTimestampAfter(module, since);
    }

    public Page<GatewayAuditLog> getSessionTimeline(String sessionId, PageRequest pageRequest) {
        String tenant = TenantContext.get();
        if (tenant != null) {
            return auditRepo.findBySessionIdAndWsTenantNameOrderByTimestampDesc(sessionId, tenant, pageRequest);
        }
        return auditRepo.findBySessionIdOrderByTimestampDesc(sessionId, pageRequest);
    }

    /** Project a {@code pdp_audit_log} ledger row into a chain entry — the fallback used when no gateway PDP
     *  marker exists for a leg. Carries the decision + authoritative policy/reason for display. */
    GatewayAuditLog toChainEntry(PdpAuditLog pdp) {
        return GatewayAuditLog.builder()
                .id(pdp.getId())
                .eventType(pdp.getEventType())
                .module(AuditModule.PDP)
                .status(pdp.getStatus())
                .severity(pdp.getSeverity())
                .correlationId(pdp.getCorrelationId())
                .agentName(pdp.getPdpSubject())
                .capabilityName(pdp.getPdpResource())
                .protocolMethod(pdp.getPdpAction())
                .pdpDecision(pdp.getPdpDecision())
                .pdpReason(pdp.getPdpReason())
                .pdpPolicyId(pdp.getPdpPolicyId())
                .durationMs(pdp.getDurationMs())
                .requestPayload(pdp.getPdpContext())
                .timestamp(pdp.getTimestamp())
                .intentMode(pdp.getIntentMode())
                .modeVersion(pdp.getModeVersion())
                .modeSource(pdp.getModeSource())
                .runId(pdp.getRunId())
                .wouldDecision(pdp.getWouldDecision())
                .wouldPolicyId(pdp.getWouldPolicyId())
                .wouldReason(pdp.getWouldReason())
                .wouldDurationUs(pdp.getWouldDurationUs())
                .wouldHold(pdp.getWouldHold())
                .wouldCard(pdp.getWouldCard())
                .build();
    }
}
