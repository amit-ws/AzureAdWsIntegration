package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.service.StatelessDoorChecks;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.web.util.ContentCachingResponseWrapper;

import java.io.IOException;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * The stateless MCP door's lists (M1) show an agent only its own tools, prompts and resources, as the session door's
 * lists do. Before, the door's library answered every list with the whole catalogue (its calls were always checked).
 *
 * <p>Who is listing comes from the verified sign-in only, and a list meets the rules a call on this door meets, in the
 * same order: a sign-in from another tenant, a revoked token, a token bound to one agent presented without that
 * agent's own credential, a deprovisioned or blocked agent, a blocked person or a blocked service identity gets the
 * door's error and its record, as a call would. A person or service identity waiting for an administrator's approval
 * may list, as on the session door, but not use what's listed. Then the agent is the one the token's client id names
 * in that tenant; the reply is filtered to its own entries exactly as the session door filters ({@link ListReplies}),
 * or emptied when the agent isn't known or approved, and recorded with what it showed, or why it showed nothing.
 *
 * <p>The door decides on the request as the library behind it will read it, and refuses one the library couldn't
 * read either ({@link McpRequestReading}): a notification named like a list is not a list, as the library doesn't run
 * it. The library's own error replies go out in plain words ({@link PlainLibraryErrors}). Nothing is created or
 * changed in the registry, and it works the same in every intent state.
 */
@Slf4j
public class StatelessListFilter implements Filter {

    /** This door's records name it as its calls' records do. */
    static final String METHOD = "stateless/mcp";
    static final String TRANSPORT = "HTTP-STATELESS";
    static final String SESSION_PREFIX = "stateless-";
    static final String REVOKED = "This delegation has been revoked by an administrator.";

    private final ListReplies listReplies;
    private final AgentRegistryService agents;
    private final GatewayAuditService audit;
    private final TenantResolver tenantResolver;
    private final StsRevocationService revocations;
    /** The door's sender and person rules; read when a list arrives. Without them a list shows nothing. */
    private final Supplier<StatelessDoorChecks> doorChecks;
    /** Reads each request as the MCP library behind the door reads it (M1; see {@link McpRequestReading}). */
    private final ObjectMapper libraryMapper;

    public StatelessListFilter(ListReplies listReplies, ObjectMapper objectMapper, AgentRegistryService agents,
                               GatewayAuditService audit, TenantResolver tenantResolver,
                               StsRevocationService revocations, Supplier<StatelessDoorChecks> doorChecks) {
        this.listReplies = listReplies;
        this.agents = agents;
        this.audit = audit;
        this.tenantResolver = tenantResolver;
        this.revocations = revocations;
        this.doorChecks = doorChecks;
        this.libraryMapper = McpRequestReading.libraryMapper(objectMapper);
    }

    /** One list request: what its record needs. */
    private record ListCall(String session, String method, String requestId, String requestIdRaw, String clientId) {}

    /** What a list that met the door's rules may show: the agent's own entries, or nothing and why. */
    private record Showing(UUID agentId, String nothingBecause) {}

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest httpRequest = (HttpServletRequest) request;
        HttpServletResponse httpResponse = (HttpServletResponse) response;
        if (!"POST".equalsIgnoreCase(httpRequest.getMethod())) {
            chain.doFilter(request, response);
            return;
        }
        HttpMcpAuditFilter.CachedBodyHttpServletRequest wrapped =
                new HttpMcpAuditFilter.CachedBodyHttpServletRequest(httpRequest);
        McpRequestReading reading = McpRequestReading.of(libraryMapper, wrapped.getText());
        if (reading == null) {
            HttpMcpAuditFilter.refuseUnreadable(httpResponse, "Stateless", null);
            return;
        }
        String method = reading.method();
        if (!reading.isRequest() || !ListReplies.METHODS.contains(method)) {
            PlainLibraryErrors plain = new PlainLibraryErrors(httpResponse);
            chain.doFilter(wrapped, plain);
            plain.finish("Stateless", reading.requestIdRaw());
            return;
        }
        ListCall call = new ListCall(SESSION_PREFIX + UUID.randomUUID(), method, reading.requestId(),
                reading.requestIdRaw(), text(wrapped.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID)));

        // The tenant, as on every door: from the verified sign-in, and a tenant header may only agree.
        TenantResolver.Decision decision = tenantResolver.decide(wrapped);
        if (decision.refused()) {
            log.warn("Stateless list rejected — tenant: {} (recorded under tenant={})", decision.why(),
                    decision.tenant());
            record(() -> audit.auditTenantRefused(call.session(), call.requestId(), call.clientId(), METHOD,
                    TRANSPORT, decision.code(), decision.why(), decision.tenant()));
            HttpMcpAuditFilter.rejectBlocked(httpResponse, call.requestIdRaw(), decision.code(), decision.message());
            return;
        }
        String previous = MDC.get("wsTenant");
        MDC.put("wsTenant", decision.tenant()); // every record below is filed under it (the audit executor copies MDC)
        try {
            Showing showing = admit(wrapped, httpResponse, call, decision.tenant());
            if (showing != null) {
                show(wrapped, httpResponse, chain, call, showing);
            }
        } finally {
            if (previous != null) {
                MDC.put("wsTenant", previous);
            } else {
                MDC.remove("wsTenant");
            }
        }
    }

    /**
     * The rules a call on this door meets, in its order (revoked, sender, the agent, the person, the service identity).
     * When one fails: the door's error and record, and {@code null}. Otherwise what the list may show.
     */
    @SuppressWarnings("unchecked")
    private Showing admit(HttpServletRequest request, HttpServletResponse response, ListCall call, String tenant)
            throws IOException {
        Map<String, Object> claims = request.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS) instanceof Map<?, ?> m
                ? (Map<String, Object>) m : null;
        String jti = text(request.getAttribute(GatewayOAuth2Filter.ATTR_JTI));
        if (jti == null && claims != null) {
            jti = text(claims.get("jti"));
        }
        if (revocations.isRevoked(jti)) {
            log.warn("Stateless list rejected — revoked delegation (jti={})", jti);
            record(() -> audit.auditAgentConnectionRejected(call.session(), call.requestId(), call.clientId(), null,
                    METHOD, TRANSPORT, "Delegation revoked by an administrator (session or token on the revocation "
                            + "list)", GatewayErrorCode.TOKEN_REVOKED));
            HttpMcpAuditFilter.rejectBlocked(response, call.requestIdRaw(), GatewayErrorCode.TOKEN_REVOKED, REVOKED);
            return null;
        }
        StatelessDoorChecks checks = doorChecks.get();
        if (checks == null) {
            return new Showing(null, "The door's checks aren't available");
        }
        String assertion = request.getHeader(AgentAssertionVerifier.HEADER);
        try {
            checks.requireBoundPresenter(claims, assertion != null ? Map.of(AgentAssertionVerifier.HEADER, assertion)
                    : Map.of(), call.session(), call.clientId());
        } catch (AgentRegistryService.AgentBlockedException e) {
            HttpMcpAuditFilter.rejectBlocked(response, call.requestIdRaw(),
                    GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION, e.getMessage());
            return null;
        }
        Showing showing;
        if (call.clientId() == null) {
            showing = new Showing(null, "The sign-in names no agent");
        } else {
            AgentRegistryService.ListStanding standing = agents.listStanding(call.clientId(), tenant);
            if (standing.refusalCode() != null) {
                log.warn("Stateless list rejected — {}", standing.recordReason());
                record(() -> audit.auditAgentConnectionRejected(call.session(), call.requestId(), call.clientId(),
                        null, METHOD, TRANSPORT, standing.recordReason(), standing.refusalCode()));
                HttpMcpAuditFilter.rejectBlocked(response, call.requestIdRaw(), standing.refusalCode(),
                        standing.refusal());
                return null;
            }
            showing = new Showing(standing.agentId(), standing.nothingBecause());
        }
        String subject = text(request.getAttribute(GatewayOAuth2Filter.ATTR_SUBJECT));
        try {
            checks.requireUnblockedPerson(subject,
                    text(request.getAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME)), call.session(),
                    call.clientId());
        } catch (AgentRegistryService.AgentBlockedException e) {
            HttpMcpAuditFilter.rejectBlocked(response, call.requestIdRaw(), GatewayErrorCode.HUMAN_BLOCKED,
                    e.getMessage());
            return null;
        }
        try {
            checks.requireUnblockedServiceIdentity(subject, call.clientId(), call.session());
        } catch (AgentRegistryService.AgentBlockedException e) {
            HttpMcpAuditFilter.rejectBlocked(response, call.requestIdRaw(), GatewayErrorCode.NHI_BLOCKED,
                    e.getMessage());
            return null;
        }
        return showing;
    }

    /** The library's reply, filtered to the agent's own entries (none when there's no such agent), and its record. */
    private void show(HttpServletRequest request, HttpServletResponse response, FilterChain chain, ListCall call,
                      Showing showing) throws IOException, ServletException {
        long start = System.currentTimeMillis();
        ContentCachingResponseWrapper responseWrapper = new ContentCachingResponseWrapper(response);
        chain.doFilter(request, responseWrapper);
        long durationMs = System.currentTimeMillis() - start;

        ListOutcome outcome = listReplies.filter(responseWrapper, response, showing.agentId(), call.method(),
                call.requestIdRaw());
        if (outcome.failure() == null && showing.agentId() == null) {
            outcome = ListOutcome.failed(showing.nothingBecause()); // shown nothing: the record says why
        }
        if (outcome.failure() != null) {
            log.warn("{} on the stateless door showed {} nothing: {}", call.method(),
                    call.clientId() != null ? "'" + call.clientId() + "'" : "the caller", outcome.failure());
        }
        ListOutcome shown = outcome;
        record(() -> {
            if (shown.failure() != null) {
                audit.auditServerListFailed(call.session(), call.method(), durationMs, call.requestId(),
                        call.clientId(), shown.failure());
            } else {
                switch (call.method()) {
                    case "prompts/list" -> audit.auditServerPromptsListRequested(call.session(), shown.shown(),
                            durationMs, call.requestId(), call.clientId());
                    case "resources/list", "resources/templates/list" -> audit.auditServerResourcesListRequested(
                            call.session(), shown.shown(), durationMs, call.requestId(), call.clientId());
                    default -> audit.auditServerToolsListRequested(call.session(), shown.shown(), durationMs,
                            call.requestId(), call.clientId());
                }
            }
        });
    }

    /** A failed record never changes the answer. */
    private static void record(Runnable write) {
        try {
            write.run();
        } catch (RuntimeException e) {
            log.warn("Stateless door: a list couldn't be recorded ({})", e.getClass().getSimpleName());
        }
    }

    private static String text(Object o) {
        return o instanceof String s && !s.isBlank() ? s : null;
    }
}
