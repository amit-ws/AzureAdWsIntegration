package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.TokenClassificationService;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.agentRegistry.event.BlockedSessionEvent;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayNhiEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService.AgentBlockedException;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import jakarta.servlet.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.web.util.ContentCachingRequestWrapper;
import org.springframework.web.util.ContentCachingResponseWrapper;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

@Slf4j
public class HttpMcpAuditFilter implements Filter {

    private final AgentRegistryService agentRegistryService;
    private final AgentCapabilityFilterService capabilityFilterService;
    private final GatewayAuditService auditService;
    private final ObjectMapper objectMapper;
    private final TokenClassificationService tokenClassificationService;
    private final StsRevocationService revocationService;
    private final TenantResolver tenantResolver;
    private final AgentAssertionVerifier assertionVerifier;

    private final ConcurrentHashMap<String, Boolean> registeredSessions = new ConcurrentHashMap<>();

    private final Set<String> knownSessionIds = ConcurrentHashMap.newKeySet();
    /** Stale session IDs already logged+audited once — so a client retrying a dead session doesn't flood. */
    private final Set<String> staleSessionsReported = ConcurrentHashMap.newKeySet();

    private final ConcurrentHashMap<String, String> sessionAgentNames = new ConcurrentHashMap<>();

    private final Set<String> blockedSessionIds = ConcurrentHashMap.newKeySet();

    private final ConcurrentHashMap<String, String> sessionIdentityCache = new ConcurrentHashMap<>();

    private final ConcurrentHashMap<String, String> sessionToTenant = new ConcurrentHashMap<>();

    private static final Set<String> PROBE_NAMES = Set.of("mcp-remote-fallback-test");

    private static final Set<String> LIST_METHODS = Set.of(
            "tools/list", "prompts/list", "resources/list", "resources/templates/list");

    private static final Set<String> EXECUTION_METHODS = Set.of(
            "tools/call", "prompts/get", "resources/read", "resources/templates/read");

    /** What a list reply on a session showed the agent (set before the list is recorded). */
    static final String ATTR_LIST_OUTCOME = HttpMcpAuditFilter.class.getName() + ".listOutcome";

    /** The JSON-RPC error a list reply is replaced with when the gateway can't check it against the agent's profile. */
    static final String LIST_REFUSED_MESSAGE = "The gateway couldn't prepare this list. Please try again.";

    /**
     * What a list reply showed the agent: how many entries, or, when it showed none because the list failed or was
     * refused, why. The record of the list is written from this, never from the size of the whole catalogue.
     */
    record ListOutcome(int shown, String failure) {
        static ListOutcome shown(int n) {
            return new ListOutcome(n, null);
        }

        static ListOutcome failed(String why) {
            return new ListOutcome(0, why);
        }
    }

    public HttpMcpAuditFilter(AgentRegistryService agentRegistryService,
            AgentCapabilityFilterService capabilityFilterService,
            GatewayAuditService auditService,
            ObjectMapper objectMapper,
            TokenClassificationService tokenClassificationService,
            StsRevocationService revocationService,
            TenantResolver tenantResolver,
            AgentAssertionVerifier assertionVerifier) {
        this.agentRegistryService = agentRegistryService;
        this.capabilityFilterService = capabilityFilterService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.tokenClassificationService = tokenClassificationService;
        this.revocationService = revocationService;
        this.tenantResolver = tenantResolver;
        this.assertionVerifier = assertionVerifier;
    }

    /** The workload id a presented OBO is sender-bound to (its {@code cnf.workload_id}), or null if none. */
    @SuppressWarnings("unchecked")
    private String oboCnfWorkloadId(HttpServletRequest req) {
        Object raw = req.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS);
        if (raw instanceof Map<?, ?> claims) {
            Object cnf = claims.get("cnf");
            if (cnf instanceof Map<?, ?> c) {
                Object wid = c.get("workload_id");
                if (wid instanceof String s && !s.isBlank()) {
                    return s;
                }
            }
        }
        return null;
    }

    public String resolveTenant(String sessionId) {
        return sessionToTenant.getOrDefault(sessionId, "unknown");
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {

        HttpServletRequest httpRequest = (HttpServletRequest) request;
        HttpServletResponse httpResponse = (HttpServletResponse) response;
        String httpMethod = httpRequest.getMethod();

        if ("DELETE".equalsIgnoreCase(httpMethod)) {
            handleDelete(httpRequest, httpResponse, chain);
            return;
        }

        String existingSessionId = httpRequest.getHeader("Mcp-Session-Id");
        if (existingSessionId != null && !knownSessionIds.contains(existingSessionId)) {
            // An ended session (a pre-restart id, or one the gateway closed after a period of inactivity) is expected
            // and is often retried ~1/sec. Log + audit it ONCE, then silently reject the retries so the terminal and
            // audit trail don't flood. The client opens a new session on the refusal.
            if (staleSessionsReported.size() > 4096) staleSessionsReported.clear();   // bound the dedup set
            boolean firstReport = staleSessionsReported.add(existingSessionId);
            if (firstReport) {
                log.warn("Rejecting request(s) on an ended session: {} (gateway restart or closed after inactivity);"
                        + " the agent must reconnect (subsequent retries for this session are suppressed)",
                        existingSessionId);
            }
            rejectStaleSession(httpRequest, httpResponse, existingSessionId, firstReport);
            return;
        }

        if (!"POST".equalsIgnoreCase(httpMethod)) {
            chain.doFilter(request, response);
            return;
        }

        CachedBodyHttpServletRequest wrappedRequest = new CachedBodyHttpServletRequest(httpRequest);

        JsonNode requestJson = parseRequestJson(wrappedRequest.getCachedBody());
        String requestIdRaw = extractRequestIdRaw(requestJson);
        String requestId = extractRequestId(requestJson);
        String protocolMethod = requestJson != null ? requestJson.path("method").asText("") : "";

        String sessionId = wrappedRequest.getHeader("Mcp-Session-Id");
        if (sessionId != null && blockedSessionIds.contains(sessionId)) {
            String blockedAgentName = resolveAgentName(sessionId);
            auditService.auditAgentConnectionRejected(
                    sessionId,
                    requestId,
                    blockedAgentName,
                    null,
                    protocolMethod,
                    "HTTP",
                    "Blocked session attempted request; reconnect after admin approval.");
            rejectBlocked(httpResponse, requestIdRaw, GatewayErrorCode.AGENT_BLOCKED,
                    "Agent '" + (blockedAgentName != null ? blockedAgentName : "unknown") + "' is blocked by admin. Reconnect after approval.");
            return;
        }

        // Honor-time revocation gate (runs for ALL methods, including initialize): reject at the door if this
        // session was revoked, or if the inbound gateway-minted OBO token's jti was revoked. The jti check
        // bites on a later hop in a multi-hop / A2A flow, when a previously-minted token is presented back.
        String inboundJti = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_JTI);
        if ((sessionId != null && revocationService.isSessionRevoked(sessionId))
                || revocationService.isRevoked(inboundJti)) {
            log.warn("Request rejected — revoked delegation (session={}, jti={}, method={})",
                    sessionId, inboundJti, protocolMethod);
            auditService.auditAgentConnectionRejected(sessionId, requestId, resolveAgentName(sessionId),
                    null, protocolMethod, "HTTP",
                    "Delegation revoked by admin (session or token jti on the revocation list)");
            rejectBlocked(httpResponse, requestIdRaw, GatewayErrorCode.TOKEN_REVOKED,
                    "This delegation has been revoked by an administrator. Reconnect with a fresh token or session.");
            return;
        }

        // Sender-constraint honor gate (#41): a gateway-minted OBO that carries a `cnf` is bound to ONE agent
        // identity — the recipient it was minted for. The presenter must prove that same identity with its own
        // X-Agent-Assertion, or the token is refused. A stolen/leaked bearer OBO is therefore useless without
        // the matching credential. Fail-SAFE: an OBO with no cnf (human root / legacy) is unaffected.
        // Verify the agent's OWN credential (X-Agent-Assertion) once — it drives BOTH the sender-constraint
        // (#41) and, since a delegated OBO carries no roles/groups, the agent's own roles/groups for RBAC (#5).
        AgentAssertionVerifier.VerifiedAgent presenter = assertionVerifier.verify(wrappedRequest);
        String presenterId = presenter != null ? presenter.workloadId() : null;
        String boundWorkloadId = oboCnfWorkloadId(wrappedRequest);
        if (boundWorkloadId != null && !boundWorkloadId.equals(presenterId)) {
            log.warn("Request rejected — sender-constraint: OBO bound to '{}' but presenter proved '{}' (session={}, method={})",
                    boundWorkloadId, presenterId, sessionId, protocolMethod);
            auditService.auditAgentConnectionRejected(sessionId, requestId, resolveAgentName(sessionId),
                    null, protocolMethod, "HTTP",
                    "Sender-constraint violation: token bound to '" + boundWorkloadId
                            + "', presenter proved '" + (presenterId != null ? presenterId : "none") + "'");
            rejectBlocked(httpResponse, requestIdRaw, GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION,
                    "This delegation token is bound to agent '" + boundWorkloadId
                            + "'. It must be presented with that agent's own credential (X-Agent-Assertion).");
            return;
        }
        if (presenter != null) {
            // The delegated OBO carries no roles/groups; the agent's OWN verified assertion supplies them so
            // role/group policies evaluate the CALLING agent. (No assertion → the inbound token's own roles
            // stand — e.g. a human root on the first hop.)
            wrappedRequest.setAttribute(GatewayOAuth2Filter.ATTR_ALL_ROLES, presenter.roles());
            wrappedRequest.setAttribute(GatewayOAuth2Filter.ATTR_REALM_ROLES, presenter.roles());
            wrappedRequest.setAttribute(GatewayOAuth2Filter.ATTR_GROUPS, presenter.groups());
        }

        // One tenant rule (M0b, step 4): a signed-in request's tenant comes from its verified sign-in, and a tenant
        // header may only agree with it. A session opened under one tenant can't be used with another tenant's
        // sign-in. With sign-in off, the header (else "default") decides, as before.
        TenantResolver.Decision tenantDecision = TenantResolver.onSession(tenantResolver.decide(wrappedRequest),
                sessionId != null ? sessionToTenant.get(sessionId) : null);
        if (tenantDecision.refused()) {
            refuseTenant(httpResponse, requestIdRaw, sessionId, requestId, protocolMethod, tenantDecision);
            return;
        }

        boolean isExecutionMethod = EXECUTION_METHODS.contains(protocolMethod);
        String reqJwtSubject = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_SUBJECT);

        if (reqJwtSubject != null) {
            String humanStatus = agentRegistryService.getHumanStatus(reqJwtSubject);
            if ("BLOCKED".equals(humanStatus)) {
                String humanUsername = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME);
                String displayUsername = humanUsername != null ? humanUsername : reqJwtSubject;
                log.warn("Request rejected — human '{}' BLOCKED, session={}, method={}",
                        displayUsername, sessionId, protocolMethod);
                auditService.auditHumanConnectionRejected(sessionId, requestId,
                        displayUsername, reqJwtSubject, resolveAgentName(sessionId), protocolMethod,
                        "Human user '" + displayUsername + "' is BLOCKED");
                rejectBlocked(httpResponse, requestIdRaw, GatewayErrorCode.HUMAN_BLOCKED,
                        "Your account '" + displayUsername
                                + "' has been blocked by an administrator."
                                + " Contact your gateway administrator to request access restoration.");
                return;
            }
            if (isExecutionMethod && "PENDING".equals(humanStatus)) {
                String humanUsername = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME);
                String displayUsername = humanUsername != null ? humanUsername : reqJwtSubject;
                log.warn("Execution rejected — human '{}' PENDING approval, session={}, method={}",
                        displayUsername, sessionId, protocolMethod);
                auditService.auditHumanConnectionRejected(sessionId, requestId,
                        displayUsername, reqJwtSubject, resolveAgentName(sessionId), protocolMethod,
                        "Human user '" + displayUsername + "' is PENDING admin approval");
                rejectBlocked(httpResponse, requestIdRaw, GatewayErrorCode.HUMAN_PENDING_APPROVAL,
                        "Your account '" + displayUsername
                                + "' is pending admin approval. An administrator must approve your identity"
                                + " before you can execute operations through this gateway.");
                return;
            }

            String nhiStatus = agentRegistryService.getNhiStatus(reqJwtSubject);
            if ("BLOCKED".equals(nhiStatus)) {
                String nhiClientId = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);
                String displayName = nhiClientId != null ? nhiClientId : reqJwtSubject;
                log.warn("Request rejected — NHI '{}' BLOCKED, session={}, method={}",
                        displayName, sessionId, protocolMethod);
                auditService.auditNhiConnectionRejected(sessionId, requestId,
                        displayName, nhiClientId, reqJwtSubject, resolveAgentName(sessionId), protocolMethod,
                        "Service identity '" + displayName + "' is BLOCKED");
                rejectBlocked(httpResponse, requestIdRaw, GatewayErrorCode.NHI_BLOCKED,
                        "Service identity '" + displayName
                                + "' has been blocked by an administrator."
                                + " Contact your gateway administrator to request access restoration.");
                return;
            }
            if (isExecutionMethod && "PENDING".equals(nhiStatus)) {
                String nhiClientId = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);
                String displayName = nhiClientId != null ? nhiClientId : reqJwtSubject;
                log.warn("Execution rejected — NHI '{}' PENDING approval, session={}, method={}",
                        displayName, sessionId, protocolMethod);
                auditService.auditNhiConnectionRejected(sessionId, requestId,
                        displayName, nhiClientId, reqJwtSubject, resolveAgentName(sessionId), protocolMethod,
                        "Service identity '" + displayName + "' is PENDING admin approval");
                rejectBlocked(httpResponse, requestIdRaw, GatewayErrorCode.NHI_PENDING_APPROVAL,
                        "Service identity '" + displayName
                                + "' is pending admin approval. An administrator must approve this identity"
                                + " before it can execute operations through this gateway.");
                return;
            }
        }

        if (sessionId != null) {
            String lifecycleStatus = agentRegistryService.getAgentLifecycleStatusForSession(sessionId);
            if ("DEPROVISIONED".equals(lifecycleStatus)) {
                String deprovAgentName = agentRegistryService.getAgentNameForSession(sessionId);
                log.warn("Request rejected — agent '{}' DEPROVISIONED, session={}, method={}",
                        deprovAgentName, sessionId, protocolMethod);
                auditService.auditAgentConnectionRejected(sessionId, requestId,
                        deprovAgentName, null, protocolMethod, "HTTP",
                        "Agent '" + deprovAgentName + "' has been deprovisioned");
                rejectBlocked(httpResponse, requestIdRaw, GatewayErrorCode.AGENT_DEPROVISIONED,
                        "Agent '" + deprovAgentName
                                + "' has been deprovisioned by an administrator and can no longer operate through this gateway.");
                return;
            }
            String agentStatus = agentRegistryService.getAgentStatusForSession(sessionId);
            if ("BLOCKED".equals(agentStatus)) {
                String blockedAgentName = agentRegistryService.getAgentNameForSession(sessionId);
                log.warn("Request rejected — agent '{}' BLOCKED, session={}, method={}",
                        blockedAgentName, sessionId, protocolMethod);
                auditService.auditAgentConnectionRejected(sessionId, requestId,
                        blockedAgentName, null, protocolMethod, "HTTP",
                        "Agent '" + blockedAgentName + "' is BLOCKED");
                rejectBlocked(httpResponse, requestIdRaw, GatewayErrorCode.AGENT_BLOCKED,
                        "Agent '" + blockedAgentName
                                + "' is blocked by admin. Contact your gateway administrator.");
                return;
            }
            if (isExecutionMethod && "PENDING".equals(agentStatus)) {
                String pendingAgentName = agentRegistryService.getAgentNameForSession(sessionId);
                log.warn("Execution rejected — agent '{}' PENDING approval, session={}, method={}",
                        pendingAgentName, sessionId, protocolMethod);
                auditService.auditAgentConnectionRejected(sessionId, requestId,
                        pendingAgentName, null, protocolMethod, "HTTP",
                        "Agent '" + pendingAgentName + "' is PENDING admin approval");
                rejectBlocked(httpResponse, requestIdRaw, GatewayErrorCode.AGENT_PENDING_APPROVAL,
                        "Agent '" + pendingAgentName
                                + "' is pending admin approval. An administrator must approve this agent"
                                + " before it can execute operations.");
                return;
            }
        }

        if (sessionId != null && !"initialize".equals(protocolMethod)) {
            String jwtSubject = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_SUBJECT);
            String foundingSub = sessionIdentityCache.get(sessionId);
            if (foundingSub != null && jwtSubject != null && !foundingSub.equals(jwtSubject)) {
                String mismatchAgentName = resolveAgentName(sessionId);
                String currentClientId = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);
                String currentUsername = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME);
                String currentEmail = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_EMAIL);
                String currentTokenType = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_TOKEN_TYPE);
                String currentIssuer = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_ISSUER);
                String xForwardedFor = wrappedRequest.getHeader("X-Forwarded-For");
                String remoteAddr = xForwardedFor != null ? xForwardedFor.split(",")[0].trim() : wrappedRequest.getRemoteAddr();
                String userAgent = wrappedRequest.getHeader("User-Agent");
                @SuppressWarnings("unchecked")
                java.util.List<String> currentRoles = (java.util.List<String>) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_ALL_ROLES);

                log.warn("SESSION IDENTITY MISMATCH on session {}: founding={}, intruder={}, ip={}, clientId={}, tokenType={}",
                        sessionId, foundingSub, jwtSubject, remoteAddr, currentClientId, currentTokenType);
                auditService.auditSessionIdentityMismatch(
                        sessionId, mismatchAgentName, foundingSub, jwtSubject,
                        currentClientId, currentUsername, currentEmail, currentTokenType,
                        currentIssuer, currentRoles, remoteAddr, userAgent, requestId);
                response.setContentType("application/json");
                ((HttpServletResponse) response).setStatus(200);
                response.getWriter().write(
                        "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"Session bound to different identity — reconnect required\"},\"id\":"
                                + requestIdRaw + "}");
                return;
            }
        }

        if ("initialize".equals(protocolMethod) && requestJson != null) {
            JsonNode clientInfoNode = requestJson.path("params").path("clientInfo");
            String agentName = clientInfoNode.path("name").asText("unknown");
            String agentVersion = clientInfoNode.path("version").asText(null);
            String preAuthClientId = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);

            String jwtSubject = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_SUBJECT);
            if (jwtSubject != null && agentRegistryService.isHumanBlockedBySubject(jwtSubject)) {
                String humanUsername = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME);
                String displayUsername = humanUsername != null ? humanUsername : jwtSubject;
                String blockReason = agentRegistryService.getHumanBlockReasonBySubject(jwtSubject);
                log.warn("Pre-initialize rejection — human user BLOCKED: {} (sub={}) reason={}",
                        displayUsername, jwtSubject, blockReason);
                auditService.auditHumanConnectionRejected(null, requestId,
                        displayUsername, jwtSubject,
                        preAuthClientId != null ? preAuthClientId : agentName,
                        "initialize",
                        "Human user '" + displayUsername + "' is BLOCKED: " + blockReason);
                rejectBlocked(httpResponse, requestIdRaw, GatewayErrorCode.HUMAN_BLOCKED,
                        "Your account '" + displayUsername + "' has been blocked by an administrator. Reason: "
                                + blockReason + ". Contact your gateway administrator to request access restoration.");
                return;
            }

            if (jwtSubject != null && agentRegistryService.isNhiBlockedBySubject(jwtSubject)) {
                String nhiClientId = preAuthClientId;
                String blockReason = agentRegistryService.getNhiBlockReasonBySubject(jwtSubject);
                log.warn("Pre-initialize rejection — NHI BLOCKED: sub={}, reason={}", jwtSubject, blockReason);
                auditService.auditNhiConnectionRejected(null, requestId,
                        nhiClientId, nhiClientId, jwtSubject,
                        agentName, "initialize",
                        "Service identity (sub=" + jwtSubject + ") is BLOCKED: " + blockReason);
                rejectBlocked(httpResponse, requestIdRaw, GatewayErrorCode.NHI_BLOCKED,
                        "Service identity '" + (nhiClientId != null ? nhiClientId : jwtSubject)
                                + "' has been blocked by an administrator. Reason: " + blockReason
                                + ". Contact your gateway administrator to request access restoration.");
                return;
            }
        }

        long startTime = System.currentTimeMillis();

        // A list on a session always goes through the agent's own allow-list. A session the gateway can't tie to an
        // agent is shown nothing, never the whole catalogue: listing must not be a way around an agent's profile.
        boolean shouldFilterResponse = LIST_METHODS.contains(protocolMethod) && sessionId != null;

        if (shouldFilterResponse) {
            UUID filterAgentId = capabilityFilterService.resolveAgentId(sessionId);
            if (filterAgentId == null) {
                log.warn("{} on session {} that no agent is tied to: answering with an empty list",
                        protocolMethod, sessionId);
            }
            ContentCachingResponseWrapper responseWrapper = new ContentCachingResponseWrapper(httpResponse);

            chain.doFilter(wrappedRequest, responseWrapper);

            long durationMs = System.currentTimeMillis() - startTime;

            ListOutcome outcome = filterListResponse(responseWrapper, httpResponse, filterAgentId, protocolMethod,
                    requestIdRaw);
            wrappedRequest.setAttribute(ATTR_LIST_OUTCOME, outcome);
            if (outcome.failure() != null) {
                log.warn("{} on session {} showed the agent nothing: {}", protocolMethod, sessionId,
                        outcome.failure());
            }

            afterSdkProcessing(wrappedRequest, httpResponse, durationMs);
        } else {
            chain.doFilter(wrappedRequest, httpResponse);

            long durationMs = System.currentTimeMillis() - startTime;

            afterSdkProcessing(wrappedRequest, httpResponse, durationMs);
        }
    }

    private void afterSdkProcessing(CachedBodyHttpServletRequest wrappedRequest,
            HttpServletResponse httpResponse,
            long durationMs) {
        try {
            byte[] body = wrappedRequest.getCachedBody();
            if (body.length == 0)
                return;

            JsonNode json = objectMapper.readTree(body);
            String protocolMethod = json.path("method").asText("");
            String requestId = json.has("id") ? json.get("id").asText() : null;

            String sessionId = httpResponse.getHeader("Mcp-Session-Id");
            if (sessionId == null) {
                sessionId = wrappedRequest.getHeader("Mcp-Session-Id");
            }
            if (sessionId == null)
                return;

            switch (protocolMethod) {
                case "initialize" -> handleInitialize(json, sessionId, requestId, wrappedRequest);
                case "tools/list" -> handleToolsList(sessionId, requestId, durationMs, outcome(wrappedRequest));
                case "prompts/list" -> handlePromptsList(sessionId, requestId, durationMs, outcome(wrappedRequest));
                case "resources/list" -> handleResourcesList(sessionId, requestId, durationMs,
                        outcome(wrappedRequest));
                case "notifications/initialized" -> {
                }
                default -> {
                    if (requestId == null && !protocolMethod.isEmpty()) {
                        handleNotification(sessionId, protocolMethod, json.path("params"));
                    }
                }
            }
            if (LIST_METHODS.contains(protocolMethod) || "ping".equals(protocolMethod)) {
                // Listing or pinging is use of the session, so it isn't closed as idle while the client works with
                // it. (A tool call is counted where the call itself is handled.)
                agentRegistryService.updateLastActivity(sessionId);
            }
        } catch (Exception e) {
            log.error("Error in HTTP MCP audit post-processing: {}", e.getMessage(), e);
        }
    }

    /** What the list reply showed the agent. Every list on a session is checked, so a missing outcome is a fault. */
    private static ListOutcome outcome(HttpServletRequest request) {
        return request.getAttribute(ATTR_LIST_OUTCOME) instanceof ListOutcome o
                ? o : ListOutcome.failed("The list wasn't checked against the agent's profile");
    }

    /**
     * The agent's PROVEN identity for registration/approval — a verified credential ({@code azp}/
     * {@code client_id}) or the gateway-signed OBO {@code actor} — falling back to the self-asserted
     * MCP {@code clientInfo.name} only when neither is present. Mirrors the PDP's principal resolution so
     * an agent is registered, approved, and policy-checked under ONE identity it cannot spoof.
     */
    @SuppressWarnings("unchecked")
    private String resolveVerifiedAgentName(HttpServletRequest req, String assertedName) {
        Object clientId = req.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);
        if (clientId instanceof String s && !s.isBlank()) return s;
        Object raw = req.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS);
        if (raw instanceof Map<?, ?> claims) {
            Object actor = claims.get("actor");
            if (actor instanceof Map<?, ?> a) {
                Object cid = a.get("clientId");
                if (cid instanceof String s && !s.isBlank()) return s;
                Object id = a.get("id");
                if (id instanceof String s && !s.isBlank()) return s;
            }
        }
        return assertedName;
    }

    @SuppressWarnings("unchecked")
    private void handleInitialize(JsonNode json, String sessionId, String requestId,
                                  HttpServletRequest httpRequest) {
        // The tenant the door decided for this request before it went through (M0b, step 4): the sign-in's own
        // tenant, or with sign-in off the header, else "default". A refused request never gets here.
        String wsTenantName = tenantResolver.resolve(httpRequest);
        if (wsTenantName == null) {
            log.error("Session {} was opened without a decided tenant, so it isn't registered", sessionId);
            return;
        }
        knownSessionIds.add(sessionId);
        sessionToTenant.put(sessionId, wsTenantName);

        String authClientId = (String) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);
        String jwtSubject = (String) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_SUBJECT);
        String tokenType = (String) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_TOKEN_TYPE);
        String authMethod = (String) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_AUTH_METHOD);
        String preferredUsername = (String) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME);
        String userEmail = (String) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_EMAIL);
        String userFullName = (String) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_FULL_NAME);
        String userGivenName = (String) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_GIVEN_NAME);
        String userFamilyName = (String) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_FAMILY_NAME);
        Boolean emailVerified = (Boolean) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_EMAIL_VERIFIED);
        String idpIssuer = (String) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_ISSUER);
        List<String> realmRoles = (List<String>) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_REALM_ROLES);
        List<String> clientRoles = (List<String>) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ROLES);
        @SuppressWarnings("unchecked")
        List<String> allRoles = (List<String>) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_ALL_ROLES);
        Map<String, Object> customClaims = (Map<String, Object>) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_CUSTOM_CLAIMS);
        Map<String, Object> rawJwtClaims = (Map<String, Object>) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS);

        String xForwardedFor = httpRequest.getHeader("X-Forwarded-For");
        String clientIp = xForwardedFor != null ? xForwardedFor.split(",")[0].trim() : httpRequest.getRemoteAddr();

        String earlyAgentName = "unknown";
        try {
            String asserted = json.path("params").path("clientInfo").path("name").asText("unknown");
            earlyAgentName = resolveVerifiedAgentName(httpRequest, asserted);
        } catch (Exception ignored) {
        }
        String resolvedAgentName = earlyAgentName;
        sessionAgentNames.put(sessionId, resolvedAgentName);

        if (registeredSessions.containsKey(sessionId))
            return;
        if (registeredSessions.putIfAbsent(sessionId, Boolean.TRUE) != null)
            return;

        String agentName = earlyAgentName;
        String agentVersion = null;
        String protocolVersion = null;

        try {
            JsonNode params = json.path("params");
            JsonNode clientInfoNode = params.path("clientInfo");
            agentName = resolveVerifiedAgentName(httpRequest, clientInfoNode.path("name").asText("unknown"));
            agentVersion = clientInfoNode.path("version").asText(null);
            protocolVersion = params.path("protocolVersion").asText(null);
            JsonNode capabilities = params.path("capabilities");

            if (isProbeAgent(agentName)) {
                log.debug("Skipping probe/test agent registration: {} (session={})", agentName, sessionId);
                registeredSessions.remove(sessionId);
                return;
            }

            String accessToken = (String) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_ACCESS_TOKEN);
            String jwtSignal = (String) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_CLASSIFICATION_SIGNAL);

            if (accessToken != null && tokenType != null) {
                TokenClassificationService.ClassificationResult introspectionResult =
                        tokenClassificationService.classifyViaIntrospection(accessToken);

                if (introspectionResult != null && !introspectionResult.tokenType().equals(tokenType)) {
                    log.info("Tier 1 introspection overrides Tier 2: {} ({}) -> {} ({})",
                            tokenType, jwtSignal, introspectionResult.tokenType(), introspectionResult.matchedSignal());
                    auditService.auditTokenClassificationOverride(
                            sessionId, resolvedAgentName,
                            tokenType, jwtSignal,
                            introspectionResult.tokenType(), introspectionResult.matchedSignal(),
                            requestId);
                    tokenType = introspectionResult.tokenType();
                }

                TokenClassificationService.ClassificationResult finalResult =
                        introspectionResult != null ? introspectionResult :
                        new TokenClassificationService.ClassificationResult(tokenType, jwtSignal);
                tokenClassificationService.cacheClassification(sessionId, finalResult);
            }

            GatewayAgentEntity agent = agentRegistryService.discoverAgent(
                    agentName, agentVersion, protocolVersion,
                    capabilities.isMissingNode() || capabilities.isEmpty() ? null : capabilities,
                    authClientId, tokenType, wsTenantName);

            UUID humanUserId = null;
            if (GatewayOAuth2Filter.TOKEN_TYPE_HUMAN.equals(tokenType) && jwtSubject != null) {
                GatewayHumanUserEntity humanUser = agentRegistryService.discoverHumanUser(
                        jwtSubject, preferredUsername, userEmail,
                        userFullName, userGivenName, userFamilyName,
                        idpIssuer, emailVerified,
                        realmRoles, clientRoles, customClaims, rawJwtClaims, clientIp,
                        wsTenantName);
                humanUserId = humanUser.getId();
                agentRegistryService.incrementHumanSessionCount(humanUserId);
                log.info("Human-delegated session: user={} linked to agent={}",
                        preferredUsername, authClientId != null ? authClientId : agentName);
            }

            UUID nhiId = null;
            if (GatewayOAuth2Filter.TOKEN_TYPE_AUTOMATED.equals(tokenType) && jwtSubject != null) {
                GatewayNhiEntity nhi = agentRegistryService.discoverNhi(
                        jwtSubject, authClientId, idpIssuer,
                        realmRoles, clientRoles, customClaims, rawJwtClaims, clientIp,
                        wsTenantName);
                if (nhi != null) {
                    nhiId = nhi.getId();
                    agentRegistryService.incrementNhiSessionCount(nhiId);
                    log.info("Automated-agent session: NHI={} (sub={}) linked to agent={}",
                            nhi.getServiceName(), jwtSubject,
                            authClientId != null ? authClientId : agentName);

                    if ("BLOCKED".equals(nhi.getStatus())) {
                        log.warn("NHI is BLOCKED: {} (sub={})", nhi.getServiceName(), jwtSubject);
                        blockedSessionIds.add(sessionId);
                        auditService.auditAgentConnectionRejected(
                                sessionId, requestId,
                                authClientId != null ? authClientId : agentName,
                                agentVersion, "initialize", "HTTP",
                                "Non-Human Identity '" + nhi.getServiceName() + "' is BLOCKED by admin.");
                    }
                }
            }

            agentRegistryService.registerSession(
                    agent.getId(), sessionId,
                    authMethod != null ? authMethod : "HTTP",
                    jwtSubject,
                    tokenType, humanUserId, nhiId, clientIp,
                    wsTenantName);

            auditService.registerSessionIdentity(sessionId,
                    new GatewayAuditService.AuditIdentityContext(
                            tokenType,
                            preferredUsername,
                            humanUserId != null ? humanUserId.toString() : null,
                            authMethod != null ? authMethod : "HTTP",
                            jwtSubject,
                            authClientId,
                            allRoles,
                            nhiId != null ? nhiId.toString() : null,
                            clientIp,
                            wsTenantName));

            if (jwtSubject != null) {
                sessionIdentityCache.put(sessionId, jwtSubject);
            }

            List<String> replaced = agentRegistryService.disconnectExistingSessionsForIdentity(
                    agent.getId(), humanUserId, nhiId, jwtSubject, sessionId);
            if (!replaced.isEmpty()) {
                log.info("Replaced {} stale session(s) for identity (human={}, nhi={}) + agent {} on reconnect",
                        replaced.size(), humanUserId, nhiId, resolvedAgentName);
                // The door forgets exactly the sessions this reconnect replaced (the same person's or service's with
                // this agent). Forgetting every session with the agent's name made one person's reconnect end every
                // other person's session with the same agent, and each of their reconnects ended the next one's.
                for (String old : replaced) {
                    if (!old.equals(sessionId)) {
                        forgetSession(old);
                    }
                }
            }

            auditService.auditServerSessionInitialized(
                    sessionId, protocolVersion,
                    agentName + (agentVersion != null ? " v" + agentVersion : ""),
                    capabilities, requestId, resolvedAgentName);

            log.info("HTTP AGENT SESSION REGISTERED");
            log.info("Session:    {}", sessionId);
            log.info("Agent:      {} v{}", agentName, agentVersion);
            log.info("AuthClient: {}", authClientId != null ? authClientId : "(none — mode=none)");
            log.info("TokenType:  {}", tokenType != null ? tokenType : "(none)");
            log.info("Human:      {}", preferredUsername != null ? preferredUsername : "(automated)");
            log.info("Protocol:   {}", protocolVersion);
            if (!replaced.isEmpty()) {
                log.info("Replaced:   {} stale session(s)", replaced.size());
            }

        } catch (AgentBlockedException blocked) {
            blockedSessionIds.add(sessionId);
            sessionAgentNames.remove(sessionId);
            registeredSessions.remove(sessionId);
            auditService.auditAgentConnectionRejected(
                    sessionId,
                    requestId,
                    authClientId != null ? authClientId : agentName,
                    agentVersion,
                    "initialize",
                    "HTTP",
                    blocked.getMessage());
            log.warn("Session {} flagged as blocked after initialize: {}", sessionId, blocked.getMessage());
        } catch (Exception e) {
            log.error("Failed to register HTTP agent session {}: {}", sessionId, e.getMessage(), e);
            registeredSessions.remove(sessionId);
            sessionAgentNames.remove(sessionId);
        }
    }

    private boolean isProbeAgent(String agentName) {
        if (agentName == null)
            return false;
        if (PROBE_NAMES.contains(agentName))
            return true;
        if (agentName.startsWith("local-agent-mode"))
            return true;
        if (agentName.contains("fallback-test"))
            return true;
        return false;
    }

    /**
     * Keep only the entries the agent's profiles allow (none when no agent is tied to the session) and say what the
     * agent was shown. An error reply carries no entries and goes out as it was, so the client can recover. Anything
     * else that can't be checked (no list in the reply, an unreadable or batched reply, a failure while checking) is
     * refused with an error instead of being passed on: an agent is never shown entries the gateway didn't check.
     */
    private ListOutcome filterListResponse(ContentCachingResponseWrapper responseWrapper,
                                           HttpServletResponse originalResponse,
                                           UUID agentId,
                                           String protocolMethod,
                                           String requestIdRaw) {
        byte[] responseBody = responseWrapper.getContentAsByteArray();
        String trimmed = new String(responseBody, StandardCharsets.UTF_8).trim();
        boolean sse = !trimmed.isEmpty() && !trimmed.startsWith("{") && !trimmed.startsWith("[");
        try {
            if (originalResponse.getStatus() == HttpServletResponse.SC_NOT_FOUND) {
                // The gateway's MCP server no longer has the session (it drops one whose event stream it can't write
                // to, such as a connection the client let go quiet). The client opens a new session on a 404.
                return refuseList(originalResponse, sse, requestIdRaw,
                        "The session had already ended (HTTP 404), so the client opens a new one");
            }
            if (responseBody.length == 0) {
                responseWrapper.copyBodyToResponse();
                return ListOutcome.failed("The list request got an empty reply" + httpStatus(originalResponse));
            }

            String capabilityType;
            String resultArrayField;
            switch (protocolMethod) {
                case "tools/list" -> { capabilityType = "TOOL"; resultArrayField = "tools"; }
                case "prompts/list" -> { capabilityType = "PROMPT"; resultArrayField = "prompts"; }
                case "resources/list", "resources/templates/list" -> {
                    capabilityType = "RESOURCE"; resultArrayField = "resources";
                    if ("resources/templates/list".equals(protocolMethod)) {
                        resultArrayField = "resourceTemplates";
                    }
                }
                default -> {
                    return refuseList(originalResponse, sse, requestIdRaw, "Not a list request: " + protocolMethod);
                }
            }

            String jsonPayload;
            String sseIdLine = null;
            if (sse) {
                String dataPayload = null;
                for (String line : trimmed.split("\n")) {
                    String l = line.trim();
                    if (l.startsWith("id:")) {
                        sseIdLine = l;
                    } else if (l.startsWith("data:")) {
                        dataPayload = l.substring(5);
                    }
                }
                if (dataPayload == null) {
                    return refuseList(originalResponse, true, requestIdRaw,
                            "The reply to the list request had no content" + httpStatus(originalResponse));
                }
                jsonPayload = dataPayload;
            } else {
                jsonPayload = trimmed;
            }

            JsonNode responseJson = objectMapper.readTree(jsonPayload);
            if (responseJson == null || !responseJson.isObject()) {
                return refuseList(originalResponse, sse, requestIdRaw,
                        "The reply to the list request wasn't a single answer" + httpStatus(originalResponse));
            }
            JsonNode resultNode = responseJson.path("result");
            JsonNode errorNode = responseJson.get("error");
            if (resultNode.isMissingNode() && errorNode != null) {
                responseWrapper.copyBodyToResponse();
                return ListOutcome.failed("The list request failed: " + describeError(errorNode)
                        + httpStatus(originalResponse));
            }
            if (!(resultNode.get(resultArrayField) instanceof ArrayNode itemsArray)) {
                return refuseList(originalResponse, sse, requestIdRaw,
                        "The reply to the list request had no list" + httpStatus(originalResponse));
            }

            Set<String> allowedNames = agentId != null
                    ? capabilityFilterService.getAllowedCapabilities(agentId, capabilityType)
                    : Set.of();
            ArrayNode filteredArray = objectMapper.createArrayNode();
            for (JsonNode item : itemsArray) {
                String itemName = item.path("name").asText("");
                if (allowedNames.contains(itemName)) {
                    filteredArray.add(item);
                }
            }

            ((ObjectNode) resultNode).set(resultArrayField, filteredArray);

            byte[] filteredBody;
            if (sseIdLine != null) {
                String sseOutput = sseIdLine + "\ndata:" + objectMapper.writeValueAsString(responseJson) + "\n\n";
                filteredBody = sseOutput.getBytes(StandardCharsets.UTF_8);
            } else if (sse) {
                filteredBody = ("data:" + objectMapper.writeValueAsString(responseJson) + "\n\n")
                        .getBytes(StandardCharsets.UTF_8);
            } else {
                filteredBody = objectMapper.writeValueAsBytes(responseJson);
            }
            originalResponse.setContentLength(filteredBody.length);
            originalResponse.getOutputStream().write(filteredBody);
            originalResponse.getOutputStream().flush();

            log.debug("Filtered {}: {} -> {} items for agent {}",
                    protocolMethod, itemsArray.size(), filteredArray.size(), agentId);
            return ListOutcome.shown(filteredArray.size());

        } catch (Exception e) {
            log.error("Error filtering {} response for agent {}: {}",
                    protocolMethod, agentId, e.getMessage(), e);
            if (originalResponse.isCommitted()) {
                // Part of the checked reply is already out: nothing unchecked is added to it.
                return ListOutcome.failed("The list reply couldn't be finished ("
                        + e.getClass().getSimpleName() + ")");
            }
            return refuseList(originalResponse, sse, requestIdRaw,
                    "The gateway couldn't check the list against the agent's profile ("
                            + e.getClass().getSimpleName() + ")");
        }
    }

    /**
     * Answer a list request with an error in place of a reply the gateway couldn't check, so nothing unchecked reaches
     * the agent. The status the tool server set is kept; only the body is replaced.
     */
    private ListOutcome refuseList(HttpServletResponse response, boolean sse, String requestIdRaw, String why) {
        String error = "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32603,\"message\":\"" + LIST_REFUSED_MESSAGE
                + "\"},\"id\":" + (requestIdRaw != null ? requestIdRaw : "null") + "}";
        byte[] body = (sse ? "data:" + error + "\n\n" : error).getBytes(StandardCharsets.UTF_8);
        try {
            response.resetBuffer();
            response.setContentLength(body.length);
            response.getOutputStream().write(body);
            response.getOutputStream().flush();
        } catch (IOException | IllegalStateException e) {
            log.error("Couldn't send the refusal of a list reply: {}", e.getMessage());
        }
        return ListOutcome.failed(why);
    }

    /** A JSON-RPC error as "code n: message" for the record (the message cut to 200 characters). */
    private static String describeError(JsonNode error) {
        String message = error.path("message").asText("");
        if (message.length() > 200) {
            message = message.substring(0, 200) + "...";
        }
        return "code " + error.path("code").asText("?") + (message.isEmpty() ? "" : ": " + message);
    }

    private static String httpStatus(HttpServletResponse response) {
        int status = response.getStatus();
        return status == 200 ? "" : " (HTTP " + status + ")";
    }

    private void handleToolsList(String sessionId, String requestId, long durationMs, ListOutcome outcome) {
        String agentName = resolveAgentName(sessionId);
        if (outcome.failure() != null) {
            auditService.auditServerListFailed(sessionId, "tools/list", durationMs, requestId, agentName,
                    outcome.failure());
            return;
        }
        int toolCount = outcome.shown();
        auditService.auditServerToolsListRequested(sessionId, toolCount, durationMs, requestId, agentName);
        log.debug("Audited HTTP tools/list: session={}, count={}, duration={}ms", sessionId, toolCount, durationMs);
    }

    private void handlePromptsList(String sessionId, String requestId, long durationMs, ListOutcome outcome) {
        String agentName = resolveAgentName(sessionId);
        if (outcome.failure() != null) {
            auditService.auditServerListFailed(sessionId, "prompts/list", durationMs, requestId, agentName,
                    outcome.failure());
            return;
        }
        int promptCount = outcome.shown();
        auditService.auditServerPromptsListRequested(sessionId, promptCount, durationMs, requestId, agentName);
        log.debug("Audited HTTP prompts/list: session={}, count={}, duration={}ms", sessionId, promptCount, durationMs);
    }

    private void handleResourcesList(String sessionId, String requestId, long durationMs, ListOutcome outcome) {
        String agentName = resolveAgentName(sessionId);
        if (outcome.failure() != null) {
            auditService.auditServerListFailed(sessionId, "resources/list", durationMs, requestId, agentName,
                    outcome.failure());
            return;
        }
        int resourceCount = outcome.shown();
        auditService.auditServerResourcesListRequested(sessionId, resourceCount, durationMs, requestId, agentName);
        log.debug("Audited HTTP resources/list: session={}, count={}, duration={}ms", sessionId, resourceCount,
                durationMs);
    }

    private void handleNotification(String sessionId, String method, JsonNode params) {
        String agentName = resolveAgentName(sessionId);
        auditService.auditServerNotificationReceived(sessionId, method, params, agentName);
        log.debug("Audited HTTP notification: session={}, method={}", sessionId, method);
    }

    private void rejectStaleSession(HttpServletRequest request, HttpServletResponse response,
            String existingSessionId, boolean audit) throws IOException {
        String errorMessage = "This session has ended. Please reconnect the AI agent.";
        String requestId = null;
        JsonNode requestJson = null;
        try {
            byte[] body = request.getInputStream().readAllBytes();
            if (body.length > 0) {
                requestJson = objectMapper.readTree(body);
                if (requestJson.has("id")) {
                    requestId = requestJson.get("id").toString();
                }
            }
        } catch (Exception e) {
            log.debug("Could not parse request body for stale session rejection: {}", e.getMessage());
        }

        if (audit) {
            String agentName = agentRegistryService.getAgentNameBySessionId(existingSessionId);
            auditService.auditServerRequestRejected(existingSessionId, agentName, requestJson, errorMessage);
        }

        response.setStatus(HttpServletResponse.SC_OK);
        response.setContentType("application/json");
        response.getWriter().write(
                "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"" + errorMessage + "\"},\"id\":"
                        + (requestId != null ? requestId : "null") + "}");
    }

    /** Refuses a request whose tenant couldn't be decided or doesn't match, with a record of why. */
    private void refuseTenant(HttpServletResponse response, String requestIdRaw, String sessionId, String requestId,
                              String protocolMethod, TenantResolver.Decision decision) throws IOException {
        log.warn("Request rejected — tenant: {} (session={}, method={}, recorded under tenant={})", decision.why(),
                sessionId, protocolMethod, decision.tenant());
        auditService.auditTenantRefused(sessionId, requestId, resolveAgentName(sessionId), protocolMethod, "HTTP",
                decision.code(), decision.why(), decision.tenant());
        rejectBlocked(response, requestIdRaw, decision.code(), decision.message());
    }

    private void rejectBlocked(HttpServletResponse response, String requestIdRaw,
                               GatewayErrorCode errorCode, String message) throws IOException {
        response.setStatus(HttpServletResponse.SC_OK);
        response.setContentType("application/json");
        response.getWriter().write(
                "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":" + errorCode.getCode()
                        + ",\"message\":\"" + escapeJson(message) + "\"},\"id\":"
                        + requestIdRaw + "}");
    }

    private static String escapeJson(String value) {
        if (value == null) return "";
        return value.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
    }

    public void addBlockedSessionId(String sessionId) {
        if (sessionId != null) {
            blockedSessionIds.add(sessionId);
        }
    }

    @org.springframework.context.event.EventListener
    public void onBlockedSessionEvent(BlockedSessionEvent event) {
        addBlockedSessionId(event.sessionId());
        log.info("Session flagged for blocked {} '{}': {}",
                event.identityType(), event.identityName(), event.sessionId());
    }

    private JsonNode parseRequestJson(byte[] body) {
        if (body == null || body.length == 0) {
            return null;
        }
        try {
            return objectMapper.readTree(body);
        } catch (Exception e) {
            log.debug("Could not parse request JSON in HTTP audit filter: {}", e.getMessage());
            return null;
        }
    }

    private String extractRequestIdRaw(JsonNode requestJson) {
        if (requestJson != null && requestJson.has("id")) {
            return requestJson.get("id").toString();
        }
        return "null";
    }

    private String extractRequestId(JsonNode requestJson) {
        if (requestJson != null && requestJson.has("id")) {
            return requestJson.get("id").asText();
        }
        return null;
    }

    private static class CachedBodyHttpServletRequest extends HttpServletRequestWrapper {
        private final byte[] cachedBody;

        CachedBodyHttpServletRequest(HttpServletRequest request) throws IOException {
            super(request);
            this.cachedBody = request.getInputStream().readAllBytes();
        }

        byte[] getCachedBody() {
            return cachedBody;
        }

        @Override
        public ServletInputStream getInputStream() {
            ByteArrayInputStream bais = new ByteArrayInputStream(cachedBody);
            return new ServletInputStream() {
                @Override
                public int read() {
                    return bais.read();
                }

                @Override
                public boolean isFinished() {
                    return bais.available() == 0;
                }

                @Override
                public boolean isReady() {
                    return true;
                }

                @Override
                public void setReadListener(ReadListener readListener) {
                }
            };
        }

        @Override
        public BufferedReader getReader() {
            return new BufferedReader(new InputStreamReader(getInputStream(), StandardCharsets.UTF_8));
        }
    }

    private void handleDelete(HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain) throws IOException, ServletException {
        String sessionId = request.getHeader("Mcp-Session-Id");

        chain.doFilter(request, response);

        if (sessionId != null && registeredSessions.containsKey(sessionId)) {
            try {
                String agentName = resolveAgentName(sessionId);

                auditService.auditServerSessionDisconnectedSync(sessionId, agentName);

                agentRegistryService.disconnectSession(sessionId);

                auditService.evictSessionIdentity(sessionId);

                forgetSession(sessionId);

                log.info("HTTP session disconnected: {} (agent={})", sessionId, agentName);
            } catch (Exception e) {
                log.error("Failed to audit HTTP session disconnect {}: {}", sessionId, e.getMessage());
            }
        }
    }

    /**
     * Forget a session at the door, as on a client's own disconnect: a later request carrying its id is refused as
     * ended (the client then opens a new session) instead of going through with no agent behind it. Used for a
     * client's disconnect and when the gateway ends a session itself (closed after a period of inactivity). The audit
     * identity is left to the caller: the gateway's own close is recorded in the background and still needs the
     * session's person and tenant.
     */
    public void forgetSession(String sessionId) {
        if (sessionId == null) {
            return;
        }
        registeredSessions.remove(sessionId);
        knownSessionIds.remove(sessionId);
        blockedSessionIds.remove(sessionId);
        sessionAgentNames.remove(sessionId);
        sessionIdentityCache.remove(sessionId);
        sessionToTenant.remove(sessionId);
        tokenClassificationService.evictSession(sessionId);
    }

    private String resolveAgentName(String sessionId) {
        if (sessionId == null) return "unknown";
        String name = sessionAgentNames.get(sessionId);
        if (name != null) {
            return name;
        }

        String dbName = agentRegistryService.getAgentNameBySessionId(sessionId);
        if (dbName != null && !"unknown".equals(dbName)) {
            sessionAgentNames.putIfAbsent(sessionId, dbName);
            return dbName;
        }

        return "unresolved";
    }
}
