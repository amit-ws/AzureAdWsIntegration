package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.SignInRecord;
import com.ws.wsAgenticSecurityGateway.security.TokenClassificationService;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.agentRegistry.event.BlockedSessionEvent;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayNhiEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService.AgentBlockedException;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorChecks;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorRefusalSteps;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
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
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;
import java.util.function.Predicate;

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
    private final ClientAddress clientAddress;

    private final ConcurrentHashMap<String, Boolean> registeredSessions = new ConcurrentHashMap<>();

    private final Set<String> knownSessionIds = ConcurrentHashMap.newKeySet();
    /** Stale session IDs already logged+audited once — so a client retrying a dead session doesn't flood. */
    private final Set<String> staleSessionsReported = ConcurrentHashMap.newKeySet();

    private final ConcurrentHashMap<String, String> sessionAgentNames = new ConcurrentHashMap<>();

    /**
     * Sessions the door refuses everything on, with the code each is refused with (Step 51): its agent, person or
     * service identity was blocked, or its agent removed. A session added to {@link #blockedSessionIds} without a code
     * is an agent's blocked session.
     */
    private final ConcurrentHashMap<String, GatewayErrorCode> blockedSessions = new ConcurrentHashMap<>();
    private final Set<String> blockedSessionIds = blockedSessions.keySet(GatewayErrorCode.AGENT_BLOCKED);

    /** Who opened each session (see {@link SessionOwner}); none for a session opened while sign-in was off. */
    private final ConcurrentHashMap<String, SessionOwner> sessionOwners = new ConcurrentHashMap<>();

    /**
     * The sessions the gateway has finished registering: only these may run anything (M1 review). A session whose
     * registration failed, or a test client's, which isn't registered, has no agent, approval or profile behind it.
     */
    private final Set<String> governedSessions = ConcurrentHashMap.newKeySet();

    private final ConcurrentHashMap<String, String> sessionToTenant = new ConcurrentHashMap<>();

    /** When the door last saw a request naming each session it knows (see {@link #forgetIdleUnregistered}). */
    private final ConcurrentHashMap<String, Long> lastSeen = new ConcurrentHashMap<>();
    private volatile LongSupplier clock = System::currentTimeMillis;
    /**
     * Ends the library's copy of a session the door lets go (Step 49, see {@link LibrarySessions}); none until the
     * transport configuration hands it over.
     */
    private volatile Predicate<String> endInLibrary = sessionId -> false;
    /** Files a call refused here for who was asking on the person's request (Step 48); none until it is handed one. */
    private volatile DoorRefusalSteps doorSteps;
    /**
     * Whether the MCP library behind the door still holds a session (Step 50, see {@link LibrarySessions}); until the
     * transport configuration hands it over, every session counts as held.
     */
    private volatile Predicate<String> libraryHolds = sessionId -> true;
    /** Sessions the door knows that the library didn't hold at the last check (see {@link #forgetSessionsTheLibraryDropped}). */
    private final Set<String> missingFromLibrary = ConcurrentHashMap.newKeySet();
    /** The most sessions one sign-in may hold open (Step 50, see {@link #closeOldestBeyondCap}); 0 sets no limit. */
    private volatile int maxSessionsPerSignIn = 0;
    /** Held while a new session's sign-in is counted, so two openings at once never close the same session twice. */
    private final Object signInCount = new Object();
    /** Set once the gateway is shutting down: the library lets every session go then, and none of them was dropped. */
    private volatile boolean stopping;

    private static final Set<String> PROBE_NAMES = Set.of("mcp-remote-fallback-test");

    private static final Set<String> LIST_METHODS = ListReplies.METHODS;

    private static final Set<String> EXECUTION_METHODS = Set.of(
            "tools/call", "prompts/get", "resources/read", "resources/templates/read");

    /** What a list reply on a session showed the agent (set before the list is recorded). */
    static final String ATTR_LIST_OUTCOME = HttpMcpAuditFilter.class.getName() + ".listOutcome";

    /** The JSON-RPC error a list reply is replaced with when the gateway can't check it against the agent's profile. */
    static final String LIST_REFUSED_MESSAGE = ListReplies.REFUSED_MESSAGE;

    /** Filters every list reply on a session (shared with the stateless door, M1). */
    private final ListReplies listReplies;

    /** Reads each request as the MCP library behind the door reads it (M1; see {@link McpRequestReading}). */
    private final ObjectMapper libraryMapper;

    /** The answer to a request the library behind either door can't read as one message (M1). */
    static final String UNREADABLE = "This request couldn't be read as one JSON-RPC message.";

    /** The answer to anything sent on a session by a sign-in other than the one that opened it. */
    static final String OTHER_SIGN_IN = "This session was opened under a different sign-in. Reconnect to start a new "
            + "session.";

    /** The answer to a session's ended or unknown id. */
    static final String SESSION_ENDED = PlainLibraryErrors.SESSION_ENDED;

    /** -32001: the code the door has always answered a session's own refusals with (ended, another sign-in). */
    private static final GatewayErrorCode SESSION_REFUSAL = GatewayErrorCode.REQUEST_TIMEOUT;

    /** The answer to a request that runs something on a session the gateway hasn't registered. */
    static final String NOT_REGISTERED = "This session isn't registered with the gateway, so it can't run anything. "
            + "Reconnect to start a new session.";

    /** The answer to an initialize whose session the gateway couldn't register (Step 50). */
    static final String NOT_OPENED = "The gateway couldn't open this session. Try again in a moment; if this keeps "
            + "happening, ask your gateway administrator.";

    /** The answer to an initialize whose sign-in doesn't say who it is. */
    static final String NAMELESS_SIGN_IN = "This sign-in doesn't say who it is, so the gateway can't open a session "
            + "for it. Sign in again; if this keeps happening, ask your gateway administrator to check the sign-in "
            + "settings.";

    /**
     * Who opened a session (M1): the sign-in's issuer, its subject, and the client it was issued to (its authorized
     * party, client id, or only audience). A person's sign-in at their console and each agent's delegated token for them
     * share the subject but not the client, so an agent acting for the same person doesn't own a session the console or
     * another agent opened (M1 review: only the subject was compared, so it did, and its requests ran as that
     * session's agent).
     */
    record SessionOwner(String issuer, String subject, String clientId) {

        static SessionOwner of(HttpServletRequest request) {
            return new SessionOwner(text(request, GatewayOAuth2Filter.ATTR_ISSUER),
                    text(request, GatewayOAuth2Filter.ATTR_SUBJECT), text(request, GatewayOAuth2Filter.ATTR_CLIENT_ID));
        }

        private static String text(HttpServletRequest request, String attribute) {
            return request.getAttribute(attribute) instanceof String value ? value : null;
        }
    }

    public HttpMcpAuditFilter(AgentRegistryService agentRegistryService,
            AgentCapabilityFilterService capabilityFilterService,
            GatewayAuditService auditService,
            ObjectMapper objectMapper,
            TokenClassificationService tokenClassificationService,
            StsRevocationService revocationService,
            TenantResolver tenantResolver,
            AgentAssertionVerifier assertionVerifier,
            ClientAddress clientAddress) {
        this.agentRegistryService = agentRegistryService;
        this.capabilityFilterService = capabilityFilterService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.tokenClassificationService = tokenClassificationService;
        this.revocationService = revocationService;
        this.tenantResolver = tenantResolver;
        this.assertionVerifier = assertionVerifier;
        this.clientAddress = clientAddress;
        this.listReplies = new ListReplies(objectMapper, capabilityFilterService, ListReplies.SESSION_HAD_ENDED);
        this.libraryMapper = McpRequestReading.libraryMapper(objectMapper);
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

        String existingSessionId = httpRequest.getHeader("Mcp-Session-Id");
        // The request's sign-in record (Step 51): written here for anything but an opening, whose record waits for the
        // session the gateway opens. Whatever is left is written as the sign-in filter lets the request go.
        SignInRecord signIn = SignInRecord.on(httpRequest);

        if ("DELETE".equalsIgnoreCase(httpMethod)) {
            if (signIn != null) {
                signIn.finish();
            }
            if (existingSessionId != null && knownSessionIds.contains(existingSessionId)
                    && refusedOnSession(httpRequest, httpResponse, existingSessionId, "DELETE")) {
                return;
            }
            handleDelete(httpRequest, httpResponse, chain);
            return;
        }

        if (existingSessionId != null && !knownSessionIds.contains(existingSessionId)) {
            // An ended session (a pre-restart id, one the gateway closed after a period of inactivity, or one its owner
            // ended) is expected and is often retried ~1/sec. Log + audit it once for each sign-in that sends on it,
            // then silently reject that sign-in's retries so the terminal and audit trail don't flood (M1: only the
            // first sign-in's was recorded, so another sign-in trying the session afterwards left no trace). The
            // client opens a new session on the refusal.
            boolean firstReport = firstReportFor(existingSessionId, httpRequest);
            if (firstReport) {
                log.warn("Rejecting request(s) on an ended session: {} (gateway restart, closed after inactivity or"
                        + " ended by its client); the agent must reconnect (this sign-in's retries on it are"
                        + " suppressed)", existingSessionId);
            }
            // Read as the library would read it, so the record has the request's method and the answer its id (M1
            // re-review: a list split over lines or with a very long name was recorded as no method at all).
            McpRequestReading staleReading = "POST".equalsIgnoreCase(httpMethod)
                    ? McpRequestReading.of(libraryMapper, new CachedBodyHttpServletRequest(httpRequest).getText())
                    : null;
            if (signIn != null) {
                if (staleReading != null && staleReading.isRequestFor("initialize")) {
                    signIn.opening(); // it opens nothing: its record names no session, never the one its header named
                }
                signIn.finish();
            }
            rejectStaleSession(httpRequest, httpResponse, existingSessionId, firstReport, staleReading);
            return;
        }

        if (!"POST".equalsIgnoreCase(httpMethod)) {
            if (signIn != null) {
                signIn.finish(); // before a session's event stream, which stays open
            }
            // A session's event stream (GET) belongs to the sign-in that opened the session, as its requests do.
            if (existingSessionId != null
                    && refusedOnSession(httpRequest, httpResponse, existingSessionId, httpMethod)) {
                return;
            }
            if (existingSessionId != null) {
                // Opening the session's event stream is use of it, once the door let it through: a refused request
                // isn't, so a session only refused requests name is still let go when idle (Step 50). Only a session
                // the door already knows counts: an id it doesn't know adds nothing.
                lastSeen.computeIfPresent(existingSessionId, (id, at) -> clock.getAsLong());
            }
            PlainLibraryErrors plain = new PlainLibraryErrors(httpResponse);
            chain.doFilter(request, plain);
            plain.finish("Session", null);
            return;
        }

        CachedBodyHttpServletRequest wrappedRequest = new CachedBodyHttpServletRequest(httpRequest);

        // The door decides on the request as the library will read it, and refuses here one the library couldn't
        // read either, so nothing the door hasn't checked reaches the library (M1).
        McpRequestReading reading = McpRequestReading.of(libraryMapper, wrappedRequest.getText());
        if (signIn != null) {
            if (reading != null && reading.isRequestFor("initialize")) {
                signIn.opening();
            } else {
                signIn.finish();
            }
        }
        if (reading == null) {
            refuseUnreadable(httpResponse, "Session", wrappedRequest.getHeader("Mcp-Session-Id"));
            return;
        }
        JsonNode requestJson = reading.json();
        String requestIdRaw = reading.requestIdRaw();
        String requestId = reading.requestId();
        String protocolMethod = reading.method();

        String sessionId = wrappedRequest.getHeader("Mcp-Session-Id");
        boolean opening = reading.isRequestFor("initialize");
        // A request that runs something waits for an administrator's approval; a notification of the same name runs
        // nothing (M1: it was refused and recorded as a refused call).
        boolean runsSomething = reading.isRequest() && EXECUTION_METHODS.contains(protocolMethod);
        // Only an initialize request opens a session: a new one, whatever session its header names (the library never
        // reads that header for it). So nothing about the named session is checked, told or recorded for it (M1 review:
        // the named session's checks ran, the answer told its state, and the refusal was recorded as its owner's).
        if (refused(wrappedRequest, opening ? null : sessionId, requestId, protocolMethod, runsSomething, false,
                (code, message) -> {
                    // A refused opening is a step: this check refuses one only for the pass, the person or the service
                    // identity (the agent's own checks need its session), the opening refusals that are a step
                    // (DoorRefusalSteps.OPENING_REFUSALS).
                    if (runsSomething || opening) {
                        fileRefusedStep(wrappedRequest, protocolMethod, requestJson, code);
                    }
                    refuseMessage(httpResponse, reading, code, message);
                })) {
            return;
        }
        if (sessionId != null && !opening && reading.kind() != McpRequestReading.Kind.ANSWER) {
            // The client's own requests and notifications are use of the session, once the door let them through: a
            // refused one isn't (Step 50). Its reply to the gateway's own request (the keep-alive ping, Step 49) isn't
            // either, so a session nobody uses is still forgotten when idle.
            lastSeen.computeIfPresent(sessionId, (id, at) -> clock.getAsLong());
        }

        if (opening) {
            JsonNode clientInfoNode = requestJson.path("params").path("clientInfo");
            String agentName = clientInfoNode.path("name").asText("unknown");
            String agentVersion = clientInfoNode.path("version").asText(null);
            String preAuthClientId = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);

            String jwtSubject = (String) wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_SUBJECT);
            if (jwtSubject == null && tenantResolver.decide(wrappedRequest).fromSignIn()) {
                // With sign-in on, a session belongs to the sign-in that opened it, so a sign-in that doesn't say who
                // it is can't open one (M1 review: the session opened, then nothing sent on it could be used or ended).
                if (firstNamelessReport(wrappedRequest)) {
                    log.warn("Refused to open a session: the sign-in names no subject (client={}, issuer={}); this"
                                    + " client's retries are refused without a record",
                            preAuthClientId, wrappedRequest.getAttribute(GatewayOAuth2Filter.ATTR_ISSUER));
                    auditService.auditSignInRefused(null, requestId, null, "initialize", "HTTP",
                            GatewayErrorCode.SIGN_IN_NAMES_NO_ONE,
                            "The sign-in names no subject, so no session was opened", senderOf(wrappedRequest));
                }
                refuseNameless(httpResponse, requestIdRaw);
                return;
            }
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
                        "Human user '" + displayUsername + "' is BLOCKED: " + blockReason,
                        GatewayErrorCode.HUMAN_BLOCKED, senderOf(wrappedRequest));
                // The same words as every door's (Step 48): never the account's identifier or the administrator's note,
                // which stay in the record. An opening inside the person's request shows there as not run.
                fileRefusedStep(wrappedRequest, protocolMethod, requestJson, GatewayErrorCode.HUMAN_BLOCKED);
                rejectBlocked(httpResponse, requestIdRaw, GatewayErrorCode.HUMAN_BLOCKED, DoorChecks.PERSON_BLOCKED);
                return;
            }

            if (jwtSubject != null && agentRegistryService.isNhiBlockedBySubject(jwtSubject)) {
                String nhiClientId = preAuthClientId;
                String blockReason = agentRegistryService.getNhiBlockReasonBySubject(jwtSubject);
                log.warn("Pre-initialize rejection — NHI BLOCKED: sub={}, reason={}", jwtSubject, blockReason);
                auditService.auditNhiConnectionRejected(null, requestId,
                        nhiClientId, nhiClientId, jwtSubject,
                        agentName, "initialize",
                        "Service identity (sub=" + jwtSubject + ") is BLOCKED: " + blockReason,
                        GatewayErrorCode.NHI_BLOCKED, senderOf(wrappedRequest));
                fileRefusedStep(wrappedRequest, protocolMethod, requestJson, GatewayErrorCode.NHI_BLOCKED);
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
        boolean shouldFilterResponse = reading.isRequest() && LIST_METHODS.contains(protocolMethod)
                && sessionId != null;

        if (shouldFilterResponse) {
            UUID filterAgentId = capabilityFilterService.resolveAgentId(sessionId);
            if (filterAgentId == null) {
                log.warn("{} on session {} that no agent is tied to: answering with an empty list",
                        protocolMethod, sessionId);
            }
            ContentCachingResponseWrapper responseWrapper = new ContentCachingResponseWrapper(httpResponse);

            chain.doFilter(wrappedRequest, responseWrapper);

            long durationMs = System.currentTimeMillis() - startTime;

            ListOutcome outcome = listReplies.filter(responseWrapper, httpResponse, filterAgentId, protocolMethod,
                    requestIdRaw);
            wrappedRequest.setAttribute(ATTR_LIST_OUTCOME, outcome);
            if (outcome.failure() != null) {
                log.warn("{} on session {} showed the agent nothing: {}", protocolMethod, sessionId,
                        outcome.failure());
            }

            afterSdkProcessing(wrappedRequest, httpResponse, durationMs, reading);
        } else if (opening) {
            // The library sends its answer to an initialize the moment it has written it, before it returns here. That
            // answer is held until the door has registered the session it names, so nothing can be sent on a session
            // the gateway is still registering (M1 review: a request sent at once could run before the agent's
            // approval and profile applied to it).
            ContentCachingResponseWrapper held = new ContentCachingResponseWrapper(httpResponse);
            try {
                PlainLibraryErrors plain = new PlainLibraryErrors(held);
                chain.doFilter(wrappedRequest, plain);
                plain.finish("Session", requestIdRaw);
                afterSdkProcessing(wrappedRequest, held, System.currentTimeMillis() - startTime, reading);
            } finally {
                held.copyBodyToResponse();
            }
        } else {
            PlainLibraryErrors plain = new PlainLibraryErrors(httpResponse);
            chain.doFilter(wrappedRequest, plain);
            plain.finish("Session", requestIdRaw);

            long durationMs = System.currentTimeMillis() - startTime;

            afterSdkProcessing(wrappedRequest, httpResponse, durationMs, reading);
        }
    }

    private void afterSdkProcessing(CachedBodyHttpServletRequest wrappedRequest,
            HttpServletResponse httpResponse,
            long durationMs,
            McpRequestReading reading) {
        try {
            // Recorded as the door read it before the library answered: the one reading of the request (M1).
            JsonNode json = reading.json();
            String protocolMethod = reading.method();
            String requestId = reading.requestId();

            if (reading.isRequestFor("initialize")) {
                // The library names the session it opened in its answer. An initialize it turned down opened none,
                // so nothing changes at the door: never the session the request's header names (M1 re-review).
                String opened = httpResponse.getHeader("Mcp-Session-Id");
                if (opened != null && !handleInitialize(json, opened, requestId, wrappedRequest)) {
                    notOpened(httpResponse, reading, opened, resolveVerifiedAgentName(wrappedRequest,
                            json.path("params").path("clientInfo").path("name").asText("unknown")));
                } else if (opened != null && SignInRecord.on(wrappedRequest) != null) {
                    // An opened session the gateway didn't register a person for (a test client's, or one already
                    // registered): its sign-in record still names the session the gateway opened (Step 51).
                    SignInRecord.on(wrappedRequest).writeOpened(opened, null, null, null);
                }
                return;
            }
            String sessionId = wrappedRequest.getHeader("Mcp-Session-Id");
            if (sessionId == null)
                return;

            if (reading.kind() == McpRequestReading.Kind.NOTIFICATION) {
                if (!"notifications/initialized".equals(protocolMethod) && !protocolMethod.isEmpty()) {
                    handleNotification(sessionId, protocolMethod, json.path("params"));
                }
                return;
            }
            if (!reading.isRequest())
                return;
            switch (protocolMethod) {
                case "tools/list" -> handleToolsList(sessionId, requestId, durationMs, outcome(wrappedRequest));
                case "prompts/list" -> handlePromptsList(sessionId, requestId, durationMs, outcome(wrappedRequest));
                case "resources/list" -> handleResourcesList(sessionId, requestId, durationMs,
                        outcome(wrappedRequest));
                default -> {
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
    /**
     * Registers a session the library just opened. Returns whether it stays open: false when it couldn't be registered,
     * and then the caller closes it at once (Step 50). A blocked session or a test client's stays open, as before: it
     * can't run anything, and its requests are told why.
     */
    private boolean handleInitialize(JsonNode json, String sessionId, String requestId,
                                  HttpServletRequest httpRequest) {
        // The tenant the door decided for this request before it went through (M0b, step 4): the sign-in's own
        // tenant, or with sign-in off the header, else "default". A refused request never gets here.
        String wsTenantName = tenantResolver.resolve(httpRequest);
        if (wsTenantName == null) {
            log.error("Session {} was opened without a decided tenant, so it isn't registered", sessionId);
            return false;
        }
        if (registeredSessions.containsKey(sessionId)) {
            return true; // already registered: its tenant, agent and owner stay as they were
        }
        knownSessionIds.add(sessionId);
        lastSeen.put(sessionId, clock.getAsLong());
        sessionToTenant.put(sessionId, wsTenantName);
        // The session belongs to the sign-in that opened it from the moment the door knows it, before anything that
        // can fail (M1: a session whose registration failed, or a test client's, had no owner, so any sign-in could
        // use it).
        String jwtSubject = (String) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_SUBJECT);
        SessionOwner owner = SessionOwner.of(httpRequest);
        if (owner.subject() != null) {
            sessionOwners.put(sessionId, owner);
            closeOldestBeyondCap(owner, sessionId);
        }

        String authClientId = (String) httpRequest.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);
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

        // An address the gateway can vouch for, never one the client wrote (M1 review: the first forwarded address was
        // taken as written, and a long one made registration fail and left the session ungoverned).
        String clientIp = clientAddress.of(httpRequest);
        // The session's records are filed under its tenant and opener from the start, even when registering it fails
        // or it's a test client's, which isn't registered (M1 review: records on such a session were filed under no
        // tenant). Registration fills in the person or service identity below.
        auditService.registerSessionIdentity(sessionId, new GatewayAuditService.AuditIdentityContext(tokenType,
                preferredUsername, null, authMethod != null ? authMethod : "HTTP", jwtSubject, authClientId, allRoles,
                null, clientIp, wsTenantName));

        String earlyAgentName = "unknown";
        try {
            String asserted = json.path("params").path("clientInfo").path("name").asText("unknown");
            earlyAgentName = resolveVerifiedAgentName(httpRequest, asserted);
        } catch (Exception ignored) {
        }
        String resolvedAgentName = earlyAgentName;
        if (registeredSessions.putIfAbsent(sessionId, Boolean.TRUE) != null)
            return true;
        sessionAgentNames.put(sessionId, resolvedAgentName);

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
                return true;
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
                        blockedSessions.put(sessionId, GatewayErrorCode.NHI_BLOCKED);
                        auditService.auditAgentConnectionRejected(
                                sessionId, requestId,
                                authClientId != null ? authClientId : agentName,
                                agentVersion, "initialize", "HTTP",
                                "Non-Human Identity '" + nhi.getServiceName() + "' is BLOCKED by admin.",
                                GatewayErrorCode.NHI_BLOCKED, senderOf(httpRequest));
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
            // The opening's sign-in record names the session the gateway opened and the person or service identity it
            // just registered (Step 51: a person's very first sign-in named no one).
            SignInRecord signIn = SignInRecord.on(httpRequest);
            if (signIn != null) {
                signIn.writeOpened(sessionId, tokenType, humanUserId != null ? humanUserId.toString() : null,
                        nhiId != null ? nhiId.toString() : null);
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
            governedSessions.add(sessionId);
            // Another reconnect by the same person or service with this agent may have replaced this session while it
            // was being registered, and the door then forgot it: it isn't left governed (M1 final review: its entry
            // stayed for good). forgetSession drops the session from the known set before the governed one, so
            // checking after the add is enough.
            if (!knownSessionIds.contains(sessionId)) {
                governedSessions.remove(sessionId);
                log.info("Session {} was replaced while it was being registered, so it has ended", sessionId);
            }

        } catch (AgentBlockedException blocked) {
            SignInRecord signIn = SignInRecord.on(httpRequest);
            if (signIn != null) {
                signIn.writeOpened(sessionId, tokenType, null, null);
            }
            blockedSessions.put(sessionId, blocked.code());
            sessionAgentNames.remove(sessionId);
            registeredSessions.remove(sessionId);
            auditService.auditAgentConnectionRejected(
                    sessionId,
                    requestId,
                    authClientId != null ? authClientId : agentName,
                    agentVersion,
                    "initialize",
                    "HTTP",
                    blocked.getMessage(),
                    blocked.code(),
                    // The session wasn't registered, so the record names its sender from the opening's sign-in, under
                    // the sign-in's own tenant (Step 51: it named no one and was filed under no tenant).
                    senderOf(httpRequest));
            log.warn("Session {} flagged as blocked after initialize: {}", sessionId, blocked.getMessage());
        } catch (Exception e) {
            log.error("Failed to register HTTP agent session {}: {}", sessionId, e.getMessage(), e);
            registeredSessions.remove(sessionId);
            sessionAgentNames.remove(sessionId);
            return false;
        }
        return true;
    }

    /**
     * The answer to an initialize whose session the gateway couldn't register (engine plan section 19, Step 50). The
     * session is closed at once: it had stayed open with nothing able to run on it until it went idle, its event stream
     * and memory held all that time. The library's answer, held until now, is replaced with an error, so the client
     * isn't handed a session that is already closed and can try again.
     */
    private void notOpened(HttpServletResponse held, McpRequestReading reading, String sessionId, String agentName) {
        closeByGateway(sessionId, agentName, "The gateway couldn't register the session as it opened, so it closed it");
        if (held.isCommitted()) {
            return; // the answer has already left: the client's next request on the session is told it has ended
        }
        try {
            held.reset();
            held.setStatus(HttpServletResponse.SC_OK);
            held.setContentType("application/json");
            held.setCharacterEncoding(StandardCharsets.UTF_8.name());
            held.getWriter().write("{\"jsonrpc\":\"2.0\",\"error\":{\"code\":"
                    + GatewayErrorCode.SESSION_NOT_OPENED.getCode() + ",\"message\":\"" + escapeJson(NOT_OPENED)
                    + "\"},\"id\":" + reading.requestIdRaw() + "}");
        } catch (IOException | IllegalStateException e) {
            log.warn("Couldn't replace the answer to the opening of session {}: {}", sessionId, e.getMessage());
        }
    }

    /**
     * Closes the least recently used sessions of a sign-in that now holds more sessions than allowed (engine plan
     * section 19, Step 50), so a client that opens sessions in a loop can't pile them up: each one held its event stream
     * and its place in the gateway's memory until it went idle. A sign-in is the person's or service's identity with the
     * client it signed in through (see {@link SessionOwner}). The new session is never the one closed. A session is
     * claimed for closing by dropping its owner while the count is held, so two openings at once never close the same
     * session twice or more sessions than needed. With sign-in off no session has an owner, so nothing is counted.
     */
    private void closeOldestBeyondCap(SessionOwner owner, String opening) {
        int max = maxSessionsPerSignIn;
        if (max <= 0) {
            return;
        }
        List<String> beyond;
        synchronized (signInCount) {
            List<String> held = new ArrayList<>();
            sessionOwners.forEach((id, o) -> {
                if (o.equals(owner) && !id.equals(opening)) {
                    held.add(id);
                }
            });
            int over = held.size() + 1 - max;
            if (over <= 0) {
                return;
            }
            held.sort(Comparator.comparingLong((String id) -> lastSeen.getOrDefault(id, 0L))
                    .thenComparing(Comparator.naturalOrder()));
            beyond = new ArrayList<>(held.subList(0, over));
            beyond.forEach(sessionOwners::remove);
        }
        for (String id : beyond) {
            closeByGateway(id, resolveAgentName(id), "Its sign-in opened more than " + max
                    + " sessions, so the gateway closed the one it had used least recently");
        }
    }

    /**
     * Ends a session the gateway closes by itself (Step 50), as when it closes one after a period of inactivity: its
     * session record is marked disconnected, the close is recorded with its reason in plain words, and the door and the
     * library behind it let it go, so anything sent on it is told it has ended and the client opens a new session.
     */
    private void closeByGateway(String sessionId, String agentName, String reason) {
        try {
            agentRegistryService.disconnectSession(sessionId);
        } catch (RuntimeException e) {
            log.warn("Couldn't mark session {} disconnected: {}", sessionId, e.getMessage());
        }
        auditService.auditServerSessionClosedByGateway(sessionId, agentName, reason);
        log.info("Closed session {} (agent={}): {}", sessionId, agentName, reason);
        forgetSession(sessionId);
    }

    /**
     * Whether the client is a known test client (mcp-remote's connection test), whose session isn't registered and so
     * can't run anything. Only its exact name counts: a real client whose name merely starts like a test client's, or
     * contains part of one, is registered and governed like any other (M1 final review: since an unregistered session
     * can't run anything, such clients were refused every call).
     */
    private boolean isProbeAgent(String agentName) {
        return agentName != null && PROBE_NAMES.contains(agentName);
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

    /**
     * Refuses a request on an ended session, recording it when {@code audit} (a sign-in's first on it) as its
     * sender's. {@code reading} is the request as the library would read it, {@code null} for one with no body or one
     * the library couldn't read. The status is 404, the protocol's answer for every message on a session that has
     * ended, so the client opens a new one (Step 49: it was 200, and a client re-opening the session's event stream
     * read the answer as a stream that had ended at once and opened it again, about once a second, for good).
     */
    private void rejectStaleSession(HttpServletRequest request, HttpServletResponse response,
                                    String existingSessionId, boolean audit, McpRequestReading reading)
            throws IOException {
        if (audit) {
            GatewayAuditService.AuditIdentityContext sender = senderOf(request);
            auditService.auditServerRequestRejected(existingSessionId, agentOfEndedSession(existingSessionId, sender),
                    reading != null ? reading.json() : null, SESSION_ENDED, sender);
        }

        response.setStatus(HttpServletResponse.SC_NOT_FOUND);
        response.setContentType("application/json");
        response.getWriter().write(
                "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"" + SESSION_ENDED + "\"},\"id\":"
                        + (reading != null && reading.isRequest() ? reading.requestIdRaw() : "null") + "}");
    }

    /**
     * Whether a session's event stream (GET), its ending (DELETE) or another HTTP method on it is refused: they meet
     * the checks the session's messages meet ({@link #refused}), refused with HTTP 403 and the record a message gets
     * (M1: anyone signed in who knew a session's id could end it or open its event stream, and then a revoked or
     * stolen token, or a blocked identity, still could). Ending it meets only the checks on who sent it and on their
     * token: ending a session uses nothing. With sign-in off, no sign-in binds a session, as before.
     */
    private boolean refusedOnSession(HttpServletRequest request, HttpServletResponse response, String sessionId,
                                     String verb) throws IOException {
        return refused(request, sessionId, null, verb, false, "DELETE".equalsIgnoreCase(verb),
                (code, message) -> refuseOnSession(response, code.getCode(), message));
    }

    /** How a door answers a refusal: with the code and the words, in the form its message needs. */
    @FunctionalInterface
    private interface Refusal {
        void send(GatewayErrorCode code, String message) throws IOException;
    }

    /**
     * The checks everything sent to this door meets before the library sees it, whatever its HTTP method, in three
     * steps. First, who is asking: the tenant rule, and on a session, that the sign-in that opened it sent this. A
     * request from another tenant's sign-in or another sign-in is refused as that before anything about the session
     * is checked or told, and recorded as that request (M1: the session's own refusals came first, so such a request
     * learnt the session's state, and was recorded as its owner's own refusal). Then the request's own token: one an
     * administrator revoked, or one bound to an agent sent without that agent's own credential. Last, whether the
     * session may still be used: one an administrator blocked or revoked, a blocked person or service identity, a
     * blocked or removed agent, and, for a request that runs something, one waiting for an administrator's approval.
     * Ending a session uses nothing, so it skips the last step: its owner can always end a session they may no longer
     * use, and the door then forgets it (M1: such a session couldn't be ended and stayed until a restart). Each
     * refusal is recorded and answered through {@code refusal}.
     *
     * @param method        the request's JSON-RPC method; for a session's event stream or ending, the HTTP method
     * @param sessionId     the session the request is sent on; {@code null} for none, and for an initialize request,
     *                      which opens a new session whatever its header says
     * @param runsSomething whether the message runs something (a call, a prompt, a read): only then does a wait for
     *                      an administrator's approval stop it
     * @param endsSession   whether it ends the session (DELETE)
     * @return whether the message was refused
     */
    private boolean refused(HttpServletRequest request, String sessionId, String requestId, String method,
                            boolean runsSomething, boolean endsSession, Refusal refusal)
            throws IOException {
        // 1. Who is asking. One tenant rule (M0b, step 4): a signed-in request's tenant comes from its verified
        // sign-in, and a tenant header may only agree with it. A session opened under one tenant can't be used with
        // another tenant's sign-in. With sign-in off, the header (else "default") decides, as before.
        TenantResolver.Decision own = tenantResolver.decide(request);
        String sessionTenant = sessionId != null ? sessionToTenant.get(sessionId) : null;
        TenantResolver.Decision tenantDecision = TenantResolver.onSession(own, sessionTenant);
        if (tenantDecision.refused()) {
            refuseTenant(request, sessionId, sessionTenant, requestId, method, own, tenantDecision, refusal);
            return true;
        }
        // With sign-in on, a session belongs to the sign-in that opened it. A notification named "initialize" is
        // checked like any other message (M1 re-review: it skipped this check and relabelled the session in the
        // records with the sender's agent).
        if (sessionId != null && own.fromSignIn()) {
            SessionOwner owner = sessionOwners.get(sessionId);
            if (owner == null) {
                // No sign-in owns it: the door forgot it after its first look at this request (its owner ended it, it
                // was closed after a period of inactivity, or replaced), or it was opened while sign-in was off. It has
                // ended for this sign-in, which opens a new session under its sign-in (M1 review: its owner's own
                // request was refused and recorded as another sign-in's). Ending it goes ahead.
                if (!endsSession) {
                    endedForThisSignIn(request, sessionId, requestId, method);
                    refusal.send(SESSION_REFUSAL, SESSION_ENDED);
                    return true;
                }
            } else if (!owner.equals(SessionOwner.of(request))) {
                recordOwnerMismatch(request, sessionId, owner, requestId);
                refusal.send(SESSION_REFUSAL, OTHER_SIGN_IN);
                return true;
            }
        }

        // 2. The request's own token. Honor-time revocation: the jti check bites on a later hop in a multi-hop / A2A
        // flow, when a previously-minted token is presented back.
        String inboundJti = (String) request.getAttribute(GatewayOAuth2Filter.ATTR_JTI);
        if (revocationService.isRevoked(inboundJti)) {
            log.warn("Request rejected — revoked token (session={}, method={})", sessionId, method);
            auditService.auditAgentConnectionRejected(sessionId, requestId, agentNameFor(request, sessionId),
                    null, method, "HTTP", "An administrator revoked this token", GatewayErrorCode.TOKEN_REVOKED,
                    whoSent(request, sessionId));
            refusal.send(GatewayErrorCode.TOKEN_REVOKED, DoorChecks.PASS_REVOKED);
            return true;
        }

        // Sender-constraint honor gate (#41): a gateway-minted OBO that carries a `cnf` is bound to ONE agent
        // identity — the recipient it was minted for. The presenter must prove that same identity with its own
        // X-Agent-Assertion, or the token is refused. A stolen/leaked bearer OBO is therefore useless without
        // the matching credential. Fail-SAFE: an OBO with no cnf (human root / legacy) is unaffected.
        // Verify the agent's OWN credential (X-Agent-Assertion) once — it drives BOTH the sender-constraint
        // (#41) and, since a delegated OBO carries no roles/groups, the agent's own roles/groups for RBAC (#5).
        AgentAssertionVerifier.VerifiedAgent presenter = assertionVerifier.verify(request);
        String presenterId = presenter != null ? presenter.workloadId() : null;
        String boundWorkloadId = oboCnfWorkloadId(request);
        if (boundWorkloadId != null && !boundWorkloadId.equals(presenterId)) {
            log.warn("Request rejected — sender-constraint: OBO bound to '{}' but presenter proved '{}' (session={}, method={})",
                    boundWorkloadId, presenterId, sessionId, method);
            auditService.auditAgentConnectionRejected(sessionId, requestId, agentNameFor(request, sessionId),
                    null, method, "HTTP",
                    "Sender-constraint violation: token bound to '" + boundWorkloadId
                            + "', presenter proved '" + (presenterId != null ? presenterId : "none") + "'",
                    GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION, whoSent(request, sessionId));
            refusal.send(GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION,
                    "This delegation token is bound to agent '" + boundWorkloadId
                            + "'. It must be presented with that agent's own credential (X-Agent-Assertion).");
            return true;
        }
        if (presenter != null) {
            // The delegated OBO carries no roles/groups; the agent's OWN verified assertion supplies them so
            // role/group policies evaluate the CALLING agent. (No assertion → the inbound token's own roles
            // stand — e.g. a human root on the first hop.)
            request.setAttribute(GatewayOAuth2Filter.ATTR_ALL_ROLES, presenter.roles());
            request.setAttribute(GatewayOAuth2Filter.ATTR_REALM_ROLES, presenter.roles());
            request.setAttribute(GatewayOAuth2Filter.ATTR_GROUPS, presenter.groups());
        }

        // 3. Whether the session may still be used. Ending it uses nothing.
        if (endsSession) {
            return false;
        }
        // A session the door forgot while this request was being checked (its owner ended it, it was closed after a
        // period of inactivity, or a reconnect replaced it) has ended: the request is told so, as any request on an
        // ended session is, not refused as one the gateway never registered (M1 final review).
        if (sessionId != null && !knownSessionIds.contains(sessionId)) {
            endedForThisSignIn(request, sessionId, requestId, method);
            refusal.send(SESSION_REFUSAL, SESSION_ENDED);
            return true;
        }
        GatewayErrorCode blockedWhy = sessionId != null ? blockedSessions.get(sessionId) : null;
        if (blockedWhy != null) {
            String blockedAgentName = resolveAgentName(sessionId);
            auditService.auditAgentConnectionRejected(
                    sessionId,
                    requestId,
                    blockedAgentName,
                    null,
                    method,
                    "HTTP",
                    "Blocked session attempted request (" + blockedWhy.getLabel().toLowerCase(Locale.ROOT) + ")",
                    blockedWhy,
                    whoSent(request, sessionId));
            refusal.send(blockedWhy, blockedSessionAnswer(blockedWhy, blockedAgentName));
            return true;
        }
        if (sessionId != null && revocationService.isSessionRevoked(sessionId)) {
            log.warn("Request rejected — revoked session (session={}, method={})", sessionId, method);
            auditService.auditAgentConnectionRejected(sessionId, requestId, resolveAgentName(sessionId),
                    null, method, "HTTP", "An administrator revoked this session", GatewayErrorCode.TOKEN_REVOKED,
                    whoSent(request, sessionId));
            refusal.send(GatewayErrorCode.TOKEN_REVOKED, DoorChecks.PASS_REVOKED);
            return true;
        }
        // A session the gateway hasn't registered (its registration failed, or it's a test client's) has no agent,
        // approval or profile behind it, so it can't run anything; it can still be listed (it's shown nothing), pinged
        // and ended (M1 review: such a session ran tools with no approval or profile applied).
        if (runsSomething && sessionId != null && !governedSessions.contains(sessionId)) {
            if (!knownSessionIds.contains(sessionId)) {
                // Forgotten since it was checked above: a session leaves the known set before the governed one, so
                // it has ended rather than never been registered (M1 fixes check).
                endedForThisSignIn(request, sessionId, requestId, method);
                refusal.send(SESSION_REFUSAL, SESSION_ENDED);
                return true;
            }
            log.warn("Execution rejected — session {} isn't registered with the gateway (method={})", sessionId,
                    method);
            auditService.auditAgentConnectionRejected(sessionId, requestId, resolveAgentName(sessionId), null, method,
                    "HTTP", "The session isn't registered with the gateway, so it can't run anything",
                    GatewayErrorCode.REGISTRY_ERROR, whoSent(request, sessionId));
            refusal.send(GatewayErrorCode.REGISTRY_ERROR, NOT_REGISTERED);
            return true;
        }

        String reqJwtSubject = (String) request.getAttribute(GatewayOAuth2Filter.ATTR_SUBJECT);

        if (reqJwtSubject != null) {
            String humanStatus = agentRegistryService.getHumanStatus(reqJwtSubject);
            if ("BLOCKED".equals(humanStatus)) {
                String humanUsername = (String) request.getAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME);
                String displayUsername = humanUsername != null ? humanUsername : reqJwtSubject;
                log.warn("Request rejected — human '{}' BLOCKED, session={}, method={}",
                        displayUsername, sessionId, method);
                auditService.auditHumanConnectionRejected(sessionId, requestId,
                        displayUsername, reqJwtSubject, agentNameFor(request, sessionId), method,
                        "Human user '" + displayUsername + "' is BLOCKED", GatewayErrorCode.HUMAN_BLOCKED,
                        whoSent(request, sessionId));
                refusal.send(GatewayErrorCode.HUMAN_BLOCKED, DoorChecks.PERSON_BLOCKED);
                return true;
            }
            if (runsSomething && "PENDING".equals(humanStatus)) {
                String humanUsername = (String) request.getAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME);
                String displayUsername = humanUsername != null ? humanUsername : reqJwtSubject;
                log.warn("Execution rejected — human '{}' PENDING approval, session={}, method={}",
                        displayUsername, sessionId, method);
                auditService.auditHumanConnectionRejected(sessionId, requestId,
                        displayUsername, reqJwtSubject, agentNameFor(request, sessionId), method,
                        "Human user '" + displayUsername + "' is PENDING admin approval",
                        GatewayErrorCode.HUMAN_PENDING_APPROVAL, whoSent(request, sessionId));
                refusal.send(GatewayErrorCode.HUMAN_PENDING_APPROVAL, DoorChecks.PERSON_PENDING);
                return true;
            }

            String nhiStatus = agentRegistryService.getNhiStatus(reqJwtSubject);
            if ("BLOCKED".equals(nhiStatus)) {
                String nhiClientId = (String) request.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);
                String displayName = nhiClientId != null ? nhiClientId : reqJwtSubject;
                log.warn("Request rejected — NHI '{}' BLOCKED, session={}, method={}",
                        displayName, sessionId, method);
                auditService.auditNhiConnectionRejected(sessionId, requestId,
                        displayName, nhiClientId, reqJwtSubject, agentNameFor(request, sessionId), method,
                        "Service identity '" + displayName + "' is BLOCKED", GatewayErrorCode.NHI_BLOCKED,
                        whoSent(request, sessionId));
                refusal.send(GatewayErrorCode.NHI_BLOCKED,
                        "Service identity '" + displayName
                                + "' has been blocked by an administrator."
                                + " Contact your gateway administrator to request access restoration.");
                return true;
            }
            if (runsSomething && "PENDING".equals(nhiStatus)) {
                String nhiClientId = (String) request.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);
                String displayName = nhiClientId != null ? nhiClientId : reqJwtSubject;
                log.warn("Execution rejected — NHI '{}' PENDING approval, session={}, method={}",
                        displayName, sessionId, method);
                auditService.auditNhiConnectionRejected(sessionId, requestId,
                        displayName, nhiClientId, reqJwtSubject, agentNameFor(request, sessionId), method,
                        "Service identity '" + displayName + "' is PENDING admin approval",
                        GatewayErrorCode.NHI_PENDING_APPROVAL, whoSent(request, sessionId));
                refusal.send(GatewayErrorCode.NHI_PENDING_APPROVAL,
                        "Service identity '" + displayName
                                + "' is pending admin approval. An administrator must approve this identity"
                                + " before it can execute operations through this gateway.");
                return true;
            }
        }

        if (sessionId != null) {
            String lifecycleStatus = agentRegistryService.getAgentLifecycleStatusForSession(sessionId);
            if ("DEPROVISIONED".equals(lifecycleStatus)) {
                String deprovAgentName = agentRegistryService.getAgentNameForSession(sessionId);
                log.warn("Request rejected — agent '{}' DEPROVISIONED, session={}, method={}",
                        deprovAgentName, sessionId, method);
                auditService.auditAgentConnectionRejected(sessionId, requestId,
                        deprovAgentName, null, method, "HTTP",
                        "Agent '" + deprovAgentName + "' has been deprovisioned", GatewayErrorCode.AGENT_DEPROVISIONED,
                        whoSent(request, sessionId));
                refusal.send(GatewayErrorCode.AGENT_DEPROVISIONED,
                        "Agent '" + deprovAgentName
                                + "' has been deprovisioned by an administrator and can no longer operate through this gateway.");
                return true;
            }
            String agentStatus = agentRegistryService.getAgentStatusForSession(sessionId);
            if ("BLOCKED".equals(agentStatus)) {
                String blockedAgentName = agentRegistryService.getAgentNameForSession(sessionId);
                log.warn("Request rejected — agent '{}' BLOCKED, session={}, method={}",
                        blockedAgentName, sessionId, method);
                auditService.auditAgentConnectionRejected(sessionId, requestId,
                        blockedAgentName, null, method, "HTTP",
                        "Agent '" + blockedAgentName + "' is BLOCKED", GatewayErrorCode.AGENT_BLOCKED,
                        whoSent(request, sessionId));
                refusal.send(GatewayErrorCode.AGENT_BLOCKED,
                        "Agent '" + blockedAgentName
                                + "' is blocked by admin. Contact your gateway administrator.");
                return true;
            }
            if (runsSomething && "PENDING".equals(agentStatus)) {
                String pendingAgentName = agentRegistryService.getAgentNameForSession(sessionId);
                log.warn("Execution rejected — agent '{}' PENDING approval, session={}, method={}",
                        pendingAgentName, sessionId, method);
                auditService.auditAgentConnectionRejected(sessionId, requestId,
                        pendingAgentName, null, method, "HTTP",
                        "Agent '" + pendingAgentName + "' is PENDING admin approval",
                        GatewayErrorCode.AGENT_PENDING_APPROVAL, whoSent(request, sessionId));
                refusal.send(GatewayErrorCode.AGENT_PENDING_APPROVAL,
                        "Agent '" + pendingAgentName
                                + "' is pending admin approval. An administrator must approve this agent"
                                + " before it can execute operations.");
                return true;
            }
        }

        return false;
    }

    private static void refuseOnSession(HttpServletResponse response, int code, String message) throws IOException {
        // A session that has ended is answered 404 here too (Step 49), so its event stream isn't opened again.
        response.setStatus(SESSION_ENDED.equals(message) ? HttpServletResponse.SC_NOT_FOUND
                : HttpServletResponse.SC_FORBIDDEN);
        response.setContentType("application/json");
        response.getWriter().write("{\"jsonrpc\":\"2.0\",\"error\":{\"code\":" + code + ",\"message\":\""
                + escapeJson(message) + "\"},\"id\":null}");
    }

    /**
     * The record of a message sent on a session by a sign-in other than the one that opened it, filed under the
     * session's tenant and naming both: the session's owner and the sign-in that sent it.
     */
    @SuppressWarnings("unchecked")
    private void recordOwnerMismatch(HttpServletRequest request, String sessionId, SessionOwner owner,
                                     String requestId) {
        SessionOwner sender = SessionOwner.of(request);
        String currentTokenType = (String) request.getAttribute(GatewayOAuth2Filter.ATTR_TOKEN_TYPE);
        String remoteAddr = clientAddress.of(request);
        log.warn("SESSION IDENTITY MISMATCH on session {}: founding={} (client {}), intruder={} (client {}), ip={},"
                        + " tokenType={}", sessionId, owner.subject(), owner.clientId(), sender.subject(),
                sender.clientId(), remoteAddr, currentTokenType);
        auditService.auditSessionIdentityMismatch(sessionId, resolveAgentName(sessionId),
                sessionToTenant.get(sessionId), owner.issuer(), owner.subject(), owner.clientId(), sender.issuer(),
                sender.subject(), sender.clientId(),
                (String) request.getAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME),
                (String) request.getAttribute(GatewayOAuth2Filter.ATTR_EMAIL), currentTokenType,
                (List<String>) request.getAttribute(GatewayOAuth2Filter.ATTR_ALL_ROLES), remoteAddr,
                request.getHeader("User-Agent"), requestId);
    }

    /**
     * Refuses a request whose tenant couldn't be decided or doesn't match. It's recorded as its sender's: under the
     * tenant its sign-in belongs to, naming that sign-in (M1 review: it was filed under the session's tenant and named
     * no one, so the sender's own administrators never saw it). When it named a session of another tenant, that tenant
     * gets a record too, of when and from where, naming no one of the other tenant's. Nothing in either comes from the
     * session's owner, who didn't send it.
     */
    private void refuseTenant(HttpServletRequest request, String sessionId, String sessionTenant, String requestId,
                              String method, TenantResolver.Decision own, TenantResolver.Decision decision,
                              Refusal refusal) throws IOException {
        GatewayAuditService.AuditIdentityContext sender = senderOf(request);
        boolean sendersOwnTenant = sessionTenant != null && sessionTenant.equals(own.tenant());
        log.warn("Request rejected — tenant: {} (session={}, method={}, subject={}, sign-in's tenant={})",
                decision.why(), sessionId, method, sender.authIdentity(), own.tenant());
        auditService.auditSignInRefused(sessionId, requestId, sendersOwnTenant ? resolveAgentName(sessionId) : null,
                method, "HTTP", decision.code(), decision.why(), sender);
        if (sessionId != null && sessionTenant != null && !sendersOwnTenant) {
            auditService.auditTenantRefused(sessionId, requestId, resolveAgentName(sessionId), method, "HTTP",
                    decision.code(), decision.why(), sessionTenant, sender.sourceIp());
        }
        refusal.send(decision.code(), decision.message());
    }

    /**
     * Whether this is the first time the door tells this request's sign-in (its issuer, subject and client) that
     * {@code sessionId} has ended. A client retrying an ended session does so about once a second: each sign-in's
     * first try is logged and recorded, its retries only refused.
     */
    private boolean firstReportFor(String sessionId, HttpServletRequest request) {
        if (staleSessionsReported.size() > 4096) {
            staleSessionsReported.clear();   // bound the set
        }
        SessionOwner sender = SessionOwner.of(request);
        return staleSessionsReported.add(sessionId + "\n" + sender.issuer() + "\n" + sender.subject() + "\n"
                + sender.clientId());
    }

    /**
     * A request on a session that has ended for its sender: one the door no longer knows (its owner ended it, it was
     * closed after a period of inactivity, a reconnect replaced it, or it was forgotten while this request was being
     * checked), or, with sign-in on, one no sign-in owns (see {@link #refused}). A session still known at the door
     * (opened while sign-in was off) is forgotten there, so it stays ended for every sign-in (as sessions are when
     * sign-in is required of them). Recorded once for each sign-in, as its sender's.
     */
    private void endedForThisSignIn(HttpServletRequest request, String sessionId, String requestId, String method) {
        if (knownSessionIds.contains(sessionId)) {
            log.info("Session {} was opened without a sign-in; sign-in is now required, so it has ended", sessionId);
            forgetSession(sessionId);
        }
        if (!firstReportFor(sessionId, request)) {
            return;
        }
        log.warn("Rejecting request(s) on an ended session: {} (method={}); the agent must reconnect", sessionId,
                method);
        ObjectNode sent = objectMapper.createObjectNode();
        if (requestId != null) {
            sent.put("id", requestId);
        }
        if (method != null) {
            sent.put("method", method);
        }
        GatewayAuditService.AuditIdentityContext sender = senderOf(request);
        auditService.auditServerRequestRejected(sessionId, agentOfEndedSession(sessionId, sender), sent,
                SESSION_ENDED, sender);
    }

    /**
     * The agent named in the record of a request on an ended session: the session's own agent only when the session
     * was of the sender's tenant, else the sender's own client (M1 review: another tenant's agent was named in the
     * sender's records).
     */
    private String agentOfEndedSession(String sessionId, GatewayAuditService.AuditIdentityContext sender) {
        String agent = agentRegistryService.getAgentNameForSessionInTenant(sessionId, sender.wsTenantName());
        if (agent != null) {
            return agent;
        }
        return sender.agentClientId() != null ? sender.agentClientId() : "unknown";
    }

    /** Whether this is the first time the door refuses to open a session for this nameless sign-in's client. */
    private boolean firstNamelessReport(HttpServletRequest request) {
        if (staleSessionsReported.size() > 4096) {
            staleSessionsReported.clear();
        }
        SessionOwner sender = SessionOwner.of(request);
        return staleSessionsReported.add("\u0000nameless\n" + sender.issuer() + "\n" + sender.clientId());
    }

    /**
     * Who sent a request, for a record that isn't filled in from a session's owner: the request's own verified
     * sign-in, the tenant it belongs to (none when that can't be told) and the address it came from.
     */
    private GatewayAuditService.AuditIdentityContext senderOf(HttpServletRequest request) {
        return GatewayOAuth2Filter.senderOf(request, clientAddress.of(request), tenantResolver.decide(request).tenant());
    }

    /**
     * Who sent a refused request, for its record (Step 51). On a session the gateway registered, only the request's
     * own address: the rest is the session's, filled in as the record is saved, and had carried the address the
     * session opened from. Otherwise (an opening, or a session the gateway never registered), the sending sign-in with
     * its tenant and address, so the refusal is filed under the sender's tenant and names them (such refusals had been
     * filed under "system", naming no one).
     */
    private GatewayAuditService.AuditIdentityContext whoSent(HttpServletRequest request, String sessionId) {
        return sessionId != null && governedSessions.contains(sessionId)
                ? GatewayAuditService.AuditIdentityContext.addressOnly(clientAddress.of(request))
                : senderOf(request);
    }

    /** What a request on a blocked session is told: why it was blocked (Step 51: always "agent blocked" before). */
    private static String blockedSessionAnswer(GatewayErrorCode why, String agentName) {
        String agent = agentName != null ? agentName : "unknown";
        return switch (why) {
            case HUMAN_BLOCKED -> DoorChecks.PERSON_BLOCKED;
            case NHI_BLOCKED -> "This service identity has been blocked by an administrator."
                    + " Contact your gateway administrator to request access restoration.";
            case AGENT_DEPROVISIONED -> "Agent '" + agent + "' has been deprovisioned by an administrator and can no"
                    + " longer operate through this gateway.";
            default -> "Agent '" + agent + "' is blocked by admin. Reconnect after approval.";
        };
    }

    /**
     * The answer to an initialize whose sign-in doesn't say who it is: 401 with a Bearer challenge naming the token as
     * unusable (RFC 6750, section 3.1), so the client signs in again, and the reason in plain words.
     */
    private static void refuseNameless(HttpServletResponse response, String requestIdRaw) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setHeader("WWW-Authenticate", "Bearer error=\"invalid_token\", error_description=\"The sign-in"
                + " names no subject\"");
        response.setContentType("application/json");
        response.getWriter().write("{\"jsonrpc\":\"2.0\",\"error\":{\"code\":"
                + GatewayErrorCode.SIGN_IN_NAMES_NO_ONE.getCode() + ",\"message\":\"" + escapeJson(NAMELESS_SIGN_IN)
                + "\"},\"id\":" + requestIdRaw + "}");
    }

    /**
     * Refuses a message that didn't pass the door's checks (engine plan section 19, Step 49). A request carries its
     * error in the reply, with status 200, as always. A notification or a reply (as to the gateway's keep-alive ping)
     * gets an error status, 403, as the protocol asks when such a message can't be accepted: it had 200, which says
     * it was taken. Anything sent on a session that has ended gets 404, the protocol's answer for it, so the client
     * opens a new session.
     */
    static void refuseMessage(HttpServletResponse response, McpRequestReading reading, GatewayErrorCode errorCode,
                              String message) throws IOException {
        response.setStatus(refusalStatus(reading, message));
        response.setContentType("application/json");
        response.getWriter().write("{\"jsonrpc\":\"2.0\",\"error\":{\"code\":" + errorCode.getCode()
                + ",\"message\":\"" + escapeJson(message) + "\"},\"id\":"
                + (reading.isRequest() ? reading.requestIdRaw() : "null") + "}");
    }

    /** The HTTP status a refused message gets (see {@link #refuseMessage}). */
    static int refusalStatus(McpRequestReading reading, String message) {
        if (SESSION_ENDED.equals(message)) {
            return HttpServletResponse.SC_NOT_FOUND;
        }
        return reading.isRequest() ? HttpServletResponse.SC_OK : HttpServletResponse.SC_FORBIDDEN;
    }

    static void rejectBlocked(HttpServletResponse response, String requestIdRaw,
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
        addBlockedSession(sessionId, GatewayErrorCode.AGENT_BLOCKED);
    }

    /** A session the door refuses everything on from now on, answered and recorded with {@code why} (Step 51). */
    public void addBlockedSession(String sessionId, GatewayErrorCode why) {
        if (sessionId != null) {
            blockedSessions.put(sessionId, why != null ? why : GatewayErrorCode.AGENT_BLOCKED);
        }
    }

    /**
     * A session whose person, service identity or agent an administrator blocked, or whose agent was removed. It
     * reaches the door through {@link HttpSessionEndListener} (Step 48): the door isn't a bean, so a listener mark here
     * was never read, and blocked sessions were refused only by the checks each request runs.
     */
    public void onBlockedSessionEvent(BlockedSessionEvent event) {
        addBlockedSession(event.sessionId(), event.code());
        // The library lets the session go too (Step 48), as for any session the gateway ends: its event stream closes
        // and the keep-alive stops. The library had kept pinging it every half minute, and each of the client's
        // answers was refused and recorded for as long as the client stayed open. The door goes on refusing anything
        // sent on the session, answered and recorded with the block's own code.
        endLibraryCopy(event.sessionId());
        log.info("Session flagged for blocked {} '{}': {}",
                event.identityType(), event.identityName(), event.sessionId());
    }

    /**
     * A body the MCP library behind the doors can't read as one JSON-RPC message either: refused here (HTTP 400, as the
     * library answers it), so nothing the doors haven't checked reaches the library (M1). Nothing was asked, so there
     * is no record; the log says which door.
     */
    static void refuseUnreadable(HttpServletResponse response, String door, String sessionId) throws IOException {
        log.warn("{} door: refused a request that can't be read as one JSON-RPC message (session={})", door,
                sessionId);
        response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
        response.setContentType("application/json");
        response.getWriter().write("{\"jsonrpc\":\"2.0\",\"error\":{\"code\":" + GatewayErrorCode.PARSE_ERROR.getCode()
                + ",\"message\":\"" + UNREADABLE + "\"},\"id\":null}");
    }

    static class CachedBodyHttpServletRequest extends HttpServletRequestWrapper {
        private final String text;
        private final byte[] cachedBody;

        CachedBodyHttpServletRequest(HttpServletRequest request) throws IOException {
            super(request);
            this.text = asTheLibraryReadsIt(request.getInputStream().readAllBytes());
            this.cachedBody = text.getBytes(StandardCharsets.UTF_8);
        }

        /**
         * The body as the MCP library behind the doors reads it (both its transports, 0.12.1): decoded as UTF-8, one
         * line at a time, the lines joined with nothing between them. The library is handed exactly this text and the
         * doors read exactly this text the library's way ({@link McpRequestReading}), so they check the request the
         * library acts on (M1). Read as it arrived, a request split over lines isn't JSON, so it passed the doors'
         * checks as no method at all, while the library joined it back into, say, a tools/list and answered with the
         * whole catalogue. A valid request reads the same either way: no two of its parts need a line break between
         * them, and none may appear inside its strings.
         */
        static String asTheLibraryReadsIt(byte[] arrived) throws IOException {
            StringBuilder text = new StringBuilder(arrived.length);
            try (BufferedReader lines = new BufferedReader(
                    new InputStreamReader(new ByteArrayInputStream(arrived), StandardCharsets.UTF_8))) {
                for (String line = lines.readLine(); line != null; line = lines.readLine()) {
                    text.append(line);
                }
            }
            return text.toString();
        }

        /** The text the library is handed and the doors read (see {@link #asTheLibraryReadsIt}). */
        String getText() {
            return text;
        }

        byte[] getCachedBody() {
            return cachedBody;
        }

        @Override
        public int getContentLength() {
            return cachedBody.length;
        }

        @Override
        public long getContentLengthLong() {
            return cachedBody.length;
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

        /** The library reads this: the very text the doors read. */
        @Override
        public BufferedReader getReader() {
            return new BufferedReader(new StringReader(text));
        }
    }

    private void handleDelete(HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain) throws IOException, ServletException {
        String sessionId = request.getHeader("Mcp-Session-Id");

        PlainLibraryErrors plain = new PlainLibraryErrors(response);
        chain.doFilter(request, plain);
        plain.finish("Session", null);

        if (sessionId == null) {
            return;
        }
        if (registeredSessions.containsKey(sessionId)) {
            try {
                String agentName = resolveAgentName(sessionId);

                // In the background (build order step 56): a records table that doesn't answer mustn't hold the
                // client's close.
                auditService.auditServerSessionDisconnected(sessionId, agentName);

                agentRegistryService.disconnectSession(sessionId);

                log.info("HTTP session disconnected: {} (agent={})", sessionId, agentName);
            } catch (Exception e) {
                log.error("Failed to audit HTTP session disconnect {}: {}", sessionId, e.getMessage());
            }
        }
        // The door forgets any session it knew once its client ends it, registered or not: one refused at its opening
        // (its agent blocked or removed) or blocked later is released too (M1: it stayed until a restart). Its
        // identity for the records goes a little later, as for any session the door forgets (Step 51: it went at
        // once, so a record of the session still being written lost its person and tenant).
        if (knownSessionIds.contains(sessionId)) {
            forgetSession(sessionId);
        }
    }

    /** For tests: the clock the door reads, in milliseconds. */
    void useClock(LongSupplier clock) {
        this.clock = clock;
    }

    /**
     * Forgets each session the gateway never registered (refused at its opening, its registration failed, or a test
     * client's) once no request has named it for {@code idle}, as on its client's own disconnect. Such a session has no
     * session record, so the session reaper, which ends registered sessions from their records, never sees it: it
     * stayed at the door, and its identity with the records' writer, until its client ended it, which a client need
     * never do (M1 final review). Registered sessions are left to the reaper.
     *
     * @return how many sessions were forgotten
     */
    public int forgetIdleUnregistered(Duration idle) {
        long now = clock.getAsLong();
        // An entry a forget left behind while the session was opening, for a session the door no longer knows.
        lastSeen.keySet().removeIf(id -> !knownSessionIds.contains(id));
        int forgotten = 0;
        for (String sessionId : knownSessionIds) {
            if (governedSessions.contains(sessionId)) {
                continue;
            }
            long seen = lastSeen.computeIfAbsent(sessionId, id -> now);
            if (now - seen >= idle.toMillis()) {
                log.info("Session {} was never registered and no request has named it for {} minutes; the door"
                        + " forgets it", sessionId, (now - seen) / 60_000);
                forgetSession(sessionId);
                forgotten++;
            }
        }
        return forgotten;
    }

    /**
     * Forget a session at the door, as on a client's own disconnect: a later request carrying its id is refused as
     * ended (the client then opens a new session) instead of going through with no agent behind it. Used for a
     * client's disconnect, when the gateway ends a session itself (closed after a period of inactivity), when a
     * reconnect replaces it, for a session never registered that has gone unused (see
     * {@link #forgetIdleUnregistered}), and, once sign-in is required, for a session no sign-in owns (one opened while
     * sign-in was off; see {@link #endedForThisSignIn}). Its identity for the records is kept a little longer (see
     * {@link GatewayAuditService#evictSessionIdentityLater}): the gateway's own close is recorded in the background
     * and still needs the session's person and tenant.
     */
    public void forgetSession(String sessionId) {
        if (sessionId == null) {
            return;
        }
        registeredSessions.remove(sessionId);
        knownSessionIds.remove(sessionId);
        lastSeen.remove(sessionId);
        blockedSessionIds.remove(sessionId);
        sessionAgentNames.remove(sessionId);
        sessionOwners.remove(sessionId);
        governedSessions.remove(sessionId);
        sessionToTenant.remove(sessionId);
        tokenClassificationService.evictSession(sessionId);
        // The records still being written about it (its close among them) need its person and tenant for a while.
        auditService.evictSessionIdentityLater(sessionId);
        // The library behind the door lets it go too: its event stream closes and nothing more is sent to it, the
        // keep-alive included (Step 49). A call still running on it answers on its own connection.
        endLibraryCopy(sessionId);
    }

    /** Ends the MCP library's copy of a session the gateway let go (Step 49, see LibrarySessions); never throws. */
    private void endLibraryCopy(String sessionId) {
        try {
            endInLibrary.test(sessionId);
        } catch (RuntimeException e) {
            log.warn("Couldn't end the MCP library's copy of session {}: {}", sessionId, e.getMessage());
        }
    }

    /** Hands the door the way to file a call it refused inside a person's request on that request (Step 48). */
    void fileRefusedStepsWith(DoorRefusalSteps steps) {
        this.doorSteps = steps;
    }

    /**
     * A call that runs something, or a session's opening, refused here for who was asking, filed on the person's request
     * its pass names as a step that wasn't run (Step 48, see DoorRefusalSteps: only a pass the gateway issued, for the
     * call's tenant, and only for the person, the request's access or the service identity, never a session's own
     * refusals). A tool or a prompt is named by its public name; a read by its kind alone; an opening as a tool with no
     * name, since no tool is named yet. Never throws.
     */
    private void fileRefusedStep(HttpServletRequest request, String method, JsonNode json, GatewayErrorCode code) {
        DoorRefusalSteps steps = doorSteps;
        if (steps == null) {
            return;
        }
        try {
            Map<?, ?> claims = request.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS) instanceof Map<?, ?> m
                    ? m : null;
            String issuer = request.getAttribute(GatewayOAuth2Filter.ATTR_ISSUER) instanceof String s ? s : null;
            boolean opening = "initialize".equals(method);
            CapabilityType type = opening || "tools/call".equals(method) ? CapabilityType.TOOL
                    : "prompts/get".equals(method) ? CapabilityType.PROMPT : CapabilityType.RESOURCE;
            String name = !opening && type != CapabilityType.RESOURCE && json != null
                    ? json.path("params").path("name").textValue() : null;
            steps.refused(claims, issuer, tenantResolver.resolve(request), type, name, code);
        } catch (RuntimeException e) {
            log.warn("Couldn't file a refused call on the person's request ({})", e.getClass().getSimpleName());
        }
    }

    /** Hands the door the way to end the library's copy of a session it lets go (Step 49, see LibrarySessions). */
    void endLibrarySessionsWith(Predicate<String> ender) {
        this.endInLibrary = ender != null ? ender : sessionId -> false;
    }

    /** Hands the door the way to ask whether the library still holds a session (Step 50, see LibrarySessions). */
    void libraryHoldsWith(Predicate<String> holds) {
        this.libraryHolds = holds != null ? holds : sessionId -> true;
    }

    /** Sets the most sessions one sign-in may hold open (Step 50); 0 or less sets no limit. */
    void capSessionsPerSignIn(int max) {
        this.maxSessionsPerSignIn = Math.max(0, max);
    }

    /** From now on, a session missing from the library isn't taken as dropped: the gateway is shutting down. */
    public void stopping() {
        this.stopping = true;
    }

    /**
     * Ends the door's record of each session the MCP library behind it dropped by itself (engine plan section 19,
     * Step 50). The library drops a whole session when a notice can't be written to the client's event stream, and the
     * gateway's records went on showing it open until it was closed after a period of inactivity. A session is ended
     * once it is missing from the library on two checks in a row, so one whose client is ending it right now (the
     * library lets it go a moment before the door does) is left to that. Safe to run at any time and more than once.
     *
     * @return how many sessions were ended
     */
    public int forgetSessionsTheLibraryDropped() {
        if (stopping) {
            return 0;
        }
        Predicate<String> holds = libraryHolds;
        missingFromLibrary.removeIf(id -> !knownSessionIds.contains(id));
        int ended = 0;
        for (String sessionId : knownSessionIds) {
            if (holds.test(sessionId)) {
                missingFromLibrary.remove(sessionId);
            } else if (!missingFromLibrary.add(sessionId)) {
                missingFromLibrary.remove(sessionId);
                if (blockedSessions.containsKey(sessionId)) {
                    // Ended when it was blocked (Step 48): that end is already recorded with the block, and the library
                    // let it go then. The door forgets it now, with no second record, so anything more sent on it is
                    // told it has ended and the client opens a new session, whose opening checks who is asking again.
                    forgetSession(sessionId);
                } else {
                    closeByGateway(sessionId, resolveAgentName(sessionId), "The MCP library behind the gateway had "
                            + "dropped the session (its event stream couldn't be reached), so the gateway ended its "
                            + "record of it");
                }
                ended++;
            }
        }
        return ended;
    }

    /**
     * The agent a refusal of who is asking names: the session's, or for a request that opens a session (it has none
     * yet), the one its sign-in proves, which the session would have been registered under (Step 48: such refusals
     * were recorded for "unknown").
     */
    private String agentNameFor(HttpServletRequest request, String sessionId) {
        return sessionId != null ? resolveAgentName(sessionId) : resolveVerifiedAgentName(request, "unknown");
    }

    private String resolveAgentName(String sessionId) {
        if (sessionId == null) return "unknown";
        String name = sessionAgentNames.get(sessionId);
        if (name != null) {
            return name;
        }

        String dbName = agentRegistryService.getAgentNameBySessionId(sessionId);
        if (dbName != null && !"unknown".equals(dbName)) {
            // Kept only for a session the door still knows: one it has forgotten would otherwise stay in memory for
            // good (M1 final review). Checked again after the put, since forgetSession drops the session from the
            // known set before it drops its name.
            if (knownSessionIds.contains(sessionId)) {
                sessionAgentNames.putIfAbsent(sessionId, dbName);
                if (!knownSessionIds.contains(sessionId)) {
                    sessionAgentNames.remove(sessionId, dbName);
                }
            }
            return dbName;
        }

        return "unresolved";
    }
}
