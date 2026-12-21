package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;
import com.ws.wsAgenticSecurityGateway.intent.capture.SegmentMarks;
import com.ws.wsAgenticSecurityGateway.intent.model.TurnWords;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;

import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.server.McpTransportContextExtractor;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.*;

@Component
@Slf4j
public class McpGatewayContextExtractor implements McpTransportContextExtractor<HttpServletRequest> {

    /** The person's exact words (base64url of UTF-8), sent by the console on its tool calls (intent-authZ). */
    static final String USER_UTTERANCE_HEADER = "X-WS-User-Utterance";
    /** The console's turn id (intent-authZ). */
    static final String TURN_ID_HEADER = "X-WS-Turn-Id";
    /** The console's earlier turn this turn finishes (build order step 71, "Finish the answer"). */
    static final String FINISHES_TURN_HEADER = "X-WS-Finishes-Turn";
    /** The console's conversation (chat) the turn belongs to (build order step 72). */
    static final String CONVERSATION_ID_HEADER = "X-WS-Conversation-Id";
    /** When the console received the person's message, epoch milliseconds (build order step 72). */
    static final String MESSAGE_AT_HEADER = "X-WS-Message-At";
    /** Which of the person's words they typed and which they pasted (build order step 74). */
    static final String UTTERANCE_MARKS_HEADER = SegmentMarks.HEADER;

    private static final Set<String> EXCLUDED_HEADERS = Set.of(
            "authorization", "cookie", "set-cookie",
            "proxy-authorization", "www-authenticate",
            // The person's words never go into the headers bag that policies and audit can read.
            "x-ws-user-utterance", "x-ws-turn-id", "x-ws-finishes-turn", "x-ws-conversation-id", "x-ws-message-at",
            "x-ws-utterance-marks"
    );

    private final ClientAddress clientAddress;

    public McpGatewayContextExtractor(ClientAddress clientAddress) {
        this.clientAddress = clientAddress;
    }

    @Override
    public McpTransportContext extract(HttpServletRequest request) {
        Map<String, Object> ctx = new HashMap<>();

        // Request-scoped trace id (umbrella over every leg): honor an inbound X-Trace-Id for cross-service
        // continuity; else CONTINUE the journey from the inbound OBO's trace_id claim (a specialist agent
        // forwarding its delegation token on the MCP leg carries the same trace as the A2A hops — this keeps
        // the tool call on the same governance journey instead of orphaning it under a fresh trace); else mint one.
        String traceId = request.getHeader("X-Trace-Id");
        if (traceId == null || traceId.isBlank()) {
            traceId = oboTraceId(request);
        }
        if (traceId == null || traceId.isBlank()) {
            traceId = UUID.randomUUID().toString().replace("-", "");
        }
        ctx.put(RequestAttributeKeys.TRACE_ID, traceId);

        String auth = request.getHeader("Authorization");
        if (auth != null && !auth.isBlank()) {
            ctx.put("authorization", auth);
        }

        String agentName = request.getHeader("X-Agent-Name");
        if (agentName != null && !agentName.isBlank()) {
            ctx.put(RequestAttributeKeys.AGENT_NAME, agentName);
        }

        String correlationId = request.getHeader("X-Correlation-Id");
        if (correlationId != null && !correlationId.isBlank()) {
            ctx.put(RequestAttributeKeys.CORRELATION_ID, correlationId);
        }

        // The source address the rules see, read by the gateway's rule for forwarded addresses (M1 final review: the
        // connection's own address, which behind an ingress is the ingress's).
        String clientIp = clientAddress.of(request);
        if (clientIp != null) {
            ctx.put(RequestAttributeKeys.CLIENT_IP, clientIp);
        }

        propagateJwtClaims(request, ctx);

        // The person's words for this call, if the console sent them (read per request; only the key is logged).
        try {
            TurnWords turnWords = TurnWords.fromHeaders(
                    request.getHeader(USER_UTTERANCE_HEADER), request.getHeader(TURN_ID_HEADER));
            // Build order step 74: what of the words was typed, as the console marked it; read with the words.
            String marks = request.getHeader(UTTERANCE_MARKS_HEADER);
            if (turnWords.status() == TurnWords.Status.TOO_LONG) {
                // Build order step 75: words over the size the gateway reads are cut to the parts the person typed.
                SegmentMarks.Cut cut = SegmentMarks.cut(
                        TurnWords.longHeaderWords(request.getHeader(USER_UTTERANCE_HEADER)), marks);
                if (cut != null) {
                    turnWords = TurnWords.fromValues(cut.words(), request.getHeader(TURN_ID_HEADER));
                    marks = cut.marks();
                }
            }
            if (turnWords.status() != TurnWords.Status.ABSENT) {
                ctx.put(RequestAttributeKeys.TURN_WORDS, turnWords);
                if (marks != null) {
                    ctx.put(RequestAttributeKeys.UTTERANCE_MARKS, marks);
                }
            }
        } catch (RuntimeException e) {
            log.warn("Could not read the person's-words headers: {}", e.getClass().getSimpleName());
        }
        // The console's turn id on its own (M0b): it names the call's run, also when the words can't be used.
        String turnId = request.getHeader(TURN_ID_HEADER);
        if (TurnWords.validTurnId(turnId)) {
            ctx.put(RequestAttributeKeys.TURN_ID, turnId);
        }
        // The earlier turn this one finishes (build order step 71): only a well-formed turn id is carried.
        String finishes = request.getHeader(FINISHES_TURN_HEADER);
        if (TurnWords.validTurnId(finishes)) {
            ctx.put(RequestAttributeKeys.FINISHES_TURN, finishes);
        }
        // Build order step 72: the turn's conversation and when its message came, each only when well-formed; the time
        // only with a conversation (it orders a conversation's messages and means nothing on its own).
        String conversation = request.getHeader(CONVERSATION_ID_HEADER);
        if (TurnWords.validConversationId(conversation)) {
            ctx.put(RequestAttributeKeys.CONVERSATION_ID, conversation);
            Long messageAt = TurnWords.messageAt(request.getHeader(MESSAGE_AT_HEADER));
            if (messageAt != null) {
                ctx.put(RequestAttributeKeys.MESSAGE_AT, messageAt);
            }
        }

        Map<String, String> httpHeaders = captureHttpHeaders(request);
        if (!httpHeaders.isEmpty()) {
            ctx.put(RequestAttributeKeys.HTTP_HEADERS, Collections.unmodifiableMap(httpHeaders));
        }

        // The tenant the door decided from the sign-in (HttpMcpAuditFilter, M0b step 4).
        putIfPresent(ctx, RequestAttributeKeys.TENANT, request.getAttribute(TenantResolver.ATTR_TENANT));

        if (!ctx.isEmpty()) {
            log.debug("Extracted MCP transport context: keys={}, headerCount={}",
                    ctx.keySet(), httpHeaders.size());
        }

        return ctx.isEmpty() ? McpTransportContext.EMPTY : McpTransportContext.create(ctx);
    }

    @SuppressWarnings("unchecked")
    private void propagateJwtClaims(HttpServletRequest request, Map<String, Object> ctx) {
        Object clientId = request.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);
        Object subject = request.getAttribute(GatewayOAuth2Filter.ATTR_SUBJECT);
        // A gateway-minted OBO carries no azp/client_id but IS an authenticated identity (its signed
        // `sub` + `actor`). Propagate its claims too — otherwise downstream identity resolution can't
        // read the verified OBO actor and is forced back onto the self-asserted MCP clientInfo.name.
        if (clientId == null && subject == null) return;

        if (clientId != null) ctx.put(RequestAttributeKeys.AGENT_CLIENT_ID, clientId);
        putIfPresent(ctx, RequestAttributeKeys.JWT_SUBJECT, request.getAttribute(GatewayOAuth2Filter.ATTR_SUBJECT));
        putIfPresent(ctx, RequestAttributeKeys.USER_IDENTITY, request.getAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME));
        putIfPresent(ctx, "userEmail", request.getAttribute(GatewayOAuth2Filter.ATTR_EMAIL));
        putIfPresent(ctx, "userFullName", request.getAttribute(GatewayOAuth2Filter.ATTR_FULL_NAME));
        putIfPresent(ctx, "userGivenName", request.getAttribute(GatewayOAuth2Filter.ATTR_GIVEN_NAME));
        putIfPresent(ctx, "userFamilyName", request.getAttribute(GatewayOAuth2Filter.ATTR_FAMILY_NAME));
        putIfPresent(ctx, "userEmailVerified", request.getAttribute(GatewayOAuth2Filter.ATTR_EMAIL_VERIFIED));
        putIfPresent(ctx, RequestAttributeKeys.IDP_ISSUER, request.getAttribute(GatewayOAuth2Filter.ATTR_ISSUER));
        putIfPresent(ctx, RequestAttributeKeys.TOKEN_TYPE, request.getAttribute(GatewayOAuth2Filter.ATTR_TOKEN_TYPE));
        putIfPresent(ctx, "classificationSignal", request.getAttribute(GatewayOAuth2Filter.ATTR_CLASSIFICATION_SIGNAL));
        putIfPresent(ctx, "authMethod", request.getAttribute(GatewayOAuth2Filter.ATTR_AUTH_METHOD));
        putIfPresent(ctx, RequestAttributeKeys.AGENT_ROLES, request.getAttribute(GatewayOAuth2Filter.ATTR_ALL_ROLES));
        putIfPresent(ctx, RequestAttributeKeys.REALM_ROLES, request.getAttribute(GatewayOAuth2Filter.ATTR_REALM_ROLES));
        putIfPresent(ctx, RequestAttributeKeys.CLIENT_ROLES, request.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ROLES));
        putIfPresent(ctx, RequestAttributeKeys.GROUPS, request.getAttribute(GatewayOAuth2Filter.ATTR_GROUPS));
        putIfPresent(ctx, RequestAttributeKeys.CUSTOM_CLAIMS, request.getAttribute(GatewayOAuth2Filter.ATTR_CUSTOM_CLAIMS));
        putIfPresent(ctx, RequestAttributeKeys.RAW_JWT_CLAIMS, request.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS));
    }

    private void putIfPresent(Map<String, Object> ctx, String key, Object value) {
        if (value != null) {
            ctx.put(key, value);
        }
    }

    /** The {@code trace_id} claim of the validated inbound token — a gateway-minted OBO carries the
     *  journey's umbrella trace, letting an A2A specialist's downstream MCP tool call stay on one trace. */
    @SuppressWarnings("unchecked")
    private static String oboTraceId(HttpServletRequest request) {
        Object raw = request.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS);
        if (raw instanceof Map<?, ?> claims) {
            Object trace = claims.get("trace_id");
            if (trace instanceof String s && !s.isBlank()) {
                return s;
            }
        }
        return null;
    }

    private Map<String, String> captureHttpHeaders(HttpServletRequest request) {
        Map<String, String> headers = new LinkedHashMap<>();
        Enumeration<String> headerNames = request.getHeaderNames();
        if (headerNames == null) return headers;

        while (headerNames.hasMoreElements()) {
            String name = headerNames.nextElement();
            // Forwarding headers stay out too: the caller's address reaches the rules only as the source address,
            // read by the gateway's own rule (check of the M1 final review's fixes).
            String lower = name == null ? null : name.toLowerCase(Locale.ROOT);
            if (lower != null && !EXCLUDED_HEADERS.contains(lower) && !ClientAddress.ADDRESS_HEADERS.contains(lower)) {
                String value = request.getHeader(name);
                if (value != null && !value.isBlank()) {
                    headers.put(name, value);
                }
            }
        }
        return headers;
    }
}
