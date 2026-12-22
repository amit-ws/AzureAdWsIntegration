package com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound;

import com.ws.wsAgenticSecurityGateway.intent.model.TurnWords;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ClientInfo;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributes;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.security.workload.WorkloadIdentity;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.a2aproject.sdk.spec.Message;

import java.util.HashMap;
import java.util.Map;

/**
 * Maps an inbound A2A request to a protocol-neutral {@link RequestContext} — the A2A analogue of
 * {@code McpRequestContextFactory}. The caller identity comes from the {@code jwt.*} servlet-request
 * attributes stamped by {@link GatewayOAuth2Filter} after it validated the inbound token; the A2A
 * {@code contextId} is the session umbrella and the {@code messageId} the per-request wire id.
 *
 * <p>This is the single place the A2A request handle is read — everything downstream (the spine and the PDP)
 * reads the neutral {@code RequestContext} by {@link RequestAttributeKeys}, so no A2A SDK type leaks past here.
 */
@Slf4j
final class A2aRequestContextFactory {

    /**
     * Build order step 87: the request attribute the agent door sets to the calling agent's own verified identity (its
     * assertion's workload), once it has checked it.
     */
    public static final String PRESENTER_ATTR = "ws.a2a.presenterWorkload";


    private A2aRequestContextFactory() {
    }

    /**
     * The request's context. {@code addresses} reads the source address the rules see (M1 final review: it was the
     * connection's own address, which behind an ingress is the ingress's).
     */
    static RequestContext from(HttpServletRequest request, ClientAddress addresses, Message message,
                               WorkloadIdentity identity) {
        return from(request, addresses, message, identity, null, null);
    }

    /**
     * As {@link #from(HttpServletRequest, ClientAddress, Message, WorkloadIdentity)}, also carrying the person's words
     * found on the message (intent-authZ) and the console's turn id when it is well-formed (M0b), which names the
     * call's run. The words are only carried here; whether they are accepted is decided at the front door.
     */
    static RequestContext from(HttpServletRequest request, ClientAddress addresses, Message message,
                               WorkloadIdentity identity, TurnWords turnWords, String turnId) {
        return from(request, addresses, message, identity, turnWords, turnId, null);
    }

    /**
     * As {@link #from(HttpServletRequest, ClientAddress, Message, WorkloadIdentity, TurnWords, String)}, also carrying
     * the console's earlier turn this turn finishes, when it is well-formed (build order step 71).
     */
    static RequestContext from(HttpServletRequest request, ClientAddress addresses, Message message,
                               WorkloadIdentity identity, TurnWords turnWords, String turnId, String finishesTurn) {
        return from(request, addresses, message, identity, turnWords, turnId, finishesTurn, null, null);
    }

    /**
     * As above, with the console's conversation and when its message came (build order step 72), each only when
     * well-formed.
     */
    static RequestContext from(HttpServletRequest request, ClientAddress addresses, Message message,
                               WorkloadIdentity identity, TurnWords turnWords, String turnId, String finishesTurn,
                               String conversationId, Long messageAt) {
        return from(request, addresses, message, identity, turnWords, turnId, finishesTurn, conversationId, messageAt,
                null);
    }

    /**
     * As above, with which of the person's words they typed and which they pasted (build order step 74), as sent:
     * carried only with the words.
     */
    static RequestContext from(HttpServletRequest request, ClientAddress addresses, Message message,
                               WorkloadIdentity identity, TurnWords turnWords, String turnId, String finishesTurn,
                               String conversationId, Long messageAt, Object utteranceMarks) {
        if (request == null) {
            return RequestContext.empty();
        }

        // The calling agent's identity comes through the WorkloadIdentitySource seam — JWT today, SPIFFE later.
        WorkloadIdentity id = identity != null ? identity : WorkloadIdentity.ANONYMOUS;
        ClientInfo clientInfo = id.agentId() != null ? new ClientInfo(id.agentId(), null) : null;

        String sessionId = message != null ? message.contextId() : null;

        Map<String, Object> attrs = new HashMap<>();
        put(attrs, RequestAttributeKeys.AGENT_CLIENT_ID, id.agentId());
        put(attrs, RequestAttributeKeys.JWT_SUBJECT, id.subject());
        put(attrs, RequestAttributeKeys.USER_IDENTITY, request.getAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME));
        put(attrs, RequestAttributeKeys.IDP_ISSUER, request.getAttribute(GatewayOAuth2Filter.ATTR_ISSUER));
        put(attrs, RequestAttributeKeys.TOKEN_TYPE, request.getAttribute(GatewayOAuth2Filter.ATTR_TOKEN_TYPE));
        put(attrs, RequestAttributeKeys.AGENT_ROLES, request.getAttribute(GatewayOAuth2Filter.ATTR_ALL_ROLES));
        put(attrs, RequestAttributeKeys.REALM_ROLES, request.getAttribute(GatewayOAuth2Filter.ATTR_REALM_ROLES));
        put(attrs, RequestAttributeKeys.CLIENT_ROLES, request.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ROLES));
        put(attrs, RequestAttributeKeys.GROUPS, request.getAttribute(GatewayOAuth2Filter.ATTR_GROUPS));
        put(attrs, RequestAttributeKeys.CLIENT_IP, addresses.of(request));
        // The tenant the door decided from the sign-in (A2aInboundController, M0b step 4).
        put(attrs, RequestAttributeKeys.TENANT, request.getAttribute(TenantResolver.ATTR_TENANT));
        // Build order step 87: the calling agent's own verified identity, set by the door after checking it.
        put(attrs, RequestAttributeKeys.PRESENTER_WORKLOAD, request.getAttribute(PRESENTER_ATTR));
        if (message != null) {
            put(attrs, RequestAttributeKeys.REQUEST_ID, message.messageId());
        }
        if (turnWords != null && turnWords.status() != TurnWords.Status.ABSENT) {
            attrs.put(RequestAttributeKeys.TURN_WORDS, turnWords);
            if (utteranceMarks != null) {
                attrs.put(RequestAttributeKeys.UTTERANCE_MARKS, utteranceMarks);
            }
        }
        if (TurnWords.validTurnId(turnId)) {
            attrs.put(RequestAttributeKeys.TURN_ID, turnId);
        }
        if (TurnWords.validTurnId(finishesTurn)) {
            attrs.put(RequestAttributeKeys.FINISHES_TURN, finishesTurn);
        }
        if (TurnWords.validConversationId(conversationId)) {
            attrs.put(RequestAttributeKeys.CONVERSATION_ID, conversationId);
            // Build order step 72: when the message came, only with a conversation (it orders the conversation's
            // messages and means nothing on its own).
            if (messageAt != null && messageAt > 0) {
                attrs.put(RequestAttributeKeys.MESSAGE_AT, messageAt);
            }
        }

        // Multi-hop: carry the inbound token's raw claims (its act_chain / act) so the spine's ActChainBuilder
        // extends the delegation lineage, and continue the trace from the inbound OBO's trace_id (else a header).
        Object rawClaims = request.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS);
        put(attrs, RequestAttributeKeys.RAW_JWT_CLAIMS, rawClaims);
        String trace = claimStr(rawClaims, "trace_id");
        if (trace == null) {
            trace = str(request.getHeader("X-Trace-Id"));
        }
        put(attrs, RequestAttributeKeys.TRACE_ID, trace);

        RequestAttributes attributes = attrs::get;
        return new RequestContext(clientInfo, sessionId, attributes);
    }

    private static void put(Map<String, Object> attrs, String key, Object value) {
        if (value != null) {
            attrs.put(key, value);
        }
    }

    private static String str(Object value) {
        return value instanceof String s && !s.isBlank() ? s : null;
    }

    private static String claimStr(Object rawClaims, String key) {
        if (rawClaims instanceof Map<?, ?> claims) {
            Object v = claims.get(key);
            return v != null && !String.valueOf(v).isBlank() ? String.valueOf(v) : null;
        }
        return null;
    }
}
