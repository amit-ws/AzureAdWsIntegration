package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * The stateless MCP door's checks, in every state (intent-authZ MVP piece 14; M0b step 5), so an agent's step there is treated
 * like one on the session door ({@code /mcp}):
 * <ul>
 *   <li><b>Sender</b> ({@link #requireBoundPresenter}): a token bound to one agent ({@code cnf.workload_id}) counts only
 *       when presented with that agent's own verified credential, so a stolen pass is useless on this door too;</li>
 *   <li><b>Person</b> ({@link #requireActivePerson}): a blocked person, or one waiting for an administrator's approval,
 *       is refused.</li>
 *   <li><b>Service identity</b> ({@link #requireActiveServiceIdentity}): a blocked one, or one waiting for an
 *       administrator's approval, is refused, in the session door's words (M1 review).</li>
 * </ul>
 * The tenant comes from the sign-in on every door and in every state (TenantResolver, M0b step 4), so it isn't checked
 * here. They don't depend on the intent state: they check who is calling, not what was asked. A refusal is the door's
 * existing blocked-at-the-door answer, never a generic error.
 */
@Slf4j
@Component
public class StatelessDoorChecks {

    static final String METHOD = "stateless/mcp";
    static final String TRANSPORT = "HTTP-STATELESS";
    static final String NOT_THE_BOUND_AGENT = "This delegation can only be used by the agent it was issued to, "
            + "presented with that agent's own credential.";
    static final String PERSON_BLOCKED = "The person this request acts for has been blocked by an administrator.";
    static final String PERSON_PENDING = "The person this request acts for is waiting for an administrator's approval.";

    private final AgentAssertionVerifier verifier;
    private final AgentRegistryService registry;
    private final GatewayAuditService audit;

    public StatelessDoorChecks(AgentAssertionVerifier verifier, AgentRegistryService registry,
                               GatewayAuditService audit) {
        this.verifier = verifier;
        this.registry = registry;
        this.audit = audit;
        log.info("Stateless door checks loaded: a gateway token's sender and the person are checked on every call");
    }

    /**
     * A token bound to an agent ({@code cnf.workload_id}) counts only with that agent's own verified credential
     * ({@code X-Agent-Assertion}), as on {@code /mcp}. A token with no binding (a person's own sign-in) passes.
     */
    public void requireBoundPresenter(Map<String, Object> rawClaims, Object httpHeaders, String sessionId,
                                      String clientId) {
        String bound = boundWorkloadId(rawClaims);
        if (bound == null) {
            return;
        }
        AgentAssertionVerifier.VerifiedAgent presenter =
                verifier.verifyHeaderValue(header(httpHeaders, AgentAssertionVerifier.HEADER));
        String presenterId = presenter != null ? presenter.workloadId() : null;
        if (bound.equals(presenterId)) {
            return;
        }
        log.warn("Stateless request rejected — sender-constraint: token bound to '{}' but presenter proved '{}' "
                + "(session={})", bound, presenterId, sessionId);
        record(() -> audit.auditAgentConnectionRejected(sessionId, null, clientId, null, METHOD, TRANSPORT,
                "Sender-constraint violation: token bound to '" + bound + "', presenter proved '"
                        + (presenterId != null ? presenterId : "none") + "'",
                GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION));
        throw new AgentRegistryService.AgentBlockedException(NOT_THE_BOUND_AGENT);
    }

    /**
     * The person the call acts for (the token's subject: on a gateway token, the person at the root of the chain) must
     * be neither blocked nor waiting for an administrator's approval, as on {@code /mcp}.
     */
    public void requireActivePerson(String subject, String displayName, String sessionId, String clientId) {
        refusePerson(subject, displayName, sessionId, clientId, true);
    }

    /**
     * A list (M1), as on {@code /mcp}: refused only when the person it's for is blocked. A person waiting for an
     * administrator's approval may see the agent's own tools, prompts and resources, but every use of them is refused
     * ({@link #requireActivePerson}).
     */
    public void requireUnblockedPerson(String subject, String displayName, String sessionId, String clientId) {
        refusePerson(subject, displayName, sessionId, clientId, false);
    }

    private void refusePerson(String subject, String displayName, String sessionId, String clientId,
                              boolean pendingToo) {
        if (subject == null) {
            return;
        }
        String status = registry.getHumanStatus(subject);
        boolean blocked = "BLOCKED".equals(status);
        if (!blocked && !(pendingToo && "PENDING".equals(status))) {
            return;
        }
        String who = displayName != null ? displayName : subject;
        log.warn("Stateless request rejected — person '{}' is {} (session={})", who, status, sessionId);
        record(() -> audit.auditHumanConnectionRejected(sessionId, null, who, subject, clientId, METHOD,
                "Human user '" + who + "' is " + (blocked ? "BLOCKED" : "PENDING admin approval"),
                blocked ? GatewayErrorCode.HUMAN_BLOCKED : GatewayErrorCode.HUMAN_PENDING_APPROVAL, null));
        throw new AgentRegistryService.AgentBlockedException(blocked ? PERSON_BLOCKED : PERSON_PENDING);
    }

    /**
     * The service identity the call comes from (the token's subject, when it's one) must be neither blocked nor waiting
     * for an administrator's approval, as on {@code /mcp}, with that door's words and record (M1 review: this door
     * didn't look at a service identity's status at all).
     */
    public void requireActiveServiceIdentity(String subject, String clientId, String sessionId) {
        refuseServiceIdentity(subject, clientId, sessionId, true);
    }

    /**
     * A list, as on {@code /mcp}: refused only when the service identity is blocked. One waiting for an administrator's
     * approval may see the agent's own tools, prompts and resources, but every use of them is refused
     * ({@link #requireActiveServiceIdentity}).
     */
    public void requireUnblockedServiceIdentity(String subject, String clientId, String sessionId) {
        refuseServiceIdentity(subject, clientId, sessionId, false);
    }

    private void refuseServiceIdentity(String subject, String clientId, String sessionId, boolean pendingToo) {
        if (subject == null) {
            return;
        }
        String status = registry.getNhiStatus(subject);
        boolean blocked = "BLOCKED".equals(status);
        if (!blocked && !(pendingToo && "PENDING".equals(status))) {
            return;
        }
        String who = clientId != null ? clientId : subject;
        log.warn("Stateless request rejected — service identity '{}' is {} (session={})", who, status, sessionId);
        record(() -> audit.auditNhiConnectionRejected(sessionId, null, who, clientId, subject, clientId, METHOD,
                "Service identity '" + who + "' is " + (blocked ? "BLOCKED" : "PENDING admin approval"),
                blocked ? GatewayErrorCode.NHI_BLOCKED : GatewayErrorCode.NHI_PENDING_APPROVAL, null));
        throw new AgentRegistryService.AgentBlockedException(blocked
                ? "Service identity '" + who + "' has been blocked by an administrator."
                        + " Contact your gateway administrator to request access restoration."
                : "Service identity '" + who + "' is pending admin approval. An administrator must approve this"
                        + " identity before it can execute operations through this gateway.");
    }

    /** The agent a token is bound to ({@code cnf.workload_id}), or {@code null} when it isn't bound. */
    static String boundWorkloadId(Map<String, Object> rawClaims) {
        if (rawClaims != null && rawClaims.get("cnf") instanceof Map<?, ?> cnf
                && cnf.get("workload_id") instanceof String w && !w.isBlank()) {
            return w;
        }
        return null;
    }

    /** A failed record never turns a refusal into an error. */
    private static void record(Runnable write) {
        try {
            write.run();
        } catch (RuntimeException e) {
            log.warn("Stateless door: a refusal couldn't be recorded ({})", e.getClass().getSimpleName());
        }
    }

    /** A header's value from the request's captured headers, whatever case its name was sent in. */
    private static String header(Object headers, String name) {
        if (headers instanceof Map<?, ?> h) {
            for (Map.Entry<?, ?> e : h.entrySet()) {
                if (e.getKey() instanceof String k && k.equalsIgnoreCase(name) && e.getValue() instanceof String v) {
                    return v;
                }
            }
        }
        return null;
    }
}
