package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService.AuditIdentityContext;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * The checks the side doors share with the session door ({@code /mcp}), in every state: the stateless MCP door
 * (intent-authZ MVP piece 14; M0b step 5) and the agent-to-agent door (build order step 48, engine plan M6: the same
 * person and revocation checks at every door, NIST SP 800-207). A {@link Door} names the door in the log and the
 * records:
 * <ul>
 *   <li><b>Pass</b> ({@link #requirePass}): a gateway pass an administrator revoked is refused;</li>
 *   <li><b>Sender</b> ({@link #requireBoundPresenter}): a token bound to one agent ({@code cnf.workload_id}) counts only
 *       when presented with that agent's own verified credential, so a stolen pass is useless on this door too;</li>
 *   <li><b>Person</b> ({@link #requireActivePerson}): a blocked person, or one waiting for an administrator's approval,
 *       is refused.</li>
 *   <li><b>Service identity</b> ({@link #requireActiveServiceIdentity}): a blocked one, or one waiting for an
 *       administrator's approval, is refused, in the session door's words (M1 review).</li>
 * </ul>
 * The tenant comes from the sign-in on every door and in every state (TenantResolver, M0b step 4), so it isn't checked
 * here. They don't depend on the intent state: they check who is calling, not what was asked. A refusal throws
 * {@link AgentRegistryService.AgentBlockedException} with its words and its own code, which the door answers with
 * (its blocked-at-the-door answer, never a generic error).
 */
@Slf4j
@Component
public class DoorChecks {

    /** A door, as its log lines and records name it: the protocol method, the transport and the protocol. */
    public record Door(String method, String transport, String protocol) {
    }

    /** The stateless MCP door. */
    public static final Door STATELESS = new Door("stateless/mcp", "HTTP-STATELESS",
            GatewayAuditService.PROTOCOL_MCP);
    /** The agent-to-agent door: its one method, message/send, recorded as A2A. */
    public static final Door AGENT = new Door("message/send", "A2A", GatewayAuditService.PROTOCOL_A2A);

    static final String METHOD = STATELESS.method();
    static final String TRANSPORT = STATELESS.transport();
    static final String NOT_THE_BOUND_AGENT = "This delegation can only be used by the agent it was issued to, "
            + "presented with that agent's own credential.";
    /**
     * What every door answers when it refuses who is asking for the person or the pass (Step 48): the same words at the
     * tool door, the second tool door and the agents' door, naming no account, no identifier and no administrator's
     * note, so an agent acting for the person can't read them as its own account.
     */
    public static final String PERSON_BLOCKED = "The person this request acts for has been blocked by an administrator.";
    /** See {@link #PERSON_BLOCKED}. */
    public static final String PERSON_PENDING =
            "The person this request acts for is waiting for an administrator's approval.";
    /** See {@link #PERSON_BLOCKED}. */
    public static final String PASS_REVOKED = "This delegation has been revoked by an administrator.";

    private final AgentAssertionVerifier verifier;
    private final AgentRegistryService registry;
    private final GatewayAuditService audit;
    private final StsRevocationService revocations;

    public DoorChecks(AgentAssertionVerifier verifier, AgentRegistryService registry,
                      GatewayAuditService audit, StsRevocationService revocations) {
        this.verifier = verifier;
        this.registry = registry;
        this.audit = audit;
        this.revocations = revocations;
        log.info("Door checks loaded: the pass, its sender, the person and the service identity are checked on every "
                + "call to the side doors");
    }

    /**
     * The pass the call presents ({@code jti}) must not be one an administrator revoked, as on {@code /mcp}. A call
     * without one, or before the revocation list is available, passes: the tenant and sign-in checks already ran.
     *
     * @param agent the calling agent, for the record
     */
    public void requirePass(String jti, Door door, String requestId, String agent, AuditIdentityContext sender) {
        if (jti == null || revocations == null || !revocations.isRevoked(jti)) {
            return;
        }
        log.warn("{} request rejected — revoked pass (agent={})", door.transport(), agent);
        record(() -> audit.auditAgentConnectionRejected(null, requestId, agent, null, door.method(),
                door.transport(), "An administrator revoked this pass", GatewayErrorCode.TOKEN_REVOKED, sender));
        throw new AgentRegistryService.AgentBlockedException(PASS_REVOKED, GatewayErrorCode.TOKEN_REVOKED);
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
        throw new AgentRegistryService.AgentBlockedException(NOT_THE_BOUND_AGENT,
                GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION);
    }

    /**
     * The person the call acts for (the token's subject: on a gateway token, the person at the root of the chain) must
     * be neither blocked nor waiting for an administrator's approval, as on {@code /mcp}.
     */
    public void requireActivePerson(String subject, String displayName, String sessionId, String clientId) {
        refusePerson(subject, displayName, STATELESS, sessionId, null, clientId, null, true);
    }

    /**
     * At another door: the person the call acts for must be neither blocked nor waiting for an administrator's
     * approval, recorded under {@code door} with the call's sender.
     *
     * @param agent the calling agent, for the record
     */
    public void requireActivePerson(String subject, String displayName, Door door, String requestId, String agent,
                                    AuditIdentityContext sender) {
        refusePerson(subject, displayName, door, null, requestId, agent, sender, true);
    }

    /**
     * A list (M1), as on {@code /mcp}: refused only when the person it's for is blocked. A person waiting for an
     * administrator's approval may see the agent's own tools, prompts and resources, but every use of them is refused
     * ({@link #requireActivePerson}).
     */
    public void requireUnblockedPerson(String subject, String displayName, String sessionId, String clientId) {
        refusePerson(subject, displayName, STATELESS, sessionId, null, clientId, null, false);
    }

    private void refusePerson(String subject, String displayName, Door door, String sessionId, String requestId,
                              String agent, AuditIdentityContext sender, boolean pendingToo) {
        if (subject == null) {
            return;
        }
        String status = registry.getHumanStatus(subject);
        boolean blocked = "BLOCKED".equals(status);
        if (!blocked && !(pendingToo && "PENDING".equals(status))) {
            return;
        }
        String who = displayName != null ? displayName : subject;
        GatewayErrorCode code = blocked ? GatewayErrorCode.HUMAN_BLOCKED : GatewayErrorCode.HUMAN_PENDING_APPROVAL;
        log.warn("{} request rejected — person '{}' is {} (session={})", door.transport(), who, status, sessionId);
        record(() -> audit.auditHumanConnectionRejected(sessionId, requestId, who, subject, agent, door.method(),
                "Human user '" + who + "' is " + (blocked ? "BLOCKED" : "PENDING admin approval"), code, sender,
                door.protocol()));
        throw new AgentRegistryService.AgentBlockedException(blocked ? PERSON_BLOCKED : PERSON_PENDING, code);
    }

    /**
     * The service identity the call comes from (the token's subject, when it's one) must be neither blocked nor waiting
     * for an administrator's approval, as on {@code /mcp}, with that door's words and record (M1 review: this door
     * didn't look at a service identity's status at all).
     */
    public void requireActiveServiceIdentity(String subject, String clientId, String sessionId) {
        refuseServiceIdentity(subject, clientId, STATELESS, sessionId, null, clientId, null, true);
    }

    /**
     * At another door: the service identity the call comes from must be neither blocked nor waiting for an
     * administrator's approval, recorded under {@code door} with the call's sender.
     *
     * @param agent the calling agent, for the record
     */
    public void requireActiveServiceIdentity(String subject, String clientId, Door door, String requestId,
                                             String agent, AuditIdentityContext sender) {
        refuseServiceIdentity(subject, clientId, door, null, requestId, agent, sender, true);
    }

    /**
     * A list, as on {@code /mcp}: refused only when the service identity is blocked. One waiting for an administrator's
     * approval may see the agent's own tools, prompts and resources, but every use of them is refused
     * ({@link #requireActiveServiceIdentity}).
     */
    public void requireUnblockedServiceIdentity(String subject, String clientId, String sessionId) {
        refuseServiceIdentity(subject, clientId, STATELESS, sessionId, null, clientId, null, false);
    }

    private void refuseServiceIdentity(String subject, String clientId, Door door, String sessionId, String requestId,
                                       String agent, AuditIdentityContext sender, boolean pendingToo) {
        if (subject == null) {
            return;
        }
        String status = registry.getNhiStatus(subject);
        boolean blocked = "BLOCKED".equals(status);
        if (!blocked && !(pendingToo && "PENDING".equals(status))) {
            return;
        }
        String who = clientId != null ? clientId : subject;
        GatewayErrorCode code = blocked ? GatewayErrorCode.NHI_BLOCKED : GatewayErrorCode.NHI_PENDING_APPROVAL;
        log.warn("{} request rejected — service identity '{}' is {} (session={})", door.transport(), who, status,
                sessionId);
        record(() -> audit.auditNhiConnectionRejected(sessionId, requestId, who, clientId, subject, agent,
                door.method(), "Service identity '" + who + "' is " + (blocked ? "BLOCKED" : "PENDING admin approval"),
                code, sender, door.protocol()));
        throw new AgentRegistryService.AgentBlockedException(blocked
                ? "Service identity '" + who + "' has been blocked by an administrator."
                        + " Contact your gateway administrator to request access restoration."
                : "Service identity '" + who + "' is pending admin approval. An administrator must approve this"
                        + " identity before it can execute operations through this gateway.", code);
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
            log.warn("Door checks: a refusal couldn't be recorded ({})", e.getClass().getSimpleName());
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
