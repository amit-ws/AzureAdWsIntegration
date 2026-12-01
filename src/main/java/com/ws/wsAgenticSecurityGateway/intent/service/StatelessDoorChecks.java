package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.IntentEnabledCondition;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Conditional;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * The stateless MCP door's checks while intent is on (intent-authZ MVP, piece 14), so an agent's step there is treated
 * like one on the session door ({@code /mcp}):
 * <ul>
 *   <li><b>Tenant</b> ({@link #sealedTenant}): a token the gateway issued takes its tenant from its signed
 *       {@code ws_tenant}, so the sealed task is read for the right tenant (the header still wins, as on {@code /mcp});</li>
 *   <li><b>Sender</b> ({@link #requireBoundPresenter}): a token bound to one agent ({@code cnf.workload_id}) counts only
 *       when presented with that agent's own verified credential, so a stolen pass is useless on this door too;</li>
 *   <li><b>Person</b> ({@link #requireActivePerson}): a blocked person, or one waiting for an administrator's approval,
 *       is refused.</li>
 * </ul>
 * The tenant and sender checks ship together: taking the tenant from the token without the sender check would let a
 * stolen pass run steps with no header at all. The bean exists only while intent is on; with it off, the door works
 * exactly as before. A refusal is the door's existing blocked-at-the-door answer, never a generic error.
 */
@Slf4j
@Component
@Conditional(IntentEnabledCondition.class)
public class StatelessDoorChecks {

    static final String METHOD = "stateless/mcp";
    static final String TRANSPORT = "HTTP-STATELESS";
    static final String NOT_THE_BOUND_AGENT = "This delegation can only be used by the agent it was issued to, "
            + "presented with that agent's own credential.";
    static final String PERSON_BLOCKED = "The person this request acts for has been blocked by an administrator.";
    static final String PERSON_PENDING = "The person this request acts for is waiting for an administrator's approval.";

    private final StsJwtDecoder sts;
    private final AgentAssertionVerifier verifier;
    private final AgentRegistryService registry;
    private final GatewayAuditService audit;

    public StatelessDoorChecks(StsJwtDecoder sts, AgentAssertionVerifier verifier, AgentRegistryService registry,
                               GatewayAuditService audit) {
        this.sts = sts;
        this.verifier = verifier;
        this.registry = registry;
        this.audit = audit;
        log.info("Task checks are on: the stateless tool door reads a gateway token's own tenant and checks its sender "
                + "and person");
    }

    /**
     * The tenant of a token the gateway issued: its signed {@code ws_tenant}, only when it names the same tenant as the
     * token's issuer (whose keys verified it). {@code null} for any other token, so an identity provider's token never
     * chooses its tenant by claim here.
     */
    public String sealedTenant(String issuer, Map<String, Object> rawClaims) {
        if (issuer == null || rawClaims == null) {
            return null;
        }
        String issuerTenant = sts.tenantOf(issuer);
        if (issuerTenant == null) {
            return null;
        }
        Object claim = rawClaims.get("ws_tenant");
        return claim instanceof String s && !s.isBlank() && s.equals(issuerTenant) ? s : null;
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
                        + (presenterId != null ? presenterId : "none") + "'"));
        throw new AgentRegistryService.AgentBlockedException(NOT_THE_BOUND_AGENT);
    }

    /**
     * The person the call acts for (the token's subject: on a gateway token, the person at the root of the chain) must
     * be neither blocked nor waiting for an administrator's approval, as on {@code /mcp}.
     */
    public void requireActivePerson(String subject, String displayName, String sessionId, String clientId) {
        if (subject == null) {
            return;
        }
        String status = registry.getHumanStatus(subject);
        boolean blocked = "BLOCKED".equals(status);
        if (!blocked && !"PENDING".equals(status)) {
            return;
        }
        String who = displayName != null ? displayName : subject;
        log.warn("Stateless request rejected — person '{}' is {} (session={})", who, status, sessionId);
        record(() -> audit.auditHumanConnectionRejected(sessionId, null, who, subject, clientId, METHOD,
                "Human user '" + who + "' is " + (blocked ? "BLOCKED" : "PENDING admin approval")));
        throw new AgentRegistryService.AgentBlockedException(blocked ? PERSON_BLOCKED : PERSON_PENDING);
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
