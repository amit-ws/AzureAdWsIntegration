package com.ws.wsAgenticSecurityGateway.orchestration.model;

import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;

import java.util.List;
import java.util.UUID;

/**
 * A held tool call the person approved (intent-authZ MVP, piece 9), as the run sees it: every field comes from the
 * verified hold (its sealed bytes and the encrypted copies they bind), never from the caller of the approval API.
 *
 * @param holdId            the hold
 * @param tenant            the task's tenant
 * @param taskRef           the task the hold belongs to (sealed into the run's delegation token)
 * @param publicName        the tool, as the agent called it
 * @param server            the server it was held for
 * @param original          the tool's name on that server
 * @param protocol          the protocol it was held for
 * @param agentId           the agent that asked for it
 * @param agentSessionId    that agent's session when it asked (for the records; never used for credentials)
 * @param chain             the delegation chain the held step was decided with (root first)
 * @param request           the policy request the held step was decided with (re-checked before the run)
 * @param askedBy           the approval rules that asked, sorted (the only rules the re-check may find asking)
 * @param traceId           the held step's trace id, or null
 * @param heldCorrelationId the held step's correlation id, or null
 * @param runId             the run (the person's request) the held step belongs to, or null when it isn't known
 * @param door              the app id of the door the person's request came through (build order step 44), from the
 *                          verified task, or null when it came through none
 */
public record ApprovedCall(UUID holdId, String tenant, TaskRef taskRef, String publicName, String server,
                           String original, String protocol, UUID agentId, String agentSessionId, ActChain chain,
                           PolicyEvaluationRequest request, List<String> askedBy, String traceId,
                           String heldCorrelationId, UUID runId, String door) {

    /** A call whose door isn't known. */
    public ApprovedCall(UUID holdId, String tenant, TaskRef taskRef, String publicName, String server,
                        String original, String protocol, UUID agentId, String agentSessionId, ActChain chain,
                        PolicyEvaluationRequest request, List<String> askedBy, String traceId,
                        String heldCorrelationId, UUID runId) {
        this(holdId, tenant, taskRef, publicName, server, original, protocol, agentId, agentSessionId, chain, request,
                askedBy, traceId, heldCorrelationId, runId, null);
    }

    /** A call whose run isn't known. */
    public ApprovedCall(UUID holdId, String tenant, TaskRef taskRef, String publicName, String server,
                        String original, String protocol, UUID agentId, String agentSessionId, ActChain chain,
                        PolicyEvaluationRequest request, List<String> askedBy, String traceId,
                        String heldCorrelationId) {
        this(holdId, tenant, taskRef, publicName, server, original, protocol, agentId, agentSessionId, chain, request,
                askedBy, traceId, heldCorrelationId, null, null);
    }
}
