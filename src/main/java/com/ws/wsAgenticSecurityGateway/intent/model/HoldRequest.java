package com.ws.wsAgenticSecurityGateway.intent.model;

import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;

import java.util.UUID;

/**
 * A step at a decision point, with everything that point knows about it (intent-authZ MVP, piece 8): either one the
 * policy check answered "ask a person" for, or (for a tool) one it allowed, which is still checked against the
 * person's earlier answers about the same call.
 *
 * @param protocol       the capability's protocol from the registry (the hop's own is set only after the decision)
 * @param ownCredentials whether the agent's session carries its own credentials for the server
 * @param inputSchema    the tool's registered input schema (JSON), or null: a call's identity uses only the inputs
 *                       it declares
 */
public record HoldRequest(
        Hop hop,
        ActChain chain,
        String tenant,
        String protocol,
        UUID agentId,
        String sessionId,
        String correlationId,
        String clientName,
        PolicyEvaluationRequest pdpRequest,
        PolicyEvaluationResult pdpResult,
        int seq,
        boolean ownCredentials,
        String inputSchema) {
}
