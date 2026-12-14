package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.List;
import java.util.UUID;

/**
 * What to store for a new hold (intent-authZ MVP, piece 8). The call fields ({@code callMac}, {@code argsJson},
 * {@code pdpRequestJson}) are all present or all absent.
 *
 * @param callMac        the call's keyed identity fingerprint (see {@code HoldKeys})
 * @param argsJson       the exact arguments that would run, canonical JSON (stored encrypted)
 * @param pdpRequestJson the policy request the step was decided with, canonical JSON (stored encrypted)
 * @param askedBy        the ids of the approval rules that asked, sorted
 * @param ownCredentials whether the agent's session carried its own credentials for the server
 * @param label          the label the step was checked with, or null when none applied (build order step 35)
 */
public record NewHold(
        String tenant,
        UUID taskId,
        String taskS256,
        String ownerSub,
        String ownerIdp,
        HoldKind kind,
        HoldCard card,
        List<String> asks,
        List<String> askedBy,
        String capabilityType,
        String publicName,
        String serverName,
        String originalName,
        String protocol,
        String actorKey,
        String agentId,
        String sessionId,
        boolean ownCredentials,
        String callMac,
        String argsJson,
        String pdpRequestJson,
        HoldEnvelope.Flags flags,
        HoldEnvelope.Label label,
        String retypeArg,
        String reason,
        String correlationId,
        String traceIdHint) {

    /** Whether this hold carries an exact call (and its encrypted copies). */
    public boolean hasCall() {
        return callMac != null;
    }
}
