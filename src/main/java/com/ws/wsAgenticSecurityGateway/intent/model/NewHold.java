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
 * @param addKey         for an ADD hold (build order step 69): the value's keyed identity in its request
 * @param addValueJson   for an ADD hold: the value, canonical JSON (stored encrypted)
 * @param addNeeds       for an ADD hold that carries a call: the identities of every value the call needs, sorted;
 *                       empty otherwise
 * @param earlier        the values from earlier messages the held step uses and the one its card asks the person to
 *                       pick (build order step 113), or null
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
        String traceIdHint,
        String addKey,
        String addValueJson,
        List<String> addNeeds,
        String workload,
        List<com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.Retype> retypes,
        EarlierUse earlier) {

    public NewHold {
        retypes = retypes == null ? List.of() : List.copyOf(retypes);
    }

    /** A hold whose step uses no value from an earlier message: every hold before build order step 113. */
    public NewHold(String tenant, UUID taskId, String taskS256, String ownerSub, String ownerIdp, HoldKind kind,
                   HoldCard card, List<String> asks, List<String> askedBy, String capabilityType, String publicName,
                   String serverName, String originalName, String protocol, String actorKey, String agentId,
                   String sessionId, boolean ownCredentials, String callMac, String argsJson, String pdpRequestJson,
                   HoldEnvelope.Flags flags, HoldEnvelope.Label label, String retypeArg, String reason,
                   String correlationId, String traceIdHint, String addKey, String addValueJson,
                   List<String> addNeeds, String workload,
                   List<com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.Retype> retypes) {
        this(tenant, taskId, taskS256, ownerSub, ownerIdp, kind, card, asks, askedBy, capabilityType, publicName,
                serverName, originalName, protocol, actorKey, agentId, sessionId, ownCredentials, callMac, argsJson,
                pdpRequestJson, flags, label, retypeArg, reason, correlationId, traceIdHint, addKey, addValueJson,
                addNeeds, workload, retypes, null);
    }

    /**
     * A hold that records no verified identity of the asking agent and no value to type again: every hold before
     * build order step 87.
     */
    public NewHold(String tenant, UUID taskId, String taskS256, String ownerSub, String ownerIdp, HoldKind kind,
                   HoldCard card, List<String> asks, List<String> askedBy, String capabilityType, String publicName,
                   String serverName, String originalName, String protocol, String actorKey, String agentId,
                   String sessionId, boolean ownCredentials, String callMac, String argsJson, String pdpRequestJson,
                   HoldEnvelope.Flags flags, HoldEnvelope.Label label, String retypeArg, String reason,
                   String correlationId, String traceIdHint, String addKey, String addValueJson,
                   List<String> addNeeds) {
        this(tenant, taskId, taskS256, ownerSub, ownerIdp, kind, card, asks, askedBy, capabilityType, publicName,
                serverName, originalName, protocol, actorKey, agentId, sessionId, ownCredentials, callMac, argsJson,
                pdpRequestJson, flags, label, retypeArg, reason, correlationId, traceIdHint, addKey, addValueJson,
                addNeeds, null, List.of(), null);
    }

    /** A hold that isn't a value to add: every hold before build order step 69, and every CALL and BUDGET hold. */
    public NewHold(String tenant, UUID taskId, String taskS256, String ownerSub, String ownerIdp, HoldKind kind,
                   HoldCard card, List<String> asks, List<String> askedBy, String capabilityType, String publicName,
                   String serverName, String originalName, String protocol, String actorKey, String agentId,
                   String sessionId, boolean ownCredentials, String callMac, String argsJson, String pdpRequestJson,
                   HoldEnvelope.Flags flags, HoldEnvelope.Label label, String retypeArg, String reason,
                   String correlationId, String traceIdHint) {
        this(tenant, taskId, taskS256, ownerSub, ownerIdp, kind, card, asks, askedBy, capabilityType, publicName,
                serverName, originalName, protocol, actorKey, agentId, sessionId, ownCredentials, callMac, argsJson,
                pdpRequestJson, flags, label, retypeArg, reason, correlationId, traceIdHint, null, null, null, null,
                List.of(), null);
    }

    /**
     * Whether this hold carries an exact call (and its encrypted copies). An ADD hold's call has no identity, only
     * its copies ({@link #hasAddCall()}).
     */
    public boolean hasCall() {
        return callMac != null;
    }

    /** Whether this is a value to add (build order step 69). */
    public boolean hasAdd() {
        return addKey != null;
    }

    /** Whether this value to add carries the waiting call of the step that asked for it. */
    public boolean hasAddCall() {
        return hasAdd() && argsJson != null;
    }
}
