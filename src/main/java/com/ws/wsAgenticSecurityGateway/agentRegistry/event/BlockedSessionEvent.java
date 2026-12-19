package com.ws.wsAgenticSecurityGateway.agentRegistry.event;

import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;

/**
 * A live session an administrator's action has ended: its agent, person or service identity was blocked, or its agent
 * removed. {@code code} is what the door answers and records for anything still sent on it (Step 51: every such
 * session's requests had been refused as a blocked agent's).
 */
public record BlockedSessionEvent(
        String sessionId,
        String identityType,
        String identityName,
        GatewayErrorCode code
) {
    /** A session ended because its {@code identityType} (AGENT, HUMAN or NHI) was blocked. */
    public BlockedSessionEvent(String sessionId, String identityType, String identityName) {
        this(sessionId, identityType, identityName, blockedCode(identityType));
    }

    private static GatewayErrorCode blockedCode(String identityType) {
        if ("HUMAN".equals(identityType)) {
            return GatewayErrorCode.HUMAN_BLOCKED;
        }
        return "NHI".equals(identityType) ? GatewayErrorCode.NHI_BLOCKED : GatewayErrorCode.AGENT_BLOCKED;
    }
}
