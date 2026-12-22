package com.ws.wsAgenticSecurityGateway.audit.error;

import lombok.Getter;

/**
 * The codes the gateway answers with and records. Each has its protocol message and, for the people who read the
 * records, a short label in plain words (Step 51: the Audit page names and filters a refusal by its real reason).
 */
@Getter
public enum GatewayErrorCode {

    PARSE_ERROR(-32700, "Parse error", "Unreadable request"),
    INVALID_REQUEST(-32600, "Invalid request", "Invalid request"),
    METHOD_NOT_FOUND(-32601, "Method not found", "Unknown method"),
    INVALID_PARAMS(-32602, "Invalid params", "Invalid inputs"),
    INTERNAL_ERROR(-32603, "Internal error", "Gateway error"),

    SERVER_NOT_INITIALIZED(-32002, "Server not initialized", "Session not started"),
    /** Also the code the session door has always answered a session's own refusals with (ended, another sign-in). */
    REQUEST_TIMEOUT(-32001, "Request timed out", "Session ended or opened by another sign-in"),

    CAPABILITY_NOT_FOUND(-33001, "Capability not found in registry", "Tool or skill not found"),
    SERVER_UNAVAILABLE(-33002, "Enterprise MCP server unavailable", "Tool server unavailable"),
    PDP_DENIED(-33003, "Policy decision: access denied", "Denied by policy"),
    ORCHESTRATION_FAILURE(-33004, "Orchestration routing failure", "Couldn't be routed"),
    REGISTRY_ERROR(-33005, "Capability registry error", "Not registered with the gateway"),
    TRANSPORT_ERROR(-33006, "Transport layer error", "Connection problem"),
    AGENT_BLOCKED(-33007, "Agent is blocked by admin", "Agent blocked"),
    CAPABILITY_NOT_ALLOWED(-33008, "Capability not permitted for this agent", "Not in the agent's profile"),
    HUMAN_BLOCKED(-33009, "Human user is blocked by admin", "Person blocked"),
    NHI_BLOCKED(-33010, "Service identity is blocked by admin", "Service identity blocked"),
    AGENT_PENDING_APPROVAL(-33011, "Agent is pending admin approval", "Agent waiting for approval"),
    AGENT_DEPROVISIONED(-33012, "Agent has been deprovisioned by admin", "Agent removed"),
    HUMAN_PENDING_APPROVAL(-33013, "Human user is pending admin approval", "Person waiting for approval"),
    NHI_PENDING_APPROVAL(-33014, "Service identity is pending admin approval",
            "Service identity waiting for approval"),
    TOKEN_REVOKED(-33015, "Delegation token or session has been revoked by admin", "Revoked pass"),
    SENDER_CONSTRAINT_VIOLATION(-33016, "Delegation token is bound to a different agent — presenter identity does not match its cnf",
            "Pass bound to another agent"),
    TENANT_MISMATCH(-33017, "This sign-in doesn't match the tenant the request names.", "Sign-in of another tenant"),
    TENANT_UNKNOWN(-33018, "The gateway doesn't know which tenant this sign-in belongs to.",
            "Sign-in of no known tenant"),
    SIGN_IN_NAMES_NO_ONE(-33019, "This sign-in doesn't say who it is, so the gateway can't open a session for it.",
            "Sign-in names no one"),
    APPROVAL_REQUIRED(-33020, "Waiting for approval", "Waiting for approval"),
    /** The protocol doors turn a request away while the gateway is starting, or after it stopped taking requests. */
    GATEWAY_NOT_READY(-33021, "The gateway isn't taking requests yet", "Gateway starting"),
    SESSION_NOT_OPENED(-33022, "The gateway couldn't open the session", "Session couldn't be opened"),
    /** A skill whose agent's card hasn't been read yet (the gateway tries again by itself; Step 40). */
    AGENT_CARD_NOT_READ(-33023, "The gateway hasn't read this agent's card yet", "Agent not read yet"),
    /** A skill whose agent's card failed its signature check (Step 40). */
    AGENT_CARD_SIGNATURE_BAD(-33024, "This agent's card failed its signature check, so its skills are blocked",
            "Card signature bad"),
    /**
     * A step the gateway didn't run because its decision record couldn't be saved first (build order step 56): nothing
     * was sent, and the same step can be sent again once records are being saved.
     */
    RECORD_NOT_SAVED(-33025, "The gateway couldn't save its record of this step, so it didn't run it",
            "Record not saved"),
    /**
     * Build order step 96: the tool ran, but its answer didn't match the shape the tool declares (or left out its
     * structured part), so the gateway withheld it from the agent. The detail says which, and that it ran.
     */
    ANSWER_WITHHELD(-33026, "The tool's answer was withheld", "Answer withheld");

    private final int code;
    private final String message;
    /** What the code means, in plain words, for the people who read the records (Step 51). */
    private final String label;

    GatewayErrorCode(int code, String message, String label) {
        this.code = code;
        this.message = message;
        this.label = label;
    }

    /** The code with this number, or {@code null} when the gateway has none. */
    public static GatewayErrorCode byCode(int code) {
        for (GatewayErrorCode c : values()) {
            if (c.code == code) {
                return c;
            }
        }
        return null;
    }
}
