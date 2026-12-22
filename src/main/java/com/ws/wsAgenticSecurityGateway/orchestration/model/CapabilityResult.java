package com.ws.wsAgenticSecurityGateway.orchestration.model;

import java.util.Map;

/**
 * The protocol-neutral result of a governed capability invocation. The spine dispatches through the
 * {@code ProtocolAdapter}, which returns one of these; the spine audits and returns it without knowing the
 * protocol, and the protocol's inbound facade maps {@link #payload()} back to its own wire type — for MCP:
 * {@code CallToolResult} / {@code GetPromptResult} / {@code ReadResourceResult}; for A2A: its own shape.
 *
 * <p>This is the keystone of the spine/adapter seam: it is what lets {@code HopOrchestrator} return a result
 * without referencing any protocol's SDK types. The {@link #payload()} is opaque to the spine — only the
 * matching adapter and facade understand it.
 *
 * @param error     a tool-style error result (surfaced by the facade as {@code isError=true}); prompt and
 *                  resource errors propagate as exceptions instead and never reach here
 * @param summary   first text content (truncated) — neutral audit / in-flight summary, or the error message
 * @param itemCount number of content/result items (in-flight display + logging)
 * @param itemTypes comma-joined content kinds (e.g. {@code "TEXT,IMAGE"}) for in-flight display
 * @param payload   the adapter's wire-specific result; opaque to the spine, mapped by the inbound facade
 * @param fullText  the FULL, untruncated response text for egress post-processing (classifier input only —
 *                  never surfaced on any wire response); {@code ""} for errors. For an MCP tool it is the whole
 *                  answer as McpResultText reads it, its own error text included. Also returned to the person for a
 *                  call they approved (intent-authZ piece 9), never to an agent
 * @param downstreamFailed a successful result in which the server or agent itself reported a failure (an MCP tool's
 *                  {@code isError}, an A2A task that ended failed, rejected or canceled). The person's step list shows
 *                  it as failed (intent-authZ piece 13), and an MCP tool's own error reaches the agent flagged as an
 *                  error (M2 Stage 6)
 * @param structured the tool's structured result (an MCP tool's {@code structuredContent}), passed on to the agent
 *                  as it came; null when there is none
 * @param interruption build order step 88: another agent's task that stopped partway for the person, or null
 */
public record CapabilityResult(boolean error, String summary, int itemCount, String itemTypes, Object payload,
                               String fullText, boolean downstreamFailed, Map<String, Object> structured,
                               Interruption interruption) {

    /**
     * Build order step 88: another agent's task that stopped partway because it needs more information or a sign-in
     * from the person (A2A input-required or auth-required), which the next message on the same task continues.
     *
     * @param taskId    the other agent's task, as it named it
     * @param contextId the conversation the task belongs to, as the other agent named it, or null
     * @param said      what the other agent said, as the outgoing check read it
     * @param signIn    whether it asked for a sign-in (else for more information)
     */
    public record Interruption(String taskId, String contextId, String said, boolean signIn) {
    }

    /** A result with its structured part, and no task stopped partway. */
    public CapabilityResult(boolean error, String summary, int itemCount, String itemTypes, Object payload,
                            String fullText, boolean downstreamFailed, Map<String, Object> structured) {
        this(error, summary, itemCount, itemTypes, payload, fullText, downstreamFailed, structured, null);
    }

    /** A result with no structured part. */
    public CapabilityResult(boolean error, String summary, int itemCount, String itemTypes, Object payload,
                            String fullText, boolean downstreamFailed) {
        this(error, summary, itemCount, itemTypes, payload, fullText, downstreamFailed, null);
    }

    /** A result with no failure reported by the server or agent itself, and no structured part. */
    public CapabilityResult(boolean error, String summary, int itemCount, String itemTypes, Object payload,
                            String fullText) {
        this(error, summary, itemCount, itemTypes, payload, fullText, false, null);
    }

    /** This result, marked as one where the server or agent itself reported a failure (when {@code failed}). */
    public CapabilityResult withDownstreamFailed(boolean failed) {
        return failed == downstreamFailed ? this
                : new CapabilityResult(error, summary, itemCount, itemTypes, payload, fullText, failed, structured,
                interruption);
    }

    /** This result, carrying the tool's structured part (null for none). */
    public CapabilityResult withStructured(Map<String, Object> structuredPart) {
        return structuredPart == structured ? this
                : new CapabilityResult(error, summary, itemCount, itemTypes, payload, fullText, downstreamFailed,
                structuredPart, interruption);
    }

    /** Build order step 88: this result, as another agent's task that stopped partway (null for none). */
    public CapabilityResult withInterruption(Interruption stopped) {
        return stopped == interruption ? this
                : new CapabilityResult(error, summary, itemCount, itemTypes, payload, fullText, downstreamFailed,
                structured, stopped);
    }

    /** A successful result carrying the adapter's wire payload plus neutral audit/in-flight metadata. */
    public static CapabilityResult ok(Object payload, String summary, int itemCount, String itemTypes) {
        return ok(payload, summary, summary, itemCount, itemTypes);
    }

    /**
     * A successful result that also carries the FULL, untruncated response text for egress post-processing.
     * {@code summary} stays the short (≤2000-char) audit/in-flight string; {@code fullText} is the complete text
     * the classifier scans off the hot path — text only, never the wire payload, and never surfaced on the wire.
     */
    public static CapabilityResult ok(Object payload, String summary, String fullText,
                                      int itemCount, String itemTypes) {
        return new CapabilityResult(false, summary != null ? summary : "", itemCount,
                itemTypes != null ? itemTypes : "", payload, fullText != null ? fullText : "");
    }

    /** An error result carrying the message; the inbound facade renders it into its protocol's error shape. */
    public static CapabilityResult error(String message) {
        return new CapabilityResult(true, message != null ? message : "", 0, "", null, "");
    }

    /** The gateway's own refusals a client is told apart from others (its payload says which; never on the wire). */
    public enum Refusal {
        /** The step's decision record couldn't be saved first, so nothing was sent (build order step 56). */
        RECORD_NOT_SAVED
    }

    /** The gateway's refusal of a step whose decision record couldn't be saved first (build order step 56). */
    public static CapabilityResult notRecorded(String message) {
        return new CapabilityResult(true, message != null ? message : "", 0, "", Refusal.RECORD_NOT_SAVED, "");
    }

    /**
     * Build order step 87: work handed to another agent that waits for the person, with the hold it waits on, which is
     * the asking agent's task at its door. An error, as nothing ran; never on the wire as such.
     */
    public record Waiting(java.util.UUID holdId, String message) {
    }

    /**
     * Build order step 87: a handover waiting for the person on the hold given: the summary as any refusal's, and the
     * plain message the asking agent is told.
     */
    public static CapabilityResult waiting(String summary, java.util.UUID holdId, String message) {
        return new CapabilityResult(true, summary != null ? summary : "", 0, "", new Waiting(holdId, message), "");
    }

    /** The hold a handover waits on for the person (build order step 87), or null for any other result. */
    public java.util.UUID waitingOn() {
        return error && payload instanceof Waiting w ? w.holdId() : null;
    }

    /** What the asking agent is told about a handover waiting for the person (build order step 87), or null. */
    public String waitingMessage() {
        return error && payload instanceof Waiting w ? w.message() : null;
    }

    /** Whether this is the gateway's refusal of a step whose decision record couldn't be saved (build order step 56). */
    public boolean recordNotSaved() {
        return error && payload == Refusal.RECORD_NOT_SAVED;
    }
}
