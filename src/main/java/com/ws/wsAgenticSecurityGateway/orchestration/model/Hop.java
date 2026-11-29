package com.ws.wsAgenticSecurityGateway.orchestration.model;

import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.SealOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;

import java.util.Map;

/**
 * The protocol-agnostic unit of work the orchestration spine operates on.
 *
 * <p>A {@code Hop} carries a protocol-neutral {@link RequestContext} as its request handle — each
 * protocol's inbound boundary builds one from its own request object (MCP from the exchange, A2A from
 * its request) — so the spine governs a hop without depending on any protocol SDK.
 *
 * <p>{@link #serverName} and {@link #originalName} are populated by the spine after the
 * capability-registry lookup via {@link #resolve(String, String)}.
 */
public final class Hop {

    private final CapabilityType capabilityType;
    private final String publicName;
    private final Map<String, Object> arguments; // tool / prompt args; null for resource
    private final String resourceUri;            // resource only; null otherwise
    private final RequestContext requestContext;

    private String serverName;   // resolved after registry lookup
    private String originalName; // resolved (tool/prompt name); resource uri for RESOURCE
    private String traceId;      // request-scoped umbrella id (whole journey); set by the spine in handle()
    private String protocol;     // which adapter handles this hop (MCP/A2A); set by the spine in handle()
    private volatile TaskRef taskRef;           // intent: the person's task for this hop; set by the front door, or
                                                // carried from a token the gateway issued (piece 6)
    private volatile WordsOutcome wordsOutcome; // intent: what the front door did with the person's words
    private volatile SealOutcome sealOutcome;   // intent: what was found sealed into the caller's token (piece 6)
    private volatile IntentReservation intentReservation; // intent: counts this step reserved (piece 7)
    private volatile boolean dispatched;        // the call was handed to the downstream server or agent
    private volatile boolean resultOk;          // ...and came back without an error

    public Hop(CapabilityType capabilityType,
               String publicName,
               Map<String, Object> arguments,
               String resourceUri,
               RequestContext requestContext) {
        this.capabilityType = capabilityType;
        this.publicName = publicName;
        this.arguments = arguments;
        this.resourceUri = resourceUri;
        this.requestContext = requestContext;
    }

    public CapabilityType capabilityType() { return capabilityType; }

    public String publicName() { return publicName; }

    public Map<String, Object> arguments() { return arguments; }

    public String resourceUri() { return resourceUri; }

    public RequestContext requestContext() { return requestContext; }

    public String serverName() { return serverName; }

    public String originalName() { return originalName; }

    public String traceId() { return traceId; }

    public String protocol() { return protocol; }

    /** The request-scoped trace id (umbrella over all legs); set by the spine at dispatch. */
    public void setTraceId(String traceId) { this.traceId = traceId; }

    /** The protocol handling this hop ({@code MCP}/{@code A2A}); set by the spine at dispatch. */
    public void setProtocol(String protocol) { this.protocol = protocol; }

    /** Set by the spine after the capability-registry lookup resolves the public name. */
    public void resolve(String serverName, String originalName) {
        this.serverName = serverName;
        this.originalName = originalName;
    }

    /**
     * Intent: the person's task for this hop, or null. Created or reused at the front door (the console's own call),
     * or carried from the task sealed into a token the gateway issued (an agent's call). Never both.
     */
    public TaskRef taskRef() { return taskRef; }

    /** Intent: what the front door did with the person's words on this hop, or null when intent is off. */
    public WordsOutcome wordsOutcome() { return wordsOutcome; }

    /** Intent: what was found sealed into the caller's token on this hop, or null when intent is off. */
    public SealOutcome sealOutcome() { return sealOutcome; }

    /** Set by the front door. */
    public void setTaskRef(TaskRef taskRef) { this.taskRef = taskRef; }

    /** Set by the front door. */
    public void setWordsOutcome(WordsOutcome wordsOutcome) { this.wordsOutcome = wordsOutcome; }

    /** Set by the front door. */
    public void setSealOutcome(SealOutcome sealOutcome) { this.sealOutcome = sealOutcome; }

    /** Intent: what this step reserved in its task's counters (piece 7), or null. */
    public IntentReservation intentReservation() { return intentReservation; }

    /** Set by the intent facts when this step is decided. */
    public void setIntentReservation(IntentReservation intentReservation) {
        this.intentReservation = intentReservation;
    }

    /** Whether the call was handed to the downstream server or agent (so its reserved counts stand). */
    public boolean dispatched() { return dispatched; }

    /** Set by the spine immediately before it hands the call downstream. */
    public void markDispatched() { this.dispatched = true; }

    /** Whether the call came back from downstream without an error. */
    public boolean resultOk() { return resultOk; }

    /** Set by the spine right after the downstream call returns. */
    public void markResultOk(boolean ok) { this.resultOk = ok; }
}
