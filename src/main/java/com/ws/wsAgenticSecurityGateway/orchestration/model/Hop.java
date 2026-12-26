package com.ws.wsAgenticSecurityGateway.orchestration.model;

import com.ws.wsAgenticSecurityGateway.intent.model.CarriedToken;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.SealOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer;
import com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.sts.model.ApprovalClaim;
import com.ws.wsAgenticSecurityGateway.sts.model.HandedClaim;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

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
    private static final Logger log = LoggerFactory.getLogger(Hop.class);

    private final CapabilityType capabilityType;
    private final String publicName;
    private final Map<String, Object> arguments; // tool / prompt args; null for resource
    private final String resourceUri;            // resource only: the address the caller read; null otherwise
    private final RequestContext requestContext;

    private String serverName;   // resolved after registry lookup
    private String originalName; // resolved (tool/prompt name); resource uri for RESOURCE, or its template
    private volatile Map<String, Object> addressValues; // resource read through a template: its parts (step 85)
    private volatile String addressRefusal;             // resource: why its address can't be read (step 85)
    private String traceId;      // request-scoped umbrella id (whole journey); set by the spine in handle()
    private String protocol;     // which adapter handles this hop (MCP/A2A); set by the spine in handle()
    private volatile TaskRef taskRef;           // intent: the person's task for this hop; set by the front door, or
                                                // carried from a token the gateway issued (piece 6)
    private volatile WordsOutcome wordsOutcome; // intent: what the front door did with the person's words
    private volatile SealOutcome sealOutcome;   // intent: what was found sealed into the caller's token (piece 6)
    private volatile CarriedToken carriedToken; // intent: the agent-bound token the request came on (step 73)
    private volatile IntentReservation intentReservation; // intent: counts this step reserved (piece 7)
    private volatile boolean dispatched;        // the call was handed to the downstream server or agent
    private volatile boolean resultOk;          // ...and came back without an error
    private volatile boolean downstreamFailed;  // ...but the server or agent itself reported a failure (piece 13)
    private volatile Map<String, Object> intentFacts; // intent: the facts this step was decided on (piece 13)
    private volatile Instant intentFactsAt;           // ...and when
    private volatile Wording intentWording;           // ...and the words of the door its request came through
    private volatile boolean policyRequested;         // the permission check's request was recorded for this step
    private volatile String policyDecision;           // the policy answer (ALLOW, DENY, REQUIRE_APPROVAL), piece 13
    private volatile String decidedBy;                // ...and the rule ids or basis that decided it
    private volatile HoldOutcome holdOutcome;         // intent: what an approval hold made of this step (piece 13)
    private volatile java.util.List<com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.Retype> retypes =
            java.util.List.of();                          // intent: the values its card asks to type again (step 87)
    private volatile boolean approvedRun;             // this is the one run of a call the person approved (piece 9)
    private volatile UUID finishes;                   // the request this step's turn finishes (build order step 71)
    private volatile KeptAnswer keptAnswer;           // the approved call's kept answer it got (build order step 71)
    private volatile String finishNote;               // step 106: the receiving agent's ran steps, told with its work
    private volatile boolean notSentAfterAll;         // handed on, but it failed before anything left the gateway
    private volatile boolean recordNotSaved;          // refused: its decision record couldn't be saved (step 56)
    private volatile String answerWithheld;           // step 96: why On withheld the tool's answer, or null
    private volatile List<String> heldValues = List.of(); // step 98: what a read whose answer waits was about
    private volatile boolean answerWouldBeWithheld;   // step 96: Watch only let through an answer On withholds
    private volatile boolean stoppedTheRequest;       // intent: settling this step stopped its request (M1)
    private volatile StepMode stepMode;               // intent: the state this step runs in, stamped once at its start
    private volatile UUID runId;                      // intent: the run (the person's request) this step belongs to
    private volatile RunOrigin runOrigin;             // ...and how the step found it
    private volatile boolean runFailed;               // the step's run couldn't be read or saved
    private volatile boolean runOffSeen;              // the run already took a step while task checks were off
    private volatile com.ws.wsAgenticSecurityGateway.intent.model.WouldHave wouldHave; // Watch only: On's answer
    private com.ws.wsAgenticSecurityGateway.intent.model.LabelRead labelRead; // the label read once for this step (M3)
    // a label in preview for this step's tool: the facts it would have had with that label (build order step 42)
    private final java.util.concurrent.atomic.AtomicReference<com.ws.wsAgenticSecurityGateway.intent.model.PreviewFacts> previewFacts =
            new java.util.concurrent.atomic.AtomicReference<>();
    private final java.util.concurrent.atomic.AtomicLong watchNanos = new java.util.concurrent.atomic.AtomicLong();
    private volatile com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope lapsedTask; // the step's task, if lapsed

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

    /**
     * The values the call gives the capability's inputs: a tool's, skill's or prompt's arguments; for a resource read
     * through a template, the value each part of its address has (build order step 85), and null for a plain one. A
     * resource read has no arguments of its own, so only its address speaks for it.
     */
    public Map<String, Object> arguments() {
        return capabilityType == CapabilityType.RESOURCE ? addressValues : arguments;
    }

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
    /**
     * Build order step 88: the next message on another agent's task that stopped partway: the task and its
     * conversation, as the other agent named them.
     */
    public record Continuation(String taskId, String contextId) {
    }

    private volatile Continuation continues;

    /** Build order step 88: this handover is the next message on the other agent's task given (null for a new one). */
    public void continueTask(Continuation task) {
        this.continues = task;
    }

    /** Build order step 88: the other agent's task this handover continues, or null when it starts a new one. */
    public Continuation continues() {
        return continues;
    }

    public void resolve(String serverName, String originalName) {
        this.serverName = serverName;
        this.originalName = originalName;
    }

    /**
     * Build order step 85: a resource read through one of its server's templates, resolved by the spine: the template
     * is the resource's name there, and the parts the caller's address gives the template's variables are its inputs.
     * The address read stays {@link #resourceUri()}.
     */
    public void resolveTemplate(String serverName, String template, Map<String, String> values) {
        this.serverName = serverName;
        this.originalName = template;
        this.addressValues = values == null ? Map.of()
                : java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<String, Object>(values));
    }

    /** Build order step 85: why the address of this resource read can't be read, in plain words; null when it can. */
    public String addressRefusal() { return addressRefusal; }

    /** Set at the door when the address read fits more than one published template, or one the gateway can't read. */
    public void refuseAddress(String why) { this.addressRefusal = why; }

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

    /**
     * Intent: the token bound to an agent that this step's request came on (build order step 73), or null when the
     * request came another way (the person's own sign-in, or a token bound to no agent).
     */
    public CarriedToken carriedToken() { return carriedToken; }

    /** Set by the front door. */
    public void setCarriedToken(CarriedToken carriedToken) { this.carriedToken = carriedToken; }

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

    /** Whether the server or agent itself reported a failure in a result the gateway passed on (piece 13). */
    public boolean downstreamFailed() { return downstreamFailed; }

    /** Set by the spine right after the downstream call returns. */
    public void markDownstreamFailed(boolean failed) { this.downstreamFailed = failed; }

    /** Intent: the facts this step was decided on (an unmodifiable copy), or null when intent is off. */
    public Map<String, Object> intentFacts() { return intentFacts; }

    /** Intent: when this step's facts were worked out, or null. */
    public Instant intentFactsAt() { return intentFactsAt; }

    /** Set by the intent facts, once they are on the policy request. */
    /**
     * The words of the door this step's request came through (build order step 52), for the person's step list:
     * the neutral words when the step has no valid request.
     */
    public Wording intentWording() { return intentWording != null ? intentWording : Wording.NEUTRAL; }

    public void setIntentWording(Wording wording) { this.intentWording = wording; }

    public void setIntentFacts(Map<String, Object> facts, Instant at) {
        this.intentFacts = facts;
        this.intentFactsAt = at;
    }

    /** Whether the permission check's request was recorded for this step (so a refusal doesn't record it twice). */
    public boolean policyRequested() { return policyRequested; }

    /** Set by the spine right after it records the permission check's request. */
    public void markPolicyRequested() { this.policyRequested = true; }

    /** The policy answer for this step, or null when it wasn't evaluated. */
    public String policyDecision() { return policyDecision; }

    /** The rule ids (comma-separated) or basis that decided this step, or null. */
    public String decidedBy() { return decidedBy; }

    /** Set by the spine right after the policy check. */
    public void notePolicyDecision(String decision, String by) {
        this.policyDecision = decision;
        this.decidedBy = by;
    }

    /** Intent: what an approval hold made of this step, or null when no hold was looked at. */
    public HoldOutcome holdOutcome() { return holdOutcome; }

    /** Set by the spine when a hold decided this step. */
    public void noteHoldOutcome(HoldOutcome outcome) { this.holdOutcome = outcome; }

    /**
     * Build order step 87: the values this step's inputs carry that the person types again on its card, as the facts
     * found them; empty when none. In memory only, for the step's hold: never logged or stored.
     */
    public void noteRetypes(java.util.List<com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.Retype> values) {
        this.retypes = values == null ? java.util.List.of() : java.util.List.copyOf(values);
    }

    /** The values this step's inputs carry that the person types again on its card (build order step 87). */
    public java.util.List<com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.Retype> retypes() {
        return retypes;
    }

    /**
     * Build order step 115: whether how much this change is for, or who this send goes to, is what the person's request
     * itself says, so its card doesn't ask them to type it a second time after outside content was read.
     */
    private boolean valueSaid;

    public boolean valueSaid() { return valueSaid; }

    /** Set by the intent checks, from the step's own reading only. */
    public void noteValueSaid(boolean said) { this.valueSaid = said; }

    /**
     * Build order step 113: the values from the person's earlier messages this step uses, as the facts found them, and
     * the one its card asks them to pick; null when it uses none. In memory only, for the step's hold.
     */
    private com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse earlierUse;

    public com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse earlierUse() { return earlierUse; }

    /** Set by the intent checks, from the step's own reading only. */
    public void noteEarlierUse(com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse use) { this.earlierUse = use; }

    /**
     * Build order step 71: the request this step's turn finishes ("Finish the answer"), when its run is one that
     * finishes the step's own request; null otherwise.
     */
    public UUID finishes() { return finishes; }

    /** Set by the intent checks when the step's run finishes the step's own request. */
    public void markFinishes(UUID taskId) { this.finishes = taskId; }

    /** Build order step 71: the kept answer of the approved call this step got instead of sending it, or null. */
    public KeptAnswer keptAnswer() { return keptAnswer; }

    /** Set by the hold check when the step gets the kept answer of a call the person approved. */
    public void serveKept(KeptAnswer answer) { this.keptAnswer = answer; }

    /**
     * Build order step 106: in a turn that finishes the request, what the receiving agent is told with the work handed
     * to it: the steps it asked for itself that ran once on the person's approval, with their kept answers. Null when
     * there is none, or the step isn't work handed to an agent in such a turn.
     */
    public String finishNote() { return finishNote; }

    /** Set by the orchestrator, just before the work is sent, when the receiving agent has kept answers to be told. */
    public void tellWithWork(String note) { this.finishNote = note; }

    /** Whether this is the one run of a call the person approved (its hold shows how it went). */
    public boolean approvedRun() { return approvedRun; }

    /** Set by the spine before it runs an approved call. */
    public void markApprovedRun() { this.approvedRun = true; }

    /**
     * Build order step 72: this approved run is of an exact-action card (one exact tool call), the one run a request the
     * person's newer message ended still allows. Set only by the approval that runs such a card.
     */
    private boolean exactApprovedAction;

    public boolean exactApprovedAction() { return exactApprovedAction; }

    public void markExactApprovedAction() { this.exactApprovedAction = true; }

    /**
     * Build order step 101: the card this approved run runs, set by the spine before it runs an approved call, so the
     * run takes the money its step kept counted while the card waited.
     */
    private volatile UUID approvedHold;

    public UUID approvedHold() { return approvedHold; }

    public void setApprovedHold(UUID holdId) { this.approvedHold = holdId; }

    /**
     * Build order step 89: the fingerprint of the exact call the person approved on this run's card, set by the
     * approval that runs it; with the claim it becomes the approval this run's token carries.
     */
    private volatile String approvedCallMac;

    /**
     * Build order step 89: the approval this hop's tokens seal (the card, the approved call's fingerprint and when the
     * approved run ends). Set on an approved run once its card is claimed, or carried in on the caller's token when
     * this step was caused by one; every token minted for the hop carries it, and ends no later than the run does.
     */
    private volatile ApprovalClaim.Value approval;

    /** Whether {@link #approval()} came in on the caller's token: this step was caused by an approved run. */
    private volatile boolean approvalCarried;

    public String approvedCallMac() { return approvedCallMac; }

    public void setApprovedCallMac(String approvedCallMac) { this.approvedCallMac = approvedCallMac; }

    public ApprovalClaim.Value approval() { return approval; }

    /** Whether this step was caused by an approved run, whose approval its caller's token carried. */
    public boolean approvalCarried() { return approvalCarried && approval != null; }

    /** Set on an approved run once its card is claimed. */
    public void setApproval(ApprovalClaim.Value approval) {
        this.approval = approval;
        this.approvalCarried = false;
    }

    /** Set when the caller's token, one the gateway issued, carried an approval. */
    public void setCarriedApproval(ApprovalClaim.Value approval) {
        this.approval = approval;
        this.approvalCarried = approval != null;
    }

    /**
     * Build order step 90: what the work handed to this step's agent carries of the request's values, when the caller's
     * token (one the gateway issued for a handover) said so; {@link HandedClaim.Value#READS_ONLY} for a claim that
     * isn't well-formed. Null when the step's agent wasn't handed its work, so nothing narrows it.
     */
    private volatile HandedClaim.Value handedIn;

    /**
     * Build order step 90: what this handover carries of the request's values, set by its checks; sealed into the
     * token of the agent it hands work to. Null for a step that hands nothing on.
     */
    private volatile HandedClaim.Value handedOut;

    /** Build order step 90: whether the step's answer carries planted instructions, as the response scanner found. */
    private volatile boolean plantedInstructions;

    public HandedClaim.Value handedIn() { return handedIn; }

    /** Set when the caller's token, one the gateway issued, says what the work handed to its agent carries. */
    public void setHandedIn(HandedClaim.Value handedIn) { this.handedIn = handedIn; }

    public HandedClaim.Value handedOut() { return handedOut; }

    public void setHandedOut(HandedClaim.Value handedOut) { this.handedOut = handedOut; }

    public boolean plantedInstructions() { return plantedInstructions; }

    /** Set when the response scanner finds planted instructions in the answer this step gets back. */
    public void markPlantedInstructions() { this.plantedInstructions = true; }

    /**
     * Build order step 89: the approved card whose one change or send this step makes, when its checks found it covered
     * by that card; taken as the step is sent. Null for every other step.
     */
    private volatile UUID approvedChangeCard;

    public UUID approvedChangeCard() { return approvedChangeCard; }

    public void setApprovedChangeCard(UUID approvedChangeCard) { this.approvedChangeCard = approvedChangeCard; }

    /** Whether the call failed before anything left the gateway, although it was handed on (piece 13). */
    public boolean notSentAfterAll() { return notSentAfterAll; }

    /** Set by the spine when the call failed before it was sent (no live session, an unknown agent). */
    public void markNotSentAfterAll() { this.notSentAfterAll = true; }

    /** Whether the step was refused because its decision record couldn't be saved first (build order step 56). */
    public boolean recordNotSaved() { return recordNotSaved; }

    /** Set by the spine when it refuses the step for that reason: nothing was sent. */
    public void markRecordNotSaved() { this.recordNotSaved = true; }

    /**
     * Build order step 96: why the gateway withheld the tool's answer from the agent (it ran, but its answer didn't
     * match the shape the tool declares, or left out its structured part), in the words the agent is told; null when
     * it didn't.
     */
    public String answerWithheld() { return answerWithheld; }

    /** Set by the spine when On withholds the tool's answer, with why. */
    public void markAnswerWithheld(String why) { this.answerWithheld = why; }

    /**
     * Build order step 98: what this read was about, as the request's kinds show it, when it reads only values that
     * came back in an earlier answer of the request: its answer waits for the person unless what the system wrote in
     * it ties it to the request. Empty for any other step.
     */
    public List<String> heldValues() { return heldValues; }

    /** Set by the intent check with the step's facts. */
    public void noteHeldValues(List<String> values) {
        this.heldValues = values == null ? List.of() : List.copyOf(values);
    }

    /** Build order step 96: whether Watch only let through an answer that On would have withheld. */
    public boolean answerWouldBeWithheld() { return answerWouldBeWithheld; }

    /** Set by the spine when Watch only lets such an answer through. */
    public void markAnswerWouldBeWithheld() { this.answerWouldBeWithheld = true; }

    /** Whether settling this step stopped its request (a limit was reached), for the person's step list (M1). */
    public boolean stoppedTheRequest() { return stoppedTheRequest; }

    /** Set only when the step is settled (M1). */
    public void markStoppedTheRequest(boolean stopped) { this.stoppedTheRequest = stopped; }

    /**
     * Intent: the state this step runs in, and its tenant. Every decision about the step reads this, never the setting.
     * A step that was never stamped counts as On, the safe side.
     */
    public StepMode stepMode() {
        StepMode m = stepMode;
        return m != null ? m : StepMode.failSafe(null);
    }

    /**
     * Set once by the spine when the step starts. The first stamp wins: a second one is ignored and logged, so a step
     * is decided in one state from start to end.
     */
    public synchronized void stampMode(StepMode mode) {
        if (mode == null) {
            return;
        }
        StepMode first = stepMode;
        if (first != null) {
            log.warn("Step '{}' already runs in intent state {} ({}); the later stamp {} ({}) is ignored", publicName,
                    first.mode().wire(), first.source(), mode.mode().wire(), mode.source());
            return;
        }
        stepMode = mode;
    }

    /** Intent: the run this step belongs to, or null when it has none. */
    public UUID runId() { return runId; }

    /** How the step found its run, or null when it has none. */
    public RunOrigin runOrigin() { return runOrigin; }

    /** Set once, when the step starts (or from an approved card): the first run wins. */
    public synchronized void setRun(UUID id, RunOrigin origin) {
        if (id == null || origin == null || runId != null) {
            return;
        }
        runId = id;
        runOrigin = origin;
    }

    /** Whether the step's run couldn't be read or saved (in On the step is then refused). */
    public boolean runFailed() { return runFailed; }

    public void markRunFailed() { this.runFailed = true; }

    /** Whether the step's run already took a step while task checks were off (it can't go on under On). */
    public boolean runOffSeen() { return runOffSeen; }

    public void markRunOffSeen() { this.runOffSeen = true; }

    /** Watch only: what On would have done with this step, or null (not a Watch only step, or not checked yet). */
    public com.ws.wsAgenticSecurityGateway.intent.model.WouldHave wouldHave() { return wouldHave; }

    public void setWouldHave(com.ws.wsAgenticSecurityGateway.intent.model.WouldHave wouldHave) {
        this.wouldHave = wouldHave;
    }

    /** The label this step is decided with, or null until it is first read (engine M3). */
    public synchronized com.ws.wsAgenticSecurityGateway.intent.model.LabelRead labelRead() { return labelRead; }

    /**
     * Keeps the label this step is decided with the first time it is read; later calls keep the first and return it,
     * so every check of one step reads the same label even if a label is approved while the step runs.
     */
    public synchronized com.ws.wsAgenticSecurityGateway.intent.model.LabelRead keepLabelRead(
            com.ws.wsAgenticSecurityGateway.intent.model.LabelRead read) {
        if (labelRead == null) {
            labelRead = read;
        }
        return labelRead;
    }

    /**
     * A label in preview for this step's tool (build order step 42): the facts the step would have had with it, kept
     * until the step's decision is made, then taken once to work out and record what it would have done.
     */
    public void setPreviewFacts(com.ws.wsAgenticSecurityGateway.intent.model.PreviewFacts facts) {
        previewFacts.set(facts);
    }

    /** The facts a label in preview would have given this step, taken once; null when none applies. */
    public com.ws.wsAgenticSecurityGateway.intent.model.PreviewFacts takePreviewFacts() {
        return previewFacts.getAndSet(null);
    }

    /** Watch only: the time this step spent on work only Watch does (the request's facts and the second check). */
    public long watchNanos() { return watchNanos.get(); }

    public void addWatchNanos(long nanos) {
        if (nanos > 0) {
            watchNanos.addAndGet(nanos);
        }
    }

    /**
     * The step's task when its check found it past its lifetime (its owner and tenant already checked), else null. A
     * Watch only step still notes its call against it, since the task's cards can outlive it (M0b).
     */
    public com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope lapsedTask() { return lapsedTask; }

    public void setLapsedTask(com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope lapsedTask) {
        this.lapsedTask = lapsedTask;
    }
}
