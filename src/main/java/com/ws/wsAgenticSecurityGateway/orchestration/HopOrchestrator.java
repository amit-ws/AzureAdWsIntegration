package com.ws.wsAgenticSecurityGateway.orchestration;

import com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordNotSavedException;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.A2aAdapter;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.McpAdapter;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.AgentCardStates;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.NotSentException;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.SessionMissingException;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.OboTokenHolder;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.PeerErrorReplyException;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.ProtocolAdapter;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ApprovedCall;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ApprovedRun;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ClientInfo;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributes;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.postprocessor.model.EgressContext;
import com.ws.wsAgenticSecurityGateway.postprocessor.service.EgressClassificationService;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.ApprovalClaim;
import com.ws.wsAgenticSecurityGateway.sts.model.MintedToken;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.sts.service.ActChainBuilder;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import lombok.Setter;
import org.slf4j.MDC;
import com.ws.wsAgenticSecurityGateway.sts.service.StsMintException;
import com.ws.wsAgenticSecurityGateway.sts.service.StsService;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyContextBuilder;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.InputSchemas;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.UriTemplates;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.ClientSession;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.SessionManager;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalService;
import com.ws.wsAgenticSecurityGateway.intent.service.FrontDoorTaskBinder;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldRequest;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.PreviewFacts;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelPreviews;
import com.ws.wsAgenticSecurityGateway.intent.setup.ResultConformanceChecker;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.WouldHave;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin;
import com.ws.wsAgenticSecurityGateway.intent.run.RunService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;

/**
 * The protocol-agnostic orchestration spine. Runs the governance lifecycle
 * (capability check → registry lookup → PDP → connection check → in-flight tracking →
 * audit) for every {@link Hop} and delegates the downstream protocol call + per-target
 * credentials to a {@link ProtocolAdapter}.
 *
 * <p>The three capability flows (tool / prompt / resource) are kept as explicit methods —
 * mirroring the existing gateway structure — because they differ in their PDP builder,
 * resolved descriptor field, result type, and error semantics (tools return an error
 * result; prompts/resources throw). This is byte-for-byte the behavior previously in
 * {@code ToolCallOrchestrator}; only the southbound call and credential handling now go
 * through the adapter.
 *
 * <p>The spine references no protocol SDK: it governs a neutral {@link RequestContext} on the way in
 * (built by each protocol's inbound boundary) and returns a neutral {@link CapabilityResult} on the way
 * out (mapped back to the wire type by that boundary). The MCP dependency lives entirely in the adapter
 * and the {@code protocol/mcp} boundary classes.
 */
@Service
@Slf4j
public class HopOrchestrator {

    /** What an agent is told when an action needs a person's approval: plain words, no rule ids or internals. */
    static final String APPROVAL_REQUIRED_DETAIL =
            "A person must approve this action before it can run. Do not retry it.";

    private final CapabilityRegistryService registryService;
    private final GatewayAuditService auditService;
    private final InFlightRequestRegistry inFlightRegistry;
    private final ObjectMapper objectMapper;
    private final AgentRegistryService agentRegistryService;
    private final AgentCapabilityFilterService capabilityFilterService;
    private final CedarPolicyEngine cedarPolicyEngine;
    private final PolicyContextBuilder policyContextBuilder;
    /** The protocol dispatch seam: adapters keyed by {@link ProtocolAdapter#protocol()} — one entry per
     *  registered protocol (MCP today; A2A and partner connectors add themselves here with no spine change). */
    private final Map<String, ProtocolAdapter> adapterByProtocol;
    private final HopTokenMinter hopTokenMinter;
    private final ActChainBuilder actChainBuilder;
    /** Egress post-processor: classifies each downstream response off the hot path (fire-and-forget, fail-open). */
    private final EgressClassificationService egressClassificationService;

    @Setter
    private volatile SessionManager sessionManager;

    /** Intent-authZ front door (piece 5): binds the person's task to each hop; does nothing for a step in Off. */
    private volatile FrontDoorTaskBinder frontDoorTaskBinder;

    /** Optional, so the characterization tests that construct this class directly still work without it. */
    @Autowired(required = false)
    public void setFrontDoorTaskBinder(FrontDoorTaskBinder frontDoorTaskBinder) {
        this.frontDoorTaskBinder = frontDoorTaskBinder;
    }

    /** Where each agent's card stands (engine plan Step 40); optional, like the binder above. */
    private volatile AgentCardStates agentCardStates;

    @Autowired(required = false)
    public void setAgentCardStates(AgentCardStates agentCardStates) {
        this.agentCardStates = agentCardStates;
    }

    /**
     * A skill that isn't registered because its agent's card hasn't been read yet, or failed its signature check, gets
     * that answer rather than "not allowed" or "not found" (Step 40). Only for an agent of the caller's tenant; empty
     * when the skill is registered or its agent's card was read.
     */
    private Optional<AgentCardStates.CardState> unusableCard(String publicName) {
        AgentCardStates states = agentCardStates;
        if (states == null || publicName == null) {
            return Optional.empty();
        }
        Optional<AgentCardStates.CardState> card = states.forSkill(publicName);
        if (card.isEmpty() || card.get().state() == AgentCardStates.State.READ) {
            return Optional.empty();
        }
        String tenant = TenantContext.get();
        if (tenant != null && card.get().tenant() != null && !tenant.equals(card.get().tenant())) {
            return Optional.empty();
        }
        if (lookup(publicName, CapabilityDescriptor.CapabilityType.SKILL).isPresent()) {
            return Optional.empty();   // still served from an earlier good read
        }
        return card;
    }

    static final DateTimeFormatter NEXT_TRY = DateTimeFormatter.ofPattern("HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC);

    /** Why the skill can't be used now, in plain words: the signature's reason, or the read problem and the next try. */
    static String cardDetail(AgentCardStates.CardState card) {
        if (card.state() == AgentCardStates.State.REJECTED) {
            return card.signature() == null || card.signature().reason() == null
                    ? "Its card failed its signature check." : card.signature().reason();
        }
        String problem = card.problem() == null ? "Its card couldn't be read." : card.problem();
        return card.nextTryAt() == null
                ? problem + " The gateway tries again by itself."
                : problem + " The gateway tries again by itself, next at " + NEXT_TRY.format(card.nextTryAt()) + ".";
    }

    /** Runs the front door for this hop, just before its policy check. Never throws (the binder catches all). */
    private void bindFrontDoor(Hop hop, ActChain actChain) {
        FrontDoorTaskBinder binder = frontDoorTaskBinder;
        if (binder != null) {
            binder.bind(hop, actChain, hop.stepMode().tenant());
        }
    }

    /** Intent-authZ step facts (piece 7): checks each hop against the person's task; does nothing for a step in Off. */
    private volatile IntentFactsService intentFactsService;

    /** Optional, so the characterization tests that construct this class directly still work without it. */
    @Autowired(required = false)
    public void setIntentFactsService(IntentFactsService intentFactsService) {
        this.intentFactsService = intentFactsService;
    }

    /**
     * Adds this hop's intent facts to its policy request, right after the front door and before the request is
     * recorded and evaluated. Never throws (the service catches all).
     */
    private void applyIntentFacts(Hop hop, ActChain actChain, PolicyEvaluationRequest pdpRequest, String inputSchema) {
        IntentFactsService facts = intentFactsService;
        if (facts != null) {
            facts.apply(hop, actChain, hop.stepMode().tenant(), pdpRequest, inputSchema);
        }
    }

    /**
     * A step's policy answers: the decision that counts, and in Watch only what On would have done (else null). For
     * a label in preview, also On's plain rule answer before anything a person answered earlier is applied: the
     * decision itself in On, the second check's in Watch only (null when that failed), none in Off.
     */
    private record Checked(PolicyEvaluationResult enforced, WouldHave wouldHave, PolicyEvaluationResult onRules) {
    }

    /**
     * A call's inputs as the calls-running-now page shows them (build order step 58): names only, each value hidden as
     * the records keep it, cut to 2,000 characters.
     */
    static String inFlightInputs(JsonNode args) {
        String shown = String.valueOf(com.ws.wsAgenticSecurityGateway.audit.service.RecordInputs.maskInputs(args, null,
                null));
        return shown.length() > 2000 ? shown.substring(0, 2000) + "..." : shown;
    }

    /**
     * Adds the step's intent facts to its policy request, right after the front door. In Off and On the request it
     * returns is that same request. In Watch only it returns a copy of the request as built, taken before the facts
     * are added: Off's rules decide on it and the records show it, while the request with facts is only used to work
     * out what On would have done. The copy and the facts are timed as Watch's own work, and the request's first Watch
     * step withdraws its waiting cards as Off does (M0b). Never throws (as {@link #applyIntentFacts}).
     */
    private PolicyEvaluationRequest withIntentFacts(Hop hop, ActChain actChain, PolicyEvaluationRequest pdpRequest,
                                                    String inputSchema) {
        if (hop.stepMode().mode() != IntentMode.WATCH) {
            applyIntentFacts(hop, actChain, pdpRequest, inputSchema);
            return pdpRequest;
        }
        long start = System.nanoTime();
        PolicyEvaluationRequest offRequest = pdpRequest.copy();
        applyIntentFacts(hop, actChain, pdpRequest, inputSchema);
        hop.addWatchNanos(System.nanoTime() - start);
        HoldService holds = holdService;
        if (holds != null) {
            holds.firstWatchStep(hop, Instant.now());
        }
        return offRequest;
    }

    /**
     * The policy check for one step, at one instant, in the step's tenant and in the state it was stamped with. On:
     * every rule decides the request with its intent facts. Off: the rules without the intent rules decide the request
     * as built, exactly as before the feature. Watch only: Off's answer counts, and every rule's answer for the request
     * with its facts is worked out after it, only to be recorded with the time Watch added (M0b). In Off and On both
     * requests are the same object.
     */
    private Checked checkPolicy(Hop hop, PolicyEvaluationRequest offRequest, PolicyEvaluationRequest onRequest,
                                Instant at, String inputSchema, String protocol) {
        StepMode step = hop.stepMode();
        Checked checked = switch (step.mode()) {
            case ON -> {
                PolicyEvaluationResult r = noticed(cedarPolicyEngine.evaluate(step.tenant(), onRequest,
                        CedarPolicyEngine.RuleView.FULL, at), onRequest);
                yield new Checked(r, null, r);
            }
            case OFF -> new Checked(cedarPolicyEngine.evaluate(step.tenant(), offRequest,
                    CedarPolicyEngine.RuleView.WITHOUT_INTENT, at), null, null);
            case WATCH -> watchCheck(hop, offRequest, onRequest, at, inputSchema, protocol);
        };
        previewCheck(hop, onRequest, at, checked);
        return checked;
    }

    /** Labels tried in preview (build order step 42); optional, so tests that build this class directly still work. */
    private volatile LabelPreviews labelPreviews;

    @Autowired(required = false)
    public void setLabelPreviews(LabelPreviews labelPreviews) {
        this.labelPreviews = labelPreviews;
    }

    /**
     * Build order step 96: the check of a tool's answer against the shape it declares (M2's, enforced in On). Optional,
     * so tests that build this class directly still work; without it, answers pass as before.
     */
    private volatile ResultConformanceChecker answerShapes;

    @Autowired(required = false)
    public void setAnswerShapes(ResultConformanceChecker answerShapes) {
        this.answerShapes = answerShapes;
    }

    /** What the agent is told when its tool's answer didn't match the shape the tool declares (build order step 96). */
    static final String ANSWER_NOT_MATCHING = "it ran, but its answer didn't match the shape the tool declares, so the "
            + "gateway withheld it";
    /** What the agent is told when its tool's answer left out the structured part the tool declares (step 96). */
    static final String ANSWER_LEFT_OUT = "it ran, but its answer left out the structured part the tool declares, so "
            + "the gateway withheld it";

    /**
     * Build order step 96: what is wrong with a tool's answer against the output shape the tool declares, in the words
     * the agent is told, or null when nothing is: it matches, the tool declares no shape, the tool reported its own
     * error (which passes as it came), or the gateway can't check it (a shape it doesn't run safely, such as one with
     * text patterns, or a structured part over 1 MiB), which passes not checked, as M2 counts it.
     */
    private String answerProblem(String outputSchema, CapabilityResult result) {
        ResultConformanceChecker shapes = answerShapes;
        if (shapes == null || result == null || result.error() || outputSchema == null || outputSchema.isBlank()) {
            return null;
        }
        ResultConformanceChecker.Outcome o = shapes.verdict(outputSchema, result.downstreamFailed(),
                result.structured());
        if (o == null || !o.withheld()) {
            return null;
        }
        return o == ResultConformanceChecker.Outcome.NOT_CONFORMING ? ANSWER_NOT_MATCHING : ANSWER_LEFT_OUT;
    }

    /**
     * Build order step 97: a step's tool answer that matched the shape its tool declares, in a request, goes to the
     * request's binding chain (see {@link IntentFactsService#observeAnswer}). Never throws and changes nothing the
     * agent gets.
     */
    private void observeAnswer(Hop hop, String outputSchema, CapabilityResult result, String correlationId) {
        ResultConformanceChecker shapes = answerShapes;
        IntentFactsService facts = intentFactsService;
        if (shapes == null || facts == null || result == null || result.error() || result.structured() == null
                || outputSchema == null || outputSchema.isBlank() || hop.intentReservation() == null) {
            return;
        }
        try {
            if (shapes.verdict(outputSchema, result.downstreamFailed(), result.structured())
                    == ResultConformanceChecker.Outcome.CONFORMING) {
                facts.observeAnswer(hop, outputSchema, result.structured(), correlationId);
            }
        } catch (RuntimeException e) {
            log.warn("[{}] The answer couldn't be offered to its request's binding chain ({})", correlationId,
                    e.getClass().getSimpleName());
        }
    }

    /** Build order step 98: what the agent is told when an answer that should wait for the person couldn't. */
    static final String ANSWER_NOT_HELD = "The answer couldn't be kept for the person to release, so it was withheld: "
            + "what this read was about came from an earlier answer, not their words.";

    /**
     * Build order step 98: the answer of a read of values that came back in an earlier answer of the request, kept for
     * the person unless what the system wrote in it ties it to the request. Null when the agent gets the answer now:
     * any other step, Watch only and Off, or an answer that belongs to the request. Otherwise the agent gets the card's
     * ref and none of the answer; when it couldn't be kept, it gets none of it either. Never throws.
     */
    private CapabilityResult heldAnswer(Hop hop, ActChain chain, String sessionId, CapabilityDescriptor descriptor,
                                        UUID agentId, String correlationId, String clientName,
                                        PolicyEvaluationRequest pdpRequest, CapabilityResult result, int seq) {
        Map<String, Object> f = hop.intentFacts();
        if (f == null || !Boolean.TRUE.equals(f.get(IntentFacts.ANSWER_HELD)) || !hop.stepMode().mode().enforces()
                || result == null || result.error()) {
            return null;
        }
        String publicName = hop.publicName();
        String serverName = hop.serverName();
        try {
            ResultConformanceChecker shapes = answerShapes;
            IntentFactsService facts = intentFactsService;
            String schema = descriptor.getOutputSchema();
            boolean conforming = shapes != null && schema != null && !schema.isBlank() && result.structured() != null
                    && shapes.verdict(schema, result.downstreamFailed(), result.structured())
                    == ResultConformanceChecker.Outcome.CONFORMING;
            if (conforming && facts != null && facts.ownsAnswer(hop, schema, result.structured())) {
                log.info("[{}] Intent: what '{}' brought back belongs to its request; the agent gets it",
                        correlationId, publicName);
                return null;
            }
            HoldService holds = holdService;
            String protocol = descriptor.getProtocol();
            boolean ownCredentials = usesCallerCredentials(hop.capabilityType())
                    && carriesCallerCredentials(hop, protocol);
            HoldOutcome held = holds == null ? null : holds.holdAnswer(new HoldRequest(hop, chain,
                    hop.stepMode().tenant(), protocol, agentId, sessionId, correlationId, clientName, pdpRequest, null,
                    seq, ownCredentials, descriptor.getInputSchema()), result, hop.heldValues()).orElse(null);
            if (held != null) {
                hop.noteHoldOutcome(held); // the person's step list (piece 13)
                log.warn("[{}] Intent: the answer of '{}' waits for the person ({})", correlationId, publicName,
                        held.result());
                return waitingOr(buildErrorResult(approvalCode(held), publicName, serverName, approvalDetail(held)),
                        held);
            }
        } catch (RuntimeException e) {
            log.warn("[{}] Intent: the answer of '{}' couldn't be kept for the person ({})", correlationId, publicName,
                    e.getClass().getSimpleName());
        }
        hop.markAnswerWithheld(ANSWER_NOT_HELD);
        return buildErrorResult(GatewayErrorCode.ANSWER_WITHHELD, publicName, serverName, ANSWER_NOT_HELD);
    }

    /**
     * Build order step 96: whether this step's tool answer is withheld from the agent. On withholds an answer with a
     * problem; Watch only lets it through and marks the step, so its record says On would have withheld it; Off
     * checks nothing here. Marks the step either way.
     */
    private boolean withholdsAnswer(Hop hop, String outputSchema, CapabilityResult result) {
        if (hop.stepMode().mode() == IntentMode.OFF) {
            return false;
        }
        String problem = answerProblem(outputSchema, result);
        if (problem == null) {
            return false;
        }
        if (hop.stepMode().mode() == IntentMode.WATCH) {
            hop.markAnswerWouldBeWithheld();
            return false;
        }
        hop.markAnswerWithheld(problem);
        return true;
    }

    /**
     * A label in preview for this step's tool (build order step 42): what it would have done, worked out after the
     * step's decision with the facts that label gives the step, and only recorded. Compared with the rules' answer
     * that counted in On, and with the rules' answer On would have given in Watch only: both sides are plain rule
     * answers, before anything a person answered earlier, so they compare like with like. Never changes the step's
     * decision; a failure on either side is recorded as a failed preview check.
     */
    private void previewCheck(Hop hop, PolicyEvaluationRequest onRequest, Instant at, Checked checked) {
        PreviewFacts pf = hop.takePreviewFacts();
        LabelPreviews previews = labelPreviews;
        if (pf == null || previews == null || checked == null) {
            return;
        }
        StepMode step = hop.stepMode();
        if (step.mode() != IntentMode.ON && step.mode() != IntentMode.WATCH) {
            return;
        }
        PolicyEvaluationResult rules = checked.onRules();
        String decided = rules == null ? null : rules.getDecision();
        String decidedBy = rules == null ? null : rules.decidedBy();
        long start = System.nanoTime();
        PolicyEvaluationResult would = null;
        boolean failed = pf.failed() || decided == null;
        if (!failed) {
            try {
                if (pf.facts() == null) {
                    // No valid request: whatever the label, the step goes the way it went.
                    would = PolicyEvaluationResult.builder().decision(decided).decisionBasis(decidedBy)
                            .reason(LabelPreviews.NO_VALID_REQUEST).build();
                } else {
                    PolicyEvaluationRequest previewRequest = onRequest.copy();
                    Map<String, Object> attributes = previewRequest.getCustomAttributes() == null
                            ? new HashMap<>() : previewRequest.getCustomAttributes();
                    attributes.putAll(pf.facts());
                    previewRequest.setCustomAttributes(attributes);
                    would = cedarPolicyEngine.evaluate(step.tenant(), previewRequest,
                            CedarPolicyEngine.RuleView.FULL, at);
                    failed = would == null;
                }
            } catch (RuntimeException e) {
                log.warn("Intent: the label in preview for '{}' couldn't be checked ({}); recorded as a failed "
                        + "preview check", hop.publicName(), e.getClass().getSimpleName());
                failed = true;
            }
        }
        previews.record(step.tenant(), pf.previewId(), hop, step.mode(), MDC.get("correlationId"), decided,
                decidedBy, would, failed, System.nanoTime() - start);
    }

    /**
     * The task rules a tool that changed beyond wording since it was reviewed sets off by itself (build order step 41):
     * it counts as unknown, a change and a send. A step blocked or asked by these alone was stopped by the change.
     */
    static final Set<String> CHANGED_TOOL_RULES = Set.of(IntentRules.SEND_NOT_ASKED, IntentRules.HANDOVER,
            IntentRules.UNLABELLED_VALUE, IntentRules.UNLABELLED, IntentRules.CHANGE_IN_READ_ONLY,
            IntentRules.CHANGE_NOT_CONFIRMED, IntentRules.ANY_SEND);

    /**
     * An On decision with a notice, when one rule-made reason explains it all: the changed-tool notice (build order
     * step 41) when the step was blocked or asked only by the rules its tool's change sets off, so the person and the
     * agent are told the tool changed and needs an admin's approval, not that nobody reviewed it; a handover notice
     * (build order step 63) when a step for another agent was refused only by the handover rule for what its message
     * carries, so the agent is told to hand the work over without it. Any other decision as it is. Never changes the
     * decision itself.
     */
    static PolicyEvaluationResult noticed(PolicyEvaluationResult r, PolicyEvaluationRequest onRequest) {
        if (r == null || r.isAllowed() || r.isHasErrors() || onRequest == null
                || onRequest.getCustomAttributes() == null) {
            return r;
        }
        Set<String> ids = r.getMatchedPolicies();
        if (ids == null || ids.isEmpty()) {
            return r;
        }
        Map<String, Object> facts = onRequest.getCustomAttributes();
        if (Boolean.TRUE.equals(facts.get(IntentFacts.TOOL_CHANGED))) {
            return CHANGED_TOOL_RULES.containsAll(ids)
                    ? r.toBuilder().notice(PolicyEvaluationResult.NOTICE_TOOL_CHANGED).build() : r;
        }
        if (r.isDenied() && ids.size() == 1 && ids.contains(IntentRules.HANDOVER)
                && Boolean.TRUE.equals(facts.get(IntentFacts.HANDOVER))) {
            Object code = facts.get(IntentFacts.REASON_CODE);
            if (ReasonCode.HANDOVER_ADDRESS.name().equals(code)) {
                return r.toBuilder().notice(PolicyEvaluationResult.NOTICE_HANDOVER_ADDRESS).build();
            }
            if (ReasonCode.HANDOVER_UNCHECKED.name().equals(code)) {
                return r.toBuilder().notice(PolicyEvaluationResult.NOTICE_HANDOVER_UNCHECKED).build();
            }
            if (ReasonCode.HANDOVER_AMOUNT.name().equals(code)) {
                return r.toBuilder().notice(PolicyEvaluationResult.NOTICE_HANDOVER_AMOUNT).build();
            }
        }
        return r;
    }

    /**
     * Watch only: Off's decision, plus On's. On's answer goes through what On's hold would have made of it (an approval
     * answer projected onto a card, an allowed tool call onto the person's earlier answers), read-only. A failure
     * working out On's side never changes Off's: it is recorded as a failed would-have check.
     */
    private Checked watchCheck(Hop hop, PolicyEvaluationRequest offRequest, PolicyEvaluationRequest onRequest,
                               Instant at, String inputSchema, String protocol) {
        CedarPolicyEngine.WatchEvaluation w = cedarPolicyEngine.evaluateWatch(hop.stepMode().tenant(), offRequest,
                onRequest, at);
        long start = System.nanoTime();
        WouldHave would;
        try {
            would = projected(hop, onRequest, w.wouldHave(), inputSchema, protocol);
        } catch (RuntimeException e) {
            log.warn("Intent (Watch only): working out what On would have done failed ({}); not enforced either way",
                    e.getClass().getSimpleName());
            would = WouldHave.evalError(0L);
        }
        HoldService holds = holdService;
        if (holds != null) {
            holds.noteWatchAsked(hop, would); // values On would have asked to add count for later steps (step 69)
        }
        hop.addWatchNanos(w.wouldNanos() + (System.nanoTime() - start));
        WouldHave stamped = would.withNanos(hop.watchNanos());
        hop.setWouldHave(stamped);
        return new Checked(w.enforced(), stamped, w.wouldHave());
    }

    /** On's answer as On's hold would have finished it. Read-only; may throw (the caller records a failed check). */
    private WouldHave projected(Hop hop, PolicyEvaluationRequest onRequest, PolicyEvaluationResult r,
                                String inputSchema, String protocol) {
        if (r == null) {
            return WouldHave.evalError(0L);
        }
        HoldService holds = holdService;
        if (holds == null) {
            return WouldHave.of(r, 0L, null);
        }
        // Build order step 91: a step on the asking agent's own sign-in is refused, as On would refuse it. The step's
        // protocol is set on it only once it is sent, so it comes from the step's capability, as On's hold has it.
        boolean own = protocol != null && usesCallerCredentials(hop.capabilityType())
                && carriesCallerCredentials(hop, protocol);
        HoldRequest q = new HoldRequest(hop, null, hop.stepMode().tenant(), null, null, null,
                MDC.get("correlationId"), null, onRequest, r, 0, own, inputSchema);
        if (r.isApprovalRequired()) {
            return WouldHave.of(r, 0L, holds.project(q));
        }
        if (r.isAllowed()) {
            Optional<WouldHave.Projection> prior = holds.projectPrior(q);
            if (prior.isPresent()) {
                return WouldHave.earlierAnswer(prior.get(), 0L);
            }
        }
        return WouldHave.of(r, 0L, null);
    }

    /**
     * The decision row, as before; in Watch only, with what On would have done beside it (M0b). A step the intent
     * engine decides (its state is On) has it written now, before the gateway acts on the decision (build order step
     * 56): {@link RecordNotSavedException} when it can't be saved, and the caller refuses a step that would have gone
     * ahead or been held. Elsewhere it's written in the background, as before, and throws as the audit service does.
     */
    private void auditDecision(Hop hop, WouldHave wouldHave, String correlationId, String sessionId, String subject,
                               String resource, String action, String decision, String decidedBy, String reason,
                               String serverName, Object context, long durationMs, String requestId,
                               String clientName, LocalDateTime firedAt, Integer eventSequence) {
        if (wouldHave == null && hop != null && hop.stepMode().mode().enforces()) {
            auditService.recordPdpDecisionNow(lostAs(decision), correlationId, sessionId, subject, resource, action,
                    decision, decidedBy, reason, serverName, context, durationMs, requestId, clientName, firedAt,
                    eventSequence, null);
            return;
        }
        if (wouldHave == null) {
            auditService.auditPdpDecisionRendered(correlationId, sessionId, subject, resource, action, decision,
                    decidedBy, reason, serverName, context, durationMs, requestId, clientName, firedAt, eventSequence);
        } else {
            auditService.auditPdpDecisionWatched(correlationId, sessionId, subject, resource, action, decision,
                    decidedBy, reason, serverName, context, durationMs, requestId, clientName, firedAt, eventSequence,
                    wouldHave);
        }
    }

    /**
     * How a decision record that couldn't be saved is counted (build order step 56): a step that would have gone ahead
     * or been held is refused for it; a refusal stands anyway, and only its record is missing.
     */
    static AuditGapTracker.Reason lostAs(String decision) {
        return "ALLOW".equalsIgnoreCase(decision) || "REQUIRE_APPROVAL".equalsIgnoreCase(decision)
                ? AuditGapTracker.Reason.STEP_REFUSED : AuditGapTracker.Reason.SAVE_FAILED;
    }

    /** What the caller is told when a step is refused because its record couldn't be saved (build order step 56). */
    static final String NOT_RECORDED_DETAIL = "Nothing was sent; send it again in a moment.";

    /** What the person is told when an approved action's re-check couldn't be recorded (build order step 56). */
    static final String APPROVED_NOT_RECORDED = "The gateway couldn't save its record of this action, so it didn't "
            + "run it. Nothing was sent, and it's still waiting; try again in a moment.";

    /** A tool call or a skill refused because its decision record couldn't be saved: nothing is sent. */
    private CapabilityResult refusedNotRecorded(Hop hop, String correlationId, String kind, String publicName,
                                                String serverName) {
        hop.markRecordNotSaved();
        log.warn("[{}] Step refused: its decision record couldn't be saved ({} '{}'); nothing was sent",
                correlationId, kind, publicName);
        return CapabilityResult.notRecorded(String.format("[%d] %s: %s '%s' on server '%s'. %s",
                GatewayErrorCode.RECORD_NOT_SAVED.getCode(), GatewayErrorCode.RECORD_NOT_SAVED.getMessage(), kind,
                publicName, serverName, NOT_RECORDED_DETAIL));
    }

    /** A prompt or a resource refused because its decision record couldn't be saved: nothing is sent. */
    private StepRefusedException refusedNotRecorded(Hop hop, String correlationId, String publicName) {
        hop.markRecordNotSaved();
        log.warn("[{}] Step refused: its decision record couldn't be saved ('{}'); nothing was sent", correlationId,
                publicName);
        return new StepRefusedException(String.format("[%d] %s. %s", GatewayErrorCode.RECORD_NOT_SAVED.getCode(),
                GatewayErrorCode.RECORD_NOT_SAVED.getMessage(), NOT_RECORDED_DETAIL));
    }

    /**
     * Watch only: the tool call, or the work handed to another agent (build order step 87), is about to go out; its
     * task remembers it, so a card can't run it again (M0b).
     */
    private void noteWatchSent(Hop hop, String inputSchema) {
        HoldService holds = holdService;
        if (holds != null && hop.stepMode().mode() == IntentMode.WATCH) {
            holds.noteWatchSent(hop, inputSchema);
        }
    }

    /** Where each step's intent state comes from (M0b). Without one, every step runs in On, the safe side. */
    private volatile IntentModeSource intentModeSource;

    /** Optional, so the characterization tests that construct this class directly still work without it. */
    @Autowired(required = false)
    public void setIntentModeSource(IntentModeSource intentModeSource) {
        this.intentModeSource = intentModeSource;
    }

    /** The doors (build order step 44): which door each step came through. Without it, steps have no door. */
    private volatile DoorRegistry doorRegistry;

    /** Optional, so the characterization tests that construct this class directly still work without it. */
    @Autowired(required = false)
    public void setDoorRegistry(DoorRegistry doorRegistry) {
        this.doorRegistry = doorRegistry;
    }

    /** Runs (M0b): which person's request each step belongs to. Without it, steps have no run, as before runs. */
    private volatile RunService runService;

    /** Optional, so the characterization tests that construct this class directly still work without it. */
    @Autowired(required = false)
    public void setRunService(RunService runService) {
        this.runService = runService;
    }

    /** Finds or starts the step's run, right after its state is stamped. Never throws. */
    private void resolveRun(Hop hop) {
        RunService runs = runService;
        if (runs == null) {
            return;
        }
        try {
            runs.resolve(hop, hop.stepMode().tenant(), Instant.now());
        } catch (RuntimeException e) {
            hop.markRunFailed();
            log.warn("Intent: the step's run couldn't be found ({})", e.getClass().getSimpleName());
        }
    }

    /**
     * In On, a step whose run couldn't be read or saved is refused (M0b): the gateway can't tell whether its request
     * took a step while task checks were off. Thrown inside the permission check, so it is refused and recorded like
     * any check that couldn't be completed. In Off and Watch only the step goes on without a run.
     */
    private static void requireRun(Hop hop) {
        if (hop.runFailed() && hop.stepMode().mode().enforces()) {
            throw new IllegalStateException("the step's run couldn't be read or saved");
        }
    }

    /**
     * The state a step in this tenant, through this door, starts in: the door's own setting, else the tenant's (build
     * order step 44). Never throws: if it can't be read, the step runs in On.
     */
    private StepMode modeFor(String tenant, String door) {
        IntentModeSource modes = intentModeSource;
        if (modes == null) {
            return StepMode.failSafe(tenant, door);
        }
        try {
            StepMode m = modes.modeFor(tenant, door);
            return m != null ? m : StepMode.failSafe(tenant, door);
        } catch (RuntimeException e) {
            log.warn("Intent: the state for tenant '{}' couldn't be read ({}); the step runs in on", tenant,
                    e.getClass().getSimpleName());
            return StepMode.failSafe(tenant, door);
        }
    }

    /**
     * The door the step came through (build order step 44): the app of the person's own sign-in, or the door the
     * gateway sealed into its own token for the request. Null when there is none, or it can't be worked out.
     */
    private String stepDoor(Hop hop, String tenant) {
        DoorRegistry doors = doorRegistry;
        if (doors == null || hop.requestContext() == null) {
            return null;
        }
        try {
            return doors.stepDoor(hop.requestContext().attributes(), tenant);
        } catch (RuntimeException e) {
            log.warn("Intent: the door of a step couldn't be worked out ({}); it follows the tenant's setting",
                    e.getClass().getSimpleName());
            return null;
        }
    }

    /**
     * Puts the step's state in the log context, so every record the step writes says which state decided it. The state
     * goes in by name (OFF, ON), as the records store it.
     */
    private static void putModeMdc(StepMode m) {
        MDC.put(MDC_INTENT_MODE, m.mode().name());
        MDC.put(MDC_MODE_VERSION, Long.toString(m.version()));
        MDC.put(MDC_MODE_SOURCE, m.source().name());
        if (m.door() != null) {
            MDC.put(MDC_INTENT_DOOR, m.door());
        } else {
            MDC.remove(MDC_INTENT_DOOR);
        }
    }

    private static void removeModeMdc() {
        MDC.remove(MDC_INTENT_MODE);
        MDC.remove(MDC_MODE_VERSION);
        MDC.remove(MDC_MODE_SOURCE);
        MDC.remove(MDC_INTENT_DOOR);
        MDC.remove(MDC_STEP_EFFECT);
        MDC.remove(MDC_LABEL_ID);
        MDC.remove(MDC_LABEL_VERSION);
    }

    /**
     * Puts what the step does (READ, WRITE, SEND or UNKNOWN, by its label) in the log context, so every record the step
     * writes says it, in every state (build order step 17). Never throws; with no answer the records say nothing.
     */
    private void putEffectMdc(Hop hop) {
        IntentFactsService facts = intentFactsService;
        String effect = facts != null ? facts.stepEffect(hop) : null;
        if (effect != null) {
            MDC.put(MDC_STEP_EFFECT, effect);
        } else {
            MDC.remove(MDC_STEP_EFFECT);
        }
        // The label that decides the step, the same one its effect comes from (build order step 35).
        StoredLabel label = facts != null ? facts.stepLabel(hop).orElse(null) : null;
        if (label != null) {
            MDC.put(MDC_LABEL_ID, label.id().toString());
            MDC.put(MDC_LABEL_VERSION, Integer.toString(label.version()));
        } else {
            MDC.remove(MDC_LABEL_ID);
            MDC.remove(MDC_LABEL_VERSION);
        }
    }

    /** The log-context keys of a step's intent state. */
    static final String MDC_INTENT_MODE = "wsIntentMode";
    static final String MDC_MODE_VERSION = "wsModeVersion";
    static final String MDC_MODE_SOURCE = "wsModeSource";
    /** The door the step came through in the log context (build order step 44), as the audit writer reads it. */
    static final String MDC_INTENT_DOOR = "wsIntentDoor";
    /** What the step does in the log context (build order step 17), as the audit writer reads it. */
    static final String MDC_STEP_EFFECT = "wsStepEffect";
    /** The label that decides the step in the log context (build order step 35), as the audit writer reads it. */
    static final String MDC_LABEL_ID = "wsLabelId";
    static final String MDC_LABEL_VERSION = "wsLabelVersion";
    /** The step's run in the log context (M0b), as the audit writer reads it. */
    static final String MDC_RUN_ID = "wsRunId";

    /** What the caller is told, and the records say, when the permission check itself fails. */
    static final String FAIL_CLOSED_REASON = "The permission check couldn't be completed, so the step was refused.";

    /** An On step of a request that already ran a step while task checks were off (M0b). */
    static final String OFF_STEP_TEXT = "This request ran while task checks were off. Send your message again to "
            + "continue.";

    /**
     * A change or a send refused because the request couldn't be read with confidence (M1): the rule's own sentence
     * ("the person didn't ask for anything to be sent") may be untrue then, so the agent is told what happened.
     */
    static final String FALLBACK_STEP_TEXT = "This request couldn't be read with confidence, so nothing can be "
            + "changed or sent for it. Send your message again to continue.";

    /**
     * The same refusal for a request the app it came from isn't set up to read (build order step 45): sending it again
     * won't help until an administrator sets the app up, so the agent isn't told to have the person try again.
     */
    static final String NOT_SET_UP_STEP_TEXT = "This app isn't set up to read requests like this one yet, so nothing "
            + "can be changed or sent for it. Sending the message again won't help until an administrator sets it up.";

    /**
     * The same refusal for a request with nothing typed in it (build order step 74): pasted text informs the agent but
     * asks for nothing, so the agent is told to have the person type what they want done.
     */
    static final String NOTHING_TYPED_STEP_TEXT = "Nothing in the person's message was typed. Pasted text can inform "
            + "you but can't ask for anything, so nothing can be changed or sent for this request. Ask the person to "
            + "type what they want done.";

    /**
     * The same refusal for a request from an app that doesn't say which words the person typed (build order step 74).
     * Nothing the person can do in that app changes it, so the agent is told plainly that it is a refusal: in the live
     * check an agent took the bare reason for a request to confirm, and told the person their order awaited approval.
     */
    static final String TYPING_NOT_MARKED_STEP_TEXT = "The app this request came from doesn't say which words the "
            + "person typed, so nothing can be changed or sent for it. This is a refusal, not a wait for approval: no "
            + "reply or confirmation in this app can change it. Sending the message again won't help until the app "
            + "does.";

    /**
     * The check's answer when it couldn't be completed: a refusal, decided by the failure (the engine's own marker).
     */
    static PolicyEvaluationResult failClosedResult() {
        return PolicyEvaluationResult.builder()
                .decision("DENY")
                .matchedPolicies(Set.of())
                .reason(FAIL_CLOSED_REASON)
                .decisionBasis("EVAL_ERROR")
                .hasErrors(true)
                .build();
    }

    /**
     * Records a step refused because its permission check failed, so it has a check and a decision like every other
     * step: the check (unless it was recorded already) and a refusal decided by the failure. Nothing is added when the
     * check had already decided the step: that decision is on record and stands. Never throws: the refusal can't depend
     * on its records.
     *
     * @param seq the step's last record number; the records written here follow it
     */
    private void recordFailClosed(Hop hop, String correlationId, String sessionId, String action, String serverName,
                                  PolicyEvaluationRequest pdpRequest, String requestId, String clientName, int seq) {
        if (hop.policyDecision() != null) {
            return;
        }
        PolicyEvaluationResult refused = failClosedResult();
        hop.notePolicyDecision(refused.getDecision(), refused.decidedBy());
        try {
            String subject = pdpRequest != null && pdpRequest.getAgentName() != null ? pdpRequest.getAgentName()
                    : clientName;
            int next = seq;
            if (!hop.policyRequested()) {
                auditService.auditPdpEvaluationRequested(correlationId, sessionId, subject, hop.publicName(), action,
                        serverName, pdpRequest != null ? pdpRequest : Map.of(), requestId, clientName,
                        LocalDateTime.now(), ++next);
                hop.markPolicyRequested();
            }
            auditService.auditPdpDecisionRendered(correlationId, sessionId, subject, hop.publicName(), action,
                    refused.getDecision(), refused.decidedBy(), refused.getReason(), serverName, refused, 0L,
                    requestId, clientName, LocalDateTime.now(), ++next);
        } catch (RuntimeException e) {
            log.error("[{}] The refused step couldn't be recorded ({})", correlationId, e.getClass().getSimpleName());
        }
    }

    /** Intent-authZ holds (piece 8): an "ask a person" step is held for approval instead of failing; off = as before. */
    private volatile HoldService holdService;

    /** Optional, so the characterization tests that construct this class directly still work without it. */
    @Autowired(required = false)
    public void setHoldService(HoldService holdService) {
        this.holdService = holdService;
    }

    /**
     * An "ask a person" answer: hold the step for the person's approval (piece 8). Whatever happens, the step itself
     * is not run here. Never throws: a failure refuses the step.
     */
    private HoldOutcome holdForApproval(Hop hop, ActChain chain, String sessionId, String protocol, UUID agentId,
                                        String correlationId, String clientName, PolicyEvaluationRequest pdpRequest,
                                        PolicyEvaluationResult pdpResult, int seq, String inputSchema) {
        HoldService holds = holdService;
        if (holds == null || !hop.stepMode().mode().enforces()) {
            return HoldOutcome.off();
        }
        HoldOutcome outcome;
        try {
            // A step that would go with the caller's own credentials can't run outside its session: a tool call, and
            // since build order step 88 a prompt or a resource read too.
            boolean ownCredentials = usesCallerCredentials(hop.capabilityType())
                    && carriesCallerCredentials(hop, protocol);
            outcome = holds.hold(new HoldRequest(hop, chain, hop.stepMode().tenant(), protocol, agentId,
                    sessionId, correlationId, clientName, pdpRequest, pdpResult, seq, ownCredentials, inputSchema));
        } catch (RuntimeException e) {
            log.warn("[{}] Intent hold failed ({}); the action is refused", correlationId, e.getClass().getSimpleName());
            outcome = HoldOutcome.notHeld();
        }
        hop.noteHoldOutcome(outcome); // the person's step list (piece 13)
        return outcome;
    }

    /**
     * Build order step 88: work handed to another agent that stopped partway, held for the person (In On only). Null
     * when it isn't held: the other agent's reply is then passed on as before. Never throws.
     */
    private HoldOutcome holdInterrupted(Hop hop, ActChain chain, String sessionId, String protocol, UUID agentId,
                                        String correlationId, String clientName, PolicyEvaluationRequest pdpRequest,
                                        PolicyEvaluationResult pdpResult, int seq,
                                        CapabilityResult.Interruption stopped) {
        HoldService holds = holdService;
        if (holds == null || !hop.stepMode().mode().enforces()) {
            return null;
        }
        HoldOutcome outcome;
        try {
            outcome = holds.holdInterrupted(new HoldRequest(hop, chain, hop.stepMode().tenant(), protocol, agentId,
                    sessionId, correlationId, clientName, pdpRequest, pdpResult, seq, false, null), stopped)
                    .orElse(null);
        } catch (RuntimeException e) {
            log.warn("[{}] Intent hold failed ({}); the reply is passed on", correlationId,
                    e.getClass().getSimpleName());
            outcome = null;
        }
        if (outcome != null) {
            hop.noteHoldOutcome(outcome); // the person's step list (piece 13)
        }
        return outcome;
    }

    /**
     * An allowed tool call, checked against the person's earlier answers about the same call (piece 8): once a call is
     * held in a request, it only ever runs through its hold. Null means go ahead. Never throws: a failed check refuses.
     */
    private HoldOutcome priorHold(Hop hop, ActChain chain, String sessionId, String protocol, UUID agentId,
                                  String correlationId, String clientName, PolicyEvaluationRequest pdpRequest,
                                  PolicyEvaluationResult pdpResult, int seq, String inputSchema) {
        HoldService holds = holdService;
        if (holds == null || !hop.stepMode().mode().enforces()) {
            return null;
        }
        HoldOutcome outcome;
        try {
            outcome = holds.priorHold(new HoldRequest(hop, chain, hop.stepMode().tenant(), protocol,
                    agentId, sessionId, correlationId, clientName, pdpRequest, pdpResult, seq, false, inputSchema))
                    .orElse(null);
        } catch (RuntimeException e) {
            log.warn("[{}] Intent hold check failed ({}); the action is refused", correlationId,
                    e.getClass().getSimpleName());
            outcome = HoldOutcome.notChecked();
        }
        if (outcome != null) {
            hop.noteHoldOutcome(outcome); // the person's step list (piece 13)
        }
        return outcome;
    }

    /**
     * Build order step 106: in a turn that finishes the request, the steps the receiving agent asked for itself that
     * already ran on the person's approval go with its work, each with its kept answer, once (see
     * {@link HoldService#finishNote}). Set just before the work is sent, after every check, so nothing is handed over
     * for work that isn't sent. Never throws: what couldn't be told is only not told.
     */
    private void tellWithWork(Hop hop, String correlationId) {
        HoldService holds = holdService;
        String tenant = stepTenant(hop);
        if (holds == null || tenant == null || hop.finishes() == null) {
            return;
        }
        try {
            hop.tellWithWork(holds.finishNote(hop, tenant, Instant.now()));
        } catch (RuntimeException e) {
            log.warn("[{}] Intent: what the agent asked for that ran couldn't be told with its work ({})",
                    correlationId, e.getClass().getSimpleName());
        }
    }

    /** Whether the agent's session would supply its own credentials for this call; unknown counts as yes. */
    private boolean carriesCallerCredentials(Hop hop, String protocol) {
        try {
            return resolveAdapter(protocol).carriesCallerCredentials(hop);
        } catch (RuntimeException e) {
            return true;
        }
    }

    /**
     * Build order step 71: a tool call the person approved and that already ran, asked again by the agent that asked for
     * it while the person finishes the answer. The agent gets the call's kept answer exactly as the approved run got it
     * (its blocks, its structured part and the tool's own error flag), and nothing is sent again. The hold check
     * recorded it; the answer was checked for what it carries when the approved call ran. Since build order step 88 a
     * prompt's answer and a resource read's contents are kept and handed back the same way, and since build order step
     * 89 the other agent's reply to work handed to it, to the agent that handed it over.
     */
    private CapabilityResult servedAnswer(Hop hop, HoldOutcome held, String correlationId, String publicName) {
        KeptAnswer kept = hop.keptAnswer();
        log.info("[{}] Intent: '{}' got the kept answer of approved hold {}; nothing was sent again",
                correlationId, publicName, held.holdId());
        return switch (hop.capabilityType()) {
            case PROMPT -> McpAdapter.promptAnswerOf(kept.prompt());
            case RESOURCE -> McpAdapter.resourceAnswerOf(kept.contents());
            case SKILL -> A2aAdapter.answerOf(kept.reply());
            default -> McpAdapter.answerOf(kept.toolResult());
        };
    }

    /**
     * Build order step 88: whether a step of this type goes with the caller's own credentials when it has them: a tool
     * call, a prompt and a resource read (an MCP step). Work handed to another agent goes with its delegation token.
     */
    static boolean usesCallerCredentials(CapabilityType type) {
        return type == CapabilityType.TOOL || type == CapabilityType.PROMPT || type == CapabilityType.RESOURCE;
    }

    /**
     * Build order step 88: a refusal that is really a step waiting for the person carries the hold it waits on, so the
     * door can hand the caller its reference with it (a tool's waiting handle, the asking agent's waiting task); any
     * other refusal is returned as it is.
     */
    static CapabilityResult waitingOr(CapabilityResult refused, HoldOutcome held) {
        return held != null && held.waiting() && held.holdId() != null
                ? CapabilityResult.waiting(refused.summary(), held.holdId(), approvalDetail(held)) : refused;
    }

    /**
     * Build order step 88: a prompt or resource step the person's answer decides, refused with the gateway's code and
     * plain words; one that waits for the person names the hold it waits on, for the door to hand the caller.
     */
    static StepRefusedException heldRefusal(HoldOutcome held) {
        String message = String.format("[%d] %s: %s", approvalCode(held).getCode(), approvalCode(held).getMessage(),
                approvalDetail(held));
        return held.waiting() && held.holdId() != null ? new StepRefusedException(message, held.holdId())
                : new StepRefusedException(message);
    }

    /** -33020 only while a card is really waiting for the person; any other refusal is -33003. */
    static GatewayErrorCode approvalCode(HoldOutcome held) {
        return held.waiting() ? GatewayErrorCode.APPROVAL_REQUIRED : GatewayErrorCode.PDP_DENIED;
    }

    /**
     * What the agent is told when a step was blocked only because its tool changed beyond wording since it was reviewed
     * (build order step 41).
     */
    static final String TOOL_CHANGED_TEXT = "This tool changed since it was reviewed and needs an admin's approval "
            + "before it can be used this way, so this step was not run.";

    /** What an agent is told when its handover carried an address the request doesn't have (build order step 63). */
    static final String HANDOVER_ADDRESS_TEXT = "This message for another agent carries an address the person's "
            + "request doesn't include, so this step was not run. Hand the work over without it.";

    /** What an agent is told when its handover's message couldn't be checked (build order step 63). */
    static final String HANDOVER_UNCHECKED_TEXT = "This message for another agent is too large or too deeply encoded "
            + "to check, so this step was not run. Hand the work over in plain, shorter words.";

    /**
     * What an agent is told when its handover, in a request that changes something, carried an amount of money the
     * request doesn't allow (build order step 66).
     */
    static final String HANDOVER_AMOUNT_TEXT = "This message for another agent carries an amount of money the person's "
            + "request doesn't allow, so this step was not run. Hand the work over without it, or within the amounts "
            + "the person named.";

    /**
     * What an agent is told when its look-up was left out instead of asked about, because the person's request already
     * says everything its changes and sends need, or they already said what to add to it (build order step 115): to go
     * on without it and say so, so an agent handed only a part of the work tells the one that has the whole request,
     * and how to have the person asked when that request can't be done without it.
     */
    static final String LEFT_OUT_TEXT = "This look-up was left out: the person's request doesn't name what it reads. "
            + "Go on without it, and say in your answer that it was left out. Only if the person's request can't be "
            + "done without it, make this same call again: the person is then asked about it.";

    /** The agent's plain-words detail (for a step in Off, exactly as before). */
    static String approvalDetail(HoldOutcome held) {
        return held.detail() != null ? held.detail() : APPROVAL_REQUIRED_DETAIL;
    }

    /**
     * What an agent is told when an administrator's access rule blocked its step (build order step 52): never the
     * rule's id or name, in any mode.
     */
    static final String ACCESS_RULE_TEXT = "An access rule blocked this step, so it was not run.";

    /** What an agent is told when no access rule allows its step (build order step 52), in any mode. */
    static final String NO_ACCESS_RULE_TEXT = "No access rule allows this step, so it was not run.";

    /**
     * What the agent is told on a DENY (piece 12). When one of the gateway's own intent rules decided, a plain
     * sentence for that rule: no rule id, and nothing from the person's request; with several, the first in the
     * rules' order. When the rules engine itself failed, the plain fail-closed sentence, never the engine's error
     * (M1, in every state). Any other deny reads one of two fixed sentences, an administrator's rule or no rule
     * (build order step 52): an agent never sees a rule's id or name, in any mode.
     */
    static String agentDenyReason(PolicyEvaluationResult result) {
        return agentDenyReason(result, null);
    }

    /**
     * As {@link #agentDenyReason(PolicyEvaluationResult)}, for a step: when the request already ran a step while task
     * checks were off (M0b), the "no current request" rule's sentence says so, and how to go on. When an On step
     * reached the repeat limit (M1), the loop rule's sentence, whatever rule decided: the step ends the request. When
     * a change or a send was refused because the request couldn't be read (M1), a sentence that says so.
     */
    static String agentDenyReason(PolicyEvaluationResult result, Hop hop) {
        if ("EVAL_ERROR".equals(result.decidedBy())) {
            return FAIL_CLOSED_REASON;
        }
        if (result.isDenied() && loopReached(hop)) {
            Optional<IntentRules.Rule> loop = IntentRules.find(IntentRules.LOOP);
            if (loop.isPresent() && loop.get().agentReason() != null) {
                return loop.get().agentReason();
            }
        }
        // Blocked only by what its tool's change sets off (build order step 41): say the tool changed, not that nobody
        // reviewed it. After the repeat limit, which ends the request whatever else is true.
        if (result.isDenied() && PolicyEvaluationResult.NOTICE_TOOL_CHANGED.equals(result.getNotice())) {
            return TOOL_CHANGED_TEXT;
        }
        // Refused only for what its message to another agent carries (build order step 63): say what to leave out.
        if (result.isDenied() && PolicyEvaluationResult.NOTICE_HANDOVER_ADDRESS.equals(result.getNotice())) {
            return HANDOVER_ADDRESS_TEXT;
        }
        if (result.isDenied() && PolicyEvaluationResult.NOTICE_HANDOVER_UNCHECKED.equals(result.getNotice())) {
            return HANDOVER_UNCHECKED_TEXT;
        }
        if (result.isDenied() && PolicyEvaluationResult.NOTICE_HANDOVER_AMOUNT.equals(result.getNotice())) {
            return HANDOVER_AMOUNT_TEXT;
        }
        java.util.Set<String> ids = result.getMatchedPolicies() != null ? result.getMatchedPolicies() : Set.of();
        // The gateway's own rule that decided, the first in the rules' order when several did.
        Optional<IntentRules.Rule> rule = IntentRules.ALL.stream()
                .filter(r -> ids.contains(r.id()) && r.agentReason() != null)
                .findFirst();
        if (rule.isPresent()) {
            String id = rule.get().id();
            if (IntentRules.NO_VALID_TASK.equals(id) && ranWithChecksOff(hop)) {
                return OFF_STEP_TEXT;
            }
            if ((IntentRules.OFF_TASK.equals(id) || IntentRules.SEND_NOT_ASKED.equals(id)) && couldNotBeRead(hop)) {
                return switch (reasonCode(hop)) {
                    case NOT_SET_UP -> NOT_SET_UP_STEP_TEXT;
                    case NOTHING_TYPED -> NOTHING_TYPED_STEP_TEXT;
                    case TYPING_NOT_MARKED -> TYPING_NOT_MARKED_STEP_TEXT;
                    default -> FALLBACK_STEP_TEXT;
                };
            }
            if (IntentRules.OFF_TASK.equals(id) && leftOut(hop)) {
                return LEFT_OUT_TEXT;
            }
            return rule.get().agentReason();
        }
        boolean byRule = ids.stream().anyMatch(id -> id != null && !id.isBlank());
        return byRule ? ACCESS_RULE_TEXT : NO_ACCESS_RULE_TEXT;
    }

    /**
     * Whether this On step reached its request's repeat limit (M1). Only On: in Watch only the enforced answer is
     * Off's, which has no facts, so the agent is told what Off tells it.
     */
    private static boolean loopReached(Hop hop) {
        if (hop == null || !hop.stepMode().mode().enforces()) {
            return false;
        }
        Map<String, Object> facts = hop.intentFacts();
        return facts != null && Boolean.TRUE.equals(facts.get(IntentFacts.LOOP));
    }

    /**
     * Whether the step was refused because its request couldn't be read with confidence (M1), or wasn't read because
     * the app isn't set up for it (build order step 45), or because nothing in it was typed or the app didn't say what
     * was (build order step 74).
     */
    private static boolean couldNotBeRead(Hop hop) {
        ReasonCode code = reasonCode(hop);
        return code == ReasonCode.REQUEST_NOT_READ || code == ReasonCode.NOT_SET_UP
                || code == ReasonCode.NOTHING_TYPED || code == ReasonCode.TYPING_NOT_MARKED;
    }

    /** Whether the step is a look-up its request has no need of (build order step 115). */
    private static boolean leftOut(Hop hop) {
        ReasonCode code = reasonCode(hop);
        return code != null && code.leftOut();
    }

    /** The code of the step's reason (build order step 52), or null: the code decides, never the words. */
    private static ReasonCode reasonCode(Hop hop) {
        Map<String, Object> facts = hop == null ? null : hop.intentFacts();
        return facts == null ? null : ReasonCode.of(facts.get(IntentFacts.REASON_CODE)).orElse(null);
    }

    /** Whether the step's request already ran a step while task checks were off (M0b). */
    private static boolean ranWithChecksOff(Hop hop) {
        if (hop == null) {
            return false;
        }
        return hop.runOffSeen() || reasonCode(hop) == ReasonCode.RAN_WITH_CHECKS_OFF;
    }

    /** What the records say about a step whose request was stopped after the step was decided (M1). */
    static final String STOPPED_BEFORE_SENDING = "The request was stopped before this step was sent.";

    /**
     * D20 (M1, On only): a step whose request was stopped after the step was decided isn't sent. Checked once the
     * step's token is minted and before anything is handed over, so a Stop that lands while the step is being prepared
     * still keeps it from leaving. The hop notes the stop, so the person's step list reads "your request was stopped",
     * and the refusal is recorded. Build order step 89: a change or send covered by the card the person approved for
     * the run that caused it takes that card's one use here, as it is sent, so a step refused before this point doesn't
     * spend it; a second one isn't sent. Returns the agent's plain reason, or null when the step may be sent.
     */
    private String stoppedBeforeSending(Hop hop, String correlationId, String sessionId, String serverName,
                                        String publicName, String requestId, String clientName, int seq) {
        String text = stoppedText(hop);
        String noted = STOPPED_BEFORE_SENDING;
        if (text == null) {
            text = approvedChangeTaken(hop);
            if (text == null) {
                return null;
            }
            noted = APPROVED_CHANGE_MADE;
            HoldOutcome made = new HoldOutcome(HoldOutcome.Result.APPROVED_CHANGE_MADE, hop.approvedChangeCard(),
                    false, text);
            hop.noteHoldOutcome(made);
            log.warn("[{}] Intent: the change the approved card allows was already made; '{}' not sent", correlationId,
                    publicName);
            HoldService holds = holdService;
            if (holds != null) { // the run's report shows why it wasn't sent, naming the card
                holds.recordApprovedChangeMade(new HoldRequest(hop, null, hop.stepMode().tenant(), hop.protocol(),
                        null, sessionId, correlationId, clientName, null, null, seq, false, null), made);
            }
        } else {
            hop.noteHoldOutcome(new HoldOutcome(HoldOutcome.Result.CANCELLED, null, false, text));
            log.warn("[{}] Intent: the request was stopped after '{}' was decided; not sent", correlationId,
                    publicName);
        }
        inFlightRegistry.fail(correlationId, noted);
        try {
            auditService.auditOrchestrationError(correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.PDP_DENIED, noted, requestId, clientName, LocalDateTime.now(), seq);
        } catch (RuntimeException e) {
            log.warn("[{}] Intent: couldn't record the step that wasn't sent ({})", correlationId,
                    e.getClass().getSimpleName());
        }
        return text;
    }

    /**
     * Build order step 89: the agent's reason when an On step's change or send, covered by the card the person approved
     * for the run that caused it, can't take that card's one use (it was taken by an earlier step, or can't be
     * recorded); null when it took it, or when the step needs none.
     */
    private String approvedChangeTaken(Hop hop) {
        UUID card = hop != null ? hop.approvedChangeCard() : null;
        if (card == null || hop.stepMode() == null || hop.stepMode().mode() == null
                || !hop.stepMode().mode().enforces()) {
            return null;
        }
        HoldService holds = holdService;
        return holds != null && holds.useApprovedChange(card, Instant.now()) ? null : APPROVED_CHANGE_MADE;
    }

    /** Build order step 89: why a second change or send under one approved card wasn't sent. */
    static final String APPROVED_CHANGE_MADE = "The change the person approved was already made once, so this step "
            + "was not run.";

    /**
     * The agent's reason for an On step whose request is stopped in this gateway, or null when it isn't. A request
     * that ran a step while task checks were off says how to go on; any other stop (the person's, either limit) gets
     * the "no current request" rule's sentence, as a decision on the stopped request would.
     */
    static String stoppedText(Hop hop) {
        if (hop == null || hop.stepMode() == null || hop.stepMode().mode() == null
                || !hop.stepMode().mode().enforces()) {
            return null;
        }
        IntentReservation r = hop.intentReservation();
        TaskState state = r != null ? r.state() : null;
        if (state == null || !state.isStopped()) {
            return null;
        }
        if (TaskStore.STOP_INTENT_OFF.equals(state.stopCode())) {
            return OFF_STEP_TEXT;
        }
        return IntentRules.find(IntentRules.NO_VALID_TASK).map(IntentRules.Rule::agentReason)
                .orElse(FAIL_CLOSED_REASON);
    }

    /**
     * The call failed before anything left the gateway (no live session for the server, or an agent the gateway doesn't
     * know): noted for the person's step list (piece 13), so it reads "not run" instead of "sent", and on the step's
     * error record, so a run's report reads "not sent" too (build order step 69). The reply and the counts are as
     * before.
     */
    private static void notSentIf(Hop hop, Exception e) {
        if (e instanceof SessionMissingException || e instanceof NotSentException) {
            hop.markNotSentAfterAll();
        }
    }

    /**
     * Build order step 90: the response scanner reads a step's answer for planted instructions before the agent gets
     * it, a tool's reported failure too (its words reach the agent as well). Found, the step's request counts as having
     * read outside content from the moment the step is settled, whatever its tool is. Only for a step of a request.
     */
    private void notePlantedInstructions(Hop hop, CapabilityResult result) {
        if (hop == null || result == null || hop.taskRef() == null || egressClassificationService == null) {
            return;
        }
        String text = result.fullText() != null && !result.fullText().isEmpty() ? result.fullText() : result.summary();
        if (egressClassificationService.plantedInstructions(text)) {
            hop.markPlantedInstructions();
            log.warn("Intent: planted instructions found in the answer of '{}'; its request now counts as having read "
                    + "outside content", hop.publicName());
        }
    }

    /** After a hop, whatever its outcome: keeps the counts of a sent step, gives back those of one that wasn't. */
    private void finishIntent(Hop hop) {
        IntentFactsService facts = intentFactsService;
        if (facts != null) {
            try {
                facts.finish(hop);
            } catch (RuntimeException e) {
                log.warn("Intent facts: settling the hop failed ({})", e.getClass().getSimpleName());
            }
        }
    }

    public HopOrchestrator(CapabilityRegistryService registryService,
                           GatewayAuditService auditService,
                           InFlightRequestRegistry inFlightRegistry,
                           ObjectMapper objectMapper,
                           AgentRegistryService agentRegistryService,
                           AgentCapabilityFilterService capabilityFilterService,
                           CedarPolicyEngine cedarPolicyEngine,
                           PolicyContextBuilder policyContextBuilder,
                           List<ProtocolAdapter> adapters,
                           HopTokenMinter hopTokenMinter,
                           ActChainBuilder actChainBuilder,
                           EgressClassificationService egressClassificationService) {
        this.registryService = registryService;
        this.auditService = auditService;
        this.inFlightRegistry = inFlightRegistry;
        this.objectMapper = objectMapper;
        this.agentRegistryService = agentRegistryService;
        this.capabilityFilterService = capabilityFilterService;
        this.cedarPolicyEngine = cedarPolicyEngine;
        this.policyContextBuilder = policyContextBuilder;
        Map<String, ProtocolAdapter> byProtocol = new HashMap<>();
        for (ProtocolAdapter a : adapters) {
            byProtocol.put(a.protocol(), a);
        }
        this.adapterByProtocol = byProtocol;
        this.hopTokenMinter = hopTokenMinter;
        this.actChainBuilder = actChainBuilder;
        this.egressClassificationService = egressClassificationService;
    }

    /**
     * Dispatch a hop through the governance lifecycle. Returns a protocol-neutral {@link CapabilityResult};
     * the caller (the protocol's inbound facade) maps its {@code payload} back to its own wire type.
     */
    public CapabilityResult handle(Hop hop) {
        String traceId = resolveTraceId(hop);
        hop.setTraceId(traceId);
        MDC.put("traceId", traceId);
        // The hop's tenant, for audit rows persisted off this thread. The downstream call's own record
        // (CLIENT_TOOL_INVOCATION) is written asynchronously under the gateway's outbound session, which has no
        // cached identity, so without this it falls back to "system" and the tenant's audit list never shows the
        // call. The audit executor copies MDC to its thread. The tenant the door decided from the sign-in comes
        // first (M0b, step 4), then a tenant the caller already put in the log context, then the session's.
        String outerTenant = MDC.get("wsTenant");
        String stepTenant = decidedTenant(hop);
        if (stepTenant == null) {
            stepTenant = outerTenant;
        }
        if (stepTenant == null) {
            stepTenant = auditService.resolveTenant(resolveSessionId(hop.requestContext()));
        }
        boolean tenantPut = stepTenant != null && !stepTenant.isBlank() && !stepTenant.equals(outerTenant);
        if (tenantPut) {
            MDC.put("wsTenant", stepTenant);
        }
        // The step's tenant, door and intent state, worked out once: every decision about the step reads this stamp.
        hop.stampMode(modeFor(stepTenant, stepDoor(hop, stepTenant)));
        putModeMdc(hop.stepMode());
        putEffectMdc(hop);
        // The step's run (M0b): the person's request it belongs to, in every state. Every record the step writes says it.
        String outerRun = MDC.get(MDC_RUN_ID);
        resolveRun(hop);
        if (hop.runId() != null) {
            MDC.put(MDC_RUN_ID, hop.runId().toString());
        } else {
            MDC.remove(MDC_RUN_ID);
        }
        try {
            return switch (hop.capabilityType()) {
                case TOOL -> handleToolCall(hop);
                case PROMPT -> handleGetPrompt(hop);
                case RESOURCE -> handleReadResource(hop);
                case SKILL -> handleSkillInvocation(hop);
                // Build order step 85: an agent reads a concrete address, never a template as such.
                case RESOURCE_TEMPLATE -> throw new IllegalArgumentException("A template is read through an address");
            };
        } finally {
            finishIntent(hop);
            MDC.remove("traceId");
            MDC.remove("correlationId");
            MDC.remove("protocol");
            removeModeMdc();
            if (outerRun != null) {
                MDC.put(MDC_RUN_ID, outerRun);
            } else {
                MDC.remove(MDC_RUN_ID);
            }
            if (tenantPut) {
                if (outerTenant != null) {
                    MDC.put("wsTenant", outerTenant);
                } else {
                    MDC.remove("wsTenant");
                }
            }
        }
    }

    /** The tenant the door decided from the request's sign-in, or {@code null} when it didn't decide one. */
    private static String decidedTenant(Hop hop) {
        RequestContext rc = hop.requestContext();
        Object tenant = rc != null && rc.attributes() != null
                ? rc.attributes().get(RequestAttributeKeys.TENANT) : null;
        return tenant instanceof String s && !s.isBlank() ? s : null;
    }

    /**
     * Fire-and-forget egress post-processing: hand the successful response's full text plus this hop's
     * governance context to the async classifier. Runs off the hot path and is fail-open — a post-processing
     * hiccup never affects the live call. Errors carry no response body, so they are not classified. The
     * classification row links back to its audit event by {@code correlationId} (the reliable 1:1 key).
     */
    /**
     * The tenant whose policies decide the step, so the custom values on its policy request come from the same
     * tenant (null before the step is stamped: no custom values).
     */
    private static String stepTenant(Hop hop) {
        return hop.stepMode() != null ? hop.stepMode().tenant() : null;
    }

    /** The step's own tenant, else the session's (a step always has one once handle() stamped it). */
    private String egressTenant(Hop hop, String sessionId) {
        String tenant = hop.stepMode() != null ? hop.stepMode().tenant() : null;
        return tenant != null && !tenant.isBlank() ? tenant : auditService.resolveTenant(sessionId);
    }

    private void fireEgress(Hop hop, String correlationId, String sessionId, String publicName,
                            String serverName, String consumer, String capabilityType,
                            UUID consumerAgentId, UUID descriptorServerId, Principal rootPrincipal,
                            CapabilityResult result) {
        notePlantedInstructions(hop, result);
        if (result == null || result.error()) {
            return;
        }
        try {
            boolean skill = "SKILL".equals(capabilityType);
            String producerKind = skill ? "AGENT" : "SERVER";
            UUID producerServerId = skill ? null : descriptorServerId;
            UUID producerAgentId = skill ? safeResolveAgentId(serverName) : null;
            // The OBO root (human/NHI on whose behalf this hop ran). ActChain.root() is authoritative for BOTH MCP and
            // A2A — A2A audit rows carry no human/nhi, so this is the only source that attributes A2A hops correctly.
            egressClassificationService.classifyAsync(
                    new EgressContext(
                            egressTenant(hop, sessionId),
                            correlationId,
                            hop.traceId(),
                            null, // sourceEventId — correlationId is the reliable 1:1 link to the audit event
                            hop.protocol(),
                            capabilityType,
                            publicName,
                            serverName,
                            consumer,
                            consumerAgentId,
                            producerKind,
                            producerServerId,
                            producerAgentId,
                            rootPrincipal != null ? rootPrincipal.type().name() : null,
                            rootPrincipal != null ? rootPrincipal.id() : null,
                            rootPrincipal != null ? rootPrincipal.username() : null,
                            rootPrincipal != null ? rootPrincipal.verified() : null),
                    result.fullText());
        } catch (Exception e) {
            // Enqueue must never break a working call; the async body is itself fail-open.
            log.debug("[{}] egress post-processing enqueue skipped: {}", correlationId, e.getMessage());
        }
    }

    /** Resolve a downstream agent's registry id by name (the skill producer's identity); null if unknown. */
    private UUID safeResolveAgentId(String agentName) {
        try {
            return agentRegistryService.resolveAgentIdByName(agentName);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * The request-scoped trace id (umbrella over every leg). Honors an id the inbound request carried
     * (lifted onto the request attributes as {@link RequestAttributeKeys#TRACE_ID} by the protocol's inbound
     * boundary); otherwise generates one. Distinct from the per-leg {@code correlationId}, and identical
     * across a multi-hop tree.
     */
    private String resolveTraceId(Hop hop) {
        RequestContext rc = hop.requestContext();
        Object fromCtx = rc != null ? rc.attributes().get(RequestAttributeKeys.TRACE_ID) : null;
        if (fromCtx != null && !String.valueOf(fromCtx).isBlank()) {
            return String.valueOf(fromCtx);
        }
        return UUID.randomUUID().toString().replace("-", "");
    }

    /**
     * The protocol dispatch seam. Selects the {@link ProtocolAdapter} for a hop by its resolved target protocol
     * ({@code MCP} / {@code A2A} / a partner-connector key). A new protocol registers its adapter (keyed by
     * {@link ProtocolAdapter#protocol()}) and is dispatched here with <em>no</em> change to the spine — this is
     * what lets A2A, gRPC, or a platform connector ride the same governance core. Falls back to the sole adapter
     * when only one is registered, so a single-protocol deployment needs no protocol stamped on its targets.
     */
    private ProtocolAdapter resolveAdapter(String protocol) {
        ProtocolAdapter adapter = protocol != null ? adapterByProtocol.get(protocol) : null;
        if (adapter != null) {
            return adapter;
        }
        if (adapterByProtocol.size() == 1) {
            return adapterByProtocol.values().iterator().next();
        }
        throw new IllegalStateException("No protocol adapter registered for '" + protocol
                + "' (registered: " + adapterByProtocol.keySet() + ")");
    }

    // ---------------------------------------------------------------------
    // TOOL
    // ---------------------------------------------------------------------

    private CapabilityResult handleToolCall(Hop hop) {
        RequestContext rc = hop.requestContext();
        String publicName = hop.publicName();

        String correlationId = UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        MDC.put("correlationId", correlationId);

        Object rawJsonRpcId = rc.attributes().get(RequestAttributeKeys.REQUEST_ID);
        String requestId = rawJsonRpcId != null ? String.valueOf(rawJsonRpcId) : null;

        String sessionId = resolveSessionId(rc);
        String clientName = resolveClientName(rc);

        agentRegistryService.recordRequest(sessionId);

        int seq = 0;

        GatewayErrorCode denialCode = governanceDenial(sessionId);
        if (denialCode != null) {
            log.warn("[{}] GOVERNANCE DENIED (defense-in-depth): session={}, tool={}, reason={}",
                    correlationId, sessionId, publicName, denialCode.getMessage());
            auditService.auditOrchestrationError(correlationId, sessionId, null, publicName,
                    denialCode, denialCode.getMessage(), requestId, clientName,
                    LocalDateTime.now(), ++seq);
            return buildErrorResult(denialCode, publicName);
        }

        UUID agentIdForAccess = agentRegistryService.getAgentIdForSession(sessionId);
        if (agentIdForAccess != null
                && !capabilityFilterService.isCapabilityAllowed(agentIdForAccess, publicName, "TOOL")) {
            log.warn("[{}] CAPABILITY ACCESS DENIED: session={}, tool={}, agent={}",
                    correlationId, sessionId, publicName, clientName);
            auditService.auditOrchestrationError(
                    correlationId, sessionId, null, publicName,
                    GatewayErrorCode.CAPABILITY_NOT_ALLOWED,
                    "Tool '" + publicName + "' is not permitted for this agent. "
                            + "Contact your gateway administrator to assign a capability profile.",
                    requestId, clientName,
                    LocalDateTime.now(), ++seq);
            auditService.auditCapabilityAccessDenied(sessionId, correlationId, clientName, publicName, "TOOL",
                    LocalDateTime.now(), ++seq);
            return buildErrorResult(GatewayErrorCode.CAPABILITY_NOT_ALLOWED, publicName);
        }
        if (agentIdForAccess != null && capabilityFilterService.hasProfiles(agentIdForAccess)) {
            auditService.auditCapabilityAccessGranted(sessionId, correlationId, clientName, publicName, "TOOL",
                    LocalDateTime.now(), ++seq);
        }

        log.info("Tool ORCHESTRATION START [{}]", correlationId);
        log.info("Tool: {}", publicName);
        log.info("Args: {}", hop.arguments() != null ? hop.arguments().keySet() : "null");
        log.info("Session: {}", sessionId != null ? sessionId : "unknown");
        log.info("Agent: {}", clientName);
        log.info("JSON-RPC ID: {}", requestId != null ? requestId : "n/a");

        long orchestrationStart = System.currentTimeMillis();

        auditService.auditOrchestrationToolExtracted(correlationId, publicName, sessionId, requestId, clientName,
                LocalDateTime.now(), ++seq);

        long lookupStart = System.currentTimeMillis();
        Optional<CapabilityDescriptor> optDescriptor = lookup(publicName, CapabilityDescriptor.CapabilityType.TOOL);
        long lookupDuration = System.currentTimeMillis() - lookupStart;

        if (optDescriptor.isEmpty()) {
            log.error("[{}] Tool '{}' NOT FOUND in capability registry", correlationId, publicName);
            auditService.auditOrchestrationError(
                    correlationId, sessionId, null, publicName,
                    GatewayErrorCode.CAPABILITY_NOT_FOUND,
                    "Tool '" + publicName + "' not found in capability registry",
                    requestId, clientName,
                    LocalDateTime.now(), ++seq);
            return buildErrorResult(GatewayErrorCode.CAPABILITY_NOT_FOUND, publicName);
        }

        CapabilityDescriptor descriptor = optDescriptor.get();
        String serverName = descriptor.getServerConfigName();
        String originalName = descriptor.getOriginalName();
        hop.resolve(serverName, originalName);

        log.info("[{}] Registry resolved: {} → server='{}', original='{}'",
                correlationId, publicName, serverName, originalName);

        auditService.auditOrchestrationRegistryLookup(
                correlationId, sessionId, publicName, serverName, lookupDuration, requestId, clientName,
                LocalDateTime.now(), ++seq);

        // Declared here and set inside the check, so a failure building either one refuses the step like any other
        // failure of the check, and is recorded as one.
        ActChain actChain;
        PolicyEvaluationRequest pdpRequest = null;
        PolicyEvaluationRequest offRequest = null; // Watch only: the request Off decides on (M0b)
        try {
            actChain = actChainBuilder.fromTransportContext(identityContext(rc), sessionId);
            pdpRequest = policyContextBuilder.buildForToolCall(
                    rc, publicName, serverName, originalName,
                    hop.arguments(), correlationId, sessionId, stepTenant(hop));
            pdpRequest.setActChain(actChain.toClaim());
            requireRun(hop);
            bindFrontDoor(hop, actChain);
            offRequest = withIntentFacts(hop, actChain, pdpRequest, descriptor.getInputSchema());

            auditService.auditPdpEvaluationRequested(
                    correlationId, sessionId, pdpRequest.getAgentName(),
                    publicName, "toolCall", serverName, offRequest, requestId, clientName,
                    LocalDateTime.now(), ++seq);
            hop.markPolicyRequested();

            Checked checked = checkPolicy(hop, offRequest, pdpRequest, Instant.now(), descriptor.getInputSchema(),
                    descriptor.getProtocol());
            PolicyEvaluationResult pdpResult = checked.enforced();
            hop.notePolicyDecision(pdpResult.getDecision(), pdpResult.decidedBy()); // the person's step list (piece 13)

            // Audit the decision, but NEVER let an audit-write failure bypass enforcement — the deny check
            // below must run regardless of whether the audit row persisted.
            try {
                auditDecision(hop, checked.wouldHave(),
                        correlationId, sessionId, pdpRequest.getAgentName(),
                        publicName, "toolCall", pdpResult.getDecision(),
                        pdpResult.decidedBy(), pdpResult.getReason(),
                        serverName, pdpResult, pdpResult.getEvaluationDurationMs(),
                        requestId, clientName,
                        LocalDateTime.now(), ++seq);
            } catch (RecordNotSavedException notSaved) {
                // Build order step 56: a step that would go ahead or be held needs its decision on record first. A
                // refusal stands anyway; only its record is missing (counted).
                if (pdpResult.isAllowed() || pdpResult.isApprovalRequired()) {
                    return refusedNotRecorded(hop, correlationId, "tool", publicName, serverName);
                }
            } catch (Exception ae) {
                log.error("[{}] PDP decision audit write failed — continuing to enforce the decision: {}",
                        correlationId, ae.getMessage());
            }

            // Fail closed: anything that is not a clear ALLOW stops here (DENY, REQUIRE_APPROVAL, or any
            // unexpected decision value). An approval answer is held for the person by holdForApproval (piece 8).
            if (!pdpResult.isAllowed()) {
                if (pdpResult.isApprovalRequired()) {
                    log.warn("[{}] PDP REQUIRE_APPROVAL: agent='{}', tool='{}', reason='{}'",
                            correlationId, pdpRequest.getAgentName(), publicName, pdpResult.getReason());
                    HoldOutcome held = holdForApproval(hop, actChain, sessionId, descriptor.getProtocol(),
                            agentIdForAccess, correlationId, clientName, pdpRequest, pdpResult, ++seq,
                            descriptor.getInputSchema());
                    if (held.served() && hop.keptAnswer() != null) {
                        return servedAnswer(hop, held, correlationId, publicName);
                    }
                    return waitingOr(buildErrorResult(approvalCode(held), publicName, serverName,
                            approvalDetail(held)), held);
                }
                log.warn("[{}] PDP DENIED: agent='{}', tool='{}', reason='{}'",
                        correlationId, pdpRequest.getAgentName(), publicName, pdpResult.getReason());
                return buildErrorResult(GatewayErrorCode.PDP_DENIED,
                        publicName, serverName,
                        "Policy violation: " + agentDenyReason(pdpResult, hop));
            }

            log.info("[{}] PDP ALLOWED: agent='{}', tool='{}' ({}ms)",
                    correlationId, pdpRequest.getAgentName(), publicName,
                    pdpResult.getEvaluationDurationMs());

            // Intent on: a call that already has a hold in this request runs only through that hold (piece 8).
            HoldOutcome prior = priorHold(hop, actChain, sessionId, descriptor.getProtocol(), agentIdForAccess,
                    correlationId, clientName, pdpRequest, pdpResult, seq + 1, descriptor.getInputSchema());
            if (prior != null) {
                if (prior.served() && hop.keptAnswer() != null) {
                    return servedAnswer(hop, prior, correlationId, publicName);
                }
                log.warn("[{}] Intent: tool='{}' already has a hold in this request ({}); not run here",
                        correlationId, publicName, prior.result());
                return waitingOr(buildErrorResult(approvalCode(prior), publicName, serverName,
                        approvalDetail(prior)), prior);
            }

        } catch (Exception e) {
            // Fail-CLOSED: any error building the request or evaluating policy denies the call. A fault in the
            // gate must never fall through into execution (this previously swallowed the error and continued).
            // The refusal is recorded like any other (the check, then a refusal decided by the failure), and the
            // caller is told plainly, never the error's own text.
            log.error("[{}] PDP evaluation error — failing CLOSED (tool DENIED): {}", correlationId, e.getMessage(), e);
            recordFailClosed(hop, correlationId, sessionId, "toolCall", serverName,
                    offRequest != null ? offRequest : pdpRequest, requestId, clientName, seq);
            return buildErrorResult(GatewayErrorCode.PDP_DENIED, publicName, serverName, FAIL_CLOSED_REASON);
        }

        hop.setProtocol(descriptor.getProtocol());
        MDC.put("protocol", hop.protocol()); // stamp the leg's protocol so audit rows record A2A vs MCP
        ProtocolAdapter adapter = resolveAdapter(hop.protocol());

        if (!adapter.isTargetConnected(serverName)) {
            log.error("[{}] Server '{}' is not connected — rejecting immediately", correlationId, serverName);
            String why = adapter.notConnectedReason(serverName); // says so when the gateway is reconnecting it
            if (why == null || why.isBlank()) {
                why = "Server '" + serverName + "' is not connected";
            }
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.SERVER_UNAVAILABLE,
                    why,
                    requestId, clientName,
                    LocalDateTime.now(), ++seq, true);
            return buildErrorResult(GatewayErrorCode.SERVER_UNAVAILABLE,
                    publicName, serverName, why);
        }

        String clientSessionId = null;
        clientSessionId = adapter.downstreamSessionId(serverName);

        String agentName = "unknown";
        String agentVersion = "";
        try {
            ClientInfo ci = rc.clientInfo();
            if (ci != null) {
                agentName = ci.name() != null ? ci.name() : "unknown";
                agentVersion = ci.version() != null ? ci.version() : "";
            }
        } catch (Exception ignored) {}
        inFlightRegistry.register(correlationId, publicName, serverName, originalName,
                sessionId, requestId, agentName, agentVersion);
        if (hop.runId() != null) {
            inFlightRegistry.updateRun(correlationId, hop.runId().toString());
        }
        if (hop.taskRef() != null) {
            inFlightRegistry.updateTask(correlationId, hop.taskRef().id()); // build order step 73
        }
        if (clientSessionId != null) {
            inFlightRegistry.updateClientSession(correlationId, clientSessionId);
        }

        JsonNode argsAsJson;
        try {
            argsAsJson = objectMapper.valueToTree(
                    hop.arguments() != null ? hop.arguments() : java.util.Map.of());
        } catch (Exception e) {
            log.error("[{}] Failed to convert arguments: {}", correlationId, e.getMessage());
            inFlightRegistry.fail(correlationId, "Argument conversion failed: " + e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.ORCHESTRATION_FAILURE,
                    "Argument conversion failed: " + e.getMessage(),
                    requestId, clientName,
                    LocalDateTime.now(), ++seq);
            return buildErrorResult(GatewayErrorCode.ORCHESTRATION_FAILURE,
                    publicName, serverName, "Argument conversion failed: " + e.getMessage());
        }

        inFlightRegistry.updateRequest(correlationId, inFlightInputs(argsAsJson));

        MintedToken minted;
        try {
            minted = hopTokenMinter.mintForHop(hop, sessionId, actChain,
                    requestId, correlationId, ++seq);
        } catch (StsMintException e) {
            log.error("[{}] STS mint failed — denying tool (fail-closed): {}", correlationId, e.getMessage());
            inFlightRegistry.fail(correlationId, "STS mint failed: " + e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.PDP_DENIED, "Delegation token mint failed: " + e.getMessage(),
                    requestId, clientName, LocalDateTime.now(), ++seq);
            return buildErrorResult(GatewayErrorCode.PDP_DENIED, publicName, serverName,
                    "Delegation token unavailable");
        }

        String stoppedReason = stoppedBeforeSending(hop, correlationId, sessionId, serverName, publicName, requestId,
                clientName, seq + 1);
        if (stoppedReason != null) {
            return buildErrorResult(GatewayErrorCode.PDP_DENIED, publicName, serverName,
                    "Policy violation: " + stoppedReason);
        }

        boolean usingAgentToken = adapter.applyCredentials(hop, correlationId);
        inFlightRegistry.updateTokenMode(correlationId,
                minted != null ? "STS-OBO" : (usingAgentToken ? "AGENT-PROVIDED" : "CONFIG"));
        noteWatchSent(hop, descriptor.getInputSchema());

        long callStart = System.currentTimeMillis();
        try {
            log.info("[{}] Forwarding to enterprise server '{}' → tool '{}' (token: {})",
                    correlationId, serverName, originalName,
                    usingAgentToken ? "AGENT-PROVIDED" : "CONFIG");

            hop.markDispatched();
            CapabilityResult result =
                    adapter.callTool(hop, argsAsJson, correlationId, LocalDateTime.now(), ++seq);
            // Build order step 96: the answer is checked against the shape the tool declares before the agent sees it.
            boolean withheld = withholdsAnswer(hop, descriptor.getOutputSchema(), result);
            hop.markResultOk(result != null && !result.error() && !withheld);
            hop.markDownstreamFailed(result != null && result.downstreamFailed());

            long callDuration = System.currentTimeMillis() - callStart;
            long totalDuration = System.currentTimeMillis() - orchestrationStart;

            inFlightRegistry.updateResponse(correlationId, result.summary(), result.itemCount(), result.itemTypes());
            inFlightRegistry.updateTimings(correlationId, lookupDuration, callDuration);

            auditService.auditOrchestrationCallForwarded(
                    correlationId, sessionId, serverName, originalName, callDuration, requestId, clientName,
                    LocalDateTime.now(), ++seq, "TOOL", null, false, hop.answerWouldBeWithheld());

            if (withheld) {
                agentRegistryService.updateLastActivity(sessionId);
                return answerWithheld(hop, correlationId, sessionId, serverName, publicName, requestId, clientName,
                        ++seq);
            }
            // Build order step 97: a read's answer that matched its declared shape binds what the system wrote in it.
            observeAnswer(hop, descriptor.getOutputSchema(), result, correlationId);
            // Build order step 98: a read of what an earlier answer brought back keeps its answer for the person.
            CapabilityResult waiting = heldAnswer(hop, actChain, sessionId, descriptor, agentIdForAccess,
                    correlationId, clientName, pdpRequest, result, ++seq);
            if (waiting != null) {
                inFlightRegistry.complete(correlationId);
                agentRegistryService.updateLastActivity(sessionId);
                return waiting;
            }

            inFlightRegistry.complete(correlationId);

            agentRegistryService.updateLastActivity(sessionId);

            fireEgress(hop, correlationId, sessionId, publicName, serverName, clientName, "TOOL",
                    agentIdForAccess, descriptor.getServerId(), actChain.root(), result);

            log.info("ORCHESTRATION COMPLETE [{}]", correlationId);
            log.info("Tool: {} → {}.{}", publicName, serverName, originalName);
            log.info("Response: {} content item(s)", result.itemCount());
            log.info("Forward: {}ms | Total: {}ms", callDuration, totalDuration);
            log.info("Token: {}", usingAgentToken ? "agent-provided" : "config-based");
            log.info("In-flight: {} active", inFlightRegistry.getActiveCount());

            return result;

        } catch (IllegalArgumentException e) {
            log.error("[{}] Server '{}' unavailable: {}", correlationId, serverName, e.getMessage());
            notSentIf(hop, e);

            inFlightRegistry.fail(correlationId, e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.SERVER_UNAVAILABLE, e.getMessage(),
                    requestId, clientName,
                    LocalDateTime.now(), ++seq, hop.notSentAfterAll());

            return buildErrorResult(GatewayErrorCode.SERVER_UNAVAILABLE,
                    publicName, serverName, e.getMessage());

        } catch (NotSentException e) {
            // The server couldn't be reached, so nothing left the gateway: the step reads "not run" (Step 50, found in
            // its live check, where it read "sent, but no clear answer came back" under a 60-line error).
            log.warn("[{}] Not sent: '{}' on '{}': {}", correlationId, publicName, serverName, e.getMessage());
            hop.markNotSentAfterAll();

            inFlightRegistry.fail(correlationId, e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.SERVER_UNAVAILABLE, e.getMessage(),
                    requestId, clientName,
                    LocalDateTime.now(), ++seq, hop.notSentAfterAll());

            return buildErrorResult(GatewayErrorCode.SERVER_UNAVAILABLE,
                    publicName, serverName, e.getMessage());

        } catch (Exception e) {
            log.error("[{}] Orchestration failure for '{}' on '{}': {}",
                    correlationId, publicName, serverName, e.getMessage(), e);

            inFlightRegistry.fail(correlationId, e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.ORCHESTRATION_FAILURE, e.getMessage(),
                    requestId, clientName,
                    LocalDateTime.now(), ++seq);

            return buildErrorResult(GatewayErrorCode.ORCHESTRATION_FAILURE,
                    publicName, serverName, e.getMessage());
        } finally {
            if (usingAgentToken) {
                adapter.clearCredentials(correlationId);
            }
        }
    }

    /**
     * Build order step 96: the step's answer withheld from the agent. The call ran (its records say it was sent and
     * answered), so the agent is told it ran and why its answer was withheld, with the gateway's code for it, and
     * nothing of the answer reaches it.
     */
    private CapabilityResult answerWithheld(Hop hop, String correlationId, String sessionId, String serverName,
                                            String publicName, String requestId, String clientName, int seq) {
        log.warn("[{}] The answer of tool '{}' on '{}' was withheld: {}", correlationId, publicName, serverName,
                hop.answerWithheld());
        inFlightRegistry.fail(correlationId, "the answer didn't match the shape the tool declares");
        auditService.auditOrchestrationError(correlationId, sessionId, serverName, publicName,
                GatewayErrorCode.ANSWER_WITHHELD, hop.answerWithheld(), requestId, clientName, LocalDateTime.now(),
                seq);
        return buildErrorResult(GatewayErrorCode.ANSWER_WITHHELD, publicName, serverName, hop.answerWithheld());
    }

    // ---------------------------------------------------------------------
    // APPROVED TOOL CALL (intent-authZ piece 9) — a held call the person approved, run once
    // ---------------------------------------------------------------------

    static final String RUN_DONE = "Done. It ran once.";
    static final String RUN_TOOL_ERROR = "It ran, but the service reported a problem.";
    static final String RUN_NO_TOKEN = "Approved, but not sent: the delegation token couldn't be issued.";
    static final String RUN_NOT_SENT = "Approved, but not sent: the service wasn't connected.";
    static final String RUN_UNKNOWN = "No clear answer from the service: it may or may not have run.";
    /** Build order step 96: the approved call ran, but its answer didn't match the shape the tool declares. */
    static final String RUN_ANSWER_WITHHELD = "It ran, but its answer didn't match the shape the tool declares, so the "
            + "gateway withheld it.";
    static final String RUN_SERVER_DOWN = "The service isn't connected right now. Nothing was sent; try again shortly.";

    /**
     * Runs a held tool call the person approved, once (piece 9). Everything is checked again first, on the verified
     * hold's own record, and nothing is claimed or sent if any check refuses: the agent is still allowed and may still
     * use the tool (by its recorded id, since its session may be gone), the tool is still the one that was held, the
     * task's facts are worked out fresh on the exact arguments, the rules allow it or ask only what the person just
     * answered, and the server is connected. Only then is the hold claimed ({@code claim}; exactly one caller can win),
     * a delegation token minted with the task sealed in, and the call sent with the server's own credentials (never
     * the agent's). It writes the same records as any call, under the held step's trace. The result goes back to the
     * caller (the person), never to an agent.
     *
     * <p>Returns NOT_RUN or NOT_CLAIMED when nothing was sent; DONE, FAILED or OUTCOME_UNKNOWN once claimed. The caller
     * finishes the hold. The run is in On whatever the tenant's state is now: a card exists only because a step was
     * held in On, and the person's answer to it is run as approved, with every check made again.
     *
     * @param call  the approved call, from the verified hold
     * @param hop   the call to run, carrying the exact arguments
     * @param claim claims the hold; true only for the one caller that may run it
     */
    public ApprovedRun runApproved(ApprovedCall call, Hop hop, BooleanSupplier claim) {
        IntentFactsService facts = intentFactsService;
        HoldService holds = holdService;
        if (facts == null || holds == null || call == null || hop == null || claim == null) {
            return ApprovedRun.notRun("UNAVAILABLE", "Approvals aren't available right now.", false, null, null);
        }
        IntentModeSource modes = intentModeSource;
        long version = 0L;
        if (modes != null) {
            try {
                StepMode now = modes.modeFor(call.tenant(), call.door());
                version = now != null ? now.version() : 0L;
            } catch (RuntimeException e) {
                version = 0L; // the run is in On either way; only the version it records is unknown
            }
        }
        hop.stampMode(StepMode.approvedCard(call.tenant(), version, call.door()));
        String correlationId = UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        String traceId = call.traceId() != null && !call.traceId().isBlank()
                ? call.traceId() : UUID.randomUUID().toString().replace("-", "");
        Map<String, String> savedMdc = MDC.getCopyOfContextMap();
        String savedTenant = TenantContext.get();
        MDC.put("traceId", traceId);
        MDC.put("correlationId", correlationId);
        MDC.put("wsTenant", call.tenant());
        putModeMdc(hop.stepMode()); // after the copy above, so the restore below removes them from this thread
        putEffectMdc(hop);
        TenantContext.set(call.tenant()); // the agent's session may be gone; the run is in the hold's tenant
        hop.setTraceId(traceId);
        hop.setTaskRef(call.taskRef());
        hop.markApprovedRun(); // its hold shows how it went; it isn't a new step in the person's list (piece 13)
        hop.setApprovedHold(call.holdId()); // build order step 101: the run takes the money its card kept counted
        // The run is the held step's request (M0b), from the verified hold. A request that ran a step while task
        // checks were off since then can't go on: the run of its card is refused like any of its steps.
        if (call.runId() != null) {
            hop.setRun(call.runId(), RunOrigin.CARRIED);
            MDC.put(MDC_RUN_ID, call.runId().toString());
            RunService runs = runService;
            if (runs != null && runs.offSeen(call.runId(), call.tenant())) {
                hop.markRunOffSeen();
            }
        } else {
            MDC.remove(MDC_RUN_ID);
        }
        ProtocolAdapter[] adapter = new ProtocolAdapter[1];
        try {
            return runApprovedSteps(call, hop, claim, facts, correlationId, traceId, adapter);
        } finally {
            finishIntent(hop);
            if (adapter[0] != null) {
                adapter[0].clearCredentials(correlationId);
            }
            if (savedMdc != null) {
                MDC.setContextMap(savedMdc);
            } else {
                MDC.clear();
            }
            if (savedTenant != null) {
                TenantContext.set(savedTenant);
            } else {
                TenantContext.clear();
            }
        }
    }

    /**
     * The capability of this kind with this public name (M2 Stage 8, design Decision 23). The registry is one map keyed by
     * public name, so a tool and a skill can share a name; a name that belongs to another kind reads as not found, with
     * the same words and record as an unknown name.
     */
    private Optional<CapabilityDescriptor> lookup(String publicName, CapabilityDescriptor.CapabilityType kind) {
        return registryService.lookupByPublicName(publicName).filter(d -> d.getType() == kind);
    }

    private ApprovedRun runApprovedSteps(ApprovedCall call, Hop hop, BooleanSupplier claim, IntentFactsService facts,
                                         String correlationId, String traceId, ProtocolAdapter[] adapterOut) {
        String publicName = call.publicName();
        String sessionId = call.agentSessionId();
        PolicyEvaluationRequest pdpRequest = call.request();
        String clientName = pdpRequest.getAgentName() != null ? pdpRequest.getAgentName() : "unknown";
        String requestId = "hold:" + call.holdId();
        int seq = 0;
        // Build order step 87: an approved run is a held tool call, or work handed to another agent, each checked
        // and sent its own way; since build order step 88 a held prompt or resource read too.
        CapabilityType type = hop.capabilityType();
        boolean skill = type == CapabilityType.SKILL;
        boolean prompt = type == CapabilityType.PROMPT;
        boolean resource = type == CapabilityType.RESOURCE;
        String kind = skill ? "SKILL" : prompt ? "PROMPT" : resource ? "RESOURCE" : "TOOL";
        String noun = skill ? "Skill" : prompt ? "Prompt" : resource ? "Resource" : "Tool";
        String action = skill ? "skillInvocation" : prompt ? "promptGet" : resource ? "resourceRead" : "toolCall";

        // 1. The agent, by its recorded id (its session may have ended): still approved and not blocked.
        GatewayErrorCode denial = governanceDenialForAgent(call.agentId());
        if (denial != null) {
            log.warn("[{}] Approved run refused: the agent is {} (tool '{}')", correlationId, denial, publicName);
            auditService.auditOrchestrationError(correlationId, sessionId, null, publicName, denial,
                    denial.getMessage(), requestId, clientName, LocalDateTime.now(), ++seq);
            return ApprovedRun.notRun("AGENT", "The assistant that asked for this is no longer allowed to run "
                    + "actions.", false, correlationId, traceId);
        }

        // 2. Its capability profile still lets it use the tool (no profile: no).
        if (!capabilityFilterService.isCapabilityAllowed(call.agentId(), publicName, kind)) {
            log.warn("[{}] Approved run refused: {} '{}' isn't permitted for the agent", correlationId,
                    noun.toLowerCase(java.util.Locale.ROOT), publicName);
            auditService.auditOrchestrationError(correlationId, sessionId, null, publicName,
                    GatewayErrorCode.CAPABILITY_NOT_ALLOWED,
                    noun + " '" + publicName + "' is not permitted for this agent.", requestId, clientName,
                    LocalDateTime.now(), ++seq);
            auditService.auditCapabilityAccessDenied(sessionId, correlationId, clientName, publicName, kind,
                    LocalDateTime.now(), ++seq);
            return ApprovedRun.notRun("PROFILE", skill
                            ? "The assistant that asked for this may no longer hand work to that assistant."
                            : prompt ? "The assistant that asked for this may no longer use this prompt."
                            : resource ? "The assistant that asked for this may no longer read this."
                            : "The assistant that asked for this may no longer use this tool.",
                    false, correlationId, traceId);
        }
        if (capabilityFilterService.hasProfiles(call.agentId())) {
            auditService.auditCapabilityAccessGranted(sessionId, correlationId, clientName, publicName, kind,
                    LocalDateTime.now(), ++seq);
        }
        // A handover goes only to an agent whose card is still read and verified, as any handover does.
        if (skill && unusableCard(publicName).isPresent()) {
            AgentCardStates.CardState card = unusableCard(publicName).get();
            GatewayErrorCode code = card.state() == AgentCardStates.State.REJECTED
                    ? GatewayErrorCode.AGENT_CARD_SIGNATURE_BAD : GatewayErrorCode.AGENT_CARD_NOT_READ;
            log.warn("[{}] Approved run refused: skill '{}' (agent card {})", correlationId, publicName, card.state());
            auditService.auditOrchestrationError(correlationId, sessionId, null, publicName, code,
                    code.getMessage() + ". " + cardDetail(card), requestId, clientName, LocalDateTime.now(), ++seq);
            return ApprovedRun.notRun("AGENT_CARD", "The assistant this was handed to can't be checked right now, "
                    + "so it won't run.", false, correlationId, traceId);
        }
        auditService.auditOrchestrationToolExtracted(correlationId, publicName, sessionId, requestId, clientName,
                LocalDateTime.now(), ++seq);

        // 3. The tool is still the one that was held.
        long lookupStart = System.currentTimeMillis();
        Optional<CapabilityDescriptor> found = registryService.lookupByPublicName(publicName);
        long lookupDuration = System.currentTimeMillis() - lookupStart;
        CapabilityDescriptor descriptor = found.orElse(null);
        // A resource is held by its address (or address template), which its registered name isn't.
        String heldAs = descriptor == null ? null
                : resource ? descriptor.getResourceUri() : descriptor.getOriginalName();
        if (descriptor == null || descriptor.getType() != descriptorType(type)
                || !Objects.equals(descriptor.getServerConfigName(), call.server())
                || !Objects.equals(heldAs, call.original())
                || !Objects.equals(descriptor.getProtocol(), call.protocol())) {
            log.warn("[{}] Approved run refused: {} '{}' changed since it was held", correlationId,
                    noun.toLowerCase(java.util.Locale.ROOT), publicName);
            auditService.auditOrchestrationError(correlationId, sessionId, null, publicName,
                    GatewayErrorCode.CAPABILITY_NOT_FOUND, noun + " '" + publicName + "' changed since it was held",
                    requestId, clientName, LocalDateTime.now(), ++seq);
            return ApprovedRun.notRun("TOOL_CHANGED", skill
                            ? "What the other assistant does changed since this was held, so it won't run."
                            : prompt ? "The prompt changed since this was held, so it won't be fetched."
                            : resource ? "What this reads changed since it was held, so it won't be read."
                            : "The tool changed since this was held, so it won't run.",
                    false, correlationId, traceId);
        }
        String serverName = descriptor.getServerConfigName();
        String originalName = resource ? heldAs : descriptor.getOriginalName();
        String inputSchema = InputSchemas.of(descriptor);
        if (resource && UriTemplates.isTemplate(heldAs)) {
            // The approved address must still fit the template it was read through, its parts the read's inputs.
            Optional<Map<String, String>> values = UriTemplates.parse(heldAs).flatMap(t -> t.match(hop.resourceUri()));
            if (values.isEmpty()) {
                log.warn("[{}] Approved run refused: the address no longer fits '{}'", correlationId, publicName);
                return ApprovedRun.notRun("TOOL_CHANGED", "What this reads changed since it was held, so it won't "
                        + "be read.", false, correlationId, traceId);
            }
            hop.resolveTemplate(serverName, heldAs, values.get());
        } else {
            hop.resolve(serverName, originalName);
        }
        auditService.auditOrchestrationRegistryLookup(correlationId, sessionId, publicName, serverName,
                lookupDuration, requestId, clientName, LocalDateTime.now(), ++seq);

        // 4 and 5. Fresh facts on the exact arguments, the code gates, then the rules.
        try {
            pdpRequest.setCorrelationId(correlationId);
            pdpRequest.setAgentApprovalStatus(agentApprovalStatus(pdpRequest.getAgentName()));
            facts.applyForApprovedRun(hop, call.chain(), call.tenant(), pdpRequest, inputSchema);
            String block = HoldService.approvedRunBlock(pdpRequest.getCustomAttributes(), call.taskRef().id(),
                    hop.intentReservation());
            if (block != null) {
                log.warn("[{}] Approved run refused: tool '{}' no longer fits the request ({})", correlationId,
                        publicName, block);
                // A card whose request ran a step while task checks were off says so, like its other screens (M0b).
                String message = !"TASK".equals(block) ? "This action no longer fits your request, so it won't run."
                        : hop.runOffSeen() ? ApprovalService.WITHDRAWN_OFF
                        : "This request can't be checked any more, so this won't run.";
                return ApprovedRun.notRun("FACT_" + block, message, false, correlationId, traceId);
            }

            auditService.auditPdpEvaluationRequested(correlationId, sessionId, pdpRequest.getAgentName(),
                    publicName, action, serverName, pdpRequest, requestId, clientName,
                    LocalDateTime.now(), ++seq);
            hop.markPolicyRequested();
            // Every rule checks an approved run: it runs in On, like the step that was held.
            PolicyEvaluationResult pdpResult = cedarPolicyEngine.evaluate(call.tenant(), pdpRequest,
                    CedarPolicyEngine.RuleView.FULL, Instant.now());
            hop.notePolicyDecision(pdpResult.getDecision(), pdpResult.decidedBy());
            // The rules may ask again only what the person just answered: then the run goes ahead, and its decision
            // is recorded as answered by that approval, not as a refusal.
            boolean answered = !pdpResult.isAllowed() && pdpResult.isApprovalRequired()
                    && HoldService.asksWithin(call.askedBy(), pdpResult.getMatchedPolicies());
            // Build order step 56: an approved run is always the intent engine's (it runs in On), so its decision is
            // written before it goes ahead; when it can't be, the run is refused and the card still waits.
            boolean goesAhead = answered || pdpResult.isAllowed();
            try {
                auditService.recordPdpDecisionNow(goesAhead ? AuditGapTracker.Reason.STEP_REFUSED
                                : AuditGapTracker.Reason.SAVE_FAILED, correlationId, sessionId,
                        pdpRequest.getAgentName(), publicName, action, pdpResult.getDecision(),
                        pdpResult.decidedBy(), pdpResult.getReason(), serverName, pdpResult,
                        pdpResult.getEvaluationDurationMs(), requestId, clientName, LocalDateTime.now(), ++seq,
                        answered ? String.valueOf(call.holdId()) : null);
            } catch (RecordNotSavedException notSaved) {
                if (goesAhead) {
                    hop.markRecordNotSaved();
                    log.warn("[{}] Approved run refused: its decision record couldn't be saved (tool '{}')",
                            correlationId, publicName);
                    return ApprovedRun.notRun("RECORD_NOT_SAVED", APPROVED_NOT_RECORDED, true, correlationId,
                            traceId);
                }
            } catch (Exception ae) {
                log.error("[{}] PDP decision audit write failed — continuing to enforce the decision: {}",
                        correlationId, ae.getMessage());
            }
            if (!pdpResult.isAllowed() && !answered) {
                log.warn("[{}] Approved run refused by the rules: tool '{}' ({})", correlationId, publicName,
                        pdpResult.getDecision());
                return pdpResult.isApprovalRequired()
                        ? ApprovedRun.notRun("RULES_ASK", "This action now needs a different approval, so it "
                                + "won't run from here.", false, correlationId, traceId)
                        : ApprovedRun.notRun("RULES_DENY", "The rules no longer allow this action.", false,
                                correlationId, traceId);
            }
            log.info("[{}] Approved run re-checked: agent='{}', tool='{}' ({})", correlationId,
                    pdpRequest.getAgentName(), publicName, pdpResult.getDecision());
        } catch (Exception e) {
            // Unexpected, so likely passing: nothing was claimed or sent, and the same answer may work in a moment.
            log.error("[{}] Approved run re-check error — not run: {}", correlationId, e.getMessage());
            recordFailClosed(hop, correlationId, sessionId, action, serverName, pdpRequest, requestId, clientName,
                    seq);
            return ApprovedRun.notRun("CHECK_ERROR", "This action couldn't be checked again just now. Nothing was sent; "
                    + "try again shortly.", true, correlationId, traceId);
        }

        // 6. The server is connected (a short outage leaves the hold waiting, so the person can try again).
        hop.setProtocol(descriptor.getProtocol());
        MDC.put("protocol", hop.protocol());
        ProtocolAdapter adapter = resolveAdapter(hop.protocol());
        adapterOut[0] = adapter;
        if (!adapter.isTargetConnected(serverName)) {
            log.warn("[{}] Approved run not sent: server '{}' isn't connected", correlationId, serverName);
            auditService.auditOrchestrationError(correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.SERVER_UNAVAILABLE, "Server '" + serverName + "' is not connected",
                    requestId, clientName, LocalDateTime.now(), ++seq, true);
            return ApprovedRun.notRun("SERVER_DOWN", RUN_SERVER_DOWN, true, correlationId, traceId);
        }
        JsonNode argsAsJson;
        try {
            argsAsJson = objectMapper.valueToTree(hop.arguments() != null ? hop.arguments() : Map.of());
        } catch (Exception e) {
            log.error("[{}] Approved run: the arguments couldn't be prepared", correlationId);
            return ApprovedRun.notRun("ARGS", "This action's details couldn't be prepared, so it won't run.", false,
                    correlationId, traceId);
        }

        // 7. The claim: from here on the hold is this run's, and is finished whatever happens.
        if (!claim.getAsBoolean()) {
            return ApprovedRun.notClaimed(correlationId, traceId);
        }
        // Build order step 89: the token of work handed to another agent names the card and the exact call approved on
        // it, and ends two minutes after this claim; the tokens of every step that agent takes for it carry the same,
        // so those steps are checked against this run rather than the request's own lifetime. A tool's run causes no
        // steps of its own here, so its token names none.
        String approvedCall = hop.approvedCallMac();
        if (approvedCall != null && call.holdId() != null && hop.capabilityType() == CapabilityType.SKILL) {
            try {
                hop.setApproval(new ApprovalClaim.Value(call.holdId(), approvedCall,
                        Instant.now().plusSeconds(StsService.TOKEN_SECONDS).getEpochSecond()));
            } catch (IllegalArgumentException e) {
                log.warn("[{}] Approved run: its card's call fingerprint isn't well-formed; no approval is sealed",
                        correlationId);
            }
        }

        inFlightRegistry.register(correlationId, publicName, serverName, originalName, sessionId, requestId,
                clientName, "");
        if (hop.runId() != null) {
            inFlightRegistry.updateRun(correlationId, hop.runId().toString());
        }
        if (hop.taskRef() != null) {
            inFlightRegistry.updateTask(correlationId, hop.taskRef().id()); // build order step 73
        }
        String clientSessionId = adapter.downstreamSessionId(serverName);
        if (clientSessionId != null) {
            inFlightRegistry.updateClientSession(correlationId, clientSessionId);
        }
        inFlightRegistry.updateRequest(correlationId, inFlightInputs(argsAsJson));

        // 8. The delegation token, with the task sealed in (refused for a revoked agent session).
        MintedToken minted;
        try {
            minted = hopTokenMinter.mintForHop(hop, sessionId, call.chain(), requestId, correlationId, ++seq);
        } catch (StsMintException e) {
            minted = null;
        }
        if (minted == null) {
            log.error("[{}] Approved run not sent: the delegation token couldn't be minted", correlationId);
            inFlightRegistry.fail(correlationId, "STS mint failed");
            auditService.auditOrchestrationError(correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.PDP_DENIED, "Delegation token mint failed", requestId, clientName,
                    LocalDateTime.now(), ++seq);
            return new ApprovedRun(ApprovedRun.Outcome.FAILED, "NO_TOKEN", RUN_NO_TOKEN, false, null,
                    correlationId, traceId);
        }

        // 9. Send it once, with the server's own credentials.
        adapter.clearCredentials(correlationId);
        inFlightRegistry.updateTokenMode(correlationId, "STS-OBO");
        long callStart = System.currentTimeMillis();
        try {
            log.info("[{}] Approved run: forwarding to server '{}' → tool '{}'", correlationId, serverName,
                    originalName);
            hop.markDispatched();
            CapabilityResult result;
            if (skill) {
                // Work handed to another agent goes with its delegation token, as every handover does.
                OboTokenHolder.set(minted.token());
                adapter.applyCredentials(hop, correlationId);
                result = adapter.invokeSkill(hop, argsAsJson, correlationId, LocalDateTime.now(), ++seq);
            } else if (prompt) {
                result = adapter.getApprovedPrompt(hop); // build order step 88, with the server's own credentials
            } else if (resource) {
                result = adapter.readApprovedResource(hop, correlationId, LocalDateTime.now(), ++seq);
            } else {
                result = adapter.callApprovedTool(hop, argsAsJson, correlationId, LocalDateTime.now(), ++seq);
            }
            // Build order step 96: a tool's answer is checked against the shape it declares, as on every other call;
            // an approved run is On, so one with a problem is withheld, and nothing of it is kept or handed back.
            boolean withheld = !skill && !prompt && !resource
                    && withholdsAnswer(hop, descriptor.getOutputSchema(), result);
            // A tool's own error is an ok result marked as its failure (M2 Stage 6): the run still ends failed, and its
            // error text is checked like every other answer.
            boolean ok = result != null && !result.error() && !result.downstreamFailed() && !withheld;
            hop.markResultOk(ok);
            long callDuration = System.currentTimeMillis() - callStart;
            if (result != null) {
                inFlightRegistry.updateResponse(correlationId, result.summary(), result.itemCount(),
                        result.itemTypes());
            }
            inFlightRegistry.updateTimings(correlationId, lookupDuration, callDuration);
            auditService.auditOrchestrationCallForwarded(correlationId, sessionId, serverName, originalName,
                    callDuration, requestId, clientName, LocalDateTime.now(), ++seq, kind, null);
            if (withheld) {
                answerWithheld(hop, correlationId, sessionId, serverName, publicName, requestId, clientName, ++seq);
                return new ApprovedRun(ApprovedRun.Outcome.FAILED, "ANSWER_WITHHELD", RUN_ANSWER_WITHHELD, false,
                        null, correlationId, traceId);
            }
            if (ok) {
                if (!skill && !prompt && !resource) {
                    observeAnswer(hop, descriptor.getOutputSchema(), result, correlationId); // build order step 97
                }
                inFlightRegistry.complete(correlationId);
            } else {
                inFlightRegistry.fail(correlationId, "the tool reported an error");
            }
            fireEgress(hop, correlationId, sessionId, publicName, serverName, clientName, kind, call.agentId(),
                    descriptor.getServerId(), call.chain().root(), result);
            log.info("[{}] Approved run finished: {} '{}' → {} ({}ms)", correlationId,
                    noun.toLowerCase(java.util.Locale.ROOT), publicName, ok ? "DONE" : "FAILED", callDuration);
            return ok
                    ? new ApprovedRun(ApprovedRun.Outcome.DONE, "DONE", RUN_DONE, false, result, correlationId, traceId)
                    : new ApprovedRun(ApprovedRun.Outcome.FAILED, "TOOL_ERROR", RUN_TOOL_ERROR, false, result,
                            correlationId, traceId);
        } catch (NotSentException e) {
            log.warn("[{}] Approved run not sent to server '{}': {}", correlationId, serverName, e.getMessage());
            hop.markNotSentAfterAll(); // nothing left the gateway: no outside content was read (M1)
            inFlightRegistry.fail(correlationId, e.getMessage());
            auditService.auditOrchestrationError(correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.SERVER_UNAVAILABLE, "Server '" + serverName + "' is not connected",
                    requestId, clientName, LocalDateTime.now(), ++seq, hop.notSentAfterAll());
            return new ApprovedRun(ApprovedRun.Outcome.FAILED, "NOT_SENT", RUN_NOT_SENT, false, null,
                    correlationId, traceId);
        } catch (PeerErrorReplyException e) {
            // The other agent ran it and answered with an error (M1): it ran, and failed.
            log.warn("[{}] Approved run: '{}' answered '{}' with an error", correlationId, serverName, publicName);
            hop.markDownstreamFailed(true);
            inFlightRegistry.fail(correlationId, e.getMessage());
            auditService.auditOrchestrationError(correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.ORCHESTRATION_FAILURE, e.getMessage(), requestId, clientName,
                    LocalDateTime.now(), ++seq, false);
            return new ApprovedRun(ApprovedRun.Outcome.FAILED, "TOOL_ERROR", RUN_TOOL_ERROR, false, null,
                    correlationId, traceId);
        } catch (Exception e) {
            log.error("[{}] Approved run: no clear answer from '{}' for '{}': {}", correlationId, serverName,
                    publicName, e.getClass().getSimpleName());
            notSentIf(hop, e); // the session went away before the send: nothing was read (M1)
            inFlightRegistry.fail(correlationId, e.getMessage());
            auditService.auditOrchestrationError(correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.ORCHESTRATION_FAILURE, e.getMessage(), requestId, clientName,
                    LocalDateTime.now(), ++seq, hop.notSentAfterAll());
            return new ApprovedRun(ApprovedRun.Outcome.OUTCOME_UNKNOWN, "UNKNOWN", RUN_UNKNOWN, false, null,
                    correlationId, traceId);
        } finally {
            if (skill) {
                OboTokenHolder.clear();
            }
        }
    }

    /** The registry's kind for a step type (build order step 88: a prompt and a resource run approved too). */
    private static CapabilityDescriptor.CapabilityType descriptorType(CapabilityType type) {
        return switch (type) {
            case SKILL -> CapabilityDescriptor.CapabilityType.SKILL;
            case PROMPT -> CapabilityDescriptor.CapabilityType.PROMPT;
            case RESOURCE -> CapabilityDescriptor.CapabilityType.RESOURCE;
            default -> CapabilityDescriptor.CapabilityType.TOOL;
        };
    }

    /** The agent's approval status by name, as the policy request is built (unknown when not found). */
    private String agentApprovalStatus(String agentName) {
        try {
            List<GatewayAgentEntity> agents = agentRegistryService.findAgentsByName(agentName);
            if (agents != null && !agents.isEmpty() && agents.get(0).getApprovalStatus() != null) {
                return agents.get(0).getApprovalStatus();
            }
        } catch (Exception e) {
            log.debug("Could not fetch the agent's approval status: {}", e.getMessage());
        }
        return "UNKNOWN";
    }

    /**
     * The governance gate for an approved run, by the agent's recorded id: its session may have ended, and the
     * session-keyed gate lets an unknown session through. This one fails closed: a missing or deprovisioned agent, a
     * blocked one, or one that isn't approved is refused.
     */
    private GatewayErrorCode governanceDenialForAgent(UUID agentId) {
        if (agentId == null) {
            return GatewayErrorCode.AGENT_DEPROVISIONED;
        }
        Optional<GatewayAgentEntity> agent;
        try {
            agent = agentRegistryService.getAgent(agentId);
        } catch (RuntimeException e) {
            return GatewayErrorCode.AGENT_DEPROVISIONED;
        }
        if (agent.isEmpty() || "DEPROVISIONED".equals(agent.get().getStatus())) {
            return GatewayErrorCode.AGENT_DEPROVISIONED;
        }
        String approval = agent.get().getApprovalStatus();
        if ("BLOCKED".equals(approval)) {
            return GatewayErrorCode.AGENT_BLOCKED;
        }
        if (!"APPROVED".equals(approval)) {
            return GatewayErrorCode.AGENT_PENDING_APPROVAL;
        }
        return null;
    }

    // ---------------------------------------------------------------------
    // SKILL (A2A agent→agent) — mirrors TOOL: args in, result out, error-as-result
    // ---------------------------------------------------------------------

    private CapabilityResult handleSkillInvocation(Hop hop) {
        RequestContext rc = hop.requestContext();
        String publicName = hop.publicName();

        String correlationId = UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        MDC.put("correlationId", correlationId);

        Object rawJsonRpcId = rc.attributes().get(RequestAttributeKeys.REQUEST_ID);
        String requestId = rawJsonRpcId != null ? String.valueOf(rawJsonRpcId) : null;

        String sessionId = resolveSessionId(rc);
        String clientName = resolveClientName(rc);

        agentRegistryService.recordRequest(sessionId);

        int seq = 0;

        GatewayErrorCode denialCode = governanceDenial(sessionId);
        if (denialCode != null) {
            log.warn("[{}] GOVERNANCE DENIED (defense-in-depth): session={}, skill={}, reason={}",
                    correlationId, sessionId, publicName, denialCode.getMessage());
            auditService.auditOrchestrationError(correlationId, sessionId, null, publicName,
                    denialCode, denialCode.getMessage(), requestId, clientName,
                    LocalDateTime.now(), ++seq);
            return buildSkillError(denialCode, publicName);
        }

        Optional<AgentCardStates.CardState> unusable = unusableCard(publicName);
        if (unusable.isPresent()) {
            AgentCardStates.CardState card = unusable.get();
            GatewayErrorCode code = card.state() == AgentCardStates.State.REJECTED
                    ? GatewayErrorCode.AGENT_CARD_SIGNATURE_BAD : GatewayErrorCode.AGENT_CARD_NOT_READ;
            String detail = cardDetail(card);
            log.warn("[{}] SKILL UNUSABLE: skill={}, agent={}, card={}", correlationId, publicName, card.agentName(),
                    card.state());
            auditService.auditOrchestrationError(correlationId, sessionId, null, publicName, code,
                    code.getMessage() + ". " + detail, requestId, clientName, LocalDateTime.now(), ++seq);
            return buildSkillError(code, publicName, card.agentName(), detail);
        }

        UUID agentIdForAccess = agentRegistryService.getAgentIdForSession(sessionId);
        if (agentIdForAccess == null && clientName != null && !"unknown".equals(clientName)) {
            // A2A is session-less, so there is no session to resolve the agent from — resolve by the caller's
            // verified identity instead, so skill-exposure capability profiles (#6) are enforced here too.
            agentIdForAccess = agentRegistryService.resolveAgentIdByName(clientName);
        }
        if (agentIdForAccess != null
                && !capabilityFilterService.isCapabilityAllowed(agentIdForAccess, publicName, "SKILL")) {
            log.warn("[{}] CAPABILITY ACCESS DENIED: session={}, skill={}, agent={}",
                    correlationId, sessionId, publicName, clientName);
            auditService.auditOrchestrationError(
                    correlationId, sessionId, null, publicName,
                    GatewayErrorCode.CAPABILITY_NOT_ALLOWED,
                    "Skill '" + publicName + "' is not permitted for this agent. "
                            + "Contact your gateway administrator to assign a capability profile.",
                    requestId, clientName,
                    LocalDateTime.now(), ++seq);
            auditService.auditCapabilityAccessDenied(sessionId, correlationId, clientName, publicName, "SKILL",
                    LocalDateTime.now(), ++seq);
            return buildSkillError(GatewayErrorCode.CAPABILITY_NOT_ALLOWED, publicName);
        }
        if (agentIdForAccess != null && capabilityFilterService.hasProfiles(agentIdForAccess)) {
            auditService.auditCapabilityAccessGranted(sessionId, correlationId, clientName, publicName, "SKILL",
                    LocalDateTime.now(), ++seq);
        }

        log.info("Skill ORCHESTRATION START [{}]", correlationId);
        log.info("Skill: {}", publicName);
        log.info("Args: {}", hop.arguments() != null ? hop.arguments().keySet() : "null");
        log.info("Session: {}", sessionId != null ? sessionId : "unknown");
        log.info("Agent: {}", clientName);
        log.info("JSON-RPC ID: {}", requestId != null ? requestId : "n/a");

        long orchestrationStart = System.currentTimeMillis();

        auditService.auditOrchestrationToolExtracted(correlationId, publicName, sessionId, requestId, clientName,
                LocalDateTime.now(), ++seq);

        long lookupStart = System.currentTimeMillis();
        Optional<CapabilityDescriptor> optDescriptor = lookup(publicName, CapabilityDescriptor.CapabilityType.SKILL);
        long lookupDuration = System.currentTimeMillis() - lookupStart;

        if (optDescriptor.isEmpty()) {
            log.error("[{}] Skill '{}' NOT FOUND in capability registry", correlationId, publicName);
            auditService.auditOrchestrationError(
                    correlationId, sessionId, null, publicName,
                    GatewayErrorCode.CAPABILITY_NOT_FOUND,
                    "Skill '" + publicName + "' not found in capability registry",
                    requestId, clientName,
                    LocalDateTime.now(), ++seq);
            return buildSkillError(GatewayErrorCode.CAPABILITY_NOT_FOUND, publicName);
        }

        CapabilityDescriptor descriptor = optDescriptor.get();
        String serverName = descriptor.getServerConfigName();
        String originalName = descriptor.getOriginalName();
        hop.resolve(serverName, originalName);

        log.info("[{}] Registry resolved: {} → agent='{}', skill='{}'",
                correlationId, publicName, serverName, originalName);

        auditService.auditOrchestrationRegistryLookup(
                correlationId, sessionId, publicName, serverName, lookupDuration, requestId, clientName,
                LocalDateTime.now(), ++seq);

        // Declared here and set inside the check, so a failure building either one refuses the step like any other
        // failure of the check, and is recorded as one.
        ActChain actChain;
        PolicyEvaluationRequest pdpRequest = null;
        PolicyEvaluationRequest offRequest = null; // Watch only: the request Off decides on (M0b)
        PolicyEvaluationResult allowed = null; // build order step 88: the decision a stopped-partway hold records
        try {
            actChain = actChainBuilder.fromTransportContext(identityContext(rc), sessionId);
            pdpRequest = policyContextBuilder.buildForSkillInvocation(
                    rc, publicName, serverName, originalName,
                    hop.arguments(), correlationId, sessionId, stepTenant(hop));
            pdpRequest.setActChain(actChain.toClaim());
            requireRun(hop);
            bindFrontDoor(hop, actChain);
            offRequest = withIntentFacts(hop, actChain, pdpRequest, descriptor.getInputSchema());

            auditService.auditPdpEvaluationRequested(
                    correlationId, sessionId, pdpRequest.getAgentName(),
                    publicName, "skillInvocation", serverName, offRequest, requestId, clientName,
                    LocalDateTime.now(), ++seq);
            hop.markPolicyRequested();

            Checked checked = checkPolicy(hop, offRequest, pdpRequest, Instant.now(), descriptor.getInputSchema(),
                    descriptor.getProtocol());
            PolicyEvaluationResult pdpResult = checked.enforced();
            hop.notePolicyDecision(pdpResult.getDecision(), pdpResult.decidedBy()); // the person's step list (piece 13)

            // Audit the decision, but NEVER let an audit-write failure bypass enforcement — the deny check
            // below must run regardless of whether the audit row persisted.
            try {
                auditDecision(hop, checked.wouldHave(),
                        correlationId, sessionId, pdpRequest.getAgentName(),
                        publicName, "skillInvocation", pdpResult.getDecision(),
                        pdpResult.decidedBy(), pdpResult.getReason(),
                        serverName, pdpResult, pdpResult.getEvaluationDurationMs(),
                        requestId, clientName,
                        LocalDateTime.now(), ++seq);
            } catch (RecordNotSavedException notSaved) {
                // Build order step 56: a step that would go ahead or be held needs its decision on record first. A
                // refusal stands anyway; only its record is missing (counted).
                if (pdpResult.isAllowed() || pdpResult.isApprovalRequired()) {
                    return refusedNotRecorded(hop, correlationId, "skill", publicName, serverName);
                }
            } catch (Exception ae) {
                log.error("[{}] PDP decision audit write failed — continuing to enforce the decision: {}",
                        correlationId, ae.getMessage());
            }

            // Fail closed: anything that is not a clear ALLOW stops here. In the MVP an approval on an
            // agent-to-agent skill call is a refusal (no replay); see intent-authz-mvp-poc.md §1.
            if (!pdpResult.isAllowed()) {
                if (pdpResult.isApprovalRequired()) {
                    log.warn("[{}] PDP REQUIRE_APPROVAL: agent='{}', skill='{}', reason='{}'",
                            correlationId, pdpRequest.getAgentName(), publicName, pdpResult.getReason());
                    HoldOutcome held = holdForApproval(hop, actChain, sessionId, descriptor.getProtocol(),
                            agentIdForAccess, correlationId, clientName, pdpRequest, pdpResult, ++seq, null);
                    if (held.served() && hop.keptAnswer() != null) { // build order step 89: the kept reply, once
                        return servedAnswer(hop, held, correlationId, publicName);
                    }
                    // Build order step 87: a handover that waits for the person is the asking agent's task, waiting.
                    return waitingOr(buildSkillError(approvalCode(held), publicName, serverName,
                            approvalDetail(held)), held);
                }
                log.warn("[{}] PDP DENIED: agent='{}', skill='{}', reason='{}'",
                        correlationId, pdpRequest.getAgentName(), publicName, pdpResult.getReason());
                return buildSkillError(GatewayErrorCode.PDP_DENIED,
                        publicName, serverName,
                        "Policy violation: " + agentDenyReason(pdpResult, hop));
            }

            log.info("[{}] PDP ALLOWED: agent='{}', skill='{}' ({}ms)",
                    correlationId, pdpRequest.getAgentName(), publicName,
                    pdpResult.getEvaluationDurationMs());
            allowed = pdpResult;

            // Build order step 88: work handed over that already has a hold in this request goes only through it.
            HoldOutcome prior = priorHold(hop, actChain, sessionId, descriptor.getProtocol(), agentIdForAccess,
                    correlationId, clientName, pdpRequest, pdpResult, seq + 1, null);
            if (prior != null) {
                if (prior.served() && hop.keptAnswer() != null) { // build order step 89: the kept reply, once
                    return servedAnswer(hop, prior, correlationId, publicName);
                }
                log.warn("[{}] Intent: skill='{}' already has a hold in this request ({}); not sent here",
                        correlationId, publicName, prior.result());
                return waitingOr(buildSkillError(approvalCode(prior), publicName, serverName,
                        approvalDetail(prior)), prior);
            }

        } catch (Exception e) {
            // Fail-CLOSED: any error building the request or evaluating policy denies the call. A fault in the
            // gate must never fall through into execution (this previously swallowed the error and continued).
            // Recorded and told as on the tool path.
            log.error("[{}] PDP evaluation error — failing CLOSED (skill DENIED): {}", correlationId, e.getMessage(), e);
            recordFailClosed(hop, correlationId, sessionId, "skillInvocation", serverName,
                    offRequest != null ? offRequest : pdpRequest, requestId, clientName, seq);
            return buildSkillError(GatewayErrorCode.PDP_DENIED, publicName, serverName, FAIL_CLOSED_REASON);
        }

        hop.setProtocol(descriptor.getProtocol());
        MDC.put("protocol", hop.protocol()); // stamp the leg's protocol so audit rows record A2A vs MCP
        ProtocolAdapter adapter = resolveAdapter(hop.protocol());

        if (!adapter.isTargetConnected(serverName)) {
            log.error("[{}] Agent '{}' is not connected — rejecting skill immediately", correlationId, serverName);
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.SERVER_UNAVAILABLE,
                    "Agent '" + serverName + "' is not connected",
                    requestId, clientName,
                    LocalDateTime.now(), ++seq, true);
            return buildSkillError(GatewayErrorCode.SERVER_UNAVAILABLE,
                    publicName, serverName, "Agent '" + serverName + "' is not connected");
        }

        String clientSessionId = null;
        clientSessionId = adapter.downstreamSessionId(serverName);

        String agentName = "unknown";
        String agentVersion = "";
        try {
            ClientInfo ci = rc.clientInfo();
            if (ci != null) {
                agentName = ci.name() != null ? ci.name() : "unknown";
                agentVersion = ci.version() != null ? ci.version() : "";
            }
        } catch (Exception ignored) {}
        inFlightRegistry.register(correlationId, publicName, serverName, originalName,
                sessionId, requestId, agentName, agentVersion);
        if (hop.runId() != null) {
            inFlightRegistry.updateRun(correlationId, hop.runId().toString());
        }
        if (hop.taskRef() != null) {
            inFlightRegistry.updateTask(correlationId, hop.taskRef().id()); // build order step 73
        }
        if (clientSessionId != null) {
            inFlightRegistry.updateClientSession(correlationId, clientSessionId);
        }

        JsonNode argsAsJson;
        try {
            argsAsJson = objectMapper.valueToTree(
                    hop.arguments() != null ? hop.arguments() : java.util.Map.of());
        } catch (Exception e) {
            log.error("[{}] Failed to convert arguments: {}", correlationId, e.getMessage());
            inFlightRegistry.fail(correlationId, "Argument conversion failed: " + e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.ORCHESTRATION_FAILURE,
                    "Argument conversion failed: " + e.getMessage(),
                    requestId, clientName,
                    LocalDateTime.now(), ++seq);
            return buildSkillError(GatewayErrorCode.ORCHESTRATION_FAILURE,
                    publicName, serverName, "Argument conversion failed: " + e.getMessage());
        }

        inFlightRegistry.updateRequest(correlationId, inFlightInputs(argsAsJson));

        MintedToken minted;
        try {
            minted = hopTokenMinter.mintForHop(hop, sessionId, actChain,
                    requestId, correlationId, ++seq);
        } catch (StsMintException e) {
            log.error("[{}] STS mint failed — denying skill (fail-closed): {}", correlationId, e.getMessage());
            inFlightRegistry.fail(correlationId, "STS mint failed: " + e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.PDP_DENIED, "Delegation token mint failed: " + e.getMessage(),
                    requestId, clientName, LocalDateTime.now(), ++seq);
            return buildSkillError(GatewayErrorCode.PDP_DENIED, publicName, serverName,
                    "Delegation token unavailable");
        }

        String stoppedReason = stoppedBeforeSending(hop, correlationId, sessionId, serverName, publicName, requestId,
                clientName, seq + 1);
        if (stoppedReason != null) {
            return buildSkillError(GatewayErrorCode.PDP_DENIED, publicName, serverName,
                    "Policy violation: " + stoppedReason);
        }

        // A2A puts the OBO token on the wire (agent→agent) — the adapter reads it from the holder at dispatch,
        // attaching it as the outbound bearer so the downstream agent gets a scoped delegation credential.
        OboTokenHolder.set(minted != null ? minted.token() : null);

        boolean usingAgentToken = adapter.applyCredentials(hop, correlationId);
        inFlightRegistry.updateTokenMode(correlationId,
                minted != null ? "STS-OBO" : (usingAgentToken ? "AGENT-PROVIDED" : "CONFIG"));
        noteWatchSent(hop, null); // a handover is held with no input schema of its own (build order step 87)
        tellWithWork(hop, correlationId); // build order step 106: what it asked for that already ran

        long callStart = System.currentTimeMillis();
        try {
            log.info("[{}] Forwarding to downstream agent '{}' → skill '{}' (token: {})",
                    correlationId, serverName, originalName,
                    usingAgentToken ? "AGENT-PROVIDED" : "CONFIG");

            hop.markDispatched();
            CapabilityResult result =
                    adapter.invokeSkill(hop, argsAsJson, correlationId, LocalDateTime.now(), ++seq);
            hop.markResultOk(result != null && !result.error());
            hop.markDownstreamFailed(result != null && result.downstreamFailed());

            long callDuration = System.currentTimeMillis() - callStart;
            long totalDuration = System.currentTimeMillis() - orchestrationStart;

            inFlightRegistry.updateResponse(correlationId, result.summary(), result.itemCount(), result.itemTypes());
            inFlightRegistry.updateTimings(correlationId, lookupDuration, callDuration);

            auditService.auditOrchestrationCallForwarded(
                    correlationId, sessionId, serverName, originalName, callDuration, requestId, clientName,
                    LocalDateTime.now(), ++seq, "SKILL", result.fullText(), result.downstreamFailed());

            inFlightRegistry.complete(correlationId);

            agentRegistryService.updateLastActivity(sessionId);

            fireEgress(hop, correlationId, sessionId, publicName, serverName, clientName, "SKILL",
                    agentIdForAccess, descriptor.getServerId(), actChain.root(), result);

            if (result.interruption() != null) {
                // Build order step 88: the other agent stopped partway for the person. In On the handover waits for
                // them instead of failing: their reply goes to it as the next message on the same task, once.
                HoldOutcome held = holdInterrupted(hop, actChain, sessionId, descriptor.getProtocol(),
                        agentIdForAccess, correlationId, clientName, pdpRequest, allowed, ++seq,
                        result.interruption());
                if (held != null && held.waiting() && held.holdId() != null) {
                    log.info("[{}] Intent: skill='{}' stopped partway; it waits for the person (hold {})",
                            correlationId, publicName, held.holdId());
                    return waitingOr(buildSkillError(approvalCode(held), publicName, serverName,
                            approvalDetail(held)), held);
                }
            }

            log.info("SKILL ORCHESTRATION COMPLETE [{}]", correlationId);
            log.info("Skill: {} → {}.{}", publicName, serverName, originalName);
            log.info("Response: {} content item(s)", result.itemCount());
            log.info("Forward: {}ms | Total: {}ms", callDuration, totalDuration);
            log.info("Token: {}", usingAgentToken ? "agent-provided" : "config-based");
            log.info("In-flight: {} active", inFlightRegistry.getActiveCount());

            return result;

        } catch (IllegalArgumentException e) {
            log.error("[{}] Agent '{}' unavailable: {}", correlationId, serverName, e.getMessage());

            inFlightRegistry.fail(correlationId, e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.SERVER_UNAVAILABLE, e.getMessage(),
                    requestId, clientName,
                    LocalDateTime.now(), ++seq);

            return buildSkillError(GatewayErrorCode.SERVER_UNAVAILABLE,
                    publicName, serverName, e.getMessage());

        } catch (Exception e) {
            log.error("[{}] Orchestration failure for skill '{}' on '{}': {}",
                    correlationId, publicName, serverName, e.getMessage(), e);
            notSentIf(hop, e);
            if (e instanceof PeerErrorReplyException) {
                hop.markDownstreamFailed(true); // the other agent ran it and answered with an error (M1)
            }

            inFlightRegistry.fail(correlationId, e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.ORCHESTRATION_FAILURE, e.getMessage(),
                    requestId, clientName,
                    LocalDateTime.now(), ++seq, hop.notSentAfterAll());

            return buildSkillError(GatewayErrorCode.ORCHESTRATION_FAILURE,
                    publicName, serverName, e.getMessage());
        } finally {
            OboTokenHolder.clear();
            if (usingAgentToken) {
                adapter.clearCredentials(correlationId);
            }
        }
    }

    // ---------------------------------------------------------------------
    // PROMPT
    // ---------------------------------------------------------------------

    private CapabilityResult handleGetPrompt(Hop hop) {
        RequestContext rc = hop.requestContext();
        String publicName = hop.publicName();

        String correlationId = UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        MDC.put("correlationId", correlationId);
        Object rawJsonRpcId = rc.attributes().get(RequestAttributeKeys.REQUEST_ID);
        String requestId = rawJsonRpcId != null ? String.valueOf(rawJsonRpcId) : null;
        String sessionId = resolveSessionId(rc);
        String clientName = resolveClientName(rc);
        agentRegistryService.recordRequest(sessionId);
        int seq = 0;

        GatewayErrorCode denialCode = governanceDenial(sessionId);
        if (denialCode != null) {
            log.warn("[{}] GOVERNANCE DENIED (defense-in-depth): session={}, prompt={}, reason={}",
                    correlationId, sessionId, publicName, denialCode.getMessage());
            auditService.auditOrchestrationError(correlationId, sessionId, null, publicName,
                    denialCode, denialCode.getMessage(), requestId, clientName,
                    LocalDateTime.now(), ++seq);
            throw new RuntimeException(String.format("[%d] %s: prompt '%s'",
                    denialCode.getCode(), denialCode.getMessage(), publicName));
        }

        UUID promptAgentId = agentRegistryService.getAgentIdForSession(sessionId);
        if (promptAgentId != null
                && !capabilityFilterService.isCapabilityAllowed(promptAgentId, publicName, "PROMPT")) {
            log.warn("[{}] CAPABILITY ACCESS DENIED: session={}, prompt={}, agent={}",
                    correlationId, sessionId, publicName, clientName);
            auditService.auditOrchestrationError(
                    correlationId, sessionId, null, publicName,
                    GatewayErrorCode.CAPABILITY_NOT_ALLOWED,
                    "Prompt '" + publicName + "' is not permitted for this agent.",
                    requestId, clientName,
                    LocalDateTime.now(), ++seq);
            auditService.auditCapabilityAccessDenied(sessionId, correlationId, clientName, publicName, "PROMPT",
                    LocalDateTime.now(), ++seq);
            throw new RuntimeException(String.format("[%d] %s: prompt '%s'",
                    GatewayErrorCode.CAPABILITY_NOT_ALLOWED.getCode(),
                    GatewayErrorCode.CAPABILITY_NOT_ALLOWED.getMessage(), publicName));
        }
        if (promptAgentId != null && capabilityFilterService.hasProfiles(promptAgentId)) {
            auditService.auditCapabilityAccessGranted(sessionId, correlationId, clientName, publicName, "PROMPT",
                    LocalDateTime.now(), ++seq);
        }

        log.info("PROMPT ORCHESTRATION START [{}]", correlationId);
        log.info("Prompt: {}", publicName);
        log.info("Args: {}", hop.arguments() != null ? hop.arguments().keySet() : "null");
        log.info("Session: {}", sessionId != null ? sessionId : "unknown");
        log.info("Agent: {}", clientName);
        log.info("JSON-RPC ID: {}", requestId != null ? requestId : "n/a");

        long orchestrationStart = System.currentTimeMillis();

        auditService.auditOrchestrationToolExtracted(correlationId, publicName, sessionId, requestId, clientName,
                LocalDateTime.now(), ++seq);

        long lookupStart = System.currentTimeMillis();
        Optional<CapabilityDescriptor> optDescriptor = lookup(publicName, CapabilityDescriptor.CapabilityType.PROMPT);
        long lookupDuration = System.currentTimeMillis() - lookupStart;

        if (optDescriptor.isEmpty()) {
            log.error("[{}] Prompt '{}' NOT FOUND in capability registry", correlationId, publicName);
            auditService.auditOrchestrationError(
                    correlationId, sessionId, null, publicName,
                    GatewayErrorCode.CAPABILITY_NOT_FOUND,
                    "Prompt '" + publicName + "' not found in capability registry",
                    requestId, clientName,
                    LocalDateTime.now(), ++seq);
            throw new RuntimeException(String.format("[%d] %s: prompt '%s'",
                    GatewayErrorCode.CAPABILITY_NOT_FOUND.getCode(),
                    GatewayErrorCode.CAPABILITY_NOT_FOUND.getMessage(), publicName));
        }

        CapabilityDescriptor descriptor = optDescriptor.get();
        String serverName = descriptor.getServerConfigName();
        String originalName = descriptor.getOriginalName();
        hop.resolve(serverName, originalName);

        log.info("[{}] Registry resolved: {} → server='{}', original='{}'",
                correlationId, publicName, serverName, originalName);

        auditService.auditOrchestrationRegistryLookup(
                correlationId, sessionId, publicName, serverName, lookupDuration, requestId, clientName,
                LocalDateTime.now(), ++seq);

        // Declared here and set inside the check, so a failure building either one refuses the step like any other
        // failure of the check, and is recorded as one.
        ActChain actChain;
        PolicyEvaluationRequest pdpRequest = null;
        PolicyEvaluationRequest offRequest = null; // Watch only: the request Off decides on (M0b)
        try {
            actChain = actChainBuilder.fromTransportContext(identityContext(rc), sessionId);
            // Build order step 85: the prompt's arguments reach the policy check and the request checks, read
            // against the arguments the prompt declares, as a tool's inputs are.
            pdpRequest = policyContextBuilder.buildForPromptGet(
                    rc, publicName, serverName, originalName, hop.arguments(),
                    correlationId, sessionId, stepTenant(hop));
            pdpRequest.setActChain(actChain.toClaim());
            requireRun(hop);
            bindFrontDoor(hop, actChain);
            offRequest = withIntentFacts(hop, actChain, pdpRequest, InputSchemas.forPrompt(descriptor.getArguments()));

            auditService.auditPdpEvaluationRequested(
                    correlationId, sessionId, pdpRequest.getAgentName(),
                    publicName, "promptGet", serverName, offRequest, requestId, clientName,
                    LocalDateTime.now(), ++seq);
            hop.markPolicyRequested();

            Checked checked = checkPolicy(hop, offRequest, pdpRequest, Instant.now(), null, descriptor.getProtocol());
            PolicyEvaluationResult pdpResult = checked.enforced();
            hop.notePolicyDecision(pdpResult.getDecision(), pdpResult.decidedBy()); // the person's step list (piece 13)

            try {
                auditDecision(hop, checked.wouldHave(),
                        correlationId, sessionId, pdpRequest.getAgentName(),
                        publicName, "promptGet", pdpResult.getDecision(),
                        pdpResult.decidedBy(), pdpResult.getReason(),
                        serverName, pdpResult, pdpResult.getEvaluationDurationMs(),
                        requestId, clientName,
                        LocalDateTime.now(), ++seq);
            } catch (RecordNotSavedException notSaved) {
                // Build order step 56, as for a tool call.
                if (pdpResult.isAllowed() || pdpResult.isApprovalRequired()) {
                    throw refusedNotRecorded(hop, correlationId, publicName);
                }
            }

            // Fail closed: anything that is not a clear ALLOW stops here (DENY, REQUIRE_APPROVAL, or any
            // unexpected decision value).
            if (!pdpResult.isAllowed()) {
                if (pdpResult.isApprovalRequired()) {
                    log.warn("[{}] PDP REQUIRE_APPROVAL: agent='{}', prompt='{}', reason='{}'",
                            correlationId, pdpRequest.getAgentName(), publicName, pdpResult.getReason());
                    // Build order step 88: the prompt waits for the person, as a tool call does.
                    HoldOutcome held = holdForApproval(hop, actChain, sessionId, descriptor.getProtocol(),
                            promptAgentId, correlationId, clientName, pdpRequest, pdpResult, ++seq,
                            InputSchemas.of(descriptor));
                    if (held.served() && hop.keptAnswer() != null) {
                        return servedAnswer(hop, held, correlationId, publicName);
                    }
                    throw heldRefusal(held);
                }
                log.warn("[{}] PDP DENIED: agent='{}', prompt='{}', reason='{}'",
                        correlationId, pdpRequest.getAgentName(), publicName, pdpResult.getReason());
                throw new StepRefusedException(String.format("[%d] Policy violation: %s",
                        GatewayErrorCode.PDP_DENIED.getCode(), agentDenyReason(pdpResult, hop)));
            }

            log.info("[{}] PDP ALLOWED: agent='{}', prompt='{}' ({}ms)",
                    correlationId, pdpRequest.getAgentName(), publicName,
                    pdpResult.getEvaluationDurationMs());

            // Build order step 88: a prompt that already has a hold in this request is fetched only through it.
            HoldOutcome prior = priorHold(hop, actChain, sessionId, descriptor.getProtocol(), promptAgentId,
                    correlationId, clientName, pdpRequest, pdpResult, seq + 1, InputSchemas.of(descriptor));
            if (prior != null) {
                if (prior.served() && hop.keptAnswer() != null) {
                    return servedAnswer(hop, prior, correlationId, publicName);
                }
                log.warn("[{}] Intent: prompt='{}' already has a hold in this request ({}); not fetched here",
                        correlationId, publicName, prior.result());
                throw heldRefusal(prior);
            }

        } catch (StepRefusedException e) {
            throw e; // refused on purpose: the caller is told why
        } catch (Exception e) {
            // Fail-CLOSED: a fault in the gate denies the call, never falls through into execution. Any failure counts,
            // unchecked ones included; it is recorded like any other refusal, and the caller is told plainly, never
            // the error's own text.
            log.error("[{}] PDP evaluation error — failing CLOSED (DENIED): {}", correlationId, e.getMessage(), e);
            recordFailClosed(hop, correlationId, sessionId, "promptGet", serverName,
                    offRequest != null ? offRequest : pdpRequest, requestId, clientName, seq);
            throw new StepRefusedException(String.format("[%d] %s", GatewayErrorCode.PDP_DENIED.getCode(),
                    FAIL_CLOSED_REASON));
        }

        hop.setProtocol(descriptor.getProtocol());
        MDC.put("protocol", hop.protocol()); // stamp the leg's protocol so audit rows record A2A vs MCP
        ProtocolAdapter adapter = resolveAdapter(hop.protocol());

        if (!adapter.isTargetConnected(serverName)) {
            log.error("[{}] Server '{}' is not connected — rejecting prompt immediately", correlationId, serverName);
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.SERVER_UNAVAILABLE,
                    "Server '" + serverName + "' is not connected",
                    requestId, clientName,
                    LocalDateTime.now(), ++seq, true);
            throw new RuntimeException(String.format("[%d] %s: server '%s' is not connected",
                    GatewayErrorCode.SERVER_UNAVAILABLE.getCode(),
                    GatewayErrorCode.SERVER_UNAVAILABLE.getMessage(), serverName));
        }

        String pClientSessionId = null;
        pClientSessionId = adapter.downstreamSessionId(serverName);

        String pAgentName = "unknown";
        String pAgentVersion = "";
        try {
            ClientInfo ci = rc.clientInfo();
            if (ci != null) {
                pAgentName = ci.name() != null ? ci.name() : "unknown";
                pAgentVersion = ci.version() != null ? ci.version() : "";
            }
        } catch (Exception ignored) {}
        inFlightRegistry.register(correlationId, publicName, serverName, originalName,
                sessionId, requestId, pAgentName, pAgentVersion);
        if (hop.runId() != null) {
            inFlightRegistry.updateRun(correlationId, hop.runId().toString());
        }
        if (hop.taskRef() != null) {
            inFlightRegistry.updateTask(correlationId, hop.taskRef().id()); // build order step 73
        }
        if (pClientSessionId != null) {
            inFlightRegistry.updateClientSession(correlationId, pClientSessionId);
        }

        try {
            inFlightRegistry.updateRequest(correlationId, inFlightInputs(
                    objectMapper.valueToTree(hop.arguments() != null ? hop.arguments() : java.util.Map.of())));
        } catch (Exception ignored) {}

        MintedToken minted;
        try {
            minted = hopTokenMinter.mintForHop(hop, sessionId, actChain,
                    requestId, correlationId, ++seq);
        } catch (StsMintException e) {
            log.error("[{}] STS mint failed — denying prompt (fail-closed): {}", correlationId, e.getMessage());
            inFlightRegistry.fail(correlationId, "STS mint failed: " + e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.PDP_DENIED, "Delegation token mint failed: " + e.getMessage(),
                    requestId, clientName, LocalDateTime.now(), ++seq);
            throw new RuntimeException(String.format("[%d] %s: prompt '%s' — delegation token unavailable",
                    GatewayErrorCode.PDP_DENIED.getCode(), GatewayErrorCode.PDP_DENIED.getMessage(), publicName));
        }

        // Before the send's try, so its failure handling never replaces the reason (M1).
        String stoppedReason = stoppedBeforeSending(hop, correlationId, sessionId, serverName, publicName, requestId,
                clientName, seq + 1);
        if (stoppedReason != null) {
            throw new StepRefusedException(String.format("[%d] Policy violation: %s",
                    GatewayErrorCode.PDP_DENIED.getCode(), stoppedReason));
        }

        boolean usingAgentToken = adapter.applyCredentials(hop, correlationId);
        inFlightRegistry.updateTokenMode(correlationId,
                minted != null ? "STS-OBO" : (usingAgentToken ? "AGENT-PROVIDED" : "CONFIG"));

        long callStart = System.currentTimeMillis();
        try {
            log.info("[{}] Forwarding getPrompt to '{}' → prompt '{}' (token: {})",
                    correlationId, serverName, originalName,
                    usingAgentToken ? "AGENT-PROVIDED" : "CONFIG");

            hop.markDispatched();
            CapabilityResult result = adapter.getPrompt(hop);
            hop.markResultOk(result != null && !result.error());
            hop.markDownstreamFailed(result != null && result.downstreamFailed());

            long callDuration = System.currentTimeMillis() - callStart;
            long totalDuration = System.currentTimeMillis() - orchestrationStart;

            inFlightRegistry.updateResponse(correlationId, result.summary(), result.itemCount(), result.itemTypes());
            inFlightRegistry.updateTimings(correlationId, lookupDuration, callDuration);

            auditService.auditOrchestrationCallForwarded(
                    correlationId, sessionId, serverName, originalName, callDuration, requestId, clientName,
                    LocalDateTime.now(), ++seq, "PROMPT", result.fullText());

            inFlightRegistry.complete(correlationId);

            agentRegistryService.updateLastActivity(sessionId);

            int messageCount = result.itemCount();
            fireEgress(hop, correlationId, sessionId, publicName, serverName, clientName, "PROMPT",
                    promptAgentId, descriptor.getServerId(), actChain.root(), result);
            log.info("PROMPT ORCHESTRATION COMPLETE [{}]", correlationId);
            log.info("Prompt: {} → {}.{}", publicName, serverName, originalName);
            log.info("Response: {} message(s)", messageCount);
            log.info("Forward: {}ms | Total: {}ms", callDuration, totalDuration);
            log.info("In-flight: {} active", inFlightRegistry.getActiveCount());

            return result;

        } catch (IllegalArgumentException e) {
            log.error("[{}] Server '{}' unavailable: {}", correlationId, serverName, e.getMessage());
            notSentIf(hop, e);
            inFlightRegistry.fail(correlationId, e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.SERVER_UNAVAILABLE, e.getMessage(),
                    requestId, clientName,
                    LocalDateTime.now(), ++seq, hop.notSentAfterAll());
            throw new RuntimeException(String.format("[%d] %s: prompt '%s' on server '%s' — %s",
                    GatewayErrorCode.SERVER_UNAVAILABLE.getCode(),
                    GatewayErrorCode.SERVER_UNAVAILABLE.getMessage(),
                    publicName, serverName, e.getMessage()), e);

        } catch (Exception e) {
            log.error("[{}] Prompt orchestration failure for '{}' on '{}': {}",
                    correlationId, publicName, serverName, e.getMessage(), e);
            inFlightRegistry.fail(correlationId, e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.ORCHESTRATION_FAILURE, e.getMessage(),
                    requestId, clientName,
                    LocalDateTime.now(), ++seq);
            throw new RuntimeException(String.format("[%d] %s: prompt '%s' on server '%s' — %s",
                    GatewayErrorCode.ORCHESTRATION_FAILURE.getCode(),
                    GatewayErrorCode.ORCHESTRATION_FAILURE.getMessage(),
                    publicName, serverName, e.getMessage()), e);
        } finally {
            if (usingAgentToken) {
                adapter.clearCredentials(correlationId);
            }
        }
    }

    // ---------------------------------------------------------------------
    // RESOURCE
    // ---------------------------------------------------------------------

    private CapabilityResult handleReadResource(Hop hop) {
        RequestContext rc = hop.requestContext();
        String publicName = hop.publicName();
        String resourceUri = hop.resourceUri();

        String correlationId = UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        MDC.put("correlationId", correlationId);
        Object rawJsonRpcId = rc.attributes().get(RequestAttributeKeys.REQUEST_ID);
        String requestId = rawJsonRpcId != null ? String.valueOf(rawJsonRpcId) : null;
        String sessionId = resolveSessionId(rc);
        String clientName = resolveClientName(rc);
        agentRegistryService.recordRequest(sessionId);
        int seq = 0;

        GatewayErrorCode denialCode = governanceDenial(sessionId);
        if (denialCode != null) {
            log.warn("[{}] GOVERNANCE DENIED (defense-in-depth): session={}, resource={}, reason={}",
                    correlationId, sessionId, publicName, denialCode.getMessage());
            auditService.auditOrchestrationError(correlationId, sessionId, null, publicName,
                    denialCode, denialCode.getMessage(), requestId, clientName,
                    LocalDateTime.now(), ++seq);
            throw new RuntimeException(String.format("[%d] %s: resource '%s'",
                    denialCode.getCode(), denialCode.getMessage(), publicName));
        }

        if (hop.addressRefusal() != null) {
            // Build order step 85: an address that fits more than one published template, or only templates whose
            // parts the gateway can't read, is never read: which one it is for, or its values, can't be told.
            log.warn("[{}] Resource address refused: session={}, address='{}': {}", correlationId, sessionId,
                    resourceUri, hop.addressRefusal());
            auditService.auditOrchestrationError(correlationId, sessionId, null, publicName,
                    GatewayErrorCode.INVALID_PARAMS, hop.addressRefusal(), requestId, clientName,
                    LocalDateTime.now(), ++seq);
            throw new StepRefusedException(String.format("[%d] %s", GatewayErrorCode.INVALID_PARAMS.getCode(),
                    hop.addressRefusal()));
        }

        UUID resourceAgentId = agentRegistryService.getAgentIdForSession(sessionId);
        if (resourceAgentId != null
                && !capabilityFilterService.isCapabilityAllowed(resourceAgentId, publicName, "RESOURCE")) {
            log.warn("[{}] CAPABILITY ACCESS DENIED: session={}, resource={}, agent={}",
                    correlationId, sessionId, publicName, clientName);
            auditService.auditOrchestrationError(
                    correlationId, sessionId, null, publicName,
                    GatewayErrorCode.CAPABILITY_NOT_ALLOWED,
                    "Resource '" + publicName + "' is not permitted for this agent.",
                    requestId, clientName,
                    LocalDateTime.now(), ++seq);
            auditService.auditCapabilityAccessDenied(sessionId, correlationId, clientName, publicName, "RESOURCE",
                    LocalDateTime.now(), ++seq);
            throw new RuntimeException(String.format("[%d] %s: resource '%s'",
                    GatewayErrorCode.CAPABILITY_NOT_ALLOWED.getCode(),
                    GatewayErrorCode.CAPABILITY_NOT_ALLOWED.getMessage(), publicName));
        }
        if (resourceAgentId != null && capabilityFilterService.hasProfiles(resourceAgentId)) {
            auditService.auditCapabilityAccessGranted(sessionId, correlationId, clientName, publicName, "RESOURCE",
                    LocalDateTime.now(), ++seq);
        }

        log.info("RESOURCE ORCHESTRATION START [{}]", correlationId);
        log.info("Resource: {}", publicName);
        log.info("URI: {}", resourceUri);
        log.info("Session: {}", sessionId != null ? sessionId : "unknown");
        log.info("Agent: {}", clientName);
        log.info("JSON-RPC ID: {}", requestId != null ? requestId : "n/a");

        long orchestrationStart = System.currentTimeMillis();

        auditService.auditOrchestrationToolExtracted(correlationId, publicName, sessionId, requestId, clientName,
                LocalDateTime.now(), ++seq);

        long lookupStart = System.currentTimeMillis();
        Optional<CapabilityDescriptor> optDescriptor = lookup(publicName, CapabilityDescriptor.CapabilityType.RESOURCE);
        long lookupDuration = System.currentTimeMillis() - lookupStart;

        if (optDescriptor.isEmpty()) {
            log.error("[{}] Resource '{}' NOT FOUND in capability registry", correlationId, publicName);
            auditService.auditOrchestrationError(
                    correlationId, sessionId, null, publicName,
                    GatewayErrorCode.CAPABILITY_NOT_FOUND,
                    "Resource '" + publicName + "' not found in capability registry",
                    requestId, clientName,
                    LocalDateTime.now(), ++seq);
            throw new RuntimeException(String.format("[%d] %s: resource '%s'",
                    GatewayErrorCode.CAPABILITY_NOT_FOUND.getCode(),
                    GatewayErrorCode.CAPABILITY_NOT_FOUND.getMessage(), publicName));
        }

        CapabilityDescriptor descriptor = optDescriptor.get();
        String serverName = descriptor.getServerConfigName();
        String originalUri = descriptor.getResourceUri();
        String inputSchema;
        if (UriTemplates.isTemplate(originalUri)) {
            // Build order step 85: read through one of the server's templates. The address must fit it exactly as the
            // gateway reads templates; its parts are the read's inputs, checked like a tool's.
            Optional<Map<String, String>> values = UriTemplates.parse(originalUri).flatMap(t -> t.match(resourceUri));
            if (values.isEmpty()) {
                log.warn("[{}] Resource address '{}' doesn't fit the template '{}' of '{}'; refused", correlationId,
                        resourceUri, originalUri, publicName);
                auditService.auditOrchestrationError(correlationId, sessionId, serverName, publicName,
                        GatewayErrorCode.INVALID_PARAMS, UriTemplates.UNREADABLE, requestId, clientName,
                        LocalDateTime.now(), ++seq);
                throw new StepRefusedException(String.format("[%d] %s", GatewayErrorCode.INVALID_PARAMS.getCode(),
                        UriTemplates.UNREADABLE));
            }
            hop.resolveTemplate(serverName, originalUri, values.get());
            inputSchema = InputSchemas.forAddress(originalUri).toString();
        } else {
            hop.resolve(serverName, originalUri);
            inputSchema = InputSchemas.none().toString();
        }

        log.info("[{}] Registry resolved: {} → server='{}', uri='{}'",
                correlationId, publicName, serverName, originalUri);

        auditService.auditOrchestrationRegistryLookup(
                correlationId, sessionId, publicName, serverName, lookupDuration, requestId, clientName,
                LocalDateTime.now(), ++seq);

        // Declared here and set inside the check, so a failure building either one refuses the step like any other
        // failure of the check, and is recorded as one.
        ActChain actChain;
        PolicyEvaluationRequest pdpRequest = null;
        PolicyEvaluationRequest offRequest = null; // Watch only: the request Off decides on (M0b)
        try {
            actChain = actChainBuilder.fromTransportContext(identityContext(rc), sessionId);
            // Build order step 85: the values the address gives its template's variables reach the policy check and
            // the request checks; a plain resource has none.
            pdpRequest = policyContextBuilder.buildForResourceRead(
                    rc, publicName, serverName, descriptor.getOriginalName(), hop.arguments(),
                    correlationId, sessionId, stepTenant(hop));
            pdpRequest.setActChain(actChain.toClaim());
            requireRun(hop);
            bindFrontDoor(hop, actChain);
            offRequest = withIntentFacts(hop, actChain, pdpRequest, inputSchema);

            auditService.auditPdpEvaluationRequested(
                    correlationId, sessionId, pdpRequest.getAgentName(),
                    publicName, "resourceRead", serverName, offRequest, requestId, clientName,
                    LocalDateTime.now(), ++seq);
            hop.markPolicyRequested();

            Checked checked = checkPolicy(hop, offRequest, pdpRequest, Instant.now(), null, descriptor.getProtocol());
            PolicyEvaluationResult pdpResult = checked.enforced();
            hop.notePolicyDecision(pdpResult.getDecision(), pdpResult.decidedBy()); // the person's step list (piece 13)

            try {
                auditDecision(hop, checked.wouldHave(),
                        correlationId, sessionId, pdpRequest.getAgentName(),
                        publicName, "resourceRead", pdpResult.getDecision(),
                        pdpResult.decidedBy(), pdpResult.getReason(),
                        serverName, pdpResult, pdpResult.getEvaluationDurationMs(),
                        requestId, clientName,
                        LocalDateTime.now(), ++seq);
            } catch (RecordNotSavedException notSaved) {
                // Build order step 56, as for a tool call.
                if (pdpResult.isAllowed() || pdpResult.isApprovalRequired()) {
                    throw refusedNotRecorded(hop, correlationId, publicName);
                }
            }

            // Fail closed: anything that is not a clear ALLOW stops here (DENY, REQUIRE_APPROVAL, or any
            // unexpected decision value).
            if (!pdpResult.isAllowed()) {
                if (pdpResult.isApprovalRequired()) {
                    log.warn("[{}] PDP REQUIRE_APPROVAL: agent='{}', resource='{}', reason='{}'",
                            correlationId, pdpRequest.getAgentName(), publicName, pdpResult.getReason());
                    // Build order step 88: the read waits for the person, as a tool call does.
                    HoldOutcome held = holdForApproval(hop, actChain, sessionId, descriptor.getProtocol(),
                            resourceAgentId, correlationId, clientName, pdpRequest, pdpResult, ++seq, inputSchema);
                    if (held.served() && hop.keptAnswer() != null) {
                        return servedAnswer(hop, held, correlationId, publicName);
                    }
                    throw heldRefusal(held);
                }
                log.warn("[{}] PDP DENIED: agent='{}', resource='{}', reason='{}'",
                        correlationId, pdpRequest.getAgentName(), publicName, pdpResult.getReason());
                throw new StepRefusedException(String.format("[%d] Policy violation: %s",
                        GatewayErrorCode.PDP_DENIED.getCode(), agentDenyReason(pdpResult, hop)));
            }

            log.info("[{}] PDP ALLOWED: agent='{}', resource='{}' ({}ms)",
                    correlationId, pdpRequest.getAgentName(), publicName,
                    pdpResult.getEvaluationDurationMs());

            // Build order step 88: a read that already has a hold in this request is read only through it.
            HoldOutcome prior = priorHold(hop, actChain, sessionId, descriptor.getProtocol(), resourceAgentId,
                    correlationId, clientName, pdpRequest, pdpResult, seq + 1, inputSchema);
            if (prior != null) {
                if (prior.served() && hop.keptAnswer() != null) {
                    return servedAnswer(hop, prior, correlationId, publicName);
                }
                log.warn("[{}] Intent: resource='{}' already has a hold in this request ({}); not read here",
                        correlationId, publicName, prior.result());
                throw heldRefusal(prior);
            }

        } catch (StepRefusedException e) {
            throw e; // refused on purpose: the caller is told why
        } catch (Exception e) {
            // Fail-CLOSED: a fault in the gate denies the call, never falls through into execution. Any failure counts,
            // unchecked ones included; it is recorded like any other refusal, and the caller is told plainly, never
            // the error's own text.
            log.error("[{}] PDP evaluation error — failing CLOSED (DENIED): {}", correlationId, e.getMessage(), e);
            recordFailClosed(hop, correlationId, sessionId, "resourceRead", serverName,
                    offRequest != null ? offRequest : pdpRequest, requestId, clientName, seq);
            throw new StepRefusedException(String.format("[%d] %s", GatewayErrorCode.PDP_DENIED.getCode(),
                    FAIL_CLOSED_REASON));
        }

        hop.setProtocol(descriptor.getProtocol());
        MDC.put("protocol", hop.protocol()); // stamp the leg's protocol so audit rows record A2A vs MCP
        ProtocolAdapter adapter = resolveAdapter(hop.protocol());

        if (!adapter.isTargetConnected(serverName)) {
            log.error("[{}] Server '{}' is not connected — rejecting resource read immediately", correlationId, serverName);
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.SERVER_UNAVAILABLE,
                    "Server '" + serverName + "' is not connected",
                    requestId, clientName,
                    LocalDateTime.now(), ++seq, true);
            throw new RuntimeException(String.format("[%d] %s: server '%s' is not connected",
                    GatewayErrorCode.SERVER_UNAVAILABLE.getCode(),
                    GatewayErrorCode.SERVER_UNAVAILABLE.getMessage(), serverName));
        }

        String rClientSessionId = null;
        rClientSessionId = adapter.downstreamSessionId(serverName);

        String rAgentName = "unknown";
        String rAgentVersion = "";
        try {
            ClientInfo ci = rc.clientInfo();
            if (ci != null) {
                rAgentName = ci.name() != null ? ci.name() : "unknown";
                rAgentVersion = ci.version() != null ? ci.version() : "";
            }
        } catch (Exception ignored) {}
        inFlightRegistry.register(correlationId, publicName, serverName, originalUri,
                sessionId, requestId, rAgentName, rAgentVersion);
        if (hop.runId() != null) {
            inFlightRegistry.updateRun(correlationId, hop.runId().toString());
        }
        if (hop.taskRef() != null) {
            inFlightRegistry.updateTask(correlationId, hop.taskRef().id()); // build order step 73
        }
        if (rClientSessionId != null) {
            inFlightRegistry.updateClientSession(correlationId, rClientSessionId);
        }

        inFlightRegistry.updateRequest(correlationId, resourceUri != null ? resourceUri : "");

        MintedToken minted;
        try {
            minted = hopTokenMinter.mintForHop(hop, sessionId, actChain,
                    requestId, correlationId, ++seq);
        } catch (StsMintException e) {
            log.error("[{}] STS mint failed — denying resource (fail-closed): {}", correlationId, e.getMessage());
            inFlightRegistry.fail(correlationId, "STS mint failed: " + e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.PDP_DENIED, "Delegation token mint failed: " + e.getMessage(),
                    requestId, clientName, LocalDateTime.now(), ++seq);
            throw new RuntimeException(String.format("[%d] %s: resource '%s' — delegation token unavailable",
                    GatewayErrorCode.PDP_DENIED.getCode(), GatewayErrorCode.PDP_DENIED.getMessage(), publicName));
        }

        // Before the send's try, so its failure handling never replaces the reason (M1).
        String stoppedReason = stoppedBeforeSending(hop, correlationId, sessionId, serverName, publicName, requestId,
                clientName, seq + 1);
        if (stoppedReason != null) {
            throw new StepRefusedException(String.format("[%d] Policy violation: %s",
                    GatewayErrorCode.PDP_DENIED.getCode(), stoppedReason));
        }

        boolean usingAgentToken = adapter.applyCredentials(hop, correlationId);
        inFlightRegistry.updateTokenMode(correlationId,
                minted != null ? "STS-OBO" : (usingAgentToken ? "AGENT-PROVIDED" : "CONFIG"));

        long callStart = System.currentTimeMillis();
        try {
            log.info("[{}] Forwarding readResource to '{}' → uri '{}' (token: {})",
                    correlationId, serverName, originalUri,
                    usingAgentToken ? "AGENT-PROVIDED" : "CONFIG");

            hop.markDispatched();
            CapabilityResult result =
                    adapter.readResource(hop, correlationId, LocalDateTime.now(), ++seq);
            hop.markResultOk(result != null && !result.error());
            hop.markDownstreamFailed(result != null && result.downstreamFailed());

            long callDuration = System.currentTimeMillis() - callStart;
            long totalDuration = System.currentTimeMillis() - orchestrationStart;

            inFlightRegistry.updateResponse(correlationId, result.summary(), result.itemCount(), result.itemTypes());
            inFlightRegistry.updateTimings(correlationId, lookupDuration, callDuration);

            auditService.auditOrchestrationCallForwarded(
                    correlationId, sessionId, serverName, publicName, callDuration, requestId, clientName,
                    LocalDateTime.now(), ++seq, "RESOURCE", null);

            inFlightRegistry.complete(correlationId);

            agentRegistryService.updateLastActivity(sessionId);

            fireEgress(hop, correlationId, sessionId, publicName, serverName, clientName, "RESOURCE",
                    resourceAgentId, descriptor.getServerId(), actChain.root(), result);

            log.info("RESOURCE ORCHESTRATION COMPLETE [{}]", correlationId);
            log.info("Resource: {} → {}", publicName, originalUri);
            log.info("Response: {} content item(s)", result.itemCount());
            log.info("Forward: {}ms | Total: {}ms", callDuration, totalDuration);
            log.info("In-flight: {} active", inFlightRegistry.getActiveCount());

            return result;

        } catch (IllegalArgumentException e) {
            log.error("[{}] Server '{}' unavailable: {}", correlationId, serverName, e.getMessage());
            notSentIf(hop, e);
            inFlightRegistry.fail(correlationId, e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.SERVER_UNAVAILABLE, e.getMessage(),
                    requestId, clientName,
                    LocalDateTime.now(), ++seq, hop.notSentAfterAll());
            throw new RuntimeException(String.format("[%d] %s: resource '%s' on server '%s' — %s",
                    GatewayErrorCode.SERVER_UNAVAILABLE.getCode(),
                    GatewayErrorCode.SERVER_UNAVAILABLE.getMessage(),
                    publicName, serverName, e.getMessage()), e);

        } catch (Exception e) {
            log.error("[{}] Resource orchestration failure for '{}' on '{}': {}",
                    correlationId, publicName, serverName, e.getMessage(), e);
            inFlightRegistry.fail(correlationId, e.getMessage());
            auditService.auditOrchestrationError(
                    correlationId, sessionId, serverName, publicName,
                    GatewayErrorCode.ORCHESTRATION_FAILURE, e.getMessage(),
                    requestId, clientName,
                    LocalDateTime.now(), ++seq);
            throw new RuntimeException(String.format("[%d] %s: resource '%s' on server '%s' — %s",
                    GatewayErrorCode.ORCHESTRATION_FAILURE.getCode(),
                    GatewayErrorCode.ORCHESTRATION_FAILURE.getMessage(),
                    publicName, serverName, e.getMessage()), e);
        } finally {
            if (usingAgentToken) {
                adapter.clearCredentials(correlationId);
            }
        }
    }

    // ---------------------------------------------------------------------
    // Shared helpers (moved verbatim from ToolCallOrchestrator)
    // ---------------------------------------------------------------------

    private String resolveSessionId(RequestContext rc) {
        try {
            if (sessionManager != null) {
                ClientSession cs = sessionManager.getCurrentSession();
                if (cs != null) {
                    String id = cs.getSessionId();
                    if (id != null && !id.isBlank()) {
                        return id;
                    }
                }
            }
        } catch (Exception e) {
            log.debug("Could not resolve session ID from SessionManager: {}", e.getMessage());
        }

        try {
            if (rc != null) {
                String id = rc.sessionId();
                if (id != null && !id.isBlank()) {
                    return id;
                }
            }
        } catch (Exception e) {
            log.debug("Could not get session ID from request context: {}", e.getMessage());
        }
        return null;
    }

    private String resolveClientName(RequestContext rc) {
        try {
            if (rc != null) {
                ClientInfo clientInfo = rc.clientInfo();
                if (clientInfo != null) {
                    String name = clientInfo.name() != null ? clientInfo.name() : "unknown";
                    String version = clientInfo.version() != null ? " v" + clientInfo.version() : "";
                    return name + version;
                }
                // Stateless bridge: no clientInfo on the synthetic request — fall back to the JWT client_id
                // so logs/audit name the caller instead of "unknown".
                Object tcClientId = rc.attributes().get(RequestAttributeKeys.AGENT_CLIENT_ID);
                if (tcClientId instanceof String s && !s.isBlank()) {
                    return s;
                }
            }
        } catch (Exception e) {
            log.debug("Could not resolve client info from request context: {}", e.getMessage());
        }
        return "unknown";
    }

    private static final List<String> IDENTITY_KEYS = List.of(
            RequestAttributeKeys.JWT_SUBJECT, RequestAttributeKeys.USER_IDENTITY,
            RequestAttributeKeys.AGENT_CLIENT_ID, RequestAttributeKeys.IDP_ISSUER,
            RequestAttributeKeys.TOKEN_TYPE, RequestAttributeKeys.RAW_JWT_CLAIMS);

    /**
     * Extract the per-request identity context — read from the request's attribute bag
     * (captured once per request), NOT the shared-mutable {@code SessionManager.getCurrentSession()}
     * (a concurrency hazard). This is the identity source for the act_chain (Locked Decision 5).
     */
    private Map<String, Object> identityContext(RequestContext rc) {
        Map<String, Object> ctx = new HashMap<>();
        if (rc == null) {
            return ctx;
        }
        try {
            RequestAttributes attributes = rc.attributes();
            for (String key : IDENTITY_KEYS) {
                Object v = attributes.get(key);
                if (v != null) {
                    ctx.put(key, v);
                }
            }
        } catch (Exception e) {
            log.debug("Could not read identity context from request context: {}", e.getMessage());
        }
        return ctx;
    }

    /**
     * Defense-in-depth governance gate (LD-5). The inbound {@code HttpMcpAuditFilter} already refuses blocked
     * / pending / deprovisioned agents; this is a second check at the orchestration layer so those agents are
     * refused even on any execution path that does not traverse the servlet filter. Returns the refusal code,
     * or {@code null} to proceed. Unknown/APPROVED status proceeds — the inbound filter is the primary gate,
     * so this secondary check never turns a missing status into a false denial.
     */
    private GatewayErrorCode governanceDenial(String sessionId) {
        if ("DEPROVISIONED".equals(agentRegistryService.getAgentLifecycleStatusForSession(sessionId))) {
            return GatewayErrorCode.AGENT_DEPROVISIONED;
        }
        String approval = agentRegistryService.getAgentStatusForSession(sessionId);
        if ("BLOCKED".equals(approval)) {
            return GatewayErrorCode.AGENT_BLOCKED;
        }
        if ("PENDING".equals(approval)) {
            return GatewayErrorCode.AGENT_PENDING_APPROVAL;
        }
        return null;
    }

    private CapabilityResult buildErrorResult(GatewayErrorCode errorCode,
                                              String publicName) {
        return capabilityError(errorCode, "tool", publicName, null, null);
    }

    private CapabilityResult buildErrorResult(GatewayErrorCode errorCode,
                                              String publicName,
                                              String serverName,
                                              String detail) {
        return capabilityError(errorCode, "tool", publicName, serverName, detail);
    }

    private CapabilityResult buildSkillError(GatewayErrorCode errorCode,
                                             String publicName) {
        return capabilityError(errorCode, "skill", publicName, null, null);
    }

    private CapabilityResult buildSkillError(GatewayErrorCode errorCode,
                                             String publicName,
                                             String serverName,
                                             String detail) {
        return capabilityError(errorCode, "skill", publicName, serverName, detail);
    }

    /** Neutral error-result string for a failed capability dispatch, worded by {@code kind} ({@code tool}/{@code skill}). */
    private CapabilityResult capabilityError(GatewayErrorCode errorCode, String kind,
                                             String publicName, String serverName, String detail) {
        String message = serverName == null
                ? String.format("[%d] %s: %s '%s'",
                        errorCode.getCode(), errorCode.getMessage(), kind, publicName)
                : String.format("[%d] %s: %s '%s' on server '%s' — %s",
                        errorCode.getCode(), errorCode.getMessage(), kind, publicName, serverName, detail);
        return CapabilityResult.error(message);
    }
}
