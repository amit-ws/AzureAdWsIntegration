package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner;
import com.ws.wsAgenticSecurityGateway.intent.kind.TextForms;
import com.ws.wsAgenticSecurityGateway.intent.limit.DoorLimits;
import com.ws.wsAgenticSecurityGateway.intent.limit.RequestLimits;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKinds;
import com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore;
import com.ws.wsAgenticSecurityGateway.intent.run.RunService;
import com.ws.wsAgenticSecurityGateway.intent.wording.Reason;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingKey;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingRenderer;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.binding.Bindings;
import com.ws.wsAgenticSecurityGateway.intent.capture.CompleteRequest;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderCauses;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.CarriedToken;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse;
import com.ws.wsAgenticSecurityGateway.intent.model.ExcludedValue;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.PreviewFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.SealOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.TypedWords;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelPreviews;
import com.ws.wsAgenticSecurityGateway.intent.setup.TrustMarks;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.ValueShapes;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.ApprovalClaim;
import com.ws.wsAgenticSecurityGateway.sts.model.HandedClaim;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.sts.service.StsService;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BinaryOperator;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Checks every step against the person's task (intent-authZ MVP, piece 7). At each of the four decision points, just
 * before the policy check, it works out plain facts about the step: is there a valid task, is this value in the
 * request, is it a read, a change or a send, is it repeating, how much of the allowance is used. The facts reach the
 * policy engine as {@code context.intent*} (see {@link IntentFacts}) and are stored with the decision.
 *
 * <p>It decides nothing itself: the rules written on these facts (piece 12) do. It is built so a missing or failed fact
 * can never let a step through that a present fact would stop:
 * <ul>
 *   <li>{@code intentTaskValid} is true only when the task checked out and every other fact was worked out; any error
 *       gives a step with no valid task, which the gate denies;</li>
 *   <li>every other rule fact is always present whenever the task is valid;</li>
 *   <li>incoming attributes starting with "intent" are removed first, so nothing a caller controls can pose as a
 *       fact.</li>
 * </ul>
 *
 * <p>Repeat counts, steps of the allowance and room for unnamed values are reserved when a step is decided and
 * belong only to steps that are really sent: {@link #finish(Hop)} keeps them for a sent step and gives them back for one
 * that was held, denied or failed before sending.
 *
 * <p>For a step in Off it does nothing at all. It never throws, and never logs or stores the person's words.
 */
@Slf4j
@Service
public class IntentFactsService {

    static final int MAX_REASON = IntentFacts.Values.MAX_REASON;
    static final int MAX_LISTED = 3;
    static final String ON_TASK = IntentFacts.Values.ON_TASK;
    static final String WRONG_PLACE_REASON =
            com.ws.wsAgenticSecurityGateway.intent.wording.Wording.NEUTRAL.reason(ReasonCode.WORDS_WRONG_PLACE).text();
    /** A step of a request that already ran a step while task checks were off (M0b). */
    public static final String OFF_STEP_REASON = IntentFacts.Values.OFF_STEP_REASON;
    static final String FALLBACK_REASON = IntentFacts.Values.FALLBACK_REASON;
    /** {@link #FALLBACK_REASON} for a request the app isn't set up to read (build order step 45). */
    static final String NOT_SET_UP_REASON = IntentFacts.Values.NOT_SET_UP_REASON;
    /** The most values one request may ask the person to add, whatever the settings say: one card lists them all. */
    static final int OPEN_LIMIT_MAX = 10;
    private static final Pattern PLAIN_NUMBER = Pattern.compile("[+-]?\\d{1,30}(\\.\\d{1,30})?");
    private static final ObjectMapper SCHEMA_READER = new ObjectMapper();

    private final IntentProperties properties;
    private final TaskStore taskStore;
    private final TaskStateRegistry states;
    private final ToolLabelCatalog labels;
    /** The value scan for steps through a tool nobody has reviewed (M1). */
    private final ValueScan valueScan;
    private final MessageScanner messageScanner;
    private final ObjectMapper json = new ObjectMapper();
    private final Set<String> warnedBrokenLabels = ConcurrentHashMap.newKeySet();
    private volatile HoldService holdService;
    private volatile Bindings bindings;
    private volatile GatewayAuditService audit;
    private volatile TrustMarks marks;
    private volatile LabelPreviews previews;
    /** The words of the door each request came through (build order step 52): neutral until it is set. */
    private volatile WordingRenderer wording = WordingRenderer.NEUTRAL;
    /**
     * The kinds of value of the door each request came through (build order step 61): until it is set, no door has
     * any, so values compare only when written the same and nothing is read as a value of a kind.
     */
    private volatile ValueKinds kinds = ValueKinds.NONE;
    private volatile RequestLimits limits;

    public IntentFactsService(IntentProperties properties, TaskStore taskStore, TaskStateRegistry states,
                              ToolLabelCatalog labels) {
        this.properties = properties;
        this.taskStore = taskStore;
        this.states = states;
        this.labels = labels;
        this.valueScan = new ValueScan(properties.getMaxHeldArgsBytes());
        this.messageScanner = new MessageScanner(properties.getMaxHeldArgsBytes(),
                properties.getCapture() != null ? properties.getCapture().baseCurrencyOrNull() : null);
    }

    /** Piece 8: when a loop stops a task, its waiting holds are cancelled too. Optional, so tests can leave it out. */
    /** Records a request stopped by a loop (M0b). Absent in unit tests. */
    @Autowired(required = false)
    public void setAuditService(GatewayAuditService audit) {
        this.audit = audit;
    }

    /** Build order step 73: the requests the gateway handed each agent. Optional, for tests. */
    private volatile AgentRequests handOffs;

    @Autowired(required = false)
    public void setAgentRequests(AgentRequests handOffs) {
        this.handOffs = handOffs;
    }

    @Autowired(required = false)
    public void setHoldService(HoldService holdService) {
        this.holdService = holdService;
    }

    /** Build order step 71: which runs finish a request, and how long its approved results are kept. For tests: none. */
    private volatile RunService runs;
    private volatile RequestResultStore results;

    @Autowired(required = false)
    public void setRunService(RunService runs) {
        this.runs = runs;
    }

    @Autowired(required = false)
    public void setResultStore(RequestResultStore results) {
        this.results = results;
    }

    /**
     * The marks two admins set on agents (build order step 39): a handover runs only to an agent marked as acting only
     * through the gateway. Without them no agent counts as marked, so every handover is refused.
     */
    @Autowired(required = false)
    public void setTrustMarks(TrustMarks marks) {
        this.marks = marks;
    }

    /**
     * Build order step 97: the values a request's reads bound to it from fields the system writes, which a later step
     * may act on as the request's own. Without it nothing is bound, so a step uses only what the request names.
     */
    @Autowired(required = false)
    public void setBindings(Bindings bindings) {
        this.bindings = bindings;
    }

    /**
     * Build order step 98: the tenant's directory tools. A read through one, of a name the person wrote that it found
     * their send's recipient for, is part of the request. Without them such a read is checked as any other.
     */
    private volatile com.ws.wsAgenticSecurityGateway.intent.setup.Resolvers resolvers;

    @Autowired(required = false)
    public void setResolvers(com.ws.wsAgenticSecurityGateway.intent.setup.Resolvers resolvers) {
        this.resolvers = resolvers;
    }

    /**
     * Build order step 101: requests' money totals. A step that moves money counts against the money its request
     * allows, kept in the database; without them no step is counted, and a step that moves money is checked as any
     * other.
     */
    private volatile MoneyTotals moneyTotals;

    @Autowired(required = false)
    public void setMoneyTotals(MoneyTotals moneyTotals) {
        this.moneyTotals = moneyTotals;
    }

    /**
     * Labels tried in preview (build order step 42): what one would have done with a step is worked out beside the
     * step and only recorded. Absent in unit tests that don't need it.
     */
    @Autowired(required = false)
    public void setLabelPreviews(LabelPreviews previews) {
        this.previews = previews;
    }

    /**
     * Where the reasons' words come from (build order step 52): the config pack of the door each request came through.
     * Without it every reason reads the gateway's neutral words.
     */
    @Autowired(required = false)
    public void setWording(WordingRenderer wording) {
        this.wording = wording != null ? wording : WordingRenderer.NEUTRAL;
    }

    /**
     * Where the kinds of value come from (build order step 61): the config pack of the door each request came through,
     * in that door's time zone. Without it values compare only when written the same.
     */
    @Autowired(required = false)
    public void setKinds(ValueKinds kinds) {
        this.kinds = kinds != null ? kinds : ValueKinds.NONE;
    }

    /**
     * Build order step 115: where a door's request forms come from, its config pack, which say what a change and a send
     * need. Without them no request counts as saying it all, so the person is asked about every extra look-up.
     */
    private volatile PackStore packs;

    @Autowired(required = false)
    public void setPackStore(PackStore packs) {
        this.packs = packs;
    }

    /**
     * Build order step 115: whether a request already says everything its changes and sends need, by the forms of the
     * door it came through. What a send says may still have to be looked up.
     */
    private boolean saysAll(String tenant, TaskEnvelope envelope, TaskSpec spec, DoorKinds kinds, boolean confirmed) {
        PackStore p = packs;
        String door = envelope != null && envelope.owner() != null ? envelope.owner().azp() : null;
        return p != null && door != null && CompleteRequest.saysAll(p.plans(tenant, door), spec, kinds, confirmed);
    }

    /** Why a look-up of something the request doesn't name is left out instead of asked about (build order step 115). */
    private enum LeaveOut {
        /** It isn't: the person is asked about it. */
        NO,
        /** The request already says everything its changes and sends need. */
        SAYS_ALL,
        /** The person already said what to add to the request. */
        ANSWERED
    }

    /**
     * Build order step 115: whether a call that reads something the request doesn't name is left out, by the key its
     * repeats count under. Only ever the first time: the same call made again is asked about, as the work may not be
     * possible without it.
     */
    private Function<String, LeaveOut> leaveOut(TaskState state, String tenant, TaskEnvelope envelope, TaskSpec spec,
                                                DoorKinds kinds, boolean confirmed, AddAnswers answers, Instant now) {
        return key -> state.leftOutBefore(key) ? LeaveOut.NO
                : saysAll(tenant, envelope, spec, kinds, confirmed) ? LeaveOut.SAYS_ALL
                : answers.answered(now) ? LeaveOut.ANSWERED : LeaveOut.NO;
    }

    /** Build order step 115: whether what this step's tool brings back could be tied to the request (step 98). */
    private boolean tiesAnswers(Hop hop, TaskEnvelope envelope) {
        Bindings b = bindings;
        return b != null && envelope != null && b.tiesAnswers(envelope.tenant(), hop.serverName(), hop.originalName());
    }

    /**
     * The kinds of value of the door a request came through, the app the person typed in (the console by default),
     * as they are in force now (build order step 61).
     */
    public DoorKinds kindsFor(String tenant, TaskEnvelope envelope) {
        TaskEnvelope.Owner owner = envelope != null ? envelope.owner() : null;
        return kinds.forApp(tenant, owner != null ? owner.azp() : null);
    }

    /** The kinds of value of a door as they are in force now (build order step 61); none for no door. */
    public DoorKinds kindsForDoor(String tenant, String door) {
        return door == null || door.isBlank() ? DoorKinds.NONE : kinds.forDoor(tenant, door);
    }

    /**
     * Where a door's request limits come from (build order step 62): the config pack of the door each request came
     * through, never above the gateway's own. Without it every door has the gateway's own limits.
     */
    @Autowired(required = false)
    public void setLimits(RequestLimits limits) {
        this.limits = limits;
    }

    /**
     * The request limits of the door a request came through, the app the person typed in (the console by default), as
     * they are in force now (build order step 62).
     */
    public DoorLimits limitsFor(String tenant, TaskEnvelope envelope) {
        TaskEnvelope.Owner owner = envelope != null ? envelope.owner() : null;
        return requestLimits().forApp(tenant, owner != null ? owner.azp() : null);
    }

    /** The request limits of a door as they are in force now (build order step 62); the gateway's own for no door. */
    public DoorLimits limitsForDoor(String tenant, String door) {
        return requestLimits().forDoor(tenant, door);
    }

    private RequestLimits requestLimits() {
        RequestLimits l = limits;
        return l != null ? l : RequestLimits.gateway(properties);
    }

    /** The words of the door a request came through, the app the person typed in (the console by default). */
    private Wording wordsFor(String tenant, TaskEnvelope envelope) {
        TaskEnvelope.Owner owner = envelope != null ? envelope.owner() : null;
        return wording.forApp(tenant, owner != null ? owner.azp() : null);
    }

    /** The label in preview for this step's tool, or null; never throws. */
    private LabelPreviews.Applied previewFor(Hop hop, String tenant) {
        LabelPreviews p = previews;
        if (p == null || hop.capabilityType() == null) {
            return null;
        }
        try {
            String t = hop.stepMode() != null && hop.stepMode().tenant() != null ? hop.stepMode().tenant() : tenant;
            return p.forHop(hop, t).orElse(null);
        } catch (RuntimeException e) {
            log.warn("Intent: whether a label is in preview for '{}' couldn't be read ({}); nothing is previewed for "
                    + "this step", hop.publicName(), e.getClass().getSimpleName());
            return null;
        }
    }

    /**
     * Every count setting must be at least 1, the open limit from 1 to 10 (one card lists what it may add), and the
     * refusal limit greater than the repeat limit, or the gateway doesn't start (like a bad labels file). Checked in
     * every state: a step may run in On whatever state the gateway started in.
     */
    @PostConstruct
    void validateSettings() {
        List<String> bad = new ArrayList<>();
        if (properties.getLoopCap() < 1) {
            bad.add("loop-cap");
        }
        if (properties.getRefusalCap() < 1) {
            bad.add("refusal-cap");
        }
        if (properties.getPerTargetCalls() < 1) {
            bad.add("per-target-calls");
        }
        if (properties.getMaxCalls() < 1) {
            bad.add("max-calls");
        }
        if (!bad.isEmpty()) {
            throw new IllegalStateException("These ws.gateway.intent settings must be at least 1: " + bad);
        }
        if (properties.getOpenTargetLimit() < 1 || properties.getOpenTargetLimit() > OPEN_LIMIT_MAX) {
            throw new IllegalStateException("The ws.gateway.intent setting open-target-limit must be from 1 to "
                    + OPEN_LIMIT_MAX + ".");
        }
        if (properties.getRefusalCap() <= properties.getLoopCap()) {
            throw new IllegalStateException("The ws.gateway.intent setting refusal-cap must be greater than loop-cap.");
        }
    }

    /**
     * Works out this step's facts and adds them to the policy request, before the request is recorded and evaluated.
     *
     * @param hop         the step, after the front door has run
     * @param chain       the step's delegation chain (root first)
     * @param tenant      the step's tenant, resolved as the policy check and the token minting resolve it
     * @param request     the policy request for this step
     * @param inputSchema the capability's registered input schema (JSON), or null
     */
    public void apply(Hop hop, ActChain chain, String tenant, PolicyEvaluationRequest request, String inputSchema) {
        apply(hop, chain, tenant, request, inputSchema, false);
    }

    /**
     * The same facts for a call the person approved (piece 9), worked out fresh on the exact arguments just before it
     * runs, and reserving its step, repeat count and room for unnamed values like any step. The only difference: the
     * task's own lifetime isn't checked, because the approval's sealed expiry bounds the run (a five-minute change task
     * would otherwise end inside its ten-minute approval). Every other task check still applies.
     */
    public void applyForApprovedRun(Hop hop, ActChain chain, String tenant, PolicyEvaluationRequest request,
                                    String inputSchema) {
        apply(hop, chain, tenant, request, inputSchema, true);
    }

    private void apply(Hop hop, ActChain chain, String tenant, PolicyEvaluationRequest request, String inputSchema,
                       boolean executingApproval) {
        if (hop == null || request == null || !hop.stepMode().mode().readsRequest()) {
            return; // a step in Off gets no facts: it is decided exactly as before the feature
        }
        // A label in preview for this tool (build order step 42) is worked out beside the step, never for a run the
        // person approved: that run was asked about already.
        LabelPreviews.Applied preview = executingApproval ? null : previewFor(hop, tenant);
        Map<String, Object> facts;
        try {
            facts = compute(hop, chain, tenant, inputSchema, executingApproval, preview);
        } catch (RuntimeException e) {
            releaseQuietly(hop);
            log.warn("Intent facts: couldn't check '{}' against the task ({}); it counts as having no valid task",
                    hop.publicName(), e.getClass().getSimpleName());
            facts = invalid(hop, IntentFacts.Values.STATUS_ERROR, Wording.NEUTRAL.reason(ReasonCode.TASK_CHECK_FAILED),
                    hop.taskRef() != null ? hop.taskRef().id() : null);
        }
        try {
            Map<String, Object> merged = new HashMap<>();
            if (request.getCustomAttributes() != null) {
                merged.putAll(request.getCustomAttributes());
            }
            merged.keySet().removeIf(IntentFacts::isReserved);
            merged.putAll(facts);
            request.setCustomAttributes(merged);
            if (preview != null && !Boolean.TRUE.equals(facts.get(IntentFacts.TASK_VALID))) {
                hop.setPreviewFacts(PreviewFacts.same(preview.id())); // no valid request: no label changes that
            }
            // The facts this step is decided on, for the person's step list when the step is over (piece 13).
            hop.setIntentFacts(Collections.unmodifiableMap(new LinkedHashMap<>(facts)), Instant.now());
        } catch (RuntimeException e) {
            // Give back anything reserved, and leave the step with no valid task, so the gate rule denies it. The
            // request may already carry facts (an approved run's stored request does): replace them all.
            releaseQuietly(hop);
            if (preview != null) {
                hop.setPreviewFacts(PreviewFacts.same(preview.id()));
            }
            log.warn("Intent facts: couldn't add the facts for '{}' ({}); it counts as having no valid task",
                    hop.publicName(), e.getClass().getSimpleName());
            try {
                Map<String, Object> none = new HashMap<>();
                none.put(IntentFacts.ON, true);
                none.put(IntentFacts.TASK_VALID, false);
                none.put(IntentFacts.REASON, ReasonCode.TASK_CHECK_FAILED.text());
                none.put(IntentFacts.REASON_CODE, ReasonCode.TASK_CHECK_FAILED.name());
                request.setCustomAttributes(none);
            } catch (RuntimeException ignored) {
                // Nothing more can be done here; the request keeps whatever it had.
            }
            return;
        }
        log.info("Intent facts [{}]: '{}' task={} valid={} status={} steps={}/{} reason={} ({})",
                MDC.get("correlationId"), hop.publicName(), facts.get(IntentFacts.TASK_ID),
                facts.get(IntentFacts.TASK_VALID), facts.get(IntentFacts.TASK_STATUS),
                facts.getOrDefault(IntentFacts.STEPS_USED, "-"), facts.getOrDefault(IntentFacts.STEP_ALLOWANCE, "-"),
                facts.get(IntentFacts.REASON), facts.get(IntentFacts.REASON_CODE));
    }

    /**
     * After the step is over (called once from the orchestrator's single exit), its counts are settled (M1):
     * <ul>
     *   <li>a step that reached the send keeps everything, even if it then wasn't sent after all (no session, unknown
     *   agent), so retries against an unreachable service still count. One that really left marks the request when
     *   it reads outside content, whatever came back: an error answer reaches the agent too;</li>
     *   <li>a step a decision refused keeps its place in the repeat count, adds one to the request's refusals, and
     *   gives back its step and the room it held;</li>
     *   <li>a step that waited for the person, or failed before the send, gives everything back.</li>
     * </ul>
     * In On, a step that wasn't sent and is a loop stops the request (code loop), and a refused step that brings the
     * request's refusals to the refusal limit stops it (code refusals). Watch only (M0b) keeps the counts the same way,
     * so its would-have answers match what On would have seen, but never stops the request and never files the step
     * for the person's screens (they show what Off shows). The step is filed last, so its row can say that it stopped
     * the request. Never throws.
     */
    public void finish(Hop hop) {
        if (hop == null) {
            return;
        }
        boolean watch = hop.stepMode().mode() == IntentMode.WATCH;
        IntentReservation r = hop.intentReservation();
        boolean stoppedNow = false;
        if (r != null) {
            try {
                stoppedNow = settle(hop, r, hop.stepMode().mode().enforces());
            } catch (RuntimeException e) {
                log.warn("Intent facts: couldn't settle the counts for '{}' ({})", hop.publicName(),
                        e.getClass().getSimpleName());
            }
        }
        hop.markStoppedTheRequest(stoppedNow);
        if (!watch) {
            try {
                recordStep(hop);
            } catch (RuntimeException e) {
                log.warn("Intent facts: couldn't file the step for the person's screens ({})",
                        e.getClass().getSimpleName());
            }
        }
    }

    /**
     * Build order step 97: what a reviewed read brought back, once its answer matched the shape its tool declares,
     * joins its request's binding chain: values in fields the system writes bind to the request when the read is on
     * task and its other inputs are fixed; the rest are only seen. Off checks nothing; a step of no request, one off
     * task and anything but a read bind nothing. Never throws.
     */
    public void observeAnswer(Hop hop, String outputSchema, Map<String, Object> structured, String correlationId) {
        Bindings b = bindings;
        IntentReservation r = hop == null ? null : hop.intentReservation();
        if (b == null || r == null || r.envelope() == null || structured == null || outputSchema == null
                || hop.capabilityType() != CapabilityType.TOOL || hop.stepMode() == null
                || hop.stepMode().mode() == IntentMode.OFF) {
            return;
        }
        try {
            Map<String, Object> facts = hop.intentFacts();
            if (facts == null || !Boolean.TRUE.equals(facts.get(IntentFacts.TASK_VALID))
                    || Boolean.TRUE.equals(facts.get(IntentFacts.OFF_TASK))) {
                return;
            }
            String tenant = r.envelope().tenant(); // the request's own tenant, as checked
            ToolLabel label = tenant == null ? null : labels.labelForHop(hop, tenant).orElse(null);
            if (label == null || label.effect() != ToolEffect.READ) {
                return;
            }
            // Only a read of values the request traces to binds: each one the person named, now or in an earlier
            // message, or one bound to it already. A read that also reaches a value the request doesn't name (one
            // an open request allows, say) binds nothing: what it brought back could belong to that value.
            // Build order step 113: what it brought back traces to the same typed values the read did.
            DoorKinds kinds = kindsFor(tenant, r.envelope());
            TaskSpec spec = r.envelope().task();
            boolean fallback = spec.capture() != null && spec.capture().method() == CaptureMethod.FALLBACK;
            Map<String, String> named = named(spec, kinds);
            Map<String, String> called = called(label.targets(hop.arguments()), kinds);
            ValueTraces traces = ValueTraces.of(called, named, ValueTraces.Earlier.of(fallback ? null : spec, kinds),
                    named.keySet().containsAll(called.keySet()) ? Bindings.View.NONE : b.view(tenant, r.taskId()),
                    kinds, request -> earlierView(r.envelope(), request));
            if (!traces.unnamed().isEmpty() || called.containsValue(null)) {
                return;
            }
            Map<String, Set<String>> via = new LinkedHashMap<>();
            traces.traced().forEach((key, t) -> via.put(key, t.roots()));
            b.observe(tenant, r.taskId(), hop.serverName(), hop.originalName(), correlationId, label,
                    hop.arguments(), outputSchema, structured, kinds, via);
        } catch (RuntimeException e) {
            log.warn("Intent: what '{}' brought back couldn't join its request's binding chain ({})", hop.publicName(),
                    e.getClass().getSimpleName());
        }
    }

    /**
     * Build order step 98: whether a held read's answer belongs to its request after all: in every record, the address
     * in each field the system writes is the person's own or one bound to the request. The caller checked that the
     * answer matched the shape its tool declares. False whenever it can't be told, so the answer waits for the person.
     * Never throws.
     */
    public boolean ownsAnswer(Hop hop, String outputSchema, Map<String, Object> structured) {
        Bindings b = bindings;
        IntentReservation r = hop == null ? null : hop.intentReservation();
        if (b == null || r == null || r.envelope() == null || structured == null || outputSchema == null) {
            return false;
        }
        try {
            String tenant = r.envelope().tenant(); // the request's own tenant, as checked
            DoorKinds kinds = kindsFor(tenant, r.envelope());
            String email = r.envelope().owner() != null ? r.envelope().owner().email() : null;
            String self = email == null ? null : kinds.key(DoorKinds.RECIPIENT, email);
            Bindings.View view = b.view(tenant, r.taskId());
            return b.owned(tenant, hop.serverName(), hop.originalName(), outputSchema, structured, kinds,
                    k -> k.equals(self) || view.bound(DoorKinds.RECIPIENT, k));
        } catch (RuntimeException e) {
            log.warn("Intent: whose answer '{}' brought back couldn't be told ({}); it waits for the person",
                    hop.publicName(), e.getClass().getSimpleName());
            return false;
        }
    }

    /** Build order step 97: a request's binding chain as it checks out; none without a request or the service. */
    private Bindings.View boundView(Hop hop, TaskEnvelope envelope) {
        Bindings b = bindings;
        UUID id = envelope == null ? null : uuidOf(envelope.id());
        String tenant = envelope == null ? null : envelope.tenant(); // the request's own tenant, as checked
        return b == null || id == null || tenant == null ? Bindings.View.NONE : b.view(tenant, id);
    }

    /** Build order step 113: what the answers to an earlier request of the conversation brought back; none if unread. */
    private Bindings.View earlierView(TaskEnvelope envelope, String request) {
        Bindings b = bindings;
        UUID id = uuidOf(request);
        return b == null || id == null || envelope == null || envelope.tenant() == null ? Bindings.View.NONE
                : b.view(envelope.tenant(), id);
    }

    /** Settles the step's reservation once; returns true when this step stopped its request (On only). */
    private boolean settle(Hop hop, IntentReservation r, boolean enforces) {
        if (hop.dispatched()) {
            // Build order step 90: an answer carrying planted instructions, as the response scanner found them, counts
            // as outside content whatever the step's tool is.
            if (r.commit()) {
                // Build order step 101: money a sent step moves is spent, an answer that never came included; a step
                // that failed before it left the gateway gives it back.
                if (hop.notSentAfterAll()) {
                    releaseMoney(r.money());
                } else {
                    spendMoney(r.money());
                }
                if (!hop.notSentAfterAll()) {
                    if (hop.plantedInstructions()) {
                        r.state().markPlantedInstructions(r.source());
                    } else if (r.marksOutsideContent()) {
                        r.state().markOutsideContentRead(r.source());
                    }
                }
            }
            return false;
        }
        boolean refused = refusedByDecision(hop);
        if (!(refused ? r.refused() : r.release())) {
            return false; // already settled
        }
        moneyNotSent(hop, r, refused);
        int refusals = refused ? r.state().recordRefusal() : r.state().refusals();
        if (!enforces) {
            return false;
        }
        if (r.loop()) {
            return stopRequest(hop, r, TaskStore.STOP_LOOP);
        }
        if (refused && refusals >= properties.getRefusalCap()) {
            return stopRequest(hop, r, TaskStore.STOP_REFUSALS);
        }
        return false;
    }

    /**
     * Whether a step that wasn't sent was refused by a decision (M1): a rule, an admin policy or no matching permit
     * refused it, or its card was declined, expired or withdrawn, or couldn't be made. False for a step that waited
     * for the person, for a fault (the check couldn't finish; an allowed step that couldn't be sent: not connected,
     * argument conversion, minting) and for an approved run (its card was already counted). Only called for steps that
     * weren't dispatched.
     */
    static boolean refusedByDecision(Hop hop) {
        if (hop == null || hop.approvedRun()) {
            return false;
        }
        HoldOutcome held = hop.holdOutcome();
        if (held != null && held.result() != null) {
            return switch (held.result()) {
                case ALREADY_HANDLED, DECLINED, EXPIRED, CANCELLED, NOT_HOLDABLE, CAP_REACHED, HOLD_LIMIT, TOO_LARGE,
                     DENY_FACT, ADD_DECLINED, ADD_EXPIRED, ADD_LIMIT, ADD_RECORD_CHANGED, APPROVED_CHANGE_MADE,
                     APPROVED_RUN_NO_ASK, OWN_CREDENTIALS, PLAN_DECLINED, PLAN_EXPIRED, PLAN_RECORD_CHANGED -> true;
                case OFF, HELD, SAME, BUDGET_ASKED, BUDGET_WAITING, NOT_HELD, NO_TASK, NOT_CHECKED, ADD_ASKED,
                     ADD_WAITING, ADD_RETRY, SERVED, PLAN_ASKED, PLAN_WAITING, PLAN_RETRY -> false;
            };
        }
        return "DENY".equalsIgnoreCase(hop.policyDecision()) && !"EVAL_ERROR".equals(hop.decidedBy());
    }

    /**
     * Stops the step's request because it reached a limit (M1), in this order: the in-memory stop with its code, so
     * every later decision refuses the request at once; the stored stop (a failure is logged and the in-memory stop
     * kept); the request's cards and "continue?" question are withdrawn (also after a store failure); then the stop is
     * recorded under the step's run. Returns true when this step stopped the request, false when it was already
     * stopped.
     */
    private boolean stopRequest(Hop hop, IntentReservation r, String code) {
        Instant now = Instant.now();
        boolean first = r.state().markStopped(code);
        boolean stored = false;
        try {
            stored = taskStore.stop(r.taskId(), code, now);
        } catch (RuntimeException e) {
            log.warn("Intent facts: request {} is stopped in this gateway, but the stop couldn't be saved ({}); its "
                    + "later steps here are refused", r.taskId(), e.getClass().getSimpleName());
        }
        if (!first && !stored) {
            return false;
        }
        // Step 23: each card the limit withdrew keeps the limit's name and number, and so does the stop's record.
        StopCause cause = StopCause.ofTask(code);
        Integer limit = cause != null ? cause.limit(properties) : null;
        HoldService holds = holdService;
        if (holds != null) {
            holds.taskStopped(r.taskId(), r.state(), code, cause != null ? cause.cardReason(limit) : code, now);
        } else {
            r.state().clearQuestion();
        }
        recordStop(hop, r.taskId(), code, limit);
        return true;
    }

    /** Records a request a limit stopped, with the limit in force, under the step's run. Never throws. */
    private void recordStop(Hop hop, UUID taskId, String code, Integer limit) {
        GatewayAuditService a = audit;
        if (a == null) {
            return;
        }
        try {
            a.auditIntentTaskStopped(hop.stepMode().tenant(), taskId, code, limit,
                    new RunStamp(hop.runId(), hop.stepMode().mode().name()), LocalDateTime.now());
        } catch (RuntimeException e) {
            log.warn("Intent facts: couldn't record the stopped request ({})", e.getClass().getSimpleName());
        }
    }

    /** Task-check answers whose steps the person may see: about the person's own task (owner checked first). */
    private static final Set<String> FILED = Set.of("VALID", "STOPPED", "REVOKED", "SUPERSEDED", "EXPIRED",
            "AGENT_MOVED_ON");

    /**
     * Files the step that just ended in its task's step list, for the person's own screens (piece 13). Only a step
     * checked against the person's own task is filed (an approved run isn't: its hold shows how it went), and the
     * task's state is never created here.
     */
    private void recordStep(Hop hop) {
        Map<String, Object> f = hop != null ? hop.intentFacts() : null;
        if (f == null || hop.approvedRun()) {
            return;
        }
        UUID taskId = uuidOf(f.get(IntentFacts.TASK_ID));
        if (taskId == null || !FILED.contains(String.valueOf(f.get(IntentFacts.TASK_STATUS)))) {
            return;
        }
        Optional<TaskState> state = states.find(taskId);
        if (state.isEmpty()) {
            return;
        }
        state.get().recordStep(StepWords.step(hop, f));
    }

    private static UUID uuidOf(Object v) {
        if (!(v instanceof String s) || s.isBlank()) {
            return null;
        }
        try {
            return UUID.fromString(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * The step allowance of a task as the facts work it out (piece 13, for the person's screens): so many steps per
     * value the person named (at least one), up to the most in all, times one plus the person's Continues, as the
     * door's limits say (build order step 62). An open or fallback task gets no more than a closed one (M1).
     */
    public long allowanceFor(TaskSpec spec, TaskState state, DoorKinds kinds, DoorLimits limits) {
        DoorLimits l = limits != null ? limits : DoorLimits.gateway(properties);
        // Values the person added count as values the request names (build order step 69).
        return l.allowance(namedCount(spec, kinds) + (state != null ? state.addedCount() : 0),
                state != null ? state.allowanceGrants() : 0);
    }

    /**
     * What a step does, by its label, for the records of every state (build order step 17): READ for a prompt or a
     * resource, which only ever reads, reviewed or not (build order step 85); the label's effect for a tool or skill
     * that has one (as the effect fact reports it, also when the label names an input the tool doesn't have), and
     * UNKNOWN for one nobody reviewed. Read from the labels only: no task is
     * read, nothing is reserved and no decision uses it, so a step in Off is decided exactly as before. Null when it
     * can't be worked out. Never throws.
     */
    public String stepEffect(Hop hop) {
        if (hop == null || hop.capabilityType() == null) {
            return null;
        }
        try {
            CapabilityType type = hop.capabilityType();
            if (type == CapabilityType.PROMPT || type == CapabilityType.RESOURCE) {
                return ToolEffect.READ.name();
            }
            ToolEffect effect = labels.labelForHop(hop, hop.stepMode().tenant()).map(ToolLabel::effect).orElse(null);
            return effect != null ? effect.name() : IntentFacts.Values.UNKNOWN;
        } catch (RuntimeException e) {
            log.warn("Intent: what '{}' does couldn't be read from its label ({}); its records won't say",
                    hop.publicName(), e.getClass().getSimpleName());
            return null;
        }
    }

    /**
     * The label the step is decided with (build order step 35), the same one its effect comes from, so its records can
     * say which review of the tool, prompt or resource decided it (build order step 85). Empty for one nobody reviewed.
     * Never throws.
     */
    public Optional<StoredLabel> stepLabel(Hop hop) {
        if (hop == null || hop.capabilityType() == null) {
            return Optional.empty();
        }
        try {
            return labels.forHop(hop, hop.stepMode().tenant());
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    // ── Working out the facts ────────────────────────────────────────────────────────────────────────────

    private Map<String, Object> compute(Hop hop, ActChain chain, String tenant, String inputSchema,
                                        boolean executingApproval, LabelPreviews.Applied preview) {
        TaskRef ref = hop.taskRef();
        Principal root = chain != null ? chain.root() : null;
        if (root == null || root.type() != Principal.PrincipalType.HUMAN || !root.verified()) {
            // Build order step 65: no signed-in person is behind this step (an agent's own sign-in, say). A request is
            // always a person's, so there is none to run under; work with no person (automated jobs) is reserved, and
            // the no-valid-task rule keeps refusing it, now with a plain reason rather than "someone else's request".
            return invalid(hop, TaskCheck.Result.NO_PERSON.name(), Wording.NEUTRAL.reason(ReasonCode.NO_PERSON),
                    ref != null ? ref.id() : null);
        }
        if (hop.runOffSeen()) {
            // The request already ran a step while task checks were off (M0b): its task is stopped, or it has none.
            return invalid(hop, ref != null ? TaskCheck.Result.STOPPED.name() : TaskCheck.Result.NONE.name(),
                    Wording.NEUTRAL.reason(ReasonCode.RAN_WITH_CHECKS_OFF), ref != null ? ref.id() : null);
        }
        if (ref == null) {
            return invalid(hop, TaskCheck.Result.NONE.name(), noTaskReason(hop), null);
        }
        Instant checkedAt = Instant.now();
        // Build order step 72: a request the person's newer message ended still allows the run of an exact action
        // they approved on one of its cards, and nothing else.
        boolean exactApproved = executingApproval && hop.exactApprovedAction();
        // Build order step 89: a step an approved run caused (the other agent's own steps, after the person approved
        // work handed to it) is checked against that run, which its token names: the card must check out, and the
        // step may use the request only until the run ends, two minutes after the person's yes was claimed, whether
        // or not the request's own lifetime is over.
        boolean replay = !executingApproval && hop.approvalCarried();
        HoldService.ApprovedCard card = null;
        if (replay) {
            ApprovalClaim.Value approval = hop.approval();
            HoldService cards = holdService;
            Optional<HoldService.ApprovedCard> found = cards != null
                    ? cards.approvedCard(approval, ref.id(), tenant) : Optional.empty();
            if (found.isEmpty()) {
                return invalid(hop, TaskCheck.Result.NONE.name(),
                        Wording.NEUTRAL.reason(ReasonCode.APPROVED_RUN_UNKNOWN), ref.id());
            }
            if (!checkedAt.isBefore(approval.untilInstant())) {
                return invalid(hop, TaskCheck.Result.EXPIRED.name(),
                        Wording.NEUTRAL.reason(ReasonCode.APPROVED_RUN_ENDED), ref.id());
            }
            card = found.get();
        }
        TaskCheck check = exactApproved
                ? taskStore.check(ref.id(), ref.s256(), root.id(), root.idp(), tenant, checkedAt,
                        TaskStore.Use.APPROVED_EXACT_ACTION, null)
                : replay
                ? taskStore.check(ref.id(), ref.s256(), root.id(), root.idp(), tenant, checkedAt,
                        TaskStore.Use.REPLAYED_STEP, hop.approval().untilInstant())
                : taskStore.check(ref.id(), ref.s256(), root.id(), root.idp(), tenant, checkedAt, executingApproval);
        // Build order step 71: a step of a turn that finishes this request's answer may use it until the time its
        // approved results are kept ends, and may get those results instead of running their calls again. A step an
        // approved run caused is timed by that run alone (build order step 89).
        if (!replay && finishes(hop, ref.id())) {
            hop.markFinishes(ref.id());
            if (check != null && check.result() == TaskCheck.Result.EXPIRED) {
                Optional<RequestResultStore.Window> window = keptWindow(ref.id(), tenant, checkedAt);
                if (window.isPresent()) {
                    check = exactApproved
                            ? taskStore.check(ref.id(), ref.s256(), root.id(), root.idp(), tenant, checkedAt,
                                    TaskStore.Use.APPROVED_EXACT_ACTION, window.get().until())
                            : taskStore.check(ref.id(), ref.s256(), root.id(), root.idp(), tenant, checkedAt,
                                    executingApproval, window.get().until());
                }
            }
        }
        if (check == null || !check.isValid() || check.task() == null || check.task().envelope() == null) {
            TaskCheck.Result result = check != null && check.result() != null ? check.result() : TaskCheck.Result.NONE;
            if (result == TaskCheck.Result.EXPIRED && check.task() != null && check.task().envelope() != null) {
                hop.setLapsedTask(check.task().envelope()); // the person's own task, past its lifetime (M0b, Watch only)
            }
            boolean stopped = result == TaskCheck.Result.STOPPED && check.task() != null;
            return invalid(hop, result.name(), stopped ? stoppedReason(check.task().stopCode()) : statusReason(result),
                    ref.id());
        }
        TaskEnvelope envelope = check.task().envelope();
        TaskSpec spec = envelope.task();
        // The reasons are worded for the door the request came through (build order step 52).
        Wording words = wordsFor(tenant, envelope);
        hop.setIntentWording(words);
        // Values compare as the door's kinds say, as they are in force now (build order step 61).
        DoorKinds kinds = kindsFor(tenant, envelope);
        // Limits as the door's config pack sets them, never above the gateway's own (build order step 62).
        DoorLimits limits = limitsFor(tenant, envelope);

        // What this step is
        CapabilityType type = hop.capabilityType();
        // A prompt or resource only ever reads (build order step 85), but its label still says which of its inputs
        // carry what, and one nobody reviewed is unreviewed like a tool.
        boolean readByKind = type == CapabilityType.PROMPT || type == CapabilityType.RESOURCE;
        Optional<ToolLabel> label = labels.labelForHop(hop, tenant);
        // Reviewed once, but changed beyond wording since (build order step 41): its label decides nothing until an
        // admin approves it again, so it is unreviewed like any other, and the person is told it changed.
        boolean toolChanged = label.isEmpty() && labels.changedForHop(hop, tenant).isPresent();

        // The task
        boolean fallback = spec.capture() != null && spec.capture().method() == CaptureMethod.FALLBACK;
        boolean open = open(spec, fallback, kinds);
        Map<String, String> named = named(spec, kinds);

        TaskState state = states.get(ref.id(), Instant.ofEpochSecond(envelope.exp()));
        if (replay) {
            state.keepUntil(hop.approval().untilInstant()); // build order step 89: kept while the run may go on
        }
        if (hop.finishes() != null && ref.id().equals(hop.finishes())) {
            // Build order step 71: kept while the answer may be finished, and as long as a card raised meanwhile may
            // wait and run (the same margin a request's own cards get).
            keptWindow(ref.id(), tenant, checkedAt).ifPresent(w -> state.keepUntil(w.until()
                    .plus(properties.getApprovalTtl()).plusSeconds(StsService.TOKEN_SECONDS)));
        }
        PlanState plan = check.task().plan();
        if (plan.at() != PlanState.At.NONE) {
            // Build order step 114: a request with a plan lasts as long as its card may wait, and then as long as what
            // the person confirmed does, with the margin a request's own cards get.
            state.keepUntil(Instant.ofEpochSecond(envelope.exp()).plus(properties.getApprovalTtl())
                    .plusSeconds(StsService.TOKEN_SECONDS));
        }

        if (hop.stepMode().mode().enforces() && state.firstEnforcedUse()) {
            taskStore.markEnforced(ref.id()); // a request captured in Watch only is shown from its first On step (M0b)
        }
        if (state.isStopped()) {
            // Stopped in this gateway (a limit, the person's Stop, or a step in Off) while the store may not show it
            // yet: refused like a stored stop, before anything is reserved (M1).
            return invalid(hop, TaskCheck.Result.STOPPED.name(), stoppedReason(state.stopCode()), ref.id());
        }
        if (state.isSuperseded() && !exactApproved && !replay) {
            // Build order step 72: ended in this gateway by the person's newer message while the store may not show it
            // (it couldn't be written): refused like a stored end, before anything is reserved.
            return invalid(hop, TaskCheck.Result.SUPERSEDED.name(), statusReason(TaskCheck.Result.SUPERSEDED),
                    ref.id());
        }
        if (!exactApproved && !replay && movedOn(hop, root, tenant, ref.id(), checkedAt)) {
            // Build order step 73: the agent was handed a newer live request of the same person, so it can't pick this
            // one for its step. The request itself goes on; only this agent's older token is refused.
            return invalid(hop, TaskCheck.Result.AGENT_MOVED_ON.name(), statusReason(TaskCheck.Result.AGENT_MOVED_ON),
                    ref.id());
        }
        HoldService hs = holdService;
        if (plan.open()) {
            if (executingApproval || replay) {
                // Every card of such a request was made after the person confirmed its plan, so the plan's record was
                // changed since: what they approved can't be checked against it any more.
                return invalid(hop, TaskCheck.Result.EDITED.name(), words.reason(ReasonCode.PLAN_CHANGED), ref.id());
            }
            // In Watch only the step still goes ahead, so what it brings in is noted as for any other step.
            boolean outside = readByKind || label.isEmpty() || labelBroken(label.get(), inputSchema)
                    || label.get().outsideContent();
            return planFacts(hop, ref.id(), spec, envelope, state, readByKind, label.orElse(null), preview, outside,
                    open, fallback, limits.allowance(namedCount(spec, kinds), state.allowanceGrants()), words);
        }
        if (plan.confirmed() && !plan.going() && !executingApproval && !replay && hs != null
                && hop.stepMode().mode().enforces()) {
            hs.wentOnWithPlan(plan.cardId(), checkedAt); // the request goes on with what the person confirmed
        }
        // The person's answers about values to add (build order step 69): read only if this step reads a value the
        // request doesn't name, and shared with a label in preview. A Watch only step also counts the values earlier
        // Watch only steps would have asked about, as On would have asked the person.
        AddAnswers given = hs != null
                ? hs.answersFor(ref.id(), state, hop.stepMode().mode() == IntentMode.WATCH) : null;
        AddAnswers answers = given != null ? given : AddAnswers.NONE;
        Reading reading = reading(hop, chain, inputSchema, label.orElse(null), toolChanged, readByKind, spec, envelope,
                fallback, named, () -> gatewayOnly(hop, tenant), words, kinds, answers, limits.openRoom(), card,
                state.outsideContentRead(),
                leaveOut(state, tenant, envelope, spec, kinds, plan.confirmed(), answers, checkedAt));

        // Reserve: the repeat count and one step. Given back if anything fails.
        boolean loopReserved = false;
        int loopCount;
        int step;
        try {
            loopCount = state.recordSent(reading.loopKey());
            loopReserved = true;
            step = state.reserveStep();
        } catch (RuntimeException e) {
            if (loopReserved) {
                state.releaseSent(reading.loopKey());
            }
            throw e;
        }
        boolean loop = loopCount > properties.getLoopCap();
        // A broken label no longer vouches for itself (M1): an unreviewed tool's answer counts as outside content. The
        // values to add go with the step to its hold (build order step 69).
        IntentReservation reservation = new IntentReservation(ref.id(), state, reading.loopKey(), true,
                reading.off().toAdd(), loop, reading.marksOutsideContent(), hop.publicName(), envelope,
                limits.openRoom());

        try {
            // Values the person added count for the allowance as values the request names (build order step 69).
            long allowance = limits.allowance(namedCount(spec, kinds) + state.addedCount(), state.allowanceGrants());
            // Build order step 101: what a step that moves money counts against the money its request allows.
            MoneyCheck money = moneyCheck(hop, ref.id(), tenant, spec, label.orElse(null), reading, kinds, checkedAt,
                    executingApproval, words, callFingerprint(hop, label.orElse(null), inputSchema, envelope, kinds));
            reservation.setMoney(money.ids(), money.fromCard());
            Map<String, Object> facts = validFacts(hop, ref.id(), spec, state, reading, loopCount, step, allowance,
                    open, fallback, words, money.why());
            hop.setIntentReservation(reservation);
            // Build order step 87: the values typed again on the step's card, from its own reading only (never from a
            // label in preview, worked out below). Build order step 90: what a handover carries of the request's
            // values, sealed into the next agent's token.
            hop.noteRetypes(reading.cardRetypes());
            hop.noteValueSaid(reading.valueSaid()); // build order step 115
            if (reading.off().leftOut()) {
                state.noteLeftOut(reading.loopKey()); // the same call made again is asked about
            }
            hop.setHandedOut(reading.handedOut());
            // Build order step 113: the values from earlier messages it uses, and the one its card asks to pick.
            hop.noteEarlierUse(reading.earlierUse());
            // Build order step 98: what a read whose answer waits was about, as the request's kinds show it.
            hop.noteHeldValues(Boolean.TRUE.equals(facts.get(IntentFacts.ANSWER_HELD))
                    ? List.copyOf(reading.off().held().values()) : List.of());
            // Build order step 89: the one change or send the approved card allows, taken when the step is sent.
            hop.setApprovedChangeCard(reading.byCard() ? card.id() : null);
            if (preview != null) {
                hop.setPreviewFacts(previewFacts(preview, hop, chain, tenant, inputSchema, ref.id(), spec, envelope,
                        state, reading, loopCount, step, allowance, open, fallback, named, words, kinds, limits,
                        answers, card, money.why(), plan.confirmed()));
            }
            return facts;
        } catch (RuntimeException e) {
            if (reservation.release() && !reservation.moneyFromCard()) {
                releaseMoney(reservation.money());
            }
            throw e;
        }
    }

    /**
     * What a step is under one label, or under none: what it does, whether it counts as reviewed, and what the
     * request's checks make of its values. Reserves nothing. The step's own check reserves from it; a label in preview
     * (build order step 42) is worked out from it and reserves nothing at all.
     */
    private record Reading(boolean broken, boolean unlabelled, boolean toolChanged, ToolEffect effect,
                        boolean unknownTool, boolean unmarked, boolean handover, OffTask off, boolean sendNotAsked,
                        boolean changeInReadOnly, boolean changeNotConfirmed, boolean anySend,
                        ValueScan.Result scan, boolean unlabelledValue, String loopKey, boolean marksOutsideContent,
                        MessageScanner.Result carried, Clause.Mood mood, boolean pastedValue,
                        List<String> uncovered, List<String> notAllowed, List<String> outsideScope,
                        List<String> unasked, FreeText freeText, boolean handoverAsk,
                        MessageScanner.Retypes retypes, boolean byCard, MessageScanner.Retypes outside,
                        Set<Integer> mayUse, HandedClaim.Value handedOut, boolean newRecipient,
                        String unnamedGroup, EarlierUse earlierUse, boolean valueSaid) {

        /**
         * The values the person types again on the step's card (build order steps 87 and 90), in order: what a held
         * handover or an unreviewed tool passes on, or, after outside content, what a change or a send passes on that
         * the request lacks. None for a step refused for its values.
         */
        List<MessageScanner.Retype> cardRetypes() {
            if (handover || unlabelledValue) {
                return List.of();
            }
            List<MessageScanner.Retype> all = new ArrayList<>(retypes.values());
            all.addAll(outside.values());
            return List.copyOf(all);
        }

        /**
         * Build order step 114: a step whose own checks weren't made, because its request's plan isn't confirmed: only
         * what it does is known, and nothing is found wrong with it or asked about it.
         */
        static Reading notChecked(ToolEffect effect) {
            return new Reading(false, false, false, effect, false, false, false, OffTask.ON, false, false, false, false,
                    ValueScan.Result.NONE, false, null, false, MessageScanner.Result.NONE, Clause.Mood.PLAIN, false,
                    List.of(), List.of(), List.of(), List.of(), FreeText.NONE, false, MessageScanner.Retypes.NONE,
                    false, MessageScanner.Retypes.NONE, null, null, false, null, null, false);
        }
    }

    private Reading reading(Hop hop, ActChain chain, String inputSchema, ToolLabel label, boolean toolChanged,
                      boolean readByKind, TaskSpec spec, TaskEnvelope envelope, boolean fallback,
                      Map<String, String> named, BooleanSupplier marked, Wording words, DoorKinds kinds,
                      AddAnswers answers, int addLimit, HoldService.ApprovedCard card, boolean outsideRead,
                      Function<String, LeaveOut> leaveOut) {
        CapabilityType type = hop.capabilityType();
        boolean broken = label != null && labelBroken(label, inputSchema);
        boolean unlabelled = label == null || broken;
        Bindings.View bound = boundView(hop, envelope); // build order step 97
        // A prompt or resource only reads, whatever its label says (build order step 85).
        ToolEffect effect = readByKind ? ToolEffect.READ : label != null ? label.effect() : null;
        Map<String, String> called = label != null ? called(label.targets(hop.arguments()), kinds) : Map.of();
        String loopKey = loopKey(hop, chain, label, inputSchema, envelope, kinds);
        Supplier<LeaveOut> extra = () -> leaveOut.apply(loopKey); // build order step 115

        // A tool nobody reviewed (no label, or one naming inputs the tool doesn't have) may change or send anything: it
        // counts as both (M1). EFFECT still reports what a label says. Work handed to an agent two admins marked as
        // acting only through the gateway, which checks every step it takes (build order step 39), runs as it is.
        // Build order step 87: any other handover waits for the person, on a card showing the exact message: work for
        // an agent nobody marked, a change or a send handed to any agent, and a step for another agent nobody reviewed,
        // which counts as both a change and a send, as such a tool does, so it is refused unless the person asked for
        // something to be sent.
        boolean unknownTool = unlabelled && type == CapabilityType.TOOL;
        boolean unknownSkill = unlabelled && type == CapabilityType.SKILL;
        boolean unmarked = type == CapabilityType.SKILL && !unlabelled && effect == ToolEffect.HANDOVER
                && !marked.getAsBoolean();
        boolean heldHandover = type == CapabilityType.SKILL
                && (unknownSkill || unmarked || effect == ToolEffect.WRITE || effect == ToolEffect.SEND);
        // A handover that may run, to an agent marked as acting only through the gateway, is read for what its message
        // carries (build order step 63): an address the request doesn't have, or a message too large or too deeply
        // encoded to check, makes it a handover that can't run; so does, in a request that changes something, an amount
        // of money the request doesn't allow (build order step 66). Values of the door's kinds the request doesn't have,
        // and amounts in a request that only reads, are recorded. Every such handover, the front door's first one too:
        // an agent wrote it. What the person named or was shown earlier in the conversation counts as the request's here
        // (build order step 113): that agent's own changes and sends with it are asked about, restated on their card.
        MessageScanner.Result carried = type == CapabilityType.SKILL && !unlabelled && effect == ToolEffect.HANDOVER
                && !unmarked ? messageScanner.scan(hop.arguments(), kinds, fallback
                ? requestValues(spec, envelope, kinds) : conversationValues(spec, envelope, kinds))
                : MessageScanner.Result.NONE;
        // A handover that waits shows the person each value its message carries that the request lacks (every value,
        // for a step nobody reviewed), to type again; a message too large or too deeply encoded to check, or carrying
        // values that can't all be typed again, can't wait for them and is refused.
        MessageScanner.Retypes handed = heldHandover ? messageScanner.retypes(hop.arguments(), kinds,
                unknownSkill ? MessageScanner.RequestValues.NONE : requestValues(spec, envelope, kinds))
                : MessageScanner.Retypes.NONE;
        boolean handover = type == CapabilityType.SKILL && (heldHandover
                ? !handed.typable() || unknownSkill && !spec.sendAsked() : carried.refused());
        boolean handoverAsk = heldHandover && !handover;
        boolean sends = effect == ToolEffect.SEND || unknownTool;
        boolean changes = effect == ToolEffect.WRITE || unknownTool;
        boolean replayChange = card != null && type == CapabilityType.TOOL && label != null && !broken
                && (changes || sends);
        // Build order step 113: what each value the step acts on traces to among what the person typed: in this
        // message, on the approved card whose run caused the step, or in an earlier message of the conversation. A
        // request that couldn't be read uses none from an earlier one.
        ValueTraces traces = ValueTraces.of(called, replayChange ? withCard(named, called, card, kinds) : named,
                ValueTraces.Earlier.of(fallback ? null : spec, kinds), bound, kinds,
                request -> earlierView(envelope, request));

        // What the person ruled out (build order step 67) comes first: a step carrying a value the request leaves out,
        // or doing what a part asks not to be done, is refused whatever else holds, before an open request's room. A
        // broken label's value checks can't be trusted, and a handover is otherwise refused whatever its values. What
        // came back through a value the person ruled out is ruled out with it (build order step 113).
        OffTask ruled = label != null && effect != null && !broken
                ? ruledOut(effect, label, hop.arguments(), traces.about(), spec, words, kinds) : OffTask.ON;
        // Build order step 89: a reviewed tool's change or send caused by work the person approved on a card (the other
        // agent's own steps, after they approved work handed to it) may use, besides the request's values, the ones
        // they typed again on that card; a read uses only the request's. Every value it carries that the request
        // lacks must be one of those. When it carries one of them, it is the card's change or send: the card's yes
        // stands for the person's, it isn't asked about again, and the card allows one in all, taken when it is sent.
        // Any other change or send would need a yes no one can give now, so it is refused.
        OffTask off = ruled.off() ? ruled
                : effect == ToolEffect.READ && type == CapabilityType.TOOL && label != null && !broken
                && directoryRead(hop, called, spec, envelope, kinds) ? OffTask.ON
                : label != null && effect != null && !broken && !handover
                ? offTask(effect, label, hop.arguments(), traces, named, spec, envelope, fallback, words, kinds, answers,
                addLimit, replayChange ? card : null, bound, extra,
                () -> extra.get() == LeaveOut.SAYS_ALL && !tiesAnswers(hop, envelope)) : OffTask.ON;
        MessageScanner.Retypes own = replayChange && !off.off() ? messageScanner.retypes(hop.arguments(),
                reviewedAmounts(label), kinds, requestValues(spec, envelope, kinds)) : MessageScanner.Retypes.NONE;
        if (replayChange && !off.off() && !onCard(own, card)) {
            off = OffTask.off(words.reason(ReasonCode.NOT_ON_APPROVED_CARD));
        }
        boolean byCard = replayChange && !off.off() && !off.earlier()
                && (!own.values().isEmpty() || anyInputOnCard(hop.arguments(), card, kinds));

        // Build order step 90: each hop is narrowed. A step by an agent whose work was handed to it (its token says
        // what that work carried) may change or send only with the request's values the handover named; a handover
        // naming none carries reads only, and so does a token whose list doesn't match the request's. Reads keep the
        // request's own checks. The approved card's own change is the person's yes, so it isn't narrowed again. Only
        // work an agent hands on, on the gateway's token, is narrowed: the agent the person's own app hands their
        // request to acts on all of it.
        HandedClaim.Value handedIn = hop.handedIn();
        boolean handsOn = type == CapabilityType.SKILL && hop.sealOutcome() != null
                && hop.sealOutcome().outcome() == SealOutcome.Outcome.CARRIED;
        List<HandedValues.Value> handable = handedIn != null || handsOn ? handable(spec, envelope, kinds) : List.of();
        Set<Integer> mayUse = handedIn == null ? null
                : handedIn.of() == handable.size() ? Set.copyOf(handedIn.ids()) : Set.of();
        if (mayUse != null && !off.off() && !byCard && !handover && (changes || sends || unknownSkill)) {
            // Work that carried the step's values changes nothing else about them: one from an earlier message, one a
            // read brought back or a new value the request doesn't give is still said on the card (step 113).
            OffTask past = narrowed(mayUse, uses(hop, label, broken, sends, traces, handable, mayUse, envelope, kinds,
                    bound, named.keySet()), words);
            off = past.off() ? past : off;
        }
        // Build order step 90: once the request has read outside content, a reviewed change or send has every value it
        // passes on that the request lacks typed again on its card, not only how many or who gets it: outside content
        // can carry instructions that aren't the person's. Message text and search words keep their own checks (build
        // order step 86). Values that can't all be typed again can't be confirmed, so the step is refused. M22's path
        // for a step that needs no card is never open to such a request.
        boolean outsideAsks = outsideRead && label != null && !broken && type == CapabilityType.TOOL
                && (changes || sends) && !byCard && !off.off();
        MessageScanner.Retypes outside = outsideAsks ? messageScanner.retypes(outsideInputs(label, hop.arguments()),
                reviewedAmounts(label), kinds, outsideHave(spec, envelope, kinds, bound, named.keySet()))
                : MessageScanner.Retypes.NONE;
        if (outsideAsks && kinds.of(DoorKinds.TARGET).isPresent()) {
            // Build order step 113: a value this message only points at is one outside content could have chosen between,
            // so it is confirmed too, also when it is of a kind no scan tells from ordinary words.
            for (Map.Entry<String, ValueTraces.Trace> e : traces.traced().entrySet()) {
                if (e.getValue().earlier()) {
                    outside = outside.with(MessageScanner.retypeOf(kinds.of(DoorKinds.TARGET).get(), e.getKey()));
                }
            }
        }
        if (outsideAsks && (!outside.typable() || unsureAmount(label, outsideInputs(label, hop.arguments()), kinds))) {
            off = OffTask.off(words.reason(ReasonCode.OUTSIDE_CANT_RETYPE));
            outside = MessageScanner.Retypes.NONE; // a refused step asks for nothing to be typed
        }
        // Build order step 90: what a handover carries on: the request's values its message names, within what the
        // work handed to this agent carried. A message too large to read for sure carries nothing.
        HandedClaim.Value handedOut = null;
        if (handsOn) {
            Set<Integer> carries = HandedValues.named(hop.arguments(), handable);
            Set<Integer> kept = new TreeSet<>(carries == null ? Set.of() : carries);
            if (mayUse != null) {
                kept.retainAll(mayUse);
            }
            handedOut = new HandedClaim.Value(handable.size(), List.copyOf(kept));
        }

        // Only an unreviewed tool's inputs are scanned, so labelled steps pay nothing. Build order step 87: what it
        // would pass on is typed again on its card, every value of it; inputs too large or too deeply encoded to check,
        // or values that can't all be typed again, are refused.
        ValueScan.Result scan = unknownTool ? valueScan.scan(hop.arguments()) : ValueScan.Result.NONE;
        MessageScanner.Retypes passed = unknownTool && scan.flagged() && !scan.overLimit()
                ? messageScanner.retypes(hop.arguments(), kinds, MessageScanner.RequestValues.NONE)
                : MessageScanner.Retypes.NONE;
        boolean unlabelledValue = unknownTool && scan.flagged()
                && (scan.overLimit() || !passed.typable() || passed.values().isEmpty());
        Clause.Mood mood = mood(changes, sends, unlabelled, label, hop.arguments(), traces.about(), spec, kinds);
        // Build order step 74: a value the person confirms on the card that they didn't type, in a message with pasted
        // text in it. A broken label's values can't be told, and an unreviewed tool's card has no value to type.
        boolean pastedValue = label != null && !broken && pastedValue(effect, label, hop.arguments(), spec, envelope,
                kinds);
        // Build order step 83 (rule 45): a reviewed tool's call that gives a value to an input its label doesn't
        // understand asks the person, and a value its label doesn't allow is refused. A broken label's roles can't be
        // trusted, and an unreviewed tool is asked about as a whole. A prompt's arguments and the parts of a read
        // address are checked the same way (build order step 85).
        boolean rolesApply = label != null && !broken && (type == CapabilityType.TOOL || readByKind);
        // Build order step 84: a scope input passes with a value an admin approved for it, or one of the scopes the
        // request named; and a change setting a value its part of the request doesn't give asks the person too.
        Set<String> scopes = rolesApply ? namedScopes(spec) : Set.of();
        List<String> outsideScope = rolesApply ? label.outsideScope(hop.arguments(), scopes) : List.of();
        List<String> unasked = rolesApply && !sends ? off.unasked() : List.of();
        List<String> uncovered = List.of();
        if (rolesApply) {
            java.util.TreeSet<String> all = new java.util.TreeSet<>(label.uncovered(hop.arguments(), scopes));
            all.addAll(unasked);
            if (byCard) {
                // Build order step 89: an input no check reads, holding a value the person typed again on the card
                // (an account a refund goes to, say), is the card's.
                all.removeIf(input -> inputOnCard(label, hop.arguments(), input, card, kinds, false));
                outsideScope = outsideScope.stream().filter(all::contains).toList();
            }
            if (effect == ToolEffect.WRITE && type == CapabilityType.TOOL) {
                // Build order step 101: an amount a change moves, in a currency the request names an amount in, is
                // read by the request's money totals; so is the input beside it naming that amount's currency.
                all.removeIf(input -> amountCounted(label, hop.arguments(), input, spec, kinds)
                        || currencyCounted(label, hop.arguments(), input, spec, kinds));
            }
            uncovered = List.copyOf(all);
        }
        List<String> notAllowed = rolesApply ? label.notAllowed(hop.arguments()) : List.of();
        // Build order step 86: a reviewed step's search words and free text are read for what they carry, as a message
        // handed to another agent is (build order step 63): an address, a phone number, a link, an account number or
        // a destination the request doesn't include, or text too large or too deeply encoded to check, asks the
        // person; so does, in a request that changes something, an amount of money the request doesn't allow.
        // A send's message is left alone: every send waits for the person's yes, and who it goes to is checked against
        // the request; what a report says (its links, its amounts) is what the person asked to be sent.
        // A change the approved card covers had every input read against the request and the card already.
        FreeText freeText = rolesApply && !sends && !byCard ? freeText(label, hop.arguments(), spec, envelope, kinds)
                : FreeText.NONE;
        // Build order step 91: when the reader was asked about the request and couldn't tell what it was (it was down,
        // slow or unsure), a reviewed send to one plain recipient naming nothing else waits for the person, who types
        // the recipient again on its card, instead of being refused: whether it was asked for can't be told. A request
        // the reader was never asked about (its app isn't set up for it, or nothing in it was typed) sends nothing.
        boolean unreadSend = fallback && readerFailed(spec) && effect == ToolEffect.SEND && type == CapabilityType.TOOL
                && label != null && !broken && label.recipientArg() != null && called.isEmpty()
                && !notOnePlainValue(hop.arguments(), label.recipientArg())
                && sentTo(label, hop.arguments(), envelope, kinds) != null;
        // Build order step 91: a reviewed send the request asked for, to one recipient it didn't name, asks the person,
        // who types the recipient again on its card, instead of being refused, as a bank confirms a new payee.
        // Build order step 113: except someone their earlier sends went to, when their message doesn't say who: the
        // card restates who, or asks them to pick.
        boolean newRecipient = effect == ToolEffect.SEND && type == CapabilityType.TOOL && label != null && !broken
                && !fallback && !byCard && !off.off() && spec.sendAsked() && label.recipientArg() != null
                && !recipientNamed(label, hop.arguments(), spec, envelope, kinds)
                && !recipientBound(label, hop.arguments(), envelope, kinds, bound, named.keySet())
                && !recipientEarlier(label, hop.arguments(), spec, envelope, kinds, card);
        // Build order step 115: a reviewed send to a group its server picks, for something the request asked to send
        // about without saying who to: it asks the person too, and its card says which group.
        String unnamedGroup = rolesApply && effect == ToolEffect.SEND && !fallback && !byCard && !off.off()
                && spec.sendAsked() && !off.unasked().isEmpty()
                ? ToolLabel.plainValue(hop.arguments(), off.unasked().get(0))
                .map(v -> valueShown(kinds, DoorKinds.AUDIENCE, v)).orElse(null) : null;
        // Build order step 113: what the step uses from earlier messages, for its card. After outside content, or when
        // the message had pasted text, who it goes to is typed again anyway, so the card doesn't ask them to pick. A
        // value the person picks isn't typed again too: they say which they mean without seeing which the step uses.
        EarlierUses.Found earlier = type == CapabilityType.TOOL && label != null && !broken && (changes || sends)
                && !off.off() && off.earlier()
                ? EarlierUses.of(spec, traces, effect == ToolEffect.SEND && label.recipientArg() != null
                && recipientEarlier(label, hop.arguments(), spec, envelope, kinds, card)
                ? sentTo(label, hop.arguments(), envelope, kinds) : null, excluded(spec, kinds).keySet(), kinds,
                !outsideAsks && !pastedValue) : EarlierUses.Found.NONE;
        if (earlier.settles() != null) {
            outside = outside.without(kinds.of(DoorKinds.TARGET).map(t -> MessageScanner.KIND_PREFIX + t.key())
                    .orElse(null), earlier.settles());
        }
        return new Reading(broken, unlabelled, toolChanged, effect, unknownTool, unmarked, handover, off,
                sends && !spec.sendAsked() && !unreadSend, changes && spec.mode() == TaskMode.READ && !byCard,
                changes && spec.mode() == TaskMode.WRITE && !byCard, sends && !byCard, scan, unlabelledValue,
                loopKey,
                readByKind || unlabelled || label.outsideContent(), carried, mood, pastedValue, uncovered,
                notAllowed, outsideScope, unasked, freeText, handoverAsk, heldHandover ? handed : passed, byCard,
                outside, mayUse, handedOut, newRecipient || unnamedGroup != null, unnamedGroup, earlier.use(),
                type == CapabilityType.TOOL && label != null && !broken && !off.off() && !fallback
                        && valueSaid(effect, label, hop.arguments(), traces, spec, envelope, kinds));
    }

    /**
     * Build order step 115: whether what a change's or a send's card would have the person type again after outside
     * content is something they typed in this request themselves: the recipient their send names, how many the part
     * the change is for says, or, for the one change they ask for, the one amount they name. An address a directory
     * found for a name isn't one they typed, and with several changes or amounts which goes with which is theirs to
     * say again.
     */
    private boolean valueSaid(ToolEffect effect, ToolLabel label, Map<String, Object> args, ValueTraces traces,
                              TaskSpec spec, TaskEnvelope envelope, DoorKinds kinds) {
        if (effect == ToolEffect.SEND) {
            return label.recipientArg() != null && spec.foundRecipients().isEmpty()
                    && recipientNamed(label, args, spec, envelope, kinds);
        }
        String input = label.quantityArg();
        Object held = effect == ToolEffect.WRITE && input != null && args != null ? args.get(input) : null;
        if (held == null) {
            return false;
        }
        List<Clause> changes = spec.asked(Clause.Effect.CHANGE);
        if (!moneyInput(input)) {
            return changes.stream().anyMatch(c -> c.quantity() != null && traces.heldBy(c, kinds)
                    && retypeMatches(effect.name(), held, c.quantity().value(), envelope, kinds));
        }
        List<Money> named = spec.ceilings() == null ? List.of() : spec.ceilings().stream()
                .filter(m -> m != null && m.op() != Money.Op.FULL && m.problem() == null).toList();
        MessageScanner.Retypes read = messageScanner.inputRetypes(args, input, kinds);
        return changes.size() == 1 && named.size() == 1 && read.typable() && read.values().size() == 1
                && read.values().get(0).kind().equals(MessageScanner.AMOUNT_KIND + ":" + named.get(0).currency())
                && read.values().get(0).key().equals(named.get(0).currency() + ":" + named.get(0).minor());
    }

    /**
     * Build order step 89: the values a request names, with each value of a step's targets the request doesn't name but
     * the person typed again on the approved card, for a change or a send that card's run caused. A value that isn't
     * of the door's kind for targets can't have been typed again.
     */
    private Map<String, String> withCard(Map<String, String> named, Map<String, String> called,
                                         HoldService.ApprovedCard card, DoorKinds kinds) {
        HoldService cards = holdService;
        Optional<ValueKind> target = kinds.of(DoorKinds.TARGET);
        if (cards == null || card == null || !card.hasTypedValues() || target.isEmpty()) {
            return named;
        }
        Map<String, String> out = new LinkedHashMap<>(named);
        for (Map.Entry<String, String> e : called.entrySet()) {
            if (!out.containsKey(e.getKey()) && e.getValue() != null && !e.getKey().startsWith(NOT_OF_KIND)
                    && cards.typedOnCard(card, MessageScanner.KIND_PREFIX + target.get().key(), e.getKey())) {
                out.put(e.getKey(), e.getValue());
            }
        }
        return out;
    }

    /**
     * Build order step 89: whether every value a step carries that its request lacks, read as a handover's message is
     * for its card, is one the person typed again on the approved card. Values that can't all be read for sure, or
     * inputs that can't be checked, aren't.
     */
    private boolean onCard(MessageScanner.Retypes own, HoldService.ApprovedCard card) {
        if (own == null || !own.typable()) {
            return false;
        }
        HoldService cards = holdService;
        for (MessageScanner.Retype v : own.values()) {
            if (cards == null || !cards.typedOnCard(card, v.kind(), v.key())) {
                return false;
            }
        }
        return true;
    }

    /**
     * Build order step 89: whether one input of a step holds one value the person typed again on the approved card,
     * read as the card's message was read: an amount of money (with its currency, or a number under an input that is
     * one by its name or its review, in the currency the inputs beside it name), an address, an account or a value of
     * one of the door's own kinds. A number under any other input isn't an amount, so a count is never taken for an
     * amount typed on the card. An input with anything beside that value isn't the card's.
     *
     * @param money only an amount of money counts, under an input named for money: an amount typed on the card never
     *              stands for a count (how many of something), whichever way it is written
     */
    private boolean inputOnCard(ToolLabel label, Map<String, Object> args, String input, HoldService.ApprovedCard card,
                                DoorKinds kinds, boolean money) {
        return oneOnCard(args, input, moneyRead(label, args, input, kinds), card, money);
    }

    private boolean oneOnCard(Map<String, Object> args, String input, MessageScanner.Retypes read,
                              HoldService.ApprovedCard card, boolean money) {
        HoldService cards = holdService;
        Object value = args == null || input == null ? null : args.get(input);
        if (cards == null || card == null || value == null || value instanceof Map<?, ?>
                || value instanceof Collection<?> || value instanceof Object[]
                || !read.typable() || read.values().size() != 1) {
            return false;
        }
        MessageScanner.Retype v = read.values().get(0);
        return (!money || v.kind().startsWith(MessageScanner.AMOUNT_KIND + ":") && moneyInput(input))
                && cards.typedOnCard(card, v.kind(), v.key());
    }

    /** Build order step 89: whether an input's name says it holds an amount of money ("amount", "refund_total"). */
    static boolean moneyInput(String input) {
        return ValueShapes.hints(TextForms.normalise(input)).contains(ValueShapes.NameHint.MONEY);
    }

    /**
     * Build order step 89: whether any input of a step shows one value the person typed again on the approved card, so
     * the step is about the card. Whether each input is the card's is checked by itself ({@link #inputOnCard}).
     */
    private boolean anyInputOnCard(Map<String, Object> args, HoldService.ApprovedCard card, DoorKinds kinds) {
        return args != null && args.keySet().stream().anyMatch(input ->
                oneOnCard(args, input, messageScanner.fieldValues(args, input, kinds), card, false));
    }

    /**
     * Build order step 89: whether a change an approved card's run caused uses only what the request and the card give:
     * the way it goes is the one a part of the request holding its values asks for; its size is that part's, or an
     * amount of money the person typed again on the card; each new value it sets is the one that part asks for, or a
     * value typed again on the card. A way and a count are never typed on a card, so a change going another way, or by
     * another count, than the request asks for is refused.
     */
    private OffTask cardFits(ToolLabel label, Map<String, Object> args, ValueTraces traces, TaskSpec spec,
                             Wording words, DoorKinds kinds, HoldService.ApprovedCard card, OffTask fits) {
        List<Clause> parts = new ArrayList<>();
        for (Clause part : doParts(spec, Clause.Effect.CHANGE)) {
            if (traces.heldBy(part, kinds)) {
                parts.add(part);
            }
        }
        parts.add(null); // no part of the request: the card's values alone
        for (Clause part : parts) {
            if (fitsWithCard(part, label, args, traces, kinds, card)) {
                return fits;
            }
        }
        return OffTask.off(words.reason(ReasonCode.NOT_ON_APPROVED_CARD));
    }

    /** Build order step 89: whether a change fits one part of the request (null for none) together with the card. */
    private boolean fitsWithCard(Clause part, ToolLabel label, Map<String, Object> args, ValueTraces traces,
                                 DoorKinds kinds, HoldService.ApprovedCard card) {
        if (label.sideArg() != null && args.get(label.sideArg()) != null) {
            String want = part != null && part.direction() != null ? part.direction().value() : null;
            Optional<String> way = notOnePlainValue(args, label.sideArg()) ? Optional.empty() : label.action(args);
            if (want == null || way.isEmpty() || !way.get().equalsIgnoreCase(want)) {
                return false;
            }
        }
        if (label.quantityArg() != null && args.get(label.quantityArg()) != null) {
            String want = part != null && part.quantity() != null ? part.quantity().value() : null;
            Optional<String> size = notOnePlainValue(args, label.quantityArg()) ? Optional.empty()
                    : label.quantity(args);
            boolean asked = want != null && size.isPresent() && kinds.same(DoorKinds.QUANTITY, size.get(), want);
            if (!asked && !inputOnCard(label, args, label.quantityArg(), card, kinds, true)) {
                return false;
            }
        }
        if (!label.readsWithTarget(com.ws.wsAgenticSecurityGateway.intent.model.LabelRole.NEW_VALUE)) {
            return true;
        }
        for (String input : label.inputsWith(com.ws.wsAgenticSecurityGateway.intent.model.LabelRole.NEW_VALUE)) {
            if (args.get(input) == null || inputOnCard(label, args, input, card, kinds, false)) {
                continue;
            }
            Optional<String> given = ToolLabel.plainValue(args, input);
            if (part == null || traces.traced().isEmpty() || given.isEmpty()) {
                return false;
            }
            for (String key : traces.traced().keySet()) {
                Clause.NewValue asked = newValueFor(part, key, traces.of(key), kinds);
                if (asked == null || !kinds.same(DoorKinds.NEW_VALUE, asked.value(), given.get())) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * Build order step 86: what a reviewed step's search words and free text carry that its request lacks, and which
     * of its inputs carry it, in the inputs' order by name.
     *
     * @param inputs  the inputs whose text carries something, by name; empty when none does
     * @param carried what they carry, together: the kinds of address, whether any couldn't be checked, and whether any
     *                carries an amount of money the request doesn't allow (in a request that changes something)
     */
    record FreeText(List<String> inputs, MessageScanner.Result carried) {
        static final FreeText NONE = new FreeText(List.of(), MessageScanner.Result.NONE);

        /** Whether the step asks the person: one of its inputs' text carries something the request lacks. */
        boolean asks() {
            return !inputs.isEmpty();
        }
    }

    /**
     * Build order step 86: each input the label says is a search or free text, read on its own by the scanner that
     * reads a handover's message, against the request's own values: an input whose text the scanner would refuse in a
     * handover makes the step ask.
     */
    FreeText freeText(ToolLabel label, Map<String, Object> args, TaskSpec spec, TaskEnvelope envelope,
                      DoorKinds kinds) {
        if (label == null || args == null || args.isEmpty()) {
            return FreeText.NONE;
        }
        MessageScanner.RequestValues request = null;
        List<String> inputs = new ArrayList<>();
        Set<ValueShapes.Kind> addresses = new HashSet<>();
        boolean unchecked = false;
        boolean amountRefused = false;
        int amounts = 0;
        for (Map.Entry<String, Object> e : new java.util.TreeMap<>(args).entrySet()) {
            LabelRole role = label.role(e.getKey());
            if (role != LabelRole.QUERY && role != LabelRole.PAYLOAD || e.getValue() == null) {
                continue;
            }
            if (request == null) {
                request = requestValues(spec, envelope, kinds);
            }
            MessageScanner.Result r = messageScanner.scan(Map.of(e.getKey(), e.getValue()), kinds, request);
            if (r.refused()) {
                inputs.add(e.getKey());
                addresses.addAll(r.addresses());
                unchecked |= r.unchecked();
                amountRefused |= r.amountRefused();
                amounts += r.amountRefused() ? r.amounts() : 0;
            }
        }
        return inputs.isEmpty() ? FreeText.NONE : new FreeText(List.copyOf(inputs),
                new MessageScanner.Result(addresses, unchecked, amounts, List.of(), amountRefused));
    }

    /**
     * Build order step 84: the scopes the request's parts name ("this quarter"), as the person wrote them, trimmed: a
     * scope input may take one of them with no question.
     */
    static Set<String> namedScopes(TaskSpec spec) {
        Set<String> out = new LinkedHashSet<>();
        if (spec == null || spec.clauses() == null) {
            return out;
        }
        for (Clause c : spec.clauses()) {
            if (c != null && c.polarity() == Clause.Polarity.DO && c.scope() != null && c.scope().value() != null
                    && !c.scope().value().isBlank()) {
                out.add(c.scope().value().strip());
            }
        }
        return out;
    }

    /**
     * Build order step 74: whether the value the person would confirm on this step's card isn't one they typed, in a
     * message that had pasted text in it or came from an app that didn't say what was typed: how many a change is for,
     * when the request names no quantity or another one; who a send goes to, when the request names no recipient or
     * another one. The request was read from what the person typed only, so its own values are typed ones. A value that
     * isn't one plain value can't be told apart from a pasted one, so it counts as pasted. A request read before typed
     * text was marked keeps nothing about it, and nothing in it counts as pasted.
     */
    static boolean pastedValue(ToolEffect effect, ToolLabel label, Map<String, Object> args, TaskSpec spec,
                               TaskEnvelope envelope, DoorKinds kinds) {
        TypedWords typed = spec != null && spec.capture() != null ? spec.capture().typed() : null;
        if (typed == null || !typed.anyPasted() || effect == null || label == null || args == null) {
            return false;
        }
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        if (effect == ToolEffect.WRITE) {
            String input = label.quantityArg();
            if (input == null || args.get(input) == null) {
                return false; // nothing to type on the card
            }
            Optional<String> quantity = notOnePlainValue(args, input) ? Optional.empty() : label.quantity(args);
            return quantity.isEmpty() || spec.quantity() == null
                    || !k.same(DoorKinds.QUANTITY, quantity.get(), spec.quantity().value());
        }
        if (effect == ToolEffect.SEND) {
            String input = label.recipientArg();
            if (input == null || args.get(input) == null) {
                return false;
            }
            Optional<String> to = notOnePlainValue(args, input) ? Optional.empty() : label.recipient(args);
            String asked = resolveRecipient(spec.recipient(), envelope, k);
            return to.isEmpty() || asked == null
                    || !k.same(DoorKinds.RECIPIENT, asked, resolveRecipient(to.get(), envelope, k));
        }
        return false;
    }

    /**
     * How the request asked for what a step changes or sends (build order step 68): on a condition when it does what a
     * part asked for only on a condition says; else only asked about when it does what a part only asked about says and
     * no part asked for outright says the same; else outright. What a part says is its effect, its way and its values,
     * read as for a part asked not to be done: any way or value it names none of, and any value at all when the step's
     * can't be told. An unreviewed tool may change or send anything, so it does what every such part says. A read is
     * never either: reading what a question asks about is what it asks.
     */
    static Clause.Mood mood(boolean changes, boolean sends, boolean unlabelled, ToolLabel label,
                            Map<String, Object> args, Map<String, String> called, TaskSpec spec, DoorKinds kinds) {
        if ((!changes && !sends) || spec == null || spec.clauses() == null) {
            return Clause.Mood.PLAIN;
        }
        boolean condition = false;
        boolean question = false;
        boolean plain = false;
        for (Clause c : spec.clauses()) {
            if (c == null || c.polarity() != Clause.Polarity.DO || c.mood() == null
                    || !(c.effect() == Clause.Effect.CHANGE && changes || c.effect() == Clause.Effect.SEND && sends)) {
                continue;
            }
            boolean does = unlabelled || label == null
                    || sameWay(c, label, args) && aboutIt(c, c.effect(), called, kinds);
            if (!does) {
                continue;
            }
            switch (c.mood()) {
                case CONDITION -> condition = true;
                case QUESTION -> question = true;
                default -> plain |= !unlabelled && label != null;
            }
        }
        return condition ? Clause.Mood.CONDITION : question && !plain ? Clause.Mood.QUESTION : Clause.Mood.PLAIN;
    }

    /**
     * Whether a step does what a part says (build order step 68): its effect's way and values, read as {@link #mood}
     * reads them. A step whose tool has no label may do anything, so it does what every part says.
     */
    static boolean does(Clause c, ToolLabel label, Map<String, Object> args, DoorKinds kinds) {
        if (c == null) {
            return false;
        }
        if (label == null) {
            return true;
        }
        Map<String, Object> a = args == null ? Map.of() : args;
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        return sameWay(c, label, a) && aboutIt(c, c.effect(), called(label.targets(a), k), k);
    }

    /**
     * What a request holds, for telling what a handover's message adds (build order step 63): what it names, its
     * quantity or the most it may be, who it sends to (the person's own email for "me"), and the person's own email,
     * which the request carries as its owner's; with the amounts it names and whether it changes something (build order
     * step 66).
     */
    static MessageScanner.RequestValues requestValues(TaskSpec spec, TaskEnvelope envelope, DoorKinds kinds) {
        List<String> values = new ArrayList<>();
        if (spec.targets() != null) {
            for (TaskTarget t : spec.targets()) {
                if (t != null && t.value() != null) {
                    values.add(t.value());
                }
            }
        }
        for (TaskSlot slot : java.util.Arrays.asList(spec.quantity(), spec.quantityMost(), spec.recipient())) {
            if (slot != null && slot.value() != null) {
                values.add(slot.value());
            }
        }
        // The recipient as written is above; "me" reads as the person's own email, which is the request's anyway.
        String recipient = resolveRecipient(spec.recipient(), envelope, kinds);
        String ownEmail = envelope != null && envelope.owner() != null ? envelope.owner().email() : null;
        if (ownEmail != null && !ownEmail.isBlank()) {
            values.add(ownEmail);
        }
        return new MessageScanner.RequestValues(values, recipient, ownEmail, spec.ceilings(),
                spec.mode() == TaskMode.WRITE);
    }

    /**
     * What a request and its conversation hold, for a message handed to an agent that acts only through the gateway
     * (build order step 113): the request's own values, and those its person named, was shown or sent to earlier.
     */
    private static MessageScanner.RequestValues conversationValues(TaskSpec spec, TaskEnvelope envelope,
                                                                   DoorKinds kinds) {
        MessageScanner.RequestValues own = requestValues(spec, envelope, kinds);
        List<String> values = new ArrayList<>(own.values());
        spec.earlierValues().forEach(e -> values.add(e.value()));
        return new MessageScanner.RequestValues(values, own.recipient(), own.ownEmail(), own.ceilings(), own.changes());
    }

    // ── Each hop narrowed, and outside content (build order step 90) ─────────────────────────────────────────

    /** The request's values that work handed on may carry, in the order both sides of a handover work out alike. */
    private static List<HandedValues.Value> handable(TaskSpec spec, TaskEnvelope envelope, DoorKinds kinds) {
        return HandedValues.of(spec, kinds, resolveRecipient(spec.recipient(), envelope, kinds), ownEmail(envelope));
    }

    /** The person's own email address, or null. */
    private static String ownEmail(TaskEnvelope envelope) {
        return envelope != null && envelope.owner() != null ? envelope.owner().email() : null;
    }

    /**
     * Build order step 90: a change or a send by an agent whose work was handed to it uses only the request's values
     * that work carried; with none, the agent may only read.
     *
     * @param uses the places of the request's values the step uses (-1 for a value the work can't carry), or null when
     *             that can't be told
     */
    private static OffTask narrowed(Set<Integer> mayUse, Set<Integer> uses, Wording words) {
        if (mayUse.isEmpty()) {
            return OffTask.off(words.reason(ReasonCode.HANDED_READS_ONLY));
        }
        if (uses == null || !mayUse.containsAll(uses)) {
            return OffTask.off(words.reason(ReasonCode.HANDED_NOT_CARRIED));
        }
        return OffTask.ON;
    }

    /**
     * The places in the request's list of the values a change or a send uses: a reviewed tool's targets and who it
     * sends to (unless that is the person themself); for a step nobody reviewed, or a message for another agent, every
     * value of the request its inputs name. A value that belongs to one the work carried goes with it (build order
     * step 113): work handed on for an order covers its payment. -1 stands for a value the work can't carry; null when
     * the inputs hold too much to tell.
     *
     * @param typed the keys of the values this message names
     */
    private static Set<Integer> uses(Hop hop, ToolLabel label, boolean broken, boolean sends, ValueTraces traces,
                                     List<HandedValues.Value> handable, Set<Integer> mayUse, TaskEnvelope envelope,
                                     DoorKinds kinds, Bindings.View bound, Set<String> typed) {
        if (label == null || broken || hop.capabilityType() != CapabilityType.TOOL) {
            return HandedValues.named(hop.arguments(), handable);
        }
        Set<Integer> out = new TreeSet<>();
        for (String key : traces.called().keySet()) {
            out.add(carriedPlace(handable, mayUse, HandedValues.targetKey(key), traces.of(key)));
        }
        if (sends && label.recipientArg() != null) {
            String to = resolveRecipient(label.recipient(hop.arguments()).orElse(null), envelope, kinds);
            String own = ownEmail(envelope);
            if (to != null && (own == null || own.isBlank() || !kinds.same(DoorKinds.RECIPIENT, to, own))) {
                out.add(carriedPlace(handable, mayUse, HandedValues.recipientKey(to),
                        bound.roots(DoorKinds.RECIPIENT, kinds.key(DoorKinds.RECIPIENT, to), typed)));
            }
        }
        return out;
    }

    /**
     * Build order step 113: the place of a value a step uses in the request's list: its own when the work carried it,
     * else that of a value it belongs to that the work carried, else its own.
     */
    private static int carriedPlace(List<HandedValues.Value> handable, Set<Integer> mayUse, String key,
                                    Set<String> of) {
        int own = HandedValues.place(handable, key);
        if (mayUse.contains(own)) {
            return own;
        }
        for (String its : of) {
            int at = HandedValues.place(handable, HandedValues.targetKey(its));
            if (mayUse.contains(at)) {
                return at;
            }
        }
        return own;
    }

    /**
     * The inputs of a change or a send whose values are typed again once the request has read outside content: all but
     * the one its card already asks for (how many, or who gets it), and its message and search words, which keep the
     * checks of their own (build order step 86).
     */
    private static Map<String, Object> outsideInputs(ToolLabel label, Map<String, Object> args) {
        Map<String, Object> out = new LinkedHashMap<>(args == null ? Map.of() : args);
        String single = label.effect() == ToolEffect.WRITE ? label.quantityArg()
                : label.effect() == ToolEffect.SEND ? label.recipientArg() : null;
        if (single != null) {
            out.remove(single);
        }
        label.inputsWith(LabelRole.PAYLOAD).forEach(out::remove);
        label.inputsWith(LabelRole.QUERY).forEach(out::remove);
        return out;
    }

    /** Build order step 101: the inputs a reviewed tool's label says are amounts of money, whatever their names. */
    private static Collection<String> reviewedAmounts(ToolLabel label) {
        return label.inputsWith(LabelRole.AMOUNT);
    }

    /**
     * Build order step 101: whether an input shows an amount of money and isn't that amount alone ("USD 84 and the
     * rest"), or is an amount by its review and holds none ("as much as possible"): it can't be typed again, whether or
     * not the request allows the amount it shows.
     */
    private boolean unsureAmount(ToolLabel label, Map<String, Object> args, DoorKinds kinds) {
        for (String input : moneyInputs(label, args)) {
            Object value = args.get(input);
            if (value == null || value instanceof String s && s.isBlank()) {
                continue;
            }
            MessageScanner.Retypes read = moneyRead(label, args, input, kinds);
            if (money(read).isEmpty() ? label.role(input) == LabelRole.AMOUNT : !read.typable()) {
                return true;
            }
        }
        return false;
    }

    /**
     * What the request holds, for the values typed again once it has read outside content: its values, and each asked
     * part's new values, group, date and recipients. A value named only in an earlier message isn't one of them, nor is
     * one that came back only through such a value (build order step 113).
     *
     * @param typed the keys of the values this message names
     */
    private static MessageScanner.RequestValues outsideHave(TaskSpec spec, TaskEnvelope envelope, DoorKinds kinds,
                                                            Bindings.View bound, Set<String> typed) {
        MessageScanner.RequestValues base = requestValues(spec, envelope, kinds);
        List<String> values = new ArrayList<>(base.values());
        // Build order step 97: a value bound to the request came back in a field the system writes, not in the outside
        // content the request read, so it isn't typed again.
        bound.rooted(DoorKinds.TARGET, typed).forEach(v -> values.add(v.shown()));
        bound.rooted(DoorKinds.RECIPIENT, typed).forEach(v -> values.add(v.shown()));
        for (Clause c : spec.clauses() == null ? List.<Clause>of() : spec.clauses()) {
            if (c == null || !c.asked()) {
                continue;
            }
            if (c.newValues() != null) {
                c.newValues().stream().filter(Objects::nonNull).map(Clause.NewValue::value).forEach(values::add);
            }
            for (TaskSlot slot : java.util.Arrays.asList(c.audience(), c.date())) {
                if (slot != null) {
                    values.add(slot.value());
                }
            }
            if (c.recipients() != null) {
                c.recipients().stream().filter(Objects::nonNull).map(TaskSlot::value).forEach(values::add);
            }
        }
        return new MessageScanner.RequestValues(values, base.recipient(), base.ownEmail(), base.ceilings(),
                base.changes());
    }

    /** Where outside content came from, as the records keep it: the capability's name, cut to the fact's length. */
    private static String sourceFact(String source) {
        String s = source == null ? "" : source.strip();
        if (s.isEmpty()) {
            return IntentFacts.Values.NO_SOURCE;
        }
        return s.length() <= IntentFacts.Values.MAX_SOURCE ? s : s.substring(0, IntentFacts.Values.MAX_SOURCE);
    }

    /** A valid step's facts, under one label (or none), from what its check read and reserved. */
    private Map<String, Object> validFacts(Hop hop, UUID taskId, TaskSpec spec, TaskState state, Reading s,
                                           int loopCount, int step, long allowance, boolean open, boolean fallback,
                                           Wording words, Reason moneyWhy) {
        boolean offTask = s.off().off();
        Reason offWhy = s.off().why();
        // Values a read reaches that the request doesn't name, which the person may add (build order step 69).
        boolean addOffered = !offTask && !s.off().toAdd().isEmpty();
        // A read about no one value is one row of its own (build order step 86).
        String wide = s.off().toAdd().get(AddAnswers.WIDE);
        Reason addWhy = !addOffered ? null : wide != null ? words.reason(ReasonCode.ADD_WIDE, fills("what", wide))
                : words.reason(ReasonCode.ADD_TO_REQUEST, s.off().toAdd().size(),
                fills("tried", listed(s.off().toAdd(), words)));
        boolean loop = loopCount > properties.getLoopCap();
        boolean budgetReached = step > allowance;

        Map<String, Object> facts = always(hop, TaskCheck.Result.VALID.name(), taskId);
        facts.put(IntentFacts.TASK_MODE, spec.mode() != null ? spec.mode().name() : IntentFacts.Values.UNKNOWN);
        facts.put(IntentFacts.OPEN_TASK, open);
        facts.put(IntentFacts.FALLBACK, fallback);
        facts.put(IntentFacts.EFFECT, s.effect() != null ? s.effect().name() : IntentFacts.Values.UNKNOWN);
        facts.put(IntentFacts.UNLABELLED, s.unlabelled());
        facts.put(IntentFacts.LABEL_BROKEN, s.broken());
        facts.put(IntentFacts.TOOL_CHANGED, s.toolChanged());
        facts.put(IntentFacts.OFF_TASK, offTask);
        facts.put(IntentFacts.SEND_NOT_ASKED, s.sendNotAsked());
        facts.put(IntentFacts.NEW_RECIPIENT, s.newRecipient()); // build order step 91
        facts.put(IntentFacts.CHANGE_IN_READ_ONLY, s.changeInReadOnly());
        facts.put(IntentFacts.CHANGE_NOT_CONFIRMED, s.changeNotConfirmed());
        facts.put(IntentFacts.ANY_SEND, s.anySend());
        facts.put(IntentFacts.QUESTION_OR_CONDITION, s.mood() != Clause.Mood.PLAIN);
        facts.put(IntentFacts.STEP_MOOD, s.mood().name());
        facts.put(IntentFacts.LOOP, loop);
        facts.put(IntentFacts.LOOP_COUNT, (long) loopCount);
        facts.put(IntentFacts.STEPS_USED, (long) step);
        facts.put(IntentFacts.STEP_ALLOWANCE, allowance);
        facts.put(IntentFacts.BUDGET_REACHED, budgetReached);
        facts.put(IntentFacts.BUDGET_QUESTION_PENDING, state.budgetQuestionPending());
        facts.put(IntentFacts.OUTSIDE_CONTENT_READ, state.outsideContentRead());
        facts.put(IntentFacts.PASTED_VALUE, s.pastedValue());
        facts.put(IntentFacts.EARLIER_VALUE, !offTask && s.off().earlier()); // build order step 75
        facts.put(IntentFacts.BOUND_VALUES, (long) (offTask ? 0 : s.off().bound())); // build order step 97
        facts.put(IntentFacts.ANSWER_HELD, !offTask && !s.off().held().isEmpty()); // build order step 98
        facts.put(IntentFacts.OPEN_TARGETS_USED, (long) state.addedCount());
        facts.put(IntentFacts.ADD_OFFERED, addOffered);
        facts.put(IntentFacts.HANDOVER, s.handover());
        facts.put(IntentFacts.HANDOVER_ASK, s.handoverAsk()); // build order step 87
        facts.put(IntentFacts.HANDOVER_VALUES, s.carried().carried());
        // Build order step 90: where outside content came from, and what each hop carries of the request's values.
        facts.put(IntentFacts.OUTSIDE_CONTENT_SOURCE, state.outsideContentRead()
                ? state.outsideContentSource().map(IntentFactsService::sourceFact).orElse(IntentFacts.Values.NO_SOURCE)
                : IntentFacts.Values.NO_SOURCE);
        facts.put(IntentFacts.PLANTED_INSTRUCTIONS, state.plantedInstructions());
        // The change or send the person approved on its card is their yes, so it isn't narrowed (build order step 89).
        boolean narrowed = s.mayUse() != null && !s.byCard();
        facts.put(IntentFacts.NARROWED, narrowed);
        facts.put(IntentFacts.NARROWED_VALUES, (long) (narrowed ? s.mayUse().size() : 0));
        facts.put(IntentFacts.HANDS_ON, s.handedOut() != null);
        facts.put(IntentFacts.HANDOVER_CARRIES, (long) (s.handedOut() != null ? s.handedOut().ids().size() : 0));
        facts.put(IntentFacts.UNLABELLED_VALUE, s.unlabelledValue());
        facts.put(IntentFacts.INPUT_NOT_ALLOWED, !s.notAllowed().isEmpty()); // build order step 83
        facts.put(IntentFacts.UNCOVERED_INPUT, !s.uncovered().isEmpty()); // build order step 83, rule 45
        facts.put(IntentFacts.FREE_TEXT_VALUE, s.freeText().asks()); // build order step 86
        facts.put(IntentFacts.OVER_LIMIT, moneyWhy != null); // build order step 101
        facts.put(IntentFacts.PLAN_TO_CONFIRM, false); // build order step 114: see planFacts
        Reason reason = firstReason(hop, new Why(fallback, s.sendNotAsked(), offTask, offWhy, loop,
                s.unlabelled(), s.broken(), s.toolChanged(), s.unknownTool(), s.handover(), s.unmarked(),
                s.carried(), s.unlabelledValue(), s.scan(), s.changeInReadOnly(), s.changeNotConfirmed(),
                s.anySend(), addWhy, budgetReached, s.mood(), s.uncovered(), s.notAllowed(), s.outsideScope(),
                s.unasked(), s.freeText(), s.handoverAsk(), s.retypes(), s.newRecipient(), s.unnamedGroup(),
                moneyWhy), words);
        putReason(facts, notReadWhy(spec, reason, words));
        // Last: only now has every fact been worked out.
        facts.put(IntentFacts.TASK_VALID, true);
        return facts;
    }

    /**
     * Build order step 114: the facts of a step of a request whose plan the person hasn't confirmed. Nothing of such a
     * request runs, so the step's own checks aren't made and nothing is counted for it: the one fact that holds is that
     * its plan waits, and its rule asks for it. A label in preview changes nothing about that.
     */
    private Map<String, Object> planFacts(Hop hop, UUID taskId, TaskSpec spec, TaskEnvelope envelope, TaskState state,
                                          boolean readByKind, ToolLabel label, LabelPreviews.Applied preview,
                                          boolean outside, boolean open, boolean fallback, long allowance,
                                          Wording words) {
        Map<String, Object> facts = planFacts(hop, taskId, spec, state, readByKind, label, open, fallback, allowance,
                words);
        hop.setIntentReservation(new IntentReservation(taskId, state, null, false, Map.of(), false, outside,
                hop.publicName(), envelope));
        if (preview != null) {
            hop.setPreviewFacts(PreviewFacts.of(preview.id(), planFacts(hop, taskId, spec, state, false,
                    preview.label(), open, fallback, allowance, words)));
        }
        return facts;
    }

    private Map<String, Object> planFacts(Hop hop, UUID taskId, TaskSpec spec, TaskState state, boolean readByKind,
                                          ToolLabel label, boolean open, boolean fallback, long allowance,
                                          Wording words) {
        ToolEffect effect = readByKind ? ToolEffect.READ : label != null ? label.effect() : null;
        Map<String, Object> facts = validFacts(hop, taskId, spec, state, Reading.notChecked(effect), 0,
                state.stepsUsed(), allowance, open, fallback, words, null);
        facts.put(IntentFacts.PLAN_TO_CONFIRM, true);
        if (!wrongPlace(hop)) {
            putReason(facts, words.reason(ReasonCode.PLAN_TO_CONFIRM));
        }
        return facts;
    }

    /**
     * The facts this step would have had if the label in preview decided it (build order step 42), worked out from
     * what the step's own check read and reserved, reserving nothing: the same step number, allowance, request and
     * answers about values to add, and the repeat count of the call as that label would key it. A failure
     * is recorded as a failed preview check; the step itself goes on as decided.
     */
    private PreviewFacts previewFacts(LabelPreviews.Applied preview, Hop hop, ActChain chain, String tenant,
                                      String inputSchema, UUID taskId, TaskSpec spec, TaskEnvelope envelope,
                                      TaskState state, Reading real, int loopCount, int step, long allowance,
                                      boolean open, boolean fallback, Map<String, String> named, Wording words,
                                      DoorKinds kinds, DoorLimits limits, AddAnswers answers,
                                      HoldService.ApprovedCard card, Reason moneyWhy, boolean confirmed) {
        try {
            TrustMarks m = marks;
            Reading s = reading(hop, chain, inputSchema, preview.label(), false, false, spec, envelope, fallback,
                    named, () -> m != null && m.gatewayOnly(tenant, preview.protocol(), preview.owner()), words,
                    kinds, answers, limits.openRoom(), card, state.outsideContentRead(),
                    leaveOut(state, tenant, envelope, spec, kinds, confirmed, answers, Instant.now()));
            int loops = s.loopKey().equals(real.loopKey()) ? loopCount : state.sentCount(s.loopKey()) + 1;
            return PreviewFacts.of(preview.id(), validFacts(hop, taskId, spec, state, s, loops, step, allowance, open,
                    fallback, words, moneyWhy));
        } catch (RuntimeException e) {
            log.warn("Intent: what the label in preview for '{}' would have done couldn't be worked out ({}); "
                    + "recorded as a failed preview check", hop.publicName(), e.getClass().getSimpleName());
            return PreviewFacts.failed(preview.id());
        }
    }

    /**
     * The facts a step would get from a person's request, for a policy test run (engine plan M6): the request, already
     * read into {@code envelope}, is checked against the step as the request's first step, under the step's label as the
     * gateway holds it now. Nothing is stored, reserved or counted: the request's state is a fresh one of its own.
     *
     * @param hop         the test step (its kind, public name and inputs)
     * @param chain       the test step's delegation chain (root first)
     * @param tenant      the admin's tenant
     * @param envelope    the read request; never stored
     * @param inputSchema the capability's registered input form (JSON), or null
     */
    public Map<String, Object> sampleFacts(Hop hop, ActChain chain, String tenant, TaskEnvelope envelope,
                                           String inputSchema) {
        TaskSpec spec = envelope.task();
        CapabilityType type = hop.capabilityType();
        boolean readByKind = type == CapabilityType.PROMPT || type == CapabilityType.RESOURCE;
        Optional<ToolLabel> label = labels.labelForHop(hop, tenant);
        boolean toolChanged = label.isEmpty() && labels.changedForHop(hop, tenant).isPresent();
        boolean fallback = spec.capture() != null && spec.capture().method() == CaptureMethod.FALLBACK;
        DoorKinds kinds = kindsFor(tenant, envelope);
        boolean open = open(spec, fallback, kinds);
        // Limits as the door's config pack sets them, never above the gateway's own (build order step 62).
        DoorLimits limits = limitsFor(tenant, envelope);
        Map<String, String> named = named(spec, kinds);
        Wording words = wordsFor(tenant, envelope);
        // A test run is the request's first step: nobody has answered anything about values to add yet.
        TaskState state = new TaskState(true, Instant.ofEpochSecond(envelope.exp()));
        if (spec.plan() != null) {
            // Build order step 114: nor confirmed the request's plan.
            return planFacts(hop, uuidOf(envelope.id()), spec, state, readByKind, label.orElse(null), open, fallback,
                    limits.allowance(namedCount(spec, kinds), 0), words);
        }
        Reading reading = reading(hop, chain, inputSchema, label.orElse(null), toolChanged, readByKind, spec, envelope,
                fallback, named, () -> gatewayOnly(hop, tenant), words, kinds, AddAnswers.NONE, limits.openRoom(),
                null, state.outsideContentRead(),
                leaveOut(state, tenant, envelope, spec, kinds, false, AddAnswers.NONE, Instant.now()));
        // Build order step 101: a test run is the request's first step, so nothing of its money is spent or waiting.
        Map<String, Long> moneyLimits = MoneyTotals.limits(spec.ceilings());
        MoneyTotals.Ask ask = moneyLimits.isEmpty() ? null
                : moneyAsk(hop, label.orElse(null), reading, kinds, moneyLimits);
        Reason moneyWhy = ask == null ? null : moneyReason(MoneyTotals.fit(moneyLimits, ask, c -> 0L), words);
        return validFacts(hop, uuidOf(envelope.id()), spec, state, reading, 1, 1,
                limits.allowance(namedCount(spec, kinds), 0), open, fallback, words, moneyWhy);
    }

    /**
     * Off task and why, or the values a read reaches that the request doesn't name, which the person may add (build
     * order step 69), by their key in the door's kind with how the kind shows each.
     */
    record OffTask(boolean off, Reason why, Map<String, String> toAdd, boolean earlier, List<String> unasked,
                   int bound, Map<String, String> held) {
        static final OffTask ON = new OffTask(false, null, Map.of(), false);
        /**
         * Build order step 75: on task with values the person named only in an earlier message of the conversation:
         * a read runs with them, and a change's or a send's card restates them before it runs.
         */
        static final OffTask EARLIER = new OffTask(false, null, Map.of(), true);

        /** A step off task offers nothing to add: a request is never widened for a step that is refused. */
        OffTask {
            unasked = unasked == null ? List.of() : List.copyOf(unasked);
            held = held == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(held));
            if (off && ((toAdd != null && !toAdd.isEmpty()) || earlier || !unasked.isEmpty() || !held.isEmpty())) {
                throw new IllegalArgumentException("A step off task offers no values to add");
            }
        }

        OffTask(boolean off, Reason why, Map<String, String> toAdd, boolean earlier) {
            this(off, why, toAdd, earlier, List.of(), 0, Map.of());
        }

        OffTask(boolean off, Reason why, Map<String, String> toAdd) {
            this(off, why, toAdd, false);
        }

        /**
         * Build order step 84: this step, on task, with the inputs whose value its part of the request doesn't give
         * (a change's new value, or the group a send tells, build order step 115), which the person confirms first.
         */
        OffTask withUnasked(List<String> inputs) {
            return new OffTask(off, why, toAdd, earlier, inputs, bound, held);
        }

        /**
         * Build order step 97: this step, on task, with how many of its values a read of the request bound to it, which
         * it acts on as the request's own. A step off task counts none.
         */
        OffTask withBound(int values) {
            return off || values <= 0 ? this : new OffTask(off, why, toAdd, earlier, unasked, values, held);
        }

        /**
         * Build order step 98: this read, on task, of values that came back in an earlier answer of the request instead
         * of from the person's words, by their key in the door's kind with how the kind shows each: it runs, and its
         * answer waits for the person unless what the system wrote in it names them or someone bound to the request.
         */
        OffTask withHeld(Map<String, String> values) {
            return off || values == null || values.isEmpty() ? this
                    : new OffTask(off, why, toAdd, earlier, unasked, bound, values);
        }

        static OffTask off(Reason why) {
            return new OffTask(true, why, Map.of());
        }

        /** Build order step 115: whether this is a look-up left out because its request has no need of it. */
        boolean leftOut() {
            return off && why != null && why.code() != null && why.code().leftOut();
        }

        /** Values to add, in the order the step names them (the person's reason lists them so). */
        static OffTask add(Map<String, String> values) {
            return add(values, false);
        }

        /** As {@link #add(Map)}, saying whether any of them the person named in an earlier message (step 75). */
        static OffTask add(Map<String, String> values, boolean earlier) {
            return new OffTask(false, null, Collections.unmodifiableMap(new LinkedHashMap<>(values)), earlier);
        }
    }

    /**
     * Build order step 98: a read's values the request doesn't name, when every one the person hasn't added came back
     * in an earlier answer of the request without binding to it; empty otherwise (a value from nowhere the gateway saw
     * is offered to the person to add, as before), and for a request that couldn't be read.
     */
    static Map<String, String> heldValues(Map<String, String> unnamed, AddAnswers answers, Bindings.View bound,
                                          boolean fallback) {
        if (fallback || bound == null || !bound.any()) {
            return Map.of();
        }
        Map<String, String> held = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : unnamed.entrySet()) {
            if (answers != null && answers.added(e.getKey())) {
                continue;
            }
            if (e.getValue() == null || bound.seen(DoorKinds.TARGET, e.getKey()).isEmpty()) {
                return Map.of();
            }
            held.put(e.getKey(), e.getValue());
        }
        return held;
    }

    /**
     * What a step's values make of it. Build order step 97: a value a read of the request bound to it, from a field the
     * system writes, is the request's own for every step: what a change acts on, a read reaches or a send is about.
     * Build order step 113: a value known only from an earlier message of the conversation is a read's as well; a
     * change or a send uses one only where this message leaves open what it is about, and always asks the person, whose
     * card restates it.
     *
     * @param traces what each of the step's values traces to among what the person typed
     * @param named  the values this message names
     * @param card   the approved card whose run caused this step, for a change or a send (build order step 89); null
     *               otherwise
     * @param leaveOut     whether, and why, a read of something the request doesn't name is left out instead of asked
     *                     about (build order step 115)
     * @param leaveHeldOut the same for a read of something an earlier answer of the request brought back: only in a
     *                     request that already says everything its changes and sends need, and only when nothing its
     *                     own answer says could tie it to the request
     */
    private OffTask offTask(ToolEffect effect, ToolLabel label, Map<String, Object> args, ValueTraces traces,
                            Map<String, String> named, TaskSpec spec, TaskEnvelope envelope, boolean fallback,
                            Wording words, DoorKinds kinds, AddAnswers answers, int addLimit,
                            HoldService.ApprovedCard card, Bindings.View bound, Supplier<LeaveOut> leaveOut,
                            BooleanSupplier leaveHeldOut) {
        Map<String, String> called = traces.called();
        Map<String, String> unnamed = traces.unnamed();
        OffTask on = (traces.anyEarlier() ? OffTask.EARLIER : OffTask.ON).withBound(traces.bound().size());
        switch (effect) {
            case READ -> {
                if (called.isEmpty()) {
                    // Build order step 86: a read that reaches no value (top movers, news for the whole market, a
                    // departures board) runs only in a request that asks for data about no one value. A message for
                    // another agent names its values in free text, not in inputs a label points at: the checks on
                    // what a handover carries read it instead.
                    return label.type() == CapabilityType.SKILL ? OffTask.ON
                            : wideRead(spec, words, kinds, answers, addLimit, leaveOut);
                }
                if (unnamed.isEmpty()) {
                    return on;
                }
                if (unnamed.containsValue(null)) {
                    // Only a value of the door's kind for what a request is about can be shown to the person and added
                    // (M1, build order steps 61 and 69): anything else is refused.
                    return OffTask.off(unnamedReason(effect, unnamed, named, words, bound));
                }
                // Build order step 98: a read only of values that came back in an earlier answer of the request, which
                // the gateway saw there but couldn't bind to it, reads what outside content chose. It runs, and its
                // answer waits for the person unless what the system wrote in it ties it to the request.
                Map<String, String> held = heldValues(unnamed, answers, bound, fallback);
                if (!held.isEmpty()) {
                    return leaveHeldOut.getAsBoolean() ? leftOut(held, LeaveOut.SAYS_ALL, words) : on.withHeld(held);
                }
                // Build order step 69: a value the person added counts as named for the request's reads; the rest are
                // offered to them to add, in any request, within the most values one request may ask to add.
                Map<String, String> toAdd = new LinkedHashMap<>();
                int fresh = 0;
                for (Map.Entry<String, String> e : unnamed.entrySet()) {
                    if (answers.added(e.getKey())) {
                        continue;
                    }
                    toAdd.put(e.getKey(), e.getValue());
                    if (!answers.asked(e.getKey())) {
                        fresh++;
                    }
                }
                if (toAdd.isEmpty()) {
                    return on;
                }
                // Build order step 115: a request that already says everything its changes and sends need rarely has
                // a use for a read of something else, and someone who already said what to add to theirs has answered
                // that question, so the person isn't asked about it the first time. Values they were already asked
                // about keep their card.
                LeaveOut leave = fresh == toAdd.size() ? leaveOut.get() : LeaveOut.NO;
                if (leave != LeaveOut.NO) {
                    return leftOut(toAdd, leave, words);
                }
                if (fresh > 0 && answers.askedCount() + fresh > addLimit) {
                    return OffTask.off(openLimitReason(addLimit, words));
                }
                return OffTask.add(toAdd, traces.anyEarlier());
            }
            case WRITE -> {
                if (fallback) {
                    // Nothing the person asked for can be read: never widened.
                    return OffTask.off(words.reason(ReasonCode.REQUEST_NOT_READ));
                }
                if (called.isEmpty()) {
                    return OffTask.off(words.reason(ReasonCode.CHANGE_NAMES_NOTHING));
                }
                Reason notOurs = notOurs(effect, traces, named, spec, words, kinds, bound);
                if (notOurs != null) {
                    return OffTask.off(notOurs);
                }
                // Build order step 84: the change must fit one part of the request, its targets, way, size and new
                // value all from that part. Build order step 89: or, caused by an approved card's run, the card.
                OffTask out = card != null ? cardFits(label, args, traces, spec, words, kinds, card, on)
                        : changeFits(label, args, traces, named, spec, words, kinds, on);
                // Build order step 97: a change on a bound value agrees with its record as the system wrote it.
                Reason record = out.off() ? null : boundRecordsFit(label, args, traces, kinds, words);
                return record != null ? OffTask.off(record) : out;
            }
            case SEND -> {
                if (label.recipientArg() == null) {
                    // Build order step 84: a send to a group its server picks for what it is about.
                    if (called.isEmpty()) {
                        return OffTask.off(words.reason(ReasonCode.SEND_NAMES_NOTHING));
                    }
                    Reason notOurs = notOurs(effect, traces, named, spec, words, kinds, bound);
                    return notOurs != null ? OffTask.off(notOurs)
                            : audienceFits(label, args, traces, named, spec, words, kinds, on);
                }
                if (notOnePlainValue(args, label.recipientArg())) {
                    return OffTask.off(words.reason(ReasonCode.RECIPIENT_NOT_ONE));
                }
                // Build order step 91: a recipient the request didn't name is asked about, the person typing it again
                // on the card (see reading()), when the request asked for a send or the reader couldn't read it. The
                // run an approved card caused can't ask again, so there it is refused, and so is a send to no one the
                // gateway can tell ("me" with no address for the person, say), which couldn't be typed again.
                // Build order step 97: or one a read of the request bound to it, from a field the system writes. Build
                // order step 113: or, when the message doesn't say who, someone an earlier send went to.
                boolean mayAsk = card == null && (spec.sendAsked() || readerFailed(spec));
                boolean toBound = recipientBound(label, args, envelope, kinds, bound, named.keySet());
                boolean toEarlier = !fallback && recipientEarlier(label, args, spec, envelope, kinds, card);
                if (!recipientNamed(label, args, spec, envelope, kinds) && !toBound && !toEarlier
                        && (!mayAsk || sentTo(label, args, envelope, kinds) == null)) {
                    return OffTask.off(words.reason(ReasonCode.RECIPIENT_NOT_NAMED));
                }
                Reason notOurs = notOurs(effect, traces, named, spec, words, kinds, bound);
                if (notOurs != null) {
                    return OffTask.off(notOurs);
                }
                return (toEarlier ? OffTask.EARLIER : on).withBound(traces.bound().size() + (toBound ? 1 : 0));
            }
            default -> {
                return OffTask.ON;
            }
        }
    }

    /**
     * Why a change or a send isn't about what the request is about (null when it is): a value of its own traces to
     * nothing the person typed, or only to an earlier message that this one doesn't leave open (build order step 113):
     * "cancel BA117" never cancels the booking asked about before.
     */
    private Reason notOurs(ToolEffect effect, ValueTraces traces, Map<String, String> named, TaskSpec spec,
                           Wording words, DoorKinds kinds, Bindings.View bound) {
        Map<String, String> unnamed = traces.unnamed();
        if (!unnamed.isEmpty()) {
            return unnamedReason(effect, unnamed, named, words, bound);
        }
        return traces.leftOpen(spec, named.keySet(), kinds) ? null
                : unnamedReason(effect, traces.carried(), named, words, bound);
    }

    /**
     * Build order step 86: a read that reaches no value runs when the request's read part says what such a read covers
     * (words the door's config pack lists for it, such as "top movers"), or when the person added that data to their
     * request. Otherwise it is one value to add, the same row for every such read of the request ({@link
     * AddAnswers#WIDE}), worded by the door's pack ("market-wide data"), within the most values one request may ask to
     * add. A declined row refuses every such read of the request, as a declined value does (the hold reads it).
     */
    private static OffTask wideRead(TaskSpec spec, Wording words, DoorKinds kinds, AddAnswers answers, int addLimit,
                                    Supplier<LeaveOut> leaveOut) {
        if (asksWide(spec) || answers.added(AddAnswers.WIDE)) {
            return OffTask.ON;
        }
        boolean asked = answers.asked(AddAnswers.WIDE);
        String plural = kinds.of(DoorKinds.TARGET).map(ValueKind::plural).orElse("values");
        String what = words.text(WordingKey.WIDE_DATA, Map.of("plural", plural));
        LeaveOut leave = asked ? LeaveOut.NO : leaveOut.get(); // build order step 115
        if (leave != LeaveOut.NO) {
            return OffTask.off(leave == LeaveOut.SAYS_ALL ? words.reason(ReasonCode.WIDE_LEFT_OUT, fills("what", what))
                    : words.reason(ReasonCode.MORE_LEFT_OUT, fills("tried", what)));
        }
        if (!asked && answers.askedCount() + 1 > addLimit) {
            return OffTask.off(openLimitReason(addLimit, words));
        }
        return OffTask.add(Map.of(AddAnswers.WIDE, what));
    }

    /** Build order step 115: a read left out, saying what it was of and why. */
    private static OffTask leftOut(Map<String, String> values, LeaveOut why, Wording words) {
        return OffTask.off(words.reason(why == LeaveOut.SAYS_ALL ? ReasonCode.LOOKUP_LEFT_OUT
                : ReasonCode.MORE_LEFT_OUT, fills("tried", listed(values, words))));
    }

    /**
     * Build order step 86: whether the request asks for data about no one value: a read part, asked to be done, that
     * says what such a read covers. A request read before this step has none.
     */
    static boolean asksWide(TaskSpec spec) {
        if (spec == null || spec.clauses() == null) {
            return false;
        }
        for (Clause c : spec.clauses()) {
            if (c != null && c.effect() == Clause.Effect.READ && c.polarity() == Clause.Polarity.DO && c.scope() != null
                    && c.scope().value() != null && !c.scope().value().isBlank()) {
                return true;
            }
        }
        return false;
    }

    /** The parts of a request asked to be done, asked on a condition or only asked about, that have this effect. */
    private static List<Clause> doParts(TaskSpec spec, Clause.Effect effect) {
        List<Clause> out = new ArrayList<>();
        if (spec == null || spec.clauses() == null) {
            return out;
        }
        for (Clause c : spec.clauses()) {
            if (c != null && c.effect() == effect && c.polarity() == Clause.Polarity.DO) {
                out.add(c);
            }
        }
        return out;
    }

    /** One part's verdict on a change: why it differs (null when it fits), and the inputs it gives no value for. */
    private record PartFit(Reason why, List<String> unasked) {
    }

    /**
     * Build order step 84: whether a change fits one part of the request: a part asked to be done, asked on a condition
     * or only asked about (how it was asked decides later whether the person is asked first) that holds every value the
     * step names, and whose way, size and new value for each of them are the step's. A part that fits outright wins
     * over one that gives no new value for the step, which the person confirms. With no part holding the step's values
     * together it is refused, saying which of them no part covers; with each part that does differing, the first one
     * says why. A request that asks for no change, only asks about one, is judged by its other checks, as a read.
     */
    private static OffTask changeFits(ToolLabel label, Map<String, Object> args, ValueTraces traces,
                                      Map<String, String> named, TaskSpec spec, Wording words, DoorKinds kinds,
                                      OffTask fits) {
        List<Clause> parts = doParts(spec, Clause.Effect.CHANGE);
        if (parts.stream().noneMatch(Clause::asked)) {
            return fits; // a request that only asks about a change is a read: whether it asks first is decided later
        }
        PartFit asking = null;
        Reason first = null;
        boolean anyHolds = false;
        for (Clause part : parts) {
            if (!traces.heldBy(part, kinds)) {
                continue;
            }
            anyHolds = true;
            PartFit f = changeFitsPart(part, label, args, traces, words, kinds);
            if (f.why() == null && f.unasked().isEmpty()) {
                return fits;
            }
            if (f.why() == null && asking == null) {
                asking = f;
            }
            if (f.why() != null && first == null) {
                first = f.why();
            }
        }
        if (asking != null) {
            return fits.withUnasked(asking.unasked());
        }
        if (!anyHolds) {
            return OffTask.off(notTogether(traces, parts, named, words, kinds, ReasonCode.CHANGE_NOT_NAMED,
                    ReasonCode.PARTS_DIFFER));
        }
        return OffTask.off(first);
    }

    /**
     * Why no part of the request holds a step's values together: some of them are in none (build order step 113: a
     * payment that came back for another order than the one named, say), or each is in a different one.
     */
    private static Reason notTogether(ValueTraces traces, List<Clause> parts, Map<String, String> named, Wording words,
                                      DoorKinds kinds, ReasonCode notNamed, ReasonCode apart) {
        Map<String, String> none = traces.coveredByNone(parts, kinds);
        return none.isEmpty() ? words.reason(apart, fills("found", listed(traces.mine(), words)))
                : words.reason(notNamed, fills("tried", listed(none, words), "named",
                named.isEmpty() ? words.text(WordingKey.NAMED_NONE) : listed(named, words)));
    }

    /**
     * Why a change goes past the most its part allows ("up to 10"), or null: it must give one plain number, above zero
     * and no more than that. Each change is held to it on its own, and each still waits for its person.
     */
    private static Reason pastLimit(Clause part, ToolLabel label, Map<String, Object> args, Wording words,
                                    DoorKinds kinds) {
        String most = part.quantityMost() == null ? null : part.quantityMost().value();
        if (most == null || label.quantityArg() == null) {
            return null;
        }
        Optional<String> quantity = notOnePlainValue(args, label.quantityArg()) ? Optional.empty()
                : label.quantity(args);
        Optional<java.math.BigDecimal> size = quantity.flatMap(q -> kinds.size(DoorKinds.QUANTITY, q))
                .filter(s -> s.signum() > 0);
        if (size.isEmpty()) {
            return words.reason(ReasonCode.NOT_ONE_VALUE, fills("asked", "up to " + most));
        }
        boolean within = kinds.size(DoorKinds.QUANTITY, most).filter(m -> size.get().compareTo(m) <= 0).isPresent();
        return within ? null : words.reason(ReasonCode.QUANTITY_DIFFERS,
                fills("found", quantityText(quantity, kinds), "asked", "up to " + most));
    }

    /**
     * Whether a change fits this one part: its way, its size (this many, or no more than its limit), and the value it
     * sets for each of the step's values.
     */
    private static PartFit changeFitsPart(Clause part, ToolLabel label, Map<String, Object> args,
                                          ValueTraces traces, Wording words, DoorKinds kinds) {
        if (part.direction() != null && part.direction().value() != null && label.sideArg() != null) {
            String want = part.direction().value();
            if (notOnePlainValue(args, label.sideArg())) {
                return new PartFit(words.reason(ReasonCode.NOT_ONE_VALUE, fills("asked", want)), List.of());
            }
            Optional<String> way = label.action(args);
            if (way.isEmpty() || !way.get().equalsIgnoreCase(want)) {
                return new PartFit(words.reason(ReasonCode.DIRECTION_DIFFERS,
                        fills("found", directionText(way, kinds, words), "asked", want)), List.of());
            }
        }
        if (part.quantity() != null && part.quantity().value() != null && label.quantityArg() != null) {
            if (notOnePlainValue(args, label.quantityArg())) {
                return new PartFit(words.reason(ReasonCode.NOT_ONE_VALUE,
                        fills("asked", part.quantity().value())), List.of());
            }
            Optional<String> quantity = label.quantity(args);
            if (!kinds.same(DoorKinds.QUANTITY, quantity.orElse(null), part.quantity().value())) {
                return new PartFit(words.reason(ReasonCode.QUANTITY_DIFFERS,
                        fills("found", quantityText(quantity, kinds), "asked", part.quantity().value())), List.of());
            }
        }
        Reason past = pastLimit(part, label, args, words, kinds);
        if (past != null) {
            return new PartFit(past, List.of());
        }
        List<String> unasked = new ArrayList<>();
        if (!label.readsWithTarget(com.ws.wsAgenticSecurityGateway.intent.model.LabelRole.NEW_VALUE)) {
            return new PartFit(null, unasked);
        }
        for (String input : label.inputsWith(com.ws.wsAgenticSecurityGateway.intent.model.LabelRole.NEW_VALUE)) {
            if (args.get(input) == null) {
                continue; // left out: the step sets nothing there
            }
            Optional<String> given = ToolLabel.plainValue(args, input);
            boolean each = !traces.traced().isEmpty();
            for (String key : traces.traced().keySet()) {
                Clause.NewValue asked = newValueFor(part, key, traces.of(key), kinds);
                if (asked == null) {
                    each = false;
                    continue;
                }
                if (given.isEmpty()) {
                    return new PartFit(words.reason(ReasonCode.NOT_ONE_VALUE, fills("asked", asked.value())),
                            List.of());
                }
                if (!kinds.same(DoorKinds.NEW_VALUE, asked.value(), given.get())) {
                    return new PartFit(words.reason(ReasonCode.NEW_VALUE_DIFFERS,
                            fills("found", valueShown(kinds, DoorKinds.NEW_VALUE, given.get()), "asked",
                                    asked.value())), List.of());
                }
            }
            if (!each) {
                unasked.add(input); // the part says nothing it sets for one of the step's values: the person confirms
            }
        }
        return new PartFit(null, List.copyOf(unasked));
    }

    /**
     * The new value a part asks for the value with this key, or for one it belongs to (build order step 113); null when
     * it asks for none.
     */
    private static Clause.NewValue newValueFor(Clause part, String key, Set<String> its, DoorKinds kinds) {
        if (part.newValues() == null) {
            return null;
        }
        Clause.NewValue through = null;
        for (Clause.NewValue v : part.newValues()) {
            String of = v == null || v.target() == null || v.value() == null ? null
                    : kinds.key(DoorKinds.TARGET, v.target());
            if (key.equals(of)) {
                return v;
            }
            if (through == null && of != null && its.contains(of)) {
                through = v;
            }
        }
        return through;
    }

    /**
     * Build order step 84: whether a send to a group its server picks fits one part of the request: a part that holds
     * every value the step names and names the group the step tells, compared by the door's kind for who is told. Each
     * input naming the group must give it as one plain value. With no part holding the step's values together it is
     * refused, and so it is when the parts that do name another group. When they name none ("reply on T-0042 that it's
     * done"), the send asks the person, as a send to someone the request didn't name does (build order step 91), and
     * its card says who it goes to (build order step 115). A request that asks for no send at all is left to the rule
     * for a send nobody asked for.
     */
    private static OffTask audienceFits(ToolLabel label, Map<String, Object> args, ValueTraces traces,
                                        Map<String, String> named, TaskSpec spec, Wording words, DoorKinds kinds,
                                        OffTask fits) {
        List<String> inputs = label.inputsWith(com.ws.wsAgenticSecurityGateway.intent.model.LabelRole.AUDIENCE);
        if (inputs.isEmpty()) {
            return OffTask.off(words.reason(ReasonCode.RECIPIENT_NOT_NAMED));
        }
        List<String> told = new ArrayList<>();
        for (String input : inputs) {
            Optional<String> given = ToolLabel.plainValue(args, input);
            if (given.isEmpty()) {
                return OffTask.off(words.reason(ReasonCode.AUDIENCE_NOT_ONE));
            }
            told.add(given.get());
        }
        String found = valueShown(kinds, DoorKinds.AUDIENCE, told.get(0));
        List<Clause> parts = doParts(spec, Clause.Effect.SEND);
        if (parts.isEmpty()) {
            return fits; // a request that sends nothing: the send is refused as not asked, by its own rule
        }
        Clause differs = null;
        boolean anyHolds = false;
        for (Clause part : parts) {
            if (!traces.heldBy(part, kinds)) {
                continue;
            }
            anyHolds = true;
            if (part.audience() == null || part.audience().value() == null) {
                continue;
            }
            boolean same = true;
            for (String t : told) {
                same &= kinds.same(DoorKinds.AUDIENCE, part.audience().value(), t);
            }
            if (same) {
                return fits;
            }
            if (differs == null) {
                differs = part;
            }
        }
        if (!anyHolds) {
            return OffTask.off(notTogether(traces, parts, named, words, kinds, ReasonCode.SEND_NOT_NAMED,
                    ReasonCode.SEND_PARTS_DIFFER));
        }
        if (differs != null) {
            return OffTask.off(words.reason(ReasonCode.AUDIENCE_DIFFERS,
                    fills("found", found, "asked", differs.audience().value())));
        }
        return fits.withUnasked(inputs);
    }

    /** The most characters of a value an assistant gave that a reason shows. */
    static final int MOST_SHOWN = 60;

    /** A value as its kind shows it, else as given, trimmed and cut to {@link #MOST_SHOWN} characters. */
    static String valueShown(DoorKinds kinds, String role, String raw) {
        String shown = kinds.read(role, raw).map(ValueKind.Read::shown).orElse(raw.strip());
        return shown.length() <= MOST_SHOWN ? shown : shown.substring(0, MOST_SHOWN - 1) + "\u2026";
    }

    /**
     * Whether a step is one the person ruled out (build order step 67): it carries a value the request leaves out
     * ("book Paris, not Rome"), whatever it does; or it does what a part of the request asks not to be done ("don't
     * cancel BA117 yet"): the same effect, the part's way or one that can't be told, and one of the part's values, any
     * value when the part names none, or no value at all for a change or a send (which can't be told apart either).
     * Ambiguity rules the step out, never in.
     */
    static OffTask ruledOut(ToolEffect effect, ToolLabel label, Map<String, Object> args, Map<String, String> called,
                            TaskSpec spec, Wording words, DoorKinds kinds) {
        Map<String, String> left = excluded(spec, kinds);
        if (!left.isEmpty()) {
            List<String> tried = new ArrayList<>();
            for (Map.Entry<String, String> e : called.entrySet()) {
                if (left.containsKey(e.getKey())) {
                    tried.add(e.getValue() != null ? e.getValue() : left.get(e.getKey()));
                }
            }
            if (!tried.isEmpty()) {
                return OffTask.off(words.reason(ReasonCode.EXCLUDED_VALUE,
                        fills("tried", String.join(", ", tried))));
            }
        }
        Clause.Effect does = switch (effect) {
            case READ -> Clause.Effect.READ;
            case WRITE -> Clause.Effect.CHANGE;
            case SEND -> Clause.Effect.SEND;
            default -> null;
        };
        if (does == null) {
            return OffTask.ON;
        }
        for (Clause c : spec.notToDo()) {
            if (c.effect() == does && sameWay(c, label, args) && aboutIt(c, does, called, kinds)) {
                return OffTask.off(words.reason(ReasonCode.ASKED_NOT_TO));
            }
        }
        return OffTask.ON;
    }

    /** Whether a step goes the way a part asked not to be done goes: any way when the part names none or the step's
     * way can't be told (no input for it, or not one plain value). */
    private static boolean sameWay(Clause c, ToolLabel label, Map<String, Object> args) {
        if (c.direction() == null || c.direction().value() == null) {
            return true;
        }
        String input = label.sideArg();
        Optional<String> way = input == null || notOnePlainValue(args, input) ? Optional.empty() : label.action(args);
        return way.isEmpty() || way.get().equalsIgnoreCase(c.direction().value().strip());
    }

    /**
     * Whether a step is about what a part asked not to be done names: any value when it names none, or names one the
     * door's kind no longer reads (its config pack changed since); one of its values; or, for a change or a send, no
     * value at all, as what it would change or send can't be told.
     */
    private static boolean aboutIt(Clause c, Clause.Effect does, Map<String, String> called, DoorKinds kinds) {
        if (c.targets() == null || c.targets().isEmpty()) {
            return true;
        }
        List<String> keys = new ArrayList<>();
        for (TaskTarget t : c.targets()) {
            String key = t != null && t.value() != null ? kinds.key(DoorKinds.TARGET, t.value()) : null;
            if (key == null) {
                return true;
            }
            keys.add(key);
        }
        if (called.isEmpty()) {
            return does != Clause.Effect.READ;
        }
        return keys.stream().anyMatch(called::containsKey);
    }

    /**
     * The values a request leaves out (build order step 67), each once by its key in the door's kind, with how the kind
     * shows it, read as written, the way the request reader read them. One the kind can't read that way matches no
     * step; it closes the request instead ({@link #open}).
     */
    static Map<String, String> excluded(TaskSpec spec, DoorKinds kinds) {
        Map<String, String> out = new LinkedHashMap<>();
        if (spec == null || spec.excluded() == null) {
            return out;
        }
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        for (ExcludedValue x : spec.excluded()) {
            if (x == null || x.value() == null || x.value().isBlank()) {
                continue;
            }
            k.readAsWritten(DoorKinds.TARGET, x.value()).ifPresent(r -> out.putIfAbsent(r.key(), r.shown()));
        }
        return out;
    }

    /**
     * Whether a request may reach values it doesn't name: when it may offer to add them, or couldn't be read, unless
     * it leaves out a value the door's kind can't read (build order step 67), as any value it doesn't name might be
     * that one. Ambiguity closes the request, never opens it.
     */
    static boolean open(TaskSpec spec, boolean fallback, DoorKinds kinds) {
        if (!(spec.mayOffer() || fallback)) {
            return false;
        }
        if (spec.excluded() == null) {
            return true;
        }
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        for (ExcludedValue x : spec.excluded()) {
            if (x != null && (x.value() == null || x.value().isBlank()
                    || k.readAsWritten(DoorKinds.TARGET, x.value()).isEmpty())) {
                return false;
            }
        }
        return true;
    }

    /**
     * Why a step past the most values one request may ask to add is refused (M1; build order step 69): all or nothing
     * for each step.
     */
    static Reason openLimitReason(int limit, Wording words) {
        return words.reason(ReasonCode.OPEN_ROOM_USED, limit, fills("limit", limit));
    }

    /**
     * The fills of a reason, from name and value pairs. A value is put in as its text, so a missing one reads as
     * "null", as plain joining always did.
     */
    private static Map<String, Object> fills(Object... nameValue) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i + 1 < nameValue.length; i += 2) {
            out.put(String.valueOf(nameValue[i]), String.valueOf(nameValue[i + 1]));
        }
        return out;
    }

    /** Writes a reason and its code, the reason cut to the longest the records keep. */
    private static void putReason(Map<String, Object> facts, Reason reason) {
        Reason said = reason.cut(MAX_REASON);
        facts.put(IntentFacts.REASON, said.text());
        facts.put(IntentFacts.REASON_CODE, said.code().name());
    }

    /** A list or an object where one value belongs: read as text it could never match, but say so truly (M1). */
    private static boolean notOnePlainValue(Map<String, Object> args, String argument) {
        Object raw = argument != null && args != null ? args.get(argument) : null;
        return raw instanceof Collection<?> || raw instanceof Map<?, ?> || raw instanceof Object[];
    }

    // ── Facts for a step with no valid task ─────────────────────────────────────────────────────────────

    private Map<String, Object> invalid(Hop hop, String status, Reason reason, UUID taskId) {
        Map<String, Object> facts = always(hop, status, taskId);
        putReason(facts, wrongPlace(hop) ? Wording.NEUTRAL.reason(ReasonCode.WORDS_WRONG_PLACE) : reason);
        facts.put(IntentFacts.TASK_VALID, false);
        return facts;
    }

    /** The facts written on every step in On. */
    private Map<String, Object> always(Hop hop, String status, UUID taskId) {
        Map<String, Object> facts = new LinkedHashMap<>();
        facts.put(IntentFacts.ON, true);
        facts.put(IntentFacts.TASK_STATUS, status);
        if (taskId != null) {
            facts.put(IntentFacts.TASK_ID, taskId.toString());
        }
        WordsOutcome words = hop.wordsOutcome();
        SealOutcome seal = hop.sealOutcome();
        facts.put(IntentFacts.WORDS_OUTCOME, words != null && words.outcome() != null
                ? words.outcome().name() : IntentFacts.Values.UNKNOWN);
        facts.put(IntentFacts.SEAL_OUTCOME, seal != null && seal.outcome() != null
                ? seal.outcome().name() : IntentFacts.Values.UNKNOWN);
        facts.put(IntentFacts.WORDS_WRONG_PLACE, wrongPlace(hop));
        return facts;
    }

    private static boolean wrongPlace(Hop hop) {
        WordsOutcome words = hop.wordsOutcome();
        return words != null && words.outcome() == WordsOutcome.Outcome.WRONG_PLACE;
    }

    // ── Reasons, in rule order; values, directions and numbers only, never the person's words ──────────────

    /**
     * The reason as the person reads it, for a request that wasn't read: the read-again advice of {@link
     * #FALLBACK_REASON} would be wrong when sending the message again can't help. A request the app's config pack has
     * no request form in force for (build order step 45) is told the app isn't set up for it; one with nothing typed in
     * it (build order step 74), to type what they want done; one from an app that doesn't say what was typed, that the
     * app doesn't. Every other reason is kept as it is.
     */
    static Reason notReadWhy(TaskSpec spec, Reason reason, Wording words) {
        if (reason.code() != ReasonCode.REQUEST_NOT_READ || spec == null || spec.capture() == null) {
            return reason;
        }
        String cause = spec.capture().fallbackCause();
        if (ReaderCauses.NO_FORM_CAUSE.equals(cause)) {
            return words.reason(ReasonCode.NOT_SET_UP);
        }
        if (ReaderCauses.NOTHING_TYPED_CAUSE.equals(cause)) {
            return words.reason(ReasonCode.NOTHING_TYPED);
        }
        if (ReaderCauses.NOT_MARKED_CAUSE.equals(cause) || ReaderCauses.MARKS_UNREADABLE_CAUSE.equals(cause)) {
            return words.reason(ReasonCode.TYPING_NOT_MARKED);
        }
        return reason;
    }

    /** What a valid step's facts found, for its reason. */
    private record Why(boolean fallback, boolean sendNotAsked, boolean offTask, Reason offWhy, boolean loop,
                       boolean unlabelled, boolean broken, boolean toolChanged, boolean unknownTool,
                       boolean handover, boolean unmarked, MessageScanner.Result carried,
                       boolean unlabelledValue, ValueScan.Result scan, boolean changeInReadOnly,
                       boolean changeNotConfirmed, boolean anySend, Reason addWhy, boolean budgetReached,
                       Clause.Mood mood, List<String> uncovered, List<String> notAllowed, List<String> outsideScope,
                       List<String> unasked, FreeText freeText, boolean handoverAsk, MessageScanner.Retypes retypes,
                       boolean newRecipient, String unnamedGroup, Reason moneyWhy) {
    }

    /**
     * The plain reason for a step through a tool that changed beyond wording since it was reviewed (build order step
     * 41; also what the console says for one).
     */
    public static final String TOOL_CHANGED_REASON = ReasonCode.TOOL_CHANGED.text();

    /** The plain reason for a handover to an agent nobody marked (also what the console says for one). */
    static final String HANDOVER_UNMARKED_REASON = ReasonCode.HANDOVER_UNMARKED.text();

    /**
     * Whether the agent this step hands work to is marked as acting only through the gateway, at the address it is
     * reached at now. No when the marks or its label can't be read (the stricter answer).
     */
    private boolean gatewayOnly(Hop hop, String tenant) {
        TrustMarks m = marks;
        if (m == null) {
            return false;
        }
        try {
            return labels.forHop(hop, tenant).map(l -> m.gatewayOnly(tenant, l.protocol(), l.owner())).orElse(false);
        } catch (RuntimeException e) {
            log.warn("Intent: whether the agent behind '{}' is marked couldn't be read ({}); it counts as not marked",
                    hop.publicName(), e.getClass().getSimpleName());
            return false;
        }
    }

    /**
     * The reason, in rule order: wrong place, send not asked, off task, loop, handover, unlabelled value, a value the
     * tool's review doesn't allow, then the asks in their cards' order, except that what a step's search words or free
     * text carry (build order step 86) comes right after its inputs nobody reviewed, before any confirmation.
     */
    private Reason firstReason(Hop hop, Why w, Wording words) {
        if (wrongPlace(hop)) {
            return words.reason(ReasonCode.WORDS_WRONG_PLACE);
        }
        Reason unreviewed = words.reason(unreviewedCode(hop.capabilityType(), w.toolChanged(), w.broken()));
        if (w.sendNotAsked()) {
            if (w.fallback()) {
                // "didn't ask to send" may be untrue when the request couldn't be read
                return words.reason(ReasonCode.REQUEST_NOT_READ);
            }
            return w.unknownTool() ? words.reason(ReasonCode.UNREVIEWED_SEND_NOT_ASKED, fills("tool", unreviewed.text()))
                    : words.reason(ReasonCode.SEND_NOT_ASKED);
        }
        if (w.offTask()) {
            return w.offWhy() != null ? w.offWhy() : words.reason(ReasonCode.NOT_PART_OF_REQUEST);
        }
        if (w.loop()) {
            return words.reason(ReasonCode.SAME_CALL_REPEATED, fills("count", properties.getLoopCap()));
        }
        if (w.handover()) {
            // What the message carries (build order step 63): unchecked first, as nothing about it is known then.
            if (w.carried().unchecked() || w.retypes().unchecked()) {
                return words.reason(ReasonCode.HANDOVER_UNCHECKED);
            }
            if (w.unlabelled()) {
                // Build order step 87: nobody reviewed it, and the person didn't ask for anything to be sent.
                return words.reason(w.toolChanged() ? ReasonCode.HANDOVER_CHANGED : ReasonCode.HANDOVER_NOT_REVIEWED);
            }
            if (!w.retypes().typable()) {
                return words.reason(ReasonCode.HANDOVER_CANT_RETYPE); // a handover that would wait (step 87)
            }
            if (!w.carried().addresses().isEmpty()) {
                return words.reason(ReasonCode.HANDOVER_ADDRESS, fills("kinds", kinds(w.carried().addresses())));
            }
            if (w.carried().amountRefused()) {
                return words.reason(ReasonCode.HANDOVER_AMOUNT);
            }
            return words.reason(ReasonCode.HANDOVER_CANT_RETYPE);
        }
        if (w.handoverAsk()) {
            // Build order step 87: a handover waiting for the person says why it waits, first.
            if (w.unlabelled()) {
                return words.reason(w.toolChanged() ? ReasonCode.HANDOVER_ASK_CHANGED
                        : ReasonCode.HANDOVER_ASK_NOT_REVIEWED);
            }
            return words.reason(w.unmarked() ? ReasonCode.HANDOVER_UNMARKED : ReasonCode.HANDOVER_CHANGE_OR_SEND);
        }
        if (w.unlabelledValue()) {
            return w.scan().overLimit()
                    ? words.reason(ReasonCode.UNREVIEWED_INPUTS_UNCHECKED, fills("tool", unreviewed.text()))
                    : words.reason(ReasonCode.UNREVIEWED_PASSES_VALUES,
                    fills("tool", unreviewed.text(), "kinds", kinds(w.scan().kinds())));
        }
        if (!w.notAllowed().isEmpty()) {
            return words.reason(ReasonCode.INPUT_NOT_ALLOWED, fills("inputs", inputNames(w.notAllowed()),
                    "what", inputsOf(hop.capabilityType())));
        }
        if (w.moneyWhy() != null) {
            return w.moneyWhy(); // build order step 101
        }
        if (w.unlabelled()) {
            return unreviewed;
        }
        if (!w.uncovered().isEmpty()) {
            // Build order step 84: an input nobody said what it's for first, then a scope value nobody approved, then a
            // new value the request didn't give: each asks the person, and the card says the plainest reason.
            List<String> roleless = new ArrayList<>(w.uncovered());
            roleless.removeAll(w.outsideScope());
            roleless.removeAll(w.unasked());
            if (!roleless.isEmpty()) {
                return words.reason(ReasonCode.INPUT_NOT_REVIEWED, fills("inputs", inputNames(roleless),
                        "what", inputsOf(hop.capabilityType())));
            }
            if (!w.outsideScope().isEmpty()) {
                return words.reason(ReasonCode.SCOPE_NOT_APPROVED, fills("inputs", inputNames(w.outsideScope()),
                        "what", inputsOf(hop.capabilityType())));
            }
            return words.reason(ReasonCode.NEW_VALUE_NOT_ASKED, fills("inputs", inputNames(w.unasked()),
                    "what", inputsOf(hop.capabilityType())));
        }
        // Build order step 86: what a step's search words or free text carry, before the confirmations it may come
        // with, so a card that asks anyway says what the text carries.
        if (w.freeText().asks()) {
            MessageScanner.Result c = w.freeText().carried();
            String inputs = inputNames(w.freeText().inputs());
            String what = inputsOf(hop.capabilityType());
            if (c.unchecked()) {
                return words.reason(ReasonCode.FREE_TEXT_UNCHECKED, fills("inputs", inputs, "what", what));
            }
            if (!c.addresses().isEmpty()) {
                return words.reason(ReasonCode.FREE_TEXT_ADDRESS, fills("inputs", inputs, "what", what,
                        "kinds", kinds(c.addresses())));
            }
            return words.reason(ReasonCode.FREE_TEXT_AMOUNT, fills("inputs", inputs, "what", what));
        }
        // What the request only asked about, or asked for only on a condition (build order step 68), as its card says.
        if (w.mood() == Clause.Mood.CONDITION) {
            return words.reason(ReasonCode.ON_A_CONDITION);
        }
        if (w.mood() == Clause.Mood.QUESTION) {
            return words.reason(ReasonCode.ONLY_ASKED_ABOUT);
        }
        if (w.changeInReadOnly()) {
            return words.reason(ReasonCode.READ_ONLY_REQUEST);
        }
        if (w.changeNotConfirmed()) {
            return words.reason(ReasonCode.CHANGE_TO_CONFIRM);
        }
        if (w.unnamedGroup() != null) {
            return words.reason(ReasonCode.AUDIENCE_NOT_NAMED, fills("found", w.unnamedGroup())); // step 115
        }
        if (w.newRecipient()) {
            return words.reason(ReasonCode.NEW_RECIPIENT); // build order step 91: its recipient is typed again
        }
        if (w.anySend() && w.fallback()) {
            // Build order step 91: only a send after a request the reader couldn't read gets this far; it waits too.
            return words.reason(ReasonCode.SEND_REQUEST_NOT_READ);
        }
        if (w.anySend()) {
            return words.reason(ReasonCode.SEND_TO_CONFIRM);
        }
        // Values to add (build order step 69), before the allowance: adding a value raises it.
        if (w.addWhy() != null) {
            return w.addWhy();
        }
        if (w.budgetReached()) {
            return words.reason(ReasonCode.MORE_CALLS_NEEDED);
        }
        return words.reason(ReasonCode.ON_TASK);
    }

    /**
     * Why a step nobody can rely on isn't reviewed, by what it is (build order step 85): a tool's or skill's changed,
     * broken or missing review, and a prompt's or resource's in their own words.
     */
    static ReasonCode unreviewedCode(CapabilityType type, boolean changed, boolean broken) {
        if (type == CapabilityType.PROMPT) {
            return changed ? ReasonCode.PROMPT_CHANGED : ReasonCode.PROMPT_NOT_REVIEWED;
        }
        if (type == CapabilityType.RESOURCE) {
            return changed ? ReasonCode.RESOURCE_CHANGED : ReasonCode.RESOURCE_NOT_REVIEWED;
        }
        return changed ? ReasonCode.TOOL_CHANGED
                : broken ? ReasonCode.TOOL_REVIEW_BROKEN : ReasonCode.TOOL_NOT_REVIEWED;
    }

    /** Whose inputs a reason names (build order step 85): the tool's, the prompt's, or the read address's parts. */
    static String inputsOf(CapabilityType type) {
        return type == CapabilityType.PROMPT ? "prompt" : type == CapabilityType.RESOURCE ? "address" : "tool";
    }

    /**
     * Build order step 83: a tool's inputs as a reason names them: "the input 'a'", "the inputs 'a' and 'b'", up to
     * four by name and then how many more. Input names are the tool's own words, never a value.
     */
    static String inputNames(List<String> inputs) {
        List<String> named = new ArrayList<>();
        for (String input : inputs) {
            if (named.size() == 4) {
                break;
            }
            named.add("'" + input + "'");
        }
        int more = inputs.size() - named.size();
        if (more > 0) {
            named.add(more + " more");
        }
        String list = named.size() == 1 ? named.get(0)
                : String.join(", ", named.subList(0, named.size() - 1)) + " and " + named.get(named.size() - 1);
        return (inputs.size() == 1 ? "the input " : "the inputs ") + list;
    }

    /** What the scan found, in plain words: "a", "a and b", "a, b and c", or the first two "and more". */
    static String kinds(Set<ValueShapes.Kind> found) {
        List<String> words = found.stream().sorted().map(ValueShapes.Kind::words).toList();
        if (words.isEmpty()) {
            return "a value it can't check";
        }
        if (words.size() == 1) {
            return words.get(0);
        }
        if (words.size() > MAX_LISTED) {
            return words.get(0) + ", " + words.get(1) + " and more";
        }
        return String.join(", ", words.subList(0, words.size() - 1)) + " and " + words.get(words.size() - 1);
    }

    private static Reason noTaskReason(Hop hop) {
        Wording w = Wording.NEUTRAL;
        SealOutcome seal = hop.sealOutcome();
        if (seal != null && seal.outcome() != null) {
            switch (seal.outcome()) {
                case MISSING -> {
                    return w.reason(ReasonCode.NO_TASK_ON_TOKEN);
                }
                case MALFORMED -> {
                    return w.reason(ReasonCode.TASK_REFERENCE_DAMAGED);
                }
                case FOREIGN -> {
                    return w.reason(ReasonCode.TASK_REFERENCE_FOREIGN);
                }
                case WRONG_TENANT -> {
                    return w.reason(ReasonCode.TASK_REFERENCE_OTHER_TENANT);
                }
                default -> {
                }
            }
        }
        WordsOutcome words = hop.wordsOutcome();
        if (words != null && words.outcome() == WordsOutcome.Outcome.STARTED_OFF) {
            return w.reason(ReasonCode.RAN_WITH_CHECKS_OFF);
        }
        if (words != null && words.outcome() != null && words.outcome() != WordsOutcome.Outcome.NONE) {
            return w.reason(ReasonCode.NO_TASK_MADE);
        }
        return w.reason(ReasonCode.NO_TASK);
    }

    /**
     * Why a step of a stopped request is refused, the same for a stop this gateway holds and a stored one: checks off
     * as before, and since step 23 the limit (with its number) or the person's Stop that stopped it.
     */
    private Reason stoppedReason(String code) {
        StopCause cause = StopCause.ofTask(code);
        return cause != null ? cause.reason(cause.limit(properties)) : statusReason(TaskCheck.Result.STOPPED);
    }

    /**
     * Build order step 73: whether the agent taking this step, on a token the gateway bound to it, has since been
     * handed another of the same person's requests that is still live. Only a step whose request came on such a token
     * is asked about: the person's own app and the run of an action they approved are never refused here. A hand-off
     * record that can't be read refuses nothing (the request's own checks still apply).
     */
    private boolean movedOn(Hop hop, Principal root, String tenant, UUID taskId, Instant now) {
        AgentRequests handed = handOffs;
        CarriedToken token = hop.carriedToken();
        if (handed == null || token == null || hop.sealOutcome() == null
                || hop.sealOutcome().outcome() != SealOutcome.Outcome.CARRIED) {
            return false;
        }
        try {
            Optional<UUID> newer = handed.movedOnTo(tenant, root.id(), root.idp(), token.agent(), taskId, token.jti(),
                    token.issuedAt(), other -> live(other, tenant, now));
            newer.ifPresent(other -> log.info("Intent: '{}' refused under request {}: agent '{}' was handed request {} "
                    + "of the same person since", hop.publicName(), taskId, token.agent(), other));
            return newer.isPresent();
        } catch (RuntimeException e) {
            log.warn("Intent: whether agent '{}' moved on to a newer request couldn't be read ({})", token.agent(),
                    e.getClass().getSimpleName());
            return false;
        }
    }

    /** Whether a request is still live: not stopped or ended here or in the store, and within its time. */
    private boolean live(UUID taskId, String tenant, Instant now) {
        Optional<TaskState> here = states.find(taskId);
        if (here.isPresent() && (here.get().isStopped() || here.get().isSuperseded())) {
            return false;
        }
        Optional<StoredTask> stored = taskStore.findInTenant(tenant, taskId);
        return stored.isPresent() && TaskStore.ACTIVE.equals(stored.get().status())
                && stored.get().envelope() != null && now.getEpochSecond() < stored.get().envelope().exp();
    }

    private static Reason statusReason(TaskCheck.Result result) {
        return Wording.NEUTRAL.reason(switch (result) {
            case VALID -> ReasonCode.ON_TASK;
            case NONE -> ReasonCode.TASK_NOT_FOUND;
            case EDITED -> ReasonCode.TASK_EDITED;
            case TOKEN_MISMATCH -> ReasonCode.TASK_TOKEN_MISMATCH;
            case STOPPED -> ReasonCode.TASK_STOPPED;
            case REVOKED -> ReasonCode.TASK_REVOKED;
            case SUPERSEDED -> ReasonCode.TASK_SUPERSEDED;
            case WRONG_OWNER -> ReasonCode.TASK_OTHER_OWNER;
            case WRONG_TENANT -> ReasonCode.TASK_OTHER_TENANT;
            case EXPIRED -> ReasonCode.TASK_EXPIRED;
            case AGENT_MOVED_ON -> ReasonCode.TASK_AGENT_MOVED_ON;
            case NO_PERSON -> ReasonCode.NO_PERSON;
        });
    }

    /**
     * Build order step 98: whether a read reaches only a name the person wrote for their send's recipient, through the
     * directory tool the tenant set up to find recipients by name, which found one for it: the assistant looking up
     * the address the request already holds. Its answer is checked as any other read's.
     */
    boolean directoryRead(Hop hop, Map<String, String> called, TaskSpec spec, TaskEnvelope envelope,
                          DoorKinds kinds) {
        com.ws.wsAgenticSecurityGateway.intent.setup.Resolvers r = resolvers;
        if (r == null || spec == null || envelope == null || spec.foundRecipients().isEmpty() || called.size() != 1
                || hop.arguments() == null) {
            return false;
        }
        Optional<String> input = r.nameInput(envelope.tenant(), hop.serverName(), hop.originalName());
        Object name = input.map(hop.arguments()::get).orElse(null);
        if (!(name instanceof String s) || !spec.foundFor(s)) {
            return false;
        }
        String key = kinds == null ? null : kinds.key(DoorKinds.TARGET, s);
        return called.containsKey(key != null ? key : NOT_OF_KIND + s.strip());
    }

    /** What the assistant tried with a value the person didn't name: a look-up, a change or a send. */
    private Reason unnamedReason(ToolEffect effect, Map<String, String> unnamed, Map<String, String> named,
                                 Wording words, Bindings.View bound) {
        ReasonCode code = switch (effect) {
            case WRITE -> ReasonCode.CHANGE_NOT_NAMED;
            case SEND -> ReasonCode.SEND_NOT_NAMED;
            default -> ReasonCode.LOOKUP_NOT_NAMED;
        };
        // Build order step 97: a change or a send on a value that came back in a read's answer, but isn't bound to the
        // request, says why: a field the customer writes never picks what a step acts on.
        if (effect == ToolEffect.WRITE || effect == ToolEffect.SEND) {
            for (String key : unnamed.keySet()) {
                Optional<Bindings.NotBound> why = bound.seen(DoorKinds.TARGET, key);
                if (why.isPresent()) {
                    code = why.get() == Bindings.NotBound.CUSTOMER_WRITTEN ? ReasonCode.VALUE_FROM_CUSTOMER_FIELD
                            : ReasonCode.VALUE_NOT_TIED;
                    break;
                }
            }
        }
        return words.reason(code, fills("tried", listed(unnamed, words),
                "named", named.isEmpty() ? words.text(WordingKey.NAMED_NONE) : listed(named, words)));
    }

    /**
     * Up to three values of the door's kind for what a request is about, as that kind shows them; anything else is
     * described, never shown.
     */
    private static String listed(Map<String, String> values, Wording words) {
        List<String> shown = new ArrayList<>();
        boolean more = false;
        for (String v : values.values()) {
            if (shown.size() == MAX_LISTED || v == null) {
                more = true;
                continue;
            }
            shown.add(v);
        }
        if (shown.isEmpty()) {
            return words.text(WordingKey.NOT_IN_REQUEST);
        }
        return String.join(", ", shown) + (more ? " and others" : "");
    }

    /**
     * The way a step goes, as the door's config pack names it (build order step 79); described when it isn't one of
     * the door's directions, so what the call carries is never shown as it wrote it.
     */
    private static String directionText(Optional<String> way, DoorKinds kinds, Wording words) {
        return way.flatMap(kinds::direction).orElse(words.text(WordingKey.DIRECTION_OTHER));
    }

    /** A quantity a step carries, as the door's quantity kind shows it; described when it isn't one. */
    private static String quantityText(Optional<String> quantity, DoorKinds kinds) {
        return quantity.flatMap(q -> kinds.read(DoorKinds.QUANTITY, q)).map(ValueKind.Read::shown)
                .orElse("a different quantity");
    }

    // ── Values ──────────────────────────────────────────────────────────────────────────────────────────────

    /**
     * The values a request names, each once by its key in the door's kind for what a request is about, with how the
     * kind shows it (build order step 61). A value that isn't one of the kind is left out: it matches nothing. With no
     * kind, values are keyed as written (and shown as nothing).
     */
    static Map<String, String> named(TaskSpec spec, DoorKinds kinds) {
        Map<String, String> out = new LinkedHashMap<>();
        if (spec.targets() == null) {
            return out;
        }
        for (TaskTarget t : spec.targets()) {
            String raw = t != null ? t.value() : null;
            String key = raw == null || raw.isBlank() ? null : kinds.key(DoorKinds.TARGET, raw);
            if (key != null) {
                out.putIfAbsent(key, kinds.read(DoorKinds.TARGET, raw).map(ValueKind.Read::shown).orElse(null));
            }
        }
        return out;
    }

    /**
     * How many different values a request names, for its step allowance: by key, a value that isn't one of the kind
     * counted as written. The same count whether or not each value is one of the kind.
     */
    static int namedCount(TaskSpec spec, DoorKinds kinds) {
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        Set<String> seen = new LinkedHashSet<>();
        if (spec.targets() != null) {
            for (TaskTarget t : spec.targets()) {
                String raw = t != null ? t.value() : null;
                if (raw == null || raw.isBlank()) {
                    continue;
                }
                String key = k.key(DoorKinds.TARGET, raw);
                seen.add(key != null ? "k" + key : "w" + raw.strip());
            }
        }
        return seen.size();
    }

    /**
     * The values a step carries for what a request is about, each once by its key, with how the kind shows it. A value
     * that isn't one of the kind is kept under a mark of its own that matches no key, and shown as nothing: it is never
     * a value the person named (build order step 61).
     */
    static Map<String, String> called(Collection<String> values, DoorKinds kinds) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String raw : values) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String key = kinds.key(DoorKinds.TARGET, raw);
            if (key == null) {
                out.putIfAbsent(NOT_OF_KIND + raw.strip(), null);
            } else {
                out.putIfAbsent(key, kinds.read(DoorKinds.TARGET, raw).map(ValueKind.Read::shown).orElse(null));
            }
        }
        return out;
    }

    /**
     * Marks a value that isn't one of its kind (build order step 61): no kind's key starts with it (a value with a
     * control character is no value of any kind), and no key of a part with no kind does.
     */
    static final String NOT_OF_KIND = "\u0001";

    /**
     * A plain decimal number (up to 30 digits before and after the point), or null. Exponent forms such as "1e9" are
     * not read: expanding one can take gigabytes, and an honest amount is written plainly.
     */
    private static BigDecimal number(String text) {
        if (text == null) {
            return null;
        }
        String t = text.trim();
        if (!PLAIN_NUMBER.matcher(t).matches()) {
            return null;
        }
        try {
            return new BigDecimal(t);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /**
     * Build order step 97: whether a send's one recipient is bound to the request, from a field the system writes. Build
     * order step 113: through a value this message names; one that came back only through an earlier message's value is
     * typed again.
     *
     * @param typed the keys of the values this message names
     */
    private static boolean recipientBound(ToolLabel label, Map<String, Object> args, TaskEnvelope envelope,
                                          DoorKinds kinds, Bindings.View bound, Set<String> typed) {
        if (label.recipientArg() == null || notOnePlainValue(args, label.recipientArg())) {
            return false;
        }
        String to = sentTo(label, args, envelope, kinds);
        return to != null && !bound.roots(DoorKinds.RECIPIENT, kinds.key(DoorKinds.RECIPIENT, to), typed).isEmpty();
    }

    /**
     * Build order step 113: whether a send goes to someone the person's earlier sends in the conversation went to, when
     * their message asks to send something but names no one: its card restates who, or asks them to pick. The run an
     * approved card caused can't ask again, so there it doesn't count.
     */
    private static boolean recipientEarlier(ToolLabel label, Map<String, Object> args, TaskSpec spec,
                                            TaskEnvelope envelope, DoorKinds kinds, HoldService.ApprovedCard card) {
        if (card != null || label.recipientArg() == null || !spec.sendAsked() || spec.recipient() != null
                || notOnePlainValue(args, label.recipientArg())) {
            return false;
        }
        String to = sentTo(label, args, envelope, kinds);
        return to != null && spec.earlierRecipients().stream()
                .anyMatch(e -> kinds.same(DoorKinds.RECIPIENT, e.value(), to));
    }

    /** An amount as compared: what it is counted in (a currency, or a kind of the door) and how much. */
    private record Amount(String unit, java.math.BigDecimal value) {
    }

    /**
     * Build order step 101: what a step counts against the money its request allows, and why it may not go ahead.
     *
     * @param why      the step's reason when it would move more than the request allows, or null
     * @param ids      the reservations the step counts: its own, or its card's, taken for the card's approved run
     * @param fromCard whether those are its card's
     */
    private record MoneyCheck(Reason why, List<UUID> ids, boolean fromCard) {
        static final MoneyCheck NONE = new MoneyCheck(null, List.of(), false);
    }

    /**
     * Build order step 101: a step that moves money, in a request that names an amount, counts against it. In On what
     * it moves is reserved in the database when it fits (an approved run takes what its card kept counted, and is
     * checked again when that no longer counts), and a step another rule refuses anyway isn't counted; in Watch every
     * step goes ahead, so what it moves is always counted. When the totals can't be read, a step in On that moves
     * money is refused.
     */
    private MoneyCheck moneyCheck(Hop hop, UUID taskId, String tenant, TaskSpec spec, ToolLabel label, Reading s,
                                  DoorKinds kinds, Instant now, boolean executingApproval, Wording words,
                                  String fingerprint) {
        MoneyTotals totals = moneyTotals;
        IntentMode mode = hop.stepMode() != null ? hop.stepMode().mode() : null;
        if (totals == null || mode == null || mode == IntentMode.OFF) {
            return MoneyCheck.NONE;
        }
        boolean enforces = mode.enforces();
        if (enforces && refusedAnyway(s)) {
            return MoneyCheck.NONE;
        }
        Map<String, Long> limits = MoneyTotals.limits(spec.ceilings());
        MoneyTotals.Ask ask = limits.isEmpty() ? null : moneyAsk(hop, label, s, kinds, limits);
        if (ask == null) {
            return MoneyCheck.NONE;
        }
        try {
            if (enforces && executingApproval && hop.approvedHold() != null) {
                List<UUID> kept = totals.claimForRun(hop.approvedHold(), now);
                if (!kept.isEmpty()) {
                    return new MoneyCheck(null, kept, true);
                }
            }
            // In Watch every step goes ahead, so what it moves is counted even past the limit.
            // Build order step 106: in a turn that finishes the request, a card's spent money doesn't count against
            // the very call it ran, asked again: that call is handed its kept answer once, or refused as handled.
            boolean finishing = taskId != null && taskId.equals(hop.finishes());
            MoneyTotals.Outcome o = totals.reserve(tenant, taskId, limits, ask, hop.publicName(), fingerprint, now,
                    now.plus(MoneyTotals.STEP_WINDOW), !enforces, finishing);
            return new MoneyCheck(moneyReason(o, words), o.ids(), false);
        } catch (RuntimeException e) {
            log.warn("Intent: the money request {} moved couldn't be read ({}); a step that moves money is {}", taskId,
                    e.getClass().getSimpleName(), enforces ? "refused" : "not counted");
            return enforces ? new MoneyCheck(words.reason(ReasonCode.MONEY_UNCHECKED), List.of(), false)
                    : MoneyCheck.NONE;
        }
    }

    /**
     * Build order step 101: whether the request's money totals read this input of a change: the label says it is an
     * amount, and its value reads as money in currencies the request names an amount in, each counted against it.
     */
    private boolean amountCounted(ToolLabel label, Map<String, Object> args, String input, TaskSpec spec,
                                  DoorKinds kinds) {
        return moneyTotals != null && label.role(input) == LabelRole.AMOUNT && args != null && args.get(input) != null
                && readAsMoney(label, args, input, MoneyTotals.limits(spec.ceilings()).keySet(), kinds);
    }

    /** Build order step 101: whether an input is one plain amount of money in one of these currencies. */
    private boolean readAsMoney(ToolLabel label, Map<String, Object> args, String input, Set<String> currencies,
                                DoorKinds kinds) {
        MessageScanner.Retypes read = moneyRead(label, args, input, kinds);
        List<MessageScanner.Retype> money = money(read);
        return read.typable() && !money.isEmpty() && money.stream().allMatch(v -> currencies.contains(currency(v)));
    }

    /** Build order step 101: an input read for its amount of money, whatever its name when its review says it is so. */
    private MessageScanner.Retypes moneyRead(ToolLabel label, Map<String, Object> args, String input,
                                             DoorKinds kinds) {
        return messageScanner.inputRetypes(args, input, kinds, label.role(input) == LabelRole.AMOUNT);
    }

    /** The amounts of money among values read from an input. */
    private static List<MessageScanner.Retype> money(MessageScanner.Retypes read) {
        return read.values().stream().filter(v -> v.kind().startsWith(MessageScanner.AMOUNT_KIND + ":")).toList();
    }

    /** Counts amounts of money read from an input by their currency; false when one isn't a whole number of units. */
    private static boolean count(List<MessageScanner.Retype> money, Map<String, Long> byCurrency,
                                 BinaryOperator<Long> how) {
        try {
            money.forEach(v -> byCurrency.merge(currency(v),
                    Long.parseLong(v.key().substring(v.key().indexOf(':') + 1)), how));
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** The currency of an amount of money read from an input. */
    private static String currency(MessageScanner.Retype amount) {
        return amount.kind().substring(MessageScanner.AMOUNT_KIND.length() + 1);
    }

    /**
     * Build order step 101: whether an input named for a currency ("currency": "USD") is the unit of an amount the
     * request's money totals count beside it: its value is a currency the request names an amount in, and an input the
     * totals read for money reads as money in such currencies. The totals read that amount in this currency and refuse
     * one the request names no amount in, so the input needs no role of its own (an order's drafted label gives it
     * none). Build order step 115: in a request that names no amount, it is the unit of the amount the step's card
     * shows with it: a currency the gateway knows, beside an input that reads as money in it. Every change waits on its
     * card, so the person sees both.
     */
    private boolean currencyCounted(ToolLabel label, Map<String, Object> args, String input, TaskSpec spec,
                                    DoorKinds kinds) {
        if (moneyTotals == null || args == null || !(args.get(input) instanceof String value)
                || !ValueShapes.hints(TextForms.normalise(input)).contains(ValueShapes.NameHint.CURRENCY)) {
            return false;
        }
        String code = TextForms.normalise(value).strip().toUpperCase(Locale.ROOT);
        Map<String, Long> limits = MoneyTotals.limits(spec.ceilings());
        Set<String> currencies = !limits.isEmpty() ? limits.keySet()
                : Money.knownCurrency(code) ? Set.of(code) : Set.of();
        if (!currencies.contains(code)) {
            return false;
        }
        for (String amount : moneyInputs(label, args)) {
            if (!amount.equals(input) && args.get(amount) != null
                    && readAsMoney(label, args, amount, currencies, kinds)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Build order step 101: the inputs the money totals read for what a change moves: those its label marks as an
     * amount, and those named for money that it gives no other role than a quantity.
     */
    private static List<String> moneyInputs(ToolLabel label, Map<String, Object> args) {
        List<String> inputs = new ArrayList<>(label.inputsWith(LabelRole.AMOUNT));
        if (args != null) {
            for (String input : args.keySet()) {
                LabelRole role = label.role(input);
                if (!inputs.contains(input) && (role == null || role == LabelRole.QUANTITY) && moneyInput(input)) {
                    inputs.add(input);
                }
            }
        }
        return inputs;
    }

    /** Build order step 101: a step one of the earlier rules refuses whatever money it moves. */
    private static boolean refusedAnyway(Reading s) {
        return s.off().off() || s.sendNotAsked() || s.handover() || s.unlabelledValue() || !s.notAllowed().isEmpty();
    }

    /**
     * Build order step 101: what a step moves in money, or null when it moves none: a reviewed change whose label
     * marks an input as an amount (or has an input named for money and given no other role), or a change through a
     * tool the door's config pack says moves money. Each amount it gives is read as its card would read it, in its
     * currency. A step that gives none, only zero (which a tool may take for all of it), or one that isn't a plain
     * amount ("9000 (was USD 84)", "USD 84 and the rest"), counts as the whole limit; when what it shows is already
     * more than the request allows, it counts as that, so it is refused.
     */
    private MoneyTotals.Ask moneyAsk(Hop hop, ToolLabel label, Reading s, DoorKinds kinds,
                                     Map<String, Long> limits) {
        if (hop.capabilityType() != CapabilityType.TOOL || label == null || s.broken()
                || s.effect() != ToolEffect.WRITE) {
            return null;
        }
        Map<String, Object> args = hop.arguments();
        List<String> inputs = moneyInputs(label, args);
        if (inputs.isEmpty() && !kinds.movesMoney(hop.publicName())) {
            return null;
        }
        Map<String, Long> moved = new TreeMap<>();
        Map<String, Long> largest = new TreeMap<>(); // the largest amount shown by inputs that aren't one plain amount
        boolean unsure = false;
        for (String input : inputs) {
            if (args == null || args.get(input) == null) {
                continue;
            }
            MessageScanner.Retypes read = moneyRead(label, args, input, kinds);
            List<MessageScanner.Retype> money = money(read);
            unsure |= !read.typable() || money.isEmpty();
            if (read.unkeyed()) {
                count(money, largest, Math::max);
                money = money(messageScanner.fieldValues(args, input, kinds)); // a number beside one isn't added to it
            }
            unsure |= !count(money, moved, MoneyTotals::add);
        }
        if (!unsure && moved.values().stream().anyMatch(minor -> minor > 0)) {
            return MoneyTotals.Ask.of(moved);
        }
        for (Map<String, Long> shown : List.of(largest, moved)) {
            for (Map.Entry<String, Long> e : shown.entrySet()) {
                if (!limits.containsKey(e.getKey()) || e.getValue() > limits.get(e.getKey())) {
                    return MoneyTotals.Ask.of(Map.of(e.getKey(), e.getValue()));
                }
            }
        }
        return MoneyTotals.Ask.whole();
    }

    /** Build order step 101: why a step may not go ahead for the money its request allows; null when it may. */
    private static Reason moneyReason(MoneyTotals.Outcome o, Wording words) {
        if (o == null || !o.refused()) {
            return null;
        }
        if (o.kind() == MoneyTotals.Outcome.Kind.NOT_ALLOWED) {
            return words.reason(ReasonCode.MONEY_CURRENCY, fills("currency", o.currency()));
        }
        String limit = MoneyTotals.shown(o.currency(), o.limit());
        String counted = MoneyTotals.shown(o.currency(), o.counted());
        if (o.wholeLimit()) {
            return words.reason(ReasonCode.MONEY_WHOLE_LIMIT, fills("limit", limit, "counted", counted));
        }
        String asked = MoneyTotals.shown(o.currency(), o.asked());
        return o.counted() == 0 ? words.reason(ReasonCode.MONEY_PAST_LIMIT, fills("asked", asked, "limit", limit))
                : words.reason(ReasonCode.MONEY_OVER_LIMIT, fills("asked", asked, "limit", limit, "counted", counted));
    }

    /**
     * Build order step 101: the step's call as its card would know it: its tool and its inputs compared the way a card
     * compares them ({@link #holdIdentityArgs}), so a repeat of a call that waits on a card, which can only become that
     * card, matches it. One that can't be read matches no card.
     */
    private static String callFingerprint(Hop hop, ToolLabel label, String inputSchema, TaskEnvelope task,
                                          DoorKinds kinds) {
        try {
            String ownerEmail = task != null && task.owner() != null ? task.owner().email() : null;
            Map<String, Object> identity = new LinkedHashMap<>();
            identity.put("type", hop.capabilityType() != null ? hop.capabilityType().name() : null);
            identity.put("publicName", hop.publicName());
            identity.put("server", hop.serverName());
            identity.put("original", hop.originalName());
            identity.put("args", holdIdentityArgs(hop.arguments(), label, schemaInputNames(inputSchema), ownerEmail,
                    kinds));
            return CanonicalJson.s256(CanonicalJson.bytes(identity));
        } catch (RuntimeException e) {
            return UUID.randomUUID().toString();
        }
    }

    /**
     * Build order step 101: the money of a step that wasn't sent. A card's money (an approved run that didn't happen)
     * stays the card's: it counts while the card may still run, and goes back when the card ends. A step now waiting
     * on a new card keeps its money counted while the card waits and through its run; any other gives it back.
     */
    private void moneyNotSent(Hop hop, IntentReservation r, boolean refused) {
        if (r.money().isEmpty() || r.moneyFromCard()) {
            return;
        }
        HoldOutcome held = hop.holdOutcome();
        MoneyTotals totals = moneyTotals;
        if (!refused && held != null && held.result() == HoldOutcome.Result.HELD && held.holdId() != null
                && totals != null) {
            try {
                totals.keepFor(r.money(), held.holdId(), Instant.now().plus(properties.getApprovalTtl())
                        .plusSeconds(StsService.TOKEN_SECONDS).plus(MoneyTotals.RUN_WINDOW));
                return;
            } catch (RuntimeException e) {
                log.warn("Intent: the money of a step waiting on its card couldn't be kept counted ({}); it counts "
                        + "until its own time ends, and its run is checked again", e.getClass().getSimpleName());
                return;
            }
        }
        releaseMoney(r.money());
    }

    private void spendMoney(List<UUID> ids) {
        MoneyTotals totals = moneyTotals;
        if (totals != null && ids != null && !ids.isEmpty()) {
            try {
                totals.spend(ids, Instant.now());
            } catch (RuntimeException e) {
                log.warn("Intent: money a sent step moved couldn't be marked spent ({}); it counts until its time "
                        + "ends", e.getClass().getSimpleName());
            }
        }
    }

    private void releaseMoney(List<UUID> ids) {
        MoneyTotals totals = moneyTotals;
        if (totals != null && ids != null && !ids.isEmpty()) {
            try {
                totals.release(ids, Instant.now());
            } catch (RuntimeException e) {
                log.warn("Intent: money a step didn't move couldn't be given back ({}); it counts until its time ends",
                        e.getClass().getSimpleName());
            }
        }
    }

    /**
     * Build order step 97: whether a change on values bound to the request agrees with each one's record as the system
     * wrote it: each amount of money the change moves is in a unit of the record's amounts (their currency) and at most
     * the smallest of them. A record with no amount the system writes limits nothing here; an amount that can't be read
     * against one is refused. Null when it agrees, else why not. Build order step 113: with every record the value came
     * back in, whichever read found it first; one an earlier message's answer brought back is held to its records in
     * that answer; when they can't be read any more, no amount moves on it.
     */
    private Reason boundRecordsFit(ToolLabel label, Map<String, Object> args, ValueTraces traces, DoorKinds kinds,
                                   Wording words) {
        if (args == null || traces.traced().values().stream()
                .allMatch(t -> t.records() != null && t.records().stream().allMatch(Map::isEmpty))) {
            return null;
        }
        // The inputs that move money: those the label says are an amount, and a size or unnamed input named for money
        // (a refund's "amount" may be its size).
        List<String> moneyInputs = new ArrayList<>(label.inputsWith(LabelRole.AMOUNT));
        for (String input : args.keySet()) {
            LabelRole role = label.role(input);
            if (!moneyInputs.contains(input) && (role == null || role == LabelRole.QUANTITY) && moneyInput(input)) {
                moneyInputs.add(input);
            }
        }
        for (ValueTraces.Trace t : traces.traced().values()) {
            if (t.records() == null) {
                if (moneyInputs.stream().anyMatch(input -> args.get(input) != null)) {
                    return words.reason(ReasonCode.BOUND_AMOUNT_UNCHECKED, fills("target", t.shown()));
                }
                continue;
            }
            for (Map<String, Object> record : t.records()) {
                ReasonCode why = recordFits(record, label, args, moneyInputs, kinds);
                if (why != null) {
                    return words.reason(why, fills("target", t.shown()));
                }
            }
        }
        return null;
    }

    /** Why the amounts a change moves don't agree with one record of a value it acts on; null when they do. */
    private ReasonCode recordFits(Map<String, Object> record, ToolLabel label, Map<String, Object> args,
                                  List<String> moneyInputs, DoorKinds kinds) {
        List<Amount> limits = new ArrayList<>();
        for (String field : record.keySet()) {
            if (moneyInput(field)) {
                limits.addAll(amounts(messageScanner.fieldValues(record, field, kinds)));
            }
        }
        if (limits.isEmpty()) {
            return null;
        }
        for (String input : moneyInputs) {
            if (args.get(input) == null) {
                continue;
            }
            MessageScanner.Retypes read = moneyRead(label, args, input, kinds);
            List<Amount> moved = amounts(read);
            if (moved.isEmpty() || read.unkeyed()) {
                return ReasonCode.BOUND_AMOUNT_UNCHECKED;
            }
            for (Amount a : moved) {
                java.math.BigDecimal most = null;
                for (Amount l : limits) {
                    if (l.unit().equals(a.unit()) && (most == null || l.value().compareTo(most) < 0)) {
                        most = l.value();
                    }
                }
                if (most == null) {
                    return ReasonCode.BOUND_AMOUNT_UNCHECKED;
                }
                if (a.value().compareTo(most) > 0) {
                    return ReasonCode.BOUND_AMOUNT_OVER;
                }
            }
        }
        return null;
    }

    /** The amounts among values read from an input: money by its currency, or a number of one of the door's kinds. */
    private static List<Amount> amounts(MessageScanner.Retypes read) {
        List<Amount> out = new ArrayList<>();
        for (MessageScanner.Retype v : read.values()) {
            try {
                if (v.kind().startsWith(MessageScanner.AMOUNT_KIND + ":")) {
                    String minor = v.key().substring(v.key().indexOf(':') + 1);
                    out.add(new Amount(v.kind(), new java.math.BigDecimal(minor)));
                } else if (v.kind().startsWith(MessageScanner.KIND_PREFIX)) {
                    out.add(new Amount(v.kind(), new java.math.BigDecimal(v.key())));
                }
            } catch (RuntimeException e) {
                // not a number: no amount
            }
        }
        return out;
    }

    /**
     * Build order step 91: whether a send goes to the recipient its request named, compared by the door's kind for who
     * is told ("me" being the request's owner). False when the request named none.
     */
    private static boolean recipientNamed(ToolLabel label, Map<String, Object> args, TaskSpec spec,
                                          TaskEnvelope envelope, DoorKinds kinds) {
        String asked = resolveRecipient(spec.recipient(), envelope, kinds);
        return kinds.same(DoorKinds.RECIPIENT, asked, sentTo(label, args, envelope, kinds));
    }

    /** Build order step 91: who a send goes to, "me" read as the request's owner; null when that can't be told. */
    private static String sentTo(ToolLabel label, Map<String, Object> args, TaskEnvelope envelope, DoorKinds kinds) {
        return resolveRecipient(label.recipient(args).orElse(null), envelope, kinds);
    }

    /**
     * Build order step 91: whether a request that couldn't be read was given to the reader, which couldn't tell what
     * it was (it was down, slow or unsure); not one it was never given (its app isn't set up for it, or nothing in it
     * was typed).
     */
    static boolean readerFailed(TaskSpec spec) {
        CaptureInfo capture = spec != null ? spec.capture() : null;
        String cause = capture != null && capture.method() == CaptureMethod.FALLBACK ? capture.fallbackCause() : null;
        return cause != null && !ReaderCauses.NOT_THE_READER.contains(cause);
    }

    /**
     * One of the words the door's recipient kind has for the person themself ("me") is the task's owner; any other
     * value is taken as written. Null when unknown. Two recipients are then the same as the recipient kind compares
     * them: an email address in plain characters, ignoring case, so a look-alike address (a dotless "ı" for an "i")
     * is a different one (build order step 61).
     */
    private static String resolveRecipient(Object slotOrText, TaskEnvelope envelope, DoorKinds kinds) {
        String text = slotOrText instanceof TaskSlot slot ? slot.value()
                : slotOrText instanceof String s ? s : null;
        if (text == null || text.isBlank()) {
            return null;
        }
        String t = text.trim();
        if (kinds.isSelf(DoorKinds.RECIPIENT, t)) {
            String email = envelope != null && envelope.owner() != null ? envelope.owner().email() : null;
            return email == null || email.isBlank() ? null : email.trim();
        }
        return t;
    }

    // ── The label check ─────────────────────────────────────────────────────────────────────────────────────

    /** A label naming an input the tool's schema doesn't have is broken (a renamed input would skip the checks). */
    private boolean labelBroken(ToolLabel label, String inputSchema) {
        boolean broken = !ToolLabelCatalog.matchesSchema(label, inputSchema);
        if (broken && warnedBrokenLabels.add(label.type() + ":" + label.name())) {
            log.warn("Intent label for '{}' names inputs the tool doesn't have ({}); the tool is treated as "
                    + "unreviewed until the label is fixed", label.name(), label.labelledArguments());
        }
        return broken;
    }

    // ── The repeat count's key ──────────────────────────────────────────────────────────────────────────────

    /** Build order step 71: whether the step's run is one that finishes this request's answer. Never throws. */
    private boolean finishes(Hop hop, UUID taskId) {
        if (taskId.equals(hop.finishes())) {
            return true;
        }
        RunService r = runs;
        try {
            return r != null && hop.runId() != null && taskId.equals(r.finishTaskOf(hop));
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** Build order step 71: until when the request's approved results are kept, if any are. Never throws. */
    private Optional<RequestResultStore.Window> keptWindow(UUID taskId, String tenant, Instant now) {
        RequestResultStore r = results;
        try {
            return r != null ? r.window(taskId, tenant, now) : Optional.empty();
        } catch (RuntimeException e) {
            log.warn("Intent facts: couldn't read how long request {}'s approved results are kept ({})", taskId,
                    e.getClass().getSimpleName());
            return Optional.empty();
        }
    }

    /**
     * Same agent, same capability, same call. A tool call is compared the way a hold compares it (piece 12): only the
     * inputs its schema declares, with the values it is about, its direction, an amount and a recipient compared the
     * way the facts compare them, so "AB12" and " ab12 ", 10 and 10.0, or a call padded with an input the tool doesn't
     * have, all count as one call toward the repeat limit. A tool whose schema declares no inputs keeps all its
     * arguments (dropping them all would make every call to it the same one). A resource is its address; a skill or
     * prompt call its arguments, numbers compared by value.
     */
    private static String loopKey(Hop hop, ActChain chain, ToolLabel label, String inputSchema, TaskEnvelope task,
                                  DoorKinds kinds) {
        Object args;
        if (hop.capabilityType() == CapabilityType.RESOURCE) {
            args = Map.of("uri", hop.resourceUri() != null ? hop.resourceUri() : "");
        } else if (hop.capabilityType() == CapabilityType.TOOL) {
            Set<String> declared = schemaInputNames(inputSchema);
            String ownerEmail = task != null && task.owner() != null ? task.owner().email() : null;
            args = holdIdentityArgs(hop.arguments(), label, declared == null || declared.isEmpty() ? null : declared,
                    ownerEmail, kinds);
        } else {
            args = hop.arguments() != null ? hop.arguments() : Map.of();
        }
        // Build order step 71: a turn that finishes a request's answer counts its own repeats, apart from the turn
        // that asked; every other step counts across its whole request, as before.
        String run = hop.finishes() != null && hop.runId() != null ? "run:" + hop.runId() + "|" : "";
        return run + actorKey(chain) + "|" + hop.capabilityType() + "|" + hop.publicName() + "|"
                + CanonicalJson.s256(CanonicalJson.bytes(normalise(args)));
    }

    /**
     * A tool call's arguments as a hold's identity sees them (piece 8): numbers by value and keys sorted, as for the
     * repeat count, and the values the label gives a role compared the way the facts compare them: the values it is
     * about and its direction ignoring case and spaces (a list of values as a sorted set), an amount as a number, a
     * plain-ASCII recipient ignoring case. So "ab12"/10.0 and "AB12"/10 are the same change, and a decline covers every
     * such form.
     * Every other value is exact. The exact arguments, not these, are what would run.
     */
    @SuppressWarnings("unchecked")
    static Map<String, Object> holdIdentityArgs(Map<String, Object> args, ToolLabel label, Set<String> declaredInputs,
                                                String ownerEmail, DoorKinds kinds) {
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        Map<String, Object> source = args != null ? args : Map.of();
        Map<String, Object> out = (Map<String, Object>) normalise(source);
        if (declaredInputs != null) {
            out.keySet().retainAll(declaredInputs); // an input the tool doesn't declare can't make a different call
        }
        if (label == null) {
            return out;
        }
        if (label.targetArg() != null && out.containsKey(label.targetArg())) {
            List<String> targets = new ArrayList<>(new LinkedHashSet<>(identities(label.targets(source), k)));
            targets.sort(null);
            out.put(label.targetArg(), targets);
        }
        if (label.sideArg() != null && out.containsKey(label.sideArg())) {
            label.action(source).ifPresent(way -> out.put(label.sideArg(), way.toUpperCase(Locale.ROOT)));
        }
        if (label.quantityArg() != null && out.containsKey(label.quantityArg())) {
            label.quantity(source).ifPresent(q -> out.put(label.quantityArg(), identity(k, DoorKinds.QUANTITY, q)));
        }
        if (label.recipientArg() != null && out.containsKey(label.recipientArg())) {
            label.recipient(source).ifPresent(to -> {
                String resolved = k.isSelf(DoorKinds.RECIPIENT, to) && ownerEmail != null && !ownerEmail.isBlank()
                        ? ownerEmail.trim() : to;
                out.put(label.recipientArg(), identity(k, DoorKinds.RECIPIENT, resolved));
            });
        }
        // Build order step 84: an input whose value changes nothing the checks read (a format) makes no other call,
        // so a loop that only varies it is still one call repeated; a new value and a group told compare by kind.
        for (Map.Entry<String, com.ws.wsAgenticSecurityGateway.intent.model.LabelRole> e : label.inputs().entrySet()) {
            String input = e.getKey();
            if (!out.containsKey(input)) {
                continue;
            }
            switch (e.getValue()) {
                case IGNORABLE -> out.remove(input);
                case NEW_VALUE -> ToolLabel.plainValue(source, input)
                        .ifPresent(v -> out.put(input, identity(k, DoorKinds.NEW_VALUE, v)));
                case AUDIENCE -> ToolLabel.plainValue(source, input)
                        .ifPresent(v -> out.put(input, identity(k, DoorKinds.AUDIENCE, v)));
                default -> {
                }
            }
        }
        return out;
    }

    /** Values as a hold's identity compares them: by their kind's key, else as written under a mark of their own. */
    private static List<String> identities(Collection<String> values, DoorKinds kinds) {
        List<String> out = new ArrayList<>();
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                out.add(identity(kinds, DoorKinds.TARGET, v));
            }
        }
        return out;
    }

    private static String identity(DoorKinds kinds, String role, String raw) {
        return kinds.read(role, raw).map(ValueKind.Read::key).orElse(NOT_OF_KIND + raw.strip());
    }

    /**
     * Whether what the person re-typed on a flagged card matches the held call (piece 9), compared the way the facts
     * compare it, by the kinds of value of the door the request came through (build order step 61): an order's
     * quantity by the quantity kind, a send's recipient by the recipient kind, where its words for the person ("me")
     * are the task's owner. Anything else never matches.
     *
     * @param effect    the held step's effect (WRITE or SEND)
     * @param heldValue the held call's exact value of the re-typed input
     * @param typed     what the person typed
     * @param task      the held call's task (for "me")
     * @param kinds     the kinds of value of the door the request came through
     */
    static boolean retypeMatches(String effect, Object heldValue, String typed, TaskEnvelope task, DoorKinds kinds) {
        String held = heldValue instanceof Number n ? plainNumber(n) : heldValue instanceof String s ? s : null;
        if (held == null || typed == null || typed.isBlank() || kinds == null) {
            return false;
        }
        if (ToolEffect.WRITE.name().equals(effect)) {
            return kinds.same(DoorKinds.QUANTITY, held, typed);
        }
        if (ToolEffect.SEND.name().equals(effect) && task != null) {
            return kinds.same(DoorKinds.RECIPIENT, resolveRecipient(held, task, kinds),
                    resolveRecipient(typed, task, kinds));
        }
        return false;
    }

    /** The input names a tool's schema declares, or null when it has no readable schema. */
    /**
     * Build order step 106: what makes a call the one that already ran, asked for again in other words while the person
     * finishes the answer (a reply the agent wrote again): its identity values ({@link #holdIdentityArgs}) but for the
     * inputs its label marks as the message it carries. The things it acts on, who gets it, which way and how much
     * stay as they are, so a different change or send is never taken for the one that ran.
     */
    static Map<String, Object> rewordedIdentity(Map<String, Object> args, ToolLabel label, Set<String> declaredInputs,
                                                String ownerEmail, DoorKinds kinds) {
        Map<String, Object> all = new LinkedHashMap<>(holdIdentityArgs(args, label, declaredInputs, ownerEmail, kinds));
        if (label != null) {
            label.inputsWith(com.ws.wsAgenticSecurityGateway.intent.model.LabelRole.PAYLOAD).forEach(all::remove);
        }
        all.remove(HoldService.PEER_TURN); // kept beside a stopped handover's inputs; never one of the call's own
        return all;
    }

    /**
     * Build order step 72: what makes two calls of one tool the same action on the same thing, for a newer card to
     * replace an older one. From the call's identity values ({@link #holdIdentityArgs}), by the roles the tool's label
     * gives its inputs: the things it acts on, who receives it and which way the change goes; an amount and the other
     * values may differ, since the newer card is the one the person now means. A call whose label names no target and
     * no recipient, or that carries neither, is the same only as an identical call: all its identity values are kept.
     */
    static Map<String, Object> replaceIdentity(Map<String, Object> args, ToolLabel label, Set<String> declaredInputs,
                                               String ownerEmail, DoorKinds kinds) {
        Map<String, Object> all = holdIdentityArgs(args, label, declaredInputs, ownerEmail, kinds);
        if (label == null) {
            return all;
        }
        List<String> targets = label.targets(all);
        Optional<String> to = label.recipient(all);
        if (targets.isEmpty() && to.isEmpty()) {
            return all;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("targets", targets);
        out.put("recipient", to.orElse(null));
        out.put("action", label.action(all).orElse(null));
        // Build order step 84: telling the crew and telling the passengers are two sends, never one replacing the
        // other.
        List<String> audience = label.inputsWith(com.ws.wsAgenticSecurityGateway.intent.model.LabelRole.AUDIENCE);
        if (!audience.isEmpty()) {
            List<Object> told = new ArrayList<>();
            for (String input : audience) {
                told.add(all.get(input));
            }
            out.put("audience", told);
        }
        return out;
    }

    static Set<String> schemaInputNames(String inputSchema) {
        if (inputSchema == null || inputSchema.isBlank()) {
            return null;
        }
        try {
            JsonNode properties = SCHEMA_READER.readTree(inputSchema).get("properties");
            if (properties == null || !properties.isObject()) {
                return null;
            }
            Set<String> names = new LinkedHashSet<>();
            properties.fieldNames().forEachRemaining(names::add);
            return names;
        } catch (Exception e) {
            return null;
        }
    }

    /** The acting agent's key: its workload id, else type:id, else "none". Shared with the hold. */
    static String actorKey(ActChain chain) {
        Principal actor = chain != null ? chain.actor() : null;
        if (actor == null) {
            return "none";
        }
        if (actor.workloadId() != null && !actor.workloadId().isBlank()) {
            return actor.workloadId();
        }
        return actor.type() + ":" + actor.id();
    }

    private static Object normalise(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new TreeMap<>();
            map.forEach((k, v) -> out.put(String.valueOf(k), normalise(v)));
            return out;
        }
        if (value instanceof Collection<?> items) {
            List<Object> out = new ArrayList<>(items.size());
            for (Object item : items) {
                out.add(normalise(item));
            }
            return out;
        }
        if (value instanceof Number n) {
            String plain = plainNumber(n);
            BigDecimal d = number(plain);
            return d != null ? d.stripTrailingZeros().toPlainString() : plain;
        }
        return value;
    }

    /**
     * A number as plain decimal text. A double or float is written without an exponent (Java writes 0.0005 as
     * "5.0E-4" and 1e7 as "1.0E7"), which is bounded by the type's range; any other number as Java writes it.
     */
    static String plainNumber(Number n) {
        if ((n instanceof Double || n instanceof Float) && !Double.isNaN(n.doubleValue())
                && !Double.isInfinite(n.doubleValue())) {
            return new BigDecimal(n.toString()).stripTrailingZeros().toPlainString();
        }
        return n.toString();
    }

    private void releaseQuietly(Hop hop) {
        try {
            IntentReservation r = hop.intentReservation();
            if (r != null) {
                r.release();
            }
        } catch (RuntimeException ignored) {
            // nothing more to give back
        }
    }

}
