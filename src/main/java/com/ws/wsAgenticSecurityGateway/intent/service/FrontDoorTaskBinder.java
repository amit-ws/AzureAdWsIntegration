package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.binding.Bindings;
import com.ws.wsAgenticSecurityGateway.intent.capture.Grammar;
import com.ws.wsAgenticSecurityGateway.intent.capture.IntentCaptureService;
import com.ws.wsAgenticSecurityGateway.intent.capture.PlanMaker;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderCauses;
import com.ws.wsAgenticSecurityGateway.intent.capture.SegmentMarks;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.door.NewerMessage;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.limit.DoorLimits;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.model.CarriedToken;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.ExcludedValue;
import com.ws.wsAgenticSecurityGateway.intent.model.NewTask;
import com.ws.wsAgenticSecurityGateway.intent.model.SealOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.model.TurnWords;
import com.ws.wsAgenticSecurityGateway.intent.model.TypedWords;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import com.ws.wsAgenticSecurityGateway.intent.pack.DoorPlans;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore;
import com.ws.wsAgenticSecurityGateway.intent.run.FrontDoorTokens;
import com.ws.wsAgenticSecurityGateway.intent.run.RunService;
import com.ws.wsAgenticSecurityGateway.orchestration.InFlightRequestRegistry;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributes;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.ApprovalClaim;
import com.ws.wsAgenticSecurityGateway.sts.model.HandedClaim;
import com.ws.wsAgenticSecurityGateway.sts.model.TaskRefClaim;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Predicate;

/**
 * The front door for the person's words (intent-authZ MVP, piece 5). Called at every decision point, just before
 * the policy check, it:
 * <ol>
 *   <li>for a step in Off, only notes that its request ran a step with task checks off (M0b): the request can't
 *       go on once they are on, so its task is stopped and its waiting cards withdrawn. The step itself is decided
 *       exactly as before;</li>
 *   <li>accepts the words only from the console's own sign-in: the person's identity-provider token (not one the
 *       gateway issued), the console's client ({@code azp}), a person's sign-in, no delegation chain, actor or task
 *       reference on it, and a verified root person who is that signed-in person. Words anywhere else are
 *       "from the wrong place";</li>
 *   <li>on the first call of a console turn, captures the words once and stores the task; on later calls of the
 *       turn, reuses it. Either way the task is linked to the turn's run first (M0b): a request that already ran a
 *       step with task checks off gets no task ({@code STARTED_OFF});</li>
 *   <li>keeps the task's reference on the call ({@link Hop#taskRef()}) for sealing into the tokens the gateway
 *       issues (piece 6), and records what it did ({@link Hop#wordsOutcome()});</li>
 *   <li>on an agent's call, carries the task sealed into the token the gateway issued it (piece 6): read only from a
 *       token the gateway's own STS issued, only in exactly the {@code {id, s256}} shape, and only for the same
 *       tenant; what it found is recorded ({@link Hop#sealOutcome()}).</li>
 * </ol>
 * The two ways a call gets a task can't both happen: a sealed task is read only from the gateway's own token, and the
 * front door accepts words only on a token the gateway didn't issue and that carries no {@code task_ref}.
 * It never decides anything (later rules turn "no task", "wrong place" and a bad seal into answers), never throws,
 * and never logs the words or the values of a task reference it couldn't trust.
 */
@Slf4j
@Service
public class FrontDoorTaskBinder {

    /** The task store's limit for the trace-id hint. */
    static final int MAX_TRACE_HINT = 128;

    private final IntentProperties properties;
    private final TaskStore taskStore;
    private final IntentCaptureService captureService;
    private final StsJwtDecoder stsJwtDecoder;
    private final AuthConfigService authConfigService;
    private final CaptureRateLimiter captureLimiter = new CaptureRateLimiter();


    private volatile GatewayAuditService audit;
    private volatile IntentFactsService facts;
    private volatile RunService runs;
    private volatile RequestStopService stops;
    /** The doors (build order step 44): which apps' sign-ins may carry the person's words. */
    private volatile DoorRegistry doors;

    @Autowired(required = false)
    public void setDoorRegistry(DoorRegistry doors) {
        this.doors = doors;
    }

    /**
     * The config packs (build order step 45): the person's words are read only through the request forms the door's
     * pack has in force. Without the store (tests that leave it out) a door has none, so nothing is read.
     */
    private volatile PackStore packs;

    /** Build order step 98: the tenant's directory tools, which find a recipient the person wrote as a name. */
    private volatile com.ws.wsAgenticSecurityGateway.intent.setup.Resolvers resolvers;

    @Autowired(required = false)
    public void setResolvers(com.ws.wsAgenticSecurityGateway.intent.setup.Resolvers resolvers) {
        this.resolvers = resolvers;
    }

    @Autowired(required = false)
    public void setPackStore(PackStore packs) {
        this.packs = packs;
    }

    /**
     * Build order step 71: approved results kept for finishing an answer. Optional, so tests can leave it out: without
     * it no turn finishes a request.
     */
    private volatile RequestResultStore results;

    @Autowired(required = false)
    public void setResultStore(RequestResultStore results) {
        this.results = results;
    }

    /** Build order step 115: whether an answer can be finished with what the person added. Optional, for tests. */
    private volatile GoOnWithAdded goOnWithAdded;

    @Autowired(required = false)
    public void setGoOnWithAdded(GoOnWithAdded goOnWithAdded) {
        this.goOnWithAdded = goOnWithAdded;
    }

    /** M0b: the step's run, for the Off mark and the task's link. Optional, so tests can leave it out. */
    @Autowired(required = false)
    public void setRunService(RunService runs) {
        this.runs = runs;
    }

    /** Piece 13: records each captured task for the dashboard. Optional, so tests can leave it out. */
    @Autowired(required = false)
    public void setAuditService(GatewayAuditService audit) {
        this.audit = audit;
    }

    /** Piece 13: the shape of a value's code and the allowance, for the captured-task record. Optional, as above. */
    @Autowired(required = false)
    public void setIntentFactsService(IntentFactsService facts) {
        this.facts = facts;
    }

    /** Build order step 113: what the answers to the person's earlier messages brought back. Optional, for tests. */
    private volatile Bindings bindings;

    @Autowired(required = false)
    public void setBindings(Bindings bindings) {
        this.bindings = bindings;
    }

    /** Build order step 72: a newer message ends the old request. Optional, for tests. */
    private volatile NewerMessageService newer;

    @Autowired(required = false)
    public void setNewerMessageService(NewerMessageService newer) {
        this.newer = newer;
    }

    /**
     * Build order step 73: the calls running in this gateway, so a door that takes one request at a time can tell
     * whether a step of an earlier answer is still under way. Optional, for tests.
     */
    private volatile InFlightRequestRegistry inFlight;

    @Autowired(required = false)
    public void setInFlightRegistry(InFlightRequestRegistry inFlight) {
        this.inFlight = inFlight;
    }

    /**
     * M1: a Stop the person pressed before the turn's request existed is applied as soon as the request is made or
     * found, so the step that follows sees a stopped request. Optional, so tests can leave it out.
     */
    @Autowired(required = false)
    public void setRequestStopService(RequestStopService stops) {
        this.stops = stops;
    }

    public FrontDoorTaskBinder(IntentProperties properties, TaskStore taskStore, IntentCaptureService captureService,
                               StsJwtDecoder stsJwtDecoder, AuthConfigService authConfigService) {
        this.properties = properties;
        this.taskStore = taskStore;
        this.captureService = captureService;
        this.stsJwtDecoder = stsJwtDecoder;
        this.authConfigService = authConfigService;
    }

    /**
     * @param hop      the call being decided
     * @param actChain the call's delegation chain (root first), as the policy check will see it
     * @param tenant   the step's tenant, as stamped when it started (the policy check and token minting use the same)
     */
    public void bind(Hop hop, ActChain actChain, String tenant) {
        if (hop == null) {
            return;
        }
        if (!hop.stepMode().mode().readsRequest()) {
            // A step in Off binds nothing: it is decided exactly as before the feature. Its request is marked, so it
            // can't go on once task checks are on (M0b).
            RunService r = runs;
            if (r != null) {
                r.noteOffStep(hop, Instant.now());
            }
            return;
        }
        readSeal(hop, tenant);
        try {
            doBind(hop, actChain, tenant);
        } catch (RuntimeException e) {
            hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.STORE_ERROR, e.getClass().getSimpleName()));
            log.warn("Front door: could not bind the person's task ({})", e.getClass().getSimpleName());
        }
    }

    /**
     * Build order step 72: the person's new message in a conversation ends their earlier requests in it (or this one,
     * when its message is the older). After the request is stored and recorded, before its first step is checked, so
     * that step already sees the end. Never throws.
     */
    private void newerMessage(Hop hop, TaskStore.Created made) {
        NewerMessageService n = newer;
        if (n == null || made == null || !made.stored() || made.envelope() == null) {
            return;
        }
        try {
            n.requestMade(made.ref().id(), made.envelope(), hop.runId(), hop.stepMode().mode().name(), Instant.now());
        } catch (RuntimeException e) {
            log.warn("Front door: couldn't end the earlier requests of task {}'s conversation ({})", made.ref().id(),
                    e.getClass().getSimpleName());
        }
    }

    /** The most of the person's earlier messages a request takes values from (build order step 75). */
    static final int MOST_EARLIER_MESSAGES = 5;
    /** The most earlier values a request keeps (build order step 75). */
    static final int MOST_EARLIER_VALUES = 10;
    /** The most values earlier answers brought back a request keeps (build order step 113). */
    static final int MOST_EARLIER_BACK = 10;
    /** The most people earlier sends went to a request keeps (build order step 113). */
    static final int MOST_EARLIER_RECIPIENTS = 5;

    /**
     * Build order step 98: a send's recipient the person wrote as a name ("the finance team"), found through one of the
     * tenant's directory tools, becomes the recipient of each send part that has none, in the place of the name in
     * their words: sealed into the request, it counts as named and shows before any send. The request is unchanged
     * when there's no such name, every send part has a recipient, or nothing is found. Words that only point at
     * someone ("her") are no name to look up (build order step 113). Never throws.
     */
    private TaskSpec foundRecipient(String tenant, TaskSlot name, TaskSpec spec, DoorKinds kinds) {
        com.ws.wsAgenticSecurityGateway.intent.setup.Resolvers r = resolvers;
        if (r == null || name == null || onlyPoints(name, kinds) || spec == null
                || spec.clauses() == null || spec.clauses().stream().noneMatch(
                c -> c != null && c.effect() == Clause.Effect.SEND
                        && (c.recipients() == null || c.recipients().isEmpty()))) {
            return spec;
        }
        try {
            return r.resolve(tenant, name.value(), kinds, MDC.get("correlationId"))
                    .map(f -> spec.withFoundRecipient(name.value(),
                            new TaskSlot(f.address(), name.start(), name.end())))
                    .orElse(spec);
        } catch (RuntimeException e) {
            log.warn("Intent: a recipient written as a name couldn't be found ({}); the request keeps none",
                    e.getClass().getSimpleName());
            return spec;
        }
    }

    /**
     * What the person's earlier messages of this conversation at this door give a new request, made in the last day,
     * newest first, from their last {@value #MOST_EARLIER_MESSAGES} such messages with something typed in them:
     * <ul>
     *   <li>the values those messages named, read from what the person typed (build order step 75), at most
     *       {@value #MOST_EARLIER_VALUES};</li>
     *   <li>the values their answers brought back through one of those, or through one this message names, in fields
     *       the system writes (build order step 113), at most {@value #MOST_EARLIER_BACK}, each with the typed value it
     *       came back through;</li>
     *   <li>who their sends went to, when this message sends something and only points at who to, or doesn't say
     *       (build order step 113), at most {@value #MOST_EARLIER_RECIPIENTS}, never the person themself.</li>
     * </ul>
     * Each value once. A value this request names or leaves out isn't one (it was said again, or ruled out), nor is
     * one the door's kind no longer reads, and an earlier message read before typed text was marked, or with nothing
     * typed in it, gives none. Never throws: when the earlier requests can't be read, there are none.
     *
     * @param name     a recipient the person wrote that is no address, or null
     * @param ownEmail the person's own address, or null
     */
    private List<EarlierValue> earlierValues(String tenant, String sub, String idp, String azp, String conversation,
                                             Long sentAt, String turnId, TaskSpec spec, TaskSlot name, String ownEmail,
                                             DoorKinds kinds) {
        try {
            DoorKinds k = kinds != null ? kinds : DoorKinds.NONE;
            Set<String> said = new HashSet<>();
            // Every typed value an answer's values may trace to, as this request writes it.
            Map<String, String> typed = new LinkedHashMap<>();
            for (TaskTarget t : spec.targets()) {
                String key = t != null && t.value() != null ? k.key(DoorKinds.TARGET, t.value()) : null;
                if (key != null) {
                    said.add(key);
                    typed.putIfAbsent(key, t.value());
                }
            }
            if (spec.excluded() != null) {
                for (ExcludedValue x : spec.excluded()) {
                    if (x != null && x.value() != null) {
                        String key = k.readAsWritten(DoorKinds.TARGET, x.value()).map(r -> r.key())
                                .orElseGet(() -> k.key(DoorKinds.TARGET, x.value()));
                        if (key != null) {
                            said.add(key);
                            typed.remove(key);
                        }
                    }
                }
            }
            Instant now = Instant.now();
            List<StoredTask> messages = new ArrayList<>();
            for (StoredTask t : taskStore.earlierInConversation(tenant, sub, idp, azp, conversation, sentAt, turnId,
                    now.minus(NewerMessageService.LOOK_BACK), now)) {
                TaskSpec before = t.envelope().task();
                TypedWords words = before != null && before.capture() != null ? before.capture().typed() : null;
                if (words == null || words.marks() != TypedWords.Marks.MARKED || words.typed() == 0) {
                    continue;
                }
                messages.add(t);
                if (messages.size() >= MOST_EARLIER_MESSAGES) {
                    break;
                }
            }
            Map<String, EarlierValue> own = new LinkedHashMap<>();
            for (StoredTask t : messages) {
                for (TaskTarget v : t.envelope().task().targets()) {
                    String key = v != null && v.value() != null ? k.key(DoorKinds.TARGET, v.value()) : null;
                    if (key != null && own.size() < MOST_EARLIER_VALUES && !said.contains(key)) {
                        own.putIfAbsent(key, new EarlierValue(v.value(), t.id().toString(), sentAt(t)));
                    }
                }
            }
            own.forEach((key, e) -> typed.putIfAbsent(key, e.value()));
            List<EarlierValue> out = new ArrayList<>(own.values());
            out.addAll(cameBack(tenant, messages, typed, said, k));
            if (leavesWhoTo(spec, name, k)) {
                out.addAll(wentTo(messages, ownEmail, k));
            }
            return List.copyOf(out);
        } catch (RuntimeException e) {
            log.warn("Front door: the person's earlier messages in the conversation couldn't be read ({}); the request "
                    + "has no earlier values", e.getClass().getSimpleName());
            return List.of();
        }
    }

    /** When an earlier message was sent, in epoch seconds: when the door received it, else when its request was made. */
    private static long sentAt(StoredTask t) {
        Long sent = t.envelope().seal() != null ? t.envelope().seal().sentAt() : null;
        return sent != null ? Math.max(1L, sent / 1000L) : t.envelope().iat();
    }

    /**
     * Build order step 113: the values the answers to these earlier messages brought back, as bound to their requests
     * in fields the system writes, that trace to one of these typed values; each with the typed value it came back
     * through: one it belongs to before one it only traces to, and one this message names before any other. A value the
     * person typed themself, or one this message names or leaves out, isn't one. None when what the answers brought
     * back can't be read.
     */
    private List<EarlierValue> cameBack(String tenant, List<StoredTask> messages, Map<String, String> typed,
                                        Set<String> said, DoorKinds k) {
        Bindings b = bindings;
        if (b == null || typed.isEmpty()) {
            return List.of();
        }
        try {
            Map<String, EarlierValue> out = new LinkedHashMap<>();
            for (StoredTask t : messages) {
                Bindings.View view = b.view(tenant, t.id());
                for (Bindings.Rooted v : view.rooted(DoorKinds.TARGET, typed.keySet())) {
                    if (out.size() >= MOST_EARLIER_BACK) {
                        return List.copyOf(out.values());
                    }
                    String key = k.key(DoorKinds.TARGET, v.shown());
                    if (key == null || said.contains(key) || typed.containsKey(key)
                            || v.shown().length() > TaskStore.MAX_EARLIER_VALUE) {
                        continue;
                    }
                    Set<String> of = ValueTraces.belongsTo(key, v.roots(), view.records(DoorKinds.TARGET, key), k);
                    String through = typed.entrySet().stream()
                            .filter(e -> (of.isEmpty() ? v.roots() : of).contains(e.getKey()))
                            .map(Map.Entry::getValue).findFirst().orElse(null);
                    if (through != null) {
                        out.putIfAbsent(key, new EarlierValue(v.shown(), t.id().toString(), sentAt(t), null, through));
                    }
                }
            }
            return List.copyOf(out.values());
        } catch (RuntimeException e) {
            log.warn("Front door: what the answers to the person's earlier messages brought back couldn't be read "
                    + "({}); the request keeps only what they typed", e.getClass().getSimpleName());
            return List.of();
        }
    }

    /**
     * Build order step 113: whether the request sends something and leaves open who to: it has a send asked to be done,
     * none of them names a recipient, and what the person wrote for one, if anything, only points at someone ("her").
     */
    private static boolean leavesWhoTo(TaskSpec spec, TaskSlot name, DoorKinds kinds) {
        boolean asked = false;
        for (Clause c : spec.clauses() == null ? List.<Clause>of() : spec.clauses()) {
            if (c == null || c.effect() != Clause.Effect.SEND || !c.asked()) {
                continue;
            }
            if (c.recipients() != null && !c.recipients().isEmpty()) {
                return false;
            }
            asked = true;
        }
        return asked && (name == null || onlyPoints(name, kinds));
    }

    /** Whether what the person wrote for a recipient only points at someone ("her", "the same address"). */
    private static boolean onlyPoints(TaskSlot name, DoorKinds kinds) {
        return Grammar.english().points(name.value(), kinds == null ? Set.of() : kinds.nouns());
    }

    /**
     * Build order step 113: who the sends these earlier messages asked for went to, as the person typed them or a
     * directory tool found them, each address once; never the person themself.
     */
    private static List<EarlierValue> wentTo(List<StoredTask> messages, String ownEmail, DoorKinds k) {
        Map<String, EarlierValue> out = new LinkedHashMap<>();
        for (StoredTask t : messages) {
            TaskSpec before = t.envelope().task();
            for (Clause c : before.clauses() == null ? List.<Clause>of() : before.clauses()) {
                if (c == null || c.effect() != Clause.Effect.SEND || !c.asked() || c.recipients() == null) {
                    continue;
                }
                for (TaskSlot to : c.recipients()) {
                    String who = to == null ? null : to.value();
                    String key = who == null || k.isSelf(DoorKinds.RECIPIENT, who) ? null
                            : k.key(DoorKinds.RECIPIENT, who);
                    if (key != null && out.size() < MOST_EARLIER_RECIPIENTS
                            && who.length() <= TaskStore.MAX_EARLIER_VALUE
                            && !k.same(DoorKinds.RECIPIENT, who, ownEmail)) {
                        out.putIfAbsent(key, new EarlierValue(who, t.id().toString(), sentAt(t),
                                EarlierValue.RECIPIENT, null));
                    }
                }
            }
        }
        return List.copyOf(out.values());
    }

    /** Stops the turn's request if the person pressed Stop before it existed (M1). Never throws. */
    private void applyPendingStop(String tenant, String sub, String idp, String azp, String turnId) {
        RequestStopService s = stops;
        if (s != null) {
            s.applyPending(new PendingTurnStops.Key(tenant, sub, idp, azp, turnId), Instant.now());
        }
    }

    private void doBind(Hop hop, ActChain actChain, String tenant) {
        RequestAttributes attrs = hop.requestContext() != null ? hop.requestContext().attributes() : null;
        Object found = attrs != null ? attrs.get(RequestAttributeKeys.TURN_WORDS) : null;
        TurnWords words = found instanceof TurnWords tw ? tw : null;
        if (words == null || words.status() == TurnWords.Status.ABSENT) {
            hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.NONE, null));
            return;
        }

        if (!"oauth2".equalsIgnoreCase(authConfigService.getEffectiveMode())) {
            hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.NO_AUTH, "gateway sign-in is off"));
            log.warn("Front door: the person's words arrived but the gateway isn't in sign-in (oauth2) mode, so no task "
                    + "can be owned; intent needs sign-in");
            return;
        }

        String notFrontDoor = notFrontDoor(attrs, actChain, tenant);
        if (notFrontDoor != null) {
            hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.WRONG_PLACE, notFrontDoor));
            log.warn("Front door: words from the wrong place on '{}' ({}); ignored", hop.publicName(), notFrontDoor);
            return;
        }

        if (!words.present()) {
            hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.REFUSED, words.status().name()));
            log.info("Front door: the person's words couldn't be used ({}); no task", words.status());
            return;
        }
        if (tenant == null || tenant.isBlank()) {
            hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.NO_TENANT, null));
            log.warn("Front door: no tenant resolved for the call; no task");
            return;
        }
        if (hop.runOffSeen()) {
            // The turn already ran a step with task checks off (M0b): no task is captured or used for it.
            hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.STARTED_OFF, null));
            log.info("Front door: turn {} already ran a step with task checks off; no task", words.turnId());
            noteNoTask(hop, tenant, ReaderCauses.CHECKS_OFF);
            return;
        }

        String sub = str(attrs.get(RequestAttributeKeys.JWT_SUBJECT));
        String idp = str(attrs.get(RequestAttributeKeys.IDP_ISSUER));
        Map<?, ?> raw = (Map<?, ?>) attrs.get(RequestAttributeKeys.RAW_JWT_CLAIMS);
        String azp = str(raw.get("azp"));

        String finishes = str(attrs.get(RequestAttributeKeys.FINISHES_TURN));
        if (finishes != null) {
            bindFinish(hop, tenant, sub, azp, words, finishes);
            return;
        }

        try {
            Optional<TaskRef> existing = taskStore.findForTurn(tenant, sub, azp, words.turnId(), words.words());
            if (existing.isPresent()) {
                applyPendingStop(tenant, sub, idp, azp, words.turnId());
                if (!linked(hop, existing.get(), words.turnId())) {
                    return;
                }
                hop.setTaskRef(existing.get());
                hop.setWordsOutcome(new WordsOutcome(WordsOutcome.Outcome.REUSED, null, existing.get().id()));
                log.info("Front door: task {} reused for turn {}", existing.get().id(), words.turnId());
                return;
            }

            // Sealed with the request since build order step 72: the conversation the console turn belongs to.
            String conversation = str(attrs.get(RequestAttributeKeys.CONVERSATION_ID));
            if (!TurnWords.validConversationId(conversation)) {
                conversation = null;
            }
            if (conversation != null && earlierRunning(tenant, sub, idp, azp, conversation, words.turnId())) {
                // Build order step 73: a door that takes one request at a time makes no request for a new message
                // while a step of the answer to the person's earlier message in the same conversation is under way.
                // Not counted as a new message: nothing was read.
                hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.REFUSED,
                        "the answer to an earlier message in this conversation is still running"));
                log.info("Front door: turn {} came while a step of an earlier answer in its conversation is under way, "
                        + "at a door that takes one request at a time; no task", words.turnId());
                noteNoTask(hop, tenant, ReaderCauses.EARLIER_RUNNING);
                return;
            }
            if (!captureLimiter.tryAcquire(tenant + "\u0000" + sub,
                    properties.getCapture().getMaxNewTasksPerPersonPerMinute(), System.currentTimeMillis())) {
                hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.REFUSED,
                        "too many new messages in the last minute"));
                log.warn("Front door: too many new messages from one person in the last minute; turn {} gets no task",
                        words.turnId());
                noteNoTask(hop, tenant, ReaderCauses.TOO_MANY_MESSAGES);
                return;
            }
            long captureStart = System.nanoTime();
            PackStore p = packs;
            PackStore.DoorForms forms = p != null ? p.forms(tenant, azp) : PackStore.DoorForms.NONE;
            IntentFactsService kf = facts;
            DoorKinds doorKinds = kf != null ? kf.kindsForDoor(tenant, azp) : DoorKinds.NONE;
            // As many values as the door's config pack lets one request name (build order step 62).
            DoorLimits doorLimits = kf != null ? kf.limitsForDoor(tenant, azp) : null;
            int namedMost = doorLimits != null ? doorLimits.namedMost() : 0;
            // Build order step 74: only what the person typed is read; pasted parts are blanked, and a message the
            // app didn't mark counts as pasted throughout. Build order step 75: a message that is one of the door's
            // suggestions in force, word for word, counts as typed (an admin approved its words).
            Optional<PackStore.Suggestion> suggestion = p != null ? p.suggestionFor(tenant, azp, words.words())
                    : Optional.empty();
            SegmentMarks marks = suggestion.isPresent()
                    ? SegmentMarks.suggestion(words.words(), suggestion.get().key())
                    : SegmentMarks.read(attrs.get(RequestAttributeKeys.UTTERANCE_MARKS), words.words());
            IntentCaptureService.CaptureResult captured = captureService.captureTyped(marks, forms, doorKinds,
                    namedMost);
            long captureMs = Math.max(0L, (System.nanoTime() - captureStart) / 1_000_000L);
            IntentMode capturedIn = hop.stepMode().mode();
            // The trace id is only a hint for linking screens. A caller can set it on MCP; one too long for the
            // store would make it refuse the task after the capture already ran, so leave it out instead.
            String traceHint = hop.traceId() != null && hop.traceId().length() <= MAX_TRACE_HINT ? hop.traceId() : null;
            // Sealed with it (build order step 65): a person made it, through this door, read with this form. Since
            // build order step 72 also the conversation the console turn belongs to and when its message came.
            Long sentAt = conversation != null && attrs.get(RequestAttributeKeys.MESSAGE_AT) instanceof Long at
                    && at > 0 ? at : null;
            // Build order step 75: what the person typed in their earlier messages of the conversation, as context the
            // request keeps; a step that would use it is restated on a card, never run silently. A request that
            // couldn't be read keeps none: nothing it asked for can be read, so nothing earlier can stand in for it.
            boolean read = captured.spec().capture() != null
                    && captured.spec().capture().method() != CaptureMethod.FALLBACK;
            // Build order step 98: a send's recipient the person wrote as a name, found through a directory tool.
            TaskSpec spec = read ? foundRecipient(tenant, captured.recipientName(), captured.spec(), doorKinds)
                    : captured.spec();
            if (conversation != null && read) {
                spec = spec.withEarlier(earlierValues(tenant, sub, idp, azp, conversation, sentAt, words.turnId(),
                        spec, captured.recipientName(), str(raw.get("email")), doorKinds));
            }
            // Build order step 114: a big goal the message leaves open, or several asks with nothing to act on, runs
            // nothing until the person fills in and confirms its steps. Only what they typed asks for one.
            spec = spec.withPlan(PlanMaker.planFor(p != null ? p.plans(tenant, azp) : DoorPlans.NONE,
                    marks.typedView(), spec, doorKinds, namedMost));
            TaskStore.Created made = taskStore.createTask(new NewTask(tenant, sub, idp, azp, str(raw.get("email")),
                    str(attrs.get(RequestAttributeKeys.USER_IDENTITY)), words.turnId(), words.words(),
                    spec, traceHint, capturedIn == IntentMode.WATCH,
                    (int) Math.min(Integer.MAX_VALUE, captureMs), capturedIn.name(), TaskEnvelope.Source.PERSON,
                    doorId(tenant, azp), conversation, sentAt, captureService.formDigest(forms, namedMost)),
                    Instant.now());
            TaskRef ref = made.ref();
            applyPendingStop(tenant, sub, idp, azp, words.turnId());
            if (!linked(hop, ref, words.turnId())) {
                if (made.stored()) {
                    recordCaptured(hop, tenant, sub, idp, azp, words.turnId());
                    newerMessage(hop, made);
                }
                return;
            }
            hop.setTaskRef(ref);
            if (!made.stored()) {
                // A parallel call of the same turn stored the task first: this call reuses it.
                hop.setWordsOutcome(new WordsOutcome(WordsOutcome.Outcome.REUSED, null, ref.id()));
                log.info("Front door: task {} reused for turn {} (stored by a parallel call)", ref.id(), words.turnId());
                return;
            }
            hop.setWordsOutcome(new WordsOutcome(WordsOutcome.Outcome.CREATED, captured.outcome(), ref.id()));
            log.info("Front door: task {} created for turn {} (capture: {}, {} ms)",
                    ref.id(), words.turnId(), captured.outcome(), captured.latencyMs());
            recordCaptured(hop, tenant, sub, idp, azp, words.turnId());
            newerMessage(hop, made);
        } catch (TaskStore.TaskConflictException e) {
            hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.CONFLICT, "different words in the same turn"));
            log.warn("Front door: turn {} already has a task for different words; no task", words.turnId());
            noteNoTask(hop, tenant, ReaderCauses.NOT_SAVED);
        } catch (IllegalArgumentException e) {
            hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.REFUSED, "the task store refused the task"));
            log.warn("Front door: the task store refused the task for turn {}", words.turnId());
            noteNoTask(hop, tenant, ReaderCauses.NOT_SAVED);
        } catch (RuntimeException e) {
            hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.STORE_ERROR, e.getClass().getSimpleName()));
            log.warn("Front door: storing the task for turn {} failed ({})", words.turnId(),
                    e.getClass().getSimpleName());
            noteNoTask(hop, tenant, ReaderCauses.NOT_SAVED);
        }
    }

    /**
     * Build order step 73: whether the person's message in this conversation at this app's door must wait. Only at a
     * door that takes one request at a time, and only while a step of one of the person's live requests in the same
     * conversation there (made in the last day) is running in this gateway; then every later call of the same turn
     * waits too, so a message is refused whole, never partly run. Between two steps of an answer the gateway can't
     * tell it is still running: the app holds the message for that time (the console does).
     */
    private boolean earlierRunning(String tenant, String sub, String idp, String azp, String conversation,
                                   String turnId) {
        DoorRegistry d = doors;
        InFlightRequestRegistry running = inFlight;
        if (d == null || running == null || d.newerMessageOf(tenant, azp) != NewerMessage.ONE_AT_A_TIME) {
            return false;
        }
        RunService r = runs;
        if (r != null && r.waitedForEarlier(tenant, sub, azp, turnId)) {
            return true;
        }
        Instant now = Instant.now();
        List<UUID> live = taskStore.liveInConversation(tenant, sub, idp, azp, conversation,
                now.minus(NewerMessageService.LOOK_BACK), now).stream().map(StoredTask::id).toList();
        return running.underWay(live);
    }

    /**
     * Build order step 71: a turn that finishes an earlier turn's request ("Finish the answer"): a new turn, under a fresh
     * delegation, on the same request. Nothing new is captured: the step uses the request of the turn it finishes, made
     * by the same person through the same door for the same words, while a result of an action the person approved is
     * still kept for it and hasn't been used yet. The turn's run is linked as finishing that request (it has no request
     * of its own, so its repeats are counted apart from the first turn's). Since build order step 114 a turn also goes
     * on this way with a request whose plan the person confirmed, once, and since build order step 115 with a request
     * the person added a value to, once for what they added. Any other case gets no request, with the reason noted for
     * the person. Never throws.
     */
    private void bindFinish(Hop hop, String tenant, String sub, String azp, TurnWords words, String finishes) {
        if (finishes.equals(words.turnId())) {
            hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.REFUSED, "a turn can't finish itself"));
            log.warn("Front door: turn {} names itself as the turn it finishes; no task", words.turnId());
            noteNoTask(hop, tenant, ReaderCauses.NOTHING_TO_FINISH);
            return;
        }
        try {
            Optional<TaskRef> original = taskStore.findForTurn(tenant, sub, azp, finishes, words.words());
            RunService rs = runs;
            // A later call of a turn already finishing this request (each of the console's own tool calls comes
            // through the door) goes on with it: whether the request may still be used is checked at every step.
            boolean started = original.isPresent() && rs != null
                    && original.get().id().equals(rs.finishTaskOf(hop));
            if (!started && !answeredToGoOnWith(hop, tenant, original, Instant.now())) {
                RequestResultStore r = results;
                Optional<RequestResultStore.Window> window = original.isPresent() && r != null
                        ? r.window(original.get().id(), tenant, Instant.now()) : Optional.empty();
                if (original.isEmpty() || window.isEmpty() || window.get().served() >= window.get().kept()) {
                    hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.REFUSED, "nothing left to finish"));
                    log.info("Front door: turn {} asks to finish turn {}, but no approved result is kept for it and "
                            + "nothing the person confirmed or added waits for it; no task", words.turnId(), finishes);
                    noteNoTask(hop, tenant, ReaderCauses.NOTHING_TO_FINISH);
                    return;
                }
            }
            TaskRef ref = original.get();
            if (rs != null) {
                RunService.TaskLink link = rs.linkFinish(hop, ref.id(), rs.runIdForTask(tenant, ref.id()),
                        Instant.now());
                if (link == RunService.TaskLink.OFF_SEEN) {
                    hop.markRunOffSeen();
                    hop.setWordsOutcome(new WordsOutcome(WordsOutcome.Outcome.STARTED_OFF, null, ref.id()));
                    log.info("Front door: turn {} already ran a step with task checks off; task {} stopped",
                            words.turnId(), ref.id());
                    return;
                }
                if (link == RunService.TaskLink.FAILED) {
                    hop.setWordsOutcome(new WordsOutcome(WordsOutcome.Outcome.STORE_ERROR, "the request's run couldn't "
                            + "be linked", ref.id()));
                    log.warn("Front door: turn {} couldn't be linked as finishing task {}; no task", words.turnId(),
                            ref.id());
                    return;
                }
            }
            hop.setTaskRef(ref);
            hop.markFinishes(ref.id());
            hop.setWordsOutcome(new WordsOutcome(WordsOutcome.Outcome.REUSED, "finishing the answer", ref.id()));
            log.info("Front door: turn {} finishes task {} (turn {}); nothing captured", words.turnId(), ref.id(),
                    finishes);
        } catch (TaskStore.TaskConflictException e) {
            hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.CONFLICT,
                    "different words from the turn it finishes"));
            log.warn("Front door: turn {} asks to finish turn {} with different words; no task", words.turnId(),
                    finishes);
            noteNoTask(hop, tenant, ReaderCauses.NOTHING_TO_FINISH);
        } catch (RuntimeException e) {
            hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.STORE_ERROR, e.getClass().getSimpleName()));
            log.warn("Front door: finishing turn {} failed ({})", finishes, e.getClass().getSimpleName());
            noteNoTask(hop, tenant, ReaderCauses.NOT_SAVED);
        }
    }

    /**
     * Whether an answer of the person's lets a turn go on with this request, while the request may still run (not
     * stopped, not ended by a newer message, and before its time is up): they confirmed its plan and no step has gone on
     * with it yet (build order step 114), or they added a value to it that no turn has gone on with yet (step 115).
     */
    private boolean answeredToGoOnWith(Hop hop, String tenant, Optional<TaskRef> request, Instant now) {
        GoOnWithAdded g = goOnWithAdded;
        return request.flatMap(r -> taskStore.findInTenant(tenant, r.id()))
                .filter(t -> TaskStore.ACTIVE.equals(t.status()) && now.getEpochSecond() < t.envelope().exp())
                .filter(t -> t.plan().confirmed() && !t.plan().going() || g != null && g.ready(t, hop.runId(), now))
                .isPresent();
    }

    /**
     * Build order step 19: notes on the turn's run why the message got no request, so the person is told the real
     * reason (an On step's note only) and admins can count the per-person limit's hits. Never throws.
     */
    private void noteNoTask(Hop hop, String tenant, String cause) {
        RunService r = runs;
        if (r != null) {
            r.noteNoTask(hop, tenant, cause, Instant.now());
        }
    }

    /**
     * Links the turn's task to the turn's run before the step uses it (M0b). False, with the outcome set, when the
     * step can't use the task: its request already ran a step with task checks off (the task is stopped then), or the
     * link couldn't be read or written. A step without a run uses the task as before runs.
     */
    private boolean linked(Hop hop, TaskRef ref, String turnId) {
        RunService r = runs;
        if (r == null) {
            return true;
        }
        RunService.TaskLink link = r.linkTask(hop, ref.id(), Instant.now());
        switch (link) {
            case OFF_SEEN -> {
                hop.markRunOffSeen();
                hop.setWordsOutcome(new WordsOutcome(WordsOutcome.Outcome.STARTED_OFF, null, ref.id()));
                log.info("Front door: turn {} already ran a step with task checks off; task {} stopped", turnId,
                        ref.id());
                return false;
            }
            case FAILED -> {
                hop.setWordsOutcome(new WordsOutcome(WordsOutcome.Outcome.STORE_ERROR, "the request's run couldn't "
                        + "be linked", ref.id()));
                log.warn("Front door: turn {}'s task {} couldn't be linked to its run; no task", turnId, ref.id());
                return false;
            }
            default -> {
                return true;
            }
        }
    }

    /**
     * Records the task just captured, under this step's trace and correlation id, for the dashboard's task card
     * (piece 13). Read back from the store and verified first, so the record shows exactly what was stored. Only its
     * safe summary: never the person's words, offsets, capture internals, the owner's email or a recipient's address.
     * Never throws.
     */
    private void recordCaptured(Hop hop, String tenant, String sub, String idp, String azp, String turnId) {
        GatewayAuditService a = audit;
        IntentFactsService f = facts;
        if (a == null || f == null) {
            return;
        }
        try {
            Optional<StoredTask> stored = taskStore.findOwnTurn(tenant, sub, idp, azp, turnId);
            if (stored.isEmpty()) {
                return;
            }
            StoredTask t = stored.get();
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("taskId", t.id().toString());
            DoorKinds kinds = f.kindsFor(tenant, t.envelope());
            DoorLimits limits = DoorLimits.orGateway(f.limitsFor(tenant, t.envelope()), properties);
            payload.putAll(TaskSummary.of(t.envelope().task(), t.envelope().owner().email(), t.envelope().iat(),
                    t.envelope().exp(), kinds, TaskSummary.LISTED_MOST, limits.openRoom()));
            TaskSummary.namePlan(payload, t.envelope().task().plan(), t.plan()); // build order step 114
            payload.put("allowance", f.allowanceFor(t.envelope().task(), null, kinds, limits));
            a.auditIntentTaskCreated(tenant, hop.traceId(), MDC.get("correlationId"), null,
                    hop.capabilityType() == CapabilityType.SKILL ? "A2A" : "MCP", payload, LocalDateTime.now());
        } catch (RuntimeException e) {
            log.warn("Front door: couldn't record the captured task ({})", e.getClass().getSimpleName());
        }
    }

    /**
     * Carries the person's task from the caller's token onto this call, when the token is one the gateway issued
     * (piece 6). The reference is read only from such a token, only in exactly the {@code {id, s256}} shape, and only
     * when the token was issued for this call's tenant (the tenant the next token is minted under). Records what it
     * found; never throws. Logs only the task id of a well-formed reference and tenant names, never the value of a
     * reference it couldn't trust. A wrong fingerprint is caught later, by the task check.
     */
    private void readSeal(Hop hop, String tenant) {
        try {
            RequestAttributes attrs = hop.requestContext() != null ? hop.requestContext().attributes() : null;
            String iss = attrs != null ? str(attrs.get(RequestAttributeKeys.IDP_ISSUER)) : null;
            Map<?, ?> raw = attrs != null && attrs.get(RequestAttributeKeys.RAW_JWT_CLAIMS) instanceof Map<?, ?> m
                    ? m : null;
            boolean claimed = raw != null && raw.containsKey(TaskRefClaim.NAME);

            if (iss == null || !stsJwtDecoder.handles(iss)) {
                if (claimed) {
                    hop.setSealOutcome(SealOutcome.of(SealOutcome.Outcome.FOREIGN, "on a token the gateway didn't issue"));
                    log.warn("Seal: a task reference on '{}' came on a token the gateway didn't issue; ignored",
                            hop.publicName());
                } else {
                    hop.setSealOutcome(SealOutcome.of(SealOutcome.Outcome.NONE, null));
                }
                return;
            }
            if (!claimed) {
                hop.setSealOutcome(SealOutcome.of(SealOutcome.Outcome.MISSING, "the gateway's token carries no task"));
                log.info("Seal: the gateway's token on '{}' carries no task", hop.publicName());
                return;
            }
            Optional<TaskRefClaim.Value> sealed = TaskRefClaim.fromClaim(raw.get(TaskRefClaim.NAME));
            if (sealed.isEmpty()) {
                hop.setSealOutcome(SealOutcome.of(SealOutcome.Outcome.MALFORMED, "not exactly {id, s256}"));
                log.warn("Seal: the task reference in the gateway's token on '{}' isn't well-formed; not carried",
                        hop.publicName());
                return;
            }
            UUID taskId = sealed.get().id();
            Object tokenTenant = raw.get("ws_tenant");
            if (tenant == null || !tenant.equals(tokenTenant)) {
                hop.setSealOutcome(new SealOutcome(SealOutcome.Outcome.WRONG_TENANT, "issued for another tenant", taskId));
                log.warn("Seal: task {} on '{}' was sealed for tenant '{}' but this call is for '{}'; not carried",
                        taskId, hop.publicName(), tokenTenant instanceof String s ? s : "(none)",
                        tenant != null ? tenant : "(none)");
                return;
            }
            hop.setTaskRef(new TaskRef(taskId, sealed.get().s256()));
            hop.setSealOutcome(new SealOutcome(SealOutcome.Outcome.CARRIED, null, taskId));
            hop.setCarriedToken(carriedToken(raw));
            log.info("Seal: task {} carried on '{}'", taskId, hop.publicName());
            readApproval(hop, raw.get(ApprovalClaim.NAME));
            readHanded(hop, raw.containsKey(HandedClaim.NAME), raw.get(HandedClaim.NAME));
        } catch (RuntimeException e) {
            hop.setSealOutcome(SealOutcome.of(SealOutcome.Outcome.MALFORMED, e.getClass().getSimpleName()));
            log.warn("Seal: could not read the task from the caller's token ({})", e.getClass().getSimpleName());
        }
    }

    /**
     * Build order step 89: the approval a step's token carries when an approved run caused the step (the other agent's
     * own steps, after the person approved work handed to it). Read only here, from the gateway's own token, after the
     * task it was sealed with is carried, and only in exactly its shape. One that isn't well-formed can only come from
     * a bug: it is left out, and the step is then checked as any other step of the request, which never widens it.
     */
    private static void readApproval(Hop hop, Object claim) {
        if (claim == null) {
            return;
        }
        Optional<ApprovalClaim.Value> approval = ApprovalClaim.fromClaim(claim);
        if (approval.isEmpty()) {
            log.warn("Seal: the approval in the gateway's token on '{}' isn't well-formed; not carried",
                    hop.publicName());
            return;
        }
        hop.setCarriedApproval(approval.get());
        log.info("Seal: approved run {} carried on '{}'", approval.get().ref(), hop.publicName());
    }

    /**
     * Build order step 90: what the work handed to a step's agent carries of the request's values, when its token is
     * one the gateway issued for a handover. Read only here, after the task it was sealed with is carried. One that
     * isn't exactly its shape can only come from a bug: it carries nothing, so the agent may only read, which never
     * widens what it may do.
     */
    private static void readHanded(Hop hop, boolean present, Object claim) {
        if (!present) {
            return;
        }
        Optional<HandedClaim.Value> handed = HandedClaim.fromClaim(claim);
        if (handed.isEmpty()) {
            log.warn("Seal: what was handed on in the gateway's token on '{}' isn't well-formed; it may only read",
                    hop.publicName());
        }
        hop.setHandedIn(handed.orElse(HandedClaim.Value.READS_ONLY));
    }

    /**
     * Build order step 73: the agent a gateway token is bound to, its id and when it was issued, for the rule that an
     * agent can't pick between the person's live requests. Null for a token bound to no agent.
     */
    static CarriedToken carriedToken(Map<?, ?> raw) {
        if (raw == null || !(raw.get("cnf") instanceof Map<?, ?> cnf)
                || !(cnf.get("workload_id") instanceof String agent) || agent.isBlank()) {
            return null;
        }
        String jti = raw.get("jti") instanceof String j && !j.isBlank() ? j : null;
        return new CarriedToken(agent, jti, instant(raw.get("iat")));
    }

    /** A token time as the sign-in reader left it: an instant, a date, or seconds since 1970; null otherwise. */
    private static Instant instant(Object value) {
        if (value instanceof Instant i) {
            return i;
        }
        if (value instanceof java.util.Date d) {
            return d.toInstant();
        }
        if (value instanceof Number n) {
            return Instant.ofEpochSecond(n.longValue());
        }
        return null;
    }

    /**
     * Null when this call is a front door's own sign-in: an app that is a door of the call's tenant taking the person's
     * words (build order step 44; the console is the default one). Otherwise why it isn't (no words in the reason).
     * With no tenant yet, only the default door counts here, so such a call is then told it has no tenant.
     */
    private String notFrontDoor(RequestAttributes attrs, ActChain actChain, String tenant) {
        DoorRegistry d = doors;
        String console = properties.getFrontDoorAzp();
        Predicate<String> words = d == null || tenant == null || tenant.isBlank()
                ? azp -> azp != null && azp.equals(console)
                : azp -> d.takesWords(tenant, azp);
        return FrontDoorTokens.whyNot(attrs, actChain, words, stsJwtDecoder::handles);
    }

    /** The id of the door record the words came through (build order step 65), or null when no door is known. */
    private String doorId(String tenant, String azp) {
        DoorRegistry d = doors;
        if (d == null) {
            return null;
        }
        try {
            return d.door(tenant, azp).map(x -> x.id() == null ? null : x.id().toString()).orElse(null);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String str(Object value) {
        return value instanceof String s && !s.isBlank() ? s : null;
    }
}
