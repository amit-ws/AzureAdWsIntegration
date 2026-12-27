package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.service.RecordNotSavedException;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKinds;
import com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingKey;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingRenderer;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.PlanReader;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.door.NewerMessage;
import com.ws.wsAgenticSecurityGateway.intent.limit.DoorLimits;
import com.ws.wsAgenticSecurityGateway.intent.limit.RequestLimits;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanAnswer;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRead;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.HopOrchestrator;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ApprovedCall;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ApprovedRun;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

/**
 * The person's answers to held actions (intent-authZ MVP, piece 9): the approvals list, an action's status, and
 * Approve, Decline, Continue and Stop. Only ever called for a person {@link ApprovalGuard} let through.
 *
 * <p>Every answer acts only on a hold that verifies (its seal, its encrypted copies) and belongs to this person and
 * tenant; any other id gets the same "not found", so a hold's existence is never revealed. A refused answer changes
 * nothing: the action keeps waiting until it's answered or expires. An approved call is re-checked from scratch before
 * it runs ({@link HopOrchestrator#runApproved}), claimed by one answer only, and finished whatever happens, so it runs at
 * most once. Its result goes back to the person only (never stored, never sent to an agent).
 *
 * <p>Continue answers the "over its allowance, continue?" question: it grants another allowance, and runs the call that
 * went over when one is waiting with it (if that call can no longer run, the question is still answered). Stop ends the
 * request: nothing more runs for it, and its waiting actions are withdrawn.
 *
 * <p>Confirm answers a request's plan (build order step 114): what the person filled in is read as their message is, and
 * the request goes on as they confirmed it, once they go on in their chat. Not now ends the request.
 *
 * <p>It never logs or records argument values, what the person typed, results, rule ids or the person's words.
 */
@Slf4j
@Service
public class ApprovalService {

    static final int MAX_LIST = 50;
    static final int MAX_RESULT_CHARS = 65536;
    static final int MAX_RETYPED = 320;
    static final int RETRY_AFTER_SECONDS = 5;

    static final String NOT_FOUND = "This approval wasn't found.";
    static final String EXPIRED = "This approval expired, so it won't run.";
    static final String BUSY = "This request is busy right now. Nothing was changed; try again in a moment.";
    static final String STOPPED = "This request was stopped, so this won't run.";
    /** A card withdrawn because its request took a step while task checks were off (M0b). */
    public static final String WITHDRAWN_OFF = "This approval was withdrawn because task checks were switched off. Send your "
            + "message again if you still want this.";
    static final String NOT_CHECKED = "This request can't be checked any more, so nothing was changed.";
    static final String USE_CONTINUE = "Answer this one with Continue or Stop.";
    static final String USE_APPROVE = "Answer this one with Approve or Decline.";
    static final String USE_DECLINE = "Use Decline for this one.";
    static final String DECLINED = "Declined. It won't run.";
    // Build order step 69: values to add.
    static final String USE_ADD = "Answer this one with Add or Don't add.";
    static final String NOT_ADDED = "Not added. It won't be used in this request.";
    static final String ADDED = "Added to your request.";
    /** Build order step 70: an Add refused because the request's record of answers doesn't check out. */
    static final String ADD_RECORD_CHANGED = "This request's record of the values you added or chose not to add "
            + "couldn't be verified, so nothing more can be added to it. Send your message again to start a new "
            + "request.";
    /** After Continue (build order step 52: in the words of the person's app, "more steps" when it has none). */
    static final String CONTINUED = "Continued: more %s are allowed for this request.";
    /** "Recent" on the approvals page (piece 13): answered or ended actions of the last day, newest first. */
    static final int MAX_RECENT = 20;
    static final java.time.Duration RECENT_WINDOW = java.time.Duration.ofHours(24);
    static final String STOPPED_NOW = "Stopped. Nothing more will run for this request.";
    /** Stop's reply outside On: the waiting actions are withdrawn, but steps aren't checked, so they still run. */
    static final String STOPPED_CHECKS_OFF = "Stopped. Its waiting actions were withdrawn. Task checks are off right "
            + "now, so other steps the assistant takes for this request still run.";
    static final String RUN_FAILED_BEFORE_SENDING = "Approved, but not sent: the run failed before sending.";
    static final String RUN_NO_CLEAR_ANSWER = "No clear answer from the service: it may or may not have run.";

    private static final ObjectMapper READER = new ObjectMapper();

    private final HoldStore store;
    private final HoldService holds;
    private final TaskStore tasks;
    private final TaskStateRegistry states;
    private final HopOrchestrator orchestrator;
    private final GatewayAuditService audit;
    private final IntentProperties properties;
    private final ToolLabelCatalog labels;

    /** A reply: the HTTP status, the body, and the Retry-After seconds (or null). */
    public record Reply(int status, Map<String, Object> body, Integer retryAfter) {
    }

    /** A verified hold that belongs to the person asking. */
    record Owned(HoldCheck check, StoredHold hold, HoldEnvelope env) {
    }

    /**
     * What running the hold's call needs, from its verified copies, or why it can't run from here.
     *
     * @param label the label the step was checked with, which applies now exactly as then (null when none did then and
     *              none does now): the run is decided with this one (build order step 35)
     * @param peer  build order step 88: the other agent's task a stopped-partway handover continues, or null
     */
    record Prepared(Map<String, Object> args, PolicyEvaluationRequest request, ActChain chain, UUID agentId,
                    StoredLabel label, String cannot, CapabilityResult.Interruption peer) {
        Prepared(Map<String, Object> args, PolicyEvaluationRequest request, ActChain chain, UUID agentId,
                 StoredLabel label, String cannot) {
            this(args, request, chain, agentId, label, cannot, null);
        }

        static Prepared cannot(String why) {
            return new Prepared(null, null, null, null, null, why);
        }

        /**
         * Build order step 88: the run of a stopped-partway handover: the person's reply is the message, checked by
         * the rules as the handover's message is, and it goes to the other agent's task as its next message.
         */
        Prepared replying(String reply) {
            Map<String, Object> continued = new LinkedHashMap<>(args);
            continued.put(HANDOVER_INPUT, reply);
            request.setArguments(continued);
            return new Prepared(java.util.Collections.unmodifiableMap(continued), request, chain, agentId, label,
                    cannot, peer);
        }
    }

    /** The input that carries a handover's message to the other agent. */
    static final String HANDOVER_INPUT = "input";

    /** Build order step 88: the longest reply the person may send to another agent that stopped partway. */
    static final int MAX_REPLY = 2000;

    /** Build order step 88: what the person is told when the reply their stopped-partway card asks for is missing. */
    static final String REPLY_NEEDED = "Type your reply to the other assistant first. Nothing was sent.";

    /** Build order step 88: what the person is told when that reply is too long or can't be sent as it is. */
    static final String REPLY_TOO_LONG = "Your reply can be at most 2,000 characters, as plain text. Nothing was sent.";

    /** The label that applies to a held tool now if it is the one the step was checked with, or why not. */
    record LabelNow(StoredLabel label, String cannot) {
    }

    static final String HELD_BEFORE_VERSIONS = "This action was held before the gateway recorded which review of a "
            + "tool each request is checked with, so it can't be run from here.";
    static final String REVIEW_CHANGED = "The review of this action's tool changed after it was held, so it can't be "
            + "run from here.";
    static final String REVIEW_UNREADABLE = "The review of this action's tool can't be checked right now, so it "
            + "can't be run from here.";

    /** How a run went: the claim, the run, and (once claimed) the status the hold was finished with. */
    record Ran(HoldService.Claim claim, ApprovedRun run, HoldStatus finished) {
    }

    /** Where a card's plain words come from (engine plan step 16). */
    private record CardWords(TaskViewService views, ToolLabelCatalog labels, GatewayAgentRepository agents) {
    }

    public ApprovalService(HoldStore store, HoldService holds, TaskStore tasks, TaskStateRegistry states,
                           HopOrchestrator orchestrator, GatewayAuditService audit, IntentProperties properties,
                           ToolLabelCatalog labels) {
        this.store = store;
        this.holds = holds;
        this.tasks = tasks;
        this.states = states;
        this.orchestrator = orchestrator;
        this.audit = audit;
        this.properties = properties;
        this.labels = labels;
    }

    private volatile IntentModeSource modes;
    /** The doors (build order step 44): which app answers which door's approvals. */
    private volatile DoorRegistry doors;

    @Autowired(required = false)
    public void setDoorRegistry(DoorRegistry doors) {
        this.doors = doors;
    }

    /**
     * Build order step 101: requests' money totals. A card's step keeps its money counted while the card waits; when
     * the card ends without the step being sent (declined, or approved but not sent), the money goes back.
     */
    private volatile com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals moneyTotals;

    @Autowired(required = false)
    public void setMoneyTotals(com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals moneyTotals) {
        this.moneyTotals = moneyTotals;
    }

    /** Build order step 101: gives back the money a card's step kept counted. Never throws. */
    private void releaseCardMoney(UUID holdId, Instant now) {
        com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals totals = moneyTotals;
        if (totals == null || holdId == null) {
            return;
        }
        try {
            totals.releaseHold(holdId, now);
        } catch (RuntimeException e) {
            log.warn("Intent approval: the money card {} kept counted couldn't be given back ({}); it counts until "
                    + "its time ends", holdId, e.getClass().getSimpleName());
        }
    }
    private volatile RunStore runs;

    @Autowired(required = false)
    public void setIntentModeSource(IntentModeSource modes) {
        this.modes = modes;
    }

    private volatile CardWords words;
    /** The words of the app each person answers in (build order step 52): neutral until it is set. */
    private volatile WordingRenderer wording = WordingRenderer.NEUTRAL;

    /** The kinds of value of the door each request came through (build order step 61): none until it is set. */
    private volatile ValueKinds kinds = ValueKinds.NONE;

    /** Where the kinds of value come from: the config pack of the door each request came through. */
    @Autowired(required = false)
    public void setKinds(ValueKinds kinds) {
        this.kinds = kinds != null ? kinds : ValueKinds.NONE;
    }

    /** The request limits of each door (build order step 62): the gateway's own until it is set. */
    private volatile RequestLimits limits;

    /** Where a confirmed plan's time comes from (build order step 114): the pack of the door its request came through. */
    @Autowired(required = false)
    public void setLimits(RequestLimits limits) {
        this.limits = limits;
    }

    /** The limits of the door a request came through, as they are in force now. */
    private DoorLimits limitsOf(TaskEnvelope task) {
        RequestLimits l = limits;
        return (l != null ? l : RequestLimits.gateway(properties)).forApp(task.tenant(),
                task.owner() != null ? task.owner().azp() : null);
    }

    /** The kinds of value of the door a request came through, as they are in force now. */
    private DoorKinds kindsOf(TaskEnvelope task) {
        return task == null ? DoorKinds.NONE
                : kinds.forApp(task.tenant(), task.owner() != null ? task.owner().azp() : null);
    }

    /**
     * The kinds of value a card's values are read by (build order step 61): those of its request's door once the
     * request is verified; otherwise those of the app the person answers in, the one door known for sure, so a card
     * never says more than its verified parts do.
     */
    private DoorKinds cardKinds(TaskEnvelope task, String tenant, String personApp) {
        return task != null ? kindsOf(task) : kinds.forApp(tenant, personApp);
    }

    /**
     * Where the cards' and answers' words come from: the config pack of the door each card's request came through.
     */
    @Autowired(required = false)
    public void setWording(WordingRenderer wording) {
        this.wording = wording != null ? wording : WordingRenderer.NEUTRAL;
    }

    /**
     * The words a card and the answers about it are read in (build order step 52): the config pack of the door its
     * request came through, so a card reads the same in every app that answers it, whichever doors that app serves.
     * When the card's door can't be read, the app the person answers in.
     */
    private Wording wordsOf(ApprovalGuard.Person p, Owned o) {
        String door = cardDoor(o);
        return wording.forDoor(o.env().tenant(), door != null ? door : appOf(p));
    }

    /** As {@link #wordsOf(ApprovalGuard.Person, Owned)}, read once for each request in a list. */
    private Wording wordsOf(ApprovalGuard.Person p, Owned o, Map<UUID, Wording> byTask) {
        UUID task = o.hold().taskId();
        if (task == null) {
            return wordsOf(p, o);
        }
        Wording w = byTask.get(task);
        if (w == null) {
            w = wordsOf(p, o);
            byTask.put(task, w);
        }
        return w;
    }

    /** "Continued: more ... are allowed for this request.", in the person's words. */
    static String continued(Wording w) {
        return String.format(CONTINUED, w.calls());
    }

    /**
     * Where a card's plain words come from (engine plan step 16): the request the action belongs to, the label that
     * names its values, and the assistant that asked. Absent in unit tests, whose cards then carry none of them.
     */
    @Autowired(required = false)
    public void setCardWords(TaskViewService views, ToolLabelCatalog labels, GatewayAgentRepository agents) {
        this.words = new CardWords(views, labels, agents);
    }

    /** Where runs are kept (M0b): a card's records name its request's run. Absent in unit tests. */
    @Autowired(required = false)
    public void setRunStore(RunStore runs) {
        this.runs = runs;
    }

    /** Build order step 71: where approved calls' results are kept for finishing the answer. Absent in unit tests. */
    private volatile RequestResultStore results;

    @Autowired(required = false)
    public void setResultStore(RequestResultStore results) {
        this.results = results;
    }

    /** The run of the request a card belongs to, for its records; null when it isn't known. Never throws. */
    private UUID runOf(Owned o) {
        RunStore r = runs;
        if (r == null || o == null) {
            return null;
        }
        try {
            return r.runIdForTask(o.env().tenant(), o.hold().taskId()).orElse(null);
        } catch (RuntimeException e) {
            log.warn("Intent approval: couldn't read the run of hold {} ({})", o.hold().id(),
                    e.getClass().getSimpleName());
            return null;
        }
    }

    /**
     * Whether a tenant's steps are checked right now (On): read when asked, never cached, so a switch shows at once.
     * On when no state can be read: the safe reading, and the reply that was always given before states existed.
     */
    boolean checksOn(String tenant) {
        return checksOn(tenant, null);
    }

    /** As above, for a door's steps (build order step 44): the door's own setting, else the tenant's. */
    boolean checksOn(String tenant, String door) {
        IntentModeSource source = modes;
        if (source == null) {
            return true;
        }
        try {
            IntentMode mode = source.modeFor(tenant, door).mode();
            return mode == null || mode.enforces();
        } catch (RuntimeException e) {
            log.warn("Intent approval: the intent state couldn't be read ({})", e.getClass().getSimpleName());
            return true;
        }
    }

    // ── Reading ──────────────────────────────────────────────────────────────────────────────────────────

    /** The person's waiting actions, oldest first (at most 50), and how long their sign-in still allows answers. */
    public Reply list(ApprovalGuard.Person p, Instant now) {
        List<Map<String, Object>> cards = new ArrayList<>();
        Map<String, String> agentNames = new HashMap<>(); // each assistant looked up once per list
        Map<UUID, Wording> words = new HashMap<>(); // each request's door words read once per list
        // Build order step 69: a request's values to add share one card, where its first value waits.
        List<Object> listed = new ArrayList<>(); // a card's hold, or a request's id for its "Add these?" card
        Map<UUID, List<Owned>> adds = new LinkedHashMap<>();
        for (StoredHold row : store.pendingForOwner(p.tenant(), p.sub(), now)) {
            Owned o = owned(p, store.verify(row.id()));
            if (o == null || !o.hold().pendingAt(now) || !answeredHere(p, o)) {
                continue;
            }
            if (o.hold().kind() == HoldKind.ADD) {
                List<Owned> group = adds.get(o.hold().taskId());
                if (group == null) {
                    if (listed.size() >= MAX_LIST) {
                        continue;
                    }
                    group = new ArrayList<>();
                    adds.put(o.hold().taskId(), group);
                    listed.add(o.hold().taskId());
                }
                group.add(o);
            } else if (listed.size() < MAX_LIST) {
                listed.add(o);
            }
        }
        for (Object item : listed) {
            if (item instanceof Owned o) {
                cards.add(o.hold().kind() == HoldKind.PLAN ? planCard(o, now, agentNames, wordsOf(p, o, words))
                        : card(o, now, agentNames, wordsOf(p, o, words), appOf(p)));
            } else {
                List<Owned> group = adds.get((UUID) item);
                cards.add(addCard(group, now, agentNames, wordsOf(p, group.get(0), words)));
            }
        }
        Map<String, Object> signIn = new LinkedHashMap<>();
        signIn.put("maxAgeSeconds", maxLoginAgeSeconds());
        signIn.put("signedInSecondsAgo", ApprovalGuard.signedInSecondsAgo(p, now));
        signIn.put("neededFor", ApprovalGuard.RECENT_SIGN_IN_FOR); // the answers that need the recent sign-in
        Map<String, Object> body = new LinkedHashMap<>();
        // Whether the person's tenant is On, read on every list, so the console follows a switch without a new
        // sign-in. Waiting cards are listed in every state: a card can outlive a switch to Off.
        body.put("intent", checksOn(p.tenant(), appOf(p)) ? "on" : "off");
        // What a new message does while an answer to an earlier one runs at the person's door (build order step 73),
        // read on every list too, so the app follows a change without a new sign-in.
        body.put("newerMessage", newerMessage(p.tenant(), appOf(p)).wire());
        body.put("signIn", signIn);
        body.put("approvals", cards);
        body.put("recent", recent(p, now));
        return ok(body);
    }

    /**
     * The person's actions that were answered or ended in the last day, newest first, at most 20 (piece 13): what
     * happened to each, never its values or result. Each one is verified and must be the person's own.
     */
    private List<Map<String, Object>> recent(ApprovalGuard.Person p, Instant now) {
        List<Map<String, Object>> out = new ArrayList<>();
        Map<UUID, Wording> words = new HashMap<>(); // each request's door words read once per list
        try {
            for (StoredHold row : store.recentForOwner(p.tenant(), p.sub(), now.minus(RECENT_WINDOW))) {
                if (out.size() >= MAX_RECENT) {
                    break;
                }
                Owned o = owned(p, store.verify(row.id()));
                if (o == null || o.hold().pendingAt(now) || !answeredHere(p, o)) {
                    continue;
                }
                Map<String, Object> tool = new LinkedHashMap<>();
                tool.put("service", o.env().capability().server());
                tool.put("action", o.env().capability().original());
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("id", o.hold().id().toString());
                item.put("ref", ref(o.hold().id()));
                item.put("kind", kindWord(o.hold().kind()));
                Wording w = wordsOf(p, o, words);
                item.put("title", title(o.hold().card(), w, typeOf(o.env())));
                item.put("step", stepWord(o.env())); // build order step 88: what kind of step it is
                if (o.hold().kind() == HoldKind.ADD) {
                    item.put("value", shownOf(o.check())); // build order step 69: the value, only to its owner
                }
                item.put("tool", tool);
                item.put("status", statusWord(o.hold(), now));
                item.put("message", statusMessage(o, now, w));
                // Build order step 53: the label and its meaning every screen shows, and who asked.
                item.put("label", label(o, now, w));
                item.put("meaning", meaning(o, now, w));
                item.put("ruleKind", ruleKind(o.env()));
                if (withdrawn(o.hold())) {
                    item.put("withdrawn", true);
                }
                String by = withdrawnBy(o.hold());
                if (by != null) {
                    item.put("withdrawnBy", by);
                }
                item.put("heldAt", Instant.ofEpochSecond(o.env().iat()).toString());
                out.add(item);
            }
        } catch (RuntimeException e) {
            log.warn("Approvals: couldn't list recent answers ({})", e.getClass().getSimpleName());
        }
        return out;
    }

    /** Where one of the person's actions is now (for a page whose answer got lost). Never values or results. */
    public Reply status(ApprovalGuard.Person p, String id, Instant now) {
        Owned o = owned(p, id);
        if (o == null) {
            return error(404, NOT_FOUND);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", o.hold().id().toString());
        body.put("ref", ref(o.hold().id()));
        body.put("kind", kindWord(o.hold().kind()));
        if (o.hold().kind() == HoldKind.ADD) {
            body.put("value", shownOf(o.check()));
        }
        body.put("status", statusWord(o.hold(), now));
        body.put("message", statusMessage(o, now, wordsOf(p, o)));
        if (withdrawn(o.hold())) {
            body.put("withdrawn", true);
        }
        String by = withdrawnBy(o.hold());
        if (by != null) {
            body.put("withdrawnBy", by);
        }
        // Build order step 113: the one they meant instead, for their app to offer asking again with it.
        String meant = o.hold().pickedOther() >= 0 ? EarlierCard.meant(o.hold(), requestOf(o, now)) : null;
        if (meant != null) {
            body.put("askAgain", meant);
        }
        return ok(body);
    }

    // ── Answers ──────────────────────────────────────────────────────────────────────────────────────────

    /** Approve a held action: re-checked, then run once. */
    public Reply approve(ApprovalGuard.Person p, String id, String retyped, Instant now) {
        return approve(p, id, retyped, List.of(), now);
    }

    /**
     * Approve a held action, with each value its card asks the person to type again (build order step 87), in the
     * card's order: it runs once only when every one matches.
     */
    public Reply approve(ApprovalGuard.Person p, String id, String retyped, List<String> retypedValues, Instant now) {
        return approve(p, id, retyped, retypedValues, null, now);
    }

    /**
     * Approve a held action, with the values its card asks the person to type again and, for work handed to another
     * agent that stopped partway (build order step 88), the person's reply, which goes to it as the next message on
     * the same task.
     */
    public Reply approve(ApprovalGuard.Person p, String id, String retyped, List<String> retypedValues, String reply,
                         Instant now) {
        return approve(p, id, retyped, retypedValues, reply, null, now);
    }

    /**
     * Approve a held action, with what the person picked when its card asks which of their earlier values they mean
     * (build order step 113): it runs only when that is the one the held step uses. Another one closes the card, as
     * saying no does, and nothing runs.
     */
    public Reply approve(ApprovalGuard.Person p, String id, String retyped, List<String> retypedValues, String reply,
                         String picked, Instant now) {
        return approve(p, id, retyped, retypedValues, reply, picked, null, now);
    }

    /**
     * Approve a held action, or confirm a request's plan with what the person filled in on its card (build order step
     * 114): one entry for each of its steps, in order; null for any other card.
     */
    public Reply approve(ApprovalGuard.Person p, String id, String retyped, List<String> retypedValues, String reply,
                         String picked, List<PlanReader.Given> plan, Instant now) {
        String answer = "APPROVE";
        Owned o = owned(p, id);
        if (o == null) {
            return refused(p, null, answer, 404, "NOT_FOUND", NOT_FOUND);
        }
        if (o.hold().kind() == HoldKind.ADD) {
            return approveAdd(p, o, now);
        }
        if (o.hold().kind() == HoldKind.PLAN) {
            return confirmPlan(p, o, plan, now);
        }
        if (o.hold().kind() == HoldKind.CALL && o.hold().card() == HoldCard.ANSWER_HELD) {
            return release(p, o, now); // build order step 98: nothing runs; the kept answer is released
        }
        if (o.hold().kind() != HoldKind.CALL) {
            return refusedWaiting(p, o, answer, 409, "WRONG_ANSWER", USE_CONTINUE);
        }
        Reply notWaiting = notWaiting(p, o, answer, now);
        if (notWaiting != null) {
            return notWaiting;
        }
        Prepared r = prepare(o);
        if (r.cannot() != null) {
            return refusedWaiting(p, o, answer, 409, "CANNOT_RUN", r.cannot() + " You can decline it.");
        }
        // Build order step 72: an exact action stays answerable after the person's newer message ended its request.
        TaskCheck t = tasks.check(o.hold().taskId(), o.env().task().s256(), o.env().owner().sub(),
                o.env().owner().idp(), o.env().tenant(), now, TaskStore.Use.APPROVED_EXACT_ACTION, null);
        Reply ended = requestEnded(p, o, answer, t, now);
        if (ended != null) {
            return ended;
        }
        Reply pick = pick(p, o, answer, picked, t.task().envelope(), now);
        if (pick != null) {
            return pick;
        }
        Reply retype = retype(p, o, answer, r, retyped, t.task().envelope());
        if (retype != null) {
            return retype;
        }
        Reply typedAgain = retypeValues(p, o, answer, retypedValues, t.task().envelope());
        if (typedAgain != null) {
            return typedAgain;
        }
        if (r.peer() != null) {
            String sent = replyOf(reply);
            if (sent == null) {
                return refusedWaiting(p, o, answer, 422, reply == null || reply.isBlank() ? "REPLY_NEEDED"
                        : "REPLY_INVALID", reply == null || reply.isBlank() ? REPLY_NEEDED : REPLY_TOO_LONG);
            }
            r = r.replying(sent);
        }
        Ran ran = runHeld(p, o, r, t, answer, needsRetype(o.env()) || !o.env().retypes().isEmpty());
        if (ran.claim() == HoldService.Claim.WON) {
            Map<String, Object> body = runBody(ran);
            body.put("ref", ref(o.hold().id()));
            return ok(body);
        }
        return notRunReply(p, o, answer, ran, now);
    }

    /**
     * Build order step 88: the person's reply as it is sent: trimmed, at most {@link #MAX_REPLY} characters, plain text
     * (line breaks and tabs allowed, no other control characters); null when there is none or it can't be sent.
     */
    static String replyOf(String reply) {
        if (reply == null) {
            return null;
        }
        String r = reply.strip().replace("\r\n", "\n");
        if (r.isEmpty() || r.length() > MAX_REPLY) {
            return null;
        }
        for (int i = 0; i < r.length(); i++) {
            char c = r.charAt(i);
            if (Character.isISOControl(c) && c != '\n' && c != '\t') {
                return null;
            }
        }
        return r;
    }

    /** What the person is told when a value their card asks them to type again is missing (build order step 87). */
    static final String RETYPE_EACH = "Type each value this step passes on to confirm it.";

    /**
     * Build order step 87: each value the card asks the person to type again, in its order, read the way the held
     * step's values were read and checked against the fingerprint the hold sealed for it. Nothing runs unless every
     * one matches; the values themselves were never kept.
     */
    private Reply retypeValues(ApprovalGuard.Person p, Owned o, String answer, List<String> typed, TaskEnvelope task) {
        List<HoldEnvelope.Retype> asked = o.env().retypes();
        if (asked.isEmpty()) {
            return null;
        }
        List<String> given = typed == null ? List.of() : typed;
        if (given.size() != asked.size() || given.stream().anyMatch(v -> v == null || v.isBlank())) {
            return refusedWaiting(p, o, answer, 422, "RETYPE_NEEDED", RETYPE_EACH);
        }
        DoorKinds k = kindsOf(task);
        MessageScanner scanner = scanner();
        for (int i = 0; i < asked.size(); i++) {
            HoldEnvelope.Retype want = asked.get(i);
            String v = given.get(i);
            String key = v.length() > MAX_RETYPED ? null : scanner.typedKey(want.kind(), v, k);
            if (key == null || !store.retypeMatches(o.check(), i, key)) {
                return refusedWaiting(p, o, answer, 422, "RETYPE_MISMATCH", "That doesn't match "
                        + MessageScanner.the(want.words()) + " in this step. Nothing was run.");
            }
        }
        return null;
    }

    /** Reads what the person types again the way the held step's values were read (build order step 87). */
    private MessageScanner scanner() {
        IntentProperties p = properties;
        return new MessageScanner(0, p != null && p.getCapture() != null ? p.getCapture().baseCurrencyOrNull() : null);
    }

    /**
     * Build order step 113: which of their earlier values the person means, checked before anything the card asks them to
     * type again. Null to go on: the step uses none, its card asks nothing, or they picked the one the step uses. With
     * no pick, or one the card doesn't list, the card keeps waiting; another one closes it. A step whose earlier values
     * can't be read never runs: its card couldn't restate them.
     */
    private Reply pick(ApprovalGuard.Person p, Owned o, String answer, String picked, TaskEnvelope task, Instant now) {
        EarlierUse uses = o.env().earlier();
        if (uses == null) {
            return null;
        }
        List<EarlierValue> earlier = EarlierCard.valuesOf(uses, task);
        if (earlier == null) {
            return refusedWaiting(p, o, answer, 409, "CANNOT_RUN", EarlierCard.UNREADABLE + " You can decline it.");
        }
        EarlierUse.Pick ask = uses.pick();
        if (ask == null) {
            return null;
        }
        if (picked == null || picked.isBlank()) {
            return refusedWaiting(p, o, answer, 422, "PICK_NEEDED", EarlierCard.needed(ask));
        }
        int place = EarlierCard.placeOf(ask, earlier, picked, kindsOf(task));
        if (place < 0) {
            return refusedWaiting(p, o, answer, 422, "PICK_UNKNOWN", EarlierCard.PICK_UNKNOWN);
        }
        return place == ask.held() ? null : close(p, o, place, earlier, now);
    }

    /** The place of the earlier value a person who says no meant instead (step 113); -1 when they didn't say. */
    private int meantInstead(EarlierUse uses, List<EarlierValue> earlier, String picked, TaskEnvelope task) {
        if (earlier == null || uses.pick() == null) {
            return -1;
        }
        int place = EarlierCard.placeOf(uses.pick(), earlier, picked, kindsOf(task));
        return place == uses.pick().held() ? -1 : place;
    }

    /** Decline a held action: it never runs. */
    public Reply decline(ApprovalGuard.Person p, String id, Instant now) {
        return decline(p, id, null, now);
    }

    /**
     * Decline a held action, saying which of their earlier values the person meant instead of the one it uses (build
     * order step 113), so their app can offer asking again with it. Saying no always works: a value the card doesn't
     * list, or a request that can't be read, declines it all the same.
     */
    public Reply decline(ApprovalGuard.Person p, String id, String picked, Instant now) {
        String answer = "REJECT";
        Owned o = owned(p, id);
        if (o == null) {
            return refused(p, null, answer, 404, "NOT_FOUND", NOT_FOUND);
        }
        if (o.hold().kind() == HoldKind.BUDGET) {
            return refusedWaiting(p, o, answer, 409, "WRONG_ANSWER", USE_CONTINUE);
        }
        Reply notWaiting = notWaiting(p, o, answer, now);
        if (notWaiting != null) {
            return notWaiting;
        }
        if (o.hold().kind() == HoldKind.PLAN) {
            return notNow(p, o, now);
        }
        EarlierUse uses = o.env().earlier();
        TaskEnvelope task = uses != null && picked != null ? requestOf(o, now) : null;
        List<EarlierValue> earlier = EarlierCard.valuesOf(uses, task);
        return close(p, o, meantInstead(uses, earlier, picked, task), earlier, now);
    }

    /**
     * Closes a waiting card the person said no to: it never runs. {@code meant} is the place of the earlier value they
     * meant instead of the one its step uses (build order step 113), or -1.
     */
    private Reply close(ApprovalGuard.Person p, Owned o, int meant, List<EarlierValue> earlier, Instant now) {
        String answer = "REJECT";
        boolean add = o.hold().kind() == HoldKind.ADD; // build order step 69: "Don't add"
        boolean closed;
        try {
            // Build order step 70: a value left out joins its request's chain of answers as it closes.
            closed = add ? store.markNotAdded(o.check(), "not added by the person", now)
                    : store.close(o.check(), HoldStatus.REJECTED, meant >= 0 ? StoredHold.pickedOther(meant)
                    : "declined by the person", now);
        } catch (RuntimeException e) {
            log.warn("Intent approval: couldn't decline hold {} ({})", o.hold().id(), e.getClass().getSimpleName());
            return error(503, BUSY, true, true);
        }
        if (!closed) {
            return afterLost(p, o, answer, now);
        }
        releaseCardMoney(o.hold().id(), now); // build order step 101
        answeredAnyway(p, o, answer, meant >= 0 ? Map.of(PICK, PICKED_OTHER) : Map.of());
        logAnswer(null, answer, add ? "NOT_ADDED" : meant >= 0 ? "PICKED_OTHER" : "DECLINED", o);
        Map<String, Object> body = new LinkedHashMap<>();
        if (meant >= 0) {
            String value = earlier.get(meant).value();
            body.put("outcome", "picked_other");
            body.put("message", EarlierCard.another(earlier.get(o.env().earlier().pick().held()).value(), value));
            body.put("askAgain", value);
            body.put("ref", ref(o.hold().id()));
            return ok(body);
        }
        body.put("outcome", add ? "not_added" : "declined");
        body.put("message", add ? NOT_ADDED : answerHeld(o.hold()) ? NOT_GIVEN : DECLINED);
        body.put("ref", ref(o.hold().id()));
        return ok(body);
    }

    /**
     * Continue a request that went over its allowance: grants another allowance, and runs the call that went over when
     * one is waiting with the question. If that call can no longer run, the question is still answered.
     */
    public Reply continueRequest(ApprovalGuard.Person p, String id, String retyped, Instant now) {
        String answer = "CONTINUE";
        Owned o = owned(p, id);
        if (o == null) {
            return refused(p, null, answer, 404, "NOT_FOUND", NOT_FOUND);
        }
        if (o.hold().kind() != HoldKind.BUDGET) {
            return refusedWaiting(p, o, answer, 409, "WRONG_ANSWER", o.hold().kind() == HoldKind.ADD ? USE_ADD
                    : o.hold().kind() == HoldKind.PLAN ? PlanCard.USE_PLAN : USE_APPROVE);
        }
        Reply notWaiting = notWaiting(p, o, answer, now);
        if (notWaiting != null) {
            return notWaiting;
        }
        if (o.env().call() == null) {
            return continueQuestion(p, o, now);
        }
        TaskCheck t = tasks.check(o.hold().taskId(), o.env().task().s256(), o.env().owner().sub(),
                o.env().owner().idp(), o.env().tenant(), now, true);
        Reply ended = requestEnded(p, o, answer, t, now);
        if (ended != null) {
            return ended;
        }
        Prepared r = prepare(o);
        if (r.cannot() != null) {
            return continueWithoutRun(p, o, t, r.cannot(), now);
        }
        Reply retype = retype(p, o, answer, r, retyped, t.task().envelope());
        if (retype != null) {
            return retype;
        }
        Ran ran = runHeld(p, o, r, t, answer, needsRetype(o.env()));
        if (ran.claim() == HoldService.Claim.WON) {
            Map<String, Object> body = runBody(ran);
            Object ranWord = body.remove("outcome");
            body.put("outcome", "continued");
            body.put("ran", ranWord);
            body.put("message", continued(wordsOf(p, o)) + " " + body.get("message"));
            body.put("ref", ref(o.hold().id()));
            return ok(body);
        }
        if (ran.run() != null && ran.run().outcome() == ApprovedRun.Outcome.NOT_RUN && !ran.run().tryAgain()) {
            return continueWithoutRun(p, o, t, ran.run().reason(), Instant.now());
        }
        return notRunReply(p, o, answer, ran, now);
    }

    /** Stop the request: nothing more runs for it, and its waiting actions are withdrawn. Safe to repeat. */
    public Reply stop(ApprovalGuard.Person p, String id, Instant now) {
        String answer = "STOP";
        Owned o = owned(p, id);
        if (o == null) {
            return refused(p, null, answer, 404, "NOT_FOUND", NOT_FOUND);
        }
        if (o.hold().kind() != HoldKind.BUDGET) {
            return refusedWaiting(p, o, answer, 409, "WRONG_ANSWER", o.hold().kind() == HoldKind.ADD ? USE_ADD
                    : o.hold().kind() == HoldKind.PLAN ? PlanCard.USE_PLAN : USE_DECLINE);
        }
        UUID taskId = o.hold().taskId();
        TaskCheck t = tasks.check(taskId, o.env().task().s256(), o.env().owner().sub(), o.env().owner().idp(),
                o.env().tenant(), now, true);
        TaskCheck.Result result = t != null ? t.result() : TaskCheck.Result.NONE;
        if (result == TaskCheck.Result.SUPERSEDED) {
            // Build order step 72: the person's newer message already ended it; the question is closed as no longer
            // needed (never a way to stop or run anything).
            return requestEnded(p, o, answer, t, now);
        }
        if (result != TaskCheck.Result.VALID && result != TaskCheck.Result.STOPPED
                && result != TaskCheck.Result.REVOKED) {
            return refusedWaiting(p, o, answer, 409, "REQUEST_ENDED", NOT_CHECKED);
        }
        Stopped stopped = stopRequest(taskId, t, now);
        boolean stoppedNow = stopped.recorded();
        if (!stopped.saved() && result == TaskCheck.Result.VALID) {
            if (stoppedNow) {
                recordTaskStopped(o, taskId);
            }
            logAnswer(null, answer, "STOPPED_NOT_SAVED", o);
            return error(503, RequestStopService.NOT_SAVED, false, true);
        }
        answeredAnyway(p, o, answer, Map.of("requestStopped", stoppedNow));
        if (stoppedNow) {
            recordTaskStopped(o, taskId);
        }
        logAnswer(null, answer, "STOPPED", o);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("outcome", "stopped");
        // Only On checks the request's later steps; outside On, saying "nothing more will run" would be false.
        body.put("message", checksOn(o.env().tenant(), activeCardDoor(o)) ? STOPPED_NOW : STOPPED_CHECKS_OFF);
        body.put("ref", ref(o.hold().id()));
        return ok(body);
    }

    /** What stopping a request did: whether it could be saved, and whether this is the stop its record names. */
    private record Stopped(boolean saved, boolean recorded) {
    }

    /**
     * Stops a request the person ended, in the same order as every stop (M1): in memory first, so every later decision
     * refuses the request at once, then the store, then the cards; its record comes after. A store failure keeps the
     * in-memory stop and still withdraws the cards.
     */
    private Stopped stopRequest(UUID taskId, TaskCheck t, Instant now) {
        TaskState state = t.task() != null && t.task().envelope() != null
                ? states.get(taskId, Instant.ofEpochSecond(t.task().envelope().exp()))
                : states.find(taskId).orElse(null);
        boolean first = state != null && state.markStopped(TaskStore.STOP_PERSON);
        boolean stored = false;
        boolean saved;
        try {
            stored = tasks.stop(taskId, TaskStore.STOP_PERSON, now);
            saved = true;
        } catch (RuntimeException e) {
            saved = false;
            log.warn("Intent approval: request {} is stopped in this gateway, but the stop couldn't be saved ({})",
                    taskId, e.getClass().getSimpleName());
        }
        holds.taskStopped(taskId, state, TaskStore.STOP_PERSON, RequestStopService.CARD_REASON, now);
        return new Stopped(saved, RequestStopService.recordsTheStop(t.result() == TaskCheck.Result.VALID, first, saved,
                stored, state));
    }

    /** The record of a request the person's Stop stopped, under its run. Never throws. */
    private void recordTaskStopped(Owned o, UUID taskId) {
        try {
            audit.auditIntentTaskStopped(o.env().tenant(), taskId, TaskStore.STOP_PERSON, null, new RunStamp(runOf(o), null),
                    LocalDateTime.now());
        } catch (RuntimeException e) {
            log.warn("Intent approval: couldn't record the stopped request ({})", e.getClass().getSimpleName());
        }
    }

    /** Build order step 113: in an answer's record, how the person answered a card that asks which one they mean. */
    static final String PICK = "pick";
    /** They picked the one the step used (never the value). */
    static final String PICKED_HELD = "HELD";
    /** They picked another one, so the step didn't run. */
    static final String PICKED_OTHER = "OTHER";

    /** Records an answer the person check refused, when the token itself verified (so the refusal is someone's). */
    public void recordRefusedSignIn(ApprovalGuard.Refusal refusal, String answer, String id) {
        if (refusal == null || refusal.seen() == null) {
            return;
        }
        UUID holdId = parse(id);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("holdId", holdId != null ? holdId.toString() : null);
        payload.put("answer", answer);
        payload.put("why", refusal.why());
        recordQuietly(AuditEventType.INTENT_HOLD_ANSWER_REFUSED, AuditStatus.DENIED, refusal.seen().tenant(), null,
                null, refusal.seen(), null, null, payload, refusal.message(), RunStamp.NONE);
    }

    // ── Continue, the parts ──────────────────────────────────────────────────────────────────────────────

    /** Continue on a question that carries no call: the allowance is granted, and the agent's next step goes on. */
    private Reply continueQuestion(ApprovalGuard.Person p, Owned o, Instant now) {
        String answer = "CONTINUE";
        TaskCheck t = tasks.check(o.hold().taskId(), o.env().task().s256(), o.env().owner().sub(),
                o.env().owner().idp(), o.env().tenant(), now, false);
        Instant finishing = t != null && t.result() == TaskCheck.Result.EXPIRED ? finishingUntil(o, now) : null;
        if (finishing != null) {
            // Build order step 71: a turn finishing the answer may still take steps after the request's own time,
            // while a result the person approved is kept for it, so more of them can still be allowed until then.
            t = tasks.check(o.hold().taskId(), o.env().task().s256(), o.env().owner().sub(), o.env().owner().idp(),
                    o.env().tenant(), now, false, finishing);
        }
        if (t == null || !t.isValid()) {
            TaskCheck.Result result = t != null ? t.result() : TaskCheck.Result.NONE;
            if (result == TaskCheck.Result.EXPIRED) {
                return refusedWaiting(p, o, answer, 410, "REQUEST_ENDED", "This request has ended, so continuing "
                        + "won't help.");
            }
            return requestEnded(p, o, answer, t, now);
        }
        TaskState state = states.get(o.hold().taskId(), Instant.ofEpochSecond(t.task().envelope().exp()));
        // The answer's record goes in with the change (build order step 56): no record, no more calls.
        HoldService.Claim claim = holds.continueQuestion(o.check(), state, now,
                () -> answered(p, o, answer, null, null, Map.of("ran", "NO_CALL"),
                        AuditGapTracker.Reason.ANSWER_REFUSED));
        if (claim != HoldService.Claim.WON) {
            return claimLost(p, o, answer, claim, now);
        }
        logAnswer(null, answer, "CONTINUED", o);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("outcome", "continued");
        body.put("ran", null);
        body.put("message", continued(wordsOf(p, o)));
        body.put("result", null);
        body.put("ref", ref(o.hold().id()));
        return ok(body);
    }

    /** Build order step 98: what the person is told when a read's held answer is released, or couldn't be. */
    static final String RELEASED = "Released. The assistant gets this answer once, when it finishes your request.";
    static final String NOT_RELEASED = "This answer couldn't be released any more, so the assistant won't get it.";
    static final String NOT_GIVEN = "Declined. The assistant won't get this answer.";

    /**
     * Build order step 98: the person releases a read's answer that waited for them. Nothing runs: the read ran once,
     * and its kept answer becomes the finished step's, used once to finish the request, by the agent that asked. It is
     * checked like any approval first: the card is the person's and still waiting, and its request can still be
     * answered.
     */
    private Reply release(ApprovalGuard.Person p, Owned o, Instant now) {
        String answer = "APPROVE";
        Reply notWaiting = notWaiting(p, o, answer, now);
        if (notWaiting != null) {
            return notWaiting;
        }
        TaskCheck t = tasks.check(o.hold().taskId(), o.env().task().s256(), o.env().owner().sub(),
                o.env().owner().idp(), o.env().tenant(), now, TaskStore.Use.APPROVED_EXACT_ACTION, null);
        Reply ended = requestEnded(p, o, answer, t, now);
        if (ended != null) {
            return ended;
        }
        TaskState state = states.get(o.hold().taskId(), Instant.ofEpochSecond(t.task().envelope().exp()));
        HoldService.Claim claim = holds.claimForRun(o.check(), state, now,
                () -> answered(p, o, answer, null, null, Map.of("ran", "RELEASED"),
                        AuditGapTracker.Reason.ANSWER_REFUSED));
        if (claim != HoldService.Claim.WON) {
            return claimLost(p, o, answer, claim, now);
        }
        RequestResultStore kept = results;
        boolean released = kept != null && kept.release(o.hold().id(), o.hold().taskId(), o.env().tenant(), now);
        finishQuietly(o.hold().id(), released ? HoldStatus.DONE : HoldStatus.FAILED,
                released ? "released to the assistant" : "its answer couldn't be released", now);
        ranRecord(o, released ? "DONE" : "NOT_RUN", null);
        logAnswer(null, answer, released ? "RELEASED" : "NOT_RELEASED", o);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("outcome", released ? "done" : "failed");
        body.put("message", released ? RELEASED : NOT_RELEASED);
        body.put("result", null);
        body.put("ref", ref(o.hold().id()));
        return ok(body);
    }

    /**
     * Continue when the call waiting with the question can't run (here, or any more): the question is still answered
     * (the allowance granted), and the call is recorded as not run. Nothing is sent.
     */
    private Reply continueWithoutRun(ApprovalGuard.Person p, Owned o, TaskCheck t, String why, Instant now) {
        String answer = "CONTINUE";
        TaskState state = states.get(o.hold().taskId(), Instant.ofEpochSecond(t.task().envelope().exp()));
        HoldService.Claim claim = holds.claimForRun(o.check(), state, now,
                () -> answered(p, o, answer, null, null, Map.of("ran", "NOT_RUN"),
                        AuditGapTracker.Reason.ANSWER_REFUSED));
        if (claim != HoldService.Claim.WON) {
            return claimLost(p, o, answer, claim, now);
        }
        Wording w = wordsOf(p, o);
        finishQuietly(o.hold().id(), HoldStatus.FAILED, "continued; the waiting " + w.call() + " was not run", now);
        ranRecord(o, "NOT_RUN", null);
        logAnswer(null, answer, "CONTINUED_NOT_RUN", o);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("outcome", "continued");
        body.put("ran", "not_run");
        body.put("message", "Continued: more " + w.calls() + " are allowed for this request, but the waiting "
                + w.call() + " wasn't run. " + why);
        body.put("result", null);
        body.put("ref", ref(o.hold().id()));
        return ok(body);
    }

    // ── Running ──────────────────────────────────────────────────────────────────────────────────────────

    /**
     * Runs the hold's call through the orchestrator, which re-checks it and claims the hold only right before sending.
     * Once claimed, the hold is finished here whatever happens: DONE, FAILED, or OUTCOME_UNKNOWN when it may have run.
     */
    private Ran runHeld(ApprovalGuard.Person p, Owned o, Prepared r, TaskCheck t, String answer,
                        boolean retypeChecked) {
        TaskState state = states.get(o.hold().taskId(), Instant.ofEpochSecond(t.task().envelope().exp()));
        // Inside the run: the run's correlation id and trace are on the thread. The answer's record goes in with the
        // claim, in one transaction (build order step 56): no record, no run.
        Map<String, Object> how = new LinkedHashMap<>();
        how.put("retype", retypeChecked ? "MATCHED" : "NOT_NEEDED");
        if (o.env().earlier() != null && o.env().earlier().pick() != null) {
            how.put(PICK, PICKED_HELD); // build order step 113: checked before the run (never the value)
        }
        return runCall(o, r, o.env().askedBy(), answer, () -> holds.claimForRun(o.check(), state, Instant.now(),
                () -> answered(p, o, answer, MDC.get("correlationId"), MDC.get("traceId"), how,
                        AuditGapTracker.Reason.ANSWER_REFUSED)));
    }

    /**
     * Runs a held call through the orchestrator, which re-checks it (the rules in {@code askedBy} count as answered)
     * and claims it with {@code claimer} only right before sending. Once claimed, the hold is finished here whatever
     * happens: DONE, FAILED, or OUTCOME_UNKNOWN when it may have run.
     */
    private Ran runCall(Owned o, Prepared r, List<String> askedBy, String answer,
                        java.util.function.Supplier<HoldService.Claim> claimer) {
        HoldEnvelope env = o.env();
        // Build order step 87: a held call is a tool call or work handed to another agent, run as it was held; since
        // build order step 88 a prompt (with its inputs) or a resource read (at the exact address it read).
        CapabilityType type = typeOf(env);
        Hop hop = type == CapabilityType.RESOURCE
                ? new Hop(type, env.capability().publicName(), null, heldAddress(r.args()), RequestContext.empty())
                : new Hop(type, env.capability().publicName(), r.args(), null, RequestContext.empty());
        if (r.peer() != null) {
            // Build order step 88: the person's reply is the next message on the task the other agent stopped.
            hop.continueTask(new Hop.Continuation(r.peer().taskId(), r.peer().contextId()));
        }
        // The run is decided with the label the person's card was checked with (build order step 35): a label
        // approved or changed from here on applies to the next step, never to this one. With none, a label that
        // stopped deciding because what the step uses changed still names that change (build order step 88).
        hop.keepLabelRead(new LabelRead(r.label(), r.label() == null ? changedNow(env) : null));
        if (o.hold().kind() == HoldKind.CALL) {
            // Build order step 72: one exact tool call the person approved, the one run a request their newer message
            // ended still allows.
            hop.markExactApprovedAction();
        }
        // Build order step 89: the exact call approved on the card; once the card is claimed, the run's token carries
        // it, with the card and the end of the run, to the steps the run causes.
        hop.setApprovedCallMac(env.call() != null ? env.call().mac() : null);
        ApprovedCall call = new ApprovedCall(o.hold().id(), env.tenant(), new TaskRef(o.hold().taskId(),
                env.task().s256()), env.capability().publicName(), env.capability().server(),
                env.capability().original(), env.capability().protocol(), r.agentId(), env.actor().sessionId(),
                r.chain(), r.request(), askedBy, env.traceId(), env.correlationId(), runOf(o), activeCardDoor(o));
        AtomicReference<HoldService.Claim> claimed = new AtomicReference<>();
        BooleanSupplier claim = () -> {
            HoldService.Claim c = claimer.get();
            claimed.set(c);
            return c == HoldService.Claim.WON;
        };
        ApprovedRun run = null;
        HoldStatus finished = null;
        try {
            run = orchestrator.runApproved(call, hop, claim);
        } catch (RuntimeException e) {
            log.warn("Intent approval: the run of hold {} failed ({})", o.hold().id(), e.getClass().getSimpleName());
        } finally {
            if (claimed.get() == HoldService.Claim.WON) {
                finished = finishRun(o, run, hop.dispatched());
                logAnswer(run != null ? run.correlationId() : null, answer, finished.name(), o);
            }
        }
        return new Ran(claimed.get(), run, finished);
    }

    // ── A request's plan (build order step 114) ─────────────────────────────────────────

    /**
     * Confirm a request's plan with what the person filled in: read the way their message is read, and confirmed only
     * when all of it reads, with the answer's record in the same transaction. Nothing runs here: the request goes on as
     * they confirmed it once they go on in their chat. What they typed is never recorded, only told back to them.
     */
    private Reply confirmPlan(ApprovalGuard.Person p, Owned o, List<PlanReader.Given> given, Instant now) {
        String answer = "APPROVE";
        Reply notWaiting = notWaiting(p, o, answer, now);
        if (notWaiting != null) {
            return notWaiting;
        }
        TaskCheck t = tasks.check(o.hold().taskId(), o.env().task().s256(), o.env().owner().sub(),
                o.env().owner().idp(), o.env().tenant(), now, true);
        Reply ended = requestEnded(p, o, answer, t, now);
        if (ended != null) {
            return ended;
        }
        TaskEnvelope task = t.task().envelope();
        if (!waitsForThis(o, t.task())) {
            // The card and the plan sealed in its request don't fit together: it was changed outside the gateway.
            return refusedWaiting(p, o, answer, 409, "RECORD_CHANGED", PlanCard.RECORD_CHANGED);
        }
        if (given == null) {
            return refusedWaiting(p, o, answer, 422, "PLAN_NEEDED", PlanCard.FILL_IN);
        }
        DoorKinds k = kindsOf(task);
        DoorLimits last = limitsOf(task);
        PlanReader.Reading read;
        try {
            read = PlanReader.read(task.task(), given, k, last.changeLifetime(), last.readLifetime(), now);
        } catch (IllegalArgumentException e) {
            return refusedWaiting(p, o, answer, 422, "PLAN_NEEDED", PlanCard.FILL_IN);
        }
        PlanAnswer said = read.answer();
        if (said == null) {
            // The record says only that it couldn't be read; what is wrong with each box goes back to the person alone.
            Reply again = refusedWaiting(p, o, answer, 422, "PLAN_UNREAD", PlanCard.problem(read.problems()));
            again.body().put("problems", PlanCard.problems(read.problems()));
            return again;
        }
        TaskState state = states.get(o.hold().taskId(), Instant.ofEpochSecond(task.exp()));
        HoldService.Claim claim = holds.confirmPlan(o.check(), said, state, now,
                () -> answered(p, o, answer, null, null, PlanCard.counts(said), AuditGapTracker.Reason.ANSWER_REFUSED));
        if (claim != HoldService.Claim.WON) {
            return claimLost(p, o, answer, claim, now);
        }
        logAnswer(null, answer, "CONFIRMED", o);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("outcome", PlanCard.STATUS_CONFIRMED);
        body.put("message", PlanCard.CONFIRMED);
        body.put("ref", ref(o.hold().id()));
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("title", task.task().plan().title());
        plan.put("steps", PlanCard.confirmed(task.task().plan(), said, k));
        body.put("plan", plan);
        return ok(body);
    }

    /** Whether a card is the one its request's plan waits on, as the plan sealed in the request says. */
    private static boolean waitsForThis(Owned o, StoredTask t) {
        return t != null && t.envelope().task().plan() != null && t.plan().at() == PlanState.At.WAITING
                && o.hold().id().equals(t.plan().cardId());
    }

    /**
     * Not now: the person doesn't go ahead with the plan. Its card closes and the request stops with it, so nothing of
     * it runs and every screen says it ended. A stop that can't be saved changes nothing about that: a plan the person
     * didn't confirm lets no step run.
     */
    private Reply notNow(ApprovalGuard.Person p, Owned o, Instant now) {
        String answer = "REJECT";
        UUID taskId = o.hold().taskId();
        TaskCheck t = null;
        try {
            // Read while the card still waits: until then the request lasts at least as long as its card.
            t = tasks.check(taskId, o.env().task().s256(), o.env().owner().sub(), o.env().owner().idp(),
                    o.env().tenant(), now, true);
        } catch (RuntimeException e) {
            log.warn("Intent approval: request {} couldn't be read to stop it ({}); its plan is declined all the same",
                    taskId, e.getClass().getSimpleName());
        }
        boolean closed;
        try {
            closed = store.markNotAdded(o.check(), "not confirmed by the person", now);
        } catch (RuntimeException e) {
            log.warn("Intent approval: couldn't close the plan on hold {} ({})", o.hold().id(),
                    e.getClass().getSimpleName());
            return error(503, BUSY, true, true);
        }
        if (!closed) {
            return afterLost(p, o, answer, now);
        }
        boolean stoppedNow = t != null && t.isValid() && stopRequest(taskId, t, now).recorded();
        answeredAnyway(p, o, answer, Map.of("requestStopped", stoppedNow));
        if (stoppedNow) {
            recordTaskStopped(o, taskId);
        }
        logAnswer(null, answer, "NOT_CONFIRMED", o);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("outcome", "declined");
        // Only On checks the request's later steps; outside On, saying "nothing will run" would be false.
        body.put("message", checksOn(o.env().tenant(), activeCardDoor(o)) ? PlanCard.NOT_NOW
                : PlanCard.NOT_NOW_CHECKS_OFF);
        body.put("ref", ref(o.hold().id()));
        return ok(body);
    }

    /**
     * A request's plan as the approvals page shows it: what each step does, a box for each value it needs with what the
     * person's message already says, the request it belongs to and the assistant that asked. When the plan can't be read
     * or doesn't check out, it can only be answered with Not now.
     */
    private Map<String, Object> planCard(Owned o, Instant now, Map<String, String> agentNames, Wording said) {
        StoredHold h = o.hold();
        HoldEnvelope env = o.env();
        StoredTask t = storedRequestOf(o, now);
        TaskEnvelope task = t != null ? t.envelope() : null;
        boolean waits = waitsForThis(o, t);
        CardWords w = words;
        Map<String, Object> card = new LinkedHashMap<>();
        card.put("id", h.id().toString());
        card.put("ref", ref(h.id()));
        card.put("kind", kindWord(h.kind()));
        card.put("title", title(h.card(), said));
        card.put("label", label(o, now, said));
        card.put("meaning", meaning(o, now, said));
        card.put("ruleKind", ruleKind(env));
        card.put("reason", sentence(env.reason()));
        card.put("plan", waits ? PlanCard.toFill(task.task().plan(), kindsOf(task)) : null);
        card.put("agent", w != null ? agentName(w.agents(), env, agentNames) : null);
        card.put("request", w != null && t != null && w.views() != null ? w.views().summary(t) : null);
        List<String> warned = new ArrayList<>();
        unmatchedWarning(task, said, warned);
        card.put("warnings", warned);
        card.put("outside", outsideBanner(env, said));
        card.put("answers", List.of("approve", "reject"));
        card.put("canRun", waits);
        card.put("note", waits ? null : (task == null ? PlanCard.UNREADABLE : PlanCard.RECORD_CHANGED) + " "
                + PlanCard.STILL_NOT_NOW);
        card.put("heldAt", Instant.ofEpochSecond(env.iat()).toString());
        card.put("expiresAt", Instant.ofEpochSecond(env.exp()).toString());
        return card;
    }

    // ── Values to add (build order step 69) ──────────────────────────────────────────────────────────────

    /**
     * Add a waiting value to its request: re-checked, then added, with the answer's record in the same transaction.
     * Every waiting step of the request this answer completes then runs once, each with its own outcome on the reply
     * (its result for the person only).
     */
    private Reply approveAdd(ApprovalGuard.Person p, Owned o, Instant now) {
        String answer = "APPROVE";
        Reply notWaiting = notWaiting(p, o, answer, now);
        if (notWaiting != null) {
            return notWaiting;
        }
        TaskCheck t = tasks.check(o.hold().taskId(), o.env().task().s256(), o.env().owner().sub(),
                o.env().owner().idp(), o.env().tenant(), now, true);
        Reply ended = requestEnded(p, o, answer, t, now);
        if (ended != null) {
            return ended;
        }
        TaskState state = states.get(o.hold().taskId(), Instant.ofEpochSecond(t.task().envelope().exp()));
        HoldService.Claim claim = holds.addValue(o.check(), state, now,
                () -> answered(p, o, answer, null, null, Map.of(), AuditGapTracker.Reason.ANSWER_REFUSED));
        if (claim != HoldService.Claim.WON) {
            return claimLost(p, o, answer, claim, now);
        }
        logAnswer(null, answer, "ADDED", o);
        List<Map<String, Object>> runs = new ArrayList<>();
        try {
            for (HoldCheck c : holds.readyAddedRuns(o.hold().taskId(), Instant.now())) {
                Owned w = owned(p, c);
                if (w != null) {
                    runs.add(runAdded(w, state));
                }
            }
        } catch (RuntimeException e) {
            // The value stays added; a step still waiting on it runs when the next value it needs is added.
            log.warn("Intent approval: the steps waiting on hold {} couldn't be run ({})", o.hold().id(),
                    e.getClass().getSimpleName());
        }
        Wording w = wordsOf(p, o);
        long ran = runs.stream().filter(r -> "done".equals(r.get("outcome"))).count();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("outcome", "added");
        body.put("message", ADDED + (runs.isEmpty() ? ""
                : ran == runs.size() ? (runs.size() == 1 ? " The " + w.call() + " waiting on it ran once."
                : " The " + w.calls() + " waiting on it ran, once each.")
                : " Not every " + w.call() + " waiting on it went through."));
        body.put("ref", ref(o.hold().id()));
        body.put("value", shownOf(o.check()));
        body.put("runs", runs);
        return ok(body);
    }

    /** Runs the waiting step of an added value once; its outcome for the reply, and its result only for the person. */
    private Map<String, Object> runAdded(Owned w, TaskState state) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ref", ref(w.hold().id()));
        out.put("tool", toolOf(w.env()));
        Prepared r = prepare(w);
        if (r.cannot() != null) {
            // It can't run from here: it is claimed and finished as not run, so it never runs later either.
            if (holds.claimAddedRun(w.check(), state, Instant.now()) == HoldService.Claim.WON) {
                finishQuietly(w.hold().id(), HoldStatus.FAILED, "added; the waiting step couldn't run", Instant.now());
                ranRecord(w, "NOT_RUN", null);
            }
            out.put("outcome", "not_run");
            out.put("message", r.cannot());
            out.put("result", null);
            return out;
        }
        Ran ran = runCall(w, r, HoldService.addedRunAskedBy(w.env().askedBy()), "APPROVE",
                () -> holds.claimAddedRun(w.check(), state, Instant.now()));
        if (ran.claim() == HoldService.Claim.WON) {
            out.putAll(runBody(ran));
            return out;
        }
        // Not claimed: nothing was sent. The value stays added; the step may run on a later answer.
        ApprovedRun run = ran.run();
        out.put("outcome", ran.claim() == HoldService.Claim.LOST ? "handled" : "not_run");
        out.put("message", run != null && run.outcome() == ApprovedRun.Outcome.NOT_RUN ? run.reason()
                : ran.claim() == HoldService.Claim.LOST ? "Another answer is handling this." : BUSY);
        out.put("result", null);
        return out;
    }

    /** The value an ADD hold asks to add, as the door's kind shows it; null when it can't be read. */
    private String shownOf(HoldCheck check) {
        return store.addValueShown(check).orElse(null);
    }

    private static Map<String, Object> toolOf(HoldEnvelope env) {
        Map<String, Object> tool = new LinkedHashMap<>();
        tool.put("name", env.capability().publicName());
        tool.put("service", env.capability().server());
        tool.put("action", env.capability().original());
        return tool;
    }

    /**
     * The request's "Add these?" card: every value its steps reach that the request doesn't name and that still waits
     * for the person, each answered on its own, and the steps waiting on them, each of which runs once when every value
     * it needs is added. Its id is its first value's.
     */
    private Map<String, Object> addCard(List<Owned> rows, Instant now, Map<String, String> agentNames, Wording said) {
        // The values in the order they were asked, those asked together by how they read: the same on every screen.
        List<Owned> group = new ArrayList<>(rows);
        group.sort(Comparator.comparingLong((Owned o) -> o.env().iat())
                .thenComparing(o -> String.valueOf(shownOf(o.check())))
                .thenComparing(o -> o.hold().id()));
        Owned first = group.get(0);
        HoldEnvelope env = first.env();
        List<Map<String, Object>> values = new ArrayList<>();
        List<String> shown = new ArrayList<>();
        String wide = null;
        long expires = Long.MAX_VALUE;
        long held = Long.MAX_VALUE;
        for (Owned o : group) {
            String value = shownOf(o.check());
            // Build order step 86: the row for data about no one value ("market-wide data") is words, not a value.
            boolean scope = AddAnswers.WIDE.equals(store.addValueKey(o.check()).orElse(null));
            Map<String, Object> v = new LinkedHashMap<>();
            v.put("id", o.hold().id().toString());
            v.put("ref", ref(o.hold().id()));
            v.put("value", value);
            v.put("scope", scope);
            v.put("expiresAt", Instant.ofEpochSecond(o.env().exp()).toString());
            values.add(v);
            if (value != null && scope) {
                wide = value;
            } else if (value != null) {
                shown.add(value);
            }
            expires = Math.min(expires, o.env().exp());
            held = Math.min(held, o.env().iat());
        }
        Map<String, Object> card = new LinkedHashMap<>();
        card.put("id", first.hold().id().toString());
        card.put("ref", ref(first.hold().id()));
        card.put("kind", "add");
        card.put("title", addTitle(shown, wide, said));
        card.put("label", label(first, now, said));
        card.put("meaning", addMeaning(said));
        card.put("ruleKind", ruleKind(env));
        card.put("reason", addReason(shown, wide, said));
        card.put("values", values);
        card.put("waiting", waitingSteps(first.hold().taskId(), now));
        CardWords w = words;
        StoredTask stored = w != null ? storedRequestOf(first, now) : null;
        TaskEnvelope task = stored != null ? stored.envelope() : null;
        card.put("agent", w != null ? agentName(w.agents(), env, agentNames) : null);
        card.put("request", stored != null && w.views() != null ? w.views().summary(stored) : null);
        // adding a value raises the allowance: no allowance warning
        List<String> warned = warnings(env, true, said);
        warned.addAll(0, EarlierCard.lines(task, shown, task != null ? kindsOf(task) : null, said));
        unmatchedWarning(task, said, warned);
        card.put("warnings", warned);
        card.put("outside", outsideBanner(env, said)); // build order step 90
        card.put("answers", List.of("approve", "reject"));
        card.put("canRun", true);
        card.put("note", null);
        card.put("heldAt", Instant.ofEpochSecond(held).toString());
        card.put("expiresAt", Instant.ofEpochSecond(expires).toString());
        return card;
    }

    /**
     * The "Add these?" card's title: the app's own words for values to add; for the row for data about no one value
     * (build order step 86), the gateway's, which name that data, alone or beside values.
     */
    static String addTitle(List<String> values, String wide, Wording said) {
        if (wide == null) {
            return title(HoldCard.ADD, said);
        }
        return values.isEmpty() ? "Add " + wide + " to your request?" : "Add these to your request?";
    }

    /** Why the "Add these?" card asks: for the values it shows, then for data about no one value (step 86). */
    static String addReason(List<String> values, String wide, Wording said) {
        List<String> why = new ArrayList<>();
        if (!values.isEmpty() || wide == null) {
            why.add(sentence(said.reason(ReasonCode.ADD_TO_REQUEST, values.size(), Map.of("tried", joined(values)))
                    .text()));
        }
        if (wide != null) {
            why.add(sentence(said.reason(ReasonCode.ADD_WIDE, Map.of("what", wide)).text()));
        }
        return String.join(" ", why);
    }

    /** What the "Add these?" card's answers do, in the words of the person's app. */
    static String addMeaning(Wording w) {
        return "Add lets this request use it from now on, and a " + w.call() + " waiting on it runs once when "
                + "everything it needs is added (its result shows on the approvals page). Don't add leaves it out of "
                + "this request.";
    }

    /**
     * The steps of a request waiting on values to add, oldest first: each with its tool and the values it needs, and
     * which of them are added. Read fresh; a value that can't be read is left out of the list it would be in.
     */
    private List<Map<String, Object>> waitingSteps(UUID taskId, Instant now) {
        List<Map<String, Object>> out = new ArrayList<>();
        try {
            HoldStore.AddLedger ledger = store.addLedger(taskId);
            for (HoldStore.AddAnswer a : ledger.answers().values()) {
                StoredHold h = a.hold();
                boolean open = a.waitingAt(now) || (a.added() && h.status() == HoldStatus.APPROVED);
                if (h.envelope().call() == null || !open) {
                    continue;
                }
                List<String> needs = new ArrayList<>();
                List<String> added = new ArrayList<>();
                for (String k : h.envelope().add().needs()) {
                    HoldStore.AddAnswer n = ledger.answers().get(k);
                    String v = n != null ? shownOf(new HoldCheck(HoldCheck.Result.VALID, n.hold())) : null;
                    if (v != null) {
                        needs.add(v);
                        if (n.added()) {
                            added.add(v);
                        }
                    }
                }
                Map<String, Object> step = new LinkedHashMap<>();
                step.put("ref", ref(h.id()));
                step.put("tool", toolOf(h.envelope()));
                needs.sort(null); // by how they read, the same on every screen
                added.sort(null);
                step.put("needs", needs);
                step.put("added", added);
                out.add(step);
            }
        } catch (RuntimeException e) {
            log.warn("Approvals: couldn't read the steps waiting on values to add ({})", e.getClass().getSimpleName());
        }
        return out;
    }

    /** "A", "A and B", "A, B and C". */
    static String joined(List<String> values) {
        if (values.isEmpty()) {
            return "a value";
        }
        if (values.size() == 1) {
            return values.get(0);
        }
        return String.join(", ", values.subList(0, values.size() - 1)) + " and " + values.get(values.size() - 1);
    }

    /** What a hold is on every screen: a "continue?" question, a value to add (build order step 69), or an action. */
    static String kindWord(HoldKind kind) {
        return switch (kind) {
            case BUDGET -> "continue";
            case ADD -> "add";
            case PLAN -> "plan"; // build order step 114
            default -> "action";
        };
    }

    /** Finishes a claimed hold with its run's outcome, and records the run. Never throws. */
    private HoldStatus finishRun(Owned o, ApprovedRun run, boolean dispatched) {
        HoldStatus status;
        String reason;
        if (run != null && run.claimed()) {
            status = switch (run.outcome()) {
                case DONE -> HoldStatus.DONE;
                case FAILED -> HoldStatus.FAILED;
                default -> HoldStatus.OUTCOME_UNKNOWN;
            };
            reason = switch (run.code() != null ? run.code() : "") {
                case "DONE" -> "ran once";
                case "TOOL_ERROR" -> "ran, but the service reported a problem";
                // Build order step 96: nothing of the answer is kept or handed back
                case "ANSWER_WITHHELD" -> "ran, but its answer didn't match the shape the tool declares, so it was "
                        + "withheld";
                case "NO_TOKEN" -> "approved, but not sent: the delegation token couldn't be issued";
                case "NOT_SENT" -> "approved, but not sent: the service wasn't connected";
                default -> "no clear answer from the service; it may or may not have run";
            };
        } else if (dispatched) {
            status = HoldStatus.OUTCOME_UNKNOWN;
            reason = "no clear answer from the service; it may or may not have run";
        } else {
            status = HoldStatus.FAILED;
            reason = "approved, but not sent: the run failed before sending";
        }
        Instant now = Instant.now();
        finishQuietly(o.hold().id(), status, reason, now);
        if (!dispatched) {
            releaseCardMoney(o.hold().id(), now); // build order step 101: approved, but nothing was sent
        }
        keepResult(o, run, status, now);
        ranRecord(o, status.name(), run);
        return status;
    }

    /**
     * Build order step 71: keeps the answer of an approved call that ran (or whose tool reported its own failure), so
     * the person can finish the answer with it; since build order step 88 a prompt's and a resource read's too, and
     * since build order step 89 the other agent's reply to work handed to it, which goes back once to the agent that
     * handed it over as well as to the person on the card. A reply that stopped partway to ask the person something
     * isn't kept: what it asked is the person's to answer. Only a call a later step can find again (one with a call
     * identity) has its answer kept; one whose call may or may not have run has none. Never throws.
     */
    private void keepResult(Owned o, ApprovedRun run, HoldStatus status, Instant now) {
        RequestResultStore r = results;
        CapabilityResult result = run != null && run.claimed() ? run.result() : null;
        // Only an answer from the tool itself: it ran, or it reported its own failure. A call that was never sent
        // (no token, the service not connected) has no answer to keep.
        boolean answered = run != null && ("DONE".equals(run.code()) || "TOOL_ERROR".equals(run.code()));
        if (r == null || result == null || result.error() || !answered || o.hold().callMac() == null
                || (status != HoldStatus.DONE && status != HoldStatus.FAILED)
                || !HoldService.keepsApprovedAnswer(typeOf(o.env())) || result.interruption() != null) {
            return;
        }
        try {
            r.keep(o.hold().id(), o.hold().taskId(), o.env().tenant(),
                    status == HoldStatus.DONE ? RequestResultStore.DONE : RequestResultStore.FAILED,
                    Instant.ofEpochSecond(o.env().exp()), typeOf(o.env()).name(), result.payload(),
                    result.downstreamFailed(), result.structured(), now);
        } catch (RuntimeException e) {
            log.warn("Intent approval: hold {}'s answer couldn't be kept ({})", o.hold().id(),
                    e.getClass().getSimpleName());
        }
    }

    private void finishQuietly(UUID holdId, HoldStatus status, String reason, Instant now) {
        try {
            if (!store.finish(holdId, status, reason, now)) {
                log.warn("Intent approval: hold {} wasn't running any more when its run finished", holdId);
            }
        } catch (RuntimeException e) {
            // The person still gets the outcome; the row stays running, can't run again, and the next start marks it.
            log.warn("Intent approval: couldn't record the end of hold {}'s run ({})", holdId,
                    e.getClass().getSimpleName());
        }
    }

    /** The reply body of a claimed run: what happened, and the result for the person (never for an agent). */
    private static Map<String, Object> runBody(Ran ran) {
        ApprovedRun run = ran.run();
        HoldStatus finished = ran.finished() != null ? ran.finished() : HoldStatus.OUTCOME_UNKNOWN;
        String outcome = switch (finished) {
            case DONE -> "done";
            case FAILED -> "failed";
            default -> "unknown";
        };
        String message = run != null && run.claimed() ? run.reason()
                : finished == HoldStatus.FAILED ? RUN_FAILED_BEFORE_SENDING : RUN_NO_CLEAR_ANSWER;
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("outcome", outcome);
        body.put("message", message);
        body.put("result", resultFor(run));
        return body;
    }

    /** The tool's text for the person: its answer, or its own error text; cut at 64 KiB. Null when nothing came back. */
    static Map<String, Object> resultFor(ApprovedRun run) {
        CapabilityResult result = run != null ? run.result() : null;
        if (result == null) {
            return null;
        }
        String text = result.error() ? result.summary() : result.fullText();
        if (text == null) {
            return null;
        }
        boolean truncated = text.length() > MAX_RESULT_CHARS;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("text", truncated ? text.substring(0, MAX_RESULT_CHARS) : text);
        out.put("truncated", truncated);
        return out;
    }

    /** A run that wasn't claimed: nothing was sent, and the hold is as it was (or another answer won). */
    private Reply notRunReply(ApprovalGuard.Person p, Owned o, String answer, Ran ran, Instant now) {
        ApprovedRun run = ran.run();
        if (ran.claim() == null) {
            if (run != null && run.outcome() == ApprovedRun.Outcome.NOT_RUN) {
                if (run.tryAgain()) {
                    recordRefused(p, o, answer, "NOT_RUN_" + run.code(), run.reason());
                    return error(503, run.reason(), true, true);
                }
                return refusedWaiting(p, o, answer, 409, "NOT_RUN_" + run.code(), run.reason());
            }
            // The run failed before its claim: nothing was sent and the hold still waits.
            return refusedWaiting(p, o, answer, 409, "CHECK_ERROR", "This action couldn't be checked again, so it "
                    + "didn't run. It's still waiting.");
        }
        return claimLost(p, o, answer, ran.claim(), now);
    }

    private Reply claimLost(ApprovalGuard.Person p, Owned o, String answer, HoldService.Claim claim, Instant now) {
        if (claim == HoldService.Claim.NOT_RECORDED) {
            // Build order step 56: the answer's record couldn't be saved, so the answer wasn't used and nothing ran.
            recordRefused(p, o, answer, "NOT_RECORDED", ANSWER_NOT_RECORDED);
            return error(503, ANSWER_NOT_RECORDED, true, true);
        }
        if (claim == HoldService.Claim.BUSY) {
            recordRefused(p, o, answer, "BUSY", BUSY);
            return error(503, BUSY, true, true);
        }
        if (claim == HoldService.Claim.STOPPED) {
            return refused(p, o, answer, 409, "REQUEST_ENDED", stoppedReply(o.hold().taskId()));
        }
        if (claim == HoldService.Claim.RECORD_CHANGED) {
            // Build order step 70: nothing changed; the card still waits and can only be left out.
            return refusedWaiting(p, o, answer, 409, "RECORD_CHANGED", o.hold().kind() == HoldKind.PLAN
                    ? PlanCard.RECORD_CHANGED : ADD_RECORD_CHANGED);
        }
        return afterLost(p, o, answer, now);
    }

    /**
     * The reply to an answer that came after the request was stopped, naming what stopped it (build order step 23): a
     * limit with its number, the person's own Stop, or checks off; the plain "stopped" when that isn't known here.
     */
    private String stoppedReply(UUID taskId) {
        StopCause cause = taskId == null ? null
                : states.find(taskId).map(TaskState::stopCode).map(StopCause::ofTask).orElse(null);
        if (cause == null && taskId != null && states.find(taskId).map(TaskState::isSuperseded).orElse(false)) {
            cause = StopCause.NEWER_MESSAGE; // build order step 72
        }
        if (cause == StopCause.CHECKS_OFF) {
            return WITHDRAWN_OFF;
        }
        return cause == null ? STOPPED
                : StopCause.personAnswerRefused(new StopCause.Withdrawn(cause, cause.limit(properties)));
    }

    /** Another answer, or the expiry, won: say where the hold is now. */
    private Reply afterLost(ApprovalGuard.Person p, Owned o, String answer, Instant now) {
        Owned fresh = owned(p, store.verify(o.hold().id()));
        if (fresh == null) {
            return refused(p, o, answer, 404, "LOST", NOT_FOUND);
        }
        Reply notWaiting = notWaiting(p, fresh, answer, now);
        if (notWaiting != null) {
            return notWaiting;
        }
        return refusedWaiting(p, o, answer, 409, "LOST", "Another answer to this is being handled. Refresh to see it.");
    }

    // ── Checks ───────────────────────────────────────────────────────────────────────────────────────────

    /** The hold, when it verifies and belongs to this person and tenant; otherwise null (one "not found" for all). */
    private Owned owned(ApprovalGuard.Person p, String id) {
        UUID holdId = parse(id);
        Owned o = holdId != null ? owned(p, store.verify(holdId)) : null;
        return o != null && answeredHere(p, o) ? o : null; // another app's card is "not found" here (step 44)
    }

    /** The app the person answers in: the default door's when the sign-in didn't say (older callers). */
    private String appOf(ApprovalGuard.Person p) {
        return p.client() != null ? p.client() : properties.getFrontDoorAzp();
    }

    /** What a new message does at the app's door (build order step 73): the default when doors aren't known. */
    private NewerMessage newerMessage(String tenant, String app) {
        DoorRegistry d = doors;
        try {
            NewerMessage m = d != null ? d.newerMessageOf(tenant, app) : null;
            return m != null ? m : NewerMessage.END_EARLIER;
        } catch (RuntimeException e) {
            return NewerMessage.END_EARLIER;
        }
    }

    /**
     * Whether the person's app answers this card (build order step 44): the approvals channel of the door its request
     * came through. With no doors known, every card of the person's is answered in the default door's app, as before.
     */
    private boolean answeredHere(ApprovalGuard.Person p, Owned o) {
        DoorRegistry d = doors;
        String app = appOf(p);
        if (d == null) {
            return app != null && app.equals(properties.getFrontDoorAzp());
        }
        return d.answers(o.env().tenant(), app, cardDoor(o));
    }

    /** The app id of the door a card's request came through, from its verified task; null when it can't be read. */
    String cardDoor(Owned o) {
        UUID taskId = o.hold().taskId();
        if (taskId == null) {
            return null;
        }
        try {
            return tasks.findInTenant(o.env().tenant(), taskId)
                    .map(t -> t.envelope() != null && t.envelope().owner() != null ? t.envelope().owner().azp() : null)
                    .orElse(null);
        } catch (RuntimeException e) {
            log.warn("Intent approval: couldn't read the door of hold {} ({})", o.hold().id(),
                    e.getClass().getSimpleName());
            return null;
        }
    }

    /** The card's door when it is an active door of the tenant (its steps follow that door's setting); else null. */
    private String activeCardDoor(Owned o) {
        DoorRegistry d = doors;
        String door = cardDoor(o);
        return d != null && door != null && d.door(o.env().tenant(), door).isPresent() ? door : null;
    }

    /** The verified hold when it belongs to this person (owner and tenant read from its sealed bytes); else null. */
    static Owned owned(ApprovalGuard.Person p, HoldCheck check) {
        if (check == null || !check.isValid() || check.hold() == null || check.hold().envelope() == null) {
            return null;
        }
        HoldEnvelope env = check.hold().envelope();
        if (!p.sub().equals(env.owner().sub()) || !p.iss().equals(env.owner().idp())
                || !p.tenant().equals(env.tenant())) {
            return null;
        }
        return new Owned(check, check.hold(), env);
    }

    /** Null while the hold waits; otherwise the answer for a hold that's no longer waiting. */
    private Reply notWaiting(ApprovalGuard.Person p, Owned o, String answer, Instant now) {
        StoredHold h = o.hold();
        if (h.pendingAt(now)) {
            return null;
        }
        if (h.kind() == HoldKind.ADD && h.status().isAdded()) {
            // The person decides whether to add the value; whatever its waiting look-up did since is another matter.
            return refused(p, o, answer, 409, "NOT_WAITING", "This was already added.");
        }
        if (h.kind() == HoldKind.PLAN && h.status() != HoldStatus.CANCELLED) {
            // Build order step 114: a plan in its own words; one withdrawn says by what, as every card does.
            return switch (h.status()) {
                case PENDING, EXPIRED -> refused(p, o, answer, 410, "EXPIRED", PlanCard.TOO_LATE);
                case REJECTED -> refused(p, o, answer, 409, "NOT_WAITING", PlanCard.ALREADY_DECLINED);
                default -> refused(p, o, answer, 409, "NOT_WAITING", PlanCard.ALREADY_CONFIRMED);
            };
        }
        return switch (h.status()) {
            case PENDING, EXPIRED -> refused(p, o, answer, 410, "EXPIRED", EXPIRED);
            case EXECUTING -> refused(p, o, answer, 409, "NOT_WAITING", "This is already running.");
            case APPROVED -> refused(p, o, answer, 409, "NOT_WAITING", "This was already added.");
            case DONE, FAILED, OUTCOME_UNKNOWN -> refused(p, o, answer, 409, "NOT_WAITING",
                    "This was already answered and handled.");
            case REJECTED -> refused(p, o, answer, 409, "NOT_WAITING", "This was already declined.");
            case CANCELLED -> refused(p, o, answer, 409, "NOT_WAITING",
                    h.withdrawnForIntentOff() ? WITHDRAWN_OFF
                            : StopCause.personAnswerRefused(StopCause.ofCard(h.statusReason())));
        };
    }

    /**
     * Null when the request can still run this action; otherwise why not. A stopped request withdraws the action, so
     * it can't be approved later.
     */
    private Reply requestEnded(ApprovalGuard.Person p, Owned o, String answer, TaskCheck t, Instant now) {
        if (t != null && t.isValid() && t.task() != null && t.task().envelope() != null) {
            return null;
        }
        TaskCheck.Result result = t != null ? t.result() : TaskCheck.Result.NONE;
        if (result == TaskCheck.Result.SUPERSEDED) {
            // Build order step 72: the person's newer message ended the request. Only an exact action they approve
            // still runs (checked as such, so it never comes here); anything else on it is no longer needed.
            String reason = StopCause.NEWER_MESSAGE.cardReason(null);
            try {
                store.close(o.check(), HoldStatus.CANCELLED, reason, now);
                releaseCardMoney(o.hold().id(), now); // build order step 101
            } catch (RuntimeException e) {
                log.warn("Intent approval: couldn't close hold {} of a request a newer message ended ({})",
                        o.hold().id(), e.getClass().getSimpleName());
            }
            return refused(p, o, answer, 409, "REQUEST_ENDED",
                    StopCause.personAnswerRefused(StopCause.ofCard(reason)));
        }
        if (result == TaskCheck.Result.STOPPED || result == TaskCheck.Result.REVOKED) {
            // A request stopped because one of its steps ran with task checks off withdraws the card with that reason,
            // so every screen says why (M0b).
            boolean off = result == TaskCheck.Result.STOPPED && t.task() != null && t.task().stoppedForIntentOff();
            // Step 23: the card keeps what stopped its request (a limit with its number, or the person's Stop).
            StopCause cause = result == TaskCheck.Result.STOPPED && t.task() != null
                    ? StopCause.ofTask(t.task().stopCode()) : null;
            String reason = off ? StoredHold.WITHDRAWN_INTENT_OFF
                    : cause != null ? cause.cardReason(cause.limit(properties)) : "the request was stopped";
            try {
                store.close(o.check(), HoldStatus.CANCELLED, reason, now);
                releaseCardMoney(o.hold().id(), now); // build order step 101
            } catch (RuntimeException e) {
                log.warn("Intent approval: couldn't withdraw hold {} of a stopped request ({})", o.hold().id(),
                        e.getClass().getSimpleName());
            }
            return refused(p, o, answer, 409, "REQUEST_ENDED",
                    off ? WITHDRAWN_OFF : StopCause.personAnswerRefused(StopCause.ofCard(reason)));
        }
        return refusedWaiting(p, o, answer, 409, "REQUEST_ENDED", NOT_CHECKED);
    }

    /**
     * Build order step 71: until when a turn finishing this request's answer may still take steps after the request's
     * own time (the end of the time a result the person approved is kept for it), or null when none is kept or it
     * can't be read.
     */
    private Instant finishingUntil(Owned o, Instant now) {
        RequestResultStore r = results;
        if (r == null || o.hold().taskId() == null) {
            return null;
        }
        try {
            return r.window(o.hold().taskId(), o.env().tenant(), now).map(RequestResultStore.Window::until)
                    .orElse(null);
        } catch (RuntimeException e) {
            log.warn("Intent approval: the kept results of request {} couldn't be read ({})", o.hold().taskId(),
                    e.getClass().getSimpleName());
            return null;
        }
    }

    /**
     * What the run needs, from the hold's verified record: the agent's own credentials weren't involved, the agent is
     * recorded, both encrypted copies are intact and readable, and the recorded chain is the one the hold names (its
     * actor, and the verified person who owns the task at its root).
     */
    Prepared prepare(Owned o) {
        HoldEnvelope env = o.env();
        if (env.call() == null) {
            return Prepared.cannot("There's no action stored with this, so it can't be run from here.");
        }
        if (env.actor().ownCredentials()) {
            return Prepared.cannot("This action used the assistant's own sign-in to the service, so it can't be run "
                    + "from here.");
        }
        UUID agentId = parse(env.actor().agentId());
        if (agentId == null) {
            return Prepared.cannot("The assistant that asked for this isn't recorded, so it can't be run from here.");
        }
        String argsJson = store.argsJson(o.check()).orElse(null);
        String pdpJson = store.policyRequestJson(o.check()).orElse(null);
        if (argsJson == null || pdpJson == null) {
            return Prepared.cannot("This action's stored details can't be read, so it can't be run from here.");
        }
        Map<String, Object> args;
        PolicyEvaluationRequest request;
        try {
            args = READER.readValue(argsJson, new TypeReference<Map<String, Object>>() {
            });
            request = READER.readValue(pdpJson, PolicyEvaluationRequest.class);
        } catch (Exception e) {
            return Prepared.cannot("This action's stored details can't be read, so it can't be run from here.");
        }
        if (args == null || request == null) {
            return Prepared.cannot("This action's stored details can't be read, so it can't be run from here.");
        }
        ActChain chain = ActChain.fromClaim(request.getActChain());
        Principal root = chain.root();
        if (!IntentFactsService.actorKey(chain).equals(env.actor().key()) || root == null
                || root.type() != Principal.PrincipalType.HUMAN || !root.verified()
                || !env.owner().sub().equals(root.id()) || !env.owner().idp().equals(root.idp())) {
            return Prepared.cannot("This action's record doesn't match who asked for it, so it can't be run from "
                    + "here.");
        }
        LabelNow label = labelNow(labels, env);
        if (label.cannot() != null) {
            return Prepared.cannot(label.cannot());
        }
        // Build order step 88: a stopped-partway handover's hold keeps the other agent's task beside its inputs.
        CapabilityResult.Interruption peer = HoldCard.PEER_INTERRUPTED.name().equals(env.card())
                ? HoldService.peerTurnOf(args) : null;
        if (HoldCard.PEER_INTERRUPTED.name().equals(env.card()) && peer == null) {
            return Prepared.cannot("This action's stored details can't be read, so it can't be run from here.");
        }
        return new Prepared(HoldService.withoutPeerTurn(args), request, chain, agentId, label.label(), null, peer);
    }

    /**
     * The label that applies to the held tool now, if it is the one the step was checked with (build order step 35):
     * the same label at the same version (a label flagged Stale since still is), or none then and none now. A run is
     * decided with the review the person saw when it was held, or not at all: a label approved, changed, retired or
     * left behind at another address since then stops the run. A hold made before labels were recorded can't show
     * which one it was checked with, so it can't run either.
     */
    static LabelNow labelNow(ToolLabelCatalog catalog, HoldEnvelope env) {
        if (env.v() == HoldStore.FIRST_FORMAT) { // only the first format has no label recorded
            return new LabelNow(null, HELD_BEFORE_VERSIONS);
        }
        if (catalog == null || env.capability() == null) {
            return new LabelNow(null, REVIEW_UNREADABLE);
        }
        Optional<StoredLabel> now;
        try {
            now = catalog.applyingNow(env.tenant(), heldLabelType(env), env.capability().server(),
                    env.capability().original(), env.capability().publicName());
        } catch (RuntimeException e) {
            log.warn("Intent approval: the label of hold {}'s tool couldn't be read ({}); it can't run now", env.id(),
                    e.getClass().getSimpleName());
            return new LabelNow(null, REVIEW_UNREADABLE);
        }
        HoldEnvelope.Label held = env.label();
        if (held == null) {
            return now.isEmpty() ? new LabelNow(null, null) : new LabelNow(null, REVIEW_CHANGED);
        }
        if (now.isEmpty() || !now.get().id().toString().equals(held.id()) || now.get().version() != held.version()) {
            return new LabelNow(null, REVIEW_CHANGED);
        }
        return new LabelNow(now.get(), null);
    }

    /**
     * The kind of label a held step is decided by (build order step 88): its own kind, but a resource read through an
     * address template by the template's label, as when it was held.
     */
    private static CapabilityType heldLabelType(HoldEnvelope env) {
        CapabilityType held = CapabilityType.valueOf(env.capability().type());
        CapabilityType type = ToolLabelCatalog.labelType(held, env.capability().original());
        return type != null ? type : held;
    }

    /**
     * When no label decides a held step because what it uses changed since its review (build order step 41), that
     * label, which decides nothing, so the approved run says it changed, as the person's card did (build order step
     * 88). Null otherwise, and when the labels can't be read.
     */
    private StoredLabel changedNow(HoldEnvelope env) {
        if (labels == null || env.capability() == null) {
            return null;
        }
        try {
            return labels.changedByKey(env.tenant(), heldLabelType(env), env.capability().server(),
                    env.capability().original()).orElse(null);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * Null when no re-typing is needed or it matches; otherwise why not. A flagged order or send (outside content was
     * read, the request couldn't be read with confidence, or, since build order step 74, the value isn't one the person
     * typed in a message with pasted text in it) needs the person to type its amount or recipient.
     */
    private Reply retype(ApprovalGuard.Person p, Owned o, String answer, Prepared r, String retyped,
                         TaskEnvelope task) {
        HoldEnvelope env = o.env();
        if (!needsRetype(env)) {
            return null;
        }
        Object held = r.args().get(env.retypeArg());
        if (held == null) {
            return refusedWaiting(p, o, answer, 409, "CANNOT_RUN", "The value to confirm is missing from this action, "
                    + "so it can't be run from here. You can decline it.");
        }
        String what = retypeWhat(env);
        if (retyped == null || retyped.isBlank()) {
            return refusedWaiting(p, o, answer, 422, "RETYPE_NEEDED", "Type the " + what + " to confirm this action.");
        }
        if (retyped.length() > MAX_RETYPED || !typedAgain(env, r.args(), held, retyped, task)) {
            return refusedWaiting(p, o, answer, 422, "RETYPE_MISMATCH", "That doesn't match this action's " + what
                    + ". Nothing was run.");
        }
        return null;
    }

    /**
     * Whether what the person typed is the held step's value. An amount of money is read as the amounts in a message
     * are, in the step's own currency (build order step 114): 42.5 is what "42.50", "$42.50" and "USD 42.50" say, and
     * not what "EUR 42.50" says. Any other value, and one that can't be read as one amount, is compared as the facts
     * compare it.
     */
    private boolean typedAgain(HoldEnvelope env, Map<String, Object> args, Object held, String typed,
                               TaskEnvelope task) {
        DoorKinds k = kindsOf(task);
        if (ToolEffect.WRITE.name().equals(env.flags().effect()) && IntentFactsService.moneyInput(env.retypeArg())) {
            MessageScanner scanner = scanner();
            MessageScanner.Retypes read = scanner.inputRetypes(args, env.retypeArg(), k);
            if (read.typable() && read.values().size() == 1
                    && read.values().get(0).kind().startsWith(MessageScanner.AMOUNT_KIND + ":")) {
                MessageScanner.Retype want = read.values().get(0);
                return want.key().equals(scanner.typedKey(want.kind(), typed, k));
            }
        }
        return IntentFactsService.retypeMatches(env.flags().effect(), held, typed, task, k);
    }

    /**
     * Build order step 115: whether a card asks the person to type something again before it runs: how much, who gets
     * it, or a value of a handed-over message. For counting what cards ask of people.
     */
    public static boolean asksTyping(HoldEnvelope env) {
        return env != null && (needsRetype(env) || !env.retypes().isEmpty());
    }

    private static boolean needsRetype(HoldEnvelope env) {
        return env.flags() != null
                && (env.flags().outsideContent() || env.flags().fallback() || env.flags().pastedValue()
                || newRecipient(env))
                && env.retypeArg() != null;
    }

    /** Build order step 91: a send to someone the request didn't name, whose recipient the person types again. */
    static boolean newRecipient(HoldEnvelope env) {
        return env.asks() != null && env.asks().contains(HoldCard.NEW_RECIPIENT.name());
    }

    /**
     * Build order step 87: the exact message a held handover sends, as the other agent reads it: its text when the
     * step carries one, else its values as they are sent; null when there is none.
     */
    static String exactMessage(Map<String, Object> values) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        Object input = values.get("input");
        if (input instanceof String s) {
            return s;
        }
        try {
            return new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(values);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Why the card asks the person to type its value (build order step 74), for the page to say so: {@code pasted} when
     * the value isn't one they typed in a message with pasted text in it, else {@code outside} after outside content
     * was read, else {@code unread} when the request couldn't be read with confidence.
     */
    static String retypeBecause(HoldEnvelope.Flags f) {
        return f.pastedValue() ? "pasted" : f.outsideContent() ? "outside" : "unread";
    }

    /**
     * As {@link #retypeBecause(HoldEnvelope.Flags)}, but {@code unnamed} first for a recipient the request didn't name
     * (build order step 91).
     */
    static String retypeBecause(HoldEnvelope env) {
        return newRecipient(env) ? "unnamed" : retypeBecause(env.flags());
    }

    /** What the person types again: who a send goes to, else how much a change is, an amount when it is money. */
    private static String retypeWhat(HoldEnvelope env) {
        return ToolEffect.SEND.name().equals(env.flags().effect()) ? "recipient"
                : IntentFactsService.moneyInput(env.retypeArg()) ? "amount" : "quantity";
    }

    // ── Cards ────────────────────────────────────────────────────────────────────────────────────────────

    /** A waiting action as the approvals page shows it: plain words, every exact value, never internals. */
    private Map<String, Object> card(Owned o, Instant now, Map<String, String> agentNames, Wording said,
                                     String personApp) {
        StoredHold h = o.hold();
        HoldEnvelope env = o.env();
        boolean question = h.kind() == HoldKind.BUDGET;
        Prepared r = env.call() != null ? prepare(o) : null;
        CardWords w = words;
        EarlierUse uses = env.earlier();
        StoredTask stored = w != null || uses != null ? storedRequestOf(o, now) : null;
        TaskEnvelope task = stored != null ? stored.envelope() : null;
        // Build order step 113: a step with values from earlier messages can be approved only while the request's list of
        // them can be read: what the card can't restate, or ask about, nobody agrees to.
        List<EarlierValue> earlier = EarlierCard.valuesOf(uses, task);
        boolean unread = uses != null && earlier == null;
        // Build order step 98: releasing a kept answer runs nothing, so whether the read could run again doesn't count.
        boolean canRun = (env.call() == null || r.cannot() == null || answerHeld(h)) && !unread;
        // ... and one that asks which of them the person means asks it blind: whatever shows the step's own value comes
        // with the question, for the page to show once they picked that one.
        boolean blind = uses != null && uses.pick() != null;

        Map<String, Object> tool = new LinkedHashMap<>();
        tool.put("name", env.capability().publicName());
        tool.put("service", env.capability().server());
        tool.put("action", env.capability().original());

        Map<String, Object> card = new LinkedHashMap<>();
        card.put("id", h.id().toString());
        card.put("ref", ref(h.id()));
        card.put("kind", question ? "continue" : "action");
        card.put("title", title(h.card(), said, typeOf(env)));
        card.put("step", stepWord(env)); // build order step 88: a tool call, a handover, a prompt or a read
        card.put("answerHeld", answerHeld(h) ? Boolean.TRUE : null); // build order step 98: Release or Decline
        // Build order step 53: the label and its meaning every screen shows, and who asked.
        card.put("label", label(o, now, said));
        card.put("meaning", meaning(o, now, said));
        card.put("ruleKind", ruleKind(env));
        card.put("reason", sentence(env.reason()));
        // Build order step 20: the reason came from an admin's ask policy, so the page can say whose words they are.
        card.put("reasonBy", HoldService.adminReason(h.card(), env.reason()) ? "admin" : null);
        // ... and when the ask policy asked along with a reason that leads the card, its reason is shown beside it.
        String also = holds.alsoAskedReason(h.card(), env.asks(), env.tenant(), env.askedBy());
        card.put("adminReason", also != null ? sentence(also) : null);
        card.put("tool", tool);
        Map<String, Object> values = r != null && r.args() != null ? r.args() : shownValues(o);
        card.put("values", blind ? null : values);
        // What the card says first (engine plan step 16): what will happen, read from the exact values above by the
        // label the step was held under, so the words and the values can't disagree; which assistant asked; and the
        // request it belongs to, whose summary carries the time of the person's message. Each is null when it can't
        // be read or verified, and the page then words the card from the rest.
        StoredLabel held = w != null ? heldLabel(env, r) : null;
        DoorKinds cardKinds = w != null ? cardKinds(task, env.tenant(), personApp) : null;
        card.put("effect", effect(env));
        Map<String, Object> roles = w != null ? roles(held, env, values, task, cardKinds, scanner()) : null;
        card.put("roles", blind ? null : roles);
        card.put("agent", w != null ? agentName(w.agents(), env, agentNames) : null);
        card.put("request", w != null && stored != null && w.views() != null ? w.views().summary(stored) : null);
        // Build order step 79: the request's first card for a change or a send says what the gateway understood the
        // request to be, once, so a misread request is caught before anything that matters runs.
        card.put("understood", card.get("request") != null && firstConsequential(o) ? understood(said) : null);
        // A step asked for only on a condition (build order step 68): the condition, in the person's own words, so they
        // can tell whether it holds. Only on their own card, never in a record or a reason. Since build order step 113
        // also when another reason leads the card.
        HoldCard onlyAsked = onlyAsked(h.card(), env);
        card.put("conditions", (h.card() == HoldCard.CONDITION || onlyAsked == HoldCard.CONDITION) && task != null
                ? conditions(task.task(), effect(env), held != null ? held.label() : null, r != null ? r.args() : null,
                cardKinds) : null);
        // Build order step 75: values the person named only in an earlier message are restated, never used silently;
        // since build order step 113 with how each got there, as the checks of the step found it.
        List<String> about = new ArrayList<>(uses == null ? EarlierCard.lines(task, held != null && held.label() != null
                && values != null ? held.label().targets(values) : List.of(), cardKinds, said)
                : unread ? List.of() : EarlierCard.lines(earlier, uses.used(), said));
        int restated = about.size();
        // Build order step 83: a card that asks about inputs nobody has reviewed shows each with the exact value this
        // step gives it, so the person sees what they would approve, not only its name.
        if (h.card() == HoldCard.UNCOVERED_INPUT && values != null) {
            StoredLabel reviewed = held != null ? held : heldLabel(env, r);
            if (reviewed != null && reviewed.label() != null) {
                for (String input : reviewed.label().uncovered(values)) {
                    about.add(uncoveredWarning(input, values.get(input)));
                }
            }
        }
        List<String> warned = warnings(env, question, said);
        if (blind) {
            Map<String, Object> then = new LinkedHashMap<>();
            then.put("values", values);
            then.put("roles", roles);
            then.put("warnings", about);
            card.put("pick", unread ? null : EarlierCard.question(uses.pick(), earlier, then));
        } else {
            warned.addAll(0, about.subList(0, restated));
            warned.addAll(about.subList(restated, about.size()));
        }
        if (h.card() == HoldCard.UNCOVERED_INPUT && env.asks() != null
                && env.asks().contains(HoldCard.FREE_TEXT.name())) {
            warned.add(0, sentence(title(HoldCard.FREE_TEXT, said))); // the reason names the input, not what it carries
        }
        if (onlyAsked != null) {
            warned.add(0, sentence(title(onlyAsked, said)));
        }
        card.put("warnings", warned);
        // Build order step 90: a card asked for after the assistant read outside content says so first, as a banner.
        card.put("outside", outsideBanner(env, said));
        Map<String, Object> retype = null;
        if (needsRetype(env) && r != null && r.args() != null && r.args().get(env.retypeArg()) != null) {
            retype = new LinkedHashMap<>();
            retype.put("field", env.retypeArg());
            retype.put("what", retypeWhat(env));
            retype.put("because", retypeBecause(env)); // build order step 91: "unnamed" for a new recipient
        }
        card.put("retype", retype);
        // Build order step 87: work handed to another agent shows the exact message it sends, and a box for each value
        // in it the request doesn't have, in the order the person types them.
        boolean handover = "SKILL".equals(env.capability().type());
        card.put("message", handover ? exactMessage(values) : null);
        List<Map<String, Object>> typeAgain = new ArrayList<>();
        for (HoldEnvelope.Retype t : env.retypes()) {
            Map<String, Object> box = new LinkedHashMap<>();
            box.put("what", t.words());
            typeAgain.add(box);
        }
        card.put("retypeValues", typeAgain.isEmpty() ? null : typeAgain);
        // Build order step 88: work handed to another agent that stopped partway shows what it said, and asks the
        // person for the reply that goes to it.
        CapabilityResult.Interruption peer = r != null ? r.peer() : null;
        card.put("partway", peer == null ? null : Map.of("said", peer.said(), "signIn", peer.signIn()));
        card.put("reply", peer != null ? Map.of("max", MAX_REPLY) : null);
        card.put("answers", question ? List.of("continue", "stop") : List.of("approve", "reject"));
        card.put("canRun", canRun);
        String cannot = canRun ? null : r != null && r.cannot() != null ? r.cannot() : EarlierCard.UNREADABLE;
        card.put("note", canRun ? null
                : cannot + (question ? " Continue still allows more " + said.calls() + "." : " You can decline it."));
        card.put("heldAt", Instant.ofEpochSecond(env.iat()).toString());
        card.put("expiresAt", Instant.ofEpochSecond(env.exp()).toString());
        return card;
    }

    /**
     * Build order step 113: that the request only asked about the held change or send, asked for it on a condition, or
     * asked only for information, when another reason leads its card, such as an input nobody reviewed; without it, a
     * person who only asked a question could approve a change they never asked for. Null when the card's own title says
     * it, when nothing of the sort asked, when what the step does isn't known (its tool isn't reviewed), and for a
     * request that couldn't be read: the card says that instead.
     */
    static HoldCard onlyAsked(HoldCard lead, HoldEnvelope env) {
        List<String> asks = env.asks();
        if (asks == null || env.flags() != null && env.flags().fallback()
                || asks.contains(HoldCard.UNLABELLED.name()) || asks.contains(HoldCard.CHANGED_TOOL.name())) {
            return null;
        }
        for (HoldCard c : IntentRules.onlyAsked()) {
            if (c == lead) {
                return null;
            }
            if (asks.contains(c.name())) {
                return c;
            }
        }
        return null;
    }

    /**
     * The request this action belongs to, verified as the person's own (its stored bytes, its version, its owner and
     * tenant), also once it has ended or was stopped; null otherwise.
     */
    private TaskEnvelope requestOf(Owned o, Instant now) {
        StoredTask t = storedRequestOf(o, now);
        return t != null ? t.envelope() : null;
    }

    /** As {@link #requestOf}, with where it stands: its status, and its plan when it has one (build order step 114). */
    private StoredTask storedRequestOf(Owned o, Instant now) {
        HoldEnvelope env = o.env();
        if (o.hold().taskId() == null || env.task() == null || env.owner() == null) {
            return null;
        }
        try {
            TaskCheck t = tasks.check(o.hold().taskId(), env.task().s256(), env.owner().sub(), env.owner().idp(),
                    env.tenant(), now, true);
            return switch (t.result()) {
                case VALID, STOPPED, REVOKED, SUPERSEDED, EXPIRED -> t.task() != null && t.task().envelope() != null
                        ? t.task() : null;
                default -> null;
            };
        } catch (RuntimeException e) {
            log.warn("Intent approval: a card's request couldn't be read ({})", e.getClass().getSimpleName());
            return null;
        }
    }

    /**
     * The conditions a request put on what a held step does (build order step 68), each once, as the person wrote them:
     * its parts asked for only on a condition that change, for a step that changes, or send, for one that sends (both
     * when the step's effect wasn't known); every such part's when none of them matches. At most the most a part keeps.
     */
    static List<String> conditions(TaskSpec spec, String effect) {
        return conditions(spec, effect, null, null, null);
    }

    /**
     * As above, for the held step itself: the conditions of the parts it does, read as its decision read them (its
     * way and values, under the label it was held with); those of every part of its effect when it does none of them
     * or its label or values can't be read now, and of every part when its effect asked none: more, never fewer.
     */
    static List<String> conditions(TaskSpec spec, String effect, ToolLabel label, Map<String, Object> args,
                                   DoorKinds kinds) {
        if (spec == null || spec.clauses() == null) {
            return List.of();
        }
        Clause.Effect wanted = ToolEffect.WRITE.name().equals(effect) ? Clause.Effect.CHANGE
                : ToolEffect.SEND.name().equals(effect) ? Clause.Effect.SEND : null;
        boolean exact = label != null && args != null;
        List<String> doing = new ArrayList<>();
        List<String> ofEffect = new ArrayList<>();
        List<String> all = new ArrayList<>();
        for (Clause c : spec.clauses()) {
            if (c == null || c.polarity() != Clause.Polarity.DO || c.mood() != Clause.Mood.CONDITION) {
                continue;
            }
            boolean sameEffect = wanted == null || c.effect() == wanted;
            boolean does = sameEffect && exact && IntentFactsService.does(c, label, args, kinds);
            for (TaskSlot t : c.conditions()) {
                if (t == null || t.value() == null || t.value().isBlank()) {
                    continue;
                }
                String text = t.value().strip();
                addOnce(all, text);
                if (sameEffect) {
                    addOnce(ofEffect, text);
                }
                if (does) {
                    addOnce(doing, text);
                }
            }
        }
        List<String> out = !doing.isEmpty() ? doing : !ofEffect.isEmpty() ? ofEffect : all;
        return List.copyOf(out.subList(0, Math.min(out.size(), Clause.MOST_CONDITIONS)));
    }

    private static void addOnce(List<String> list, String text) {
        if (!list.contains(text)) {
            list.add(text);
        }
    }

    /**
     * Build order step 79: whether this card is its request's first card for a change or a send, the one card that
     * says what the gateway understood the request to be before anything that matters runs (AP2: the understood intent
     * is confirmed before acting). An earlier card counts only when it verifies; cards made in the same second are
     * taken in the order of their ids, so every read picks the same one. False when this card isn't one, or its
     * request's cards can't be read.
     */
    boolean firstConsequential(Owned o) {
        StoredHold h = o.hold();
        if (h.kind() != HoldKind.CALL || h.taskId() == null || !consequential(o.env())) {
            return false;
        }
        try {
            for (StoredHold row : store.forTask(h.taskId())) {
                if (h.id().equals(row.id()) || row.kind() != HoldKind.CALL) {
                    continue;
                }
                HoldCheck c = store.verify(row.id());
                StoredHold other = c.isValid() ? c.hold() : null;
                if (other != null && other.envelope() != null && h.taskId().equals(other.taskId())
                        && consequential(other.envelope()) && before(other, h)) {
                    return false;
                }
            }
            return true;
        } catch (RuntimeException e) {
            log.warn("Intent approval: a request's cards couldn't be read ({})", e.getClass().getSimpleName());
            return false;
        }
    }

    /** Whether one verified card was made before another: by the second it was made in, then by its id. */
    static boolean before(StoredHold a, StoredHold b) {
        long at = a.envelope().iat();
        long bt = b.envelope().iat();
        return at != bt ? at < bt : a.id().toString().compareTo(b.id().toString()) < 0;
    }

    /** The heading and the check over what the gateway understood a request to be, in the door's words. */
    static Map<String, Object> understood(Wording said) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("title", said.text(WordingKey.CARD_UNDERSTOOD));
        m.put("check", said.text(WordingKey.CARD_UNDERSTOOD_CHECK));
        return m;
    }

    /** Whether a held step changes or sends something, as its hold recorded it. */
    static boolean consequential(HoldEnvelope env) {
        String e = env != null ? effect(env) : null;
        return ToolEffect.WRITE.name().equals(e) || ToolEffect.SEND.name().equals(e);
    }

    /** The held step's effect as its hold recorded it (READ, WRITE or SEND); null when it wasn't known. */
    static String effect(HoldEnvelope env) {
        String e = env.flags() != null ? env.flags().effect() : null;
        for (ToolEffect known : ToolEffect.values()) {
            if (known.name().equals(e)) {
                return e;
            }
        }
        return null;
    }

    /**
     * The values the step's label gives a role (engine plan step 16): its targets (at most the summary's number by
     * value, the rest counted), its action, its quantity and its recipient, each exactly as the card's values hold it,
     * and whether that recipient is the person who asked (null when that can't be known). A change also carries what
     * the door's config pack calls it, and its quantity as an amount of money when it is one. Only under the label the
     * step was held with: none for a tool nobody reviewed, a label that didn't match the tool, or a label whose effect
     * has changed since.
     */
    static Map<String, Object> roles(StoredLabel held, HoldEnvelope env, Map<String, Object> values,
                                     TaskEnvelope task, DoorKinds kinds, MessageScanner scanner) {
        String effect = effect(env);
        if (held == null || values == null || effect == null || env.flags().labelBroken()
                || env.capability() == null) {
            return null;
        }
        ToolLabel label = held.label();
        if (label == null || label.effect() == null || !label.effect().name().equals(effect)) {
            return null;
        }
        List<String> targets = label.targets(values);
        int listed = Math.min(targets.size(), TaskSummary.LISTED_MOST);
        String to = label.recipient(values).orElse(null);
        String ownerEmail = task != null && task.owner() != null ? task.owner().email() : null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("does", label.effect() == ToolEffect.WRITE && kinds != null
                ? kinds.changeThrough(env.capability().publicName()).orElse(null) : null);
        out.put("amount", moneyOf(values, label.quantityArg(), kinds, scanner));
        out.put("targets", List.copyOf(targets.subList(0, listed)));
        out.put("moreTargets", targets.size() - listed);
        out.put("action", label.action(values).orElse(null));
        out.put("quantity", label.quantity(values).orElse(null));
        out.put("recipient", to);
        // Whether the recipient is the person who asked: "me" always is; an address only when the request's owner
        // is known, so an unverified request claims neither.
        out.put("toYou", to == null ? null : TaskSummary.isOwner(to, ownerEmail, kinds) ? Boolean.TRUE
                : ownerEmail != null && !ownerEmail.isBlank() ? Boolean.FALSE : null);
        // Build order step 98: a recipient a directory tool found for a name the person wrote says so.
        out.put("found", to != null && task != null && task.task() != null && task.task().foundRecipients().stream()
                .anyMatch(f -> kinds != null ? kinds.same(DoorKinds.RECIPIENT, f, to) : f.equalsIgnoreCase(to.trim()))
                ? Boolean.TRUE : null);
        return out;
    }

    /**
     * An input as an amount of money with its currency ("USD 84.00"), read as the limits on money read it. Null for an
     * input that holds no money, and unless its whole value is one plain number read for sure: "84 (was USD 90)" holds
     * an amount that isn't what the value says, so the card shows it only as it is.
     */
    private static String moneyOf(Map<String, Object> values, String input, DoorKinds kinds, MessageScanner scanner) {
        Object value = input == null ? null : values.get(input);
        if (!(value instanceof Number) && !(value instanceof String s && s.strip().matches("[0-9][0-9.,]*"))) {
            return null;
        }
        MessageScanner.Retypes read = scanner.inputRetypes(values, input, kinds);
        if (!read.typable() || read.values().size() != 1
                || !read.values().get(0).kind().startsWith(MessageScanner.AMOUNT_KIND + ":")) {
            return null;
        }
        String[] amount = read.values().get(0).key().split(":", 2);
        return MoneyTotals.shown(amount[0], Long.parseLong(amount[1]));
    }

    /**
     * The label a card's values are named by: the one its step was checked with, when it applies now exactly as then
     * (build order step 35). Null for a card with no call, for a tool nobody reviewed, and once the review changed.
     */
    private StoredLabel heldLabel(HoldEnvelope env, Prepared r) {
        if (env.call() == null) {
            return null;
        }
        if (r != null && r.cannot() == null) {
            return r.label();
        }
        LabelNow now = labelNow(labels, env);
        return now.cannot() == null ? now.label() : null;
    }

    /**
     * The asking assistant's registered name in this hold's tenant, or null: never an internal key. Each assistant is
     * looked up once per list.
     */
    private static String agentName(GatewayAgentRepository repo, HoldEnvelope env, Map<String, String> seen) {
        UUID id = env.actor() != null ? parse(env.actor().agentId()) : null;
        if (repo == null || id == null || env.tenant() == null) {
            return null;
        }
        String key = id + "|" + env.tenant();
        if (seen.containsKey(key)) {
            return seen.get(key);
        }
        String name = null;
        try {
            name = repo.findById(id)
                    .filter(a -> env.tenant().equals(a.getWsTenantName()))
                    .map(GatewayAgentEntity::getAgentName)
                    .map(String::trim)
                    .filter(n -> !n.isEmpty())
                    .orElse(null);
        } catch (RuntimeException e) {
            log.warn("Intent approval: a card's assistant couldn't be read ({})", e.getClass().getSimpleName());
        }
        seen.put(key, name);
        return name;
    }

    /** The held call's exact inputs for the card, read on their own (also for an action that can't run here). */
    private Map<String, Object> shownValues(Owned o) {
        if (o.env().call() == null) {
            return null;
        }
        String json = store.argsJson(o.check()).orElse(null);
        if (json == null) {
            return null;
        }
        try {
            return READER.readValue(json, new TypeReference<Map<String, Object>>() {
            });
        } catch (Exception e) {
            return null;
        }
    }

    /** Build order step 88: the address a held resource read keeps, or null when it has none. */
    static String heldAddress(Map<String, Object> args) {
        Object address = args != null ? args.get(HoldService.RESOURCE_ADDRESS) : null;
        return address instanceof String s && !s.isBlank() ? s : null;
    }

    /** A card's title in the gateway's neutral words. */
    static String title(HoldCard card) {
        return title(card, Wording.NEUTRAL);
    }

    /**
     * Build order step 88: a card's title for the kind of step it holds. A prompt's or a resource read's card says
     * what it uses or reads where a tool call's says "tool"; every other title reads as for a tool call.
     */
    static String title(HoldCard card, Wording w, CapabilityType type) {
        if (type == CapabilityType.PROMPT) {
            switch (card) {
                case CHANGED_TOOL -> {
                    return "This uses a prompt that changed since it was reviewed";
                }
                case UNLABELLED -> {
                    return "This uses a prompt nobody has reviewed yet";
                }
                case UNCOVERED_INPUT -> {
                    return "This uses an input of the prompt nobody has reviewed";
                }
                default -> {
                    return title(card, w);
                }
            }
        }
        if (type == CapabilityType.RESOURCE) {
            switch (card) {
                case CHANGED_TOOL -> {
                    return "This reads a resource that changed since it was reviewed";
                }
                case UNLABELLED -> {
                    return "This reads a resource nobody has reviewed yet";
                }
                case UNCOVERED_INPUT -> {
                    return "This reads a resource with an input nobody has reviewed";
                }
                default -> {
                    return title(card, w);
                }
            }
        }
        return title(card, w);
    }

    /** The kind of step a hold holds, from its sealed record: a tool call unless it names another kind. */
    static CapabilityType typeOf(HoldEnvelope env) {
        String type = env != null && env.capability() != null ? env.capability().type() : null;
        if (CapabilityType.SKILL.name().equals(type)) {
            return CapabilityType.SKILL;
        }
        if (CapabilityType.PROMPT.name().equals(type)) {
            return CapabilityType.PROMPT;
        }
        if (CapabilityType.RESOURCE.name().equals(type)) {
            return CapabilityType.RESOURCE;
        }
        return CapabilityType.TOOL;
    }

    /** Build order step 88: the screens' word for the kind of step a hold holds. */
    static String stepWord(HoldEnvelope env) {
        return switch (typeOf(env)) {
            case SKILL -> "handover";
            case PROMPT -> "prompt";
            case RESOURCE -> "resource";
            default -> "tool";
        };
    }

    /**
     * A card's title (build order step 52): a change, a send and the "continue?" question in the words of the
     * person's app; the others in the gateway's own.
     */
    static String title(HoldCard card, Wording w) {
        return switch (card) {
            case PLAN -> "A plan for you to confirm before anything runs"; // build order step 114
            case HANDOVER -> "This hands your request to another assistant";
            case CHANGED_TOOL -> "This uses a tool that changed since it was reviewed";
            case UNLABELLED -> "This uses a tool nobody has reviewed yet";
            case UNCOVERED_INPUT -> "This uses an input of the tool nobody has reviewed";
            case CONDITION -> w.text(WordingKey.CARD_CONDITION);
            case QUESTION -> w.text(WordingKey.CARD_QUESTION);
            case CHANGE_IN_RESEARCH -> w.text(WordingKey.CARD_CHANGE_IN_READ);
            case CHANGE_NOT_CONFIRMED -> w.text(WordingKey.CARD_CHANGE_TO_CONFIRM);
            case NEW_RECIPIENT -> "This sends to someone your request didn't name"; // build order step 91
            case SEND -> w.text(WordingKey.CARD_SEND_TO_CONFIRM);
            case FREE_TEXT -> "This step's text carries an address or an amount your request doesn't include";
            case BUDGET -> w.text(WordingKey.CARD_MORE_CALLS);
            case ADD -> w.text(WordingKey.CARD_ADD);
            case POLICY -> "An approval rule asks you to confirm this action";
            case PEER_INTERRUPTED -> "The other assistant stopped partway and needs more from you";
            // Build order step 98: the read ran; its answer waits for the person.
            case ANSWER_HELD -> "This answer waits for you: what it read came from an earlier answer, not your words";
        };
    }

    /**
     * Adds the warning, first, when the person's message named something no approved alias matched (build order step
     * 78): the request took no value from it, so the value a card asks to add is the agent's pick, never the gateway's.
     */
    static void unmatchedWarning(TaskEnvelope task, Wording w, List<String> warned) {
        if (task == null || task.task() == null) {
            return;
        }
        List<String> names = new ArrayList<>(new java.util.LinkedHashSet<>(
                task.task().unmatchedNames().stream().map(TaskSlot::value).toList()));
        if (!names.isEmpty()) {
            warned.add(0, w.text(WordingKey.CARD_UNMATCHED_NAME, names.size(), Map.of("names", joined(names))));
        }
    }

    /** At most this many characters of a value a card shows in a sentence; the exact value stays in its details. */
    static final int SHOWN_VALUE_MAX = 200;

    /**
     * One input nobody has reviewed, with the value this step gives it (build order step 83): text as it is, anything
     * else as JSON, shortened past {@value #SHOWN_VALUE_MAX} characters.
     */
    static String uncoveredWarning(String input, Object value) {
        String shown;
        if (value instanceof String text) {
            shown = text;
        } else {
            try {
                shown = READER.writeValueAsString(value);
            } catch (Exception e) {
                shown = String.valueOf(value);
            }
        }
        if (shown.codePointCount(0, shown.length()) > SHOWN_VALUE_MAX) {
            shown = shown.substring(0, shown.offsetByCodePoints(0, SHOWN_VALUE_MAX)) + "\u2026";
        }
        return "Nobody has said what the input '" + input + "' is for. This step gives it: " + shown;
    }

    /**
     * Build order step 90: the banner on a card asked for after the assistant read outside content, in the door's
     * words; null for any other card. Such a card also asks the person to type again every value it passes on that the
     * request lacks.
     */
    static String outsideBanner(HoldEnvelope env, Wording w) {
        HoldEnvelope.Flags f = env != null ? env.flags() : null;
        return f != null && f.outsideContent() ? w.text(WordingKey.CARD_OUTSIDE_CONTENT) : null;
    }

    private static List<String> warnings(HoldEnvelope env, boolean question, Wording w) {
        List<String> out = new ArrayList<>();
        HoldEnvelope.Flags f = env.flags();
        if (f == null) {
            return out;
        }
        if (f.pastedValue()) {
            out.add(w.text(WordingKey.CARD_PASTED_VALUE)); // build order step 74
        }
        if (f.fallback()) {
            out.add("Your request couldn't be read with confidence, so this needs your confirmation.");
        }
        if (f.budgetReached() && !question) {
            out.add("This request has used its allowance of steps.");
        }
        if (f.labelBroken()) {
            out.add("This tool's review doesn't match the tool.");
        }
        return out;
    }

    /**
     * Where an action stands, as one short label (build order step 53): the same on the request box, the My requests
     * page and the approvals page, in the words of the app the request came through.
     */
    static String label(Owned o, Instant now, Wording w) {
        StoredHold h = o.hold();
        boolean question = h.kind() == HoldKind.BUDGET;
        if (h.kind() == HoldKind.PLAN) {
            String stands = PlanCard.label(h, now); // build order step 114
            return stands != null ? stands : withdrawnLabel(h, "Withdrawn");
        }
        if (answerHeld(h)) {
            // Build order step 98: an answer kept for the person, released to the assistant or not.
            return switch (statusWord(h, now)) {
                case "waiting" -> "Waiting for you";
                case "running" -> "Releasing";
                case "done" -> "Released";
                case "failed", "unknown" -> "Couldn't be released";
                case "declined" -> "Not released";
                case "expired" -> "Expired";
                default -> withdrawnLabel(h, "Withdrawn");
            };
        }
        if (h.kind() == HoldKind.ADD) {
            // Build order step 69: a value to add, and what became of the step waiting on it, if any.
            return switch (statusWord(h, now)) {
                case "waiting" -> "Waiting for you";
                case "added", "done" -> "Added";
                case "running" -> "Added; running";
                case "failed" -> "Added, but the waiting " + w.call() + " didn't go through";
                case "unknown" -> "Added; whether the waiting " + w.call() + " ran is unknown";
                case "declined" -> "Not added";
                case "expired" -> "Expired";
                default -> withdrawnLabel(h, "Withdrawn");
            };
        }
        return switch (statusWord(h, now)) {
            case "waiting" -> "Waiting for you";
            case "running" -> "Running";
            case "done" -> question ? "Continued" : "Approved";
            case "failed" -> question ? "Continued, but the " + w.call() + " didn't go through"
                    : "Approved, but it didn't go through";
            case "unknown" -> question ? "Continued; whether the " + w.call() + " ran is unknown"
                    : "Approved; whether it ran is unknown";
            // Build order step 113: the person meant another of their earlier values than the step used.
            case "declined" -> h.pickedOther() >= 0 ? "Not the one you meant" : "Declined";
            case "expired" -> "Expired";
            // One an administrator withdrew, alone or by ending its request, says so (step 13); one withdrawn because
            // its request ran a step while task checks were off says "Withdrawn", even a "continue?" one.
            default -> withdrawnLabel(h, question && !withdrawn(h) ? "Stopped" : "Withdrawn");
        };
    }

    /**
     * The label of a withdrawn card: by an administrator (step 13), no longer needed after the person's newer message,
     * or replaced by their newer request (step 72); {@code otherwise} for any other.
     */
    private static String withdrawnLabel(StoredHold h, String otherwise) {
        String by = withdrawnBy(h);
        if (WITHDRAWN_BY_ADMIN.equals(by)) {
            return "Withdrawn by an administrator";
        }
        if (WITHDRAWN_BY_NEWER_MESSAGE.equals(by)) {
            return "No longer needed";
        }
        if (WITHDRAWN_BY_REPLACED.equals(by)) {
            return "Replaced by your newer request";
        }
        return otherwise;
    }

    /**
     * What an action's state means for its request, and what the person can do (build order step 53): for one nobody
     * answered in time, that nothing more ran and they can send their message again; for a "continue?" question still
     * waiting, what each answer does. Null for any other, in the words of the app the request came through.
     */
    static String meaning(Owned o, Instant now, Wording w) {
        StoredHold h = o.hold();
        boolean question = h.kind() == HoldKind.BUDGET;
        boolean carriesCall = o.env().call() != null;
        String status = statusWord(h, now);
        if (h.kind() == HoldKind.PLAN) {
            return PlanCard.meaning(h, now); // build order step 114
        }
        if (h.kind() == HoldKind.ADD) {
            if ("expired".equals(status)) {
                return "Nobody answered in time, so it wasn't added and nothing waiting on it ran. Send your message "
                        + "again if you still want it.";
            }
            return "waiting".equals(status) ? addMeaning(w) : null;
        }
        if ("expired".equals(status)) {
            if (!question) {
                return "Nobody answered in time, so nothing ran. Send your message again if you still want it.";
            }
            return carriesCall
                    ? "Nobody answered in time, so the waiting " + w.call() + " didn't run and this request got no more "
                    + w.calls() + ". Send your message again if you still want them."
                    : "Nobody answered in time, so this request got no more " + w.calls() + ". Send your message "
                    + "again if you still want them.";
        }
        if ("waiting".equals(status) && question) {
            return carriesCall
                    ? "Continue allows more " + w.calls() + " for this request and runs the waiting " + w.call()
                    + " once (its result shows on the approvals page). Stop ends this request."
                    : "Continue allows more " + w.calls() + " for this request. Stop ends this request.";
        }
        return null;
    }

    /** Who asked the person about an action (build order step 53): the gateway's own rules, or an administrator's. */
    static String ruleKind(HoldEnvelope env) {
        return com.ws.wsAgenticSecurityGateway.intent.model.RuleKind.ofAsk(env != null ? env.askedBy() : null).name();
    }

    /**
     * Where a card stands, in one word for every screen. A confirmed plan (build order step 114) reads "confirmed",
     * also once the request went on with it: nothing ran for the card itself, as "done" would say.
     */
    static String statusWord(StoredHold h, Instant now) {
        if (h.kind() == HoldKind.PLAN && h.status().isAdded()) {
            return PlanCard.STATUS_CONFIRMED;
        }
        return switch (h.status()) {
            case PENDING -> h.pendingAt(now) ? "waiting" : "expired";
            case EXECUTING -> "running";
            case APPROVED -> h.kind() == HoldKind.ADD ? "added" : "approved"; // only a value to add rests here
            case DONE -> "done";
            case FAILED -> "failed";
            case OUTCOME_UNKNOWN -> "unknown";
            case REJECTED -> "declined";
            case EXPIRED -> "expired";
            case CANCELLED -> "cancelled";
        };
    }

    static String statusMessage(Owned o, Instant now) {
        return statusMessage(o, now, Wording.NEUTRAL);
    }

    /** Where an action stands, in the words of the person's app. */
    static String statusMessage(Owned o, Instant now, Wording w) {
        StoredHold h = o.hold();
        boolean question = h.kind() == HoldKind.BUDGET;
        if (h.kind() == HoldKind.ADD) {
            return addStatusMessage(o, now, w);
        }
        if (h.kind() == HoldKind.PLAN && h.status() != HoldStatus.CANCELLED) {
            return PlanCard.message(h, now); // build order step 114
        }
        if (answerHeld(h)) {
            return heldStatusMessage(h, now);
        }
        return switch (h.status()) {
            case PENDING -> h.pendingAt(now) ? "Waiting for your answer." : "Nobody answered in time. It won't run.";
            case EXECUTING -> "It's running now.";
            case APPROVED -> "It was approved.";
            case DONE -> question && o.env().call() == null ? "You continued this request." : "It ran once.";
            case FAILED -> question ? "You continued this request, but its waiting " + w.call() + " didn't go through."
                    : "It didn't go through.";
            case OUTCOME_UNKNOWN -> "Whether it ran is unknown. It won't run again.";
            case REJECTED -> h.pickedOther() >= 0 ? "You meant a different one, so it didn't run."
                    : "You declined it. It won't run.";
            case EXPIRED -> "Nobody answered in time. It won't run.";
            // Step 23: a card a limit withdrew names the limit, with the number it kept.
            case CANCELLED -> h.withdrawnForIntentOff() ? WITHDRAWN_OFF
                    : StopCause.personCard(StopCause.ofCard(h.statusReason()));
        };
    }

    /** Build order step 98: whether the card keeps a read's answer for the person to release. */
    static boolean answerHeld(StoredHold h) {
        return h.kind() == HoldKind.CALL && h.card() == HoldCard.ANSWER_HELD;
    }

    /** Where an answer kept for the person stands (build order step 98): the read ran once, whatever the answer. */
    static String heldStatusMessage(StoredHold h, Instant now) {
        return switch (h.status()) {
            case PENDING -> h.pendingAt(now) ? "Waiting for your answer." : "Nobody answered in time. The assistant "
                    + "won't get this answer.";
            case EXECUTING, APPROVED -> "It's being released now.";
            case DONE -> "You released it. The assistant gets it once, when it finishes your request.";
            case FAILED, OUTCOME_UNKNOWN -> "It couldn't be released, so the assistant won't get it.";
            case REJECTED -> "You declined it. The assistant won't get this answer.";
            case EXPIRED -> "Nobody answered in time. The assistant won't get this answer.";
            case CANCELLED -> h.withdrawnForIntentOff() ? WITHDRAWN_OFF
                    : StopCause.personCard(StopCause.ofCard(h.statusReason()));
        };
    }

    /** Where a value to add stands (build order step 69), in the words of the person's app. */
    static String addStatusMessage(Owned o, Instant now, Wording w) {
        StoredHold h = o.hold();
        return switch (h.status()) {
            case PENDING -> h.pendingAt(now) ? "Waiting for your answer." : "Nobody answered in time. It wasn't added.";
            case APPROVED -> "You added it to this request.";
            case EXECUTING -> "You added it. The " + w.call() + " waiting on it is running now.";
            case DONE -> "You added it. The " + w.call() + " waiting on it ran once.";
            case FAILED -> "You added it, but the " + w.call() + " waiting on it didn't go through.";
            case OUTCOME_UNKNOWN -> "You added it. Whether the " + w.call() + " waiting on it ran is unknown.";
            case REJECTED -> "You chose not to add it. It won't be used in this request.";
            case EXPIRED -> "Nobody answered in time. It wasn't added.";
            case CANCELLED -> h.withdrawnForIntentOff() ? WITHDRAWN_OFF
                    : StopCause.personCard(StopCause.ofCard(h.statusReason()));
        };
    }

    /** Whether a card ended because it was withdrawn (its request took a step while task checks were off). */
    static boolean withdrawn(StoredHold h) {
        return h != null && h.withdrawnForIntentOff();
    }

    /** Build order step 56: an answer whose record couldn't be saved wasn't used. */
    static final String ANSWER_NOT_RECORDED = "Your answer couldn't be saved, so it wasn't used and nothing ran. It's "
            + "still waiting for you; try again in a moment.";

    /** {@code withdrawnBy}'s value for a card an administrator withdrew, alone or by ending its request (step 13). */
    static final String WITHDRAWN_BY_ADMIN = "admin";

    /** {@code withdrawnBy}'s value for a card the person's newer message closed as no longer needed (step 72). */
    static final String WITHDRAWN_BY_NEWER_MESSAGE = "newer-message";

    /** {@code withdrawnBy}'s value for a card the person's newer request replaced (step 72). */
    static final String WITHDRAWN_BY_REPLACED = "replaced";

    /**
     * Who or what withdrew a card, for the screens: an administrator (step 13), the person's newer message, or their
     * newer request that replaced it (step 72); null for any other card.
     */
    static String withdrawnBy(StoredHold h) {
        if (h == null || h.status() != HoldStatus.CANCELLED) {
            return null;
        }
        StopCause.Withdrawn w = StopCause.ofCard(h.statusReason());
        if (w == null) {
            return null;
        }
        return switch (w.cause()) {
            case ADMIN -> WITHDRAWN_BY_ADMIN;
            case NEWER_MESSAGE -> WITHDRAWN_BY_NEWER_MESSAGE;
            case REPLACED -> WITHDRAWN_BY_REPLACED;
            default -> null;
        };
    }


    // ── Records ──────────────────────────────────────────────────────────────────────────────────────────

    /**
     * The person's answer, written now (build order step 56). An answer that lets something run or grants more calls is
     * written inside the transaction of its card's change ({@link HoldService#claimForRun}), so with no record the
     * answer isn't used. Throws {@link RecordNotSavedException} when it can't be saved, the loss counted under
     * {@code ifLost}.
     */
    private void answered(ApprovalGuard.Person p, Owned o, String answer, String runCorrelationId, String traceId,
                          Map<String, Object> extra, AuditGapTracker.Reason ifLost) {
        HoldEnvelope env = o.env();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("holdId", o.hold().id().toString());
        payload.put("taskId", o.hold().taskId().toString());
        payload.put("kind", o.hold().kind().name());
        payload.put("card", o.hold().card().name());
        payload.put("answer", answer);
        payload.put("warningShown", env.flags() != null && (env.flags().outsideContent() || env.flags().fallback()
                || env.flags().labelBroken()));
        payload.put("signedInSecondsAgo", ApprovalGuard.signedInSecondsAgo(p, Instant.now()));
        payload.put("channel", appOf(p)); // the app the person answered in, their door's approvals channel (step 53)
        payload.put("runCorrelationId", runCorrelationId);
        payload.put("heldCorrelationId", env.correlationId());
        payload.putAll(extra);
        if (o.hold().kind() == HoldKind.ADD) {
            // Build order step 69: which value, hidden with its match (step 58), for the run's grants.
            payload.put("value", holds.hiddenValue(env.tenant(), shownOf(o.check())));
        }
        boolean yes = "APPROVE".equals(answer);
        String comment = PICKED_OTHER.equals(extra.get(PICK)) ? "The person meant a different one than this action used"
                : switch (o.hold().kind()) {
                    case ADD -> yes ? "The person added a value to this request"
                            : "The person chose not to add a value to this request";
                    case PLAN -> yes ? "The person confirmed this request's plan"
                            : "The person chose not to go ahead with this request's plan";
                    default -> answerComment(answer);
                };
        audit.recordIntentApprovalNow(ifLost, AuditEventType.INTENT_HOLD_ANSWERED, AuditStatus.SUCCESS, env.tenant(),
                traceId != null ? traceId : env.traceId(), runCorrelationId, p.username(), p.sub(),
                env.capability().publicName(), env.capability().server(), payload, comment,
                LocalDateTime.now(), new RunStamp(runOf(o), null));
    }

    /**
     * An answer that takes authority away (decline, stop) counts whatever happens to its record, as a stop needs no
     * recent sign-in: the record is written now, and when it can't be saved it is only counted as missing (build order
     * step 56).
     */
    private void answeredAnyway(ApprovalGuard.Person p, Owned o, String answer, Map<String, Object> extra) {
        try {
            answered(p, o, answer, null, null, extra, AuditGapTracker.Reason.SAVE_FAILED);
        } catch (RuntimeException e) {
            log.warn("Intent approval: {} counted, but its record couldn't be saved ({})", answer,
                    e.getClass().getSimpleName());
        }
    }

    private void ranRecord(Owned o, String outcome, ApprovedRun run) {
        HoldEnvelope env = o.env();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("holdId", o.hold().id().toString());
        payload.put("taskId", o.hold().taskId().toString());
        payload.put("kind", o.hold().kind().name()); // a step waiting on added values reads as such (step 69)
        payload.put("outcome", outcome);
        payload.put("runCorrelationId", run != null ? run.correlationId() : null);
        payload.put("heldCorrelationId", env.correlationId());
        AuditStatus status = switch (outcome) {
            case "DONE" -> AuditStatus.SUCCESS;
            case "OUTCOME_UNKNOWN" -> AuditStatus.ERROR;
            default -> AuditStatus.FAILURE;
        };
        recordQuietly(AuditEventType.INTENT_HOLD_RUN, status, env.tenant(),
                run != null && run.traceId() != null ? run.traceId() : env.traceId(),
                run != null ? run.correlationId() : null, null, env.capability().publicName(),
                env.capability().server(), payload, runComment(outcome),
                new RunStamp(runOf(o), "ON")); // an approved call runs once, in On, in every state
    }

    private void recordRefused(ApprovalGuard.Person p, Owned o, String answer, String why, String message) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("holdId", o != null ? o.hold().id().toString() : null);
        payload.put("answer", answer);
        payload.put("why", why);
        recordQuietly(AuditEventType.INTENT_HOLD_ANSWER_REFUSED, AuditStatus.DENIED,
                o != null ? o.env().tenant() : p.tenant(), o != null ? o.env().traceId() : null, null, p,
                o != null ? o.env().capability().publicName() : null, o != null ? o.env().capability().server() : null,
                payload, message, new RunStamp(runOf(o), null));
        log.warn("Intent approval: {} refused ({}) hold={}", answer, why, o != null ? o.hold().id() : "-");
    }

    /**
     * A person's answer and an approved call's run are recorded outside any step, so each says its own run and state
     * ({@code run}) instead of taking them from the request that happens to be running.
     */
    private void recordQuietly(AuditEventType type, AuditStatus status, String tenant, String traceId,
                               String correlationId, ApprovalGuard.Person p, String capability, String server,
                               Map<String, Object> payload, String comment, RunStamp run) {
        try {
            audit.auditIntentApproval(type, status, tenant, traceId, correlationId,
                    p != null ? p.username() : null, p != null ? p.sub() : null, capability, server, payload, comment,
                    LocalDateTime.now(), run);
        } catch (RuntimeException e) {
            log.warn("Intent approval: couldn't record {} ({})", type, e.getClass().getSimpleName());
        }
    }

    private static void logAnswer(String correlationId, String answer, String outcome, Owned o) {
        log.info("Intent approval [{}]: {} -> {} hold={} task={} on '{}'", correlationId != null ? correlationId : "-",
                answer, outcome, o.hold().id(), o.hold().taskId(), o.env().capability().publicName());
    }

    private static String answerComment(String answer) {
        return switch (answer) {
            case "APPROVE" -> "The person approved this action";
            case "REJECT" -> "The person declined this action";
            case "CONTINUE" -> "The person continued this request";
            default -> "The person stopped this request";
        };
    }

    private static String runComment(String outcome) {
        return switch (outcome) {
            case "DONE" -> "The approved action ran once";
            case "OUTCOME_UNKNOWN" -> "The approved action may or may not have run";
            case "NOT_RUN" -> "The request was continued; the waiting action was not run";
            default -> "The approved action didn't go through";
        };
    }

    // ── Replies ──────────────────────────────────────────────────────────────────────────────────────────

    private Reply refused(ApprovalGuard.Person p, Owned o, String answer, int status, String why, String message) {
        recordRefused(p, o, answer, why, message);
        return error(status, message);
    }

    /** A refusal that leaves the action waiting (the person can answer again, or decline). */
    private Reply refusedWaiting(ApprovalGuard.Person p, Owned o, String answer, int status, String why,
                                 String message) {
        recordRefused(p, o, answer, why, message);
        return error(status, message, true, false);
    }

    private static Reply ok(Map<String, Object> body) {
        return new Reply(200, body, null);
    }

    static Reply error(int status, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", message);
        return new Reply(status, body, null);
    }

    static Reply error(int status, String message, boolean stillWaiting, boolean tryAgain) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", message);
        if (stillWaiting) {
            body.put("stillWaiting", true);
        }
        if (tryAgain) {
            body.put("tryAgain", true);
        }
        return new Reply(status, body, tryAgain ? RETRY_AFTER_SECONDS : null);
    }

    private long maxLoginAgeSeconds() {
        return properties.getApprovalLoginMaxAge() != null ? properties.getApprovalLoginMaxAge().getSeconds() : 300;
    }

    /** The short reference the agent was told: the hold id's first 8 characters. */
    static String ref(UUID id) {
        return id.toString().substring(0, 8);
    }

    /** A stored plain reason as a sentence: first letter upper case, a full stop at the end. */
    static String sentence(String reason) {
        if (reason == null || reason.isBlank()) {
            return null;
        }
        String s = reason.trim();
        s = s.substring(0, 1).toUpperCase(Locale.ROOT) + s.substring(1);
        return s.endsWith(".") ? s : s + ".";
    }

    static UUID parse(String id) {
        if (id == null || id.length() != 36) {
            return null;
        }
        try {
            UUID u = UUID.fromString(id);
            return u.toString().equalsIgnoreCase(id) ? u : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
