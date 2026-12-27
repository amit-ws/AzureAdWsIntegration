package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals;
import com.ws.wsAgenticSecurityGateway.intent.binding.Bindings;
import com.ws.wsAgenticSecurityGateway.intent.limit.DoorLimits;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingRenderer;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderCauses;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskStep;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TurnWords;
import com.ws.wsAgenticSecurityGateway.intent.run.RunKey;
import com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * The person's own view of one chat turn's request (intent-authZ MVP, piece 13): the task as captured, each step the
 * gateway checked for it and what happened, and its approvals. For the person's own screens only, never for a
 * decision. Built only from what the gateway stored and decided, never from an agent's text.
 *
 * <p>Privacy: never the person's words, offsets into them, capture internals, the owner's email, a recipient's
 * address (but for one a directory tool found for a name they wrote, build order step 98), argument values, results,
 * rule ids or fact names. Only the person's own task: it is found by a key that
 * includes the person, its bytes are verified, and every approval is verified and checked to be theirs. Anything else
 * gets the same "not found".
 *
 * <p>Build order step 19: the view says why, in plain names only ({@link ReaderCauses}): why a request fell back to the
 * safe defaults ({@code readCause}), that it was stopped because the checks were off when it started
 * ({@code stopCause}), and, for a message that got no request, why not ({@code noRequest} on the "not found").
 *
 * <p>Build order step 23: every stopped or ended request says why and what the person can do next, by plain names the
 * console words: {@code stopCause} is {@link StopCause#code()} (a limit, the person's Stop, checks off) or {@code time}
 * for one that ended, {@code stopLimit} the limit's number as the gateway runs it, and {@code nextStep} one of
 * {@code answer-waiting}, {@code send-again} or {@code narrow-request}.
 */
@Slf4j
@Service
public class TaskViewService {

    static final String NOT_FOUND = "This request wasn't found.";
    /** Step 23: why a request ended (its time ran out), and what the person can do next. */
    static final String END_TIME = "time";
    static final String NEXT_ANSWER = "answer-waiting";
    static final String NEXT_SEND_AGAIN = "send-again";
    static final String NEXT_NARROW = "narrow-request";
    /** Step 13: an administrator ended the request, so the person asks them before sending it again. */
    static final String NEXT_ASK_ADMIN = "ask-admin";
    /** Build order step 71: an action the person approved ran, so they finish the answer with its result. */
    static final String NEXT_FINISH = "finish-answer";
    /** Build order step 114: the person confirmed the request's plan, so they go on with it in their chat. */
    static final String NEXT_GO_ON = "go-on";
    /** Build order step 71: the box's words while the answer may be finished. */
    static final String FINISH_NOTE = "The action you approved has run. Finish the answer to get the agent's reply "
            + "with its result.";
    /** Build order step 98: the box's words while the answer may be finished with an answer the person released. */
    static final String RELEASED_NOTE = "The answer you released is ready. Finish the answer to get the agent's reply "
            + "with it.";
    /** Build order step 115: the box's words while the answer may be finished with what the person added. */
    static final String ADDED_NOTE = "What you added is part of your request now. Finish the answer to get the agent's "
            + "reply with it.";

    private final TaskStore tasks;
    private final TaskStateRegistry states;
    private final HoldStore holds;
    private final IntentFactsService facts;
    private final IntentProperties properties;
    private volatile RunStore runs;

    /** Step 19: why a message got no request is kept with its run. Optional, so tests can leave it out. */
    @Autowired(required = false)
    public void setRunStore(RunStore runs) {
        this.runs = runs;
    }

    public TaskViewService(TaskStore tasks, TaskStateRegistry states, HoldStore holds, IntentFactsService facts,
                           IntentProperties properties) {
        this.tasks = tasks;
        this.states = states;
        this.holds = holds;
        this.facts = facts;
        this.properties = properties;
    }

    /**
     * The 404 for a turn with no request the person can see: {@code "intent": "off"} tells the console there's no task
     * view for this turn (Off keeps no requests; one that isn't the person's gets the same answer).
     */
    static ApprovalService.Reply notFound() {
        return notFound(null);
    }

    /**
     * The same 404, saying why the person's own message got no request when an On step noted why (step 19):
     * {@code "noRequest"} is one of {@link ReaderCauses#NO_REQUEST}. {@code "intent": "off"} still means only that
     * there is no request view for this turn.
     */
    static ApprovalService.Reply notFound(String noRequest) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", NOT_FOUND);
        body.put("intent", "off");
        if (noRequest != null) {
            body.put("noRequest", noRequest);
        }
        return new ApprovalService.Reply(404, body, null);
    }

    /** The words of the app each person reads their request in (build order step 52): neutral until it is set. */
    private volatile WordingRenderer wording = WordingRenderer.NEUTRAL;

    /** Where the request's card titles and messages are worded from: the config pack of the door it came through. */
    @Autowired(required = false)
    public void setWording(WordingRenderer wording) {
        this.wording = wording != null ? wording : WordingRenderer.NEUTRAL;
    }

    /** Build order step 71: approved results kept for finishing the answer. Absent in unit tests: never offered. */
    private volatile RequestResultStore results;

    @Autowired(required = false)
    public void setResultStore(RequestResultStore results) {
        this.results = results;
    }

    /** Build order step 115: whether an answer can be finished with what the person added. Absent: never offered. */
    private volatile GoOnWithAdded goOnWithAdded;

    @Autowired(required = false)
    public void setGoOnWithAdded(GoOnWithAdded goOnWithAdded) {
        this.goOnWithAdded = goOnWithAdded;
    }

    /** The door the person's turns are at: the app they signed in to (build order step 44), the console by default. */
    private String doorOf(ApprovalGuard.Person p) {
        return p.client() != null ? p.client() : properties.getFrontDoorAzp();
    }

    /** The person's request for one console turn. 404 when it isn't theirs, doesn't exist or can't be verified. */
    public ApprovalService.Reply forTurn(ApprovalGuard.Person p, String turnId, Instant now) {
        Optional<StoredTask> found = tasks.findOwnTurn(p.tenant(), p.sub(), p.iss(), doorOf(p), turnId);
        if (found.isEmpty()) {
            return notFound(noRequestCause(p, turnId));
        }
        if (found.get().watchOnly()) {
            return notFound(); // a request captured in Watch only shows as Off shows it: none (M0b)
        }
        StoredTask t = found.get();
        TaskEnvelope env = t.envelope();
        Optional<TaskState> state = states.find(t.id()); // never created here

        Map<String, Object> task = summary(t);
        String status = statusOf(t, now);
        StopCause cause = causeOf(t, status);
        task.put("status", status);
        task.put("readCause", readCause(env.task()));
        task.put("followsUp", followsUp(env.task())); // build order step 113
        // Step 23: why it stopped or ended, and a limit's number (as the gateway runs it now).
        task.put("stopCause", cause != null ? cause.code() : "ended".equals(status) ? END_TIME : null);
        task.put("stopLimit", cause != null ? cause.limit(properties) : null);
        Map<String, Object> counts = new LinkedHashMap<>();
        if (state.isPresent() && state.get().isKnown()) {
            int used = state.get().stepsUsed();
            long allowance = facts.allowanceFor(env.task(), state.get(), facts.kindsFor(env.tenant(), env),
                    limitsOf(env));
            counts.put("used", used);
            counts.put("allowance", allowance);
            counts.put("detail", "full");
            // Build order step 53: the count as the box shows it, in the words of the app the request came through.
            counts.put("text", used + " of " + allowance + " " + wordsOf(p, t).calls() + " used");
        } else {
            counts.put("used", null);
            counts.put("allowance", null);
            // "partial": the gateway lost this request's details (a restart) and has only steps since then;
            // "none": it keeps no step details for this request any more.
            counts.put("detail", state.isPresent() ? "partial" : "none");
        }
        task.put("steps", counts);

        // In the order the steps were decided (a request's story top-down: the console's call first), not the order
        // they finished in (an agent's own calls finish before the call that asked it).
        List<TaskStep> log = new ArrayList<>(state.map(TaskState::stepLog).orElse(List.of()));
        log.sort(java.util.Comparator.comparing(TaskStep::at, java.util.Comparator.nullsLast(
                java.util.Comparator.naturalOrder())));
        List<Map<String, Object>> steps = new ArrayList<>();
        for (TaskStep s : log) {
            steps.add(stepRow(s));
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("task", task);
        body.put("steps", steps);
        body.put("stepsDropped", state.map(TaskState::stepRowsDropped).orElse(0));
        List<Map<String, Object>> approvals = approvals(p, t, now);
        Map<String, Object> values = values(p, t);
        Map<String, Object> finish = finish(t, status, now, approvals, log,
                values.get("added") instanceof List<?> added && !added.isEmpty());
        String next = nextStep(status, cause, approvals, Boolean.TRUE.equals(finish.get("available")));
        task.put("nextStep", NEXT_FINISH.equals(next) && Boolean.TRUE.equals(finish.get("plan")) ? NEXT_GO_ON : next);
        body.put("approvals", approvals);
        body.put("values", values);
        body.put("bound", bound(p, t)); // build order step 97
        body.put("money", money(t, now)); // build order step 101
        // Build order step 98: the recipients a directory tool found for names the person wrote, so they see them
        // before any send.
        body.put("found", t.envelope() != null && t.envelope().task() != null
                ? t.envelope().task().foundRecipients() : List.of());
        // Build order step 114: the request's plan: where it stands and, once confirmed, what they filled in.
        body.put("plan", PlanCard.view(env.task().plan(), t.plan(), facts.kindsFor(env.tenant(), env)));
        body.put("finish", finish);
        return new ApprovalService.Reply(200, body, null);
    }

    /**
     * Build order step 114: a request's plan as an admin's run report shows it, with the card that asked for it.
     *
     * @param card  that card
     * @param shown where the plan stands and its steps; once the person confirmed it, which they kept and the request
     *              as they confirmed it, in the one line every screen shows a request in
     */
    public record PlanSeen(UUID card, Map<String, Object> shown) {
    }

    /** The plan of one of the tenant's requests; null when it has none, no step asked for it, or it can't be read. */
    public PlanSeen planSeen(String tenant, UUID taskId) {
        if (tenant == null || taskId == null) {
            return null;
        }
        try {
            StoredTask t = tasks.findInTenant(tenant, taskId).orElse(null);
            Map<String, Object> shown = t == null ? null : PlanCard.report(t.envelope().task().plan(), t.plan());
            if (shown == null) {
                return null;
            }
            shown.put("line", t.plan().confirmed() ? summary(t).get("line") : null);
            return new PlanSeen(t.plan().cardId(), shown);
        } catch (RuntimeException e) {
            log.warn("Run report: a request's plan couldn't be read ({})", e.getClass().getSimpleName());
            return null;
        }
    }

    /** The most values from earlier messages the box lists by name; the rest are counted. */
    static final int FOLLOWS_UP_LISTED = 6;

    /**
     * Build order step 113: what a request that leaves something open may go on with, for the person's own box: the
     * values their earlier messages in the chat were about (named there, or come back in an answer to them), and that
     * a send may go to someone those messages asked to send to (counted, never shown: its card shows who). Null for a
     * request that says all it is about, and for one with nothing earlier.
     */
    static String followsUp(TaskSpec spec) {
        if (spec == null) {
            return null;
        }
        List<String> lines = new ArrayList<>();
        List<String> about = !spec.leavesOpen() ? List.of()
                : spec.earlierTargets().stream().map(EarlierValue::value).toList();
        if (!about.isEmpty()) {
            lines.add((!spec.targets().isEmpty() ? "Your message also points at something it doesn't name"
                    : spec.offer().contains(OfferCause.UNNAMED) ? "Your message doesn't say which one you mean"
                    : "Your message doesn't name anything to work on")
                    + ", so it may use what your earlier messages were about: " + listed(about) + ".");
        }
        int people = spec.earlierRecipients().size();
        if (people > 0) {
            lines.add("Your message doesn't say who to send to, so it may go to " + (people == 1
                    ? "someone an earlier message of yours asked to send to."
                    : "one of the " + people + " people your earlier messages asked to send to."));
        }
        if (!lines.isEmpty() && (spec.mode() == TaskMode.WRITE || spec.sendAsked())) {
            lines.add("Before anything is changed or sent, a card shows you " + (people == 0 ? "which one."
                    : about.isEmpty() ? "who." : "which one, and who."));
        }
        return lines.isEmpty() ? null : String.join(" ", lines);
    }

    /** "A", "A and B", "A, B and C", with the ones past {@value #FOLLOWS_UP_LISTED} counted: "A, B, ... and 3 more". */
    private static String listed(List<String> values) {
        List<String> shown = new ArrayList<>(values.subList(0, Math.min(values.size(), FOLLOWS_UP_LISTED)));
        if (values.size() > shown.size()) {
            shown.add((values.size() - shown.size()) + " more");
        }
        return shown.size() < 2 ? String.join("", shown)
                : String.join(", ", shown.subList(0, shown.size() - 1)) + " and " + shown.get(shown.size() - 1);
    }

    /**
     * Build order step 71: whether the person can finish the answer now ("Finish the answer"): a result of an action
     * they approved is kept for the request, hasn't been used yet and no turn finished the answer since it ran, and the
     * request wasn't stopped. {@code until} is when that time ends. Also while the person confirmed the request's plan
     * and no step went on with it yet (build order step 114, {@code plan}): the same turn then goes on with the plan.
     * And, while the request may still run, once they added a value to it that no turn has gone on with yet (build
     * order step 115, {@code added}).
     *
     * @param approvals the request's cards, as the box lists them
     * @param stepLog   the request's steps
     * @param anyAdded  whether the person added any value to the request: without one the last is never looked up
     */
    private Map<String, Object> finish(StoredTask t, String status, Instant now, List<Map<String, Object>> approvals,
                                       List<TaskStep> stepLog, boolean anyAdded) {
        boolean released = releasedOnly(approvals);
        Map<String, Object> out = new LinkedHashMap<>();
        Optional<RequestResultStore.Window> w = Optional.empty();
        RequestResultStore r = results;
        // Nor once the person's newer message ended it (build order step 72): they moved on.
        if (r != null && !"stopped".equals(status) && !t.superseded()) {
            try {
                w = r.window(t.id(), t.envelope().tenant(), now);
            } catch (RuntimeException e) {
                log.warn("Task view: couldn't read the request's kept results ({})", e.getClass().getSimpleName());
            }
        }
        boolean available = w.isPresent() && w.get().served() < w.get().kept()
                && !finishedSince(t, w.get(), approvals, stepLog);
        boolean goOn = !available && "active".equals(status) && t.plan().confirmed() && !t.plan().going();
        GoOnWithAdded g = goOnWithAdded;
        boolean added = !available && !goOn && anyAdded && g != null && "active".equals(status) && g.ready(t, null, now);
        out.put("available", available || goOn || added);
        out.put("until", available ? w.get().until().toString()
                : goOn || added ? Instant.ofEpochSecond(t.envelope().exp()).toString() : null);
        out.put("note", available ? released ? RELEASED_NOTE : FINISH_NOTE : goOn ? PlanCard.GO_ON_NOTE
                : added ? ADDED_NOTE : null);
        out.put("plan", goOn ? Boolean.TRUE : null);
        out.put("added", added ? Boolean.TRUE : null);
        // Build order step 98: what the person approved was only to release an answer: nothing ran for it.
        out.put("released", available && released ? Boolean.TRUE : null);
        return out;
    }

    /**
     * Whether a turn already finished the answer after every action whose result is kept unused: it started after they
     * ran, and what it handed on was answered. An app may tell its agents what already ran instead of having them ask
     * for it again, so an action's result can stay unused in a finished answer. Not when that turn's own step failed or
     * is still waiting, so the answer can be finished again, nor for an answer the person released, which only counts
     * once it is used. Never throws: unread is no.
     */
    private boolean finishedSince(StoredTask t, RequestResultStore.Window w, List<Map<String, Object>> approvals,
                                  List<TaskStep> stepLog) {
        RunStore r = runs;
        List<Object> released = approvals.stream().filter(a -> Boolean.TRUE.equals(a.get("answerHeld")))
                .map(a -> a.get("id")).toList();
        if (r == null || w.unused().isEmpty()
                || w.unused().keySet().stream().anyMatch(id -> released.contains(id.toString()))) {
            return false;
        }
        try {
            Instant started = r.lastGoneOnWith(t.envelope().tenant(), t.id(), null)
                    .map(at -> at.toInstant(ZoneOffset.UTC)).orElse(null);
            return started != null && started.isAfter(Collections.max(w.unused().values()))
                    && stepLog.stream().anyMatch(s -> s.fromYou() && s.status() == TaskStep.Status.DONE
                            && s.lastAt() != null && !s.lastAt().isBefore(started));
        } catch (RuntimeException e) {
            log.warn("Task view: couldn't tell whether the request's answer was already finished ({})",
                    e.getClass().getSimpleName());
            return false;
        }
    }

    /**
     * Build order step 98: whether every card of the request the person approved and that went through released an
     * answer that waited for them, with at least one: the answer is finished with what they released, no action they
     * approved ran.
     */
    static boolean releasedOnly(List<Map<String, Object>> approvals) {
        boolean released = false;
        for (Map<String, Object> a : approvals) {
            if (!"done".equals(a.get("status"))) {
                continue;
            }
            if (!Boolean.TRUE.equals(a.get("answerHeld"))) {
                return false;
            }
            released = true;
        }
        return released;
    }

    /** Build order step 70: the box's words when the request's record of answers can't be relied on. */
    static final String VALUES_CHANGED = "The record of the values you added or chose not to add for this request "
            + "couldn't be verified, so no value your request doesn't name can be used. Send your message again to "
            + "start a new request.";
    static final String VALUES_UNCHECKED = "The record of the values you added or chose not to add for this request "
            + "couldn't be checked right now.";

    private volatile Bindings bindings;

    /** Build order step 97: the values a request's reads bound to it. Without it the box lists none. */
    @Autowired(required = false)
    public void setBindings(Bindings bindings) {
        this.bindings = bindings;
    }

    /**
     * Build order step 97: the values the request's reads bound to it from fields the system writes, for the person's
     * own box: each as its kind shows it, with the read that brought it back. A part of the record changed outside
     * the gateway lists nothing, as it binds nothing; empty when there are none and when anything can't be read.
     */
    private List<Map<String, Object>> bound(ApprovalGuard.Person p, StoredTask t) {
        Bindings b = bindings;
        if (b == null || p == null || t == null || t.id() == null) {
            return List.of();
        }
        try {
            return b.boundForPerson(p.tenant(), t.id());
        } catch (RuntimeException e) {
            log.warn("Task view: couldn't read the values bound to the request ({})", e.getClass().getSimpleName());
            return List.of();
        }
    }

    private volatile MoneyTotals moneyTotals;

    /** Build order step 101: requests' money totals. Without them the box shows none. */
    @Autowired(required = false)
    public void setMoneyTotals(MoneyTotals moneyTotals) {
        this.moneyTotals = moneyTotals;
    }

    /**
     * Build order step 101: the money the request allows and has moved, for the person's own box: in each currency
     * its request names an amount in, the limit, what its steps spent and what waits (on a card, or a step being
     * sent), each in the currency's own form. Empty when the request names no amount, until a step that moves money
     * is checked, and when anything can't be read.
     */
    private List<Map<String, Object>> money(StoredTask t, Instant now) {
        MoneyTotals m = moneyTotals;
        if (m == null || t == null || t.id() == null || t.envelope() == null) {
            return List.of();
        }
        try {
            List<Map<String, Object>> out = new ArrayList<>();
            for (MoneyTotals.Total total : m.view(t.envelope().tenant(), t.id(), now).totals()) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("currency", total.currency());
                row.put("limit", total.limitShown());
                row.put("spent", total.spentShown());
                row.put("waiting", total.waiting() > 0 ? total.waitingShown() : null);
                row.put("over", total.spent() > total.limit() ? Boolean.TRUE : null);
                out.add(row);
            }
            return out;
        } catch (RuntimeException e) {
            log.warn("Task view: couldn't read the request's money ({})", e.getClass().getSimpleName());
            return List.of();
        }
    }

    /**
     * The values the person added to the request and the ones they chose not to add, each in the order they answered
     * (build order step 70), read from the request's record of answers and listed only while it checks out; when it
     * doesn't, none is listed and the box says why ({@code record}: intact, changed or unchecked).
     */
    private Map<String, Object> values(ApprovalGuard.Person p, StoredTask t) {
        List<Map<String, Object>> added = new ArrayList<>();
        List<Map<String, Object>> notAdded = new ArrayList<>();
        String record;
        try {
            GrantChain.Check chain = holds.answersChain(t.id());
            record = chain.intact() ? "intact"
                    : chain.state() == GrantChain.State.KEY_UNAVAILABLE ? "unchecked" : "changed";
            for (Map.Entry<UUID, GrantChain.Answer> e : chain.intact() ? chain.answers().entrySet()
                    : Map.<UUID, GrantChain.Answer>of().entrySet()) {
                HoldCheck c = holds.verify(e.getKey());
                ApprovalService.Owned o = ApprovalService.owned(p, c);
                if (o == null || !t.id().equals(o.hold().taskId()) || o.hold().kind() != HoldKind.ADD) {
                    continue; // another's, or the request's plan, which has a place of its own (build order step 114)
                }
                Map<String, Object> v = new LinkedHashMap<>();
                v.put("value", holds.addValueShown(c).orElse(null));
                v.put("ref", ApprovalService.ref(o.hold().id()));
                (e.getValue() == GrantChain.Answer.ADDED ? added : notAdded).add(v);
            }
        } catch (RuntimeException e) {
            log.warn("Task view: couldn't read the request's record of answers ({})", e.getClass().getSimpleName());
            added.clear();
            notAdded.clear();
            record = "unchecked";
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("added", added);
        out.put("notAdded", notAdded);
        out.put("record", record);
        out.put("note", "changed".equals(record) ? VALUES_CHANGED : "unchecked".equals(record) ? VALUES_UNCHECKED
                : null);
        return out;
    }

    /**
     * A request's state for the person's screens: {@code stopped} (a stop, a limit, checks off or an administrator),
     * {@code ended} (its time ran out, or, from build order step 72, the person's newer message in its conversation
     * ended it: its exact-action cards may still wait) or {@code active}. A request whose plan nobody confirmed in time
     * has ended too, whatever time it had left (build order step 114): its plan is asked for once.
     */
    static String statusOf(StoredTask t, Instant now) {
        if (t.superseded()) {
            return "ended";
        }
        return !TaskStore.ACTIVE.equals(t.status()) ? "stopped"
                : now.getEpochSecond() >= t.envelope().exp() || t.plan().at() == PlanState.At.ENDED ? "ended"
                : "active";
    }

    /** Why a request stopped, or was ended by the person's newer message (step 72); null otherwise. */
    static StopCause causeOf(StoredTask t, String status) {
        return "stopped".equals(status) || t.superseded() ? StopCause.ofTask(t.stopCode()) : null;
    }

    /**
     * What the person can do next (step 23), by its plain name; null for an open request with nothing waiting. An
     * action or question still waiting comes first (a stopped request has none: its cards were withdrawn); a request
     * the refusal limit stopped is best sent again narrower; one an administrator ended, asked about first (step 13);
     * anything else that stopped or ended, sent again.
     */
    static String nextStep(String status, StopCause cause, List<Map<String, Object>> approvals) {
        return nextStep(status, cause, approvals, false);
    }

    /** As {@link #nextStep(String, StopCause, List)}; an answer that can be finished comes next (build order step 71). */
    static String nextStep(String status, StopCause cause, List<Map<String, Object>> approvals, boolean finishable) {
        boolean waiting = approvals != null && approvals.stream().anyMatch(a -> "waiting".equals(a.get("status")));
        if (!"stopped".equals(status) && waiting) {
            return NEXT_ANSWER;
        }
        if (cause == StopCause.NEWER_MESSAGE) {
            return null; // build order step 72: the person's newer message is already the next step
        }
        if (!"stopped".equals(status) && finishable) {
            return NEXT_FINISH;
        }
        if ("active".equals(status)) {
            return null;
        }
        if (cause == StopCause.ADMIN) {
            return NEXT_ASK_ADMIN;
        }
        return cause == StopCause.REFUSAL_LIMIT ? NEXT_NARROW : NEXT_SEND_AGAIN;
    }

    /**
     * Why a request fell back to the safe defaults, by its plain name for the person (step 19); null when the reader
     * read it.
     */
    static String readCause(TaskSpec spec) {
        if (spec == null || spec.capture() == null || spec.capture().method() != CaptureMethod.FALLBACK) {
            return null;
        }
        return ReaderCauses.forPerson(spec.capture().fallbackCause());
    }

    /**
     * Why the person's own message got no request, as an On step noted it on the message's run (step 19); null when
     * none was noted, the turn id isn't one, or the note can't be read.
     */
    private String noRequestCause(ApprovalGuard.Person p, String turnId) {
        RunStore r = runs;
        if (r == null || !TurnWords.validTurnId(turnId)) {
            return null;
        }
        try {
            return r.noTaskCause(new RunKey(p.tenant(), p.sub(), doorOf(p), turnId)).orElse(null);
        } catch (RuntimeException e) {
            log.warn("Turn view: couldn't read why a message got no request ({})", e.getClass().getSimpleName());
            return null;
        }
    }

    /**
     * A verified request in the safe, plain pieces every screen words the same way (build order step 8): this view's
     * box, the approval cards of its waiting actions (engine plan step 16), My requests and a policy test. With them,
     * the request in one line as the gateway words it in the words of the door it came through (build order step 54),
     * so no screen words a request itself, and, for a request that couldn't be read, what the safe defaults let it do
     * in the same words. A request whose plan the person hasn't confirmed is shown by the plan's name (build order step
     * 114). A new map each time.
     */
    Map<String, Object> summary(StoredTask t) {
        return summary(t.envelope(), t.plan());
    }

    /** As {@link #summary(StoredTask)}, for a request that isn't stored (a policy test's). */
    Map<String, Object> summary(TaskEnvelope env, PlanState plan) {
        Map<String, Object> m = TaskSummary.of(env.task(), env.owner().email(), env.iat(), env.exp(),
                facts.kindsFor(env.tenant(), env), TaskSummary.LISTED_MOST, limitsOf(env).openRoom());
        TaskSummary.namePlan(m, env.task().plan(), plan);
        Wording words = lineWords(env);
        m.put("line", RequestLines.of(m, words));
        m.put("safeDefaults", RequestLines.safeDefaults(m, words));
        return m;
    }

    /** The request limits of the door a request came through, as in force now (build order step 62). */
    private DoorLimits limitsOf(TaskEnvelope env) {
        return DoorLimits.orGateway(facts.limitsFor(env.tenant(), env), properties);
    }

    /** The words of the door a request came through, for its line; the neutral words if they can't be read. */
    private Wording lineWords(TaskEnvelope env) {
        try {
            String door = env.owner() != null ? env.owner().azp() : null;
            return env.tenant() != null && door != null && !door.isBlank() ? wording.forDoor(env.tenant(), door)
                    : Wording.NEUTRAL;
        } catch (RuntimeException e) {
            return Wording.NEUTRAL;
        }
    }

    private static Map<String, Object> stepRow(TaskStep s) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("at", s.at() != null ? s.at().toString() : null);
        row.put("lastAt", s.lastAt() != null ? s.lastAt().toString() : null);
        row.put("count", s.count());
        row.put("kind", s.kind());
        row.put("service", s.service());
        row.put("action", s.action());
        row.put("fromYou", s.fromYou());
        row.put("status", s.status().name().toLowerCase(Locale.ROOT));
        row.put("reason", s.reason());
        row.put("reasonCode", s.reasonCode());
        row.put("ruleKind", s.ruleKind() != null ? s.ruleKind().name() : null); // build order step 53
        row.put("approvalId", s.holdId() != null ? s.holdId().toString() : null);
        return row;
    }

    /** The words of the door a request came through (build order step 52), else of the person's own app. */
    private Wording wordsOf(ApprovalGuard.Person p, StoredTask t) {
        String door = t.envelope() != null && t.envelope().owner() != null ? t.envelope().owner().azp() : null;
        return wording.forDoor(p.tenant(), door != null && !door.isBlank() ? door : doorOf(p));
    }

    /**
     * The task's approvals, oldest first: what each is and where it stands. Never the action's values or results; for a
     * card the person closed because they meant another of their earlier values, that one ({@code askAgain}).
     */
    private List<Map<String, Object>> approvals(ApprovalGuard.Person p, StoredTask t, Instant now) {
        List<Map<String, Object>> out = new ArrayList<>();
        // The words of the door the request came through (build order step 52), as its cards read everywhere.
        Wording w = wordsOf(p, t);
        List<ApprovalService.Owned> rows = new ArrayList<>();
        try {
            for (StoredHold row : holds.forTask(t.id())) {
                ApprovalService.Owned o = ApprovalService.owned(p, holds.verify(row.id()));
                if (o != null && t.id().equals(o.hold().taskId())) {
                    rows.add(o);
                }
            }
        } catch (RuntimeException e) {
            // A failure midway keeps the approvals read before it.
            log.warn("Task view: couldn't list the request's approvals ({})", e.getClass().getSimpleName());
        }
        try {
            // Build order step 86: the request's values still waiting to be added share one card, titled for what they
            // are, as the approvals page titles it ("Add market-wide data to your request?"); one already answered
            // keeps its own.
            List<ApprovalService.Owned> waitingAdds = rows.stream()
                    .filter(o -> o.hold().kind() == HoldKind.ADD && o.hold().pendingAt(now)).toList();
            String waitingAddTitle = addTitle(waitingAdds, w);
            for (ApprovalService.Owned o : rows) {
                Map<String, Object> tool = new LinkedHashMap<>();
                tool.put("service", o.env().capability().server());
                tool.put("action", o.env().capability().original());
                Map<String, Object> a = new LinkedHashMap<>();
                a.put("id", o.hold().id().toString());
                a.put("ref", ApprovalService.ref(o.hold().id()));
                a.put("kind", ApprovalService.kindWord(o.hold().kind()));
                a.put("title", o.hold().kind() != HoldKind.ADD
                        ? ApprovalService.title(o.hold().card(), w, ApprovalService.typeOf(o.env()))
                        : waitingAdds.contains(o) ? waitingAddTitle : addTitle(List.of(o), w));
                a.put("step", ApprovalService.stepWord(o.env())); // build order step 88
                if (ApprovalService.answerHeld(o.hold())) {
                    a.put("answerHeld", true); // build order step 98: a read's answer waiting to be released
                }
                a.put("effect", ApprovalService.effect(o.env())); // READ, WRITE or SEND, as on its card
                a.put("status", ApprovalService.statusWord(o.hold(), now));
                a.put("message", ApprovalService.statusMessage(o, now, w));
                // Build order step 53: the label and its meaning every screen shows, and who asked.
                a.put("label", ApprovalService.label(o, now, w));
                a.put("meaning", ApprovalService.meaning(o, now, w));
                a.put("ruleKind", ApprovalService.ruleKind(o.env()));
                if (ApprovalService.withdrawn(o.hold())) {
                    a.put("withdrawn", true);
                }
                String by = ApprovalService.withdrawnBy(o.hold());
                if (by != null) {
                    a.put("withdrawnBy", by);
                }
                // Build order step 113: the one the person meant instead, so their app can offer asking again with it;
                // not once their newer message ended the request, for they already moved on.
                String meant = t.superseded() ? null : EarlierCard.meant(o.hold(), t.envelope());
                if (meant != null) {
                    a.put("askAgain", meant);
                }
                a.put("carriesCall", o.env().call() != null);
                a.put("expiresAt", Instant.ofEpochSecond(o.env().exp()).toString());
                a.put("tool", tool);
                out.add(a);
            }
        } catch (RuntimeException e) {
            log.warn("Task view: couldn't list the request's approvals ({})", e.getClass().getSimpleName());
        }
        Collections.reverse(out); // the store lists newest first
        return out;
    }

    /**
     * The "Add these?" title for these rows of values to add, as the approvals page words it (build order step 86): the
     * app's own words for values, the gateway's for the row for data about no one value.
     */
    private String addTitle(List<ApprovalService.Owned> rows, Wording w) {
        List<String> values = new ArrayList<>();
        String wide = null;
        try {
            for (ApprovalService.Owned o : rows) {
                String shown = holds.addValueShown(o.check()).orElse(null);
                if (shown == null) {
                    continue;
                }
                if (AddAnswers.WIDE.equals(holds.addValueKey(o.check()).orElse(null))) {
                    wide = shown;
                } else {
                    values.add(shown);
                }
            }
        } catch (RuntimeException e) {
            // A value that can't be read now leaves the app's own title for values to add, never the list empty.
            log.warn("Task view: couldn't read a value to add ({})", e.getClass().getSimpleName());
            return ApprovalService.addTitle(List.of(), null, w);
        }
        return ApprovalService.addTitle(values, wide, w);
    }
}
