package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskStep;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * The person's own view of one chat turn's request (intent-authZ MVP, piece 13): the task as captured, each step the
 * gateway checked for it and what happened, and its approvals. For the person's own screens only, never for a
 * decision. Built only from what the gateway stored and decided, never from an agent's text.
 *
 * <p>Privacy: never the person's words, offsets into them, capture internals, the owner's email, a recipient's
 * address, argument values, results, rule ids or fact names. Only the person's own task: it is found by a key that
 * includes the person, its bytes are verified, and every approval is verified and checked to be theirs. Anything else
 * gets the same "not found".
 */
@Slf4j
@Service
public class TaskViewService {

    static final String NOT_FOUND = "This request wasn't found.";

    private final TaskStore tasks;
    private final TaskStateRegistry states;
    private final HoldStore holds;
    private final IntentFactsService facts;
    private final IntentProperties properties;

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
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", NOT_FOUND);
        body.put("intent", "off");
        return new ApprovalService.Reply(404, body, null);
    }

    /** The person's request for one console turn. 404 when it isn't theirs, doesn't exist or can't be verified. */
    public ApprovalService.Reply forTurn(ApprovalGuard.Person p, String turnId, Instant now) {
        Optional<StoredTask> found = tasks.findOwnTurn(p.tenant(), p.sub(), p.iss(), properties.getFrontDoorAzp(),
                turnId);
        if (found.isEmpty() || found.get().watchOnly()) {
            return notFound(); // a request captured in Watch only shows as Off shows it: none (M0b)
        }
        StoredTask t = found.get();
        TaskEnvelope env = t.envelope();
        Optional<TaskState> state = states.find(t.id()); // never created here

        Map<String, Object> task = summary(env);
        task.put("status", !TaskStore.ACTIVE.equals(t.status()) ? "stopped"
                : now.getEpochSecond() >= env.exp() ? "ended" : "active");
        Map<String, Object> counts = new LinkedHashMap<>();
        if (state.isPresent() && state.get().isKnown()) {
            counts.put("used", state.get().stepsUsed());
            counts.put("allowance", facts.allowanceFor(env.task(), state.get()));
            counts.put("detail", "full");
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
        body.put("approvals", approvals(p, t, now));
        return new ApprovalService.Reply(200, body, null);
    }

    /**
     * A verified request in the safe, plain pieces every screen words the same way (build order step 8): this view's
     * box, and the approval cards of its waiting actions (engine plan step 16). A new map each time.
     */
    Map<String, Object> summary(TaskEnvelope env) {
        return TaskSummary.of(env.task(), env.owner().email(), env.iat(), env.exp(),
                facts::isTickerShaped, TaskSummary.LISTED_MOST, properties.getOpenTargetLimit());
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
        row.put("approvalId", s.holdId() != null ? s.holdId().toString() : null);
        return row;
    }

    /** The task's approvals, oldest first: what each is and where it stands. Never values or results. */
    private List<Map<String, Object>> approvals(ApprovalGuard.Person p, StoredTask t, Instant now) {
        List<Map<String, Object>> out = new ArrayList<>();
        try {
            for (StoredHold row : holds.forTask(t.id())) {
                ApprovalService.Owned o = ApprovalService.owned(p, holds.verify(row.id()));
                if (o == null || !t.id().equals(o.hold().taskId())) {
                    continue;
                }
                Map<String, Object> tool = new LinkedHashMap<>();
                tool.put("service", o.env().capability().server());
                tool.put("action", o.env().capability().original());
                Map<String, Object> a = new LinkedHashMap<>();
                a.put("id", o.hold().id().toString());
                a.put("ref", ApprovalService.ref(o.hold().id()));
                a.put("kind", o.hold().kind() == HoldKind.BUDGET ? "continue" : "action");
                a.put("title", ApprovalService.title(o.hold().card()));
                a.put("status", ApprovalService.statusWord(o.hold(), now));
                a.put("message", ApprovalService.statusMessage(o, now));
                if (ApprovalService.withdrawn(o.hold())) {
                    a.put("withdrawn", true);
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
}
