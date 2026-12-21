package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderCauses;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.report.RunCursor;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunEntity;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;

/**
 * Build order step 24: the person's own recent requests (the console's My requests page), newest first. Each message
 * the person sent through the console in the last {@link #WINDOW_DAYS} days that reached the gateway: the request the
 * gateway read for it (or that it read none, and why), where the request stands, how many of its steps the gateway
 * checked, refused or asked about, its cards, and the outcome in one word. For the person's own screens only, never for
 * a decision.
 *
 * <p>Privacy, as the turn view ({@link TaskViewService}): never the person's words, values, results, addresses, rule
 * ids or fact names. Only the person's own: runs are found by a key that names the tenant, the person and the console's
 * door; a request's bytes are verified and checked to be theirs (a run whose request can't be is left out); every card
 * is verified and checked to be theirs. A request read in Watch only shows as Off shows it (none, no would-be
 * decisions): the person sees what was enforced on them.
 *
 * <p>The outcome ({@code outcome}): {@code stopped} (the request was stopped; {@code stopCause} says why),
 * {@code waiting} (a card waits for the person), {@code refused} (the gateway refused at least one step),
 * {@code asked} (at least one step needed the person's answer; the cards say how each went), {@code allowed} (every
 * checked step was allowed outright) or {@code none} (no step reached the gateway's check).
 */
@Slf4j
@Service
public class MyRequestsService {

    /** How far back the list goes. */
    static final int WINDOW_DAYS = 7;
    /** Requests on one page. */
    static final int PAGE_SIZE = 20;
    static final String BAD_PAGE = "That page of your requests can't be opened. Open My requests again.";

    static final String OUTCOME_STOPPED = "stopped";
    static final String OUTCOME_WAITING = "waiting";
    static final String OUTCOME_REFUSED = "refused";
    static final String OUTCOME_ASKED = "asked";
    static final String OUTCOME_ALLOWED = "allowed";
    static final String OUTCOME_NONE = "none";

    private static final LocalDateTime END_OF_TIME = LocalDateTime.of(9999, 12, 31, 0, 0);
    private static final UUID LAST_ID = new UUID(-1L, -1L);

    private final IntentRunRepository runs;
    private final TaskStore tasks;
    private final HoldStore holds;
    private final GatewayAuditLogRepository records;
    private final TaskViewService view;
    private final IntentProperties properties;
    /** The doors (build order step 44): which doors' requests each app shows. */
    private volatile DoorRegistry doors;

    @Autowired(required = false)
    public void setDoorRegistry(DoorRegistry doors) {
        this.doors = doors;
    }

    public MyRequestsService(IntentRunRepository runs, TaskStore tasks, HoldStore holds,
                             GatewayAuditLogRepository records, TaskViewService view, IntentProperties properties) {
        this.runs = runs;
        this.tasks = tasks;
        this.holds = holds;
        this.records = records;
        this.view = view;
        this.properties = properties;
    }

    /**
     * One page of the person's own requests, newest first, strictly before {@code before} (the {@code next} an earlier
     * page gave). 400 for a page link that isn't one.
     */
    @Transactional(readOnly = true, timeout = 10)
    public ApprovalService.Reply page(ApprovalGuard.Person p, String before, Instant now) {
        Optional<RunCursor.Position> cursor = Optional.empty();
        if (before != null && !before.isBlank()) {
            cursor = RunCursor.decode(before.strip());
            if (cursor.isEmpty()) {
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("error", BAD_PAGE);
                return new ApprovalService.Reply(400, body, null);
            }
        }
        // The person's requests through the doors this app shows (build order step 44): its own door when people type
        // there, and the doors whose approvals it answers. The console alone, before any other door is set up.
        List<String> doorsHere = doorsShownAt(p);
        List<IntentRunEntity> found = doorsHere.isEmpty() ? List.of()
                : runs.findPersonPageAtDoors(p.tenant(), p.sub(), doorsHere,
                LocalDateTime.ofInstant(now.minus(Duration.ofDays(WINDOW_DAYS)), ZoneOffset.UTC), END_OF_TIME,
                cursor.map(RunCursor.Position::startedAt).orElse(END_OF_TIME),
                cursor.map(RunCursor.Position::id).orElse(LAST_ID), PAGE_SIZE + 1);
        boolean more = found.size() > PAGE_SIZE;
        List<IntentRunEntity> shown = more ? found.subList(0, PAGE_SIZE) : found;

        // Each request's task, verified as the person's own at the door it came through.
        Map<String, List<String>> turnsByDoor = new LinkedHashMap<>();
        // Build order step 71: a turn that finished an earlier message's answer has no request of its own; it shows
        // the request it finished, found by the turn that request was made for and verified as the person's own the
        // same way.
        Map<UUID, String> finishedTurns = new HashMap<>();
        for (IntentRunEntity run : shown) {
            List<String> turns = turnsByDoor.computeIfAbsent(run.getFrontDoorAzp(), d -> new ArrayList<>());
            if (!turns.contains(run.getTurnId())) {
                turns.add(run.getTurnId());
            }
            if (finishes(run) && !finishedTurns.containsKey(run.getFinishTaskId())) {
                String turn = tasks.findInTenant(p.tenant(), run.getFinishTaskId())
                        .map(st -> st.envelope().turnId()).orElse(null);
                finishedTurns.put(run.getFinishTaskId(), turn);
                if (turn != null && !turns.contains(turn)) {
                    turns.add(turn);
                }
            }
        }
        Map<String, StoredTask> own = new HashMap<>();
        turnsByDoor.forEach((door, turns) -> tasks.findOwnTurns(p.tenant(), p.sub(), p.iss(), door, turns)
                .forEach((turn, task) -> own.put(turnKey(door, turn), task)));
        Map<UUID, long[]> counts = stepCounts(p.tenant(), shown);
        List<UUID> read = new ArrayList<>();
        for (StoredTask t : own.values()) {
            if (!t.watchOnly()) {
                read.add(t.id());
            }
        }
        Map<UUID, List<HoldCheck>> cards = read.isEmpty() ? Map.of()
                : holds.checksForTasks(p.tenant(), p.sub(), read);

        List<Map<String, Object>> items = new ArrayList<>();
        for (IntentRunEntity run : shown) {
            String finished = finishes(run) ? finishedTurns.get(run.getFinishTaskId()) : null;
            StoredTask t = own.get(turnKey(run.getFrontDoorAzp(), finished != null ? finished : run.getTurnId()));
            UUID expected = finishes(run) ? run.getFinishTaskId() : run.getTaskId();
            if (expected != null && (t == null || !expected.equals(t.id()))) {
                continue; // its request can't be verified as this person's: left out, never guessed at
            }
            items.add(item(p, run, t, counts.getOrDefault(run.getId(), new long[3]), cards, now, finished));
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("requests", items);
        IntentRunEntity last = shown.isEmpty() ? null : shown.get(shown.size() - 1);
        body.put("next", more && last != null ? RunCursor.encode(last.getStartedAt(), last.getId()) : null);
        body.put("days", WINDOW_DAYS);
        return new ApprovalService.Reply(200, body, null);
    }

    /** A request's turn at its door, as the person's own tasks are found. */
    private static String turnKey(String door, String turnId) {
        return door + "\u0000" + turnId;
    }

    /** The doors whose requests this app shows; with no doors known, the console's alone. */
    private List<String> doorsShownAt(ApprovalGuard.Person p) {
        String app = p.client() != null ? p.client() : properties.getFrontDoorAzp();
        DoorRegistry d = doors;
        if (d == null) {
            return app == null || app.isBlank() || !app.equals(properties.getFrontDoorAzp()) ? List.of() : List.of(app);
        }
        return d.shownAt(p.tenant(), app);
    }

    /**
     * Per run: steps checked, refused, and asked about (an approved card's own run of its step isn't asked again). A
     * step a door refused for who was asking was checked there and refused (build order step 48), as the person's step
     * list shows it.
     */
    private Map<UUID, long[]> stepCounts(String tenant, List<IntentRunEntity> shown) {
        Map<UUID, long[]> out = new HashMap<>();
        if (shown.isEmpty()) {
            return out;
        }
        for (Object[] row : records.countRunSteps(tenant, shown.stream().map(IntentRunEntity::getId).toList())) {
            long[] c = new long[3];
            for (int i = 0; i < 3; i++) {
                c[i] = row[i + 1] instanceof Number n ? n.longValue() : 0L;
            }
            long atTheDoor = row.length > 6 && row[6] instanceof Number n ? n.longValue() : 0L;
            c[0] += atTheDoor;
            c[1] += atTheDoor;
            out.put(UUID.fromString(String.valueOf(row[0])), c);
        }
        return out;
    }

    /** Whether this run is a turn that finished an earlier message's answer (build order step 71). */
    private static boolean finishes(IntentRunEntity run) {
        return run.getTaskId() == null && run.getFinishTaskId() != null;
    }

    private Map<String, Object> item(ApprovalGuard.Person p, IntentRunEntity run, StoredTask t, long[] c,
                                     Map<UUID, List<HoldCheck>> cards, Instant now, String finished) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("turnId", run.getTurnId());
        m.put("at", run.getStartedAt().toInstant(ZoneOffset.UTC).toString());
        // Build order step 71: the turn of the message whose answer this turn finished, or null for any other turn.
        m.put("finishes", finished);
        Map<String, Object> steps = new LinkedHashMap<>();
        steps.put("checked", c[0]);
        steps.put("refused", c[1]);
        steps.put("asked", c[2]);

        boolean readOn = t != null && !t.watchOnly();
        String status = null;
        StopCause cause = null;
        Map<String, Object> cardCounts = null;
        int waiting = 0;
        if (readOn) {
            TaskEnvelope env = t.envelope();
            Map<String, Object> request = view.summary(env);
            status = !TaskStore.ACTIVE.equals(t.status()) ? "stopped"
                    : now.getEpochSecond() >= env.exp() ? "ended" : "active";
            cause = "stopped".equals(status) ? StopCause.ofTask(t.stopCode()) : null;
            request.put("status", status);
            request.put("readCause", TaskViewService.readCause(env.task()));
            request.put("stopCause", cause != null ? cause.code()
                    : "ended".equals(status) ? TaskViewService.END_TIME : null);
            request.put("stopLimit", cause != null ? cause.limit(properties) : null);
            Map<String, Integer> byStatus = new TreeMap<>();
            List<Map<String, Object>> words = new ArrayList<>();
            for (HoldCheck check : cards.getOrDefault(t.id(), List.of())) {
                ApprovalService.Owned o = ApprovalService.owned(p, check);
                if (o == null || !t.id().equals(o.hold().taskId())) {
                    continue;
                }
                String word = ApprovalService.statusWord(o.hold(), now);
                byStatus.merge(word, 1, Integer::sum);
                words.add(Map.of("status", word));
            }
            waiting = byStatus.getOrDefault("waiting", 0);
            request.put("nextStep", TaskViewService.nextStep(status, cause, words));
            cardCounts = new LinkedHashMap<>();
            cardCounts.put("total", words.size());
            cardCounts.put("waiting", waiting);
            cardCounts.put("status", byStatus);
            m.put("request", request);
            m.put("checks", "on");
            m.put("noRequest", null);
        } else {
            // No request the person can see: Off keeps none, Watch only shows as Off, or an On step noted why not.
            String noted = run.getNoTaskCause();
            String noRequest = noted != null && "ON".equals(run.getNoTaskMode()) && ReaderCauses.NO_REQUEST.contains(noted)
                    ? noted : null;
            boolean on = noRequest != null || (t == null && "ON".equals(run.getModeAtStart()));
            m.put("request", null);
            m.put("checks", on ? "on" : "off");
            m.put("noRequest", noRequest);
        }
        m.put("steps", steps);
        m.put("cards", cardCounts);
        m.put("outcome", outcome(status, waiting, c[0], c[1], c[2]));
        return m;
    }

    /** The outcome in one word (see the class notes), from the request's state, its cards and its step counts. */
    static String outcome(String status, int waiting, long checked, long refused, long asked) {
        if ("stopped".equals(status)) {
            return OUTCOME_STOPPED;
        }
        if (waiting > 0) {
            return OUTCOME_WAITING;
        }
        if (refused > 0) {
            return OUTCOME_REFUSED;
        }
        if (asked > 0) {
            return OUTCOME_ASKED;
        }
        return checked > 0 ? OUTCOME_ALLOWED : OUTCOME_NONE;
    }
}
