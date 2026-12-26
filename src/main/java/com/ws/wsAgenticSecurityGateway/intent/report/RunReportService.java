package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.wsAgenticSecurityGateway.intent.service.RequestLines;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingRenderer;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorRefusalSteps;
import com.ws.wsAgenticSecurityGateway.intent.binding.Bindings;
import com.ws.wsAgenticSecurityGateway.intent.service.GrantChain;
import com.ws.wsAgenticSecurityGateway.intent.service.GrantChainStore;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordInputs;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunEntity;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelPreviews;
import com.ws.wsAgenticSecurityGateway.postprocessor.repository.GatewayResponseClassificationRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Intent engine M0b step 10: run reports for a gateway admin, from the gateway's own records. Every read here is scoped
 * to the admin's tenant: the run list (keyset pages on the tenant's started index), the run's records by its id, and
 * the records of its steps by their correlation ids, so steps whose records were written without the run (holds before
 * they carried it, the expiry sweep) still settle. A step is built and settled by {@link RunSteps}, the same way the
 * demo read-out does it. The person's words are never read: the request is shown as the gateway read it.
 * <p>
 * Times: the audit records hold the gateway's local time, the run and task tables UTC; a report gives instants.
 */
@Service
public class RunReportService {

    /** The most records one report reads per source; past it the report says it was cut short. */
    public static final int MAX_ROWS = 5000;

    /** The saved file's format name. */
    public static final String FORMAT = "ws-run-report-v1";
    /** A value a seal holds: a short id or code (build order step 65). */
    private static final Pattern SEAL_TOKEN = Pattern.compile("[A-Za-z0-9._:-]{1,128}");
    private static final ObjectMapper SEAL_READER = new ObjectMapper();

    private static final int CHUNK = 500;
    /** The most runs one reference lists (build order step 22). */
    static final int FOUND_MAX = 20;
    private static final int SUMMARY_FIELDS = 20;
    private static final java.util.regex.Pattern SUMMARY_KEY = java.util.regex.Pattern.compile("[A-Za-z][A-Za-z0-9_]{0,40}");
    private static final java.util.regex.Pattern SUMMARY_TOKEN = java.util.regex.Pattern.compile("[A-Za-z0-9._:+-]{1,40}");
    /**
     * Build order step 64: the summary's lists of rows (each part of the request, and the amounts it names). Each row is
     * kept with the same short single-token values, lists of them and one level of such fields, and nothing deeper.
     */
    private static final Set<String> SUMMARY_ROWS = Set.of("parts", "ceilings");
    /**
     * Build order step 67: the summary's one-level objects that may hold a list of short codes: the values the request
     * leaves out, by name, and how many more. In any other object a list stays out.
     */
    private static final Set<String> SUMMARY_LISTED = Set.of("excluded");
    private static final LocalDateTime END_OF_TIME = LocalDateTime.of(9999, 12, 31, 0, 0);
    private static final UUID LAST_ID = new UUID(-1L, -1L);

    /** The request-level records a report lists as events. */
    static final Set<AuditEventType> EVENTS = EnumSet.of(AuditEventType.INTENT_TASK_CREATED,
            AuditEventType.INTENT_TASK_STOPPED, AuditEventType.INTENT_HOLD_ANSWERED,
            AuditEventType.INTENT_HOLD_ANSWER_REFUSED, AuditEventType.INTENT_HOLD_RUN,
            AuditEventType.INTENT_HOLD_EXPIRED, AuditEventType.INTENT_HOLD_WITHDRAWN,
            AuditEventType.INTENT_SIDE_DOOR_REFUSED, AuditEventType.INTENT_SIDE_DOOR_WATCHED,
            AuditEventType.NHI_CONNECTION_REJECTED, AuditEventType.HUMAN_CONNECTION_REJECTED,
            AuditEventType.AGENT_CONNECTION_REJECTED, AuditEventType.INTENT_RUN_REPORT_VIEWED,
            AuditEventType.INTENT_RUN_REPORT_SAVED, AuditEventType.INTENT_RUN_REPORT_CHECKED);

    private final IntentRunRepository runs;
    private final GatewayAuditLogRepository gatewayRows;
    private final PdpAuditLogRepository pdpRows;
    private final IntentTaskRepository tasks;
    private final AuditGapTracker gaps;
    private final ZoneId auditZone;
    /** Where processed data is kept (build order step 22); absent when the post-processor isn't part of the build. */
    private GatewayResponseClassificationRepository processedData;

    @Autowired
    public RunReportService(IntentRunRepository runs, GatewayAuditLogRepository gatewayRows,
                            PdpAuditLogRepository pdpRows, IntentTaskRepository tasks, AuditGapTracker gaps) {
        this(runs, gatewayRows, pdpRows, tasks, gaps, ZoneId.systemDefault());
    }

    RunReportService(IntentRunRepository runs, GatewayAuditLogRepository gatewayRows, PdpAuditLogRepository pdpRows,
                     IntentTaskRepository tasks, AuditGapTracker gaps, ZoneId auditZone) {
        this.runs = runs;
        this.gatewayRows = gatewayRows;
        this.pdpRows = pdpRows;
        this.tasks = tasks;
        this.gaps = gaps;
        this.auditZone = auditZone;
    }

    /** The words of each door, for a request's line (build order step 54): neutral until it is set. */
    private volatile WordingRenderer wording = WordingRenderer.NEUTRAL;

    @Autowired(required = false)
    void setWording(WordingRenderer wording) {
        this.wording = wording != null ? wording : WordingRenderer.NEUTRAL;
    }

    /** Labels tried in preview (build order step 42); absent in tests that don't need them. */
    private LabelPreviews previews;

    @Autowired(required = false)
    void setPreviews(LabelPreviews previews) {
        this.previews = previews;
    }

    /** What labels in preview would have done with the run's steps, by correlation id; empty when it can't be read. */
    private Map<String, List<Map<String, Object>>> previewed(String tenant, List<RunSteps.Step> steps) {
        LabelPreviews p = previews;
        if (p == null || steps.isEmpty()) {
            return Map.of();
        }
        try {
            return p.byCorrelation(tenant, steps.stream().map(RunSteps.Step::correlation)
                    .filter(java.util.Objects::nonNull).toList());
        } catch (RuntimeException e) {
            return Map.of();
        }
    }

    /** Build order step 22: lets a report link a step to its processed data only when there is some. */
    @Autowired(required = false)
    void setProcessedData(GatewayResponseClassificationRepository processedData) {
        this.processedData = processedData;
    }

    /** The doors (build order step 44): each run's door shown by its name. */
    private volatile DoorRegistry doors;

    @Autowired(required = false)
    void setDoorRegistry(DoorRegistry doors) {
        this.doors = doors;
    }

    /** Build order step 115: the cards each request asked its person; absent in tests that don't need them. */
    private volatile CardCounts cardCounts;

    @Autowired(required = false)
    void setCardCounts(CardCounts cardCounts) {
        this.cardCounts = cardCounts;
    }

    /**
     * Build order step 115: how many cards each of these runs' requests asked its person, by request; null when
     * nothing counts them here. The cards of a turn that goes on with an earlier request belong to that request.
     */
    private Map<UUID, Long> cards(String tenant, List<IntentRunEntity> shown) {
        CardCounts c = cardCounts;
        if (c == null) {
            return null;
        }
        List<UUID> tasks = shown.stream().map(IntentRunEntity::getTaskId).filter(java.util.Objects::nonNull).toList();
        Map<UUID, Long> out = new HashMap<>();
        c.of(tenant, tasks).forEach((task, asked) -> out.put(task, (long) asked.size()));
        return out;
    }

    /** A run's own request's cards: null for a run with no request of its own, and when nothing counts them here. */
    private static Long cardsOf(IntentRunEntity run, Map<UUID, Long> cards) {
        return run.getTaskId() == null || cards == null ? null : cards.getOrDefault(run.getTaskId(), 0L);
    }

    /** Build order step 114: where a request's plan is read from; absent in tests that don't need it. */
    private volatile TaskViewService views;

    @Autowired(required = false)
    void setTaskViews(TaskViewService views) {
        this.views = views;
    }

    /**
     * Build order step 114: the plan of the request a run uses: its own, or the one its turn goes on with, for the steps
     * the person confirmed run in that turn. Null for a request with no plan, or one no step asked for.
     */
    private TaskViewService.PlanSeen planSeen(IntentRunEntity run, String tenant) {
        TaskViewService v = views;
        return v == null ? null
                : v.planSeen(tenant, run.getTaskId() != null ? run.getTaskId() : run.getFinishTaskId());
    }

    /** The name of a run's door: an active or removed door of the tenant; null for an app that was never a door. */
    private String doorName(IntentRunEntity run) {
        DoorRegistry d = doors;
        if (d == null || run.getFrontDoorAzp() == null || run.getFrontDoorAzp().isBlank()) {
            return null;
        }
        try {
            String tenant = run.getWsTenantName();
            return d.door(tenant, run.getFrontDoorAzp()).map(DoorRegistry.Door::name)
                    .or(() -> d.removed(tenant).stream().filter(x -> x.clientId().equals(run.getFrontDoorAzp()))
                            .map(DoorRegistry.Door::name).findFirst())
                    .orElse(null);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** One of the tenant's runs, or empty: another tenant's run is not found. */
    @Transactional(readOnly = true, timeout = 5)
    public Optional<IntentRunEntity> find(String tenant, UUID runId) {
        if (tenant == null || runId == null) {
            return Optional.empty();
        }
        return runs.findByIdAndWsTenantName(runId, tenant);
    }

    // ── The run list ────────────────────────────────────────────────────────────────────────────────────────

    /**
     * One page of the tenant's runs started in [from, to) (UTC), newest first, strictly before the cursor, narrowed by
     * the filter (build order step 22; null = none).
     */
    @Transactional(readOnly = true, timeout = 10)
    public Map<String, Object> page(String tenant, LocalDateTime fromUtc, LocalDateTime toUtc, RunFilter filter,
                                    int limit, RunCursor.Position before) {
        RunFilter f = filter != null ? filter : RunFilter.NONE;
        List<IntentRunEntity> found = runs.findPage(tenant, fromUtc, toUtc, f.door(), f.person(), f.state(), f.agent(),
                f.tool(), f.outcome(), f.conversation(), LocalDateTime.now(ZoneOffset.UTC),
                before != null ? before.startedAt() : END_OF_TIME, before != null ? before.id() : LAST_ID, limit + 1);
        boolean more = found.size() > limit;
        List<IntentRunEntity> shown = more ? found.subList(0, limit) : found;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runs", rows(tenant, shown));
        IntentRunEntity last = shown.isEmpty() ? null : shown.get(shown.size() - 1);
        out.put("next", more && last != null ? RunCursor.encode(last.getStartedAt(), last.getId()) : null);
        return out;
    }

    /**
     * Build order step 22: the tenant's runs one reference points to, newest first: a run id, else the trace id of
     * its records, else the correlation id of one of its steps. At most {@link #FOUND_MAX} runs, listed as the run
     * list lists them; empty when the reference matches nothing in the tenant.
     */
    @Transactional(readOnly = true, timeout = 10)
    public List<Map<String, Object>> findByReference(String tenant, String reference) {
        if (tenant == null || reference == null || reference.isBlank()) {
            return List.of();
        }
        String ref = reference.strip();
        Set<UUID> ids = new LinkedHashSet<>();
        uuid(ref).flatMap(id -> runs.findByIdAndWsTenantName(id, tenant)).ifPresent(r -> ids.add(r.getId()));
        if (ids.isEmpty()) {
            ids.addAll(gatewayRows.findRunIdsByTrace(tenant, ref, PageRequest.of(0, FOUND_MAX)));
        }
        if (ids.isEmpty()) {
            ids.addAll(gatewayRows.findRunIdsByCorrelation(tenant, ref, PageRequest.of(0, FOUND_MAX)));
        }
        List<IntentRunEntity> found = new ArrayList<>();
        for (UUID id : ids) {
            runs.findByIdAndWsTenantName(id, tenant).ifPresent(found::add);
        }
        found.sort(Comparator.comparing(IntentRunEntity::getStartedAt, Comparator.nullsLast(Comparator.reverseOrder()))
                .thenComparing(IntentRunEntity::getId, Comparator.reverseOrder()));
        return rows(tenant, found.size() > FOUND_MAX ? found.subList(0, FOUND_MAX) : found);
    }

    private static Optional<UUID> uuid(String text) {
        try {
            UUID id = UUID.fromString(text);
            return id.toString().equalsIgnoreCase(text) ? Optional.of(id) : Optional.empty();
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    /** The list's view of these runs: each run's header, its request as read, what stopped it and its counts. */
    private List<Map<String, Object>> rows(String tenant, List<IntentRunEntity> shown) {
        List<UUID> ids = shown.stream().map(IntentRunEntity::getId).toList();

        Map<UUID, long[]> counts = new HashMap<>();
        Map<UUID, JsonNode> requests = new HashMap<>();
        Map<UUID, GatewayAuditLog> stops = new HashMap<>();
        if (!ids.isEmpty()) {
            for (Object[] row : gatewayRows.countRunSteps(tenant, ids)) {
                long[] c = new long[6];
                for (int i = 0; i < 6 && i + 1 < row.length; i++) {
                    c[i] = row[i + 1] instanceof Number n ? n.longValue() : 0L;
                }
                counts.put(UUID.fromString(String.valueOf(row[0])), c);
            }
            // Build order step 114: a turn that goes on with an earlier request is listed by that request's line.
            Set<UUID> read = new LinkedHashSet<>(ids);
            shown.stream().map(IntentRunEntity::getFinishesRunId).filter(id -> id != null).forEach(read::add);
            for (GatewayAuditLog r : gatewayRows.findByWsTenantNameAndEventTypeAndRunIdIn(tenant,
                    AuditEventType.INTENT_TASK_CREATED, List.copyOf(read))) {
                requests.putIfAbsent(r.getRunId(), r.getRequestPayload());
            }
            // Step 23: what stopped each run's request, from its stop record (the first, if there were more).
            for (GatewayAuditLog r : gatewayRows.findByWsTenantNameAndEventTypeAndRunIdIn(tenant,
                    AuditEventType.INTENT_TASK_STOPPED, ids)) {
                stops.merge(r.getRunId(), r, (a, b) -> earlier(a, b));
            }
        }
        Map<UUID, Long> cards = cards(tenant, shown); // build order step 115
        List<Map<String, Object>> rows = new ArrayList<>();
        for (IntentRunEntity run : shown) {
            Map<String, Object> m = runHeader(run, null);
            m.put("request", requestView(run, requests.get(run.getId()), run.getFinishTaskId() == null ? null
                    : goesOnWith(run, requests.get(run.getFinishesRunId()), planSeen(run, tenant))));
            GatewayAuditLog stop = stops.get(run.getId());
            m.put("stop", stop != null ? RunTexts.stop(stop.getRequestPayload()) : null);
            long[] c = counts.getOrDefault(run.getId(), new long[6]);
            Map<String, Object> n = new LinkedHashMap<>();
            n.put("steps", c[0]);
            n.put("stopped", c[1]);
            n.put("asked", c[2]);
            n.put("cards", cardsOf(run, cards));
            n.put("wouldStop", c[3]);
            n.put("wouldAsk", c[4]);
            n.put("refusedAtDoor", c[5]);
            m.put("counts", n);
            rows.add(m);
        }
        return rows;
    }

    // ── One report ──────────────────────────────────────────────────────────────────────────────────────────

    /** A run's records and its steps, gathered once for its report (and, alone, for a proof run's judge). */
    private record Gathered(String tenant, List<String> notes, List<GatewayAuditLog> byRun,
                            Map<UUID, GatewayAuditLog> gateway, List<RunSteps.Step> steps) {
    }

    /**
     * Build order step 108: one of the tenant's runs' steps, from the gateway's own records, built exactly as
     * its report builds them (a proof run is judged from these alone).
     */
    @Transactional(readOnly = true, timeout = 20)
    public List<RunSteps.Step> steps(IntentRunEntity run) {
        return gather(run).steps();
    }

    /** Build order step 115: the runs of later turns that went on with this run's request, oldest first. */
    @Transactional(readOnly = true, timeout = 5)
    public List<IntentRunEntity> goneOnWith(IntentRunEntity run) {
        return run == null || run.getId() == null ? List.of() : runs.findFinishing(run.getWsTenantName(), run.getId());
    }

    private Gathered gather(IntentRunEntity run) {
        String tenant = run.getWsTenantName();
        List<String> notes = new ArrayList<>();
        boolean cut = false;

        // The run's records, then every record on its steps' correlation ids (also those written without the run).
        List<GatewayAuditLog> byRun = gatewayRows.findTop5001ByWsTenantNameAndRunIdOrderByTimestampAsc(tenant,
                run.getId());
        if (byRun.size() > MAX_ROWS) {
            cut = true;
            byRun = byRun.subList(0, MAX_ROWS);
        }
        List<GatewayAuditLog> stepRows = byRun.stream()
                .filter(r -> r.getEventType() == AuditEventType.PDP_EVALUATION_REQUESTED).toList();
        Set<String> correlations = new LinkedHashSet<>();
        stepRows.forEach(r -> {
            if (r.getCorrelationId() != null) {
                correlations.add(r.getCorrelationId());
            }
        });

        Map<UUID, GatewayAuditLog> gateway = new LinkedHashMap<>();
        byRun.forEach(r -> gateway.putIfAbsent(r.getId(), r));
        Map<UUID, PdpAuditLog> pdp = new LinkedHashMap<>();
        List<PdpAuditLog> pdpByRun = pdpRows.findTop5001ByWsTenantNameAndRunIdOrderByTimestampAsc(tenant, run.getId());
        if (pdpByRun.size() > MAX_ROWS) {
            cut = true;
            pdpByRun = pdpByRun.subList(0, MAX_ROWS);
        }
        pdpByRun.forEach(r -> pdp.putIfAbsent(r.getId(), r));
        List<String> ids = new ArrayList<>(correlations);
        for (int i = 0; i < ids.size(); i += CHUNK) {
            List<String> chunk = ids.subList(i, Math.min(ids.size(), i + CHUNK));
            List<GatewayAuditLog> g = gatewayRows.findTop5001ByWsTenantNameAndCorrelationIdInOrderByTimestampAsc(
                    tenant, chunk);
            List<PdpAuditLog> p = pdpRows.findTop5001ByWsTenantNameAndCorrelationIdInOrderByTimestampAsc(tenant,
                    chunk);
            cut |= g.size() > MAX_ROWS || p.size() > MAX_ROWS;
            g.stream().limit(MAX_ROWS).forEach(r -> gateway.putIfAbsent(r.getId(), r));
            p.stream().limit(MAX_ROWS).forEach(r -> pdp.putIfAbsent(r.getId(), r));
        }
        if (cut) {
            notes.add(RunTexts.CUT_SHORT);
        }

        Map<String, List<GatewayAuditLog>> gatewayByCorrelation = new HashMap<>();
        gateway.values().forEach(r -> {
            if (r.getCorrelationId() != null) {
                gatewayByCorrelation.computeIfAbsent(r.getCorrelationId(), k -> new ArrayList<>()).add(r);
            }
        });
        Map<String, List<PdpAuditLog>> pdpByCorrelation = new HashMap<>();
        pdp.values().forEach(r -> {
            if (r.getCorrelationId() != null) {
                pdpByCorrelation.computeIfAbsent(r.getCorrelationId(), k -> new ArrayList<>()).add(r);
            }
        });

        List<RunSteps.Step> steps = new ArrayList<>();
        for (GatewayAuditLog row : stepRows) {
            RunSteps.Step step = RunSteps.step(row);
            if (step.correlation() != null) {
                RunSteps.settle(step, chain(gatewayByCorrelation.getOrDefault(step.correlation(), List.of()),
                        pdpByCorrelation.getOrDefault(step.correlation(), List.of())));
            }
            steps.add(step);
        }
        steps.sort(Comparator.comparing((RunSteps.Step s) -> s.at(), Comparator.nullsFirst(Comparator.naturalOrder()))
                .thenComparing(s -> s.correlation() != null ? s.correlation() : ""));
        answers(byRun, steps);
        return new Gathered(tenant, notes, byRun, gateway, steps);
    }

    /** The report of one of the tenant's runs (found with {@link #find}). */
    @Transactional(readOnly = true, timeout = 20)
    public Map<String, Object> report(IntentRunEntity run) {
        Gathered g = gather(run);
        String tenant = g.tenant();
        List<String> notes = g.notes();
        List<GatewayAuditLog> byRun = g.byRun();
        Map<UUID, GatewayAuditLog> gateway = g.gateway();
        List<RunSteps.Step> steps = g.steps();

        // The request as read, from the record written when it was read; the capture time from the task.
        JsonNode request = byRun.stream().filter(r -> r.getEventType() == AuditEventType.INTENT_TASK_CREATED)
                .map(GatewayAuditLog::getRequestPayload).findFirst().orElse(null);
        Optional<IntentTaskRepository.CaptureView> capture = run.getTaskId() == null ? Optional.empty()
                : tasks.findCapture(run.getTaskId(), tenant);

        Instant lastStep = steps.stream().map(RunSteps.Step::at).filter(t -> t != null).map(this::instant)
                .max(Comparator.naturalOrder()).orElse(null);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", FORMAT);
        Map<String, Object> header = runHeader(run, lastStep);
        TaskViewService.PlanSeen plan = planSeen(run, tenant); // build order step 114
        header.put("finishes", finishes(run, tenant, plan));
        header.put("finishedIn", finishedIn(run, tenant, plan));
        header.put("endedEarlier", endedByThis(run, tenant));
        out.put("run", header);
        String state = RunTexts.stateOfRun(run.getModeAtStart());
        out.put("heading", "off".equals(state) ? RunTexts.OFF_HEADING : null);
        Map<String, Object> requestSection = requestView(run, request, run.getFinishTaskId() == null ? null
                : goesOnWith(run, recordedRequest(run.getFinishesRunId(), tenant), plan));
        Optional<IntentTaskRepository.SealView> sealed = sealedRequest(run, tenant);
        requestSection.put("seal", sealed.map(row -> sealOf(row, tenant)).orElse(null));
        // Build order step 74: what of the person's message they typed, from the same stored request.
        Map<String, Object> typedSection = sealed.map(row -> typed(row.getTaskJson(), row.getTaskS256())).orElse(null);
        requestSection.put("typed", typedSection);
        // Build order step 75: what the person's earlier messages of the chat gave the request, kept as context, each
        // with the run of the message it came from (build order step 113).
        List<EarlierKept> kept = sealed.map(row -> earlierKept(row.getTaskJson(), row.getTaskS256())).orElse(List.of());
        Map<UUID, UUID> earlierRuns = earlierRuns(kept, tenant);
        requestSection.put("earlier", earlier(kept, earlierRuns));
        String marks = typedSection == null ? null : (String) typedSection.get("marks");
        out.put("request", requestSection);
        // Step 23: what stopped the request, if something did (its first stop record).
        out.put("stop", byRun.stream().filter(r -> r.getEventType() == AuditEventType.INTENT_TASK_STOPPED).findFirst()
                .map(r -> RunTexts.stop(r.getRequestPayload())).orElse(null));

        boolean watched = "watch".equals(state) || steps.stream().anyMatch(s -> "watch".equals(s.state()));
        if (watched) {
            long checksUs = steps.stream().map(RunSteps.Step::would)
                    .filter(w -> w != null && w.addedUs() != null).mapToLong(RunSteps.Would::addedUs).sum();
            Integer captureMs = capture.filter(c -> "WATCH".equals(c.getCaptureMode()))
                    .map(IntentTaskRepository.CaptureView::getCaptureMs).orElse(null);
            Map<String, Object> w = new LinkedHashMap<>();
            w.put("captureMs", captureMs);
            w.put("checksUs", checksUs);
            w.put("text", RunTexts.watchAdded(captureMs, checksUs));
            out.put("watch", w);
        } else {
            out.put("watch", null);
        }

        Instant from = run.getStartedAt().toInstant(ZoneOffset.UTC);
        Instant to = run.getLastActivityAt() != null ? run.getLastActivityAt().toInstant(ZoneOffset.UTC).plusSeconds(60)
                : from.plusSeconds(60);
        if (lastStep != null && lastStep.isAfter(to)) {
            to = lastStep.plusSeconds(60);
        }
        out.put("warning", gaps.gapsBetween(tenant, from, to).isEmpty() ? null : RunTexts.GAP_WARNING);
        out.put("notes", notes);
        Map<String, Object> totals = counts(steps);
        // Steps a door refused for who was asking (build order step 48): listed with the events, counted here.
        totals.put("refusedAtDoor", gateway.values().stream().filter(r -> DoorRefusalSteps.isRefusedStep(
                r.getEventType(), r.getProtocolMethod(), r.getErrorCode())).count());
        totals.put("cards", cardsOf(run, cards(tenant, List.of(run)))); // build order step 115
        out.put("counts", totals);
        List<Map<String, Object>> grants = grants(byRun);
        out.put("grants", grants); // values the person added, or chose not to (build order step 69)
        out.put("grantRecord", grantRecord(run.getTaskId(), byRun, grants, plan != null ? plan.card() : null)); // step 70
        out.put("plan", plan != null ? plan.shown() : null); // build order step 114
        out.put("bindings", bindingTrail(tenant, run.getTaskId())); // build order step 97
        // Build order step 101: the money of the request the run uses: its own, or the one its turn finishes (step 71).
        out.put("money", moneyTrail(tenant, run.getTaskId() != null ? run.getTaskId() : run.getFinishTaskId()));

        Set<String> processed = processed(tenant, steps);
        Map<String, List<Map<String, Object>>> previewed = previewed(tenant, steps);
        List<Map<String, Object>> shownSteps = new ArrayList<>();
        for (RunSteps.Step s : steps) {
            Map<String, Object> view = stepView(s, processed, marks, earlierRunsOf(s, kept, earlierRuns));
            // What a label in preview would have done with the step (build order step 42); only recorded, never
            // enforced. Empty when no label in preview applied to it.
            view.put("previews", s.correlation() == null ? List.of()
                    : previewed.getOrDefault(s.correlation(), List.of()));
            shownSteps.add(view);
        }
        out.put("steps", shownSteps);
        out.put("events", events(gateway.values()));
        return out;
    }

    // ── Pieces ──────────────────────────────────────────────────────────────────────────────────────────────

    /** @param lastStep the time of the run's last recorded step, or null: the stored last activity moves forward at
     *                  most every 30 seconds, so a report shows the later of the two */
    private Map<String, Object> runHeader(IntentRunEntity run, Instant lastStep) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", run.getId().toString());
        m.put("startedAt", run.getStartedAt().toInstant(ZoneOffset.UTC).toString());
        Instant last = run.getLastActivityAt() != null ? run.getLastActivityAt().toInstant(ZoneOffset.UTC) : null;
        if (lastStep != null && (last == null || lastStep.isAfter(last))) {
            last = lastStep;
        }
        m.put("lastActivityAt", last != null ? last.toString() : null);
        m.put("person", run.getOwnerUsername() != null && !run.getOwnerUsername().isBlank()
                ? run.getOwnerUsername() : "Unknown person");
        m.put("door", run.getFrontDoorAzp());
        m.put("doorName", doorName(run));
        m.put("origin", RunTexts.origin(run.getOrigin()));
        String state = RunTexts.stateOfRun(run.getModeAtStart());
        m.put("stateAtStart", state);
        m.put("stateAtStartLabel", RunTexts.state(state));
        m.put("offSeen", run.getOffSeenAt() != null);
        // Build order step 72: the chat the run's message was sent in, as the app named it; null for none.
        m.put("conversation", run.getConversationId());
        return m;
    }

    /** How many of a conversation's runs a report looks at for the earlier requests a run's message ended. */
    static final int CONVERSATION_RUNS = 50;

    /**
     * Build order step 72: the earlier runs of this run's conversation whose request this run's message ended, newest
     * first, each with a line saying so; empty for a run in no conversation, or when they can't be read now.
     */
    private List<Map<String, Object>> endedByThis(IntentRunEntity run, String tenant) {
        String conversation = run.getConversationId();
        if (conversation == null || tenant == null) {
            return List.of();
        }
        try {
            List<IntentRunEntity> inChat = runs.findByWsTenantNameAndConversationIdOrderByStartedAtDescIdDesc(tenant,
                    conversation, PageRequest.of(0, CONVERSATION_RUNS));
            List<UUID> others = inChat.stream().map(IntentRunEntity::getId).filter(id -> !id.equals(run.getId()))
                    .toList();
            if (others.isEmpty()) {
                return List.of();
            }
            String me = run.getId().toString();
            Set<UUID> ended = new LinkedHashSet<>();
            for (GatewayAuditLog r : gatewayRows.findByWsTenantNameAndEventTypeAndRunIdIn(tenant,
                    AuditEventType.INTENT_TASK_STOPPED, others)) {
                JsonNode p = r.getRequestPayload();
                if (p != null && TaskStore.END_NEWER_MESSAGE.equals(p.path("why").asText(null))
                        && me.equals(p.path("newerRunId").asText(null))) {
                    ended.add(r.getRunId());
                }
            }
            List<Map<String, Object>> out = new ArrayList<>();
            for (IntentRunEntity o : inChat) {
                if (ended.contains(o.getId())) {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("runId", o.getId().toString());
                    m.put("startedAt", o.getStartedAt().toInstant(ZoneOffset.UTC).toString());
                    m.put("text", RunTexts.ENDED_EARLIER);
                    out.add(m);
                }
            }
            return out;
        } catch (RuntimeException e) {
            return List.of(); // the report still shows the run; it lists no ended requests
        }
    }

    /** Build order step 114: how a later turn goes on with a request: it carries out its plan, or finishes its answer. */
    static final String BY_PLAN = "plan";
    static final String BY_ANSWER = "answer";

    /**
     * Build order step 71: the earlier run whose answer this run's turn finished ("Finish the answer"), or whose request
     * it went on with once the person confirmed its plan (build order step 114), with a line saying so; null for a run
     * that goes on with none.
     */
    private Map<String, Object> finishes(IntentRunEntity run, String tenant, TaskViewService.PlanSeen plan) {
        if (run.getFinishTaskId() == null) {
            return null;
        }
        UUID earlier = run.getFinishesRunId();
        boolean carriesOut = confirmed(plan) && firstToGoOn(run, tenant);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("runId", earlier != null ? earlier.toString() : null);
        m.put("kind", carriesOut ? BY_PLAN : BY_ANSWER);
        m.put("text", carriesOut ? earlier != null ? RunTexts.GOES_ON : RunTexts.GOES_ON_UNKNOWN_RUN
                : earlier != null ? RunTexts.FINISHES : RunTexts.FINISHES_UNKNOWN_RUN);
        return m;
    }

    private static boolean confirmed(TaskViewService.PlanSeen plan) {
        return plan != null && "confirmed".equals(plan.shown().get("at"));
    }

    /**
     * Build order step 114: whether this run is the first that went on with its request. With a plan the person
     * confirmed, that is the one that carries the plan out, as nothing of the request could run before it. True when it
     * can't be told.
     */
    private boolean firstToGoOn(IntentRunEntity run, String tenant) {
        if (run.getFinishesRunId() == null) {
            return true;
        }
        try {
            List<IntentRunEntity> later = runs.findFinishing(tenant, run.getFinishesRunId());
            return later.isEmpty() || later.get(0).getId().equals(run.getId());
        } catch (RuntimeException e) {
            return true;
        }
    }

    /**
     * Build order step 114: what a run whose turn goes on with an earlier request says in place of its own: that request
     * in one line, as the person confirmed its plan or, with none, as it was read.
     */
    private String goesOnWith(IntentRunEntity run, JsonNode earlier, TaskViewService.PlanSeen plan) {
        if (confirmed(plan) && plan.shown().get("line") instanceof String line) {
            return RunTexts.goesOnWith(line);
        }
        ObjectNode summary = safeSummary(earlier);
        return RunTexts.goesOnWith(summary != null ? RequestLines.of(summary, lineWords(run)) : null);
    }

    /** What was recorded of a run's request when it was read; null when nothing was, or it can't be read now. */
    private JsonNode recordedRequest(UUID runId, String tenant) {
        if (runId == null) {
            return null;
        }
        try {
            return gatewayRows.findByWsTenantNameAndEventTypeAndRunIdIn(tenant, AuditEventType.INTENT_TASK_CREATED,
                    List.of(runId)).stream().map(GatewayAuditLog::getRequestPayload).filter(p -> p != null).findFirst()
                    .orElse(null);
        } catch (RuntimeException e) {
            return null; // the report still shows the run, and says it goes on with an earlier request
        }
    }

    /**
     * Build order step 71: the later runs whose turns finished this run's answer, or carried out its request's plan
     * (build order step 114), oldest first, each with when it started. Empty when none did, or when they can't be read.
     */
    private List<Map<String, Object>> finishedIn(IntentRunEntity run, String tenant, TaskViewService.PlanSeen plan) {
        List<Map<String, Object>> out = new ArrayList<>();
        try {
            for (IntentRunEntity r : runs.findFinishing(tenant, run.getId())) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("runId", r.getId().toString());
                m.put("kind", confirmed(plan) && out.isEmpty() ? BY_PLAN : BY_ANSWER);
                m.put("startedAt", r.getStartedAt().toInstant(ZoneOffset.UTC).toString());
                out.add(m);
            }
        } catch (RuntimeException e) {
            out.clear(); // shown as none: the report stays readable
        }
        return out;
    }

    /**
     * Build order step 13: whether the run's request still runs and its time isn't up, so an admin may end it. False
     * when unsure (the End itself checks again). Read for the run's page only, never kept in an export: it changes.
     */
    public boolean canEnd(IntentRunEntity run) {
        String tenant = run != null ? run.getWsTenantName() : null;
        if (run == null || run.getTaskId() == null || tenant == null) {
            return false;
        }
        try {
            LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
            return tasks.findOpen(run.getTaskId(), tenant).map(v -> "ACTIVE".equals(v.getStatus())
                    && v.getExpiresAt() != null && v.getExpiresAt().isAfter(now)).orElse(false);
        } catch (RuntimeException e) {
            return false; // the End button stays hidden; the End itself still checks the request
        }
    }

    /** The request as the gateway read it: the safe summary recorded when it was read, the request in one line in the
     *  words of the door it came through (build order step 54), its step allowance, or, when it wasn't read, why: its
     *  turn goes on with an earlier request (build order step 114), or it had none. */
    private Map<String, Object> requestView(IntentRunEntity run, JsonNode recorded, String goesOn) {
        ObjectNode summary = safeSummary(recorded);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("read", summary != null);
        m.put("summary", summary);
        m.put("line", summary != null ? RequestLines.of(summary, lineWords(run)) : null);
        m.put("allowance", RunTexts.allowance(recorded));
        m.put("text", summary != null ? null
                : "off".equals(RunTexts.stateOfRun(run.getModeAtStart())) ? RunTexts.NOT_READ_OFF
                : goesOn != null ? goesOn : RunTexts.NOT_READ);
        return m;
    }

    /**
     * The run's stored request (its sealed bytes, their fingerprint and key), read once for its report; empty when the
     * run has no request or it can't be read now, and the report then says nothing about its seal or what was typed.
     */
    private Optional<IntentTaskRepository.SealView> sealedRequest(IntentRunEntity run, String tenant) {
        if (run.getTaskId() == null || tenant == null) {
            return Optional.empty();
        }
        try {
            return tasks.findSeal(run.getTaskId(), tenant);
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    /**
     * Build order step 74: what of a request's message was typed, as its run's report shows it: counts and a line, never
     * words. Read only from stored bytes that still match their fingerprint, and only counts of the shape the gateway
     * writes. Null otherwise, and for a request read before typed text was marked.
     */
    static Map<String, Object> typed(String json, String s256) {
        if (json == null || s256 == null || !CanonicalJson.s256(json).equals(s256)) {
            return null;
        }
        JsonNode t;
        try {
            JsonNode envelope = SEAL_READER.readTree(json);
            t = envelope == null ? null : envelope.path("task").path("capture").path("typed");
        } catch (Exception e) {
            return null;
        }
        if (t == null || !t.isObject() || !t.path("marks").isTextual() || !t.path("typed").canConvertToInt()
                || !t.path("pasted").canConvertToInt() || !t.path("pastedParts").canConvertToInt()
                || !t.path("typed").isIntegralNumber() || !t.path("pasted").isIntegralNumber()
                || !t.path("pastedParts").isIntegralNumber()) {
            return null;
        }
        String marks = t.get("marks").asText();
        if (!List.of("MARKED", "NOT_MARKED", "UNREADABLE").contains(marks)) {
            return null;
        }
        int typed = t.get("typed").asInt();
        int pasted = t.get("pasted").asInt();
        int parts = t.get("pastedParts").asInt();
        if (typed < 0 || pasted < 0 || parts < 0) {
            return null;
        }
        // Build order step 75: how long a message cut to its typed parts was, and whether it was a door's suggestion.
        JsonNode c = t.path("cutFrom");
        int cutFrom = c.isIntegralNumber() && c.canConvertToInt() && c.asInt() > typed + pasted ? c.asInt() : 0;
        String suggestion = t.path("suggestion").isTextual() ? t.get("suggestion").asText() : null;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("marks", marks);
        m.put("typed", typed);
        m.put("pasted", pasted);
        m.put("pastedParts", parts);
        m.put("cutFrom", cutFrom > 0 ? cutFrom : null);
        m.put("suggestion", suggestion != null);
        m.put("text", RunTexts.typedLine(marks, typed, pasted, parts, cutFrom, suggestion != null));
        return m;
    }

    /** The most earlier values a run's report lists (build order step 75): as many as a request keeps. */
    static final int EARLIER_LISTED = 10;

    /**
     * One value a run's request kept from an earlier message of the chat, as its stored bytes hold it (build order step
     * 113).
     *
     * @param value    the value, or null when the bytes hold none that can be read (its place still counts)
     * @param request  the earlier request it came from, or null
     * @param at       when that request's message was sent, or null
     * @param person   whether it is who an earlier message asked to send to
     * @param cameBack whether it came back in an answer: the person didn't type it
     */
    record EarlierKept(String value, UUID request, Instant at, boolean person, boolean cameBack) {
        /** Never the value. */
        @Override
        public String toString() {
            return "EarlierKept";
        }
    }

    /**
     * What a run's request kept from the person's earlier messages of the chat, in its sealed order; read only from
     * stored bytes that still match their fingerprint. Empty when it kept nothing, or it can't be read.
     */
    static List<EarlierKept> earlierKept(String json, String s256) {
        if (json == null || s256 == null || !CanonicalJson.s256(json).equals(s256)) {
            return List.of();
        }
        JsonNode list;
        try {
            JsonNode envelope = SEAL_READER.readTree(json);
            list = envelope == null ? null : envelope.path("task").path("earlier");
        } catch (Exception e) {
            return List.of();
        }
        if (list == null || !list.isArray()) {
            return List.of();
        }
        List<EarlierKept> out = new ArrayList<>();
        for (JsonNode e : list) {
            String value = e.path("value").isTextual() && !e.get("value").asText().isBlank()
                    ? e.get("value").asText() : null;
            UUID request = null;
            try {
                request = e.path("request").isTextual() ? UUID.fromString(e.get("request").asText()) : null;
            } catch (IllegalArgumentException notAnId) {
                // the value is still listed; only the link to its run is left out
            }
            long at = e.path("at").isIntegralNumber() ? e.get("at").asLong() : 0;
            out.add(new EarlierKept(value, request, at > 0 && at <= LAST_SECOND ? Instant.ofEpochSecond(at) : null,
                    e.hasNonNull("role"), e.hasNonNull("through")));
        }
        return out;
    }

    /** The end of the year 9999, in seconds: a later time in stored bytes is no time. */
    private static final long LAST_SECOND = 253_402_300_799L;

    /**
     * Build order step 113: the run of each earlier request the values came from; one that has none on record, or can't
     * be read, is left out.
     */
    private Map<UUID, UUID> earlierRuns(List<EarlierKept> kept, String tenant) {
        Map<UUID, UUID> out = new HashMap<>();
        for (UUID request : kept.stream().map(EarlierKept::request).filter(java.util.Objects::nonNull)
                .collect(java.util.stream.Collectors.toCollection(LinkedHashSet::new))) {
            try {
                runs.findIdByTask(tenant, request).ifPresent(run -> out.put(request, run));
            } catch (RuntimeException e) {
                return out; // the report still says what the request kept; a link is left out
            }
        }
        return out;
    }

    /** The earlier runs the values a step's card restated came from (build order step 113), each once. */
    private static List<String> earlierRunsOf(RunSteps.Step s, List<EarlierKept> kept, Map<UUID, UUID> runOf) {
        return s.earlierPlaces().stream().filter(p -> p < kept.size()).map(p -> runOf.get(kept.get(p).request()))
                .filter(java.util.Objects::nonNull).distinct().map(UUID::toString).toList();
    }

    /**
     * Build order step 75: what a run's request kept from the person's earlier messages of the chat, as context, with a
     * line saying so, and since build order step 113 each earlier message it came from: its run, when it was sent and
     * what it gave. Values that came back in answers and addresses are counted, never shown. Null when it kept nothing.
     */
    static Map<String, Object> earlier(List<EarlierKept> kept, Map<UUID, UUID> runOf) {
        List<EarlierKept> read = kept.stream().filter(k -> k.value() != null).toList();
        if (read.isEmpty()) {
            return null;
        }
        List<String> values = named(read);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("values", values.stream().limit(EARLIER_LISTED).toList());
        m.put("text", RunTexts.earlierLine(values.stream().limit(EARLIER_LISTED).toList(),
                Math.max(0, values.size() - EARLIER_LISTED), cameBack(read), people(read)));
        Map<UUID, List<EarlierKept>> byRequest = new LinkedHashMap<>();
        read.stream().filter(k -> k.request() != null).sorted(Comparator.comparing(EarlierKept::at,
                Comparator.nullsLast(Comparator.naturalOrder())))
                .forEach(k -> byRequest.computeIfAbsent(k.request(), r -> new ArrayList<>()).add(k));
        List<Map<String, Object>> from = new ArrayList<>();
        byRequest.forEach((request, gave) -> {
            List<String> said = named(gave);
            Map<String, Object> one = new LinkedHashMap<>();
            one.put("runId", runOf.get(request) != null ? runOf.get(request).toString() : null);
            one.put("at", gave.get(0).at() != null ? gave.get(0).at().toString() : null);
            one.put("text", RunTexts.earlierKept(said.stream().limit(EARLIER_LISTED).toList(),
                    Math.max(0, said.size() - EARLIER_LISTED), cameBack(gave), people(gave)));
            from.add(one);
        });
        m.put("from", from);
        return m;
    }

    /** What the person named, in the order kept. */
    private static List<String> named(List<EarlierKept> kept) {
        return kept.stream().filter(k -> !k.person() && !k.cameBack()).map(EarlierKept::value).toList();
    }

    private static int cameBack(List<EarlierKept> kept) {
        return (int) kept.stream().filter(k -> !k.person() && k.cameBack()).count();
    }

    private static int people(List<EarlierKept> kept) {
        return (int) kept.stream().filter(EarlierKept::person).count();
    }

    /**
     * Build order step 65: what the run's request was sealed with: who made it, the door and conversation it came
     * through, the form it was read with, its fingerprint and the key that sealed it. Never the person's words or the
     * request's values.
     */
    private Map<String, Object> sealOf(IntentTaskRepository.SealView row, String tenant) {
        try {
            return seal(row.getTaskJson(), row.getTaskS256(), row.getKeyId(), id -> doorNameById(tenant, id));
        } catch (RuntimeException e) {
            return null; // the report still shows the run; it says nothing about the seal
        }
    }

    /**
     * A request's seal as its run's report shows it: read only from stored bytes that still match their fingerprint,
     * and called intact only while the key sealed inside them is the one kept beside them. Each value is a short id or
     * code; anything else stays out.
     */
    static Map<String, Object> seal(String json, String s256, String keyId,
                                    Function<UUID, String> doorNames) {
        Map<String, Object> m = new LinkedHashMap<>();
        JsonNode seal = null;
        boolean bytesIntact = json != null && s256 != null
                && CanonicalJson.s256(json).equals(s256);
        if (bytesIntact) {
            try {
                JsonNode envelope = SEAL_READER.readTree(json);
                seal = envelope != null && envelope.path("seal").isObject() ? envelope.get("seal") : null;
            } catch (Exception e) {
                bytesIntact = false;
            }
        }
        if (!bytesIntact) {
            m.put("sealed", false);
            m.put("intact", false);
            m.put("text", RunTexts.SEAL_BROKEN);
            return m;
        }
        m.put("sealed", seal != null);
        if (seal == null) {
            m.put("intact", true);
            m.put("fingerprint", token(s256));
            m.put("text", RunTexts.SEAL_EARLIER);
            return m;
        }
        String key = token(seal.path("key").asText(null));
        boolean intact = key != null && key.equals(keyId);
        String source = token(seal.path("source").asText(null));
        String door = token(seal.path("door").asText(null));
        UUID doorId = null;
        try {
            doorId = door == null ? null : UUID.fromString(door);
        } catch (IllegalArgumentException e) {
            door = null;
        }
        String doorName = null;
        if (doorId != null) {
            try {
                doorName = doorNames.apply(doorId);
            } catch (RuntimeException e) {
                doorName = null;
            }
        }
        String conversation = token(seal.path("conversation").asText(null));
        JsonNode sentAt = seal.path("sentAt");
        m.put("intact", intact);
        m.put("source", source);
        m.put("sourceText", RunTexts.source(source));
        m.put("door", door);
        m.put("doorName", doorName);
        m.put("conversation", conversation);
        m.put("conversationText", conversation == null ? RunTexts.CONVERSATION_NONE : null);
        // When the door received the message (build order step 72): how a conversation's messages are ordered.
        m.put("messageAt", conversation != null && sentAt.isIntegralNumber() && sentAt.asLong() > 0
                ? Instant.ofEpochMilli(sentAt.asLong()).toString() : null);
        m.put("form", token(seal.path("form").asText(null)));
        m.put("fingerprint", token(s256));
        m.put("key", key);
        m.put("text", intact ? RunTexts.sealLine(source, doorName) : RunTexts.SEAL_BROKEN);
        return m;
    }

    /** A short id or code as stored (letters, digits and . _ : -), or null for anything else. */
    private static String token(String value) {
        return value != null && SEAL_TOKEN.matcher(value).matches() ? value : null;
    }

    /** A door's name by its record's id, removed or not; null when the gateway knows no such door. */
    private String doorNameById(String tenant, UUID id) {
        DoorRegistry d = doors;
        if (d == null) {
            return null;
        }
        return d.byId(tenant, id).map(DoorRegistry.Door::name).filter(n -> n != null && !n.isBlank()).orElse(null);
    }

    /** The words of the door a run's request came through; the neutral words if they can't be read. */
    private Wording lineWords(IntentRunEntity run) {
        try {
            return wording.forDoor(run.getWsTenantName(), run.getFrontDoorAzp());
        } catch (RuntimeException e) {
            return Wording.NEUTRAL;
        }
    }

    /** A copy of the recorded summary holding only short single-token values (numbers, true or false, codes, times),
     *  lists of them and one level of such fields (a list among them only for the values the request leaves out): the
     *  summary never holds the person's words, and a value shaped like words could never reach a report even if one
     *  were recorded. The one exception is the name of the plan a request waits on, which comes from the config pack
     *  (build order step 114). The task's own id stays out. */
    static ObjectNode safeSummary(JsonNode recorded) {
        if (recorded == null || !recorded.isObject() || recorded.size() > SUMMARY_FIELDS) {
            return null;
        }
        ObjectNode out = JsonNodeFactory.instance.objectNode();
        recorded.fields().forEachRemaining(f -> {
            if ("plan".equals(f.getKey())) { // build order step 114: a plan's name, the one piece that is words
                String name = RequestLines.planName(f.getValue());
                if (name != null) {
                    out.put(f.getKey(), name);
                }
            } else if (!"taskId".equals(f.getKey()) && SUMMARY_KEY.matcher(f.getKey()).matches()) {
                JsonNode v = SUMMARY_ROWS.contains(f.getKey()) ? summaryRows(f.getValue())
                        : summaryValue(f.getValue(), true, SUMMARY_LISTED.contains(f.getKey()));
                if (v != null) {
                    out.set(f.getKey(), v);
                }
            }
        });
        return out.isEmpty() ? null : out;
    }

    /**
     * A list of rows: each row an object of short single-token values, lists of them, and one level of objects with
     * such values only. Anything else in a row, and anything in the list that isn't a row, stays out.
     */
    private static JsonNode summaryRows(JsonNode v) {
        if (v == null || !v.isArray() || v.size() > SUMMARY_FIELDS) {
            return null;
        }
        ArrayNode rows = JsonNodeFactory.instance.arrayNode();
        for (JsonNode item : v) {
            if (!item.isObject() || item.size() > SUMMARY_FIELDS) {
                continue;
            }
            ObjectNode row = JsonNodeFactory.instance.objectNode();
            item.fields().forEachRemaining(f -> {
                JsonNode x = SUMMARY_KEY.matcher(f.getKey()).matches() ? summaryValue(f.getValue(), true, false) : null;
                if (x != null) {
                    row.set(f.getKey(), x);
                }
            });
            rows.add(row);
        }
        return rows;
    }

    private static JsonNode summaryValue(JsonNode v, boolean nest, boolean lists) {
        if (v == null || v.isNull() || v.isBoolean() || v.isIntegralNumber()) {
            return v == null ? null : v.deepCopy();
        }
        if (v.isTextual()) {
            return SUMMARY_TOKEN.matcher(v.asText()).matches() ? v.deepCopy() : null;
        }
        if (v.isArray() && v.size() <= SUMMARY_FIELDS) {
            ArrayNode list = JsonNodeFactory.instance.arrayNode();
            for (JsonNode item : v) {
                if (item.isTextual() && SUMMARY_TOKEN.matcher(item.asText()).matches()) {
                    list.add(item.asText());
                }
            }
            return list;
        }
        if (nest && v.isObject() && v.size() <= SUMMARY_FIELDS) {
            ObjectNode inner = JsonNodeFactory.instance.objectNode();
            v.fields().forEachRemaining(f -> {
                JsonNode x = SUMMARY_KEY.matcher(f.getKey()).matches() ? summaryValue(f.getValue(), false, false) : null;
                if (x != null && (lists || !x.isArray())) {
                    inner.set(f.getKey(), x);
                }
            });
            return inner;
        }
        return null;
    }

    /** A step's chain, as the correlation chain read builds it: its gateway records, plus decision records the
     *  gateway side lacks, with the decision detail copied onto the gateway's decision markers; in sequence order.
     *  Works on copies, so no record read here is ever changed. */
    static List<GatewayAuditLog> chain(List<GatewayAuditLog> gateway, List<PdpAuditLog> pdp) {
        List<GatewayAuditLog> records = new ArrayList<>();
        Set<AuditEventType> present = new HashSet<>();
        for (GatewayAuditLog r : gateway) {
            records.add(copy(r));
            if (r.getModule() == AuditModule.PDP && (r.getEventType() == AuditEventType.PDP_EVALUATION_REQUESTED
                    || r.getEventType() == AuditEventType.PDP_DECISION_RENDERED)) {
                present.add(r.getEventType());
            }
        }
        Map<AuditEventType, PdpAuditLog> byType = new HashMap<>();
        for (PdpAuditLog p : pdp) {
            byType.putIfAbsent(p.getEventType(), p);
            if (!present.contains(p.getEventType())) {
                records.add(fromLedger(p));
            }
        }
        for (GatewayAuditLog r : records) {
            if (r.getModule() != AuditModule.PDP) {
                continue;
            }
            PdpAuditLog p = byType.get(r.getEventType());
            if (p != null) {
                if (r.getPdpPolicyId() == null) r.setPdpPolicyId(p.getPdpPolicyId());
                if (r.getPdpReason() == null) r.setPdpReason(p.getPdpReason());
                if (r.getPdpDecision() == null) r.setPdpDecision(p.getPdpDecision());
                if (r.getWouldDecision() == null) r.setWouldDecision(p.getWouldDecision());
                if (r.getWouldPolicyId() == null) r.setWouldPolicyId(p.getWouldPolicyId());
                if (r.getWouldReason() == null) r.setWouldReason(p.getWouldReason());
                if (r.getWouldDurationUs() == null) r.setWouldDurationUs(p.getWouldDurationUs());
                if (r.getWouldHold() == null) r.setWouldHold(p.getWouldHold());
                if (r.getWouldCard() == null) r.setWouldCard(p.getWouldCard());
            }
        }
        records.sort(Comparator.comparing(GatewayAuditLog::getEventSequence,
                        Comparator.nullsLast(Comparator.naturalOrder()))
                .thenComparing(GatewayAuditLog::getTimestamp, Comparator.nullsLast(Comparator.naturalOrder())));
        return records;
    }

    /** The fields a step is settled from, on a new object. */
    private static GatewayAuditLog copy(GatewayAuditLog r) {
        return GatewayAuditLog.builder()
                .id(r.getId()).eventType(r.getEventType()).module(r.getModule()).status(r.getStatus())
                .severity(r.getSeverity()).correlationId(r.getCorrelationId()).requestId(r.getRequestId())
                .protocolMethod(r.getProtocolMethod()).agentName(r.getAgentName())
                .capabilityName(r.getCapabilityName()).serverName(r.getServerName()).errorCode(r.getErrorCode())
                .intentMode(r.getIntentMode()).modeVersion(r.getModeVersion()).modeSource(r.getModeSource())
                .intentDoor(r.getIntentDoor()).runId(r.getRunId()).pdpDecision(r.getPdpDecision()).pdpPolicyId(r.getPdpPolicyId())
                .pdpReason(r.getPdpReason()).requestPayload(r.getRequestPayload())
                .responsePayload(r.getResponsePayload()).wouldDecision(r.getWouldDecision())
                .wouldPolicyId(r.getWouldPolicyId()).wouldReason(r.getWouldReason())
                .wouldDurationUs(r.getWouldDurationUs()).wouldHold(r.getWouldHold()).wouldCard(r.getWouldCard())
                .timestamp(r.getTimestamp()).eventSequence(r.getEventSequence())
                .build();
    }

    /** A decision record the gateway side lacks, shaped as the correlation chain read shapes it. */
    private static GatewayAuditLog fromLedger(PdpAuditLog p) {
        return GatewayAuditLog.builder()
                .id(p.getId()).eventType(p.getEventType()).module(AuditModule.PDP).status(p.getStatus())
                .severity(p.getSeverity()).correlationId(p.getCorrelationId()).agentName(p.getPdpSubject())
                .capabilityName(p.getPdpResource()).protocolMethod(p.getPdpAction())
                .pdpDecision(p.getPdpDecision()).pdpReason(p.getPdpReason()).pdpPolicyId(p.getPdpPolicyId())
                .durationMs(p.getDurationMs()).requestPayload(p.getPdpContext()).timestamp(p.getTimestamp())
                .intentMode(p.getIntentMode()).modeVersion(p.getModeVersion()).modeSource(p.getModeSource())
                .intentDoor(p.getIntentDoor()).runId(p.getRunId()).wouldDecision(p.getWouldDecision()).wouldPolicyId(p.getWouldPolicyId())
                .wouldReason(p.getWouldReason()).wouldDurationUs(p.getWouldDurationUs()).wouldHold(p.getWouldHold())
                .wouldCard(p.getWouldCard())
                .build();
    }

    /** The steps (correlation ids) whose responses have processed data, or none when that can't be read. */
    private Set<String> processed(String tenant, List<RunSteps.Step> steps) {
        List<String> ids = steps.stream().map(RunSteps.Step::correlation).filter(c -> c != null).distinct().toList();
        if (processedData == null || ids.isEmpty()) {
            return Set.of();
        }
        Set<String> out = new HashSet<>();
        try {
            for (int i = 0; i < ids.size(); i += CHUNK) {
                out.addAll(processedData.findProcessedCorrelationIds(tenant, ids.subList(i, Math.min(ids.size(), i + CHUNK))));
            }
        } catch (RuntimeException e) {
            return Set.of(); // the report still shows; only the links to processed data are left out
        }
        return out;
    }

    private Map<String, Object> stepView(RunSteps.Step s, Set<String> processed, String marks,
                                         List<String> earlierRuns) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("at", s.at() != null ? instant(s.at()).toString() : null);
        // Build order step 22: the dashboard opens a step's own records by the correlation id in its records block;
        // these say whether it also has a token receipt (a token was issued) and processed data to open.
        m.put("receipt", s.correlation() != null && s.receipt());
        m.put("processed", s.correlation() != null && processed.contains(s.correlation()));
        m.put("agent", s.agent());
        m.put("kind", s.kind());
        m.put("resource", s.resource());
        m.put("server", s.server());
        // Build order step 58: every value reads as hidden; its match (when the record has one) tells an admin two
        // inputs held the same value without showing it.
        StepKeyValues.View values = StepKeyValues.of(s.kind(), s.arguments());
        List<Map<String, Object>> kv = new ArrayList<>();
        values.values().forEach(v -> {
            Map<String, Object> one = new LinkedHashMap<>();
            one.put("name", v.name());
            one.put("value", v.value());
            one.put("hidden", !StepKeyValues.EMPTY.equals(v.value()));
            if (v.match() != null) {
                one.put("match", v.match());
            }
            kv.add(one);
        });
        m.put("keyValues", kv);
        m.put("moreValues", values.more());
        m.put("excerpt", values.excerpt());
        Map<String, Object> words = shownWords(s);
        m.put("effect", words.get("effect"));
        // Build order step 74: the value the person confirmed on its card wasn't one they typed (pasted text).
        m.put("pastedValue", s.pastedValue());
        m.put("pastedText", RunTexts.pastedValue(s.pastedValue(), s.effect(), s.decision(), marks));
        // Build order step 75: the step used a value the person named only in an earlier message of the chat.
        m.put("earlierValue", s.earlierValue());
        m.put("earlierText", RunTexts.earlierValue(s.earlierValue(), s.decision(), s.earlierAsked()));
        m.put("earlierRuns", earlierRuns); // build order step 113: the earlier runs what its card restated came from
        // Build order step 90: whether outside content had been read by then, and from where; what each hop carried.
        m.put("outsideRead", s.outsideRead());
        m.put("outsideText", RunTexts.outside(s.outsideRead(), s.outsideSource(), s.planted(), s.effect()));
        m.put("narrowed", s.narrowed());
        m.put("handedText", RunTexts.handed(s.handsOn(), s.decision(), s.handoverCarries(), s.narrowed(),
                s.narrowedValues()));
        // The label that decided the step and its version then (build order step 35), so a reader can tell which
        // review of the tool decided it. Null when no label applied or the step's records don't say.
        m.put("labelId", s.labelId() != null ? s.labelId().toString() : null);
        m.put("labelVersion", s.labelVersion());
        m.put("state", s.state());
        m.put("stateLabel", words.get("stateLabel"));
        m.put("approvedRun", s.approvedRun());
        List<String> policies = RunSteps.policyIds(s.rawPolicy());
        m.put("decision", s.decision());
        m.put("decisionLabel", words.get("decisionLabel"));
        m.put("decidedBy", words.get("decidedBy"));
        m.put("reason", RunTexts.reason(policies, s.reasonFact(), s.reasonCode()));
        m.put("reasonCode", RunTexts.decisionCode(s.decision(), policies, s.reasonFact(), s.reasonCode()));
        m.put("ruleKind", RunTexts.ruleKind(s.decision(), policies)); // build order step 53
        if (s.would() != null) {
            Map<String, Object> w = new LinkedHashMap<>();
            w.put("decision", s.would().decision());
            w.put("label", words.get("wouldLabel"));
            w.put("decidedBy", words.get("wouldDecidedBy"));
            w.put("reason", RunTexts.wouldReason(RunSteps.policyIds(s.would().rawPolicy())));
            w.put("note", words.get("wouldNote"));
            w.put("addedUs", s.would().addedUs());
            m.put("would", w);
        } else {
            m.put("would", null);
        }
        m.put("outcome", s.outcome());
        m.put("outcomeLabel", words.get("outcomeLabel"));
        m.put("hold", words.get("hold"));
        m.put("records", RunSteps.contract(s));
        return m;
    }

    /**
     * The words a report shows for what a step's records hold: its state, decision, who decided, what Watch only
     * would have done, its outcome, its hold and what it does. The contract fixture holds each scenario's words (its shown entry),
     * so the read-out checks a saved report's words against its records exactly as they are written here.
     */
    static Map<String, Object> shownWords(RunSteps.Step s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("stateLabel", RunTexts.state(s.state()));
        m.put("decisionLabel", RunTexts.decision(s.decision()));
        m.put("decidedBy", RunTexts.decidedBy(RunSteps.policyIds(s.rawPolicy())));
        m.put("wouldLabel", s.would() != null ? RunTexts.would(s.would().decision()) : null);
        m.put("wouldDecidedBy", s.would() != null
                ? RunTexts.decidedBy(RunSteps.policyIds(s.would().rawPolicy())) : null);
        m.put("wouldNote", s.would() != null ? RunTexts.NOT_ENFORCED : null);
        m.put("outcomeLabel", RunTexts.outcome(s.outcome(), s.holdEnd()));
        m.put("hold", RunTexts.hold(s.hold()));
        m.put("effect", RunTexts.effect(s.effect()));
        return m;
    }

    /**
     * How each held step ended when the person answered its card (build order step 68): the answer is recorded on the
     * run, naming the card, so every step held on that card shows it; the last answer counts.
     */
    static void answers(List<GatewayAuditLog> byRun, List<RunSteps.Step> steps) {
        Map<String, String> byCard = new HashMap<>();
        byRun.stream().filter(r -> r.getEventType() == AuditEventType.INTENT_HOLD_ANSWERED
                        && r.getRequestPayload() != null && r.getRequestPayload().isObject())
                .sorted(Comparator.comparing(GatewayAuditLog::getTimestamp,
                        Comparator.nullsFirst(Comparator.naturalOrder())))
                .forEach(r -> {
                    JsonNode p = r.getRequestPayload();
                    if (p.path("holdId").isTextual() && p.path("answer").isTextual()) {
                        // Build order step 113: a no because the person meant another one than the step used.
                        String answer = p.get("answer").asText();
                        byCard.put(p.get("holdId").asText(), "REJECT".equals(answer)
                                && "OTHER".equals(p.path("pick").asText("")) ? RunSteps.MEANT_ANOTHER : answer);
                    }
                });
        for (RunSteps.Step step : steps) {
            if (RunSteps.waitsOnAdds(step)) {
                RunSteps.addAnswered(step, byCard); // one card per value it waits on (build order step 69)
            } else if (step.holdId() != null && byCard.containsKey(step.holdId())) {
                RunSteps.answered(step, byCard.get(step.holdId()));
            }
        }
    }

    /**
     * The person's answers in this run about values to add to the request (build order step 69), oldest first: when,
     * the card's reference, whether they added the value, and the value itself hidden, with its match (step 58), so an
     * admin can tell which value it was by its match without seeing it.
     */
    List<Map<String, Object>> grants(List<GatewayAuditLog> byRun) {
        List<Map<String, Object>> out = new ArrayList<>();
        byRun.stream().filter(r -> r.getEventType() == AuditEventType.INTENT_HOLD_ANSWERED
                        && r.getRequestPayload() != null && r.getRequestPayload().isObject()
                        && HoldKind.ADD.name().equals(r.getRequestPayload().path("kind").asText("")))
                .sorted(Comparator.comparing(GatewayAuditLog::getTimestamp,
                        Comparator.nullsFirst(Comparator.naturalOrder())))
                .forEach(r -> {
                    JsonNode p = r.getRequestPayload();
                    String id = p.path("holdId").isTextual() ? p.get("holdId").asText() : null;
                    boolean added = "APPROVE".equals(p.path("answer").asText(""));
                    JsonNode marker = p.get("value");
                    Map<String, Object> g = new LinkedHashMap<>();
                    g.put("at", r.getTimestamp() != null ? instant(r.getTimestamp()).toString() : null);
                    g.put("ref", id != null && GRANT_REF.matcher(id).matches() ? id.substring(0, 8) : null);
                    g.put("added", added);
                    g.put("label", added ? RunTexts.GRANT_ADDED : RunTexts.GRANT_NOT_ADDED);
                    g.put("value", marker != null && marker.isObject() ? StepKeyValues.words(marker) : null);
                    JsonNode match = marker != null ? marker.get(RecordInputs.MATCH) : null;
                    g.put("match", match != null && match.isTextual() ? match.asText() : null);
                    out.add(g);
                });
        return out;
    }

    /** The request chains of build order step 70; none until it is set (then Runs shows no record line). */
    private volatile GrantChainStore grantChains;
    private volatile Bindings bindings;

    @Autowired(required = false)
    void setBindings(Bindings bindings) {
        this.bindings = bindings;
    }

    /**
     * Build order step 97: the request's binding trail: each value its reads brought back, in the order it joined the
     * request's chain, bound or only seen, with why and where it came from in plain words; never the value. {@code
     * state} is intact, or changed when part of the chain doesn't check out (that part is left out, so binds nothing).
     * Null for a request whose reads brought back nothing of the door's kinds.
     */
    Map<String, Object> bindingTrail(String tenant, UUID taskId) {
        Bindings b = bindings;
        if (b == null || taskId == null) {
            return null;
        }
        Bindings.Trail t = b.trail(tenant, taskId);
        if (t.rows().isEmpty() && t.cut() == 0) {
            return null;
        }
        List<Map<String, Object>> rows = new ArrayList<>();
        int bound = 0;
        for (Map<String, Object> r : t.rows()) {
            Map<String, Object> one = new LinkedHashMap<>(r);
            one.put("line", RunTexts.bindingLine(r));
            bound += Boolean.TRUE.equals(r.get("bound")) ? 1 : 0;
            rows.add(one);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("state", t.cut() == 0 ? "intact" : "changed");
        out.put("bound", bound);
        out.put("seen", rows.size() - bound);
        out.put("text", t.cut() == 0 ? RunTexts.bindingsIntact(bound, rows.size() - bound)
                : RunTexts.bindingsChanged(t.cut()));
        out.put("rows", rows);
        return out;
    }

    private volatile com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals moneyTotals;

    @Autowired(required = false)
    void setMoneyTotals(com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals moneyTotals) {
        this.moneyTotals = moneyTotals;
    }

    /**
     * Build order step 101: the request's money against what it allows: in each currency it names an amount in, the
     * limit, what its steps spent and what waits, and each step's reservation as it stands, oldest first (the newest
     * kept when there are many). Null for a request no step that moves money was checked in.
     */
    Map<String, Object> moneyTrail(String tenant, UUID taskId) {
        com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals m = moneyTotals;
        if (m == null || taskId == null) {
            return null;
        }
        com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals.View v = m.view(tenant, taskId, Instant.now());
        if (v.isEmpty()) {
            return null;
        }
        List<Map<String, Object>> totals = new ArrayList<>();
        for (com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals.Total t : v.totals()) {
            Map<String, Object> one = new LinkedHashMap<>();
            one.put("currency", t.currency());
            one.put("limit", t.limitShown());
            one.put("spent", t.spentShown());
            one.put("waiting", t.waitingShown());
            one.put("text", RunTexts.moneyTotal(t.spentShown(), t.limitShown(), t.waiting() > 0 ? t.waitingShown()
                    : null));
            one.put("over", t.spent() > t.limit() ? Boolean.TRUE : null); // only in Watch, where every step goes ahead
            totals.add(one);
        }
        List<Map<String, Object>> rows = new ArrayList<>();
        for (com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals.Line l : v.lines()) {
            Map<String, Object> one = new LinkedHashMap<>();
            one.put("tool", l.tool());
            one.put("amount", l.amountShown());
            one.put("wholeLimit", l.wholeLimit());
            one.put("state", l.state());
            one.put("at", l.at() == null ? null : l.at().toString());
            one.put("line", RunTexts.moneyLine(l.state(), l.wholeLimit(), l.onCard()));
            rows.add(one);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("totals", totals);
        out.put("rows", rows);
        return out;
    }

    @Autowired(required = false)
    void setGrantChains(GrantChainStore grantChains) {
        this.grantChains = grantChains;
    }

    /**
     * Whether the request's record of the person's answers about values to add checks out (build order step 70), and
     * holds every such answer this run recorded, as recorded: {@code state} intact, changed or unchecked, with how many
     * values were added and not added, and the line Runs shows. Null when the request never had such an answer and
     * its record checks out (nothing to show).
     */
    Map<String, Object> grantRecord(UUID taskId, List<GatewayAuditLog> byRun, List<Map<String, Object>> grants) {
        return grantRecord(taskId, byRun, grants, null);
    }

    /**
     * As above. The request's plan (build order step 114) is answered in the same record: it is checked with it, and
     * never counted as a value ({@code planCard} is its card, when it has one).
     */
    Map<String, Object> grantRecord(UUID taskId, List<GatewayAuditLog> byRun, List<Map<String, Object>> grants,
                                    UUID planCard) {
        GrantChainStore chains = grantChains;
        if (chains == null || taskId == null) {
            return null;
        }
        GrantChain.Check c;
        try {
            c = chains.check(taskId);
        } catch (RuntimeException e) {
            return grantRecord("unchecked", 0, 0, RunTexts.GRANT_RECORD_UNCHECKED);
        }
        if (c.state() == GrantChain.State.KEY_UNAVAILABLE) {
            return grantRecord("unchecked", 0, 0, RunTexts.GRANT_RECORD_UNCHECKED);
        }
        if (!c.intact() || !holdsRecordedAnswers(c, taskId, byRun)) {
            return grantRecord("changed", 0, 0, RunTexts.GRANT_RECORD_CHANGED);
        }
        List<GrantChain.Answer> values = c.answers().entrySet().stream().filter(e -> !e.getKey().equals(planCard)
                && !answersPlan(e.getKey(), taskId, byRun)).map(Map.Entry::getValue).toList();
        if (values.isEmpty() && grants.isEmpty()) {
            return null;
        }
        int added = Math.toIntExact(values.stream().filter(a -> a == GrantChain.Answer.ADDED).count());
        int notAdded = values.size() - added;
        return grantRecord("intact", added, notAdded, String.format(java.util.Locale.ROOT,
                RunTexts.GRANT_RECORD_INTACT, added, notAdded));
    }

    /** Whether this run recorded the answer to this card as one about the request's plan (build order step 114). */
    private static boolean answersPlan(UUID card, UUID taskId, List<GatewayAuditLog> byRun) {
        return byRun.stream().filter(r -> r.getEventType() == AuditEventType.INTENT_HOLD_ANSWERED)
                .map(GatewayAuditLog::getRequestPayload).anyMatch(p -> p != null && p.isObject()
                        && HoldKind.PLAN.name().equals(p.path("kind").asText(""))
                        && taskId.toString().equals(p.path("taskId").asText(""))
                        && card.toString().equals(p.path("holdId").asText("")));
    }

    /**
     * Whether every answer about a value to add of the request, or about its plan (build order step 114), that this run
     * recorded is in its chain, as recorded.
     */
    private static boolean holdsRecordedAnswers(GrantChain.Check c, UUID taskId, List<GatewayAuditLog> byRun) {
        for (GatewayAuditLog r : byRun) {
            JsonNode p = r.getRequestPayload();
            if (r.getEventType() != AuditEventType.INTENT_HOLD_ANSWERED || p == null || !p.isObject()
                    || !HoldKind.ADD.name().equals(p.path("kind").asText(""))
                    && !HoldKind.PLAN.name().equals(p.path("kind").asText(""))
                    || !taskId.toString().equals(p.path("taskId").asText(""))) {
                continue;
            }
            UUID hold;
            try {
                hold = UUID.fromString(p.path("holdId").asText(""));
            } catch (IllegalArgumentException e) {
                return false;
            }
            String answer = p.path("answer").asText("");
            GrantChain.Answer expected = "APPROVE".equals(answer) ? GrantChain.Answer.ADDED
                    : "REJECT".equals(answer) ? GrantChain.Answer.NOT_ADDED : null;
            if (expected == null || c.answers().get(hold) != expected) {
                return false;
            }
        }
        return true;
    }

    private static Map<String, Object> grantRecord(String state, int added, int notAdded, String text) {
        Map<String, Object> g = new LinkedHashMap<>();
        g.put("state", state);
        g.put("added", added);
        g.put("notAdded", notAdded);
        g.put("text", text);
        return g;
    }

    private static final java.util.regex.Pattern GRANT_REF =
            java.util.regex.Pattern.compile("[A-Za-z0-9][A-Za-z0-9-]{7,63}");

    private static Map<String, Object> counts(List<RunSteps.Step> steps) {
        Map<String, Object> n = new LinkedHashMap<>();
        n.put("steps", steps.size());
        n.put("sent", steps.stream().filter(RunSteps.Step::sent).count());
        n.put("stopped", steps.stream().filter(s -> "DENY".equals(s.decision())).count());
        // An approved card's run is checked again and recorded as answered by that approval: the ask was counted
        // when the step was held, so it isn't counted twice (build order step 17).
        n.put("asked", steps.stream().filter(s -> !s.approvedRun() && "REQUIRE_APPROVAL".equals(s.decision()))
                .count());
        // Waiting, or ended without an answer; a card the person answered isn't counted (build order step 68).
        n.put("held", steps.stream().filter(s -> "held".equals(s.outcome()) && !RunSteps.answeredEnd(s.holdEnd()))
                .count());
        n.put("wouldStop", steps.stream().filter(s -> s.would() != null && "DENY".equals(s.would().decision()))
                .count());
        n.put("wouldAsk", steps.stream()
                .filter(s -> s.would() != null && "REQUIRE_APPROVAL".equals(s.would().decision())).count());
        return n;
    }

    private List<Map<String, Object>> events(java.util.Collection<GatewayAuditLog> rows) {
        List<GatewayAuditLog> kept = rows.stream().filter(r -> r.getEventType() != null && EVENTS.contains(r.getEventType()))
                .sorted(Comparator.comparing(GatewayAuditLog::getTimestamp, Comparator.nullsFirst(Comparator.naturalOrder())))
                .toList();
        List<Map<String, Object>> out = new ArrayList<>();
        for (GatewayAuditLog r : kept) {
            boolean admin = r.getEventType() == AuditEventType.INTENT_RUN_REPORT_VIEWED
                    || r.getEventType() == AuditEventType.INTENT_RUN_REPORT_SAVED
                    || r.getEventType() == AuditEventType.INTENT_RUN_REPORT_CHECKED;
            String text = RunTexts.event(r.getEventType(), r.getRequestPayload(),
                    admin ? RunSteps.name(r.getUserIdentity()) : null, r.getErrorCode(), r.getProtocolMethod());
            if (text != null) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("at", r.getTimestamp() != null ? instant(r.getTimestamp()).toString() : null);
                m.put("text", text);
                out.add(m);
            }
        }
        return out;
    }

    /** The earlier of two records (the first by time; the first given when the times are equal or missing). */
    private static GatewayAuditLog earlier(GatewayAuditLog a, GatewayAuditLog b) {
        if (a.getTimestamp() == null || b.getTimestamp() == null) {
            return a;
        }
        return b.getTimestamp().isBefore(a.getTimestamp()) ? b : a;
    }

    private Instant instant(LocalDateTime auditTime) {
        return auditTime.atZone(auditZone).toInstant();
    }
}
