package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunEntity;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Intent engine M0b step 10: run reports for a gateway admin. Behind the admin sign-in; the tenant is always the one
 * the admin's sign-in belongs to, and another tenant's run is simply not found.
 * <ul>
 *   <li>GET /api/admin/intent/runs?from&amp;to&amp;door&amp;limit&amp;before: the tenant's runs, newest first; limit 1
 *       to 100 (25 by default), {@code before} the cursor the previous page gave; build order step 22 adds
 *       {@code person}, {@code state}, {@code agent}, {@code tool} and {@code outcome} (see {@link RunFilter});</li>
 *   <li>GET /api/admin/intent/runs/cards: build order step 115, how many cards the requests of that same list (its
 *       range and filters, every page) asked their people, and why;</li>
 *   <li>GET /api/admin/intent/runs/find?ref: build order step 22, the runs a run id, a trace id or a step's
 *       correlation id points to, listed as the run list lists them (404 when none);</li>
 *   <li>GET /api/admin/intent/runs/{runId}: one run's report;</li>
 *   <li>GET /api/admin/intent/runs/{runId}/export: the report as a file to save, headed with the run, the tenant, the
 *       admin who saved it and the time.</li>
 * </ul>
 * Opening a report or saving it is recorded first, before anything is sent; when the record can't be written, nothing
 * is sent (503).
 */
@Slf4j
@RestController
@RequestMapping("/api/admin/intent/runs")
public class RunReportController {

    static final int DEFAULT_LIMIT = 25;
    static final int MAX_LIMIT = 100;
    static final Duration DEFAULT_RANGE = Duration.ofDays(7);
    static final Duration MAX_RANGE = Duration.ofDays(92);
    private static final Pattern REQUEST_ID = Pattern.compile("[A-Za-z0-9._:-]{1,64}");
    /** A run id, trace id or correlation id as the gateway writes them (build order step 22). */
    private static final Pattern REFERENCE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}");

    private final RunReportService reports;
    private final GatewayAuditService audit;
    private final SignedReportFiles files;
    private final Clock clock;
    /** Build order step 115: the cards people were asked; absent in tests that don't need them. */
    private volatile CardCounts cards;

    @Autowired(required = false)
    void setCardCounts(CardCounts cards) {
        this.cards = cards;
    }

    @Autowired
    public RunReportController(RunReportService reports, GatewayAuditService audit, SignedReportFiles files) {
        this(reports, audit, files, Clock.systemUTC());
    }

    RunReportController(RunReportService reports, GatewayAuditService audit, SignedReportFiles files, Clock clock) {
        this.reports = reports;
        this.audit = audit;
        this.files = files;
        this.clock = clock;
    }

    @GetMapping
    public ResponseEntity<?> list(HttpServletRequest request,
                                  @RequestParam(value = "from", required = false) String from,
                                  @RequestParam(value = "to", required = false) String to,
                                  @RequestParam(value = "door", required = false) String door,
                                  @RequestParam(value = "person", required = false) String person,
                                  @RequestParam(value = "state", required = false) String state,
                                  @RequestParam(value = "agent", required = false) String agent,
                                  @RequestParam(value = "tool", required = false) String tool,
                                  @RequestParam(value = "outcome", required = false) String outcome,
                                  @RequestParam(value = "conversation", required = false) String conversation,
                                  @RequestParam(value = "limit", required = false) String limit,
                                  @RequestParam(value = "before", required = false) String before) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, RunTexts.NOT_SIGNED_IN);
        }
        Optional<Range> range = range(from, to);
        Optional<Integer> size = limit == null || limit.isBlank() ? Optional.of(DEFAULT_LIMIT) : number(limit);
        Optional<RunFilter> filter = RunFilter.of(door, person, state, agent, tool, outcome, conversation);
        Optional<RunCursor.Position> cursor = before == null || before.isBlank() ? Optional.empty()
                : RunCursor.decode(before.strip());
        if (range.isEmpty()
                || size.isEmpty() || size.get() < 1 || size.get() > MAX_LIMIT
                || filter.isEmpty()
                || (before != null && !before.isBlank() && cursor.isEmpty())) {
            return error(HttpStatus.BAD_REQUEST, RunTexts.BAD_LIST);
        }
        Map<String, Object> page = reports.page(admin.tenant(), range.get().from(), range.get().to(), filter.get(),
                size.get(), cursor.orElse(null));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(page);
    }

    /** The list's time range in UTC: the last 7 days unless given, at most 92 days. */
    private record Range(LocalDateTime from, LocalDateTime to) {
    }

    /** The range the list and the card counts are asked for, or empty when it can't be used. */
    private Optional<Range> range(String from, String to) {
        Instant now = clock.instant();
        Optional<Instant> end = to == null || to.isBlank() ? Optional.of(now.plusSeconds(60)) : instant(to);
        Optional<Instant> start = from == null || from.isBlank()
                ? end.map(e -> e.minus(DEFAULT_RANGE)) : instant(from);
        if (start.isEmpty() || end.isEmpty() || !start.get().isBefore(end.get())
                || Duration.between(start.get(), end.get()).compareTo(MAX_RANGE) > 0) {
            return Optional.empty();
        }
        return Optional.of(new Range(utc(start.get()), utc(end.get())));
    }

    /**
     * Build order step 115: how many cards the requests of the run list asked their people: the same range and filters
     * as the list, over every page of it. Counts and card reasons only, so nothing is recorded.
     */
    @GetMapping("/cards")
    public ResponseEntity<?> cards(HttpServletRequest request,
                                   @RequestParam(value = "from", required = false) String from,
                                   @RequestParam(value = "to", required = false) String to,
                                   @RequestParam(value = "door", required = false) String door,
                                   @RequestParam(value = "person", required = false) String person,
                                   @RequestParam(value = "state", required = false) String state,
                                   @RequestParam(value = "agent", required = false) String agent,
                                   @RequestParam(value = "tool", required = false) String tool,
                                   @RequestParam(value = "outcome", required = false) String outcome,
                                   @RequestParam(value = "conversation", required = false) String conversation) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, RunTexts.NOT_SIGNED_IN);
        }
        Optional<Range> range = range(from, to);
        Optional<RunFilter> filter = RunFilter.of(door, person, state, agent, tool, outcome, conversation);
        if (range.isEmpty() || filter.isEmpty()) {
            return error(HttpStatus.BAD_REQUEST, RunTexts.BAD_LIST);
        }
        CardCounts c = cards;
        if (c == null) {
            return error(HttpStatus.SERVICE_UNAVAILABLE, RunTexts.CARDS_NOT_COUNTED);
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(c.summary(admin.tenant(),
                range.get().from(), range.get().to(), filter.get()));
    }

    /**
     * Build order step 22: the runs a reference points to (a run id, a trace id, or a step's correlation id from the
     * Audit Log), whatever their time; listed like the run list, newest first. Nothing is opened, so nothing is
     * recorded: opening one of them is.
     */
    @GetMapping("/find")
    public ResponseEntity<?> find(HttpServletRequest request,
                                  @RequestParam(value = "ref", required = false) String ref) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, RunTexts.NOT_SIGNED_IN);
        }
        String text = ref == null ? "" : ref.strip();
        if (!REFERENCE.matcher(text).matches()) {
            return error(HttpStatus.BAD_REQUEST, RunTexts.BAD_REFERENCE);
        }
        List<Map<String, Object>> found = reports.findByReference(admin.tenant(), text);
        if (found.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, RunTexts.NOT_FOUND_BY_REFERENCE);
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(Map.of("runs", found));
    }

    @GetMapping("/{runId}")
    public ResponseEntity<?> report(HttpServletRequest request, @PathVariable("runId") String runId,
                                    @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, RunTexts.NOT_SIGNED_IN);
        }
        Optional<IntentRunEntity> run = uuid(runId).flatMap(id -> reports.find(admin.tenant(), id));
        if (run.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, RunTexts.NOT_FOUND);
        }
        if (!recorded(AuditEventType.INTENT_RUN_REPORT_VIEWED, admin, run.get(), requestId)) {
            return error(HttpStatus.SERVICE_UNAVAILABLE, RunTexts.VIEW_NOT_RECORDED);
        }
        // Step 13: the run's page also says whether its request can still be ended (not part of the record or export).
        Map<String, Object> body = new LinkedHashMap<>(reports.report(run.get()));
        body.put("canEnd", reports.canEnd(run.get()));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    @GetMapping("/{runId}/export")
    public ResponseEntity<?> export(HttpServletRequest request, @PathVariable("runId") String runId,
                                    @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, RunTexts.NOT_SIGNED_IN);
        }
        Optional<IntentRunEntity> run = uuid(runId).flatMap(id -> reports.find(admin.tenant(), id));
        if (run.isEmpty()) {
            return error(HttpStatus.NOT_FOUND, RunTexts.NOT_FOUND);
        }
        if (!recorded(AuditEventType.INTENT_RUN_REPORT_SAVED, admin, run.get(), requestId)) {
            return error(HttpStatus.SERVICE_UNAVAILABLE, RunTexts.SAVE_NOT_RECORDED);
        }
        Map<String, Object> report = reports.report(run.get());
        Map<String, Object> file = new LinkedHashMap<>();
        file.put("format", RunReportService.FORMAT);
        Map<String, Object> saved = new LinkedHashMap<>();
        saved.put("run", run.get().getId().toString());
        saved.put("tenant", admin.tenant());
        saved.put("savedBy", admin.recordedName());
        saved.put("savedAt", clock.instant().toString());
        file.put("saved", saved);
        report.remove("format");
        file.putAll(report);
        // Build order step 57: signed with the tenant's report-signing key, with the point the record chain had
        // reached, so the file can be checked later (here, or by anyone with the tenant's public keys).
        SignedReportFiles.Saved signed;
        try {
            signed = files.sign(admin.tenant(), file, admin.recordedName());
        } catch (RuntimeException e) {
            log.warn("Intent run report: couldn't sign the file of run {} ({}), so nothing was sent", run.get().getId(),
                    e.getClass().getSimpleName());
            return error(HttpStatus.SERVICE_UNAVAILABLE, RunTexts.SAVE_NOT_SIGNED);
        }
        if (signed.madeKey()) {
            audit.auditSigningKeyRotated(admin.tenant(), signed.keyId(), null, admin.sub(), admin.recordedName(),
                    "The tenant's first report-signing key, made when a report was first saved",
                    requestId(requestId));
        }
        String name = "run-report-" + run.get().getId().toString().substring(0, 8) + ".json";
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON)
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename(name).build().toString())
                .body(signed.bytes());
    }

    /**
     * Build order step 57: checks a saved run report file (the file itself is the body): whether it is exactly as the
     * gateway saved it, and whether the records it was made from are still on record, unchanged. Changes nothing but
     * the record of the check. Files of up to 16 MB.
     */
    @PostMapping("/check-file")
    public ResponseEntity<?> checkFile(HttpServletRequest request,
                                       @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, RunTexts.NOT_SIGNED_IN);
        }
        byte[] body;
        try {
            if (request.getContentLengthLong() > SignedReportFiles.MAX_FILE_BYTES) {
                return error(HttpStatus.PAYLOAD_TOO_LARGE, RunTexts.FILE_TOO_LARGE);
            }
            body = request.getInputStream().readNBytes(SignedReportFiles.MAX_FILE_BYTES + 1);
        } catch (java.io.IOException e) {
            return error(HttpStatus.BAD_REQUEST, RunTexts.FILE_NOT_READ);
        }
        if (body.length > SignedReportFiles.MAX_FILE_BYTES) {
            return error(HttpStatus.PAYLOAD_TOO_LARGE, RunTexts.FILE_TOO_LARGE);
        }
        if (body.length == 0) {
            return error(HttpStatus.BAD_REQUEST, RunTexts.FILE_NOT_READ);
        }
        SignedReportFiles.Check check = files.check(admin.tenant(), body);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", check.ok());
        out.put("file", check.file().name());
        out.put("records", check.records().name());
        out.put("words", check.words());
        out.put("keyId", check.keyId());
        out.put("run", check.run() != null ? check.run().toString() : null);
        out.put("savedAt", check.savedAt());
        out.put("savedBy", check.savedBy());
        out.put("entry", check.entry());
        UUID run = check.run() != null && reports.find(admin.tenant(), check.run()).isPresent() ? check.run() : null;
        Map<String, Object> found = new LinkedHashMap<>(out);
        found.remove("words");
        audit.auditRunReportChecked(admin.tenant(), run, admin.sub(), admin.recordedName(), requestId(requestId),
                found, check.ok());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(out);
    }

    private static String requestId(String requestId) {
        return requestId != null && REQUEST_ID.matcher(requestId.strip()).matches()
                ? requestId.strip() : UUID.randomUUID().toString();
    }

    /** Writes the view or save record now; false when it couldn't be written. */
    private boolean recorded(AuditEventType type, AdminActor admin, IntentRunEntity run, String requestId) {
        String id = requestId != null && REQUEST_ID.matcher(requestId.strip()).matches()
                ? requestId.strip() : UUID.randomUUID().toString();
        try {
            audit.recordRunReportAccess(type, admin.tenant(), run.getId(), admin.sub(), admin.recordedName(), id);
            return true;
        } catch (RuntimeException e) {
            log.warn("Intent run report: couldn't record {} of run {} ({}), so nothing was sent", type, run.getId(),
                    e.getClass().getSimpleName());
            return false;
        }
    }

    private static Optional<Instant> instant(String text) {
        try {
            return Optional.of(Instant.parse(text.strip()));
        } catch (DateTimeParseException e) {
            return Optional.empty();
        }
    }

    private static Optional<Integer> number(String text) {
        try {
            return Optional.of(Integer.parseInt(text.strip()));
        } catch (NumberFormatException e) {
            return Optional.empty();
        }
    }

    private static Optional<UUID> uuid(String text) {
        try {
            UUID id = UUID.fromString(text);
            return id.toString().equals(text.toLowerCase(java.util.Locale.ROOT)) ? Optional.of(id) : Optional.empty();
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static LocalDateTime utc(Instant at) {
        return LocalDateTime.ofInstant(at, ZoneOffset.UTC);
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String text) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", text));
    }
}
