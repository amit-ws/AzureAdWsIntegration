package com.ws.wsAgenticSecurityGateway.audit.controller;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordsCheckService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Check records (engine plan, build order step 57): {@code GET /api/admin/audit/records-check?from=1} checks the
 * admin's tenant's chain of decision and approval records and says, in plain words, whether any record was changed,
 * removed or added outside the gateway, and whether any stopped request is open again. A long chain is checked in parts
 * ({@code next} says where the following part starts). Gateway admins only. The check itself is recorded. Plain words
 * only: never table or column names.
 */
@Slf4j
@RestController
@RequestMapping("/api/admin/audit/records-check")
public class RecordsCheckController {

    static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String NOT_CHECKED = "The records couldn't be checked right now; the gateway's log says why.";
    private static final Pattern REQUEST_ID = Pattern.compile("[A-Za-z0-9._:-]{1,64}");

    /** Each kind of problem in plain words, for the page. */
    static final Map<RecordsCheckService.Problem, String> LABELS = labels();

    private final RecordsCheckService checks;
    private final GatewayAuditService audit;

    public RecordsCheckController(RecordsCheckService checks, GatewayAuditService audit) {
        this.checks = checks;
        this.audit = audit;
    }

    @GetMapping
    public ResponseEntity<?> check(HttpServletRequest request,
                                   @RequestParam(value = "from", required = false) Long from,
                                   @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        long start = from == null ? 1 : Math.max(1, from);
        RecordsCheckService.Result r;
        try {
            r = checks.check(admin.tenant(), start);
        } catch (RuntimeException e) {
            log.warn("Check records for tenant {} failed ({}: {})", admin.tenant(), e.getClass().getSimpleName(),
                    e.getMessage());
            return error(HttpStatus.SERVICE_UNAVAILABLE, NOT_CHECKED);
        }
        Map<String, Object> body = body(r);
        Map<String, Object> found = new LinkedHashMap<>();
        found.put("from", r.from());
        found.put("to", r.to());
        found.put("entries", r.entriesChecked());
        found.put("complete", r.next() == null);
        found.put("requests", r.requestsChecked());
        found.put("problems", r.problemCount());
        Map<String, Long> counted = new LinkedHashMap<>();
        r.counts().forEach((k, v) -> {
            if (v > 0) {
                counted.put(k.name(), v);
            }
        });
        found.put("byKind", counted);
        audit.auditRecordsChecked(admin.tenant(), admin.sub(), admin.recordedName(), requestId(requestId), found,
                r.clean(), r.problemCount());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    /** The answer the page shows. */
    static Map<String, Object> body(RecordsCheckService.Result r) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("started", r.started());
        body.put("clean", r.clean());
        body.put("since", RecordsCheckService.instant(r.startedAt()));
        body.put("endEntry", r.endEntry());
        body.put("endAt", RecordsCheckService.instant(r.endAt()));
        body.put("from", r.from());
        body.put("to", r.to());
        body.put("entriesChecked", r.entriesChecked());
        body.put("next", r.next());
        body.put("requestsChecked", r.requestsChecked());
        body.put("problems", r.problemCount());
        List<Map<String, Object>> byKind = new ArrayList<>();
        r.counts().forEach((k, v) -> {
            if (v > 0) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("kind", k.name());
                row.put("label", LABELS.get(k));
                row.put("count", v);
                byKind.add(row);
            }
        });
        body.put("byKind", byKind);
        List<Map<String, Object>> findings = new ArrayList<>();
        for (RecordsCheckService.Finding f : r.findings()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("kind", f.problem().name());
            row.put("entry", f.entry());
            row.put("what", f.what());
            row.put("record", f.record() != null ? f.record().toString() : null);
            row.put("recordAt", f.recordAt() == null || f.recordAt().isEmpty() ? null : f.recordAt());
            row.put("words", f.words());
            findings.add(row);
        }
        body.put("findings", findings);
        body.put("moreFindings", Math.max(0, r.problemCount() - findings.size()));
        body.put("summary", summary(r));
        body.put("note", "Decision and approval records are chained from the day the chain started; older records "
                + "aren't. Each check is recorded.");
        return body;
    }

    /** One sentence on what the check found. */
    static String summary(RecordsCheckService.Result r) {
        if (!r.started()) {
            return "No decision or approval record has been chained yet: the chain starts with the next one.";
        }
        String entries = String.format(Locale.ROOT, "%,d", r.entriesChecked());
        if (r.clean() && r.next() == null) {
            return r.from() <= 1
                    ? "All " + entries + " records in the chain check out, and so do the statuses of "
                            + String.format(Locale.ROOT, "%,d", r.requestsChecked()) + " requests and their answers "
                            + "about values to add."
                    : "Records " + r.from() + " to " + r.to() + " check out, and so do the statuses of "
                            + String.format(Locale.ROOT, "%,d", r.requestsChecked()) + " requests and their answers "
                            + "about values to add.";
        }
        if (r.clean()) {
            return "Records " + r.from() + " to " + r.to() + " check out. Check the rest to finish.";
        }
        long n = r.problemCount();
        return String.format(Locale.ROOT, "%,d", n) + (n == 1 ? " problem found" : " problems found")
                + (r.next() == null ? "." : " in records " + r.from() + " to " + r.to() + ". Check the rest too.");
    }

    private static Map<RecordsCheckService.Problem, String> labels() {
        Map<RecordsCheckService.Problem, String> m = new EnumMap<>(RecordsCheckService.Problem.class);
        m.put(RecordsCheckService.Problem.CHANGED, "Records changed after they were written");
        m.put(RecordsCheckService.Problem.REMOVED, "Records removed");
        m.put(RecordsCheckService.Problem.LINK_CHANGED, "Chain entries changed");
        m.put(RecordsCheckService.Problem.KEY_MISSING, "Entries this gateway can't check (key not available)");
        m.put(RecordsCheckService.Problem.GAP, "Chain entries missing");
        m.put(RecordsCheckService.Problem.BREAK, "The chain's end was changed (kept on record)");
        m.put(RecordsCheckService.Problem.END_CHANGED, "The chain's end was changed");
        m.put(RecordsCheckService.Problem.ADDED, "Records not in the chain");
        m.put(RecordsCheckService.Problem.REOPENED, "Stopped requests open again");
        m.put(RecordsCheckService.Problem.STATUS_CHANGED, "Request statuses changed outside the gateway");
        m.put(RecordsCheckService.Problem.ANSWERS_CHANGED,
                "Records of values added to requests changed outside the gateway");
        return m;
    }

    private static String requestId(String requestId) {
        return requestId != null && REQUEST_ID.matcher(requestId.strip()).matches()
                ? requestId.strip() : UUID.randomUUID().toString();
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String text) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", text));
    }
}
