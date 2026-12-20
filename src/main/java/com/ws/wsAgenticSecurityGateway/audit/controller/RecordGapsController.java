package com.ws.wsAgenticSecurityGateway.audit.controller;

import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * How many records the gateway meant to write for the admin's tenant and couldn't (engine plan, build order step 56):
 * {@code GET /api/admin/audit/record-gaps?days=30}. Counts losses whose tenant isn't known too (they may be the
 * tenant's). Gateway admins only. Plain words only: never table or column names.
 */
@RestController
@RequestMapping("/api/admin/audit/record-gaps")
public class RecordGapsController {

    static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final int DEFAULT_DAYS = 30;
    static final int MAX_DAYS = 366;

    /** Each reason in plain words, for the people who read the records. */
    static final Map<AuditGapTracker.Reason, String> LABELS = labels();

    private final AuditGapTracker gaps;
    private final Clock clock;

    @org.springframework.beans.factory.annotation.Autowired
    public RecordGapsController(AuditGapTracker gaps) {
        this(gaps, Clock.systemUTC());
    }

    RecordGapsController(AuditGapTracker gaps, Clock clock) {
        this.gaps = gaps;
        this.clock = clock;
    }

    @GetMapping
    public ResponseEntity<?> view(HttpServletRequest request,
                                  @RequestParam(value = "days", required = false) Integer days) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).cacheControl(CacheControl.noStore())
                    .body(Map.of("error", NOT_SIGNED_IN));
        }
        int window = days == null ? DEFAULT_DAYS : Math.max(1, Math.min(MAX_DAYS, days));
        Instant to = clock.instant();
        Instant from = to.minus(Duration.ofDays(window));
        List<AuditGapTracker.Count> counts = gaps.countsBetween(admin.tenant(), from, to);

        Map<AuditGapTracker.Reason, long[]> perReason = new EnumMap<>(AuditGapTracker.Reason.class);
        Map<AuditGapTracker.Reason, Instant> lastPer = new EnumMap<>(AuditGapTracker.Reason.class);
        long total = 0;
        Instant last = null;
        for (AuditGapTracker.Count c : counts) {
            perReason.computeIfAbsent(c.reason(), r -> new long[1])[0] += c.count();
            Instant at = c.lastAt() != null ? c.lastAt() : c.minute();
            lastPer.merge(c.reason(), at, (a, b) -> a.isAfter(b) ? a : b);
            last = last == null || at.isAfter(last) ? at : last;
            total += c.count();
        }
        List<Map<String, Object>> byReason = new ArrayList<>();
        for (Map.Entry<AuditGapTracker.Reason, long[]> e : perReason.entrySet()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("reason", e.getKey().name());
            row.put("label", LABELS.get(e.getKey()));
            row.put("count", e.getValue()[0]);
            row.put("lastAt", lastPer.get(e.getKey()).toString());
            byReason.add(row);
        }
        long steps = count(perReason, AuditGapTracker.Reason.STEP_REFUSED);
        long answers = count(perReason, AuditGapTracker.Reason.ANSWER_REFUSED);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("days", window);
        body.put("from", from.toString());
        body.put("to", to.toString());
        body.put("total", total);
        body.put("stepsRefused", steps);
        body.put("answersRefused", answers);
        body.put("otherRecordsLost", total - steps - answers);
        body.put("lastAt", last != null ? last.toString() : null);
        body.put("byReason", byReason);
        body.put("notYetStored", gaps.waitingCount());
        body.put("note", total == 0 ? "Every record the gateway meant to write in this period was saved."
                : "Some records couldn't be saved in this period. Steps and answers that needed their record first "
                + "were refused, so nothing ran without one; the other missing records are counted here.");
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    private static long count(Map<AuditGapTracker.Reason, long[]> per, AuditGapTracker.Reason reason) {
        long[] n = per.get(reason);
        return n != null ? n[0] : 0L;
    }

    private static Map<AuditGapTracker.Reason, String> labels() {
        Map<AuditGapTracker.Reason, String> m = new EnumMap<>(AuditGapTracker.Reason.class);
        m.put(AuditGapTracker.Reason.QUEUE_FULL, "Records dropped because the gateway was too busy to write them");
        m.put(AuditGapTracker.Reason.SAVE_FAILED, "Records the database didn't save");
        m.put(AuditGapTracker.Reason.RUN_SAVE_FAILED, "Requests whose run couldn't be saved, so their records aren't "
                + "joined into one run");
        m.put(AuditGapTracker.Reason.STEP_REFUSED, "Steps refused because their decision couldn't be recorded first");
        m.put(AuditGapTracker.Reason.ANSWER_REFUSED, "Approval answers not used because they couldn't be recorded");
        return Map.copyOf(m);
    }
}
