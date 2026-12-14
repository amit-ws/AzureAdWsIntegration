package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalQueueService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.DateTimeException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Map;

/**
 * The cards waiting for people across the admin's tenant (engine plan, section 19 step 12). Behind the admin sign-in,
 * like every intent route; the tenant is always the one the admin's sign-in belongs to.
 * <ul>
 *   <li>GET /api/admin/intent/approvals?zone=Asia/Kolkata: the waiting cards, the cards that ended in the last day,
 *       and the cards that ended expired, declined or withdrawn per day (in the zone given, UTC when none) and per
 *       tool;</li>
 *   <li>GET /api/admin/intent/approvals/waiting: the waiting cards only, for a page that refreshes often.</li>
 * </ul>
 * An input's value is never sent: a card lists its inputs' names only.
 */
@Slf4j
@RestController
@RequestMapping("/api/admin/intent/approvals")
public class ApprovalQueueController {

    static final String NOT_SIGNED_IN = "Sign in as a gateway admin to see the cards waiting for people.";
    static final String BAD_ZONE = "Choose a time zone by its name, such as Asia/Kolkata or UTC.";
    static final String UNAVAILABLE = "The cards can't be read right now. Try again shortly.";
    static final int MAX_ZONE = 64;

    private final ApprovalQueueService queue;

    public ApprovalQueueController(ApprovalQueueService queue) {
        this.queue = queue;
    }

    @GetMapping
    public ResponseEntity<?> overview(HttpServletRequest request, @RequestParam(required = false) String zone) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        ZoneId z = zoneOf(zone);
        if (z == null) {
            return error(HttpStatus.BAD_REQUEST, BAD_ZONE);
        }
        try {
            return ok(queue.overview(admin.tenant(), z, Instant.now()));
        } catch (RuntimeException e) {
            log.warn("Approval list: couldn't read the cards ({})", e.getClass().getSimpleName());
            return error(HttpStatus.SERVICE_UNAVAILABLE, UNAVAILABLE);
        }
    }

    @GetMapping("/waiting")
    public ResponseEntity<?> waiting(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        try {
            return ok(queue.waiting(admin.tenant(), Instant.now()));
        } catch (RuntimeException e) {
            log.warn("Approval list: couldn't read the waiting cards ({})", e.getClass().getSimpleName());
            return error(HttpStatus.SERVICE_UNAVAILABLE, UNAVAILABLE);
        }
    }

    /**
     * The zone to count days in: UTC when none is given, any zone Java knows (a browser sends its own, such as
     * Asia/Kolkata or Etc/UTC), or null for anything else. The zone is applied here only; the database counts in UTC
     * slots, so a zone name is never read two ways.
     */
    static ZoneId zoneOf(String zone) {
        if (zone == null || zone.isBlank()) {
            return ZoneOffset.UTC;
        }
        String z = zone.trim();
        if (z.length() > MAX_ZONE) {
            return null;
        }
        try {
            return ZoneId.of(z);
        } catch (DateTimeException e) {
            return null;
        }
    }

    private static ResponseEntity<Map<String, Object>> ok(Map<String, Object> body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String text) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", text));
    }
}
