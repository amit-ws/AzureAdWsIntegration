package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalService;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.intent.service.RequestStopService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * A gateway admin steps in on a person's request (build order step 13): ends it, or withdraws one waiting card, without
 * switching intent off for everyone or blocking the person. Behind the admin sign-in like every intent route; the
 * tenant is always the one the admin's sign-in belongs to, and a request or card of another tenant is "not found".
 * Ending and withdrawing only take authority away, so, like the person's own Stop, they need the admin's sign-in but
 * not a recent one. Each needs a short reason, kept in the records with the admin's name.
 * <ul>
 *   <li>POST /api/admin/intent/runs/{runId}/end: ends the request of a run (Runs, In-Flight);</li>
 *   <li>POST /api/admin/intent/approvals/{cardId}/end-request: ends the request of a waiting card;</li>
 *   <li>POST /api/admin/intent/approvals/{cardId}/withdraw: withdraws that one card; the request goes on, unless the
 *       card was its plan (build order step 114): without it nothing can run, so the request ends with it.</li>
 * </ul>
 * Body: {@code {"reason": "..."}}. Reply: {@code {"outcome": ..., "message": ...}}, never kept by a browser.
 */
@Slf4j
@RestController
@RequestMapping(path = "/api/admin/intent", produces = MediaType.APPLICATION_JSON_VALUE)
public class AdminInterventionController {

    static final String NOT_SIGNED_IN = "Sign in as a gateway admin to end requests or withdraw approvals.";
    static final String NEED_REASON = "Say why in a few words, up to " + RequestStopService.MAX_ADMIN_REASON
            + " characters. It's kept in the records with your name.";
    static final String RUN_NOT_FOUND = "This run wasn't found.";
    static final String NO_REQUEST = "This run has no request to end: its message wasn't read as a request.";
    static final String CARD_NOT_FOUND = "This card wasn't found.";
    static final String CARD_CHANGED = "This card's record was changed, so it can't run and isn't read any further. "
            + "End its request from Runs instead.";
    static final String CARD_NOT_WAITING = "This card is no longer waiting, so there is nothing to withdraw.";
    static final String WITHDRAWN = "Withdrawn. It won't run, and the person sees that an administrator withdrew it. "
            + "The rest of the request goes on.";
    /** Build order step 114: a withdrawn plan whose request couldn't be ended too, or had ended already. */
    static final String WITHDRAWN_PLAN = "Withdrawn. The plan can't be confirmed any more, so nothing of its request "
            + "runs.";
    static final String UNAVAILABLE = "This can't be done right now. Try again shortly.";

    private final RequestStopService stops;
    private final HoldService holds;
    private final RunStore runs;

    public AdminInterventionController(RequestStopService stops, HoldService holds, RunStore runs) {
        this.stops = stops;
        this.holds = holds;
        this.runs = runs;
    }

    @PostMapping("/runs/{runId}/end")
    public ResponseEntity<Map<String, Object>> endRun(@PathVariable("runId") String runId,
                                                      @RequestBody(required = false) Map<String, Object> body,
                                                      HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        String reason = RequestStopService.adminReason(body != null ? body.get("reason") : null);
        if (reason == null) {
            return error(HttpStatus.BAD_REQUEST, NEED_REASON);
        }
        UUID id = uuid(runId);
        if (id == null) {
            return error(HttpStatus.NOT_FOUND, RUN_NOT_FOUND);
        }
        try {
            Optional<UUID> task = runs.find(id, admin.tenant()).map(r -> Optional.ofNullable(r.getTaskId()))
                    .orElse(null);
            if (task == null) {
                return error(HttpStatus.NOT_FOUND, RUN_NOT_FOUND);
            }
            if (task.isEmpty()) {
                return error(HttpStatus.CONFLICT, NO_REQUEST);
            }
            return reply(stops.endForAdmin(admin.tenant(), task.get(), admin.recordedName(), reason, Instant.now()));
        } catch (RuntimeException e) {
            log.warn("Admin end: couldn't end the request of run {} ({})", id, e.getClass().getSimpleName());
            return error(HttpStatus.SERVICE_UNAVAILABLE, UNAVAILABLE);
        }
    }

    @PostMapping("/approvals/{cardId}/end-request")
    public ResponseEntity<Map<String, Object>> endCardRequest(@PathVariable("cardId") String cardId,
                                                              @RequestBody(required = false) Map<String, Object> body,
                                                              HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        String reason = RequestStopService.adminReason(body != null ? body.get("reason") : null);
        if (reason == null) {
            return error(HttpStatus.BAD_REQUEST, NEED_REASON);
        }
        UUID id = uuid(cardId);
        if (id == null) {
            return error(HttpStatus.NOT_FOUND, CARD_NOT_FOUND);
        }
        try {
            Optional<UUID> task = holds.taskOfCard(admin.tenant(), id);
            if (task.isEmpty()) {
                return error(HttpStatus.NOT_FOUND, CARD_NOT_FOUND);
            }
            return reply(stops.endForAdmin(admin.tenant(), task.get(), admin.recordedName(), reason, Instant.now()));
        } catch (RuntimeException e) {
            log.warn("Admin end: couldn't end the request of card {} ({})", id, e.getClass().getSimpleName());
            return error(HttpStatus.SERVICE_UNAVAILABLE, UNAVAILABLE);
        }
    }

    @PostMapping("/approvals/{cardId}/withdraw")
    public ResponseEntity<Map<String, Object>> withdraw(@PathVariable("cardId") String cardId,
                                                        @RequestBody(required = false) Map<String, Object> body,
                                                        HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        String reason = RequestStopService.adminReason(body != null ? body.get("reason") : null);
        if (reason == null) {
            return error(HttpStatus.BAD_REQUEST, NEED_REASON);
        }
        UUID id = uuid(cardId);
        if (id == null) {
            return error(HttpStatus.NOT_FOUND, CARD_NOT_FOUND);
        }
        HoldService.AdminWithdrawal w = holds.withdrawForAdmin(admin.tenant(), id, admin.recordedName(), reason,
                Instant.now());
        return switch (w) {
            case WITHDRAWN -> ok("withdrawn", WITHDRAWN);
            case WITHDRAWN_PLAN -> endWithPlan(admin, id, reason);
            case NOT_FOUND -> error(HttpStatus.NOT_FOUND, CARD_NOT_FOUND);
            case CHANGED -> error(HttpStatus.CONFLICT, CARD_CHANGED);
            case NOT_WAITING -> error(HttpStatus.CONFLICT, CARD_NOT_WAITING);
            case FAILED -> error(HttpStatus.SERVICE_UNAVAILABLE, UNAVAILABLE);
        };
    }

    /**
     * Build order step 114: nothing of a request runs once its plan is withdrawn, so the request ends with it, as the
     * person's own "Not now" ends it, and every screen says who ended it. An end that can't be saved changes nothing
     * about that: a plan nobody can confirm lets no step run.
     */
    private ResponseEntity<Map<String, Object>> endWithPlan(AdminActor admin, UUID cardId, String reason) {
        try {
            ApprovalService.Reply end = holds.taskOfCard(admin.tenant(), cardId)
                    .map(task -> stops.endForAdmin(admin.tenant(), task, admin.recordedName(), reason, Instant.now()))
                    .orElse(null);
            if (end != null && end.status() == 200 && "ended".equals(end.body().get("outcome"))) {
                return reply(end);
            }
        } catch (RuntimeException e) {
            log.warn("Admin end: the plan on card {} is withdrawn, but its request couldn't be ended ({})", cardId,
                    e.getClass().getSimpleName());
        }
        return ok("withdrawn", WITHDRAWN_PLAN);
    }

    private static UUID uuid(String s) {
        if (s == null || s.length() != 36) {
            return null;
        }
        try {
            return UUID.fromString(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static ResponseEntity<Map<String, Object>> reply(ApprovalService.Reply r) {
        ResponseEntity.BodyBuilder b = ResponseEntity.status(r.status()).cacheControl(CacheControl.noStore());
        if (r.retryAfter() != null) {
            b.header(HttpHeaders.RETRY_AFTER, String.valueOf(r.retryAfter()));
        }
        return b.body(r.body());
    }

    private static ResponseEntity<Map<String, Object>> ok(String outcome, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("outcome", outcome);
        body.put("message", message);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status, String text) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", text);
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(body);
    }
}
