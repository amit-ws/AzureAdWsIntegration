package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.capture.PlanReader;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalGuard;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The person's approvals (intent-authZ MVP, piece 9): the list of waiting actions, one action's status, and the four
 * answers. Only the person may call it, with their own console sign-in ({@link ApprovalGuard}). Approve also needs a
 * recent sign-in; Decline, Continue and Stop don't, so saying no is one click (engine plan step 14,
 * {@link ApprovalGuard#RECENT_SIGN_IN_FOR}). Loads in every state (M0b step 5): a waiting card can outlive a switch to
 * Off, so cards are listed and answerable in every state, and the list says whether the person's tenant is On
 * ({@code "intent"}).
 *
 * <ul>
 *   <li>{@code GET /api/approvals}: the waiting actions;</li>
 *   <li>{@code GET /api/approvals/{id}}: where one action is now;</li>
 *   <li>{@code POST /api/approvals/{id}/approve} ({@code {"retyped": "..."}} when the card asks,
 *   {@code {"retypedValues": ["...", ...]}} for each box a held handover's card shows, in its order, and
 *   {@code {"reply": "..."}} on the card of another agent that stopped partway): run it once. On a request's plan,
 *   {@code {"plan": [{"keep": true, "values": ["...", ...]}, ...]}}, one entry for each step in its order: confirm it
 *   with what the person filled in;</li>
 *   <li>{@code POST /api/approvals/{id}/reject}: decline it, with the one the person meant instead when its card asked
 *       which one they mean;</li>
 *   <li>{@code POST /api/approvals/{id}/continue}: allow more steps (and run the waiting one);</li>
 *   <li>{@code POST /api/approvals/{id}/stop}: stop the request.</li>
 * </ul>
 * Errors are {@code {"error": "plain words"}}, with {@code signInAgain}, {@code stillWaiting} or {@code tryAgain} when
 * they apply. Bearer tokens only, never cookies.
 */
@Slf4j
@RestController
@RequestMapping(path = "/api/approvals", produces = MediaType.APPLICATION_JSON_VALUE)
public class ApprovalController {

    private final ApprovalGuard guard;
    private final ApprovalService approvals;

    public ApprovalController(ApprovalGuard guard, ApprovalService approvals) {
        this.guard = guard;
        this.approvals = approvals;
    }

    @GetMapping
    public ResponseEntity<Map<String, Object>> list(HttpServletRequest request) {
        Instant now = Instant.now();
        ApprovalGuard.Result who = guard.check(request, false, now);
        if (!who.ok()) {
            return refusal(who.refusal());
        }
        return reply(approvals.list(who.person(), now));
    }

    @GetMapping("/{id}")
    public ResponseEntity<Map<String, Object>> status(@PathVariable("id") String id, HttpServletRequest request) {
        Instant now = Instant.now();
        ApprovalGuard.Result who = guard.check(request, false, now);
        if (!who.ok()) {
            return refusal(who.refusal());
        }
        return reply(approvals.status(who.person(), id, now));
    }

    @PostMapping("/{id}/approve")
    public ResponseEntity<Map<String, Object>> approve(@PathVariable("id") String id,
                                                       @RequestBody(required = false) Map<String, Object> body,
                                                       HttpServletRequest request) {
        Instant now = Instant.now();
        ApprovalGuard.Result who = answering(request, "approve", now);
        if (!who.ok()) {
            approvals.recordRefusedSignIn(who.refusal(), "APPROVE", id);
            return refusal(who.refusal());
        }
        String retyped = retyped(body);
        if (retyped == null && body != null && body.get("retyped") != null) {
            return badRequest();
        }
        List<String> retypedValues = retypedValues(body);
        if (retypedValues == null) {
            return badRequest(VALUES_NOT_TEXT);
        }
        // Build order step 88: the person's reply to another agent that stopped partway, when its card asks for one.
        Object reply = body != null ? body.get("reply") : null;
        if (reply != null && !(reply instanceof String)) {
            return badRequest(REPLY_NOT_TEXT);
        }
        // Build order step 113: which one the person means, when the card asks.
        Object picked = body != null ? body.get("picked") : null;
        if (picked != null && !(picked instanceof String)) {
            return badRequest(PICK_NOT_TEXT);
        }
        // Build order step 114: what the person filled in on a plan's card.
        Object plan = body != null ? body.get("plan") : null;
        List<PlanReader.Given> filled = plan == null ? null : filledIn(plan);
        if (plan != null && filled == null) {
            return badRequest(PLAN_NOT_TEXT);
        }
        return reply(approvals.approve(who.person(), id, retyped, retypedValues, (String) reply, (String) picked, filled,
                now));
    }

    @PostMapping("/{id}/reject")
    public ResponseEntity<Map<String, Object>> reject(@PathVariable("id") String id,
                                                      @RequestBody(required = false) Map<String, Object> body,
                                                      HttpServletRequest request) {
        Instant now = Instant.now();
        ApprovalGuard.Result who = answering(request, "reject", now);
        if (!who.ok()) {
            approvals.recordRefusedSignIn(who.refusal(), "REJECT", id);
            return refusal(who.refusal());
        }
        // Build order step 113: which one they meant instead, when the card asked; anything else is a plain no.
        String picked = body != null && body.get("picked") instanceof String s ? s : null;
        return reply(approvals.decline(who.person(), id, picked, now));
    }

    @PostMapping("/{id}/continue")
    public ResponseEntity<Map<String, Object>> continueRequest(@PathVariable("id") String id,
                                                               @RequestBody(required = false) Map<String, Object> body,
                                                               HttpServletRequest request) {
        Instant now = Instant.now();
        ApprovalGuard.Result who = answering(request, "continue", now);
        if (!who.ok()) {
            approvals.recordRefusedSignIn(who.refusal(), "CONTINUE", id);
            return refusal(who.refusal());
        }
        String retyped = retyped(body);
        if (retyped == null && body != null && body.get("retyped") != null) {
            return badRequest();
        }
        return reply(approvals.continueRequest(who.person(), id, retyped, now));
    }

    @PostMapping("/{id}/stop")
    public ResponseEntity<Map<String, Object>> stop(@PathVariable("id") String id, HttpServletRequest request) {
        Instant now = Instant.now();
        ApprovalGuard.Result who = answering(request, "stop", now);
        if (!who.ok()) {
            approvals.recordRefusedSignIn(who.refusal(), "STOP", id);
            return refusal(who.refusal());
        }
        return reply(approvals.stop(who.person(), id, now));
    }

    /** The person, for an answer: a recent sign-in only when the answer is one that needs it. */
    private ApprovalGuard.Result answering(HttpServletRequest request, String answer, Instant now) {
        return guard.check(request, ApprovalGuard.RECENT_SIGN_IN_FOR.contains(answer), now);
    }

    // ── Errors in plain words, like every other reply (never an exception's own text) ──────────────────

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> unreadable(HttpMessageNotReadableException e) {
        return plain(HttpStatus.BAD_REQUEST, "The request body isn't valid JSON.");
    }

    @ExceptionHandler(HttpMediaTypeNotSupportedException.class)
    public ResponseEntity<Map<String, Object>> notJson(HttpMediaTypeNotSupportedException e) {
        return plain(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "Send the answer as JSON.");
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> unexpected(Exception e) {
        log.warn("Approvals: unexpected error ({})", e.getClass().getSimpleName());
        return plain(HttpStatus.INTERNAL_SERVER_ERROR, "Something went wrong on the gateway. Refresh to see where this "
                + "stands.");
    }

    private static ResponseEntity<Map<String, Object>> plain(HttpStatus status, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", message);
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    /** The re-typed value, when it's a string (of any length: the service checks it); null when absent or not text. */
    /** The most values typed again one answer may carry (build order step 87). */
    static final int MAX_RETYPED_VALUES = 8;

    /**
     * Build order step 87: the values a held handover's card asks the person to type again, in its order: none when
     * the answer carries none; null when they aren't a short list of text.
     */
    static List<String> retypedValues(Map<String, Object> body) {
        Object v = body != null ? body.get("retypedValues") : null;
        if (v == null) {
            return List.of();
        }
        if (!(v instanceof List<?> list) || list.size() > MAX_RETYPED_VALUES) {
            return null;
        }
        List<String> out = new java.util.ArrayList<>();
        for (Object o : list) {
            if (!(o instanceof String s) || s.length() > 256) {
                return null;
            }
            out.add(s);
        }
        return List.copyOf(out);
    }

    /** The most boxes one step of a plan may have (build order step 114): more than any part of a request has. */
    static final int MAX_PLAN_BOXES = 12;

    /** Build order step 114: what the person filled in on a plan's card isn't a short list of short text. */
    static final String PLAN_NOT_TEXT = "What you filled in must be short text, one for each box on the card.";

    /**
     * Build order step 114: what the person sent for a request's plan: whether they keep each step, and what they typed
     * in each of its boxes. Null when it isn't a short list of such steps; the service checks it against the plan.
     */
    static List<PlanReader.Given> filledIn(Object plan) {
        if (!(plan instanceof List<?> steps) || steps.isEmpty() || steps.size() > RequestPlan.MOST_STEPS) {
            return null;
        }
        List<PlanReader.Given> out = new java.util.ArrayList<>();
        for (Object step : steps) {
            if (!(step instanceof Map<?, ?> one) || !(one.get("keep") instanceof Boolean keep)) {
                return null;
            }
            Object values = one.get("values");
            if (values != null && !(values instanceof List<?>)) {
                return null;
            }
            List<String> typed = new java.util.ArrayList<>();
            for (Object v : values instanceof List<?> list ? list : List.of()) {
                if (!(v instanceof String s) || s.length() > PlanReader.MOST_TYPED || typed.size() >= MAX_PLAN_BOXES) {
                    return null;
                }
                typed.add(s);
            }
            out.add(new PlanReader.Given(keep, List.copyOf(typed)));
        }
        return List.copyOf(out);
    }

    private static String retyped(Map<String, Object> body) {
        return body != null && body.get("retyped") instanceof String s ? s : null;
    }

    private static ResponseEntity<Map<String, Object>> badRequest() {
        return badRequest("The re-typed value must be text.");
    }

    /** Build order step 88: the reply to another agent that stopped partway isn't text. */
    static final String REPLY_NOT_TEXT = "The reply to the other assistant must be text.";

    /** Build order step 113: what the person picked on a card that asks which one they mean isn't text. */
    static final String PICK_NOT_TEXT = "Which one you mean must be text.";

    /** Build order step 87: what the person typed in a handover card's boxes isn't a short list of short text. */
    static final String VALUES_NOT_TEXT = "Each value typed again must be short text, one for each box on the card.";

    private static ResponseEntity<Map<String, Object>> badRequest(String error) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", error);
        return ResponseEntity.badRequest().body(body);
    }

    private static ResponseEntity<Map<String, Object>> reply(ApprovalService.Reply r) {
        ResponseEntity.BodyBuilder b = ResponseEntity.status(r.status());
        if (r.retryAfter() != null) {
            b.header(HttpHeaders.RETRY_AFTER, String.valueOf(r.retryAfter()));
        }
        return b.body(r.body());
    }

    private static ResponseEntity<Map<String, Object>> refusal(ApprovalGuard.Refusal r) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", r.message());
        if (r.status() == 401) {
            body.put("signInAgain", true);
        }
        if (r.account() != null) {
            // Which way the person's account isn't active, for their app to word (Step 48).
            body.put("account", r.account());
        }
        ResponseEntity.BodyBuilder b = ResponseEntity.status(r.status());
        if (r.wwwAuthenticate() != null) {
            b.header(HttpHeaders.WWW_AUTHENTICATE, r.wwwAuthenticate());
        }
        return b.body(body);
    }
}
