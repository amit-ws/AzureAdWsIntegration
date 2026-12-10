package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.IntentEnabledCondition;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalGuard;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalService;
import com.ws.wsAgenticSecurityGateway.intent.service.PersonTrailService;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Conditional;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The person's own view of a chat turn's request (intent-authZ MVP, piece 13): {@code GET /api/tasks/turn/{turnId}}
 * returns the task as captured, each step the gateway checked for it and what happened, and its approvals. Only the
 * person may call it, with their own console sign-in ({@link ApprovalGuard}, the same checks as reading approvals; no
 * recent sign-in is needed to read). Exists only while intent is on: with intent off the path answers 404.
 *
 * <p>{@code GET /api/tasks/trace/{traceId}} returns the person's own records under a chat turn's trace for the
 * console's governance trail ({@link PersonTrailService}), with the same sign-in checks.
 *
 * <p>Errors are {@code {"error": "plain words"}}, with {@code signInAgain} for an expired or invalid sign-in. Anything
 * that isn't the person's own gets the same 404.
 */
@Slf4j
@RestController
@RequestMapping(path = "/api/tasks", produces = MediaType.APPLICATION_JSON_VALUE)
@Conditional(IntentEnabledCondition.class)
public class TaskController {

    private final ApprovalGuard guard;
    private final TaskViewService view;
    private final PersonTrailService trail;

    public TaskController(ApprovalGuard guard, TaskViewService view, PersonTrailService trail) {
        this.guard = guard;
        this.view = view;
        this.trail = trail;
    }

    @GetMapping("/turn/{turnId}")
    public ResponseEntity<Map<String, Object>> forTurn(@PathVariable("turnId") String turnId,
                                                       HttpServletRequest request) {
        Instant now = Instant.now();
        ApprovalGuard.Result who = guard.check(request, false, now);
        if (!who.ok()) {
            return refusal(who.refusal());
        }
        ApprovalService.Reply r = view.forTurn(who.person(), turnId, now);
        return ResponseEntity.status(r.status()).body(r.body());
    }

    @GetMapping("/trace/{traceId}")
    public ResponseEntity<Map<String, Object>> trail(@PathVariable("traceId") String traceId,
                                                     HttpServletRequest request) {
        ApprovalGuard.Result who = guard.check(request, false, Instant.now());
        if (!who.ok()) {
            return refusal(who.refusal());
        }
        ApprovalService.Reply r = trail.forTrace(who.person(), traceId);
        return ResponseEntity.status(r.status()).body(r.body());
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> unexpected(Exception e) {
        log.warn("Task view: unexpected error ({})", e.getClass().getSimpleName());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", "Something went wrong on the gateway.");
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).contentType(MediaType.APPLICATION_JSON)
                .body(body);
    }

    private static ResponseEntity<Map<String, Object>> refusal(ApprovalGuard.Refusal r) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", r.message());
        if (r.status() == 401) {
            body.put("signInAgain", true);
        }
        ResponseEntity.BodyBuilder b = ResponseEntity.status(r.status());
        if (r.wwwAuthenticate() != null) {
            b.header(HttpHeaders.WWW_AUTHENTICATE, r.wwwAuthenticate());
        }
        return b.body(body);
    }
}
