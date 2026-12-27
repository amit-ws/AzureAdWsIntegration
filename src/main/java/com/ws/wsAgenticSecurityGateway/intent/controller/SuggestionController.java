package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.pack.DoorPlans;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalGuard;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The suggestions the person's app shows under its message box (build order step 75): {@code GET
 * /api/tasks/suggestions} returns the suggestions the config pack of the person's own door has in force, in the pack's
 * order, each with its key, title, the message it fills in and a short note. A message that is one of them, word for
 * word, counts as typed, so the app shows these rather than its own. Only the person may call it, with their own sign-in
 * at the app ({@link ApprovalGuard}, the same checks as reading their requests); the door is the app their sign-in was
 * made for, never one the caller names. A door with no pack, or none in force, has none: the app then keeps its own.
 * Never cached.
 *
 * <p>The answer also names the plans the door has in force ({@link DoorPlans}), each with its key, its title and the
 * words that ask for it. The app tells its assistant about them, so that it hands such a request on rather than saying
 * it can't be done; whether a request asks for a plan is still decided here, from the person's own words alone.
 */
@Slf4j
@RestController
@RequestMapping(path = "/api/tasks", produces = MediaType.APPLICATION_JSON_VALUE)
public class SuggestionController {

    private final ApprovalGuard guard;
    private final ObjectProvider<PackStore> packs;
    private final IntentProperties properties;

    public SuggestionController(ApprovalGuard guard, ObjectProvider<PackStore> packs, IntentProperties properties) {
        this.guard = guard;
        this.packs = packs;
        this.properties = properties;
    }

    @GetMapping("/suggestions")
    public ResponseEntity<Map<String, Object>> suggestions(HttpServletRequest request) {
        ApprovalGuard.Result who = guard.check(request, false, Instant.now());
        if (!who.ok()) {
            return TaskController.refusal(who.refusal());
        }
        PackStore p = packs.getIfAvailable();
        List<Map<String, Object>> out = new ArrayList<>();
        List<Map<String, Object>> plans = new ArrayList<>();
        ApprovalGuard.Person person = who.person();
        String door = person.client() != null ? person.client() : properties.getFrontDoorAzp();
        if (p != null && door != null) {
            for (PackStore.Suggestion s : p.suggestions(person.tenant(), door)) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("key", s.key());
                m.put("title", s.title());
                m.put("text", s.text());
                m.put("note", s.note());
                out.add(m);
            }
            for (DoorPlans.Plan x : p.plans(person.tenant(), door).plans()) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("key", x.key());
                m.put("title", x.title());
                m.put("words", x.phrases());
                plans.add(m);
            }
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("suggestions", out);
        body.put("plans", plans);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> unexpected(Exception e) {
        log.warn("Suggestions: unexpected error ({})", e.getClass().getSimpleName());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", "Something went wrong on the gateway.");
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).contentType(MediaType.APPLICATION_JSON)
                .body(body);
    }
}
