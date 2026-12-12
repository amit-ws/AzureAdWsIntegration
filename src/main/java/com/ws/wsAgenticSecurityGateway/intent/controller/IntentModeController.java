package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeService;
import com.ws.wsAgenticSecurityGateway.intent.mode.ModeView;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The intent setting for a gateway admin (M0b, step 8: reading it; step 9: changing it). Every route here is behind the
 * admin sign-in, and the tenant is always the one the admin's sign-in belongs to.
 * <ul>
 *   <li>GET /api/admin/intent/mode: the state, who changed it, when and why, with its version as the {@code ETag};</li>
 *   <li>PUT /api/admin/intent/mode: change the state, with a reason, sending back the {@code ETag} that was read as
 *       {@code If-Match}; a change made from an old reading is refused (412), and one without it too (428);</li>
 *   <li>GET /api/admin/intent/mode/history: the changes, newest first, a page at a time;</li>
 *   <li>GET /api/admin/intent/rules: the intent rules and what each does in the current state.</li>
 * </ul>
 * A change also needs a recent sign-in, checked before it gets here.
 */
@RestController
@RequestMapping("/api/admin/intent")
public class IntentModeController {

    private static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String RELOAD_FIRST = "Reload the setting before changing it.";
    static final String CHANGED_ELSEWHERE = "Someone else changed this setting. Reload it and try again.";
    static final String NOT_LINKED = "This tenant has no sign-in set up, so its setting can't be changed here.";
    static final String BAD_CHANGE = "Choose Off, Watch only or On and give a reason of 10 to 500 characters.";
    static final String UNAVAILABLE = "The setting can't be changed right now. Try again shortly.";

    /** The one entity tag a change may name: the version as it was read, {@code "v<version>"}, strong. */
    private static final Pattern VERSION_TAG = Pattern.compile("\"v(\\d{1,18})\"");
    private static final Pattern REQUEST_ID = Pattern.compile("[A-Za-z0-9._:-]{1,64}");

    /** A change: the state ("off", "watch" or "on") and why. */
    public record ChangeRequest(String state, String reason) {
    }

    private final IntentModeService modes;
    private final IntentRuleSet rules;

    public IntentModeController(IntentModeService modes, IntentRuleSet rules) {
        this.modes = modes;
        this.rules = rules;
    }

    @GetMapping("/mode")
    public ResponseEntity<?> mode(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        return view(modes.current(admin.tenant()));
    }

    @PutMapping("/mode")
    public ResponseEntity<?> change(HttpServletRequest request,
                                    @RequestHeader(value = HttpHeaders.IF_MATCH, required = false) String ifMatch,
                                    @RequestHeader(value = "X-Request-Id", required = false) String requestId,
                                    @RequestBody(required = false) ChangeRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        Optional<Long> read = versionRead(ifMatch);
        if (read.isEmpty()) {
            return error(HttpStatus.PRECONDITION_REQUIRED, RELOAD_FIRST);
        }
        Optional<IntentMode> to = body == null ? Optional.empty() : IntentMode.parse(body.state());
        if (to.isEmpty()) {
            return error(HttpStatus.BAD_REQUEST, BAD_CHANGE);
        }
        String id = requestId != null && REQUEST_ID.matcher(requestId.trim()).matches()
                ? requestId.trim() : UUID.randomUUID().toString();
        IntentModeService.ChangeResult result = modes.change(admin.tenant(), to.get(), read.get(), body.reason(),
                admin.sub(), admin.username(), id);
        if (result instanceof IntentModeService.Changed changed) {
            return view(changed.view());
        }
        if (result instanceof IntentModeService.Unchanged unchanged) {
            return view(unchanged.view());
        }
        if (result instanceof IntentModeService.Conflict conflict) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("error", CHANGED_ELSEWHERE);
            out.put("current", conflict.current());
            return ResponseEntity.status(HttpStatus.PRECONDITION_FAILED)
                    .eTag(tag(conflict.current().version()))
                    .cacheControl(CacheControl.noStore())
                    .body(out);
        }
        if (result instanceof IntentModeService.NotLinked) {
            return error(HttpStatus.FORBIDDEN, NOT_LINKED);
        }
        if (result instanceof IntentModeService.InvalidReason) {
            return error(HttpStatus.BAD_REQUEST, BAD_CHANGE);
        }
        // Unavailable, and anything unforeseen: nothing was changed
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .header(HttpHeaders.RETRY_AFTER, "5")
                .cacheControl(CacheControl.noStore())
                .body(Map.of("error", UNAVAILABLE));
    }

    /** A change whose body can't be read at all gets the same plain answer as one with a bad state or reason. */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, String>> unreadable(HttpMessageNotReadableException e) {
        return error(HttpStatus.BAD_REQUEST, BAD_CHANGE);
    }

    @GetMapping("/mode/history")
    public ResponseEntity<?> history(HttpServletRequest request,
                                     @RequestParam(defaultValue = "20") int limit,
                                     @RequestParam(required = false) UUID before) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        List<IntentModeService.HistoryEntry> entries = modes.history(admin.tenant(), limit, before);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("entries", entries);
        body.put("next", entries.size() < Math.max(1, Math.min(limit, 100)) || entries.isEmpty()
                ? null : entries.get(entries.size() - 1).id());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    @GetMapping("/rules")
    public ResponseEntity<?> rules(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        IntentMode mode = modes.modeFor(admin.tenant()).mode();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("state", mode.wire());
        body.put("rules", rules.listedRows(admin.tenant(), mode));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    private static ResponseEntity<Map<String, String>> notSignedIn() {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", NOT_SIGNED_IN));
    }

    private static ResponseEntity<ModeView> view(ModeView view) {
        return ResponseEntity.ok()
                .eTag(tag(view.version()))
                .cacheControl(CacheControl.noStore())
                .body(view);
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String text) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", text));
    }

    private static String tag(long version) {
        return "\"v" + version + "\"";
    }

    /**
     * The version a change was made from: the {@code If-Match} header naming exactly one strong tag as the setting's
     * reads give it. Empty when it's missing, weak, {@code *} or anything else, so the change must be made again from
     * a fresh reading.
     */
    static Optional<Long> versionRead(String ifMatch) {
        if (ifMatch == null) {
            return Optional.empty();
        }
        var m = VERSION_TAG.matcher(ifMatch.trim());
        return m.matches() ? Optional.of(Long.parseLong(m.group(1))) : Optional.empty();
    }
}
