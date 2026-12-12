package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeService;
import com.ws.wsAgenticSecurityGateway.intent.mode.ModeView;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * The intent setting for a gateway admin (M0b, step 8: reading it). Every route here is behind the admin sign-in, and
 * the tenant is always the one the admin's sign-in belongs to.
 * <ul>
 *   <li>GET /api/admin/intent/mode: the state, who changed it, when and why, with its version as the {@code ETag};</li>
 *   <li>GET /api/admin/intent/mode/history: the changes, newest first, a page at a time;</li>
 *   <li>GET /api/admin/intent/rules: the intent rules and what each does in the current state.</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/admin/intent")
public class IntentModeController {

    private static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";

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
        ModeView view = modes.current(admin.tenant());
        return ResponseEntity.ok()
                .eTag("\"v" + view.version() + "\"")
                .cacheControl(CacheControl.noStore())
                .body(view);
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
}
