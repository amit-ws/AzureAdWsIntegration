package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.setup.DeclarationsView;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * What tool servers and agents declare, as the gateway keeps it, for a gateway admin (engine plan, build order step
 * 26). Read-only, behind the admin sign-in like every route under {@code /api/admin/intent}, and always for the tenant
 * the admin's sign-in belongs to. Reviewing and approving comes with the setup review (M4).
 * <ul>
 *   <li>GET /api/admin/intent/declarations: every server and agent with its counts and last listing;</li>
 *   <li>GET /api/admin/intent/declarations/owner?protocol=MCP&amp;name=...: one server's or agent's items, each with
 *       what it declares now;</li>
 *   <li>GET /api/admin/intent/declarations/history?item=...: one item's changes, newest first.</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/admin/intent/declarations")
public class IntentDeclarationsController {

    private static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String NAME_NEEDED = "Name the server or agent to read.";
    static final String NOT_KEPT = "Nothing is kept for this item.";
    private static final Set<String> PROTOCOLS = Set.of("MCP", "A2A");
    private static final int NAME_MOST = 255;

    private final DeclarationsView view;

    public IntentDeclarationsController(DeclarationsView view) {
        this.view = view;
    }

    @GetMapping
    public ResponseEntity<?> owners(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        return read(() -> view.owners(admin.tenant()));
    }

    @GetMapping("/owner")
    public ResponseEntity<?> owner(HttpServletRequest request,
                                   @RequestParam(value = "protocol", required = false) String protocol,
                                   @RequestParam(value = "name", required = false) String name) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        String p = protocol == null || protocol.isBlank() ? "MCP" : protocol.trim().toUpperCase(java.util.Locale.ROOT);
        if (!PROTOCOLS.contains(p) || name == null || name.isBlank() || name.length() > NAME_MOST) {
            return ResponseEntity.badRequest().cacheControl(CacheControl.noStore())
                    .body(Map.of("error", NAME_NEEDED));
        }
        return read(() -> view.owner(admin.tenant(), p, name));
    }

    @GetMapping("/history")
    public ResponseEntity<?> history(HttpServletRequest request,
                                     @RequestParam(value = "item", required = false) String item) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        UUID id;
        try {
            id = UUID.fromString(item == null ? "" : item.trim());
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).cacheControl(CacheControl.noStore())
                    .body(Map.of("error", NOT_KEPT));
        }
        try {
            Optional<Map<String, Object>> found = view.history(admin.tenant(), id);
            if (found.isEmpty()) {
                return ResponseEntity.status(HttpStatus.NOT_FOUND).cacheControl(CacheControl.noStore())
                        .body(Map.of("error", NOT_KEPT));
            }
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(found.get());
        } catch (RuntimeException e) {
            return unavailable();
        }
    }

    private static ResponseEntity<?> read(Supplier<Object> body) {
        try {
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body.get());
        } catch (RuntimeException e) {
            return unavailable();
        }
    }

    private static ResponseEntity<?> unavailable() {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).cacheControl(CacheControl.noStore())
                .body(Map.of("error", IntentSetupController.UNAVAILABLE));
    }

    private static ResponseEntity<Map<String, String>> notSignedIn() {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", NOT_SIGNED_IN));
    }
}
