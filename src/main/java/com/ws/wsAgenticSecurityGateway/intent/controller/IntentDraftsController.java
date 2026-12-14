package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.service.SetupDraftView;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * The Intent setup page's reads (build order step 36): the labels the gateway drafted for new and changed tools and
 * skills, waiting for an admin. Read-only, behind the admin sign-in like every route under {@code /api/admin/intent},
 * and always for the tenant the admin's sign-in belongs to.
 * <ul>
 *   <li>GET /api/admin/intent/setup/queues: per server or agent, what waits for review and what is reviewed;</li>
 *   <li>GET /api/admin/intent/setup/drafts?protocol=&amp;server=: one server's or agent's open drafts;</li>
 *   <li>GET /api/admin/intent/setup/drafts/{id}: one draft in full (404 for a draft of another tenant, or none).</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/admin/intent/setup")
public class IntentDraftsController {

    private static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String NAME_SERVER = "Name a server or agent, and whether it's a tool server or an agent.";
    static final String NO_SUCH_DRAFT = "There is no such draft.";

    private final SetupDraftView view;

    public IntentDraftsController(SetupDraftView view) {
        this.view = view;
    }

    @GetMapping("/queues")
    public ResponseEntity<?> queues(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        return read(() -> view.queues(admin.tenant()));
    }

    @GetMapping("/drafts")
    public ResponseEntity<?> drafts(HttpServletRequest request,
                                    @RequestParam(value = "protocol", required = false) String protocol,
                                    @RequestParam(value = "server", required = false) String server) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        if (protocol == null || protocol.isBlank() || server == null || server.isBlank()
                || !("MCP".equals(protocol) || "A2A".equals(protocol))) {
            return ResponseEntity.badRequest().cacheControl(CacheControl.noStore()).body(Map.of("error", NAME_SERVER));
        }
        return read(() -> Map.of("drafts", view.drafts(admin.tenant(), protocol, server)));
    }

    @GetMapping("/drafts/{id}")
    public ResponseEntity<?> draft(@PathVariable("id") String id, HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        UUID draftId;
        try {
            draftId = UUID.fromString(id.trim());
        } catch (IllegalArgumentException e) {
            return notFound();
        }
        try {
            Optional<Map<String, Object>> found = view.draft(admin.tenant(), draftId);
            if (found.isEmpty()) {
                return notFound();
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

    private static ResponseEntity<?> notFound() {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).cacheControl(CacheControl.noStore())
                .body(Map.of("error", NO_SUCH_DRAFT));
    }

    private static ResponseEntity<?> unavailable() {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).cacheControl(CacheControl.noStore())
                .body(Map.of("error", IntentSetupController.UNAVAILABLE));
    }

    private static ResponseEntity<Map<String, String>> notSignedIn() {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", NOT_SIGNED_IN));
    }
}
