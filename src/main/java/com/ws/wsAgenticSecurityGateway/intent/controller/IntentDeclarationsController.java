package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.setup.DeclarationsView;
import com.ws.wsAgenticSecurityGateway.intent.setup.DeclaredChangesView;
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
 *   <li>GET /api/admin/intent/declarations/history?item=...: one item's changes, newest first;</li>
 *   <li>GET /api/admin/intent/declarations/changes?type=&amp;protocol=&amp;name=&amp;after=&amp;limit=: every change,
 *       newest first, a page at a time (build order step 27);</li>
 *   <li>GET /api/admin/intent/declarations/compare?change=... (or ?item=...): a change's declarations before and
 *       after it (or what an item declares now beside what the gateway first kept from it).</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/admin/intent/declarations")
public class IntentDeclarationsController {

    private static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String NAME_NEEDED = "Name the server or agent to read.";
    static final String NOT_KEPT = "Nothing is kept for this item.";
    static final String NOT_A_TYPE = "That kind of change isn't one the list offers.";
    static final String POSITION_GONE = "The place to continue from isn't known. Load the list again.";
    static final String BAD_LIMIT = "Ask for between 1 and " + DeclaredChangesView.PAGE_MOST + " changes.";
    static final String NAME_ONE = "Name one change, one item or one label to compare.";
    static final String CHANGE_NOT_KEPT = "Nothing is kept for this change.";
    static final String LABEL_NOT_KEPT = "There's no such label, or nothing is kept of its tool.";
    private static final Set<String> PROTOCOLS = Set.of("MCP", "A2A");
    private static final int NAME_MOST = 255;

    private final DeclarationsView view;
    private final DeclaredChangesView changes;

    public IntentDeclarationsController(DeclarationsView view, DeclaredChangesView changes) {
        this.view = view;
        this.changes = changes;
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

    @GetMapping("/changes")
    public ResponseEntity<?> changes(HttpServletRequest request,
                                     @RequestParam(value = "type", required = false) String type,
                                     @RequestParam(value = "protocol", required = false) String protocol,
                                     @RequestParam(value = "name", required = false) String name,
                                     @RequestParam(value = "after", required = false) String after,
                                     @RequestParam(value = "limit", required = false) String limit) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        String t = null;
        if (type != null && !type.isBlank()) {
            t = DeclaredChangesView.typeOf(type);
            if (t == null) {
                return bad(NOT_A_TYPE);
            }
        }
        String p = null;
        String owner = null;
        if (name != null && !name.isBlank()) {
            p = protocol == null || protocol.isBlank() ? "MCP" : protocol.trim().toUpperCase(java.util.Locale.ROOT);
            if (!PROTOCOLS.contains(p) || name.length() > NAME_MOST) {
                return bad(NAME_NEEDED);
            }
            owner = name;
        }
        int size = DeclaredChangesView.PAGE_DEFAULT;
        if (limit != null && !limit.isBlank()) {
            try {
                size = Integer.parseInt(limit.trim());
            } catch (NumberFormatException e) {
                return bad(BAD_LIMIT);
            }
            if (size < 1 || size > DeclaredChangesView.PAGE_MOST) {
                return bad(BAD_LIMIT);
            }
        }
        String type1 = t;
        String protocol1 = p;
        String owner1 = owner;
        int size1 = size;
        try {
            DeclaredChangesView.Position from = null;
            if (after != null && !after.isBlank()) {
                UUID id;
                try {
                    id = UUID.fromString(after.trim());
                } catch (IllegalArgumentException e) {
                    return bad(POSITION_GONE);
                }
                Optional<DeclaredChangesView.Position> found = changes.positionAfter(admin.tenant(), id);
                if (found.isEmpty()) {
                    return bad(POSITION_GONE);
                }
                from = found.get();
            }
            DeclaredChangesView.Position start = from;
            return read(() -> changes.changes(admin.tenant(), type1, protocol1, owner1, start, size1));
        } catch (RuntimeException e) {
            return unavailable();
        }
    }

    @GetMapping("/compare")
    public ResponseEntity<?> compare(HttpServletRequest request,
                                     @RequestParam(value = "change", required = false) String change,
                                     @RequestParam(value = "item", required = false) String item,
                                     @RequestParam(value = "label", required = false) String label) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        boolean byChange = change != null && !change.isBlank();
        boolean byItem = item != null && !item.isBlank();
        boolean byLabel = label != null && !label.isBlank();
        if ((byChange ? 1 : 0) + (byItem ? 1 : 0) + (byLabel ? 1 : 0) != 1) {
            return bad(NAME_ONE);
        }
        String missing = byChange ? CHANGE_NOT_KEPT : byLabel ? LABEL_NOT_KEPT : NOT_KEPT;
        UUID id;
        try {
            id = UUID.fromString((byChange ? change : byLabel ? label : item).trim());
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).cacheControl(CacheControl.noStore())
                    .body(Map.of("error", missing));
        }
        try {
            Optional<Map<String, Object>> found = byChange ? changes.compareChange(admin.tenant(), id)
                    : byLabel ? changes.compareLabel(admin.tenant(), id)
                    : changes.compareItem(admin.tenant(), id);
            if (found.isEmpty()) {
                return ResponseEntity.status(HttpStatus.NOT_FOUND).cacheControl(CacheControl.noStore())
                        .body(Map.of("error", missing));
            }
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(found.get());
        } catch (RuntimeException e) {
            return unavailable();
        }
    }

    private static ResponseEntity<?> bad(String why) {
        return ResponseEntity.badRequest().cacheControl(CacheControl.noStore()).body(Map.of("error", why));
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
