package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.setup.TrustMarks;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/**
 * The two marks admins set on agents and servers (build order step 39): an agent that acts only through the gateway,
 * so work handed to it runs without a card, and a server whose own words about its tools are trusted. Behind the admin
 * sign-in like every route under {@code /api/admin/intent}, always for the tenant the admin's sign-in belongs to.
 * <ul>
 *   <li>GET /api/admin/intent/setup/marks: the tenant's agents and servers with their mark (set, set for an address
 *       they no longer have, waiting for a second admin, or none) and the last few each had;</li>
 *   <li>POST /api/admin/intent/setup/marks {kind, owner, reason}: ask for a mark; it waits for a second admin (202),
 *       who decides it in the same inbox as label changes (.../setup/changes/{id}/approve, decline or withdraw);
 *       needs a recent sign-in;</li>
 *   <li>POST /api/admin/intent/setup/marks/{id}/remove {reason}: take a mark away, at once, with an optional reason;
 *       it only takes authority away, so it needs no recent sign-in.</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/admin/intent/setup/marks")
public class IntentMarksController {

    private static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String NO_SUCH_MARK = "There is no such mark.";
    static final String UNREADABLE = "The request couldn't be read. Reload the page and try again.";

    /** Asking for a mark: which one (gateway-only or trusted-server), on which agent or server, and why. */
    public record AskRequest(String kind, String owner, String reason) {
    }

    /** Taking a mark away, with an optional reason. */
    public record RemoveRequest(String reason) {
    }

    private final TrustMarks marks;

    public IntentMarksController(TrustMarks marks) {
        this.marks = marks;
    }

    @GetMapping
    public ResponseEntity<?> list(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        return IntentDraftsController.answer(() -> marks.list(admin.tenant(), admin.sub(), Instant.now()));
    }

    @PostMapping
    public ResponseEntity<?> ask(HttpServletRequest request, @RequestBody(required = false) AskRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        return IntentDraftsController.answer(() -> marks.ask(admin.tenant(), body == null ? null : body.kind(),
                body == null ? null : body.owner(), body == null ? null : body.reason(), admin.recordedName(),
                admin.sub(), Instant.now()));
    }

    @PostMapping("/{id}/remove")
    public ResponseEntity<?> remove(@PathVariable("id") String id, HttpServletRequest request,
                                    @RequestBody(required = false) RemoveRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        UUID markId;
        try {
            markId = UUID.fromString(id.trim());
        } catch (IllegalArgumentException e) {
            return error(HttpStatus.NOT_FOUND, NO_SUCH_MARK);
        }
        return IntentDraftsController.answer(() -> marks.remove(admin.tenant(), markId,
                body == null ? null : body.reason(), admin.recordedName(), admin.sub(), Instant.now()));
    }

    /** A request whose body can't be read at all gets a plain answer, and changes nothing. */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, String>> unreadable(HttpMessageNotReadableException e) {
        return error(HttpStatus.BAD_REQUEST, UNREADABLE);
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String text) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", text));
    }

    private static ResponseEntity<Map<String, String>> notSignedIn() {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", NOT_SIGNED_IN));
    }
}
