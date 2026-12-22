package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.setup.FieldMarks;
import org.springframework.beans.factory.annotation.Autowired;
import com.ws.wsAgenticSecurityGateway.intent.setup.Resolvers;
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
 * The Relations page (build order step 96): how record numbers link across tools, drafted from the answer shapes the
 * tools declare, and the fields admins marked as written by the system. Behind the admin sign-in like every route under
 * {@code /api/admin/intent}, always for the tenant the admin's sign-in belongs to.
 * <ul>
 *   <li>GET /api/admin/intent/setup/relations: each server's tools whose answer shape lists fields, each field with
 *       the kind of value it carries and who writes it, and for each kind where its values come from and which tools
 *       take them;</li>
 *   <li>POST /api/admin/intent/setup/relations/marks {owner, tool, path, reason}: ask to mark a field as written by
 *       the system; it waits for a second admin (202), who decides it in the same inbox as label changes; needs a
 *       recent sign-in;</li>
 *   <li>POST /api/admin/intent/setup/relations/marks/{id}/remove {reason}: take a field mark away, at once; it only
 *       takes trust away, so it needs no recent sign-in.</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/admin/intent/setup/relations")
public class IntentRelationsController {

    private static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String NO_SUCH_MARK = "There is no such mark.";
    static final String UNREADABLE = "The request couldn't be read. Reload the page and try again.";

    /** Asking to mark a field: which server, tool and field, and why. */
    public record AskRequest(String owner, String tool, String path, String reason) {
    }

    /** Taking a field mark away, with an optional reason. */
    public record RemoveRequest(String reason) {
    }

    /** Build order step 98: setting a read tool up to find recipients by name. */
    public record ResolverRequest(String owner, String tool, String nameInput, String answerField, Integer perMinute) {
    }

    static final String NO_SUCH_RESOLVER = "There is no such directory tool.";
    static final String NO_RESOLVERS = "Directory tools aren't available on this gateway.";

    private final FieldMarks marks;
    private volatile Resolvers resolvers;

    public IntentRelationsController(FieldMarks marks) {
        this.marks = marks;
    }

    @Autowired(required = false)
    public void setResolvers(Resolvers resolvers) {
        this.resolvers = resolvers;
    }

    @GetMapping
    public ResponseEntity<?> list(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        return IntentDraftsController.answer(() -> marks.relations(admin.tenant(), admin.sub(), Instant.now()));
    }

    @PostMapping("/marks")
    public ResponseEntity<?> ask(HttpServletRequest request, @RequestBody(required = false) AskRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        return IntentDraftsController.answer(() -> marks.ask(admin.tenant(), body == null ? null : body.owner(),
                body == null ? null : body.tool(), body == null ? null : body.path(),
                body == null ? null : body.reason(), admin.recordedName(), admin.sub(), Instant.now()));
    }

    @PostMapping("/marks/{id}/remove")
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

    /** Build order step 98: the tenant's directory tools, with whether each can run and its runs this minute. */
    @GetMapping("/resolvers")
    public ResponseEntity<?> resolvers(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        Resolvers r = resolvers;
        return r == null ? error(HttpStatus.SERVICE_UNAVAILABLE, NO_RESOLVERS)
                : IntentDraftsController.answer(() -> r.list(admin.tenant(), Instant.now()));
    }

    @PostMapping("/resolvers")
    public ResponseEntity<?> addResolver(HttpServletRequest request,
                                         @RequestBody(required = false) ResolverRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        Resolvers r = resolvers;
        return r == null ? error(HttpStatus.SERVICE_UNAVAILABLE, NO_RESOLVERS)
                : IntentDraftsController.answer(() -> r.add(admin.tenant(), body == null ? null : body.owner(),
                body == null ? null : body.tool(), body == null ? null : body.nameInput(),
                body == null ? null : body.answerField(), body == null ? null : body.perMinute(),
                admin.recordedName(), Instant.now()));
    }

    @PostMapping("/resolvers/{id}/remove")
    public ResponseEntity<?> removeResolver(@PathVariable("id") String id, HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        Resolvers r = resolvers;
        if (r == null) {
            return error(HttpStatus.SERVICE_UNAVAILABLE, NO_RESOLVERS);
        }
        UUID resolverId;
        try {
            resolverId = UUID.fromString(id.trim());
        } catch (IllegalArgumentException e) {
            return error(HttpStatus.NOT_FOUND, NO_SUCH_RESOLVER);
        }
        return IntentDraftsController.answer(() -> r.remove(admin.tenant(), resolverId, admin.recordedName(),
                Instant.now()));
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
