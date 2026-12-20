package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.service.SetupDraftView;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelPreviews;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelTransfer;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * The Intent setup page (build order steps 36 and 37): the labels the gateway drafted for new and changed tools and
 * skills, and an admin's review of them. Behind the admin sign-in like every route under {@code /api/admin/intent},
 * always for the tenant the admin's sign-in belongs to; every change also needs a recent sign-in (the admin filter).
 * <ul>
 *   <li>GET /api/admin/intent/setup/queues: per server or agent, what waits for review, what was rejected and what is
 *       reviewed;</li>
 *   <li>GET /api/admin/intent/setup/drafts?protocol=&amp;server=&amp;status=: one server's or agent's open drafts, or
 *       its rejected ones (status=rejected);</li>
 *   <li>GET /api/admin/intent/setup/drafts/{id}: one draft in full (404 for a draft of another tenant, or none);</li>
 *   <li>POST .../drafts/{id}/check: what approving it would do, changing nothing;</li>
 *   <li>POST .../drafts/{id}/approve: approve it, as drafted or with changes (409 when it was reviewed already or
 *       changed, 422 when the label breaks a rule or loosening it needs a reason);</li>
 *   <li>POST .../drafts/{id}/reject and .../drafts/{id}/reopen: reject it, or put a rejected one back for review;</li>
 *   <li>POST .../drafts/approve-many: approve, each on its own, the drafts the gateway is sure of that only read.</li>
 * </ul>
 */
@Slf4j
@RestController
@RequestMapping("/api/admin/intent/setup")
public class IntentDraftsController {

    private static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String NAME_SERVER = "Name a server or agent, and whether it's a tool server or an agent.";
    static final String NO_SUCH_DRAFT = "There is no such draft.";
    static final String NO_SUCH_CHANGE = "There is no such change.";
    static final String NOT_EXPORTED = "The labels can't be exported right now. Try again shortly.";
    static final String UNREADABLE = "The review couldn't be read. Reload the page and try again.";
    static final String NOT_SAVED = "The review can't be saved right now. Try again shortly.";
    static final String NAME_DRAFTS = "Choose 1 to " + SetupReviewService.MAX_BULK + " drafts from the list.";

    /** A rejection, with an optional reason. */
    public record RejectRequest(String reason) {
    }

    /** Drafts to approve together, by id, with an optional reason for all of them. */
    public record ApproveManyRequest(List<String> ids, String reason) {
    }

    /** Drafts of one group to approve together, with the reason for all of them (build order step 42). */
    public record ApproveGroupRequest(String protocol, String server, String group, List<String> ids,
                                      String reason) {
    }

    /** A review queue's time target, in days (build order step 42). */
    public record TargetRequest(String protocol, String server, Integer days) {
    }

    /** A second admin's decision on a waiting change: a note to approve (optional), a reason to decline (required). */
    public record DecisionRequest(String note, String reason) {
    }

    private final SetupDraftView view;
    private final SetupReviewService reviews;
    private final LabelTransfer transfer;

    public IntentDraftsController(SetupDraftView view, SetupReviewService reviews, LabelTransfer transfer) {
        this.view = view;
        this.reviews = reviews;
        this.transfer = transfer;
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
                                    @RequestParam(value = "server", required = false) String server,
                                    @RequestParam(value = "status", required = false) String status) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        if (protocol == null || protocol.isBlank() || server == null || server.isBlank()
                || !("MCP".equals(protocol) || "A2A".equals(protocol))
                || !(status == null || "open".equals(status) || "rejected".equals(status))) {
            return ResponseEntity.badRequest().cacheControl(CacheControl.noStore()).body(Map.of("error", NAME_SERVER));
        }
        if ("rejected".equals(status)) {
            return read(() -> Map.of("drafts", view.rejected(admin.tenant(), protocol, server)));
        }
        return read(() -> Map.of("drafts", view.drafts(admin.tenant(), protocol, server)));
    }

    @PostMapping("/drafts/{id}/check")
    public ResponseEntity<?> check(@PathVariable("id") String id, HttpServletRequest request,
                                   @RequestBody(required = false) SetupReviewService.ApproveRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        UUID draftId = id(id);
        if (draftId == null) {
            return notFound();
        }
        return answer(() -> reviews.check(admin.tenant(), draftId, body));
    }

    @PostMapping("/drafts/{id}/approve")
    public ResponseEntity<?> approve(@PathVariable("id") String id, HttpServletRequest request,
                                     @RequestBody(required = false) SetupReviewService.ApproveRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        UUID draftId = id(id);
        if (draftId == null) {
            return notFound();
        }
        return answer(() -> reviews.approve(admin.tenant(), draftId, body, admin.recordedName(), admin.sub(),
                Instant.now()));
    }

    @PostMapping("/drafts/{id}/reject")
    public ResponseEntity<?> reject(@PathVariable("id") String id, HttpServletRequest request,
                                    @RequestBody(required = false) RejectRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        UUID draftId = id(id);
        if (draftId == null) {
            return notFound();
        }
        return answer(() -> reviews.reject(admin.tenant(), draftId, body == null ? null : body.reason(),
                admin.recordedName(), admin.sub(), Instant.now()));
    }

    @PostMapping("/drafts/{id}/reopen")
    public ResponseEntity<?> reopen(@PathVariable("id") String id, HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        UUID draftId = id(id);
        if (draftId == null) {
            return notFound();
        }
        return answer(() -> reviews.reopen(admin.tenant(), draftId, admin.recordedName(), Instant.now()));
    }

    @PostMapping("/drafts/approve-many")
    public ResponseEntity<?> approveMany(HttpServletRequest request,
                                         @RequestBody(required = false) ApproveManyRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        List<UUID> ids = new ArrayList<>();
        if (body == null || body.ids() == null || body.ids().isEmpty()
                || body.ids().size() > SetupReviewService.MAX_BULK) {
            return error(HttpStatus.BAD_REQUEST, NAME_DRAFTS);
        }
        for (String raw : body.ids()) {
            UUID one = raw == null ? null : id(raw);
            if (one == null) {
                return error(HttpStatus.BAD_REQUEST, NAME_DRAFTS);
            }
            ids.add(one);
        }
        return answer(() -> reviews.approveMany(admin.tenant(), ids, body.reason(), admin.recordedName(),
                admin.sub(), Instant.now()));
    }

    /** Approves drafts of one group together, with one reason (build order step 42). */
    @PostMapping("/drafts/approve-group")
    public ResponseEntity<?> approveGroup(HttpServletRequest request,
                                          @RequestBody(required = false) ApproveGroupRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        if (body == null || !queue(body.protocol(), body.server())) {
            return error(HttpStatus.BAD_REQUEST, NAME_SERVER);
        }
        List<UUID> ids = new ArrayList<>();
        if (body.ids() == null || body.ids().isEmpty() || body.ids().size() > SetupReviewService.MAX_BULK) {
            return error(HttpStatus.BAD_REQUEST, NAME_DRAFTS);
        }
        for (String raw : body.ids()) {
            UUID one = raw == null ? null : id(raw);
            if (one == null) {
                return error(HttpStatus.BAD_REQUEST, NAME_DRAFTS);
            }
            ids.add(one);
        }
        return answer(() -> reviews.approveGroup(admin.tenant(), body.protocol(), body.server(), body.group(), ids,
                body.reason(), admin.recordedName(), admin.sub(), Instant.now()));
    }

    /** Sets how many days an admin has to review a draft of one server or agent (build order step 42). */
    @PutMapping("/queues/target")
    public ResponseEntity<?> target(HttpServletRequest request, @RequestBody(required = false) TargetRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        if (body == null || !queue(body.protocol(), body.server())) {
            return error(HttpStatus.BAD_REQUEST, NAME_SERVER);
        }
        return answer(() -> reviews.setTarget(admin.tenant(), body.protocol(), body.server(), body.days(),
                admin.recordedName(), admin.sub(), Instant.now()));
    }

    /**
     * Drafts one server's or agent's tools and skills again (build order step 43), those reviewed for their version
     * included, so its labels can be reviewed afresh; nothing applies until an admin approves a draft.
     */
    @PostMapping("/queues/draft-again")
    public ResponseEntity<?> draftAgain(HttpServletRequest request, @RequestBody(required = false) TargetRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        if (body == null || !queue(body.protocol(), body.server())) {
            return error(HttpStatus.BAD_REQUEST, NAME_SERVER);
        }
        return answer(() -> reviews.draftAgain(admin.tenant(), body.protocol(), body.server(), admin.recordedName(),
                admin.sub(), Instant.now()));
    }

    private static boolean queue(String protocol, String server) {
        return ("MCP".equals(protocol) || "A2A".equals(protocol)) && server != null && !server.isBlank()
                && server.length() <= 255;
    }

    /** A review whose body can't be read at all gets a plain answer, and changes nothing. */
    // ── Changes waiting for a second admin (build order step 38) ──────────────────────────────────────────────────

    /** The tenant's changes in one state (waiting, approved, declined, withdrawn, expired or stale), or all. */
    @GetMapping("/changes")
    public ResponseEntity<?> changes(HttpServletRequest request,
                                     @RequestParam(value = "status", required = false) String status) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        return answer(() -> reviews.changes(admin.tenant(), status, admin.sub(), Instant.now()));
    }

    /** A second admin approves a waiting change; the admin who asked for it can't. */
    @PostMapping("/changes/{id}/approve")
    public ResponseEntity<?> approveChange(@PathVariable("id") String id, HttpServletRequest request,
                                           @RequestBody(required = false) DecisionRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        UUID changeId = id(id);
        if (changeId == null) {
            return error(HttpStatus.NOT_FOUND, NO_SUCH_CHANGE);
        }
        return answer(() -> reviews.approveChange(admin.tenant(), changeId, body == null ? null : body.note(),
                admin.recordedName(), admin.sub(), Instant.now()));
    }

    /** Another admin declines a waiting change, with a reason. */
    @PostMapping("/changes/{id}/decline")
    public ResponseEntity<?> declineChange(@PathVariable("id") String id, HttpServletRequest request,
                                           @RequestBody(required = false) DecisionRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        UUID changeId = id(id);
        if (changeId == null) {
            return error(HttpStatus.NOT_FOUND, NO_SUCH_CHANGE);
        }
        return answer(() -> reviews.declineChange(admin.tenant(), changeId, body == null ? null : body.reason(),
                admin.recordedName(), admin.sub(), Instant.now()));
    }

    /** The admin who asked for a waiting change takes it back. */
    @PostMapping("/changes/{id}/withdraw")
    public ResponseEntity<?> withdrawChange(@PathVariable("id") String id, HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        UUID changeId = id(id);
        if (changeId == null) {
            return error(HttpStatus.NOT_FOUND, NO_SUCH_CHANGE);
        }
        return answer(() -> reviews.withdrawChange(admin.tenant(), changeId, admin.recordedName(), admin.sub(),
                Instant.now()));
    }

    // ── Export and import (build order step 38) ───────────────────────────────────────────────────────────────────

    /** The tenant's labels in force as a setup file to download; 404 when there is none yet. */
    @GetMapping("/labels/export")
    public ResponseEntity<?> exportLabels(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        LabelTransfer.Export file;
        try {
            file = transfer.export(admin.tenant(), Instant.now());
        } catch (RuntimeException e) {
            log.warn("The labels couldn't be exported ({})", e.getClass().getSimpleName());
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header(HttpHeaders.RETRY_AFTER, "5")
                    .cacheControl(CacheControl.noStore()).body(Map.of("error", NOT_EXPORTED));
        }
        if (file == null) {
            return error(HttpStatus.NOT_FOUND, LabelTransfer.NOTHING_TO_EXPORT);
        }
        return file(file);
    }

    /**
     * The labels an admin chose, as the setup file of a named setup and version (build order step 43), so a setup made
     * on the page ships as a file; 400 when the request can't be used, 404 when none of the chosen labels decides here.
     */
    @PostMapping("/labels/export")
    public ResponseEntity<?> exportChosen(HttpServletRequest request,
                                          @RequestBody(required = false) LabelTransfer.ExportRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        String refusal = LabelTransfer.refusal(body);
        if (refusal != null) {
            return error(HttpStatus.BAD_REQUEST, refusal);
        }
        LabelTransfer.Export file;
        try {
            file = transfer.export(admin.tenant(), body, Instant.now());
        } catch (RuntimeException e) {
            log.warn("The chosen labels couldn't be exported ({})", e.getClass().getSimpleName());
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header(HttpHeaders.RETRY_AFTER, "5")
                    .cacheControl(CacheControl.noStore()).body(Map.of("error", NOT_EXPORTED));
        }
        if (file == null) {
            return error(HttpStatus.NOT_FOUND, LabelTransfer.NONE_CHOSEN);
        }
        return file(file);
    }

    private static ResponseEntity<?> file(LabelTransfer.Export file) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON)
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment()
                        .filename(file.fileName()).build().toString())
                .header("X-Labels-Written", String.valueOf(file.written()))
                .header("X-Labels-Raised", String.valueOf(file.raised()))
                .header("X-Labels-Left-Out", String.valueOf(file.leftOut()))
                .body(file.body());
    }

    /**
     * Drafts each label of a setup file for review; nothing changes until an admin approves a draft. The file is the
     * request body, at most {@link LabelTransfer#MAX_BYTES}; 413 when larger, 400 listing every problem when it can't
     * be used.
     */
    @PostMapping("/labels/import")
    public ResponseEntity<?> importLabels(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        if (request.getContentLengthLong() > LabelTransfer.MAX_BYTES) {
            return error(HttpStatus.PAYLOAD_TOO_LARGE, LabelTransfer.TOO_BIG);
        }
        byte[] body;
        try {
            body = request.getInputStream().readNBytes(LabelTransfer.MAX_BYTES + 1);
        } catch (IOException e) {
            return error(HttpStatus.BAD_REQUEST, LabelTransfer.UNREADABLE);
        }
        if (body.length > LabelTransfer.MAX_BYTES) {
            return error(HttpStatus.PAYLOAD_TOO_LARGE, LabelTransfer.TOO_BIG);
        }
        LabelTransfer.Imported done;
        try {
            done = transfer.importFile(admin.tenant(), body, Instant.now());
        } catch (RuntimeException e) {
            log.warn("A setup file couldn't be imported ({})", e.getClass().getSimpleName());
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header(HttpHeaders.RETRY_AFTER, "5")
                    .cacheControl(CacheControl.noStore()).body(Map.of("error", NOT_SAVED));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        if (done.refusal() != null) {
            out.put("error", done.refusal());
        }
        if (done.body() != null) {
            out.putAll(done.body());
        }
        return ResponseEntity.status(done.refusal() == null ? HttpStatus.OK : HttpStatus.BAD_REQUEST)
                .cacheControl(CacheControl.noStore()).body(out);
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, String>> unreadable(HttpMessageNotReadableException e) {
        return error(HttpStatus.BAD_REQUEST, UNREADABLE);
    }

    /** A review's answer: what it did, or why it didn't with what the page shows; 503 when it couldn't be saved. */
    static ResponseEntity<?> answer(Supplier<SetupReviewService.Review> work) {
        SetupReviewService.Review r;
        try {
            r = work.get();
        } catch (RuntimeException e) {
            log.warn("An Intent setup review couldn't be saved ({})", e.getClass().getSimpleName());
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header(HttpHeaders.RETRY_AFTER, "5")
                    .cacheControl(CacheControl.noStore()).body(Map.of("error", NOT_SAVED));
        }
        HttpStatus status = switch (r.status()) {
            case DONE -> HttpStatus.OK;
            case NOT_FOUND -> HttpStatus.NOT_FOUND;
            case CONFLICT -> HttpStatus.CONFLICT;
            case NEEDS_INPUT -> HttpStatus.UNPROCESSABLE_ENTITY;
            case BAD_REQUEST -> HttpStatus.BAD_REQUEST;
            case WAITING -> HttpStatus.ACCEPTED;
            case FORBIDDEN -> HttpStatus.FORBIDDEN;
        };
        Map<String, Object> body = new LinkedHashMap<>();
        if (r.message() != null) {
            body.put(r.status() == SetupReviewService.Status.WAITING ? "message" : "error", r.message());
        }
        if (r.body() != null) {
            body.putAll(r.body());
        }
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(body);
    }

    private static UUID id(String raw) {
        try {
            return UUID.fromString(raw.trim());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String text) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", text));
    }

    // ── Labels in preview (build order step 42) ──────────────────────────────────────────────────────────────────

    static final String NO_SUCH_PREVIEW = "There is no such preview.";

    private LabelPreviews previews;

    @Autowired(required = false)
    void setPreviews(LabelPreviews previews) {
        this.previews = previews;
    }

    /** Starts trying a draft's label in preview, as drafted or with the admin's changes. */
    @PostMapping("/drafts/{id}/preview")
    public ResponseEntity<?> preview(@PathVariable("id") String id, HttpServletRequest request,
                                     @RequestBody(required = false) SetupReviewService.PreviewRequest body) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        UUID draftId = id(id);
        if (draftId == null) {
            return notFound();
        }
        return answer(() -> reviews.preview(admin.tenant(), draftId, body, admin.recordedName(), admin.sub(),
                Instant.now()));
    }

    /** The tenant's running previews, and the ones that ended in the last 30 days. */
    @GetMapping("/previews")
    public ResponseEntity<?> previews(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        LabelPreviews p = previews;
        if (p == null) {
            return unavailable();
        }
        return read(() -> p.list(admin.tenant()));
    }

    /** One preview: its label, its counts, and the newest steps where it would have gone another way. */
    @GetMapping("/previews/{id}")
    public ResponseEntity<?> previewView(@PathVariable("id") String id, HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        UUID previewId = id(id);
        LabelPreviews p = previews;
        if (previewId == null || p == null) {
            return error(HttpStatus.NOT_FOUND, NO_SUCH_PREVIEW);
        }
        try {
            Optional<Map<String, Object>> found = p.view(admin.tenant(), previewId);
            if (found.isEmpty()) {
                return error(HttpStatus.NOT_FOUND, NO_SUCH_PREVIEW);
            }
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(found.get());
        } catch (RuntimeException e) {
            return unavailable();
        }
    }

    /** Stops a running preview. */
    @PostMapping("/previews/{id}/stop")
    public ResponseEntity<?> stopPreview(@PathVariable("id") String id, HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return notSignedIn();
        }
        UUID previewId = id(id);
        if (previewId == null) {
            return error(HttpStatus.NOT_FOUND, NO_SUCH_PREVIEW);
        }
        return answer(() -> reviews.stopPreview(admin.tenant(), previewId, admin.recordedName(), Instant.now()));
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
