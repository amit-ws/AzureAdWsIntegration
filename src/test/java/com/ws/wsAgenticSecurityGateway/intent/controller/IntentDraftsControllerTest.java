package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.service.SetupDraftView;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelTransfer;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The Intent setup page's routes (build order steps 36 and 37): only with an admin sign-in, only for the admin's own
 * tenant, never cached, and plain words when something can't be read or saved; a review answers with the status its
 * outcome calls for and records the admin who signed in.
 */
class IntentDraftsControllerTest {

    private final SetupDraftView view = mock(SetupDraftView.class);
    private final SetupReviewService reviews = mock(SetupReviewService.class);
    private final LabelTransfer transfer = mock(LabelTransfer.class);
    private final IntentDraftsController controller = new IntentDraftsController(view, reviews, transfer);

    private static MockHttpServletRequest signedIn(String tenant) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "gw-admin", tenant));
        return r;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> body(ResponseEntity<?> r) {
        return (Map<String, Object>) r.getBody();
    }

    @Test
    @DisplayName("without an admin sign-in every route answers 401 and reads nothing")
    void needsSignIn() {
        MockHttpServletRequest none = new MockHttpServletRequest();
        assertThat(controller.queues(none).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.drafts(none, "MCP", "broker", null).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.draft(UUID.randomUUID().toString(), none).getStatusCode().value()).isEqualTo(401);
        String id = UUID.randomUUID().toString();
        assertThat(controller.check(id, none, null).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.approve(id, none, null).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.reject(id, none, null).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.reopen(id, none).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.approveMany(none, new IntentDraftsController.ApproveManyRequest(List.of(id), null))
                .getStatusCode().value()).isEqualTo(401);
        assertThat(controller.changes(none, null).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.approveChange(id, none, null).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.declineChange(id, none, null).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.withdrawChange(id, none).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.exportLabels(none).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.importLabels(none).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.draftAgain(none, new IntentDraftsController.TargetRequest("MCP", "broker", null))
                .getStatusCode().value()).isEqualTo(401);
        assertThat(controller.exportChosen(none, new LabelTransfer.ExportRequest("finance", 3, List.of(id)))
                .getStatusCode().value()).isEqualTo(401);
        verifyNoInteractions(view, reviews, transfer);
    }

    @Test
    @DisplayName("step 43: Draft again needs a known kind of queue, runs for the admin's tenant as the admin signed in, "
            + "and a run already going is a 409")
    void draftAgain() {
        for (IntentDraftsController.TargetRequest bad : java.util.Arrays.asList(null,
                new IntentDraftsController.TargetRequest("SMTP", "broker", null),
                new IntentDraftsController.TargetRequest("MCP", " ", null),
                new IntentDraftsController.TargetRequest("A2A", "x".repeat(256), null))) {
            ResponseEntity<?> r = controller.draftAgain(signedIn("acme.example"), bad);
            assertThat(r.getStatusCode().value()).isEqualTo(400);
            assertThat(body(r)).containsKey("error");
        }
        verifyNoInteractions(reviews);

        when(reviews.draftAgain(eq("acme.example"), eq("MCP"), eq("broker"), eq("gw-admin"), eq("sub-1"), any()))
                .thenReturn(new SetupReviewService.Review(SetupReviewService.Status.DONE, null,
                        Map.of("drafted", 4, "text", "4 drafts written.")));
        ResponseEntity<?> r = controller.draftAgain(signedIn("acme.example"),
                new IntentDraftsController.TargetRequest("MCP", "broker", null));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(body(r)).containsEntry("drafted", 4);

        when(reviews.draftAgain(eq("acme.example"), eq("A2A"), eq("news"), eq("gw-admin"), eq("sub-1"), any()))
                .thenReturn(new SetupReviewService.Review(SetupReviewService.Status.CONFLICT,
                        SetupReviewService.AGAIN_BUSY, Map.of()));
        ResponseEntity<?> busy = controller.draftAgain(signedIn("acme.example"),
                new IntentDraftsController.TargetRequest("A2A", "news", null));
        assertThat(busy.getStatusCode().value()).isEqualTo(409);
        assertThat(body(busy)).containsEntry("error", SetupReviewService.AGAIN_BUSY);

        when(reviews.draftAgain(eq("acme.example"), eq("MCP"), eq("gone"), eq("gw-admin"), eq("sub-1"), any()))
                .thenThrow(new IllegalStateException("db down"));
        ResponseEntity<?> down = controller.draftAgain(signedIn("acme.example"),
                new IntentDraftsController.TargetRequest("MCP", "gone", null));
        assertThat(down.getStatusCode().value()).isEqualTo(503);
        assertThat(String.valueOf(body(down))).doesNotContain("db down");
    }

    @Test
    @DisplayName("step 43: an export of chosen labels is refused in plain words when it can't be used, is the named "
            + "setup's file when it can, and a 404 when none of the chosen labels decides here")
    void exportChosen() {
        String one = "00000000-0000-0000-0000-0000000000a1";
        ResponseEntity<?> nameless = controller.exportChosen(signedIn("acme.example"),
                new LabelTransfer.ExportRequest("Finance setup", 3, List.of(one)));
        assertThat(nameless.getStatusCode().value()).isEqualTo(400);
        assertThat(body(nameless)).containsEntry("error", LabelTransfer.BAD_NAME);
        assertThat(controller.exportChosen(signedIn("acme.example"), null).getStatusCode().value()).isEqualTo(400);
        assertThat(controller.exportChosen(signedIn("acme.example"), new LabelTransfer.ExportRequest("finance",
                null, List.of(one))).getStatusCode().value()).isEqualTo(400);
        verifyNoInteractions(transfer);

        LabelTransfer.ExportRequest req = new LabelTransfer.ExportRequest("finance", 3, List.of(one));
        byte[] file = "{\"pack\":\"finance\"}\n".getBytes(StandardCharsets.UTF_8);
        when(transfer.export(eq("acme.example"), eq(req), any())).thenReturn(new LabelTransfer.Export(
                "finance-setup-v3.json", file, 1, 0, 0));
        ResponseEntity<?> r = controller.exportChosen(signedIn("acme.example"), req);
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(r.getHeaders().getFirst("Content-Disposition"))
                .isEqualTo("attachment; filename=\"finance-setup-v3.json\"");
        assertThat(r.getHeaders().getFirst("X-Labels-Written")).isEqualTo("1");
        assertThat((byte[]) r.getBody()).isEqualTo(file);

        when(transfer.export(eq("empty.example"), eq(req), any())).thenReturn(null);
        ResponseEntity<?> none = controller.exportChosen(signedIn("empty.example"), req);
        assertThat(none.getStatusCode().value()).isEqualTo(404);
        assertThat(body(none)).containsEntry("error", LabelTransfer.NONE_CHOSEN);

        when(transfer.export(eq("down.example"), eq(req), any())).thenThrow(new IllegalStateException("db down"));
        ResponseEntity<?> down = controller.exportChosen(signedIn("down.example"), req);
        assertThat(down.getStatusCode().value()).isEqualTo(503);
        assertThat(String.valueOf(body(down))).doesNotContain("db down");
    }

    @Test
    @DisplayName("the queues are read for the admin's tenant, never cached; a failure reads as plain words")
    void queues() {
        when(view.queues("acme.example")).thenReturn(Map.of("owners", List.of(), "totals", Map.of()));
        ResponseEntity<?> r = controller.queues(signedIn("acme.example"));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(body(r)).containsKey("owners");
        when(view.queues("down.example")).thenThrow(new IllegalStateException("db down"));
        ResponseEntity<?> down = controller.queues(signedIn("down.example"));
        assertThat(down.getStatusCode().value()).isEqualTo(503);
        assertThat(body(down)).containsEntry("error", IntentSetupController.UNAVAILABLE);
        assertThat(String.valueOf(body(down))).doesNotContain("db down");
    }

    @Test
    @DisplayName("one server's drafts need a server name and a known kind; anything else is a plain 400")
    void drafts() {
        when(view.drafts("acme.example", "MCP", "broker")).thenReturn(List.of(Map.of("id", "x")));
        ResponseEntity<?> r = controller.drafts(signedIn("acme.example"), "MCP", "broker", null);
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(body(r)).containsKey("drafts");
        assertThat(controller.drafts(signedIn("acme.example"), "MCP", "broker", "open").getStatusCode().value())
                .isEqualTo(200);
        when(view.rejected("acme.example", "MCP", "broker")).thenReturn(List.of(Map.of("id", "y")));
        ResponseEntity<?> rejected = controller.drafts(signedIn("acme.example"), "MCP", "broker", "rejected");
        assertThat(rejected.getStatusCode().value()).isEqualTo(200);
        assertThat(body(rejected).get("drafts")).isEqualTo(List.of(Map.of("id", "y")));
        for (String[] bad : new String[][]{{null, "broker", null}, {"MCP", null, null}, {"MCP", " ", null},
                {"SMTP", "broker", null}, {"MCP", "broker", "closed"}}) {
            ResponseEntity<?> b = controller.drafts(signedIn("acme.example"), bad[0], bad[1], bad[2]);
            assertThat(b.getStatusCode().value()).isEqualTo(400);
            assertThat(body(b)).containsEntry("error", IntentDraftsController.NAME_SERVER);
        }
        verify(view, times(2)).drafts(any(), any(), any()); // only the valid calls read anything
        verify(view, times(1)).rejected(any(), any(), any());
    }

    @Test
    @DisplayName("one draft: the admin's tenant only; an unknown or malformed id, or another tenant's, is no such draft")
    void draft() {
        UUID id = UUID.fromString("00000000-0000-0000-0000-0000000000a1");
        when(view.draft("acme.example", id)).thenReturn(Optional.of(Map.of("id", id.toString())));
        ResponseEntity<?> r = controller.draft(id.toString(), signedIn("acme.example"));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        when(view.draft("other.example", id)).thenReturn(Optional.empty());
        ResponseEntity<?> theirs = controller.draft(id.toString(), signedIn("other.example"));
        assertThat(theirs.getStatusCode().value()).isEqualTo(404);
        assertThat(body(theirs)).containsEntry("error", IntentDraftsController.NO_SUCH_DRAFT);
        assertThat(controller.draft("../../etc", signedIn("acme.example")).getStatusCode().value()).isEqualTo(404);
        when(view.draft("down.example", id)).thenThrow(new IllegalStateException("db down"));
        assertThat(controller.draft(id.toString(), signedIn("down.example")).getStatusCode().value()).isEqualTo(503);
    }

    @Test
    @DisplayName("a review answers with its outcome's status and words, for the admin's tenant, as the admin signed in")
    void reviewsAnswerWithTheirOutcome() {
        UUID id = UUID.fromString("00000000-0000-0000-0000-0000000000b2");
        SetupReviewService.ApproveRequest req = new SetupReviewService.ApproveRequest(null, 3, null);
        when(reviews.approve(eq("acme.example"), eq(id), eq(req), eq("gw-admin"), eq("sub-1"), any()))
                .thenReturn(new SetupReviewService.Review(SetupReviewService.Status.DONE, null,
                        Map.of("closedWhy", "APPROVED")));
        ResponseEntity<?> ok = controller.approve(id.toString(), signedIn("acme.example"), req);
        assertThat(ok.getStatusCode().value()).isEqualTo(200);
        assertThat(ok.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(body(ok)).containsEntry("closedWhy", "APPROVED").doesNotContainKey("error");

        Map<SetupReviewService.Status, Integer> codes = Map.of(SetupReviewService.Status.NOT_FOUND, 404,
                SetupReviewService.Status.CONFLICT, 409, SetupReviewService.Status.NEEDS_INPUT, 422,
                SetupReviewService.Status.BAD_REQUEST, 400, SetupReviewService.Status.FORBIDDEN, 403);
        for (Map.Entry<SetupReviewService.Status, Integer> c : codes.entrySet()) {
            when(reviews.reject(eq("acme.example"), eq(id), any(), any(), any(), any()))
                    .thenReturn(new SetupReviewService.Review(c.getKey(), "Plain words.", Map.of("problems",
                            List.of("x"))));
            ResponseEntity<?> r = controller.reject(id.toString(), signedIn("acme.example"),
                    new IntentDraftsController.RejectRequest("Not what this tool does."));
            assertThat(r.getStatusCode().value()).as(c.getKey().name()).isEqualTo(c.getValue());
            assertThat(body(r)).containsEntry("error", "Plain words.").containsKey("problems");
        }

        when(reviews.reopen(eq("acme.example"), eq(id), eq("gw-admin"), any()))
                .thenThrow(new IllegalStateException("db down"));
        ResponseEntity<?> down = controller.reopen(id.toString(), signedIn("acme.example"));
        assertThat(down.getStatusCode().value()).isEqualTo(503);
        assertThat(down.getHeaders().getFirst("Retry-After")).isEqualTo("5");
        assertThat(body(down)).containsEntry("error", IntentDraftsController.NOT_SAVED);
        assertThat(String.valueOf(body(down))).doesNotContain("db down");

        when(reviews.check(eq("acme.example"), eq(id), any())).thenReturn(new SetupReviewService.Review(
                SetupReviewService.Status.DONE, null, Map.of("reasonNeeded", true)));
        assertThat(body(controller.check(id.toString(), signedIn("acme.example"), req)))
                .containsEntry("reasonNeeded", true);

        // step 38: an approval that waits for a second admin is accepted, not done: 202 with what happens next
        when(reviews.approve(eq("acme.example"), eq(id), eq(req), eq("gw-admin"), eq("sub-1"), any()))
                .thenReturn(new SetupReviewService.Review(SetupReviewService.Status.WAITING, "A second admin must "
                        + "approve it.", Map.of("waiting", Map.of("id", "c-1"))));
        ResponseEntity<?> waits = controller.approve(id.toString(), signedIn("acme.example"), req);
        assertThat(waits.getStatusCode().value()).isEqualTo(202);
        assertThat(body(waits)).containsEntry("message", "A second admin must approve it.").containsKey("waiting")
                .doesNotContainKey("error");
    }

    @Test
    @DisplayName("step 38: a waiting change is listed, approved, declined or withdrawn for the admin's tenant, as the "
            + "admin signed in; a malformed id is no such change")
    void changes() {
        UUID id = UUID.fromString("00000000-0000-0000-0000-0000000000d4");
        when(reviews.changes(eq("acme.example"), eq("waiting"), eq("sub-1"), any())).thenReturn(new SetupReviewService.Review(
                SetupReviewService.Status.DONE, null, Map.of("changes", List.of())));
        ResponseEntity<?> list = controller.changes(signedIn("acme.example"), "waiting");
        assertThat(list.getStatusCode().value()).isEqualTo(200);
        assertThat(list.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(body(list)).containsKey("changes");

        when(reviews.approveChange(eq("acme.example"), eq(id), eq("Checked with finance."), eq("gw-admin"),
                eq("sub-1"), any())).thenReturn(new SetupReviewService.Review(SetupReviewService.Status.FORBIDDEN,
                "You asked for it.", null));
        ResponseEntity<?> own = controller.approveChange(id.toString(), signedIn("acme.example"),
                new IntentDraftsController.DecisionRequest("Checked with finance.", null));
        assertThat(own.getStatusCode().value()).isEqualTo(403);
        assertThat(body(own)).containsEntry("error", "You asked for it.");

        when(reviews.declineChange(eq("acme.example"), eq(id), eq("Not without the owner's word."), eq("gw-admin"),
                eq("sub-1"), any())).thenReturn(new SetupReviewService.Review(SetupReviewService.Status.DONE, null,
                Map.of("change", Map.of("status", "declined"))));
        assertThat(controller.declineChange(id.toString(), signedIn("acme.example"),
                new IntentDraftsController.DecisionRequest(null, "Not without the owner's word."))
                .getStatusCode().value()).isEqualTo(200);
        when(reviews.declineChange(eq("acme.example"), eq(id), isNull(), any(), any(), any())).thenReturn(
                new SetupReviewService.Review(SetupReviewService.Status.BAD_REQUEST, "Say why.", null));
        assertThat(controller.declineChange(id.toString(), signedIn("acme.example"), null).getStatusCode().value())
                .isEqualTo(400);

        when(reviews.withdrawChange(eq("acme.example"), eq(id), eq("gw-admin"), eq("sub-1"), any())).thenReturn(
                new SetupReviewService.Review(SetupReviewService.Status.CONFLICT, "It's no longer waiting.", null));
        assertThat(controller.withdrawChange(id.toString(), signedIn("acme.example")).getStatusCode().value())
                .isEqualTo(409);

        for (String bad : List.of("../x", "", "1 OR 1=1")) {
            assertThat(controller.approveChange(bad, signedIn("acme.example"), null).getStatusCode().value())
                    .isEqualTo(404);
            assertThat(controller.declineChange(bad, signedIn("acme.example"), null).getStatusCode().value())
                    .isEqualTo(404);
            ResponseEntity<?> r = controller.withdrawChange(bad, signedIn("acme.example"));
            assertThat(r.getStatusCode().value()).isEqualTo(404);
            assertThat(body(r)).containsEntry("error", IntentDraftsController.NO_SUCH_CHANGE);
        }
        verify(reviews, times(1)).withdrawChange(any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("step 38: export downloads the tenant's labels as a file with its counts, never cached; none is a "
            + "plain 404 and a failure plain words")
    void exportLabels() {
        byte[] file = "{\"version\":2}\n".getBytes(StandardCharsets.UTF_8);
        when(transfer.export(eq("acme.example"), any())).thenReturn(new LabelTransfer.Export(
                "gateway-labels-2026-12-20.json", file, 14, 1, 2));
        ResponseEntity<?> r = controller.exportLabels(signedIn("acme.example"));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(r.getHeaders().getContentType()).hasToString("application/json");
        assertThat(r.getHeaders().getFirst("Content-Disposition"))
                .isEqualTo("attachment; filename=\"gateway-labels-2026-12-20.json\"");
        assertThat(r.getHeaders().getFirst("X-Labels-Written")).isEqualTo("14");
        assertThat(r.getHeaders().getFirst("X-Labels-Raised")).isEqualTo("1");
        assertThat(r.getHeaders().getFirst("X-Labels-Left-Out")).isEqualTo("2");
        assertThat((byte[]) r.getBody()).isEqualTo(file);

        when(transfer.export(eq("empty.example"), any())).thenReturn(null);
        ResponseEntity<?> none = controller.exportLabels(signedIn("empty.example"));
        assertThat(none.getStatusCode().value()).isEqualTo(404);
        assertThat(body(none)).containsEntry("error", LabelTransfer.NOTHING_TO_EXPORT);

        when(transfer.export(eq("down.example"), any())).thenThrow(new IllegalStateException("db down"));
        ResponseEntity<?> down = controller.exportLabels(signedIn("down.example"));
        assertThat(down.getStatusCode().value()).isEqualTo(503);
        assertThat(body(down)).containsEntry("error", IntentDraftsController.NOT_EXPORTED);
        assertThat(String.valueOf(body(down))).doesNotContain("db down");
    }

    @Test
    @DisplayName("step 38: import reads the file as sent, at most 1 MB and none of one that says it is larger, for the "
            + "admin's tenant; a refused file is a 400 listing its problems")
    void importLabels() {
        MockHttpServletRequest big = signedIn("acme.example");
        big.setContent(new byte[LabelTransfer.MAX_BYTES + 1]);
        ResponseEntity<?> tooBig = controller.importLabels(big);
        assertThat(tooBig.getStatusCode().value()).isEqualTo(413);
        assertThat(body(tooBig)).containsEntry("error", LabelTransfer.TOO_BIG);
        // the length a request claims is no limit: the body itself is read only up to the limit
        MockHttpServletRequest lying = new MockHttpServletRequest() {
            @Override
            public long getContentLengthLong() {
                return 10;
            }
        };
        lying.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "gw-admin", "acme.example"));
        lying.setContent(new byte[LabelTransfer.MAX_BYTES + 1]);
        assertThat(controller.importLabels(lying).getStatusCode().value()).isEqualTo(413);
        // a file that says it is larger than the limit is refused before any of it is read
        boolean[] opened = {false};
        MockHttpServletRequest declared = new MockHttpServletRequest() {
            @Override
            public long getContentLengthLong() {
                return LabelTransfer.MAX_BYTES + 1L;
            }

            @Override
            public jakarta.servlet.ServletInputStream getInputStream() {
                opened[0] = true;
                return super.getInputStream();
            }
        };
        declared.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "gw-admin", "acme.example"));
        declared.setContent(new byte[16]);
        ResponseEntity<?> said = controller.importLabels(declared);
        assertThat(said.getStatusCode().value()).isEqualTo(413);
        assertThat(body(said)).containsEntry("error", LabelTransfer.TOO_BIG);
        assertThat(opened[0]).as("nothing of it is read").isFalse();
        verifyNoInteractions(transfer);

        byte[] file = "{\"version\":2}".getBytes(StandardCharsets.UTF_8);
        MockHttpServletRequest ok = signedIn("acme.example");
        ok.setContent(file);
        when(transfer.importFile(eq("acme.example"), eq(file), any())).thenReturn(new LabelTransfer.Imported(null,
                Map.of("drafted", 3)));
        ResponseEntity<?> done = controller.importLabels(ok);
        assertThat(done.getStatusCode().value()).isEqualTo(200);
        assertThat(done.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(body(done)).containsEntry("drafted", 3).doesNotContainKey("error");

        MockHttpServletRequest bad = signedIn("bad.example");
        bad.setContent(file);
        when(transfer.importFile(eq("bad.example"), any(), any())).thenReturn(new LabelTransfer.Imported(
                LabelTransfer.UNREADABLE, Map.of("problems", List.of("version must be 2 (found 1)"))));
        ResponseEntity<?> refused = controller.importLabels(bad);
        assertThat(refused.getStatusCode().value()).isEqualTo(400);
        assertThat(body(refused)).containsEntry("error", LabelTransfer.UNREADABLE).containsKey("problems");

        MockHttpServletRequest down = signedIn("down.example");
        down.setContent(file);
        when(transfer.importFile(eq("down.example"), any(), any())).thenThrow(new IllegalStateException("db down"));
        ResponseEntity<?> failed = controller.importLabels(down);
        assertThat(failed.getStatusCode().value()).isEqualTo(503);
        assertThat(String.valueOf(body(failed))).doesNotContain("db down");
    }

    @Test
    @DisplayName("a malformed draft id is no such draft, and an unreadable review body is a plain 400")
    void malformedReviews() {
        assertThat(controller.approve("../x", signedIn("acme.example"), null).getStatusCode().value()).isEqualTo(404);
        assertThat(controller.reject("1 OR 1=1", signedIn("acme.example"), null).getStatusCode().value())
                .isEqualTo(404);
        assertThat(controller.reopen("", signedIn("acme.example")).getStatusCode().value()).isEqualTo(404);
        assertThat(controller.check("x", signedIn("acme.example"), null).getStatusCode().value()).isEqualTo(404);
        ResponseEntity<Map<String, String>> unreadable = controller.unreadable(null);
        assertThat(unreadable.getStatusCode().value()).isEqualTo(400);
        assertThat(unreadable.getBody()).containsEntry("error", IntentDraftsController.UNREADABLE);
        verifyNoInteractions(reviews);
    }

    @Test
    @DisplayName("approving many needs 1 to 200 draft ids, each a real id; the ids go to the review as given")
    void approveMany() {
        String one = "00000000-0000-0000-0000-0000000000c3";
        for (List<String> bad : List.of(List.<String>of(), java.util.Collections.nCopies(201, one),
                java.util.Arrays.asList(one, null), List.of(one, "not-an-id"))) {
            ResponseEntity<?> r = controller.approveMany(signedIn("acme.example"),
                    new IntentDraftsController.ApproveManyRequest(bad, null));
            assertThat(r.getStatusCode().value()).isEqualTo(400);
            assertThat(body(r)).containsEntry("error", IntentDraftsController.NAME_DRAFTS);
        }
        assertThat(controller.approveMany(signedIn("acme.example"), null).getStatusCode().value()).isEqualTo(400);
        verifyNoInteractions(reviews);
        when(reviews.approveMany(eq("acme.example"), eq(List.of(UUID.fromString(one))), eq("Sure reads only."),
                eq("gw-admin"), eq("sub-1"), any())).thenReturn(new SetupReviewService.Review(
                SetupReviewService.Status.DONE, null, Map.of("approved", 1)));
        ResponseEntity<?> r = controller.approveMany(signedIn("acme.example"),
                new IntentDraftsController.ApproveManyRequest(List.of(one), "Sure reads only."));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(body(r)).containsEntry("approved", 1);
    }

    // ── Build order step 42 ──────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("previews, groups and review targets need an admin sign-in too, and read nothing without one")
    void step42RoutesNeedSignIn() {
        MockHttpServletRequest none = new MockHttpServletRequest();
        com.ws.wsAgenticSecurityGateway.intent.setup.LabelPreviews previews =
                mock(com.ws.wsAgenticSecurityGateway.intent.setup.LabelPreviews.class);
        controller.setPreviews(previews);
        String id = UUID.randomUUID().toString();
        assertThat(controller.preview(id, none, null).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.previews(none).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.previewView(id, none).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.stopPreview(id, none).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.approveGroup(none, new IntentDraftsController.ApproveGroupRequest("MCP", "s",
                "g", List.of(id), "r")).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.target(none, new IntentDraftsController.TargetRequest("MCP", "s", 3))
                .getStatusCode().value()).isEqualTo(401);
        verifyNoInteractions(view, reviews, previews);
    }

    @Test
    @DisplayName("a preview starts and stops for the admin's tenant as the admin signed in; one is read only there")
    void previews() {
        com.ws.wsAgenticSecurityGateway.intent.setup.LabelPreviews previews =
                mock(com.ws.wsAgenticSecurityGateway.intent.setup.LabelPreviews.class);
        controller.setPreviews(previews);
        UUID draft = UUID.fromString("00000000-0000-0000-0000-0000000000d4");
        UUID preview = UUID.fromString("00000000-0000-0000-0000-0000000000e5");
        SetupReviewService.PreviewRequest req = new SetupReviewService.PreviewRequest(null, 3);
        when(reviews.preview(eq("acme.example"), eq(draft), eq(req), eq("gw-admin"), eq("sub-1"), any()))
                .thenReturn(new SetupReviewService.Review(SetupReviewService.Status.DONE, null,
                        Map.of("preview", preview.toString())));
        ResponseEntity<?> started = controller.preview(draft.toString(), signedIn("acme.example"), req);
        assertThat(started.getStatusCode().value()).isEqualTo(200);
        assertThat(body(started)).containsEntry("preview", preview.toString());
        assertThat(controller.preview("not-an-id", signedIn("acme.example"), req).getStatusCode().value())
                .isEqualTo(404);

        when(previews.list("acme.example")).thenReturn(Map.of("running", List.of()));
        ResponseEntity<?> listed = controller.previews(signedIn("acme.example"));
        assertThat(listed.getStatusCode().value()).isEqualTo(200);
        assertThat(listed.getHeaders().getCacheControl()).isEqualTo("no-store");
        when(previews.view("acme.example", preview)).thenReturn(Optional.of(Map.of("id", preview.toString())));
        when(previews.view("other.example", preview)).thenReturn(Optional.empty());
        assertThat(controller.previewView(preview.toString(), signedIn("acme.example")).getStatusCode().value())
                .isEqualTo(200);
        ResponseEntity<?> theirs = controller.previewView(preview.toString(), signedIn("other.example"));
        assertThat(theirs.getStatusCode().value()).isEqualTo(404);
        assertThat(body(theirs)).containsEntry("error", IntentDraftsController.NO_SUCH_PREVIEW);
        assertThat(controller.previewView("../x", signedIn("acme.example")).getStatusCode().value()).isEqualTo(404);
        when(previews.view("down.example", preview)).thenThrow(new IllegalStateException("db down"));
        ResponseEntity<?> down = controller.previewView(preview.toString(), signedIn("down.example"));
        assertThat(down.getStatusCode().value()).isEqualTo(503);
        assertThat(String.valueOf(body(down))).doesNotContain("db down");

        when(reviews.stopPreview(eq("acme.example"), eq(preview), eq("gw-admin"), any())).thenReturn(
                new SetupReviewService.Review(SetupReviewService.Status.CONFLICT, "This preview already ended.",
                        Map.of()));
        ResponseEntity<?> stopped = controller.stopPreview(preview.toString(), signedIn("acme.example"));
        assertThat(stopped.getStatusCode().value()).isEqualTo(409);
        assertThat(body(stopped)).containsEntry("error", "This preview already ended.");
        assertThat(controller.stopPreview("x", signedIn("acme.example")).getStatusCode().value()).isEqualTo(404);
    }

    @Test
    @DisplayName("a group approval needs a known kind of queue and real draft ids; a target needs a known queue")
    void groupsAndTargets() {
        String one = "00000000-0000-0000-0000-0000000000f6";
        for (IntentDraftsController.ApproveGroupRequest bad : List.of(
                new IntentDraftsController.ApproveGroupRequest("SMTP", "s", "g", List.of(one), "r"),
                new IntentDraftsController.ApproveGroupRequest("MCP", " ", "g", List.of(one), "r"),
                new IntentDraftsController.ApproveGroupRequest("MCP", "s", "g", List.of(), "r"),
                new IntentDraftsController.ApproveGroupRequest("MCP", "s", "g", List.of("nope"), "r"))) {
            assertThat(controller.approveGroup(signedIn("acme.example"), bad).getStatusCode().value()).isEqualTo(400);
        }
        assertThat(controller.approveGroup(signedIn("acme.example"), null).getStatusCode().value()).isEqualTo(400);
        assertThat(controller.target(signedIn("acme.example"), new IntentDraftsController.TargetRequest("X", "s",
                3)).getStatusCode().value()).isEqualTo(400);
        verifyNoInteractions(reviews);

        when(reviews.approveGroup(eq("acme.example"), eq("MCP"), eq("catalog"), eq("AbCdEfGhIjKlMnOp"),
                eq(List.of(UUID.fromString(one))), eq("Looked at each of them."), eq("gw-admin"), eq("sub-1"), any()))
                .thenReturn(new SetupReviewService.Review(SetupReviewService.Status.DONE, null, Map.of("approved",
                        1)));
        ResponseEntity<?> r = controller.approveGroup(signedIn("acme.example"),
                new IntentDraftsController.ApproveGroupRequest("MCP", "catalog", "AbCdEfGhIjKlMnOp", List.of(one),
                        "Looked at each of them."));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(body(r)).containsEntry("approved", 1);

        when(reviews.setTarget(eq("acme.example"), eq("A2A"), eq("news"), eq(91), eq("gw-admin"), eq("sub-1"),
                any())).thenReturn(new SetupReviewService.Review(SetupReviewService.Status.BAD_REQUEST,
                "Choose 1 to 90 days.", Map.of()));
        ResponseEntity<?> t = controller.target(signedIn("acme.example"),
                new IntentDraftsController.TargetRequest("A2A", "news", 91));
        assertThat(t.getStatusCode().value()).isEqualTo(400);
        assertThat(body(t)).containsEntry("error", "Choose 1 to 90 days.");
    }
}

