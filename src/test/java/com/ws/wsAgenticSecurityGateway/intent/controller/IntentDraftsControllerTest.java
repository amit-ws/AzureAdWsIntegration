package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.service.SetupDraftView;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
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
    private final IntentDraftsController controller = new IntentDraftsController(view, reviews);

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
        verifyNoInteractions(view, reviews);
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
                SetupReviewService.Status.BAD_REQUEST, 400);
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
}
