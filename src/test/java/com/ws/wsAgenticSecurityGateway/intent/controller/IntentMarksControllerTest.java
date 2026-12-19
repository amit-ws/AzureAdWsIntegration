package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Review;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Status;
import com.ws.wsAgenticSecurityGateway.intent.setup.TrustMarks;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The marks routes (build order step 39): only with an admin sign-in, always for the admin's own tenant, naming the
 * admin from the sign-in; asking answers 202 while it waits for a second admin; a malformed id reads as no such mark;
 * a failure reads as plain words.
 */
class IntentMarksControllerTest {

    private final TrustMarks marks = mock(TrustMarks.class);
    private final IntentMarksController controller = new IntentMarksController(marks);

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
        assertThat(controller.list(none).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.ask(none, new IntentMarksController.AskRequest("gateway-only", "news", "reason here"))
                .getStatusCode().value()).isEqualTo(401);
        assertThat(controller.remove(UUID.randomUUID().toString(), none, null).getStatusCode().value())
                .isEqualTo(401);
        verifyNoInteractions(marks);
    }

    @Test
    @DisplayName("asking waits for a second admin (202), for the admin's own tenant and named from the sign-in")
    void ask() {
        when(marks.ask(eq("acme.example"), eq("gateway-only"), eq("news"), eq("A long enough reason."),
                eq("gw-admin"), eq("sub-1"), any())).thenReturn(new Review(Status.WAITING, "It waits for a second admin.",
                Map.of("waiting", Map.of("id", "c-1"))));
        ResponseEntity<?> r = controller.ask(signedIn("acme.example"),
                new IntentMarksController.AskRequest("gateway-only", "news", "A long enough reason."));
        assertThat(r.getStatusCode().value()).isEqualTo(202);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(body(r)).containsEntry("message", "It waits for a second admin.").containsKey("waiting");

        when(marks.ask(eq("acme.example"), isNull(), isNull(), isNull(), eq("gw-admin"), eq("sub-1"), any()))
                .thenReturn(new Review(Status.BAD_REQUEST, "Choose which mark.", null));
        ResponseEntity<?> empty = controller.ask(signedIn("acme.example"), null);
        assertThat(empty.getStatusCode().value()).isEqualTo(400);
        assertThat(body(empty)).containsEntry("error", "Choose which mark.");
    }

    @Test
    @DisplayName("the list is the admin's own tenant's, as that admin sees it")
    void list() {
        when(marks.list(eq("acme.example"), eq("sub-1"), any())).thenReturn(new Review(Status.DONE, null, Map.of("agents",
                java.util.List.of())));
        ResponseEntity<?> r = controller.list(signedIn("acme.example"));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(body(r)).containsKey("agents");
        verify(marks).list(eq("acme.example"), eq("sub-1"), any());
    }

    @Test
    @DisplayName("taking a mark away: by id, with an optional reason; a malformed id is no such mark; a failure reads "
            + "as plain words")
    void remove() {
        UUID id = UUID.fromString("00000000-0000-0000-0000-0000000000a1");
        when(marks.remove(eq("acme.example"), eq(id), eq("Reached directly too."), eq("gw-admin"), eq("sub-1"),
                any())).thenReturn(new Review(Status.DONE, null, Map.of("mark", Map.of("status", "removed"))));
        ResponseEntity<?> r = controller.remove(" " + id + " ", signedIn("acme.example"),
                new IntentMarksController.RemoveRequest("Reached directly too."));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(body(r)).containsKey("mark");

        ResponseEntity<?> malformed = controller.remove("../../etc", signedIn("acme.example"), null);
        assertThat(malformed.getStatusCode().value()).isEqualTo(404);
        assertThat(body(malformed)).containsEntry("error", IntentMarksController.NO_SUCH_MARK);

        when(marks.remove(eq("acme.example"), eq(id), isNull(), eq("gw-admin"), eq("sub-1"), any()))
                .thenThrow(new IllegalStateException("database down"));
        ResponseEntity<?> down = controller.remove(id.toString(), signedIn("acme.example"), null);
        assertThat(down.getStatusCode().value()).isEqualTo(503);
        assertThat(String.valueOf(body(down).get("error"))).doesNotContain("database").doesNotContain("Exception");
    }

    @Test
    @DisplayName("a body that can't be read gets plain words and changes nothing")
    void unreadable() {
        ResponseEntity<Map<String, String>> r = controller.unreadable(null);
        assertThat(r.getStatusCode().value()).isEqualTo(400);
        assertThat(r.getBody()).containsEntry("error", IntentMarksController.UNREADABLE);
        verifyNoInteractions(marks);
    }
}
