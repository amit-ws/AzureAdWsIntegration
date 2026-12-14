package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.service.SetupDraftView;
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
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The Intent setup page's read routes (build order step 36): only with an admin sign-in, only for the admin's own
 * tenant, never cached, and plain words when something can't be read.
 */
class IntentDraftsControllerTest {

    private final SetupDraftView view = mock(SetupDraftView.class);
    private final IntentDraftsController controller = new IntentDraftsController(view);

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
        assertThat(controller.drafts(none, "MCP", "broker").getStatusCode().value()).isEqualTo(401);
        assertThat(controller.draft(UUID.randomUUID().toString(), none).getStatusCode().value()).isEqualTo(401);
        verifyNoInteractions(view);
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
        ResponseEntity<?> r = controller.drafts(signedIn("acme.example"), "MCP", "broker");
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(body(r)).containsKey("drafts");
        for (String[] bad : new String[][]{{null, "broker"}, {"MCP", null}, {"MCP", " "}, {"SMTP", "broker"}}) {
            ResponseEntity<?> b = controller.drafts(signedIn("acme.example"), bad[0], bad[1]);
            assertThat(b.getStatusCode().value()).isEqualTo(400);
            assertThat(body(b)).containsEntry("error", IntentDraftsController.NAME_SERVER);
        }
        verify(view, times(1)).drafts(any(), any(), any()); // only the valid call read anything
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
}
