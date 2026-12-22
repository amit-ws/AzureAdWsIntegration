package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.setup.FieldMarks;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Review;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupReviewService.Status;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.List;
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
 * The Relations routes (build order step 96): only with an admin sign-in, always for the admin's own tenant, naming
 * the admin from the sign-in; asking to mark a field answers 202 while it waits for a second admin; a malformed id
 * reads as no such mark; a failure reads as plain words.
 */
class IntentRelationsControllerTest {

    private final FieldMarks marks = mock(FieldMarks.class);
    private final IntentRelationsController controller = new IntentRelationsController(marks);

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
        assertThat(controller.ask(none, new IntentRelationsController.AskRequest("orders", "get_order", "order_id",
                "A long enough reason.")).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.remove(UUID.randomUUID().toString(), none, null).getStatusCode().value())
                .isEqualTo(401);
        verifyNoInteractions(marks);
    }

    @Test
    @DisplayName("the page is the admin's own tenant's, as that admin sees it")
    void list() {
        when(marks.relations(eq("acme.example"), eq("sub-1"), any())).thenReturn(new Review(Status.DONE, null,
                Map.of("servers", List.of(), "relations", List.of())));
        ResponseEntity<?> r = controller.list(signedIn("acme.example"));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(body(r)).containsKey("servers").containsKey("relations");
        verify(marks).relations(eq("acme.example"), eq("sub-1"), any());
    }

    @Test
    @DisplayName("asking waits for a second admin (202), for the admin's own tenant and named from the sign-in; an "
            + "empty body is the service's to refuse")
    void ask() {
        when(marks.ask(eq("acme.example"), eq("orders"), eq("get_order"), eq("order_id"), eq("A long enough reason."),
                eq("gw-admin"), eq("sub-1"), any())).thenReturn(new Review(Status.WAITING,
                "It waits for a second admin.", Map.of("waiting", Map.of("id", "c-1"))));
        ResponseEntity<?> r = controller.ask(signedIn("acme.example"), new IntentRelationsController.AskRequest(
                "orders", "get_order", "order_id", "A long enough reason."));
        assertThat(r.getStatusCode().value()).isEqualTo(202);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(body(r)).containsEntry("message", "It waits for a second admin.").containsKey("waiting");

        when(marks.ask(eq("acme.example"), isNull(), isNull(), isNull(), isNull(), eq("gw-admin"), eq("sub-1"),
                any())).thenReturn(new Review(Status.BAD_REQUEST, "Choose a field.", null));
        ResponseEntity<?> empty = controller.ask(signedIn("acme.example"), null);
        assertThat(empty.getStatusCode().value()).isEqualTo(400);
        assertThat(body(empty)).containsEntry("error", "Choose a field.");
    }

    @Test
    @DisplayName("taking a field mark away: by id, with an optional reason; a malformed id is no such mark; a failure "
            + "reads as plain words")
    void remove() {
        UUID id = UUID.fromString("00000000-0000-0000-0000-0000000000b2");
        when(marks.remove(eq("acme.example"), eq(id), eq("Customers can edit it now."), eq("gw-admin"), eq("sub-1"),
                any())).thenReturn(new Review(Status.DONE, null, Map.of("mark", Map.of("status", "removed"))));
        ResponseEntity<?> r = controller.remove(" " + id + " ", signedIn("acme.example"),
                new IntentRelationsController.RemoveRequest("Customers can edit it now."));
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(body(r)).containsKey("mark");

        ResponseEntity<?> malformed = controller.remove("../../etc", signedIn("acme.example"), null);
        assertThat(malformed.getStatusCode().value()).isEqualTo(404);
        assertThat(body(malformed)).containsEntry("error", IntentRelationsController.NO_SUCH_MARK);

        when(marks.remove(eq("acme.example"), eq(id), isNull(), eq("gw-admin"), eq("sub-1"), any()))
                .thenThrow(new IllegalStateException("database down"));
        ResponseEntity<?> down = controller.remove(id.toString(), signedIn("acme.example"), null);
        assertThat(down.getStatusCode().value()).isEqualTo(503);
        assertThat(String.valueOf(body(down).get("error"))).doesNotContain("database").doesNotContain("Exception");
    }

    @Test
    @DisplayName("build order step 98: directory tools are listed, set up and removed only with an admin sign-in, for "
            + "the admin's own tenant, naming the admin; a malformed id reads as no such tool; a gateway without "
            + "them says so")
    void resolvers() {
        com.ws.wsAgenticSecurityGateway.intent.setup.Resolvers resolvers =
                mock(com.ws.wsAgenticSecurityGateway.intent.setup.Resolvers.class);
        MockHttpServletRequest none = new MockHttpServletRequest();
        assertThat(controller.resolvers(signedIn("acme.example")).getStatusCode().value()).isEqualTo(503);
        controller.setResolvers(resolvers);
        assertThat(controller.resolvers(none).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.addResolver(none, new IntentRelationsController.ResolverRequest("tools", "t", "name",
                "email", 5)).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.removeResolver(UUID.randomUUID().toString(), none).getStatusCode().value())
                .isEqualTo(401);
        verifyNoInteractions(resolvers);

        when(resolvers.list(eq("acme.example"), any()))
                .thenReturn(new Review(Status.DONE, null, Map.of("resolvers", List.of())));
        assertThat(controller.resolvers(signedIn("acme.example")).getStatusCode().value()).isEqualTo(200);
        when(resolvers.add(eq("acme.example"), eq("tools"), eq("directory_lookup"), eq("name"), eq("email"), eq(5),
                eq("gw-admin"), any())).thenReturn(new Review(Status.DONE, null, Map.of("resolver", Map.of())));
        assertThat(controller.addResolver(signedIn("acme.example"), new IntentRelationsController.ResolverRequest(
                "tools", "directory_lookup", "name", "email", 5)).getStatusCode().value()).isEqualTo(200);
        when(resolvers.add(any(), any(), any(), any(), any(), any(), any(), any())).thenReturn(new Review(
                Status.NEEDS_INPUT, "Choose a connected tool to find recipients with.", null));
        ResponseEntity<?> refused = controller.addResolver(signedIn("acme.example"), null);
        assertThat(refused.getStatusCode().value()).isEqualTo(422);
        assertThat(body(refused)).containsEntry("error", "Choose a connected tool to find recipients with.");

        UUID id = UUID.randomUUID();
        when(resolvers.remove(eq("acme.example"), eq(id), eq("gw-admin"), any()))
                .thenReturn(new Review(Status.DONE, null, Map.of("removed", id.toString())));
        assertThat(controller.removeResolver(" " + id + " ", signedIn("acme.example")).getStatusCode().value())
                .isEqualTo(200);
        ResponseEntity<?> malformed = controller.removeResolver("../x", signedIn("acme.example"));
        assertThat(malformed.getStatusCode().value()).isEqualTo(404);
        assertThat(body(malformed)).containsEntry("error", IntentRelationsController.NO_SUCH_RESOLVER);
    }

    @Test
    @DisplayName("a body that can't be read gets plain words and changes nothing")
    void unreadable() {
        ResponseEntity<Map<String, String>> r = controller.unreadable(null);
        assertThat(r.getStatusCode().value()).isEqualTo(400);
        assertThat(r.getBody()).containsEntry("error", IntentRelationsController.UNREADABLE);
        verifyNoInteractions(marks);
    }
}
