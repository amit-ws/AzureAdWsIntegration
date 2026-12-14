package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.setup.DeclarationsView;
import com.ws.wsAgenticSecurityGateway.intent.setup.DeclaredChangesView;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** The declarations route answers only a signed-in admin, for the admin's own tenant, and refuses unclear asks. */
class IntentDeclarationsControllerTest {

    private final DeclarationsView view = mock(DeclarationsView.class);
    private final DeclaredChangesView changes = mock(DeclaredChangesView.class);
    private final IntentDeclarationsController controller = new IntentDeclarationsController(view, changes);

    @Test
    void signedOutGetsNothing() {
        MockHttpServletRequest anyone = new MockHttpServletRequest();
        assertThat(controller.owners(anyone).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.owner(anyone, "MCP", "tools").getStatusCode().value()).isEqualTo(401);
        assertThat(controller.history(anyone, UUID.randomUUID().toString()).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.changes(anyone, null, null, null, null, null).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.compare(anyone, UUID.randomUUID().toString(), null, null).getStatusCode().value())
                .isEqualTo(401);
        verifyNoInteractions(view, changes);
    }

    @Test
    void theChangesListReadsTheAdminsTenantWithItsFilters() {
        when(changes.changes(anyString(), any(), any(), any(), any(), anyInt())).thenReturn(Map.of("changes", java.util.List.of()));
        assertThat(controller.changes(admin("acme"), null, null, null, null, null).getStatusCode().value())
                .isEqualTo(200);
        verify(changes).changes("acme", null, null, null, null, DeclaredChangesView.PAGE_DEFAULT);
        // A type in any case, a server named without a protocol (MCP), a page size.
        controller.changes(admin("acme"), "changed", null, "broker", null, "20");
        verify(changes).changes("acme", "CHANGED", "MCP", "broker", null, 20);
        // Continuing after a change the tenant keeps starts the page there.
        UUID last = UUID.randomUUID();
        DeclaredChangesView.Position at = new DeclaredChangesView.Position(LocalDateTime.now(), last);
        when(changes.positionAfter("acme", last)).thenReturn(Optional.of(at));
        controller.changes(admin("acme"), null, null, null, last.toString(), null);
        verify(changes).changes("acme", null, null, null, at, DeclaredChangesView.PAGE_DEFAULT);
    }

    @Test
    void anUnclearChangesAskIsRefusedInPlainWords() {
        assertThat(controller.changes(admin("acme"), "EDITED", null, null, null, null).getBody())
                .isEqualTo(Map.of("error", IntentDeclarationsController.NOT_A_TYPE));
        assertThat(controller.changes(admin("acme"), null, "SMTP", "tools", null, null).getStatusCode().value())
                .isEqualTo(400);
        assertThat(controller.changes(admin("acme"), null, null, "x".repeat(256), null, null).getStatusCode()
                .value()).isEqualTo(400);
        for (String size : new String[]{"0", "201", "ten", "-1"}) {
            assertThat(controller.changes(admin("acme"), null, null, null, null, size).getBody())
                    .isEqualTo(Map.of("error", IntentDeclarationsController.BAD_LIMIT));
        }
        // A position that isn't an id, or one another tenant keeps (the view knows nothing of it here).
        assertThat(controller.changes(admin("acme"), null, null, null, "nope", null).getBody())
                .isEqualTo(Map.of("error", IntentDeclarationsController.POSITION_GONE));
        when(changes.positionAfter(eq("acme"), any())).thenReturn(Optional.empty());
        assertThat(controller.changes(admin("acme"), null, null, null, UUID.randomUUID().toString(), null)
                .getStatusCode().value()).isEqualTo(400);
        verify(changes, never()).changes(anyString(), any(), any(), any(), any(), anyInt());
    }

    @Test
    void compareNamesExactlyOneChangeItemOrLabel() {
        UUID id = UUID.randomUUID();
        assertThat(controller.compare(admin("acme"), null, null, null).getBody())
                .isEqualTo(Map.of("error", IntentDeclarationsController.NAME_ONE));
        assertThat(controller.compare(admin("acme"), id.toString(), id.toString(), null).getStatusCode().value())
                .isEqualTo(400);
        assertThat(controller.compare(admin("acme"), "not-an-id", null, null).getBody())
                .isEqualTo(Map.of("error", IntentDeclarationsController.CHANGE_NOT_KEPT));
        when(changes.compareChange("acme", id)).thenReturn(Optional.empty());
        assertThat(controller.compare(admin("acme"), id.toString(), null, null).getStatusCode().value()).isEqualTo(404);
        when(changes.compareItem("acme", id)).thenReturn(Optional.of(Map.of("basis", "label")));
        assertThat(controller.compare(admin("acme"), null, id.toString(), null).getBody())
                .isEqualTo(Map.of("basis", "label"));
        verify(changes).compareItem("acme", id);
        // A label is compared by its own id (build order step 35): the version it was approved for beside now.
        when(changes.compareLabel("acme", id)).thenReturn(Optional.of(Map.of("basis", "label", "approved", Map.of())));
        assertThat(controller.compare(admin("acme"), null, null, id.toString()).getStatusCode().value())
                .isEqualTo(200);
        verify(changes).compareLabel("acme", id);
        assertThat(controller.compare(admin("acme"), null, id.toString(), id.toString()).getStatusCode().value())
                .isEqualTo(400);
        assertThat(controller.compare(admin("acme"), id.toString(), null, id.toString()).getStatusCode().value())
                .isEqualTo(400);
        assertThat(controller.compare(admin("acme"), null, null, "not-an-id").getBody())
                .isEqualTo(Map.of("error", IntentDeclarationsController.LABEL_NOT_KEPT));
        UUID other = UUID.randomUUID();
        when(changes.compareLabel("acme", other)).thenReturn(Optional.empty());
        assertThat(controller.compare(admin("acme"), null, null, other.toString()).getBody())
                .isEqualTo(Map.of("error", IntentDeclarationsController.LABEL_NOT_KEPT));
    }

    @Test
    void readsOnlyTheAdminsOwnTenant() {
        when(view.owner(anyString(), anyString(), anyString())).thenReturn(Map.of("items", java.util.List.of()));
        assertThat(controller.owner(admin("acme"), "mcp", "tools").getStatusCode().value()).isEqualTo(200);
        verify(view).owner("acme", "MCP", "tools");
    }

    @Test
    void anUnclearAskIsRefusedInPlainWords() {
        assertThat(controller.owner(admin("acme"), "SMTP", "tools").getStatusCode().value()).isEqualTo(400);
        assertThat(controller.owner(admin("acme"), "MCP", " ").getStatusCode().value()).isEqualTo(400);
        assertThat(controller.owner(admin("acme"), "MCP", "x".repeat(256)).getStatusCode().value()).isEqualTo(400);
        assertThat(controller.history(admin("acme"), "not-an-id").getStatusCode().value()).isEqualTo(404);
        when(view.history(eq("acme"), any())).thenReturn(Optional.empty());
        assertThat(controller.history(admin("acme"), UUID.randomUUID().toString()).getBody())
                .isEqualTo(Map.of("error", IntentDeclarationsController.NOT_KEPT));
    }

    @Test
    void aStoreThatCantBeReadIsSaidPlainly() {
        when(view.owners("acme")).thenThrow(new IllegalStateException("connection refused"));
        var answer = controller.owners(admin("acme"));
        assertThat(answer.getStatusCode().value()).isEqualTo(503);
        assertThat(answer.getBody()).isEqualTo(Map.of("error", IntentSetupController.UNAVAILABLE));
        when(changes.changes(anyString(), isNull(), isNull(), isNull(), isNull(), anyInt()))
                .thenThrow(new IllegalStateException("connection refused"));
        assertThat(controller.changes(admin("acme"), null, null, null, null, null).getStatusCode().value())
                .isEqualTo(503);
        when(changes.compareChange(eq("acme"), any())).thenThrow(new IllegalStateException("connection refused"));
        assertThat(controller.compare(admin("acme"), UUID.randomUUID().toString(), null, null).getStatusCode().value())
                .isEqualTo(503);
    }

    private static MockHttpServletRequest admin(String tenant) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "admin-one", tenant));
        return r;
    }
}
