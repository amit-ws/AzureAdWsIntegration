package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.setup.DeclarationsView;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** The declarations route answers only a signed-in admin, for the admin's own tenant, and refuses unclear asks. */
class IntentDeclarationsControllerTest {

    private final DeclarationsView view = mock(DeclarationsView.class);
    private final IntentDeclarationsController controller = new IntentDeclarationsController(view);

    @Test
    void signedOutGetsNothing() {
        MockHttpServletRequest anyone = new MockHttpServletRequest();
        assertThat(controller.owners(anyone).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.owner(anyone, "MCP", "tools").getStatusCode().value()).isEqualTo(401);
        assertThat(controller.history(anyone, UUID.randomUUID().toString()).getStatusCode().value()).isEqualTo(401);
        verifyNoInteractions(view);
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
    }

    private static MockHttpServletRequest admin(String tenant) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "admin-one", tenant));
        return r;
    }
}
