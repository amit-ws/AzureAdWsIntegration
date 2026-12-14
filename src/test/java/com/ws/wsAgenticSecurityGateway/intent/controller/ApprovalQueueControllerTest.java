package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalQueueService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The admin's list of cards waiting for people (engine plan, section 19 step 12): only a signed-in admin sees it, always
 * for the tenant their sign-in belongs to, never kept by a browser or proxy, and a time zone that isn't one is refused
 * in plain words.
 */
class ApprovalQueueControllerTest {

    private final ApprovalQueueService queue = mock(ApprovalQueueService.class);
    private final ApprovalQueueController controller = new ApprovalQueueController(queue);

    private static MockHttpServletRequest admin(String tenant) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "admin-one", tenant));
        return r;
    }

    @Test
    void signedOutGetsNothing() {
        MockHttpServletRequest anyone = new MockHttpServletRequest();
        ResponseEntity<?> a = controller.overview(anyone, null);
        ResponseEntity<?> b = controller.waiting(anyone);
        assertThat(a.getStatusCode().value()).isEqualTo(401);
        assertThat(b.getStatusCode().value()).isEqualTo(401);
        assertThat(a.getBody()).isEqualTo(Map.of("error", ApprovalQueueController.NOT_SIGNED_IN));
        verifyNoInteractions(queue);
    }

    @Test
    void anAdminSeesTheirOwnTenant_andNothingIsKept() {
        when(queue.overview(anyString(), any(), any())).thenReturn(Map.of("waiting", java.util.List.of()));
        when(queue.waiting(anyString(), any())).thenReturn(Map.of("waiting", java.util.List.of()));

        ResponseEntity<?> all = controller.overview(admin("acme"), "Asia/Kolkata");
        ResponseEntity<?> waiting = controller.waiting(admin("acme"));

        assertThat(all.getStatusCode().value()).isEqualTo(200);
        assertThat(waiting.getStatusCode().value()).isEqualTo(200);
        assertThat(all.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(waiting.getHeaders().getCacheControl()).isEqualTo("no-store");
        verify(queue).overview(eq("acme"), eq(ZoneId.of("Asia/Kolkata")), any());
        verify(queue).waiting(eq("acme"), any());
    }

    @Test
    void noZoneCountsDaysInUtc() {
        when(queue.overview(anyString(), any(), any())).thenReturn(Map.of());
        controller.overview(admin("acme"), null);
        controller.overview(admin("acme"), "  ");
        verify(queue, org.mockito.Mockito.times(2)).overview(eq("acme"), eq(ZoneOffset.UTC), any());
    }

    @Test
    void aZoneThatIsntOneIsRefusedInPlainWords() {
        for (String z : new String[]{"Mars/Olympus", "not a zone", "x".repeat(65), "Asia/Kolkata'; --"}) {
            ResponseEntity<?> r = controller.overview(admin("acme"), z);
            assertThat(r.getStatusCode().value()).as(z).isEqualTo(400);
            assertThat(r.getBody()).isEqualTo(Map.of("error", ApprovalQueueController.BAD_ZONE));
        }
        verify(queue, never()).overview(anyString(), any(), any());
    }

    @Test
    void theZonesABrowserSendsAreAccepted() {
        assertThat(ApprovalQueueController.zoneOf("Asia/Kolkata")).isEqualTo(ZoneId.of("Asia/Kolkata"));
        assertThat(ApprovalQueueController.zoneOf("Etc/UTC")).isEqualTo(ZoneId.of("Etc/UTC"));
        assertThat(ApprovalQueueController.zoneOf("UTC")).isEqualTo(ZoneId.of("UTC"));
        assertThat(ApprovalQueueController.zoneOf("America/Argentina/Buenos_Aires"))
                .isEqualTo(ZoneId.of("America/Argentina/Buenos_Aires"));
    }

    @Test
    void aFailedReadAnswersInPlainWords_withoutDetail() {
        when(queue.overview(anyString(), any(), any())).thenThrow(new IllegalStateException("db down at host x"));
        when(queue.waiting(anyString(), any())).thenThrow(new IllegalStateException("db down at host x"));

        ResponseEntity<?> a = controller.overview(admin("acme"), null);
        ResponseEntity<?> b = controller.waiting(admin("acme"));

        assertThat(a.getStatusCode().value()).isEqualTo(503);
        assertThat(b.getStatusCode().value()).isEqualTo(503);
        assertThat(a.getBody()).isEqualTo(Map.of("error", ApprovalQueueController.UNAVAILABLE));
        assertThat(String.valueOf(b.getBody())).doesNotContain("host");
    }
}
