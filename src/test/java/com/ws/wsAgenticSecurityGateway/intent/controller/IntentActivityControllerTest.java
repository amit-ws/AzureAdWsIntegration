package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.report.IntentActivityService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The activity route (build order step 17): for a signed-in gateway admin only, always in the admin's own tenant;
 * the days and the zone are checked before anything is read; a reading that fails says so plainly; nothing is cached.
 */
class IntentActivityControllerTest {

    private final IntentActivityService service = mock(IntentActivityService.class);
    private final IntentActivityController controller = new IntentActivityController(service);

    private static MockHttpServletRequest admin(String tenant) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "admin-one", tenant));
        return r;
    }

    private static String error(ResponseEntity<?> r) {
        return ((Map<?, ?>) r.getBody()).get("error").toString();
    }

    @Test
    @DisplayName("not signed in as an admin: 401, nothing read")
    void notSignedIn() {
        ResponseEntity<?> r = controller.activity(new MockHttpServletRequest(), "7", "UTC");
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(error(r)).isEqualTo("Sign in as a gateway admin to use this page.");
        verifyNoInteractions(service);
    }

    @Test
    @DisplayName("the admin's own tenant, the days and zone asked for; not cached")
    void ownTenant() {
        when(service.activity("acme", 14, ZoneId.of("Asia/Kolkata"))).thenReturn(Map.of("state", "on"));
        ResponseEntity<?> r = controller.activity(admin("acme"), " 14 ", "Asia/Kolkata");
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(r.getBody()).isEqualTo(Map.of("state", "on"));
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
    }

    @Test
    @DisplayName("no days and no zone: the last 7 days in UTC")
    void defaults() {
        when(service.activity(anyString(), anyInt(), any())).thenReturn(Map.of());
        controller.activity(admin("acme"), null, null);
        verify(service).activity("acme", 7, ZoneOffset.UTC);
    }

    @Test
    @DisplayName("more than 30 days shows 30, fewer than 1 shows 1; anything but a whole number is refused")
    void days() {
        assertThat(IntentActivityController.daysOf("90")).isEqualTo(30);
        assertThat(IntentActivityController.daysOf("0")).isEqualTo(1);
        assertThat(IntentActivityController.daysOf("")).isEqualTo(7);
        for (String bad : new String[]{"-3", "7.5", "seven", "1e3", "9999999", "7;DROP"}) {
            ResponseEntity<?> r = controller.activity(admin("acme"), bad, "UTC");
            assertThat(r.getStatusCode()).as(bad).isEqualTo(HttpStatus.BAD_REQUEST);
            assertThat(error(r)).isEqualTo("Choose how many days to show, from 1 to 30.");
        }
        verifyNoInteractions(service);
    }

    @Test
    @DisplayName("a zone that isn't a zone name is refused before anything is read")
    void badZone() {
        for (String bad : new String[]{"Mars/Base", "x".repeat(65)}) {
            ResponseEntity<?> r = controller.activity(admin("acme"), "7", bad);
            assertThat(r.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
            assertThat(error(r)).isEqualTo("Choose a time zone by its name, such as Asia/Kolkata or UTC.");
        }
        verifyNoInteractions(service);
    }

    @Test
    @DisplayName("records that can't be read: 503 in plain words, nothing of the failure shown")
    void unavailable() {
        when(service.activity(anyString(), anyInt(), any()))
                .thenThrow(new IllegalStateException("relation ws_agentic_security.pdp_audit_log is locked"));
        ResponseEntity<?> r = controller.activity(admin("acme"), "7", "UTC");
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(error(r)).isEqualTo("The activity can't be read right now. Try again shortly.");
        assertThat(r.getBody().toString()).doesNotContain("pdp_audit_log");
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
    }
}
