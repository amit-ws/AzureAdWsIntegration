package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.report.ReaderReportService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The Request reader route (build order step 19): for a signed-in gateway admin only, always in the admin's own
 * tenant; the days are checked before anything is read; a reading that fails says so plainly; nothing is cached.
 */
class RequestReaderControllerTest {

    private final ReaderReportService service = mock(ReaderReportService.class);
    private final RequestReaderController controller = new RequestReaderController(service);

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
        ResponseEntity<?> r = controller.reader(new MockHttpServletRequest(), "1");
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(error(r)).isEqualTo("Sign in as a gateway admin to use this page.");
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        verifyNoInteractions(service);
    }

    @Test
    @DisplayName("the admin's own tenant and the days asked for; not cached")
    void ownTenant() {
        when(service.report("acme", 7)).thenReturn(Map.of("note", "x"));
        ResponseEntity<?> r = controller.reader(admin("acme"), " 7 ");
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(r.getBody()).isEqualTo(Map.of("note", "x"));
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
    }

    @Test
    @DisplayName("no days: the last day")
    void defaultDay() {
        when(service.report(anyString(), anyInt())).thenReturn(Map.of());
        controller.reader(admin("acme"), null);
        verify(service).report("acme", 1);
    }

    @Test
    @DisplayName("more than 30 days shows 30, fewer than 1 shows 1; anything but a whole number is refused")
    void days() {
        assertThat(RequestReaderController.daysOf("90")).isEqualTo(30);
        assertThat(RequestReaderController.daysOf("0")).isEqualTo(1);
        assertThat(RequestReaderController.daysOf(" ")).isEqualTo(1);
        for (String bad : new String[]{"-3", "7.5", "seven", "1e3", "9999999", "7;DROP"}) {
            ResponseEntity<?> r = controller.reader(admin("acme"), bad);
            assertThat(r.getStatusCode()).as(bad).isEqualTo(HttpStatus.BAD_REQUEST);
            assertThat(error(r)).isEqualTo("Choose how many days to show, from 1 to 30.");
        }
        verifyNoInteractions(service);
    }

    @Test
    @DisplayName("the figures can't be read: 503 in plain words, nothing internal")
    void unavailable() {
        when(service.report(anyString(), anyInt())).thenThrow(new IllegalStateException("relation does not exist"));
        ResponseEntity<?> r = controller.reader(admin("acme"), "1");
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(error(r)).isEqualTo("The request reader's figures can't be read right now. Try again shortly.");
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
    }
}
