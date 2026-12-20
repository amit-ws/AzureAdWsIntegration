package com.ws.wsAgenticSecurityGateway.audit.controller;

import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 56: an administrator sees how many records the gateway meant to write for their tenant and couldn't,
 * by reason in plain words, and how many steps and answers were refused for it. Gateway admins only.
 */
class RecordGapsControllerTest {

    private static final Instant NOW = Instant.parse("2026-12-20T10:00:00Z");
    private static final String TENANT = "acme";

    private static MockHttpServletRequest signedIn() {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "gw-admin", TENANT, null, false));
        return r;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> body(ResponseEntity<?> r) {
        return (Map<String, Object>) r.getBody();
    }

    @Test
    @DisplayName("not signed in as an admin: refused, nothing read")
    void adminsOnly() {
        AuditGapTracker gaps = new AuditGapTracker();
        gaps.noteDropped(AuditGapTracker.Reason.STEP_REFUSED, TENANT, NOW.minusSeconds(60));
        RecordGapsController c = new RecordGapsController(gaps, Clock.fixed(NOW, ZoneOffset.UTC));
        ResponseEntity<?> r = c.view(new MockHttpServletRequest(), null);
        assertThat(r.getStatusCode().value()).isEqualTo(401);
        assertThat(body(r)).containsOnlyKeys("error");
        assertThat(r.getHeaders().getCacheControl()).contains("no-store");
    }

    @Test
    @DisplayName("the tenant's losses and those whose tenant isn't known, by reason in plain words, with the refused "
            + "steps and answers apart; another tenant's never")
    void counts() {
        AuditGapTracker gaps = new AuditGapTracker();
        gaps.noteDropped(AuditGapTracker.Reason.STEP_REFUSED, TENANT, NOW.minus(2, ChronoUnit.HOURS));
        gaps.noteDropped(AuditGapTracker.Reason.STEP_REFUSED, TENANT, NOW.minus(1, ChronoUnit.HOURS));
        gaps.noteDropped(AuditGapTracker.Reason.ANSWER_REFUSED, TENANT, NOW.minus(3, ChronoUnit.DAYS));
        gaps.noteDropped(AuditGapTracker.Reason.SAVE_FAILED, null, NOW.minus(10, ChronoUnit.MINUTES));
        gaps.noteDropped(AuditGapTracker.Reason.STEP_REFUSED, "other", NOW.minusSeconds(30));
        gaps.noteDropped(AuditGapTracker.Reason.QUEUE_FULL, TENANT, NOW.minus(40, ChronoUnit.DAYS));
        RecordGapsController c = new RecordGapsController(gaps, Clock.fixed(NOW, ZoneOffset.UTC));

        ResponseEntity<?> r = c.view(signedIn(), null);
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        Map<String, Object> b = body(r);
        assertThat(b).containsEntry("days", 30).containsEntry("total", 4L).containsEntry("stepsRefused", 2L)
                .containsEntry("answersRefused", 1L).containsEntry("otherRecordsLost", 1L)
                .containsEntry("lastAt", NOW.minus(10, ChronoUnit.MINUTES).toString())
                .containsEntry("notYetStored", 6L);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> byReason = (List<Map<String, Object>>) b.get("byReason");
        assertThat(byReason).extracting(m -> m.get("reason"), m -> m.get("count")).containsExactlyInAnyOrder(
                org.assertj.core.groups.Tuple.tuple("SAVE_FAILED", 1L),
                org.assertj.core.groups.Tuple.tuple("STEP_REFUSED", 2L),
                org.assertj.core.groups.Tuple.tuple("ANSWER_REFUSED", 1L));
        assertThat(byReason).allSatisfy(m -> assertThat((String) m.get("label")).isNotBlank()
                .doesNotContain("_").doesNotContain("audit_").doesNotContain("—"));
        assertThat(String.valueOf(b.get("note"))).doesNotContain("—").doesNotContain("audit_write_gap");
    }

    @Test
    @DisplayName("nothing lost: zero, and a note that says every record was saved; the window is 1 to 366 days")
    void nothingLostAndWindow() {
        AuditGapTracker gaps = new AuditGapTracker();
        RecordGapsController c = new RecordGapsController(gaps, Clock.fixed(NOW, ZoneOffset.UTC));
        Map<String, Object> b = body(c.view(signedIn(), 7));
        assertThat(b).containsEntry("total", 0L).containsEntry("days", 7).containsEntry("lastAt", null);
        assertThat(String.valueOf(b.get("note"))).contains("was saved");
        assertThat(body(c.view(signedIn(), 0))).containsEntry("days", 1);
        assertThat(body(c.view(signedIn(), 9999))).containsEntry("days", 366);
    }

    @Test
    @DisplayName("every reason has its plain label")
    void labels() {
        assertThat(RecordGapsController.LABELS).containsOnlyKeys(AuditGapTracker.Reason.values());
    }
}
