package com.ws.wsAgenticSecurityGateway.audit.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordsCheckService;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordsCheckService.Problem;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.LocalDateTime;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Check records for a gateway admin (build order step 57): plain words, the check recorded, never a table's name. */
class RecordsCheckControllerTest {

    private static final String TENANT = "acme";
    private final RecordsCheckService checks = mock(RecordsCheckService.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final RecordsCheckController controller = new RecordsCheckController(checks, audit);

    private static MockHttpServletRequest signedIn() {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "gw-admin", TENANT));
        return r;
    }

    private static Map<Problem, Long> counts(Object... kindAndCount) {
        Map<Problem, Long> m = new EnumMap<>(Problem.class);
        for (Problem p : Problem.values()) {
            m.put(p, 0L);
        }
        for (int i = 0; i < kindAndCount.length; i += 2) {
            m.put((Problem) kindAndCount[i], ((Number) kindAndCount[i + 1]).longValue());
        }
        return m;
    }

    private static RecordsCheckService.Result result(long from, long to, Long next, Map<Problem, Long> counts,
                                                     List<RecordsCheckService.Finding> findings) {
        return new RecordsCheckService.Result(TENANT, true, LocalDateTime.parse("2026-12-20T04:00:00"), 120,
                LocalDateTime.parse("2026-12-20T10:00:00"), from, to, to - from + 1, next, counts, findings, 7);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> body(ResponseEntity<?> r) {
        return (Map<String, Object>) r.getBody();
    }

    @Test
    @DisplayName("only a signed-in admin can check, and only their own tenant's records")
    void signedInOnly() {
        assertThat(controller.check(new MockHttpServletRequest(), null, null).getStatusCode().value()).isEqualTo(401);
        verify(checks, never()).check(any(), anyLong());
        when(checks.check(TENANT, 1)).thenReturn(result(1, 120, null, counts(), List.of()));
        assertThat(controller.check(signedIn(), -5L, null).getStatusCode().value()).isEqualTo(200);
        verify(checks).check(TENANT, 1);
    }

    @Test
    @DisplayName("all clean: one sentence says so; the check is recorded with what it covered")
    void clean() {
        when(checks.check(TENANT, 1)).thenReturn(result(1, 120, null, counts(), List.of()));
        ResponseEntity<?> r = controller.check(signedIn(), null, "req-1");
        Map<String, Object> b = body(r);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(b.get("clean")).isEqualTo(true);
        assertThat(b.get("summary")).isEqualTo("All 120 records in the chain check out, and so do the statuses of 7 "
                + "requests and their answers about values to add.");
        assertThat(b.get("since")).isEqualTo("2026-12-20T04:00:00Z");
        assertThat((List<?>) b.get("byKind")).isEmpty();
        ArgumentCaptor<Map<String, Object>> found = ArgumentCaptor.forClass(Map.class);
        verify(audit).auditRecordsChecked(eq(TENANT), eq("sub-1"), eq("gw-admin"), eq("req-1"), found.capture(),
                eq(true), eq(0L));
        assertThat(found.getValue()).containsEntry("entries", 120L).containsEntry("complete", true)
                .containsEntry("requests", 7L).containsEntry("problems", 0L);
    }

    @Test
    @DisplayName("problems: counted by kind in plain words, each finding with its place, record and words; the record "
            + "of the check counts them by kind")
    void problems() throws Exception {
        UUID record = UUID.randomUUID();
        when(checks.check(TENANT, 1)).thenReturn(result(1, 120, null, counts(Problem.CHANGED, 1, Problem.ADDED, 3),
                List.of(new RecordsCheckService.Finding(Problem.CHANGED, 12L, "A decision", record,
                        "2026-12-20T09:00:00.000000", "A decision from 2026-12-20 09:00:00 was changed after it was "
                        + "written."))));
        Map<String, Object> b = body(controller.check(signedIn(), 1L, "bad id with spaces"));
        assertThat(b.get("clean")).isEqualTo(false);
        assertThat(b.get("problems")).isEqualTo(4L);
        assertThat(b.get("summary")).isEqualTo("4 problems found.");
        assertThat(b.get("moreFindings")).isEqualTo(3L);
        assertThat((List<Map<String, Object>>) b.get("byKind")).extracting(m -> m.get("label"))
                .containsExactly("Records changed after they were written", "Records not in the chain");
        assertThat((List<Map<String, Object>>) b.get("findings")).singleElement().satisfies(f -> {
            assertThat(f.get("entry")).isEqualTo(12L);
            assertThat(f.get("record")).isEqualTo(record.toString());
            assertThat(f.get("kind")).isEqualTo("CHANGED");
        });
        String json = new ObjectMapper().writeValueAsString(b);
        assertThat(json).doesNotContain("pdp_audit_log").doesNotContain("gateway_audit_log")
                .doesNotContain("audit_chain").doesNotContain("intent_task");
        ArgumentCaptor<Map<String, Object>> found = ArgumentCaptor.forClass(Map.class);
        ArgumentCaptor<String> requestId = ArgumentCaptor.forClass(String.class);
        verify(audit).auditRecordsChecked(eq(TENANT), eq("sub-1"), eq("gw-admin"), requestId.capture(),
                found.capture(), eq(false), eq(4L));
        assertThat(requestId.getValue()).matches("[0-9a-f-]{36}");
        assertThat((Map<String, Long>) found.getValue().get("byKind")).containsOnlyKeys("CHANGED", "ADDED");
    }

    @Test
    @DisplayName("a long chain: the answer says where the next part starts, and the summary asks for the rest")
    void parts() {
        when(checks.check(TENANT, 1)).thenReturn(result(1, 200_000, 200_001L, counts(), List.of()));
        Map<String, Object> b = body(controller.check(signedIn(), null, null));
        assertThat(b.get("next")).isEqualTo(200_001L);
        assertThat(b.get("summary")).isEqualTo("Records 1 to 200000 check out. Check the rest to finish.");
        verify(audit).auditRecordsChecked(eq(TENANT), any(), any(), any(),
                org.mockito.ArgumentMatchers.argThat(m -> Boolean.FALSE.equals(m.get("complete"))), anyBoolean(),
                anyLong());
    }

    @Test
    @DisplayName("a chain not started yet says so; a check that fails says it couldn't check, and isn't recorded")
    void notStartedAndFailed() {
        when(checks.check(TENANT, 1)).thenReturn(new RecordsCheckService.Result(TENANT, false, null, 0, null, 0, 0, 0,
                null, counts(), List.of(), 0));
        assertThat(body(controller.check(signedIn(), null, null)).get("summary"))
                .isEqualTo("No decision or approval record has been chained yet: the chain starts with the next one.");
        when(checks.check(TENANT, 1)).thenThrow(new IllegalStateException("database down"));
        ResponseEntity<?> r = controller.check(signedIn(), null, null);
        assertThat(r.getStatusCode().value()).isEqualTo(503);
        assertThat(body(r).get("error")).isEqualTo(RecordsCheckController.NOT_CHECKED);
        verify(audit).auditRecordsChecked(any(), any(), any(), any(), any(), anyBoolean(), anyLong());
    }
}
