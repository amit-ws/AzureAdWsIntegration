package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.wsAgenticSecurityGateway.audit.evidence.EvidenceKeyService;
import com.ws.wsAgenticSecurityGateway.audit.evidence.MemoryEvidenceKeys;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordChain;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunEntity;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Checking a saved run report file on the runs page (build order step 57): the file is the body; the answer is in plain
 * words; each check is recorded, under the run when the run is one of the tenant's.
 */
class RunReportFileCheckTest {

    private static final String TENANT = "acme";
    private static final UUID RUN = UUID.fromString("5f0c2a64-0000-4000-8000-000000000001");

    private final MemoryEvidenceKeys store = new MemoryEvidenceKeys();
    private final EvidenceKeyService keys = store.service(TestCrypto.crypto(), Clock.systemUTC());
    private final RecordChain chain = mock(RecordChain.class);
    private final SignedReportFiles files = new SignedReportFiles(keys, chain);
    private final RunReportService reports = mock(RunReportService.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final RunReportController controller = new RunReportController(reports, audit, files, Clock.systemUTC());

    private static MockHttpServletRequest signedIn(byte[] body) {
        MockHttpServletRequest r = new MockHttpServletRequest("POST", "/api/admin/intent/runs/check-file");
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "gw-admin", TENANT));
        r.setContent(body);
        return r;
    }

    private byte[] saved() {
        Map<String, Object> file = new LinkedHashMap<>();
        file.put("format", RunReportService.FORMAT);
        file.put("saved", Map.of("run", RUN.toString(), "tenant", TENANT, "savedBy", "gw-admin",
                "savedAt", "2026-12-20T10:00:00Z"));
        file.put("steps", List.of());
        return files.sign(TENANT, file, "gw-admin").bytes();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> body(ResponseEntity<?> r) {
        return (Map<String, Object>) r.getBody();
    }

    @Test
    @DisplayName("signed in only; an empty body or one over 16 MB isn't read")
    void refusedBeforeReading() {
        MockHttpServletRequest anonymous = new MockHttpServletRequest("POST", "/x");
        anonymous.setContent(saved());
        assertThat(controller.checkFile(anonymous, null).getStatusCode().value()).isEqualTo(401);
        ResponseEntity<?> empty = controller.checkFile(signedIn(new byte[0]), null);
        assertThat(empty.getStatusCode().value()).isEqualTo(400);
        assertThat(body(empty).get("error")).isEqualTo(RunTexts.FILE_NOT_READ);
        ResponseEntity<?> large = controller.checkFile(signedIn(new byte[SignedReportFiles.MAX_FILE_BYTES + 1]), null);
        assertThat(large.getStatusCode().value()).isEqualTo(413);
        assertThat(body(large).get("error")).isEqualTo(RunTexts.FILE_TOO_LARGE);
        verify(audit, never()).auditRunReportChecked(any(), any(), any(), any(), any(), any(), anyBoolean());
    }

    @Test
    @DisplayName("a file as saved: ok, in plain words, recorded under its run (one of the tenant's)")
    void asSaved() {
        when(reports.find(TENANT, RUN)).thenReturn(Optional.of(new IntentRunEntity()));
        ResponseEntity<?> r = controller.checkFile(signedIn(saved()), "req-7");
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        Map<String, Object> b = body(r);
        assertThat(b.get("ok")).isEqualTo(true);
        assertThat(b.get("file")).isEqualTo("AS_SAVED");
        assertThat(b.get("run")).isEqualTo(RUN.toString());
        assertThat(b.get("words")).asString().startsWith("This file is exactly as the gateway saved it");
        ArgumentCaptor<Map<String, Object>> found = ArgumentCaptor.forClass(Map.class);
        verify(audit).auditRunReportChecked(eq(TENANT), eq(RUN), eq("sub-1"), eq("gw-admin"), eq("req-7"),
                found.capture(), eq(true));
        assertThat(found.getValue()).doesNotContainKey("words").containsEntry("file", "AS_SAVED");
    }

    @Test
    @DisplayName("a changed file: not ok, said plainly, recorded as failed; a run that isn't the tenant's isn't named "
            + "in the record")
    void changed() {
        when(reports.find(TENANT, RUN)).thenReturn(Optional.empty());
        String text = new String(saved(), StandardCharsets.UTF_8).replace("\"gw-admin\"", "\"someone\"");
        Map<String, Object> b = body(controller.checkFile(signedIn(text.getBytes(StandardCharsets.UTF_8)), null));
        assertThat(b.get("ok")).isEqualTo(false);
        assertThat(b.get("file")).isEqualTo("CHANGED");
        assertThat(b.get("words")).asString().contains("was changed after the gateway saved it");
        verify(audit).auditRunReportChecked(eq(TENANT), isNull(), eq("sub-1"), eq("gw-admin"), any(), any(),
                eq(false));
    }
}
