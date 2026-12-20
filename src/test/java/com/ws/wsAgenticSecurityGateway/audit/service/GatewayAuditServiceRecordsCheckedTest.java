package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;

/**
 * Build order step 57: the records of a check of the record chain, of a check of a saved run report file, and of a
 * report-signing key made or rotated. Each says who did it and what was found, in plain words; a check that found
 * something is a warning. The two checks are decision-trail records, so they are chained themselves; a key rotation is
 * an operations record, like the encryption key's, and isn't.
 */
class GatewayAuditServiceRecordsCheckedTest {

    private static final String TENANT = "amitdev.local";
    private static final UUID RUN = UUID.fromString("00000000-0000-4000-8000-000000000001");

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final RecordChain chain = mock(RecordChain.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, mock(PdpAuditLogRepository.class));

    @BeforeEach
    void chained() {
        audit.setRecordChain(chain);
        doAnswer(inv -> {
            ((Runnable) inv.getArgument(1)).run();
            return null;
        }).when(chain).saveChained(any(), any(), any());
    }

    /** The row a chained writer saved, after checking it went through the tenant's chain. */
    private GatewayAuditLog chainedRow() {
        verify(chain).saveChained(eq(TENANT), any(), any());
        ArgumentCaptor<GatewayAuditLog> row = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).saveAndFlush(row.capture());
        GatewayAuditLog r = row.getValue();
        reset(repository, chain);
        chained();
        return r;
    }

    private static Map<String, Object> found(boolean complete, long problems) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("from", 1L);
        m.put("to", 1234L);
        m.put("entries", 1234L);
        m.put("complete", complete);
        m.put("requests", 56L);
        m.put("problems", problems);
        m.put("byKind", problems == 0 ? Map.of() : Map.of("CHANGED", problems));
        return m;
    }

    @Test
    @DisplayName("Check records: who checked and what was found; clean is information, problems a warning; chained")
    void recordsChecked() {
        audit.auditRecordsChecked(TENANT, "sub-1", "Gateway Admin", "req-1", found(true, 0), true, 0);
        GatewayAuditLog r = chainedRow();
        assertThat(r.getEventType()).isEqualTo(AuditEventType.INTENT_RECORDS_CHECKED);
        assertThat(r.getModule()).isEqualTo(AuditModule.INTENT);
        assertThat(r.getSeverity()).isEqualTo(AuditSeverity.INFO);
        assertThat(r.getWsTenantName()).isEqualTo(TENANT);
        assertThat(r.getUserIdentity()).isEqualTo("Gateway Admin");
        assertThat(r.getAuthIdentity()).isEqualTo("sub-1");
        assertThat(r.getRequestId()).isEqualTo("req-1");
        assertThat(r.getRunId()).isNull();
        assertThat(r.getRequestPayload().toString()).isEqualTo("{\"from\":1,\"to\":1234,\"entries\":1234,"
                + "\"complete\":true,\"requests\":56,\"problems\":0,\"byKind\":{}}");
        assertThat(r.getComment()).isEqualTo("Records checked: they check out");

        audit.auditRecordsChecked(TENANT, "sub-1", null, "req-2", found(false, 3), false, 3);
        r = chainedRow();
        assertThat(r.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(r.getUserIdentity()).isEqualTo("sub-1");
        assertThat(r.getRequestPayload().path("byKind").path("CHANGED").asLong()).isEqualTo(3);
        assertThat(r.getComment()).isEqualTo("Records checked: 3 problems found");

        audit.auditRecordsChecked(TENANT, "sub-1", "Gateway Admin", "req-3", found(true, 1), false, 1);
        assertThat(chainedRow().getComment()).isEqualTo("Records checked: 1 problem found");
    }

    @Test
    @DisplayName("a saved report file checked: filed under its run when it names one of the tenant's; a file that "
            + "doesn't check out is a warning; chained")
    void reportFileChecked() {
        Map<String, Object> ok = new LinkedHashMap<>();
        ok.put("ok", true);
        ok.put("file", "AS_SAVED");
        ok.put("records", "UNCHANGED");
        audit.auditRunReportChecked(TENANT, RUN, "sub-1", "Gateway Admin", "req-1", ok, true);
        GatewayAuditLog r = chainedRow();
        assertThat(r.getEventType()).isEqualTo(AuditEventType.INTENT_RUN_REPORT_CHECKED);
        assertThat(r.getSeverity()).isEqualTo(AuditSeverity.INFO);
        assertThat(r.getRunId()).isEqualTo(RUN);
        assertThat(r.getRequestPayload().toString())
                .isEqualTo("{\"ok\":true,\"file\":\"AS_SAVED\",\"records\":\"UNCHANGED\"}");
        assertThat(r.getComment()).isEqualTo("Saved run report file checked: it is as the gateway saved it");

        Map<String, Object> changed = Map.of("ok", false, "file", "CHANGED");
        audit.auditRunReportChecked(TENANT, null, "sub-1", "Gateway Admin", "req-2", changed, false);
        r = chainedRow();
        assertThat(r.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(r.getRunId()).isNull();
        assertThat(r.getComment()).isEqualTo("Saved run report file checked: it doesn't check out");
    }

    @Test
    @DisplayName("a report-signing key made or rotated: its own kind, never the encryption key's, a warning with who "
            + "and why; not chained")
    void signingKeyRotated() {
        audit.auditSigningKeyRotated(TENANT, "ek-20261220-new00001", "ek-20261201-old00001", "sub-1", "Gateway Admin",
                "suspected copy of the key", "req-1");
        ArgumentCaptor<GatewayAuditLog> row = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(row.capture());
        verify(chain, never()).saveChained(any(), any(), any());
        GatewayAuditLog r = row.getValue();
        assertThat(r.getEventType()).isEqualTo(AuditEventType.REPORT_SIGNING_KEY_ROTATED);
        assertThat(r.getModule()).isEqualTo(AuditModule.SYSTEM);
        assertThat(r.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(r.getCapabilityName()).isEqualTo("ek-20261220-new00001");
        assertThat(r.getRequestPayload().toString()).isEqualTo("{\"key\":\"report-signing\",\"newKeyId\":"
                + "\"ek-20261220-new00001\",\"retiredKeyId\":\"ek-20261201-old00001\",\"reason\":"
                + "\"suspected copy of the key\"}");
        assertThat(r.getComment()).isEqualTo("Report-signing key rotated: ek-20261220-new00001 now signs saved "
                + "reports; ek-20261201-old00001 is retired and still checks what it signed: suspected copy of the key");

        reset(repository);
        audit.auditSigningKeyRotated(TENANT, "ek-20261220-first001", null, "gateway", null,
                "The tenant's first report-signing key, made when a report was first saved", "req-2");
        verify(repository).save(row.capture());
        assertThat(row.getValue().getComment()).isEqualTo("Report-signing key ek-20261220-first001 made: The "
                + "tenant's first report-signing key, made when a report was first saved");
        assertThat(row.getValue().getRequestPayload().path("retiredKeyId").asText()).isEmpty();
    }
}
