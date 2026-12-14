package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.LocalDateTime;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * A skill's returned-call record (M2 Stage 8): when the other agent didn't finish the task, the record says so, so the
 * run report can name it; the record stays a success, because the call came back.
 */
class GatewayAuditSkillReplyTest {

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, mock(PdpAuditLogRepository.class));

    private GatewayAuditLog saved() {
        ArgumentCaptor<GatewayAuditLog> row = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository, atLeastOnce()).save(row.capture());
        return row.getValue();
    }

    @Test
    @DisplayName("the other agent didn't finish: the reply and the mark are kept; the record is still a success")
    void otherAgentDidNotFinish() {
        audit.auditOrchestrationCallForwarded("c1", "s1", "market-data", "quote", 3L, "r1", "advisor",
                LocalDateTime.now(), 2, "SKILL", "The other agent needs more information and did not finish.", true);
        GatewayAuditLog row = saved();
        assertThat(row.getStatus()).isEqualTo(AuditStatus.SUCCESS);
        assertThat(row.getResponsePayload().path("content").asText())
                .isEqualTo("The other agent needs more information and did not finish.");
        assertThat(row.getResponsePayload().path("downstreamFailed").asBoolean()).isTrue();
    }

    @Test
    @DisplayName("the mark alone is kept when no text came back")
    void markWithoutText() {
        audit.auditOrchestrationCallForwarded("c2", "s2", "market-data", "quote", 3L, "r2", "advisor",
                LocalDateTime.now(), 2, "SKILL", "", true);
        assertThat(saved().getResponsePayload().toString()).isEqualTo("{\"downstreamFailed\":true}");
    }

    @Test
    @DisplayName("a finished reply, and the older call without the mark, store exactly what they stored before")
    void finishedReplyUnchanged() {
        audit.auditOrchestrationCallForwarded("c3", "s3", "market-data", "quote", 3L, "r3", "advisor",
                LocalDateTime.now(), 2, "SKILL", "AAPL 200.10", false);
        assertThat(saved().getResponsePayload().toString()).isEqualTo("{\"content\":\"AAPL 200.10\"}");
        audit.auditOrchestrationCallForwarded("c4", "s4", "github", "create_issue", 3L, "r4", "advisor",
                LocalDateTime.now(), 2, "TOOL", null);
        assertThat(saved().getResponsePayload()).isNull();
    }
}
