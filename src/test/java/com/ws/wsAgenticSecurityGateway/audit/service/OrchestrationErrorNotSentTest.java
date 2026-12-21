package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.MDC;

import java.time.LocalDateTime;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * A call the gateway knows never left it says so on its error record (found in build order step 69's live check): a
 * call to a server that couldn't be reached left a failed tool-call record, and a run's report read it as sent. The
 * error record now carries {"sent": false} for such a call, and nothing for any other error.
 */
class OrchestrationErrorNotSentTest {

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, mock(PdpAuditLogRepository.class));

    @AfterEach
    void clear() {
        MDC.clear();
    }

    private GatewayAuditLog saved() {
        ArgumentCaptor<GatewayAuditLog> row = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(row.capture());
        return row.getValue();
    }

    @Test
    @DisplayName("a call that never left: its error record says it wasn't sent")
    void notSentIsMarked() {
        audit.auditOrchestrationError("corr-1", "s-1", "alphavantage", "alphavantage_GLOBAL_QUOTE",
                GatewayErrorCode.SERVER_UNAVAILABLE, "Nothing was sent to server 'alphavantage'", "r-1", "advisor",
                LocalDateTime.now(), 9, true);
        GatewayAuditLog row = saved();
        assertThat(row.getEventType()).isEqualTo(AuditEventType.ORCHESTRATION_ERROR);
        assertThat(row.getErrorCode()).isEqualTo(GatewayErrorCode.SERVER_UNAVAILABLE.getCode());
        assertThat(row.getResponsePayload()).isNotNull();
        assertThat(row.getResponsePayload().toString()).isEqualTo("{\"sent\":false}");
    }

    @Test
    @DisplayName("any other error: no mark, by either form of the call")
    void otherErrorsCarryNoMark() {
        audit.auditOrchestrationError("corr-2", "s-1", "alphavantage", "alphavantage_GLOBAL_QUOTE",
                GatewayErrorCode.ORCHESTRATION_FAILURE, "timeout", "r-2", "advisor", LocalDateTime.now(), 9, false);
        assertThat(saved().getResponsePayload()).as("it may have run: no mark").isNull();
    }

    @Test
    @DisplayName("the older form of the call writes no mark")
    void olderFormCarriesNoMark() {
        audit.auditOrchestrationError("corr-3", "s-1", "alphavantage", "alphavantage_GLOBAL_QUOTE",
                GatewayErrorCode.ORCHESTRATION_FAILURE, "timeout", "r-3", "advisor", LocalDateTime.now(), 9);
        assertThat(saved().getResponsePayload()).isNull();
    }
}
