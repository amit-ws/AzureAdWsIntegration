package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.MDC;

import java.time.LocalDateTime;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;

/**
 * Build order step 23: the record of a stopped request keeps what stopped it and, for a limit, the number in force when
 * it stopped (a limit can be changed later, so the number read back must be the one that applied); its line says the
 * same in plain words. A stop by a limit is a warning, any other stop is information.
 */
class GatewayAuditServiceTaskStoppedTest {

    private static final String TENANT = "amitdev.local";
    private static final UUID TASK = UUID.fromString("11111111-2222-4333-8444-555555555555");
    private static final UUID RUN = UUID.fromString("00000000-0000-4000-8000-000000000001");

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, mock(PdpAuditLogRepository.class));

    @AfterEach
    void clear() {
        MDC.clear();
    }

    private GatewayAuditLog stopped(String code, Integer limit) {
        reset(repository);
        audit.auditIntentTaskStopped(TENANT, TASK, code, limit, new RunStamp(RUN, "ON"),
                LocalDateTime.parse("2026-12-14T08:00:00"));
        ArgumentCaptor<GatewayAuditLog> row = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(row.capture());
        return row.getValue();
    }

    @Test
    @DisplayName("a limit's stop keeps the limit in force and says it, as a warning, on the run that stopped")
    void limitStop() {
        GatewayAuditLog r = stopped(TaskStore.STOP_LOOP, 5);
        assertThat(r.getEventType()).isEqualTo(AuditEventType.INTENT_TASK_STOPPED);
        assertThat(r.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(r.getRunId()).isEqualTo(RUN);
        assertThat(r.getWsTenantName()).isEqualTo(TENANT);
        assertThat(r.getRequestPayload().toString())
                .isEqualTo("{\"taskId\":\"" + TASK + "\",\"why\":\"loop\",\"limit\":5}");
        assertThat(r.getComment()).isEqualTo("The request was stopped: the same call was tried more than 5 times");

        r = stopped(TaskStore.STOP_REFUSALS, 50);
        assertThat(r.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(r.getRequestPayload().path("limit").asInt()).isEqualTo(50);
        assertThat(r.getComment()).isEqualTo("The request was stopped: 50 of its steps were refused");
    }

    @Test
    @DisplayName("any other stop keeps no limit and is information")
    void otherStops() {
        GatewayAuditLog r = stopped(TaskStore.STOP_PERSON, null);
        assertThat(r.getSeverity()).isEqualTo(AuditSeverity.INFO);
        assertThat(r.getRequestPayload().has("limit")).isFalse();
        assertThat(r.getComment()).isEqualTo("The request was stopped by the person");

        r = stopped(TaskStore.STOP_INTENT_OFF, null);
        assertThat(r.getSeverity()).isEqualTo(AuditSeverity.INFO);
        assertThat(r.getRequestPayload().has("limit")).isFalse();
        assertThat(r.getComment())
                .isEqualTo("The request was stopped: one of its steps ran while task checks were off");

        r = stopped("something else", null);
        assertThat(r.getComment()).isEqualTo("The request was stopped");
    }

    @Test
    @DisplayName("step 13: an admin's End keeps the admin and their reason, names the admin in its line, and is a "
            + "warning on the request's run")
    void adminEnd() {
        reset(repository);
        audit.auditIntentTaskEndedByAdmin(TENANT, TASK, new RunStamp(RUN, null),
                LocalDateTime.parse("2026-12-19T08:00:00"), "admin.one", "Wrong account");
        ArgumentCaptor<GatewayAuditLog> row = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(row.capture());
        GatewayAuditLog r = row.getValue();
        assertThat(r.getEventType()).isEqualTo(AuditEventType.INTENT_TASK_STOPPED);
        assertThat(r.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(r.getRunId()).isEqualTo(RUN);
        assertThat(r.getWsTenantName()).isEqualTo(TENANT);
        assertThat(r.getRequestPayload().toString()).isEqualTo("{\"taskId\":\"" + TASK
                + "\",\"why\":\"ended by an administrator\",\"by\":\"admin.one\",\"reason\":\"Wrong account\"}");
        assertThat(r.getComment()).isEqualTo("The request was ended by an administrator (admin.one)");

        GatewayAuditLog person = stopped(TaskStore.STOP_PERSON, null);
        assertThat(person.getRequestPayload().has("by")).as("the person's own Stop names nobody else").isFalse();
        assertThat(person.getRequestPayload().has("reason")).isFalse();
    }
}
