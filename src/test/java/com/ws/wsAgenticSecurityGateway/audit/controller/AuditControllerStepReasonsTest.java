package com.ws.wsAgenticSecurityGateway.audit.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditQueryService;
import com.ws.wsAgenticSecurityGateway.intent.service.AuditStepReasons;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The Audit page's trace read carries each step's words (build order step 53): the route puts them on the trace's rows
 * before answering, and they reach the page as the row's own field, never stored.
 */
class AuditControllerStepReasonsTest {

    @Test
    @DisplayName("a trace is answered with each step's words, as the person's screens say them")
    void traceCarriesTheWords() throws Exception {
        AuditQueryService query = mock(AuditQueryService.class);
        AuditStepReasons reasons = mock(AuditStepReasons.class);
        GatewayAuditLog decision = new GatewayAuditLog();
        decision.setEventType(AuditEventType.PDP_DECISION_RENDERED);
        decision.setCorrelationId("c1");
        List<GatewayAuditLog> rows = List.of(decision);
        when(query.getTraceChain("t1")).thenReturn(rows);
        doAnswer(inv -> {
            List<GatewayAuditLog> filled = inv.getArgument(0);
            filled.get(0).setStepReason(Map.of("text", "an access rule blocked it", "code", "RULE_BLOCKED",
                    "kind", "ACCESS"));
            return null;
        }).when(reasons).fill(anyList());

        ResponseEntity<List<GatewayAuditLog>> answer = new AuditController(query, reasons).getByTraceId("t1");

        verify(reasons).fill(rows);
        JsonNode json = new ObjectMapper().findAndRegisterModules().valueToTree(answer.getBody());
        assertThat(json.get(0).path("stepReason").path("text").asText()).isEqualTo("an access rule blocked it");
        assertThat(json.get(0).path("stepReason").path("code").asText()).isEqualTo("RULE_BLOCKED");
        assertThat(json.get(0).path("stepReason").path("kind").asText()).isEqualTo("ACCESS");
    }

    @Test
    @DisplayName("a row with no words of its own carries no field for them")
    void noWordsNoField() throws Exception {
        GatewayAuditLog row = new GatewayAuditLog();
        row.setEventType(AuditEventType.STS_TOKEN_MINTED);
        JsonNode json = new ObjectMapper().findAndRegisterModules().valueToTree(row);
        assertThat(json.has("stepReason")).isFalse();
    }
}
