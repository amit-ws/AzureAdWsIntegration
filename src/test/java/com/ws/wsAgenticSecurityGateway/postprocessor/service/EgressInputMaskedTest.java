package com.ws.wsAgenticSecurityGateway.postprocessor.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.common.crypto.KnownSecrets;
import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.EgressClassifier;
import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.RulePolicy;
import com.ws.wsAgenticSecurityGateway.postprocessor.model.EgressContext;
import com.ws.wsAgenticSecurityGateway.postprocessor.dto.ClassificationView;
import com.ws.wsAgenticSecurityGateway.postprocessor.entity.GatewayResponseClassificationEntity;
import com.ws.wsAgenticSecurityGateway.postprocessor.repository.GatewayResponseClassificationRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The classifier reads a configured tool-server credential as the marker, live and on reprocess (M2, NEW-4), so the
 * two give the same categories, detectors and volume for the same reply.
 */
class EgressInputMaskedTest {

    private static final String KEY = "Eg-InputKey-13579";

    @AfterEach
    void clear() {
        KnownSecrets.forgetAllForTests();
        TenantContext.clear();
    }

    @Test
    @DisplayName("live classification and reprocess of the same reply holding a known value agree")
    void liveAndReprocessAgree() throws Exception {
        KnownSecrets.learn("https://www.alphavantage.co/mcp?apikey=" + KEY, Map.of(), null);
        String reply = "{\"Information\":\"We have detected your API key as " + KEY + " and our limit is 25 per day.\"}";
        ClassifierRuleService rules = mock(ClassifierRuleService.class);
        when(rules.policyFor(anyString())).thenReturn(RulePolicy.empty());
        EgressClassifier classifier = new EgressClassifier();

        GatewayResponseClassificationRepository liveRows = mock(GatewayResponseClassificationRepository.class);
        new EgressClassificationService(classifier, liveRows, rules).classifyAsync(
                new EgressContext("t1", "C-live", null, null, "MCP", "TOOL", "GLOBAL_QUOTE", "alpha", "advisor",
                        null, "SERVER", null, null, "HUMAN", "u1", "alice", true), reply);
        ArgumentCaptor<GatewayResponseClassificationEntity> live = ArgumentCaptor.forClass(GatewayResponseClassificationEntity.class);
        verify(liveRows).save(live.capture());

        TenantContext.set("t1");
        GatewayResponseClassificationRepository reRows = mock(GatewayResponseClassificationRepository.class);
        GatewayAuditLogRepository audits = mock(GatewayAuditLogRepository.class);
        GatewayAuditLog stored = new GatewayAuditLog();
        stored.setEventType(AuditEventType.CLIENT_TOOL_INVOCATION);
        // A tool record as the gateway stores it (its answer's blocks), holding the value unmasked as records did
        // before masking existed.
        ObjectMapper json = new ObjectMapper();
        stored.setResponsePayload(json.createObjectNode().set("content",
                json.valueToTree(List.of(Map.of("type", "text", "text", reply)))));
        when(audits.findByCorrelationIdAndWsTenantName("C-re", "t1")).thenReturn(List.of(stored));
        when(reRows.findByWsTenantNameAndCorrelationId("t1", "C-re")).thenReturn(List.of(
                GatewayResponseClassificationEntity.builder().wsTenantName("t1").correlationId("C-re").sensitivity("PUBLIC").build()));
        when(reRows.save(any())).thenAnswer(inv -> inv.getArgument(0));
        ClassificationView again = new PostProcessorReprocessService(reRows, audits, classifier, rules).reprocess("C-re");

        assertThat(live.getValue().getDataCategories()).contains("SECRET");
        assertThat(live.getValue().getDetectors()).containsKey("known_credential");
        assertThat(again.dataCategories()).containsExactlyInAnyOrderElementsOf(live.getValue().getDataCategories());
        assertThat(again.detectors()).isEqualTo(live.getValue().getDetectors());
        assertThat(again.sensitivity()).isEqualTo(live.getValue().getSensitivity());
        assertThat(again.volumeBytes()).isEqualTo(live.getValue().getVolumeBytes());
    }
}
