package com.ws.wsAgenticSecurityGateway.postprocessor.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.EgressClassifier;
import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.RulePolicy;
import com.ws.wsAgenticSecurityGateway.postprocessor.dto.ClassificationView;
import com.ws.wsAgenticSecurityGateway.postprocessor.entity.GatewayResponseClassificationEntity;
import com.ws.wsAgenticSecurityGateway.postprocessor.repository.GatewayResponseClassificationRepository;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.result.McpResultText;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Pins reprocess: it re-classifies from the retained raw (audit {@code response_payload}) with the current rules,
 * updates the existing row, and refuses cleanly when no raw was retained.
 */
class PostProcessorReprocessServiceTest {

    private final GatewayResponseClassificationRepository classRepo = mock(GatewayResponseClassificationRepository.class);
    private final GatewayAuditLogRepository auditRepo = mock(GatewayAuditLogRepository.class);
    private final ClassifierRuleService ruleService = mock(ClassifierRuleService.class);
    private final EgressClassifier classifier = new EgressClassifier();

    private final PostProcessorReprocessService svc =
            new PostProcessorReprocessService(classRepo, auditRepo, classifier, ruleService);

    private final ObjectMapper mapper = new ObjectMapper();

    @BeforeEach
    void setUp() {
        TenantContext.set("t1");
        when(ruleService.policyFor(anyString())).thenReturn(RulePolicy.empty());
        when(classRepo.save(any())).thenAnswer(inv -> inv.getArgument(0));
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    void reprocess_reclassifiesExistingRow_fromRetainedRaw() throws Exception {
        // With the tool-invocation event under the caller's tenant (as it should be), reprocess finds the retained
        // response and re-classifies it against the current rules.
        GatewayAuditLog audit = new GatewayAuditLog();
        audit.setEventType(AuditEventType.CLIENT_TOOL_INVOCATION);
        audit.setResponsePayload(mapper.readTree(
                "{\"content\":[{\"type\":\"text\",\"text\":\"employee record SSN 123-45-6789\"}]}"));
        when(auditRepo.findByCorrelationIdAndWsTenantName("C1", "t1")).thenReturn(List.of(audit));

        GatewayResponseClassificationEntity existing = GatewayResponseClassificationEntity.builder()
                .wsTenantName("t1").correlationId("C1").sensitivity("PUBLIC").build();
        when(classRepo.findByWsTenantNameAndCorrelationId("t1", "C1")).thenReturn(List.of(existing));

        ClassificationView v = svc.reprocess("C1");

        assertThat(v.sensitivity()).isEqualTo("RESTRICTED");
        assertThat(v.dataCategories()).contains("PII");
        assertThat(v.detectors()).containsKey("ssn");
    }

    @Test
    void reprocess_noRetainedRaw_isRefusedCleanly() {
        when(auditRepo.findByCorrelationIdAndWsTenantName("C2", "t1")).thenReturn(List.of());
        assertThatThrownBy(() -> svc.reprocess("C2"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("No retained response");
    }

    @Test
    void reprocess_ignoresNonCapabilityPayloads_likeStsToken() throws Exception {
        // The STS-token / PDP-decision payloads share the correlation and would look classifiable — they must be
        // ignored so we never classify a token or a policy decision instead of the tool response.
        GatewayAuditLog sts = new GatewayAuditLog();
        sts.setEventType(AuditEventType.STS_TOKEN_MINTED);
        sts.setResponsePayload(mapper.readTree("\"minted token for holder with SSN 123-45-6789\""));
        when(auditRepo.findByCorrelationIdAndWsTenantName("C3", "t1")).thenReturn(List.of(sts));

        assertThatThrownBy(() -> svc.reprocess("C3"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("No retained response");
    }

    @Test
    void reprocess_reclassifiesSkillResponse_fromOrchestrationMarker() throws Exception {
        // A2A skills have no client-service layer that persists their response; the body is retained on the shared
        // ORCHESTRATION_RESPONSE_RETURNED marker (skills only). Reprocess must now find and classify it.
        GatewayAuditLog skill = new GatewayAuditLog();
        skill.setEventType(AuditEventType.ORCHESTRATION_RESPONSE_RETURNED);
        skill.setCapabilityType("SKILL");
        skill.setResponsePayload(mapper.readTree("{\"content\":\"advisor note: client SSN 123-45-6789\"}"));
        when(auditRepo.findByCorrelationIdAndWsTenantName("C4", "t1")).thenReturn(List.of(skill));
        when(classRepo.findByWsTenantNameAndCorrelationId("t1", "C4")).thenReturn(List.of());

        ClassificationView v = svc.reprocess("C4");

        assertThat(v.sensitivity()).isEqualTo("RESTRICTED");
        assertThat(v.detectors()).containsKey("ssn");
    }

    @Test
    void reprocess_reclassifiesPromptResponse_fromOrchestrationMarker() throws Exception {
        // MCP getPrompt has no client-service layer either; the prompt body is retained on the same
        // ORCHESTRATION_RESPONSE_RETURNED marker (prompts only, like skills). Reprocess must find and classify it.
        GatewayAuditLog prompt = new GatewayAuditLog();
        prompt.setEventType(AuditEventType.ORCHESTRATION_RESPONSE_RETURNED);
        prompt.setCapabilityType("PROMPT");
        prompt.setResponsePayload(mapper.readTree("{\"content\":\"template greeting for SSN 123-45-6789\"}"));
        when(auditRepo.findByCorrelationIdAndWsTenantName("C6", "t1")).thenReturn(List.of(prompt));
        when(classRepo.findByWsTenantNameAndCorrelationId("t1", "C6")).thenReturn(List.of());

        ClassificationView v = svc.reprocess("C6");

        assertThat(v.sensitivity()).isEqualTo("RESTRICTED");
        assertThat(v.detectors()).containsKey("ssn");
    }

    @Test
    void reprocess_toolCorrelation_skipsPayloadFreeOrchestrationMarker() throws Exception {
        // A tool correlation now also carries an ORCHESTRATION_RESPONSE_RETURNED marker, but that marker is
        // payload-free for tools (bodies are written there only for skills). Reprocess must skip past the marker and
        // resolve the tool's own CLIENT_TOOL_INVOCATION body — never mis-skip it as "no retained response".
        GatewayAuditLog marker = new GatewayAuditLog();
        marker.setEventType(AuditEventType.ORCHESTRATION_RESPONSE_RETURNED);
        marker.setCapabilityType("TOOL"); // no responsePayload → payload-free
        GatewayAuditLog tool = new GatewayAuditLog();
        tool.setEventType(AuditEventType.CLIENT_TOOL_INVOCATION);
        // A record stored before blocks kept their kind: read by its shape.
        tool.setResponsePayload(mapper.readTree("{\"content\":[{\"text\":\"employee record SSN 123-45-6789\"}]}"));
        // Marker listed first, so the loop must correctly step over it to reach the tool body.
        when(auditRepo.findByCorrelationIdAndWsTenantName("C5", "t1")).thenReturn(List.of(marker, tool));
        when(classRepo.findByWsTenantNameAndCorrelationId("t1", "C5")).thenReturn(List.of());

        ClassificationView v = svc.reprocess("C5");

        assertThat(v.sensitivity()).isEqualTo("RESTRICTED");
        assertThat(v.detectors()).containsKey("ssn");
    }

    @Test
    void reprocess_readsTheRecordAsTheLiveCheckDid() throws Exception {
        // M2 Stage 6: the re-run reads the same text the live check read (McpResultText), never the record's JSON. Here
        // the only sensitive value is in a structured part the text doesn't carry, and the volume is the text's.
        String text = "Order book for ACME";
        Map<String, Object> structured = Map.of("holder", "SSN 123-45-6789");
        GatewayAuditLog tool = new GatewayAuditLog();
        tool.setEventType(AuditEventType.CLIENT_TOOL_INVOCATION);
        tool.setResponsePayload(mapper.readTree("{\"content\":[{\"type\":\"text\",\"text\":\"" + text + "\"}],"
                + "\"structuredContent\":{\"holder\":\"SSN 123-45-6789\"},\"isError\":true}"));
        when(auditRepo.findByCorrelationIdAndWsTenantName("C7", "t1")).thenReturn(List.of(tool));
        when(classRepo.findByWsTenantNameAndCorrelationId("t1", "C7")).thenReturn(List.of());

        ClassificationView v = svc.reprocess("C7");

        String live = McpResultText.live(List.of(new McpSchema.TextContent(text)), structured);
        assertThat(v.sensitivity()).isEqualTo("RESTRICTED");
        assertThat(v.detectors()).containsKey("ssn");
        assertThat(v.volumeBytes()).isEqualTo((long) live.getBytes(java.nio.charset.StandardCharsets.UTF_8).length);
    }
}
