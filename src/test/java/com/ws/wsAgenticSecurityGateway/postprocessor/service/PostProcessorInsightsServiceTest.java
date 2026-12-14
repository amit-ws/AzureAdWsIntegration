package com.ws.wsAgenticSecurityGateway.postprocessor.service;

import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.postprocessor.dto.CapabilityFingerprint;
import com.ws.wsAgenticSecurityGateway.postprocessor.dto.DriftSignal;
import com.ws.wsAgenticSecurityGateway.postprocessor.dto.InsightsReport;
import com.ws.wsAgenticSecurityGateway.postprocessor.dto.SharingEdge;
import com.ws.wsAgenticSecurityGateway.postprocessor.repository.GatewayResponseClassificationRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Pins the Insights pivot: fingerprint peak + sensitive-count aggregation, the sharing edge, and drift escalation
 * (recent sensitivity above the earlier baseline).
 */
class PostProcessorInsightsServiceTest {

    private final GatewayResponseClassificationRepository repo = mock(GatewayResponseClassificationRepository.class);
    private final PostProcessorInsightsService svc = new PostProcessorInsightsService(repo);

    @BeforeEach
    void setUp() {
        TenantContext.set("t1");
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    void insights_pivotsFingerprintsSharingAndDrift() {
        LocalDateTime now = LocalDateTime.of(2026, 8, 17, 12, 0);

        // One capability seen as PUBLIC ×5 and RESTRICTED ×2 → peak RESTRICTED, sensitiveCount 2, total 7.
        when(repo.capabilityProfileRows("t1")).thenReturn(List.of(
                new Object[]{"alphavantage", "NEWS_SENTIMENT", "TOOL", "MCP", "PUBLIC", 5L, now},
                new Object[]{"alphavantage", "NEWS_SENTIMENT", "TOOL", "MCP", "RESTRICTED", 2L, now}));

        // One edge news → advisor carrying CONFIDENTIAL ×3.
        when(repo.sharingEdgeRows("t1")).thenReturn(List.<Object[]>of(
                new Object[]{"news", "advisor", "CONFIDENTIAL", 3L, now}));

        // Drift: baseline was PUBLIC, recent window shows RESTRICTED → escalation.
        when(repo.driftRows(eq("t1"), any(LocalDateTime.class))).thenReturn(List.of(
                new Object[]{"alphavantage", "NEWS_SENTIMENT", "PUBLIC", Boolean.FALSE, 10L},
                new Object[]{"alphavantage", "NEWS_SENTIMENT", "RESTRICTED", Boolean.TRUE, 1L}));

        InsightsReport report = svc.insights();

        assertThat(report.fingerprints()).hasSize(1);
        CapabilityFingerprint fp = report.fingerprints().get(0);
        assertThat(fp.total()).isEqualTo(7);
        assertThat(fp.sensitiveCount()).isEqualTo(2);
        assertThat(fp.peakSensitivity()).isEqualTo("RESTRICTED");
        assertThat(fp.bySensitivity()).containsEntry("PUBLIC", 5L).containsEntry("RESTRICTED", 2L);

        assertThat(report.sharingEdges()).hasSize(1);
        SharingEdge edge = report.sharingEdges().get(0);
        assertThat(edge.producer()).isEqualTo("news");
        assertThat(edge.consumer()).isEqualTo("advisor");
        assertThat(edge.sensitiveCount()).isEqualTo(3);
        assertThat(edge.peakSensitivity()).isEqualTo("CONFIDENTIAL");

        assertThat(report.drift()).hasSize(1);
        DriftSignal drift = report.drift().get(0);
        assertThat(drift.capabilityName()).isEqualTo("NEWS_SENTIMENT");
        assertThat(drift.baselinePeak()).isEqualTo("PUBLIC");
        assertThat(drift.recentPeak()).isEqualTo("RESTRICTED");
        assertThat(drift.recentCount()).isEqualTo(1);
    }

    @Test
    void entitySensitivity_rollsUpPerAgentServerTool() {
        java.util.UUID agent = java.util.UUID.randomUUID();
        java.util.UUID server = java.util.UUID.randomUUID();

        // Agent: as consumer PUBLIC, as producer RESTRICTED → peak RESTRICTED.
        when(repo.consumerAgentSensitivity("t1")).thenReturn(List.<Object[]>of(
                new Object[]{agent, "PUBLIC", 3L}));
        when(repo.producerAgentSensitivity("t1")).thenReturn(List.<Object[]>of(
                new Object[]{agent, "RESTRICTED", 1L}));
        // Server: CONFIDENTIAL (by id + by name).
        when(repo.serverSensitivity("t1")).thenReturn(List.<Object[]>of(
                new Object[]{server, "alphavantage", "CONFIDENTIAL", 2L}));
        // One tool: INTERNAL.
        when(repo.serverCapabilitySensitivity("t1")).thenReturn(List.<Object[]>of(
                new Object[]{server, "alphavantage", "TOOL", "GLOBAL_QUOTE", "INTERNAL", 5L}));
        // One skill: RESTRICTED (agentId + skill name).
        when(repo.skillSensitivity("t1")).thenReturn(List.<Object[]>of(
                new Object[]{agent, "advisor", "advisor.analyze", "RESTRICTED", 1L}));

        var es = svc.entitySensitivity();
        assertThat(es.agents()).containsEntry(agent.toString(), "RESTRICTED");
        assertThat(es.servers()).containsEntry(server.toString(), "CONFIDENTIAL");
        assertThat(es.serversByName()).containsEntry("alphavantage", "CONFIDENTIAL");
        assertThat(es.tools()).hasSize(1);
        assertThat(es.tools().get(0).capabilityName()).isEqualTo("GLOBAL_QUOTE");
        assertThat(es.tools().get(0).peakSensitivity()).isEqualTo("INTERNAL");
        assertThat(es.skills()).hasSize(1);
        assertThat(es.skills().get(0).producerAgentId()).isEqualTo(agent.toString());
        assertThat(es.skills().get(0).capabilityName()).isEqualTo("advisor.analyze");
        assertThat(es.skills().get(0).peakSensitivity()).isEqualTo("RESTRICTED");
    }

    @Test
    void insights_noDriftWhenNoBaseline() {
        when(repo.capabilityProfileRows(anyString())).thenReturn(List.of());
        when(repo.sharingEdgeRows(anyString())).thenReturn(List.of());
        // Only recent data, no baseline → first-seen, not drift.
        when(repo.driftRows(eq("t1"), any(LocalDateTime.class))).thenReturn(List.<Object[]>of(
                new Object[]{"p", "cap", "RESTRICTED", Boolean.TRUE, 3L}));

        assertThat(svc.insights().drift()).isEmpty();
    }

    private void driftFromPublicToRestricted() {
        when(repo.driftRows(eq("t1"), any(LocalDateTime.class))).thenReturn(List.of(
                new Object[]{"alpha", "GLOBAL_QUOTE", "PUBLIC", Boolean.FALSE, 40L},
                new Object[]{"alpha", "GLOBAL_QUOTE", "RESTRICTED", Boolean.TRUE, 1L}));
    }

    @Test
    void drift_onlyAnAddedCheckExplainsIt_isNoted() {
        // The baseline was read before the gateway checked for configured tool-server keys; the one recent RESTRICTED
        // reply was found only by that check (M2): the gateway reads more, the tool may not have changed.
        driftFromPublicToRestricted();
        when(repo.baselineVersions(eq("t1"), eq("alpha"), eq("GLOBAL_QUOTE"), any(LocalDateTime.class)))
                .thenReturn(List.of("v1"));
        when(repo.recentDetectorsAt(eq("t1"), eq("alpha"), eq("GLOBAL_QUOTE"), eq("RESTRICTED"), any(LocalDateTime.class)))
                .thenReturn(List.of("{\"known_credential\":{\"count\":1,\"matcher\":\"literal\",\"confidence\":0.99}}"));
        DriftSignal drift = svc.insights().drift().get(0);
        assertThat(drift.addedChecks()).containsExactly("Configured tool-server keys and passwords");
    }

    @Test
    void drift_withAnOlderCheckOrABaselineReadByTheNewClassifier_hasNoNote() {
        driftFromPublicToRestricted();
        when(repo.baselineVersions(eq("t1"), eq("alpha"), eq("GLOBAL_QUOTE"), any(LocalDateTime.class)))
                .thenReturn(List.of("v1"));
        when(repo.recentDetectorsAt(eq("t1"), eq("alpha"), eq("GLOBAL_QUOTE"), eq("RESTRICTED"), any(LocalDateTime.class)))
                .thenReturn(List.of("{\"known_credential\":{\"count\":1}}", "{\"known_credential\":{\"count\":1},\"ssn\":{\"count\":1}}"));
        assertThat(svc.insights().drift().get(0).addedChecks()).as("an SSN is a real change").isEmpty();

        when(repo.baselineVersions(eq("t1"), eq("alpha"), eq("GLOBAL_QUOTE"), any(LocalDateTime.class)))
                .thenReturn(List.of("v1", "v2"));
        when(repo.recentDetectorsAt(eq("t1"), eq("alpha"), eq("GLOBAL_QUOTE"), eq("RESTRICTED"), any(LocalDateTime.class)))
                .thenReturn(List.of("{\"known_credential\":{\"count\":1}}"));
        assertThat(svc.insights().drift().get(0).addedChecks())
                .as("the new check already read part of the baseline, so the key reaching the agent is new").isEmpty();
    }

    private void recentReads(Object[]... reads) {
        when(repo.recentReadsAt(eq("t1"), eq("alpha"), eq("GLOBAL_QUOTE"), eq("RESTRICTED"), any(LocalDateTime.class)))
                .thenReturn(List.of(reads));
    }

    @Test
    void drift_foundOnlyAfterTheGatewayReadsWholeToolAnswers_isNoted() {
        // M2 Stage 6: the baseline was read from text blocks only; every recent RESTRICTED answer was read whole (its
        // structured part, links and error text), so the rise may come from what the gateway now reads.
        driftFromPublicToRestricted();
        when(repo.baselineVersions(eq("t1"), eq("alpha"), eq("GLOBAL_QUOTE"), any(LocalDateTime.class)))
                .thenReturn(List.of("v1", "v2"));
        recentReads(new Object[]{"TOOL", "v3"});
        assertThat(svc.insights().drift().get(0).readsMore()).isTrue();
        assertThat(svc.insights().drift().get(0).readsMoreOf()).isEqualTo("TOOL");
    }

    @Test
    void drift_foundOnlyAfterTheGatewayReadsWholeAgentReplies_isNotedForSkills() {
        // M2 Stage 8: from v4 the gateway reads every part of another agent's reply (data, artifacts, text files),
        // where it read only the message's text before; a tool's answers were already read whole from v3.
        driftFromPublicToRestricted();
        when(repo.baselineVersions(eq("t1"), eq("alpha"), eq("GLOBAL_QUOTE"), any(LocalDateTime.class)))
                .thenReturn(List.of("v2", "v3"));
        recentReads(new Object[]{"SKILL", "v4"});
        assertThat(svc.insights().drift().get(0).readsMore()).isTrue();
        assertThat(svc.insights().drift().get(0).readsMoreOf()).isEqualTo("SKILL");

        recentReads(new Object[]{"TOOL", "v4"});
        assertThat(svc.insights().drift().get(0).readsMore()).as("tools were read whole in the baseline too").isFalse();
        assertThat(svc.insights().drift().get(0).readsMoreOf()).isNull();

        when(repo.baselineVersions(eq("t1"), eq("alpha"), eq("GLOBAL_QUOTE"), any(LocalDateTime.class)))
                .thenReturn(List.of("v2"));
        recentReads(new Object[]{"SKILL", "v4"}, new Object[]{"TOOL", "v4"});
        assertThat(svc.insights().drift().get(0).readsMoreOf()).as("both kinds, named in order").isEqualTo("SKILL,TOOL");
    }

    @Test
    void drift_withAnAnswerReadTheOldWayOrABaselineReadWhole_isNotNoted() {
        driftFromPublicToRestricted();
        when(repo.baselineVersions(eq("t1"), eq("alpha"), eq("GLOBAL_QUOTE"), any(LocalDateTime.class)))
                .thenReturn(List.of("v2"));
        recentReads(new Object[]{"TOOL", "v3"}, new Object[]{"TOOL", "v2"});
        assertThat(svc.insights().drift().get(0).readsMore()).as("one answer read the old way rose too").isFalse();

        recentReads(new Object[]{"SKILL", "v3"});
        assertThat(svc.insights().drift().get(0).readsMore()).as("a skill's reading didn't change").isFalse();

        when(repo.baselineVersions(eq("t1"), eq("alpha"), eq("GLOBAL_QUOTE"), any(LocalDateTime.class)))
                .thenReturn(List.of("v2", "v3"));
        recentReads(new Object[]{"TOOL", "v3"});
        assertThat(svc.insights().drift().get(0).readsMore()).as("part of the baseline was read whole").isFalse();

        recentReads();
        assertThat(svc.insights().drift().get(0).readsMore()).as("nothing to read: never claimed").isFalse();
    }

    @Test
    void classifierVersions_readAsNumbers() {
        assertThat(com.ws.wsAgenticSecurityGateway.postprocessor.classifier.EgressClassifier.versionNumber("v2")).isEqualTo(2);
        assertThat(com.ws.wsAgenticSecurityGateway.postprocessor.classifier.EgressClassifier.versionNumber(null)).isEqualTo(1);
        assertThat(com.ws.wsAgenticSecurityGateway.postprocessor.classifier.EgressClassifier.versionNumber("x")).isEqualTo(1);
    }
}
