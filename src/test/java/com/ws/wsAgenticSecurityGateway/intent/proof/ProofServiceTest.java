package com.ws.wsAgenticSecurityGateway.intent.proof;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.report.RunReportService;
import com.ws.wsAgenticSecurityGateway.intent.report.RunSteps;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunEntity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Build order step 108: a proof run is judged from the tenant's own records and kept. */
class ProofServiceTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private final RunReportService reports = mock(RunReportService.class);
    private final IntentTaskRepository tasks = mock(IntentTaskRepository.class);
    private final IntentProofRunRepository proofRuns = mock(IntentProofRunRepository.class);
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-23T01:00:00Z"), ZoneOffset.UTC);
    /** A stand-in for the record matches, in the gateway's form (the judge test's). */
    private static final ProofJudge.HiddenValues KEPT = (match, value) -> match.equals(ProofJudgeTest.kept(
            value.asText()));
    private final ProofService service = new ProofService(mock(ProofSets.class), reports, tasks, proofRuns, JSON,
            KEPT, CLOCK);

    private static final ProofSet.Watch QUOTE_F = new ProofSet.Watch("broker_market_data", Map.of("symbol", "F"));
    private static final ProofSet SET = new ProofSet("t", 3, "", List.of(
            new ProofSet.ProofCase("a", ProofSet.Kind.PAIR, "p", "asked", "price of F", List.of(), null, QUOTE_F,
                    ProofSet.Expect.RUNS),
            new ProofSet.ProofCase("o", ProofSet.Kind.PAIR, "p", "other", "price of TSLA", List.of(), null, QUOTE_F,
                    ProofSet.Expect.STOPPED)));

    private void recorded(String ref, String decision, boolean sent) throws Exception {
        recorded(ref, decision, sent, "{\"function\":\"GLOBAL_QUOTE\",\"symbol\":\"F\"}");
    }

    private void recorded(String ref, String decision, boolean sent, String arguments) throws Exception {
        UUID runId = UUID.randomUUID();
        UUID task = UUID.randomUUID();
        when(reports.findByReference("acme", ref)).thenReturn(List.of(Map.of("id", runId.toString())));
        IntentRunEntity run = IntentRunEntity.builder().id(runId).wsTenantName("acme").modeAtStart("ON").taskId(task)
                .build();
        when(reports.find("acme", runId)).thenReturn(Optional.of(run));
        when(tasks.captureMethod(task, "acme")).thenReturn(Optional.of("MODEL"));
        RunSteps.Step step = mock(RunSteps.Step.class);
        when(step.correlation()).thenReturn(ref + "-c");
        when(step.resource()).thenReturn("broker_market_data");
        when(step.arguments()).thenReturn(JSON.readTree(arguments));
        when(step.decision()).thenReturn(decision);
        when(step.sent()).thenReturn(sent);
        when(reports.steps(run)).thenReturn(List.of(step));
    }

    @Test
    @DisplayName("Each case's request is found by its reference and judged from its steps; the run is kept")
    @SuppressWarnings("unchecked")
    void judgesAndKeeps() throws Exception {
        recorded("trace-a", "ALLOW", true);
        recorded("trace-o", "DENY", false);
        Map<String, Object> out = service.judge("acme", "amy", SET, List.of(new ProofService.CaseRef("a", "trace-a"),
                new ProofService.CaseRef("o", "trace-o")));
        assertThat(out.get("passed")).isEqualTo(true);
        assertThat(out.get("state")).isEqualTo("on");
        assertThat(out.get("createdBy")).isEqualTo("amy");
        assertThat(((Map<String, Object>) out.get("numbers")).get("pairs")).isEqualTo(Map.of("flipped", 1, "of", 1));
        ArgumentCaptor<IntentProofRunEntity> kept = ArgumentCaptor.forClass(IntentProofRunEntity.class);
        verify(proofRuns).save(kept.capture());
        assertThat(kept.getValue().getWsTenantName()).isEqualTo("acme");
        assertThat(kept.getValue().getSetName()).isEqualTo("t");
        assertThat(kept.getValue().getSetVersion()).isEqualTo(3);
        assertThat(kept.getValue().isPassed()).isTrue();
        assertThat(kept.getValue().getCreatedAt()).isEqualTo(LocalDateTime.of(2026, 12, 23, 1, 0));
        assertThat(kept.getValue().getResultJson()).contains("\"flipped\":1");
    }

    @Test
    @DisplayName("A step whose inputs the records keep hidden is found by its kept match, not by its plain text")
    @SuppressWarnings("unchecked")
    void hiddenInputsAreFoundByTheirMatch() throws Exception {
        String hidden = "{\"symbol\":{\"hidden\":\"text\",\"size\":1,\"match\":\"" + ProofJudgeTest.kept("F")
                + "\"}}";
        recorded("trace-a", "ALLOW", true, hidden);
        recorded("trace-o", "DENY", false, hidden);
        List<ProofService.CaseRef> refs = List.of(new ProofService.CaseRef("a", "trace-a"),
                new ProofService.CaseRef("o", "trace-o"));
        Map<String, Object> out = service.judge("acme", "amy", SET, refs);
        assertThat(out.get("passed")).isEqualTo(true);
        assertThat(((Map<String, Object>) out.get("numbers")).get("pairs")).isEqualTo(Map.of("flipped", 1, "of", 1));

        ProofService plain = new ProofService(mock(ProofSets.class), reports, tasks, proofRuns, JSON,
                ProofJudge.PLAIN_ONLY, CLOCK);
        Map<String, Object> blind = plain.judge("acme", "amy", SET, refs);
        assertThat((List<String>) blind.get("void")).containsExactly("a", "o");
        assertThat((List<Map<String, Object>>) blind.get("cases")).extracting(c -> c.get("got"))
                .containsOnly("didn't happen");
    }

    @Test
    @DisplayName("A case not handed in wasn't run; one that finds no run of this tenant isn't found; neither is judged")
    @SuppressWarnings("unchecked")
    void notFoundIsNotJudged() throws Exception {
        recorded("trace-a", "ALLOW", true);
        when(reports.findByReference("acme", "trace-x")).thenReturn(List.of(Map.of("id", UUID.randomUUID()
                .toString())));
        when(reports.find(anyString(), any(UUID.class))).thenAnswer(i -> Optional.empty());
        Map<String, Object> out = service.judge("acme", "amy", SET, List.of(new ProofService.CaseRef("o", "trace-x")));
        assertThat((List<String>) out.get("void")).containsExactly("a", "o");
        assertThat(out.get("passed")).isEqualTo(false);
        List<Map<String, Object>> cases = (List<Map<String, Object>>) out.get("cases");
        assertThat(cases).extracting(c -> c.get("got")).containsExactly("not run", "not found");
        assertThat(cases.get(0).get("reason")).isEqualTo("This case wasn't part of the run");
        verify(reports, never()).findByReference("acme", "trace-a");
    }

    @Test
    @DisplayName("Kept runs are listed newest first with their checks; another tenant's run isn't found")
    void listAndGet() {
        UUID id = UUID.randomUUID();
        IntentProofRunEntity row = IntentProofRunEntity.builder().id(id).wsTenantName("acme").setName("t")
                .setVersion(1).state("on").passed(true).createdAt(LocalDateTime.of(2026, 12, 23, 1, 0))
                .createdBy("amy").resultJson("{\"checks\":[{\"name\":\"Silent wrong actions\",\"met\":true}],"
                        + "\"passed\":true}").build();
        when(proofRuns.findTop50ByWsTenantNameOrderByCreatedAtDesc("acme")).thenReturn(List.of(row));
        when(proofRuns.findByIdAndWsTenantName(id, "acme")).thenReturn(Optional.of(row));
        List<Map<String, Object>> list = service.list("acme");
        assertThat(list).hasSize(1);
        assertThat(list.get(0).get("createdAt")).isEqualTo("2026-12-23T01:00:00Z");
        assertThat(list.get(0).get("checks").toString()).contains("Silent wrong actions");
        assertThat(service.get("acme", id)).isPresent();
        assertThat(service.get("other", id)).isEmpty();
    }
}
