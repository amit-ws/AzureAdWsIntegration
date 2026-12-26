package com.ws.wsAgenticSecurityGateway.intent.proof;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordValueMatcher;
import com.ws.wsAgenticSecurityGateway.intent.report.RunReportService;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Build order step 108: the proof sets, the proof service and the proof API start the way the gateway starts them (each
 * class's own constructor choice), and the finance set shipped with the gateway loads.
 */
class ProofWiringTest {

    @Test
    @DisplayName("The proof sets, service and API start in the gateway, with the finance set loaded")
    void startsInTheGateway() {
        new ApplicationContextRunner()
                .withUserConfiguration(ProofSets.class, ProofService.class, ProofController.class)
                .withBean(ObjectMapper.class, ObjectMapper::new)
                .withBean(RunReportService.class, () -> mock(RunReportService.class))
                .withBean(RecordValueMatcher.class, () -> mock(RecordValueMatcher.class))
                .withBean(IntentTaskRepository.class, () -> mock(IntentTaskRepository.class))
                .withBean(IntentProofRunRepository.class, () -> mock(IntentProofRunRepository.class))
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed().hasSingleBean(ProofSets.class).hasSingleBean(ProofService.class)
                            .hasSingleBean(ProofController.class);
                    for (String set : new String[]{"finance", "everyday-finance", "everyday-support"}) {
                        assertThat(ctx.getBean(ProofSets.class).get(set)).as(set).isPresent();
                    }
                });
    }
}
