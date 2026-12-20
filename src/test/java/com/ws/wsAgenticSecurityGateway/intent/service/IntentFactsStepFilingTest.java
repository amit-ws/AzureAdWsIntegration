package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Which finished steps reach the person's step list (intent-authZ MVP, piece 13): only steps checked against the
 * person's own task; never an approved run; and filing never creates a task's state.
 */
class IntentFactsStepFilingTest {

    private final IntentProperties props = new IntentProperties();
    private TaskStateRegistry registry;
    private IntentFactsService facts;
    private final UUID taskId = UUID.randomUUID();
    private TaskState state;

    @BeforeEach
    void setUp() {
        registry = new TaskStateRegistry(props);
        facts = new IntentFactsService(props, mock(TaskStore.class), registry, mock(ToolLabelCatalog.class));
        facts.setKinds(TestKinds.financeEverywhere());
        state = registry.register(taskId, Instant.now().plusSeconds(900));
    }

    private Hop deniedHop(String status, UUID task) {
        Hop hop = new Hop(CapabilityType.TOOL, "broker_market_data", Map.of("symbol", "TSLA"), null, null);
        hop.resolve("broker", "market_data");
        hop.notePolicyDecision("DENY", "intent-no-valid-task");
        Map<String, Object> f = new HashMap<>();
        f.put(IntentFacts.ON, true);
        f.put(IntentFacts.TASK_VALID, "VALID".equals(status));
        f.put(IntentFacts.TASK_STATUS, status);
        f.put(IntentFacts.REASON, "the task wasn't found");
        if (task != null) {
            f.put(IntentFacts.TASK_ID, task.toString());
        }
        hop.setIntentFacts(f, Instant.now());
        return hop;
    }

    @Test
    @DisplayName("steps not proven to be the person's own (no task, someone else's, another tenant, changed) are "
            + "never filed")
    void onlyTheOwnersSteps() {
        for (String status : List.of("NONE", "WRONG_OWNER", "WRONG_TENANT", "EDITED", "TOKEN_MISMATCH", "ERROR")) {
            facts.finish(deniedHop(status, taskId));
        }
        assertThat(state.stepLog()).isEmpty();
        for (String status : List.of("VALID", "STOPPED", "REVOKED", "EXPIRED")) {
            facts.finish(deniedHop(status, taskId));
        }
        assertThat(state.stepLog()).hasSize(3); // STOPPED and REVOKED read the same
    }

    @Test
    @DisplayName("a step of a task this gateway keeps no state for files nothing and creates no state")
    void neverCreatesState() {
        UUID other = UUID.randomUUID();
        facts.finish(deniedHop("STOPPED", other));
        assertThat(registry.find(other)).isEmpty();
    }

    @Test
    @DisplayName("an approved run is never filed (its approval shows how it went); a step without facts neither")
    void approvedRunsAndNoFacts() {
        Hop run = deniedHop("VALID", taskId);
        run.markApprovedRun();
        facts.finish(run);
        Hop noFacts = new Hop(CapabilityType.TOOL, "x", Map.of(), null, null);
        facts.finish(noFacts);
        assertThat(state.stepLog()).isEmpty();
    }

    @Test
    @DisplayName("a call that failed before it left the gateway reads 'not run', not 'sent'")
    void notSentAfterAll() {
        Hop hop = deniedHop("VALID", taskId);
        hop.notePolicyDecision("ALLOW", "fin-allow");
        hop.markDispatched();
        hop.markNotSentAfterAll();
        facts.finish(hop);
        assertThat(state.stepLog()).singleElement().satisfies(s -> {
            assertThat(s.status().name()).isEqualTo("NOT_RUN");
            assertThat(s.reason()).isEqualTo(StepWords.NOT_SENT);
        });
    }

    @Test
    @DisplayName("build order step 56: a step refused because its decision couldn't be recorded reads 'not run' with "
            + "that reason and names no rule")
    void recordNotSaved() {
        Hop hop = deniedHop("VALID", taskId);
        hop.notePolicyDecision("ALLOW", "fin-allow");
        hop.markRecordNotSaved();
        facts.finish(hop);
        assertThat(state.stepLog()).singleElement().satisfies(s -> {
            assertThat(s.status().name()).isEqualTo("NOT_RUN");
            assertThat(s.reason()).isEqualTo(ReasonCode.RECORD_NOT_SAVED.text())
                    .isEqualTo("the gateway couldn't save its record of this step, so it wasn't sent");
            assertThat(s.reasonCode()).isEqualTo(ReasonCode.RECORD_NOT_SAVED.name());
            assertThat(s.ruleKind()).isNull();
        });
    }
}
