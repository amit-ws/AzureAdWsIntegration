package com.ws.wsAgenticSecurityGateway.intent.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The three ways a step's reservation settles (engine plan M1): sent (committed), refused by a decision, or released
 * (it waited for the person or failed before the send). Each settles once; a refused try keeps its place in the repeat
 * count, so retrying a refused call still reaches the repeat limit.
 */
class IntentReservationTest {

    private static final String KEY = "advisor|quote|{\"symbol\":\"F\"}";

    private final TaskState state = new TaskState(true, Instant.now().plusSeconds(900));

    /** Reserves what the facts service reserves for one step: its repeat count, a step, room for its companies. */
    private IntentReservation reserve(String... companies) {
        state.recordSent(KEY);
        state.reserveStep();
        Set<String> held = state.reserveTargets(List.of(companies), 10);
        return new IntentReservation(UUID.randomUUID(), state, KEY, true, held, false, false, "quote", null);
    }

    @Test
    @DisplayName("a reservation settles once, whichever way: a second settle of any kind does nothing")
    void commitRefusedReleaseSettleOnce() {
        IntentReservation sent = reserve("GM");
        assertThat(sent.commit()).isTrue();
        assertThat(sent.refused()).isFalse();
        assertThat(sent.release()).isFalse();
        assertThat(sent.commit()).isFalse();

        IntentReservation refused = reserve("F");
        assertThat(refused.refused()).isTrue();
        assertThat(refused.release()).isFalse();
        assertThat(refused.commit()).isFalse();
        assertThat(refused.refused()).isFalse();

        IntentReservation waited = reserve("TM");
        assertThat(waited.release()).isTrue();
        assertThat(waited.refused()).isFalse();
        assertThat(waited.commit()).isFalse();

        assertThat(state.sentCount(KEY)).as("sent and refused keep their place; the wait gave its back").isEqualTo(2);
        assertThat(state.stepsUsed()).as("only the sent step uses a step").isEqualTo(1);
        assertThat(state.distinctTargetCount()).as("only the sent step's company counts").isEqualTo(1);
        assertThat(state.targetsInUse()).as("no room is still held").isEqualTo(1);
    }

    @Test
    @DisplayName("a refused try keeps its repeat count, and gives back its step and the room it held for companies")
    void refusedKeepsRepeatCountGivesBackStepAndRoom() {
        for (int i = 1; i <= 3; i++) {
            assertThat(reserve("F", "GM").refused()).isTrue();
            assertThat(state.sentCount(KEY)).as("try %d", i).isEqualTo(i);
        }
        assertThat(state.stepsUsed()).isZero();
        assertThat(state.distinctTargetCount()).isZero();
        assertThat(state.targetsInUse()).isZero();
    }
}
