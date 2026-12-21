package com.ws.wsAgenticSecurityGateway.intent.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The three ways a step's reservation settles (engine plan M1): sent (committed), refused by a decision, or released
 * (it waited for the person or failed before the send). Each settles once; a refused try keeps its place in the repeat
 * count, so retrying a refused call still reaches the repeat limit.
 */
class IntentReservationTest {

    private static final String KEY = "advisor|quote|{\"symbol\":\"F\"}";

    private final TaskState state = new TaskState(true, Instant.now().plusSeconds(900));

    /**
     * Reserves what the facts service reserves for one step: its repeat count and a step. The values it could add
     * (build order step 69) are only carried, for its card: they hold no room in the request.
     */
    private IntentReservation reserve(String... values) {
        state.recordSent(KEY);
        state.reserveStep();
        Map<String, String> toAdd = new LinkedHashMap<>();
        for (String v : values) {
            toAdd.put(v.toLowerCase(), v);
        }
        return new IntentReservation(UUID.randomUUID(), state, KEY, true, toAdd, false, false, "quote", null, 3);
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
        assertThat(state.addedCount()).as("settling never adds a value: only the person's answer does").isZero();
    }

    @Test
    @DisplayName("a refused try keeps its repeat count, and gives back its step")
    void refusedKeepsRepeatCountGivesBackStep() {
        for (int i = 1; i <= 3; i++) {
            assertThat(reserve("F", "GM").refused()).isTrue();
            assertThat(state.sentCount(KEY)).as("try %d", i).isEqualTo(i);
        }
        assertThat(state.stepsUsed()).isZero();
        assertThat(state.addedCount()).isZero();
    }

    @Test
    @DisplayName("the values a step could add are kept in identity order, can't be changed, and carry the request's limit")
    void valuesToAddSortedAndFixed() {
        IntentReservation r = reserve("TM", "F", "GM");
        assertThat(r.toAdd().keySet()).containsExactly("f", "gm", "tm");
        assertThat(r.addLimit()).isEqualTo(3);
        assertThatThrownBy(() -> r.toAdd().put("x", "X")).isInstanceOf(UnsupportedOperationException.class);
        IntentReservation none = new IntentReservation(UUID.randomUUID(), state, KEY, true, null, false, false,
                "quote", null);
        assertThat(none.toAdd()).isEmpty();
        assertThat(none.addLimit()).isZero();
    }
}
