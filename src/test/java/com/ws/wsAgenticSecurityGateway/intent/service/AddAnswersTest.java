package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** Whether the person already said what to add to their request (build order step 115). */
class AddAnswersTest {

    private static final Instant NOW = Instant.parse("2026-12-27T10:00:00Z");

    /** One value's answer: its card in this status, waiting until a minute from now. */
    private static HoldStore.AddAnswer answer(HoldStatus status, boolean added) {
        return new HoldStore.AddAnswer(new StoredHold(UUID.randomUUID(), HoldKind.ADD, HoldCard.ADD, status,
                UUID.randomUUID(), null, "tool", "tenant", NOW.plusSeconds(60), null), added);
    }

    private static AddAnswers of(Set<String> watchAsked, HoldStore.AddAnswer... answers) {
        Map<String, HoldStore.AddAnswer> all = new LinkedHashMap<>();
        for (HoldStore.AddAnswer a : answers) {
            all.put("v" + all.size(), a);
        }
        return new AddAnswers(v -> v, () -> new HoldStore.AddLedger(all, all.size(), true), watchAsked);
    }

    @Test
    @DisplayName("adding or declining one value says it, whatever became of the others, unless one still waits")
    void answered() {
        HoldStore.AddAnswer added = answer(HoldStatus.APPROVED, true);
        HoldStore.AddAnswer ran = answer(HoldStatus.DONE, true);
        HoldStore.AddAnswer declined = answer(HoldStatus.REJECTED, false);
        HoldStore.AddAnswer waiting = answer(HoldStatus.PENDING, false);
        HoldStore.AddAnswer late = answer(HoldStatus.EXPIRED, false);
        assertThat(of(Set.of(), added).answered(NOW)).isTrue();
        assertThat(of(Set.of(), ran).answered(NOW)).isTrue();
        assertThat(of(Set.of(), declined).answered(NOW)).isTrue();
        assertThat(of(Set.of(), late, added).answered(NOW)).isTrue();
        assertThat(of(Set.of(), added, waiting).answered(NOW)).isFalse();
        assertThat(of(Set.of(), waiting, declined).answered(NOW)).isFalse();
        assertThat(of(Set.of(), waiting, declined).answered(NOW.plusSeconds(60))).as("its time is up").isTrue();
    }

    @Test
    @DisplayName("nobody answered: no card yet, one still waiting, one not answered in time, one taken away, or a "
            + "status that says added without the record of their answer")
    void notAnswered() {
        assertThat(AddAnswers.NONE.answered(NOW)).isFalse();
        for (HoldStatus s : new HoldStatus[]{HoldStatus.PENDING, HoldStatus.EXPIRED, HoldStatus.CANCELLED,
                HoldStatus.APPROVED, HoldStatus.DONE}) {
            assertThat(of(Set.of(), answer(s, false)).answered(NOW)).as("%s", s).isFalse();
        }
        assertThat(new AddAnswers(v -> v, () -> {
            throw new IllegalStateException("no database");
        }).answered(NOW)).as("the answers can't be read").isFalse();
    }

    @Test
    @DisplayName("in Watch only the values a request would have asked about count as still waiting")
    void watchOnly() {
        assertThat(of(Set.of("v9"), answer(HoldStatus.APPROVED, true)).answered(NOW)).isFalse();
    }
}
