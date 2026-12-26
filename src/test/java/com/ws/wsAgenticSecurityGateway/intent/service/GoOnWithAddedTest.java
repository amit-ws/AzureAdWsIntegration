package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.envelope;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.research;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.stored;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Build order step 115: when the person can finish an answer with what they added to its request. */
class GoOnWithAddedTest {

    private static final long IAT = Instant.parse("2026-12-27T10:00:00Z").getEpochSecond();
    private static final long EXP = IAT + 900;
    private static final Instant NOW = Instant.ofEpochSecond(IAT + 120);

    private final HoldStore holds = mock(HoldStore.class);
    private final RunStore runs = mock(RunStore.class);
    private final GoOnWithAdded added = new GoOnWithAdded(holds, runs);
    private final UUID taskId = UUID.randomUUID();
    private String tenant;

    @BeforeEach
    void setUp() {
        tenant = request("ACTIVE").envelope().tenant();
        when(runs.lastGoneOnWith(any(), any(), any())).thenReturn(Optional.empty());
        addedAt(IAT + 60);
    }

    private StoredTask request(String status) {
        return stored(envelope(taskId, research("ABC").build()).times(IAT, EXP).build(), status);
    }

    private static LocalDateTime at(long second) {
        return LocalDateTime.ofEpochSecond(second, 0, ZoneOffset.UTC);
    }

    private void addedAt(Long second) {
        when(holds.addLedger(taskId)).thenReturn(new HoldStore.AddLedger(Map.of(), 1, true,
                second == null ? null : at(second)));
    }

    private void wentOnAt(long second) {
        when(runs.lastGoneOnWith(eq(tenant), eq(taskId), isNull())).thenReturn(Optional.of(at(second)));
    }

    @Test
    @DisplayName("once the person added a value, until a turn goes on with it; a value added after that offers it again")
    void onceForWhatWasAdded() {
        assertThat(added.ready(request("ACTIVE"), null, NOW)).isTrue();
        wentOnAt(IAT + 60);
        assertThat(added.ready(request("ACTIVE"), null, NOW)).as("gone on with in the very second it was added").isFalse();
        wentOnAt(IAT + 75);
        assertThat(added.ready(request("ACTIVE"), null, NOW)).as("gone on with since").isFalse();
        addedAt(IAT + 90);
        assertThat(added.ready(request("ACTIVE"), null, NOW)).as("another value, added after that").isTrue();
    }

    @Test
    @DisplayName("never without an added value, and never for a request that stopped, that a newer message ended or whose "
            + "time is up")
    void onlyWhileTheRequestMayRun() {
        assertThat(added.ready(null, null, NOW)).isFalse();
        assertThat(added.ready(request("ACTIVE"), null, null)).isFalse();
        assertThat(added.ready(request("STOPPED"), null, NOW)).isFalse();
        assertThat(added.ready(request(TaskStore.SUPERSEDED), null, NOW)).isFalse();
        assertThat(added.ready(request("ACTIVE"), null, Instant.ofEpochSecond(EXP - 1))).isTrue();
        assertThat(added.ready(request("ACTIVE"), null, Instant.ofEpochSecond(EXP))).isFalse();
        addedAt(null);
        assertThat(added.ready(request("ACTIVE"), null, NOW)).as("nothing added").isFalse();
    }

    @Test
    @DisplayName("the turn that asks to go on with it doesn't count itself, so its first steps may come side by side")
    void notItsOwnRun() {
        UUID own = UUID.randomUUID();
        wentOnAt(IAT + 75); // this very turn, linked by its other first step
        assertThat(added.ready(request("ACTIVE"), own, NOW)).isTrue();
        when(runs.lastGoneOnWith(eq(tenant), eq(taskId), eq(own))).thenReturn(Optional.of(at(IAT + 70)));
        assertThat(added.ready(request("ACTIVE"), own, NOW)).as("another turn went on with it").isFalse();
    }

    @Test
    @DisplayName("what can't be read is never offered")
    void unread() {
        when(runs.lastGoneOnWith(any(), any(), any())).thenThrow(new IllegalStateException("db down"));
        assertThat(added.ready(request("ACTIVE"), null, NOW)).isFalse();
        when(holds.addLedger(any())).thenThrow(new IllegalStateException("db down"));
        assertThat(added.ready(request("ACTIVE"), null, NOW)).isFalse();
    }
}
