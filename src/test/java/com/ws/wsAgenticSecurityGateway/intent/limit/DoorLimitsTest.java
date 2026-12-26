package com.ws.wsAgenticSecurityGateway.intent.limit;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** A door's request limits (build order step 62): the pack's, never above the gateway's own, else the gateway's. */
class DoorLimitsTest {

    private final IntentProperties props = new IntentProperties();

    @Test
    @DisplayName("no pack: every limit is the gateway's own, and the gateway's own is each one's ceiling")
    void gatewayOwn() {
        DoorLimits l = DoorLimits.gateway(props);
        assertThat(l.namedMost()).isEqualTo(10);
        assertThat(l.openRoom()).isEqualTo(10);
        assertThat(l.callsPerValue()).isEqualTo(30);
        assertThat(l.callsPerRequest()).isEqualTo(100);
        assertThat(l.readLifetime()).isEqualTo(Duration.ofMinutes(15));
        assertThat(l.changeLifetime()).isEqualTo(Duration.ofMinutes(5));
        assertThat(l.all()).extracting(DoorLimits.Applied::key).containsExactlyElementsOf(DoorLimits.KEYS);
        assertThat(l.all()).allSatisfy(a -> {
            assertThat(a.fromPack()).isFalse();
            assertThat(a.value()).isEqualTo(a.ceiling());
        });
        assertThat(DoorLimits.orGateway(null, props)).isEqualTo(l);
    }

    @Test
    @DisplayName("a pack's limits apply when lower, are cut to the gateway's own when higher, and are left out when "
            + "below one")
    void packWithinCeilings() {
        Map<String, Integer> set = new HashMap<>();
        set.put(DoorLimits.NAMED_MOST, 5);
        set.put(DoorLimits.OPEN_ROOM, 11);
        set.put(DoorLimits.CALLS_PER_VALUE, 0);
        set.put(DoorLimits.CALLS_PER_REQUEST, -4);
        set.put("not-a-limit", 1);
        DoorLimits l = DoorLimits.of(props, set);
        assertThat(l.get(DoorLimits.NAMED_MOST)).isEqualTo(new DoorLimits.Applied(DoorLimits.NAMED_MOST, 5, 10, true));
        assertThat(l.get(DoorLimits.OPEN_ROOM)).as("never above the gateway's own")
                .isEqualTo(new DoorLimits.Applied(DoorLimits.OPEN_ROOM, 10, 10, true));
        assertThat(l.get(DoorLimits.CALLS_PER_VALUE)).isEqualTo(
                new DoorLimits.Applied(DoorLimits.CALLS_PER_VALUE, 30, 30, false));
        assertThat(l.get(DoorLimits.CALLS_PER_REQUEST).fromPack()).isFalse();
        assertThat(l.get("not-a-limit")).isNull();
        assertThat(DoorLimits.of(props, null)).isEqualTo(DoorLimits.gateway(props));
    }

    @Test
    @DisplayName("lifetimes: the pack's minutes, never longer than the gateway's own lifetime")
    void lifetimes() {
        DoorLimits l = DoorLimits.of(props, Map.of(DoorLimits.READ_LIFETIME, 10, DoorLimits.CHANGE_LIFETIME, 2));
        assertThat(l.readLifetime()).isEqualTo(Duration.ofMinutes(10));
        assertThat(l.changeLifetime()).isEqualTo(Duration.ofMinutes(2));
        assertThat(l.lifetime(false)).isEqualTo(Duration.ofMinutes(10));
        assertThat(l.lifetime(true)).isEqualTo(Duration.ofMinutes(2));

        IntentProperties odd = new IntentProperties();
        odd.setReadTaskTtl(Duration.ofSeconds(90));
        assertThat(DoorLimits.ceilingOf(DoorLimits.READ_LIFETIME, odd)).isEqualTo(1);
        assertThat(DoorLimits.gateway(odd).readLifetime()).as("the gateway's own, to the second")
                .isEqualTo(Duration.ofSeconds(90));
        assertThat(DoorLimits.of(odd, Map.of(DoorLimits.READ_LIFETIME, 15)).readLifetime())
                .as("cut to the gateway's whole minutes").isEqualTo(Duration.ofMinutes(1));
    }

    @Test
    @DisplayName("allowance: so many per value named (at least one), at most the most in all, times one plus each "
            + "Continue")
    void allowance() {
        DoorLimits l = DoorLimits.of(props, Map.of(DoorLimits.CALLS_PER_VALUE, 4, DoorLimits.CALLS_PER_REQUEST, 10));
        assertThat(l.allowance(0, 0)).isEqualTo(4);
        assertThat(l.allowance(1, 0)).isEqualTo(4);
        assertThat(l.allowance(2, 0)).isEqualTo(8);
        assertThat(l.allowance(3, 0)).isEqualTo(10);
        assertThat(l.allowance(3, 2)).isEqualTo(30);
        assertThat(l.allowance(1, -1)).isEqualTo(4);
        assertThat(DoorLimits.gateway(props).allowance(5, 0)).isEqualTo(100);
    }

    @Test
    @DisplayName("each limit's unit and ceiling come from one table; anything else is no limit")
    void oneTable() {
        assertThat(DoorLimits.unitOf(DoorLimits.NAMED_MOST)).isEqualTo(DoorLimits.Unit.VALUES);
        assertThat(DoorLimits.unitOf(DoorLimits.OPEN_ROOM)).isEqualTo(DoorLimits.Unit.VALUES);
        assertThat(DoorLimits.unitOf(DoorLimits.CALLS_PER_VALUE)).isEqualTo(DoorLimits.Unit.CALLS);
        assertThat(DoorLimits.unitOf(DoorLimits.CALLS_PER_REQUEST)).isEqualTo(DoorLimits.Unit.CALLS);
        assertThat(DoorLimits.unitOf(DoorLimits.READ_LIFETIME)).isEqualTo(DoorLimits.Unit.MINUTES);
        assertThat(DoorLimits.unitOf(DoorLimits.CHANGE_LIFETIME)).isEqualTo(DoorLimits.Unit.MINUTES);
        assertThat(DoorLimits.unitOf("calls")).isNull();
        assertThat(DoorLimits.unitOf(null)).isNull();
        IntentProperties p = new IntentProperties();
        p.getCapture().setMaxTargets(7);
        p.setOpenTargetLimit(2);
        p.setPerTargetCalls(11);
        p.setMaxCalls(12);
        p.setReadTaskTtl(Duration.ofMinutes(13));
        p.setWriteTaskTtl(Duration.ofMinutes(4));
        assertThat(DoorLimits.KEYS.stream().map(k -> DoorLimits.ceilingOf(k, p)).toList())
                .containsExactly(7, 2, 11, 12, 13, 4, 4, 256);
        assertThat(DoorLimits.ceilingOf("other", p)).isZero();
        assertThat(DoorLimits.ceilingOf(DoorLimits.NAMED_MOST, null)).isZero();
    }

    // ── The one source ────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("the one source: a door's pack's limits; the default door for a sign-in naming no app; the gateway's "
            + "own for no door")
    void source() {
        PackStore packs = mock(PackStore.class);
        when(packs.limits("t", "agent-console")).thenReturn(Map.of(DoorLimits.OPEN_ROOM, 1));
        when(packs.limits("t", "other")).thenReturn(Map.of());
        RequestLimits limits = new RequestLimits(packs, props);
        assertThat(limits.forDoor("t", "agent-console").openRoom()).isEqualTo(1);
        assertThat(limits.forApp("t", null).openRoom()).as("the default door").isEqualTo(1);
        assertThat(limits.forApp("t", " ").openRoom()).isEqualTo(1);
        assertThat(limits.forDoor("t", "other")).isEqualTo(DoorLimits.gateway(props));
        assertThat(limits.forDoor("t", null)).isEqualTo(DoorLimits.gateway(props));
        assertThat(limits.forDoor(null, "agent-console")).isEqualTo(DoorLimits.gateway(props));
    }

    @Test
    @DisplayName("the one source never throws: a door whose limits can't be read has the gateway's own")
    void neverThrows() {
        AtomicInteger asked = new AtomicInteger();
        RequestLimits limits = RequestLimits.from((t, d) -> {
            asked.incrementAndGet();
            throw new IllegalStateException("store down");
        }, props);
        assertThat(limits.forDoor("t", "agent-console")).isEqualTo(DoorLimits.gateway(props));
        assertThat(limits.forDoor("t", "agent-console")).isEqualTo(DoorLimits.gateway(props));
        assertThat(asked).hasValue(2);
        assertThat(RequestLimits.from((t, d) -> null, props).forDoor("t", "x")).isEqualTo(DoorLimits.gateway(props));
        PackStore packs = mock(PackStore.class);
        when(packs.limits(any(), any())).thenThrow(new IllegalStateException("down"));
        assertThat(new RequestLimits(packs, props).forDoor("t", "x")).isEqualTo(DoorLimits.gateway(props));
        assertThat(RequestLimits.gateway(props).forApp("t", "x")).isEqualTo(DoorLimits.gateway(props));
        assertThat(List.copyOf(DoorLimits.KEYS)).hasSize(8);
    }
}
