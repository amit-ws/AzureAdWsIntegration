package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Refused dashboard calls don't flood the records (Step 51). The first refusal from a caller in a minute is recorded in
 * full; the rest like it that minute are counted, and written as one record once the minute has ended, naming a few of
 * the tools asked for. A script calling in a loop had left one record and one warning a call.
 */
class SideDoorRefusalsTest {

    private static final String TENANT = "amitdev.local";
    private static final String FROM = "203.0.113.9";
    /** 09:30:10 UTC: ten seconds into a minute. */
    private static final Instant START = Instant.parse("2026-12-19T09:30:10Z");

    /** A clock the test moves on. */
    private static final class TestClock extends Clock {
        private Instant now = START;

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }

        void plusSeconds(long seconds) {
            now = now.plusSeconds(seconds);
        }
    }

    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final TestClock clock = new TestClock();
    private final SideDoorRefusals refusals = new SideDoorRefusals(audit, clock);

    private boolean toolRun(String address, String tool) {
        return refusals.refused(TENANT, address, "TOOL", "tools/call", "broker/" + tool);
    }

    @SuppressWarnings("unchecked")
    private static ArgumentCaptor<List<String>> examples() {
        return ArgumentCaptor.forClass(List.class);
    }

    @Test
    @DisplayName("the first refusal is recorded in full; the rest that minute are counted and written as one record "
            + "once the minute has ended")
    void firstInFullThenCounted() {
        assertThat(toolRun(FROM, "place_order")).as("first: its own record").isTrue();
        assertThat(toolRun(FROM, "place_order")).isFalse();
        assertThat(toolRun(FROM, "cancel_order")).isFalse();
        assertThat(toolRun(FROM, "place_order")).isFalse();

        refusals.writeEndedMinutes();
        verifyNoInteractions(audit);   // the minute is still going

        clock.plusSeconds(50);   // 09:31:00
        refusals.writeEndedMinutes();

        ArgumentCaptor<List<String>> named = examples();
        verify(audit).auditIntentSideDoorRepeats(eq(TENANT), eq("TOOL"), eq("tools/call"), eq(FROM),
                eq(Instant.parse("2026-12-19T09:30:00Z")), eq(3), named.capture());
        assertThat(named.getValue()).containsExactly("broker/place_order", "broker/cancel_order");
        assertThat(refusals.waiting()).isZero();
    }

    @Test
    @DisplayName("a refusal with no others like it that minute leaves no second record")
    void aLoneRefusalWritesNoSummary() {
        assertThat(toolRun(FROM, "place_order")).isTrue();

        clock.plusSeconds(60);
        refusals.writeEndedMinutes();

        verifyNoInteractions(audit);
        assertThat(refusals.waiting()).isZero();
    }

    @Test
    @DisplayName("a new minute, another address, another tenant or another kind of call starts its own count")
    void separateCounts() {
        assertThat(toolRun(FROM, "place_order")).isTrue();
        assertThat(toolRun("198.51.100.7", "place_order")).as("another address").isTrue();
        assertThat(refusals.refused("other.tenant", FROM, "TOOL", "tools/call", "broker/place_order"))
                .as("another tenant").isTrue();
        assertThat(refusals.refused(TENANT, FROM, "RESOURCE", "resources/read", "broker/demo://x"))
                .as("a resource read").isTrue();
        assertThat(refusals.refused(TENANT, FROM, null, "servers/connect", null)).as("another action").isTrue();

        clock.plusSeconds(60);
        assertThat(toolRun(FROM, "place_order")).as("a new minute").isTrue();
    }

    @Test
    @DisplayName("a summary names at most five different tools, each cut to a readable length")
    void examplesAreFewAndShort() {
        toolRun(FROM, "first");
        for (int i = 0; i < 8; i++) {
            toolRun(FROM, "tool_" + i);
            toolRun(FROM, "tool_" + i);
        }
        refusals.refused(TENANT, FROM, "TOOL", "tools/call", "x".repeat(500));

        refusals.writeAll();

        ArgumentCaptor<List<String>> named = examples();
        verify(audit).auditIntentSideDoorRepeats(eq(TENANT), eq("TOOL"), eq("tools/call"), eq(FROM), any(), eq(17),
                named.capture());
        assertThat(named.getValue()).containsExactly("broker/tool_0", "broker/tool_1", "broker/tool_2",
                "broker/tool_3", "broker/tool_4");
        assertThat(named.getValue()).allMatch(name -> name.length() <= 200);
    }

    @Test
    @DisplayName("a long name is cut to fit the summary")
    void aLongNameIsCut() {
        toolRun(FROM, "first");
        refusals.refused(TENANT, FROM, "TOOL", "tools/call", "y".repeat(500));

        refusals.writeAll();

        ArgumentCaptor<List<String>> named = examples();
        verify(audit).auditIntentSideDoorRepeats(any(), any(), any(), any(), any(), eq(1), named.capture());
        assertThat(named.getValue()).containsExactly("y".repeat(200));
    }

    @Test
    @DisplayName("past the most groups kept at once, new addresses are counted together, so memory stays bounded")
    void newAddressesFoldPastTheLimit() {
        for (int i = 0; i < SideDoorRefusals.MAX_KEPT; i++) {
            toolRun("10.0." + (i / 250) + "." + (i % 250), "place_order");
        }
        assertThat(refusals.waiting()).isEqualTo(SideDoorRefusals.MAX_KEPT);

        assertThat(toolRun("192.0.2.1", "place_order")).as("the first of the many: in full").isTrue();
        assertThat(toolRun("192.0.2.2", "place_order")).as("counted with it").isFalse();
        assertThat(toolRun("192.0.2.3", "cancel_order")).isFalse();
        assertThat(toolRun("10.0.0.0", "place_order")).as("a kept address still counts as itself").isFalse();
        assertThat(refusals.waiting()).isEqualTo(SideDoorRefusals.MAX_KEPT + 1);

        refusals.writeAll();

        verify(audit).auditIntentSideDoorRepeats(eq(TENANT), eq("TOOL"), eq("tools/call"),
                eq(SideDoorRefusals.MANY_ADDRESSES), any(), eq(2), any());
        verify(audit).auditIntentSideDoorRepeats(eq(TENANT), eq("TOOL"), eq("tools/call"), eq("10.0.0.0"), any(),
                eq(1), any());
        verify(audit, times(2)).auditIntentSideDoorRepeats(any(), any(), any(), any(), any(), anyInt(), any());
        assertThat(refusals.waiting()).isZero();
    }

    @Test
    @DisplayName("whatever is still counted is written when the gateway stops, the current minute too")
    void everythingIsWrittenOnStop() {
        toolRun(FROM, "place_order");
        toolRun(FROM, "place_order");

        refusals.writeEndedMinutes();
        verify(audit, never()).auditIntentSideDoorRepeats(any(), any(), any(), any(), any(), anyInt(), any());

        refusals.writeAll();
        verify(audit).auditIntentSideDoorRepeats(eq(TENANT), eq("TOOL"), eq("tools/call"), eq(FROM), any(), eq(1),
                eq(List.of("broker/place_order")));
    }

    @Test
    @DisplayName("an unknown address or tenant is still counted, under 'unknown' and no tenant; a long address is "
            + "cut to fit")
    void unknownsAreCounted() {
        assertThat(refusals.refused(" ", null, "TOOL", "tools/call", "broker/a")).isTrue();
        assertThat(refusals.refused(null, "", "TOOL", "tools/call", "broker/b")).isFalse();
        String overlong = "9".repeat(300);
        assertThat(refusals.refused(TENANT, overlong, "TOOL", "tools/call", "broker/c")).isTrue();
        refusals.refused(TENANT, overlong, "TOOL", "tools/call", "broker/c");

        refusals.writeAll();

        verify(audit).auditIntentSideDoorRepeats(eq(null), eq("TOOL"), eq("tools/call"), eq("unknown"), any(), eq(1),
                eq(List.of("broker/b")));
        verify(audit).auditIntentSideDoorRepeats(eq(TENANT), eq("TOOL"), eq("tools/call"), eq("9".repeat(64)), any(),
                eq(1), eq(List.of("broker/c")));
    }

    @Test
    @DisplayName("refusals counted at the same time from many threads are none of them lost")
    void noRepeatIsLostUnderLoad() throws Exception {
        int threads = 8;
        int each = 500;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch go = new CountDownLatch(1);
        AtomicInteger firsts = new AtomicInteger();
        List<java.util.concurrent.Future<?>> done = new ArrayList<>();
        for (int t = 0; t < threads; t++) {
            done.add(pool.submit(() -> {
                go.await();
                for (int i = 0; i < each; i++) {
                    if (toolRun(FROM, "place_order")) {
                        firsts.incrementAndGet();
                    }
                }
                return null;
            }));
        }
        go.countDown();
        for (java.util.concurrent.Future<?> f : done) {
            f.get(30, TimeUnit.SECONDS);
        }
        pool.shutdown();

        refusals.writeAll();

        assertThat(firsts.get()).as("exactly one first").isEqualTo(1);
        verify(audit).auditIntentSideDoorRepeats(eq(TENANT), eq("TOOL"), eq("tools/call"), eq(FROM), any(),
                eq(threads * each - 1), any());
    }
}
