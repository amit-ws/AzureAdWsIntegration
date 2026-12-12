package com.ws.wsAgenticSecurityGateway.security.admin;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Refused admin calls are counted per reason, address and minute, and each ended minute is written as one record with
 * its count (M0b, step 8), so a flood of refusals can't flood the records.
 */
class AdminRefusalRecorderTest {

    /** A clock the test moves. */
    static final class MovingClock extends Clock {
        private volatile Instant now;

        MovingClock(Instant start) {
            now = start;
        }

        void set(Instant at) {
            now = at;
        }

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
    }

    private final Instant minuteStart = Instant.parse("2026-12-13T01:00:00Z");

    @Test
    @DisplayName("three refusals in one minute from one address make one record with count 3, once the minute ends")
    void countedPerMinute() {
        GatewayAuditService audit = mock(GatewayAuditService.class);
        MovingClock clock = new MovingClock(minuteStart.plusSeconds(5));
        AdminRefusalRecorder recorder = new AdminRefusalRecorder(audit, clock);
        for (int i = 0; i < 3; i++) {
            recorder.refused(AdminRefusal.NO_TOKEN, "10.0.0.7");
        }
        recorder.refused(AdminRefusal.NOT_ADMIN, "10.0.0.7");
        recorder.refused(AdminRefusal.NO_TOKEN, "10.0.0.8");

        recorder.writeEndedMinutes();
        verifyNoInteractions(audit); // the minute hasn't ended

        clock.set(minuteStart.plusSeconds(61));
        recorder.writeEndedMinutes();
        verify(audit).auditAdminCallRefused("NO_TOKEN", AdminRefusal.NO_TOKEN.recorded(), "10.0.0.7", minuteStart, 3, null);
        verify(audit).auditAdminCallRefused("NOT_ADMIN", AdminRefusal.NOT_ADMIN.recorded(), "10.0.0.7", minuteStart, 1, null);
        verify(audit).auditAdminCallRefused("NO_TOKEN", AdminRefusal.NO_TOKEN.recorded(), "10.0.0.8", minuteStart, 1, null);
        assertThat(recorder.waiting()).isZero();
    }

    @Test
    @DisplayName("a refusal without a reason is ignored; one without an address is counted as unknown")
    void oddInputs() {
        GatewayAuditService audit = mock(GatewayAuditService.class);
        AdminRefusalRecorder recorder = new AdminRefusalRecorder(audit, new MovingClock(minuteStart));
        recorder.refused(null, "10.0.0.1");
        recorder.refused(AdminRefusal.EXPIRED, null);
        recorder.writeAll();
        verify(audit).auditAdminCallRefused(eq("EXPIRED"), anyString(), eq("unknown"), any(), eq(1), isNull());
        verify(audit, never()).auditAdminCallRefused(eq("NO_TOKEN"), anyString(), anyString(), any(), anyInt(), any());
    }

    @Test
    @DisplayName("refusals are counted per tenant of the verified sign-in; none or a blank one goes in the gateway's own log")
    void perTenant() {
        GatewayAuditService audit = mock(GatewayAuditService.class);
        AdminRefusalRecorder recorder = new AdminRefusalRecorder(audit, new MovingClock(minuteStart));
        recorder.refused(AdminRefusal.NOT_ADMIN, "10.0.0.7", "a.example");
        recorder.refused(AdminRefusal.NOT_ADMIN, "10.0.0.7", " a.example ");
        recorder.refused(AdminRefusal.NOT_ADMIN, "10.0.0.7", "b.example");
        recorder.refused(AdminRefusal.NOT_ADMIN, "10.0.0.7", " ");
        recorder.refused(AdminRefusal.NOT_ADMIN, "10.0.0.7");
        recorder.writeAll();
        String text = AdminRefusal.NOT_ADMIN.recorded();
        verify(audit).auditAdminCallRefused("NOT_ADMIN", text, "10.0.0.7", minuteStart, 2, "a.example");
        verify(audit).auditAdminCallRefused("NOT_ADMIN", text, "10.0.0.7", minuteStart, 1, "b.example");
        verify(audit).auditAdminCallRefused("NOT_ADMIN", text, "10.0.0.7", minuteStart, 2, null);
        verifyNoMoreInteractions(audit);
    }

    @Test
    @DisplayName("past 10,000 groups, new addresses are counted together, so memory stays bounded")
    void bounded() {
        GatewayAuditService audit = mock(GatewayAuditService.class);
        AdminRefusalRecorder recorder = new AdminRefusalRecorder(audit, new MovingClock(minuteStart));
        for (int i = 0; i < AdminRefusalRecorder.MAX_KEPT; i++) {
            recorder.refused(AdminRefusal.NO_TOKEN, "addr-" + i);
        }
        recorder.refused(AdminRefusal.NO_TOKEN, "one-more");
        recorder.refused(AdminRefusal.NO_TOKEN, "and-another");
        recorder.refused(AdminRefusal.NO_TOKEN, "addr-7"); // a known group still counts as itself
        assertThat(recorder.waiting()).isEqualTo(AdminRefusalRecorder.MAX_KEPT + 1);
        recorder.writeAll();
        verify(audit).auditAdminCallRefused("NO_TOKEN", AdminRefusal.NO_TOKEN.recorded(),
                AdminRefusalRecorder.MANY_ADDRESSES, minuteStart, 2, null);
        verify(audit).auditAdminCallRefused("NO_TOKEN", AdminRefusal.NO_TOKEN.recorded(), "addr-7", minuteStart, 2, null);
    }

    @Test
    @DisplayName("no count is lost while ended minutes are written at the same time as refusals arrive")
    void noLostCounts() throws Exception {
        GatewayAuditService audit = mock(GatewayAuditService.class);
        AtomicLong written = new AtomicLong();
        doAnswer(call -> {
            written.addAndGet(call.<Integer>getArgument(4));
            return null;
        }).when(audit).auditAdminCallRefused(anyString(), anyString(), anyString(), any(), anyInt(), any());
        MovingClock clock = new MovingClock(minuteStart);
        AdminRefusalRecorder recorder = new AdminRefusalRecorder(audit, clock);

        int threads = 8;
        int each = 5_000;
        ExecutorService pool = Executors.newFixedThreadPool(threads + 1);
        CountDownLatch go = new CountDownLatch(1);
        AtomicBoolean done = new AtomicBoolean();
        try {
            List<Future<?>> all = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                all.add(pool.submit(() -> {
                    go.await();
                    for (int i = 0; i < each; i++) {
                        recorder.refused(AdminRefusal.BAD_SIGNATURE, "10.0.0." + (i % 3));
                    }
                    return null;
                }));
            }
            Future<?> writer = pool.submit(() -> {
                go.await();
                while (!done.get()) {
                    recorder.writeBefore(Long.MAX_VALUE); // as if every minute had ended
                }
                return null;
            });
            go.countDown();
            for (Future<?> f : all) {
                f.get(30, TimeUnit.SECONDS);
            }
            done.set(true);
            writer.get(30, TimeUnit.SECONDS);
        } finally {
            pool.shutdownNow();
        }
        recorder.writeAll();
        assertThat(written).hasValue((long) threads * each);
    }
}
