package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySnapshotChangedEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The label drafter's queue (build order step 36): one run at a time on its own thread, requests that arrive while a
 * run waits are merged into it, a whole tenant covers its servers, and nothing is ever thrown at the caller.
 */
class IntentSetupListenerTest {

    /** An executor that holds tasks until the test runs them. */
    static final class Held implements Executor {
        final Deque<Runnable> tasks = new ArrayDeque<>();
        boolean refuse;

        @Override
        public void execute(Runnable task) {
            if (refuse) {
                throw new RejectedExecutionException("full");
            }
            tasks.add(task);
        }

        void runAll() {
            while (!tasks.isEmpty()) {
                tasks.poll().run();
            }
        }
    }

    private static CapabilitySnapshotChangedEvent changed(String tenant, String owner) {
        return new CapabilitySnapshotChangedEvent(tenant, "MCP", owner, UUID.randomUUID(), 1);
    }

    private static SetupService service() {
        SetupService s = mock(SetupService.class);
        when(s.reconcile(any(), any(), any(), any())).thenReturn(new SetupService.Result(0, 0, 0, 0, 0, 0));
        return s;
    }

    @Test
    @DisplayName("changes that arrive while a run waits are merged: one queued run, each server drafted once")
    void merges() {
        SetupService s = service();
        Held exec = new Held();
        IntentSetupListener l = new IntentSetupListener(s, exec, true);
        l.onChanged(changed("t1", "a"));
        l.onChanged(changed("t1", "a"));
        l.onChanged(changed("t1", "b"));
        assertThat(exec.tasks).hasSize(1);
        exec.runAll();
        verify(s, times(1)).reconcile(eq("t1"), eq("MCP"), eq("a"), any());
        verify(s, times(1)).reconcile(eq("t1"), eq("MCP"), eq("b"), any());
    }

    @Test
    @DisplayName("a whole tenant waiting covers its servers' requests")
    void wholeTenantCovers() {
        SetupService s = service();
        when(s.tenants()).thenReturn(List.of("t1"));
        Held exec = new Held();
        IntentSetupListener l = new IntentSetupListener(s, exec, true);
        l.onReady();
        l.onChanged(changed("t1", "a"));
        exec.runAll();
        verify(s, times(1)).reconcile(eq("t1"), isNull(), isNull(), any());
        verify(s, never()).reconcile(eq("t1"), eq("MCP"), eq("a"), any());
    }

    @Test
    @DisplayName("a full queue is logged, not thrown; the next change runs what waits")
    void fullQueue() {
        SetupService s = service();
        Held exec = new Held();
        exec.refuse = true;
        IntentSetupListener l = new IntentSetupListener(s, exec, true);
        l.onChanged(changed("t1", "a"));
        assertThat(exec.tasks).isEmpty();
        exec.refuse = false;
        l.onChanged(changed("t1", "b"));
        exec.runAll();
        verify(s, times(1)).reconcile(eq("t1"), eq("MCP"), eq("a"), any());
        verify(s, times(1)).reconcile(eq("t1"), eq("MCP"), eq("b"), any());
    }

    @Test
    @DisplayName("a failing run is logged and the next request still runs")
    void failureIsContained() {
        SetupService s = service();
        when(s.reconcile(eq("bad"), any(), any(), any())).thenThrow(new IllegalStateException("db down"));
        Held exec = new Held();
        IntentSetupListener l = new IntentSetupListener(s, exec, true);
        l.onChanged(changed("bad", "a"));
        exec.runAll();
        l.onChanged(changed("good", "a"));
        exec.runAll();
        verify(s, times(1)).reconcile(eq("good"), eq("MCP"), eq("a"), any());
    }

    @Test
    @DisplayName("with setup off, or a change without a tenant, nothing is drafted")
    void off() {
        SetupService s = service();
        Held exec = new Held();
        new IntentSetupListener(s, exec, false).onReady();
        new IntentSetupListener(s, exec, false).onChanged(changed("t1", "a"));
        new IntentSetupListener(s, exec, true).onChanged(changed(" ", "a"));
        new IntentSetupListener(s, exec, true).onChanged(null);
        assertThat(exec.tasks).isEmpty();
        verifyNoInteractions(s);
    }
}
