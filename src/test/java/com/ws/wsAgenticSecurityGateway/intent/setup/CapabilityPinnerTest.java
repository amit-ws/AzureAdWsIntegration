package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityOwnerRemovedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityRegistryChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySnapshotChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.SimpleTransactionStatus;

import java.lang.reflect.Method;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** The pinner queues, guards each owner's order, never throws, and writes nothing while the setup is off. */
class CapabilityPinnerTest {

    private static final Executor DIRECT = Runnable::run;
    private static final Executor FULL = r -> {
        throw new RejectedExecutionException("full");
    };

    private final CapabilitySnapshotStore store = mock(CapabilitySnapshotStore.class);
    private final PlatformTransactionManager transactions = mock(PlatformTransactionManager.class);
    private final List<Object> published = new ArrayList<>();
    private final ApplicationEventPublisher publisher = published::add;

    CapabilityPinnerTest() {
        when(transactions.getTransaction(any())).thenReturn(new SimpleTransactionStatus());
        when(store.apply(any(), any())).thenReturn(summary(true, 0));
        when(store.recordLate(any(), any())).thenReturn(summary(false, 0));
        when(store.remove(any(), any())).thenReturn(summary(true, 0));
    }

    @Test
    void withTheSetupOffNothingIsWritten() {
        CapabilityPinner pinner = pinner(false, DIRECT);

        pinner.onSync(sync("t", "srv", 1));
        pinner.onOwnerRemoved(removed("t", "srv", 2));

        verifyNoInteractions(store);
    }

    @Test
    void aFullQueueDropsAListingButWritesARemovalOnTheCallersThread() {
        CapabilityPinner pinner = pinner(true, FULL);

        assertThatCode(() -> pinner.onSync(sync("t", "srv", 1))).doesNotThrowAnyException();
        verify(store, never()).apply(any(), any());

        pinner.onOwnerRemoved(removed("t", "srv", 2));
        verify(store, times(1)).remove(argThat(e -> e.owner().equals("srv")), any());
    }

    @Test
    void anOwnerWithNoTenantWritesNothing() {
        CapabilityPinner pinner = pinner(true, DIRECT);

        pinner.onSync(sync(" ", "srv", 1));
        pinner.onOwnerRemoved(removed(null, "srv", 2));

        verifyNoInteractions(store);
    }

    @Test
    void itNeverListensToTheRegistrysOwnEvent() {
        for (Method m : CapabilityPinner.class.getDeclaredMethods()) {
            assertThat(Arrays.asList(m.getParameterTypes())).as(m.getName())
                    .doesNotContain(CapabilityRegistryChangedEvent.class);
        }
    }

    @Test
    void aLowerListingInTheSameRunIsLate_butAFreshStartAppliesTheFirstOne() {
        CapabilityPinner running = pinner(true, DIRECT);
        running.onSync(sync("t", "srv", 5));
        running.onSync(sync("t", "srv", 3));
        verify(store, times(1)).apply(any(), any());
        verify(store, times(1)).recordLate(argThat(e -> e.sequence() == 3), any());

        // another owner, or the same owner in another tenant, has its own order
        running.onSync(sync("t", "other", 1));
        running.onSync(sync("t2", "srv", 1));
        verify(store, times(3)).apply(any(), any());

        // a restart: the counter starts again at 1, and the first listing counts whatever was kept before
        CapabilityPinner restarted = pinner(true, DIRECT);
        restarted.onSync(sync("t", "srv", 1));
        verify(store, times(4)).apply(any(), any());
    }

    @Test
    void aRemovalCountsInTheOwnersOrder() {
        CapabilityPinner pinner = pinner(true, DIRECT);
        pinner.onOwnerRemoved(removed("t", "srv", 7));
        pinner.onSync(sync("t", "srv", 6));
        verify(store, times(1)).recordLate(any(), any());
        verify(store, never()).apply(any(), any());
    }

    @Test
    void everyWriteIsItsOwnNewTransaction() {
        CapabilityPinner pinner = pinner(true, DIRECT);
        assertThat(pinner.transactionTemplate().getPropagationBehavior())
                .isEqualTo(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        assertThat(pinner.transactionTemplate().getTimeout()).isEqualTo(CapabilityPinner.TIMEOUT_SECONDS);
    }

    @Test
    void aFailedWriteIsLoggedNeverThrown_andDoesNotMoveTheOrder() {
        when(store.apply(any(), any())).thenThrow(new IllegalStateException("database down"))
                .thenReturn(summary(true, 0));
        CapabilityPinner pinner = pinner(true, DIRECT);

        assertThatCode(() -> pinner.onSync(sync("t", "srv", 5))).doesNotThrowAnyException();
        pinner.onSync(sync("t", "srv", 4));

        verify(store, times(2)).apply(any(), any());
        verify(store, never()).recordLate(any(), any());
    }

    @Test
    void aChangeIsAnnouncedAfterTheWrite_andNoChangeIsNot() {
        CapabilityPinner pinner = pinner(true, DIRECT);
        pinner.onSync(sync("t", "srv", 1));
        assertThat(published).isEmpty();

        when(store.apply(any(), any())).thenReturn(summary(true, 2));
        pinner.onSync(sync("t", "srv", 2));
        assertThat(published).singleElement().isInstanceOfSatisfying(CapabilitySnapshotChangedEvent.class, e -> {
            assertThat(e.owner()).isEqualTo("srv");
            assertThat(e.changes()).isEqualTo(2);
        });
    }

    private CapabilityPinner pinner(boolean open, Executor executor) {
        return new CapabilityPinner(new SetupGate(open, true), executor, store, transactions, publisher);
    }

    private static CapabilitySyncEvent sync(String tenant, String owner, long sequence) {
        return new CapabilitySyncEvent(tenant, "MCP", owner, null, CapabilitySyncEvent.Trigger.CONNECT, sequence,
                Instant.now(), Map.of("TOOL", ListingOutcome.completed(0)), List.of(), List.of(), List.of(), null,
                null, "2025-06-18", null, null);
    }

    private static CapabilityOwnerRemovedEvent removed(String tenant, String owner, long sequence) {
        return new CapabilityOwnerRemovedEvent(tenant, "MCP", owner, sequence, Instant.now());
    }

    private static CapabilitySnapshotStore.Summary summary(boolean applied, int changes) {
        return new CapabilitySnapshotStore.Summary(UUID.randomUUID(), applied, changes, changes, 0, 0, 0, 0, 0, 0, 0,
                "TOOL=COMPLETED:0");
    }
}
