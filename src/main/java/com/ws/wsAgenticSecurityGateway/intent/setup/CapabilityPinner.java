package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityOwnerRemovedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySnapshotChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Keeps what tool servers and agents declare (engine M2, design decisions 8 and 26). It listens to the listings the
 * protocol code publishes and to admin removals, after their transaction commits, and only queues them on its own
 * thread; it never throws back at the publisher, so a listing can never stop a connect or an admin's change.
 * <ul>
 *   <li>Each event is written in its own new transaction (10 seconds), under its owner's lock.</li>
 *   <li>A listing older than one already kept for its owner in this process is recorded as late and changes nothing.
 *       The guard lives in memory and starts empty at every start, so the first listing after a restart always
 *       counts.</li>
 *   <li>With the queue full, a listing is dropped with a warning (the owner's next listing heals the records); a
 *       removal is written on the caller's thread instead, since no later listing would.</li>
 *   <li>It never listens to the registry's own change event.</li>
 * </ul>
 */
@Component
@Slf4j
public class CapabilityPinner {

    /** Each write's time limit. */
    static final int TIMEOUT_SECONDS = 10;

    /** At most one warning a minute about dropped listings or failed writes. */
    private static final long WARN_EVERY_MS = 60_000;

    private final SetupGate gate;
    private final Executor executor;
    private final CapabilitySnapshotStore store;
    private final TransactionTemplate tx;
    private final ApplicationEventPublisher publisher;

    private final Map<Owner, Long> lastApplied = new ConcurrentHashMap<>();
    private final Map<Owner, ReentrantLock> locks = new ConcurrentHashMap<>();
    private final Set<String> blankWarned = ConcurrentHashMap.newKeySet();
    private final AtomicLong lastDropWarn = new AtomicLong();
    private final AtomicInteger dropped = new AtomicInteger();
    private final AtomicLong lastFailWarn = new AtomicLong();

    /** One owner of declarations, per tenant and protocol. */
    record Owner(String tenant, String protocol, String name) {
    }

    public CapabilityPinner(SetupGate gate, @Qualifier(SetupExecutors.CAPABILITY_PIN_EXECUTOR) Executor executor,
                            CapabilitySnapshotStore store, PlatformTransactionManager transactions,
                            ApplicationEventPublisher publisher) {
        this.gate = gate;
        this.executor = executor;
        this.store = store;
        this.publisher = publisher;
        this.tx = new TransactionTemplate(transactions);
        this.tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.tx.setTimeout(TIMEOUT_SECONDS);
    }

    /** A listing: queued, never written on the publisher's thread. */
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onSync(CapabilitySyncEvent event) {
        try {
            if (!gate.isOpen() || event == null || blankTenant(event.tenant(), event.protocol(), event.owner())) {
                return;
            }
            executor.execute(() -> applySync(event, Instant.now()));
        } catch (RejectedExecutionException e) {
            int n = dropped.incrementAndGet();
            if (due(lastDropWarn)) {
                dropped.set(0);
                log.warn("{} listing(s) of what tool servers and agents declare were not kept: the queue is full. "
                        + "Each owner's next listing brings its records up to date.", n);
            }
        } catch (Exception e) {
            warnFailure("A listing couldn't be queued", e);
        }
    }

    /** An admin removal: queued, or written here when the queue is full (no later listing would heal it). */
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onOwnerRemoved(CapabilityOwnerRemovedEvent event) {
        try {
            if (!gate.isOpen() || event == null || blankTenant(event.tenant(), event.protocol(), event.owner())) {
                return;
            }
            try {
                executor.execute(() -> applyRemoval(event, Instant.now()));
            } catch (RejectedExecutionException full) {
                applyRemoval(event, Instant.now());
            }
        } catch (Exception e) {
            warnFailure("A removal couldn't be kept", e);
        }
    }

    /** Writes one listing under its owner's lock; a late one is recorded as late. Never throws. */
    void applySync(CapabilitySyncEvent event, Instant now) {
        Owner owner = new Owner(event.tenant(), event.protocol(), event.owner());
        ReentrantLock lock = locks.computeIfAbsent(owner, o -> new ReentrantLock());
        CapabilitySnapshotStore.Summary done = null;
        lock.lock();
        try {
            Long last = lastApplied.get(owner);
            boolean late = last != null && event.sequence() < last;
            done = tx.execute(status -> late ? store.recordLate(event, now) : store.apply(event, now));
            if (!late && done != null) {
                lastApplied.merge(owner, event.sequence(), Math::max);
            }
        } catch (Exception e) {
            warnFailure("What '" + event.owner() + "' declares couldn't be kept this time", e);
            return;
        } finally {
            lock.unlock();
        }
        if (done == null) {
            return;
        }
        if (!done.applied()) {
            log.info("Kept a late listing of '{}' as skipped: a newer one was already kept", event.owner());
            return;
        }
        log.info("Kept what '{}' declares ({}): {} new, {} changed, {} redeclared, {} back, {} gone, {} unchanged, "
                        + "{} not fingerprinted; listing {}", event.owner(), event.trigger(), done.newCount(),
                done.changedCount(), done.redeclaredCount(), done.returnedCount(), done.goneCount(),
                done.unchangedCount(), done.skippedCount(), done.outcomes());
        changed(owner, done);
    }

    /** Writes one removal under its owner's lock. Never throws. */
    void applyRemoval(CapabilityOwnerRemovedEvent event, Instant now) {
        Owner owner = new Owner(event.tenant(), event.protocol(), event.owner());
        ReentrantLock lock = locks.computeIfAbsent(owner, o -> new ReentrantLock());
        CapabilitySnapshotStore.Summary done;
        lock.lock();
        try {
            done = tx.execute(status -> store.remove(event, now));
            if (done != null) {
                lastApplied.merge(owner, event.sequence(), Math::max);
            }
        } catch (Exception e) {
            warnFailure("The removal of '" + event.owner() + "' couldn't be kept", e);
            return;
        } finally {
            lock.unlock();
        }
        if (done == null) {
            return;
        }
        log.info("Kept the removal of '{}': {} item(s) marked removed", event.owner(), done.removedCount());
        changed(owner, done);
    }

    private void changed(Owner owner, CapabilitySnapshotStore.Summary done) {
        if (done.changes() == 0) {
            return;
        }
        try {
            publisher.publishEvent(new CapabilitySnapshotChangedEvent(owner.tenant(), owner.protocol(), owner.name(),
                    done.syncId(), done.changes()));
        } catch (Exception e) {
            warnFailure("A listener of the kept declarations failed", e);
        }
    }

    private boolean blankTenant(String tenant, String protocol, String owner) {
        if (tenant != null && !tenant.isBlank()) {
            return false;
        }
        if (blankWarned.add(protocol + "/" + owner)) {
            log.warn("What '{}' declares isn't kept: it has no tenant", owner);
        }
        return true;
    }

    private void warnFailure(String what, Exception e) {
        if (due(lastFailWarn)) {
            log.warn("{}: {}", what, e.getMessage());
        } else {
            log.debug("{}: {}", what, e.getMessage());
        }
    }

    private static boolean due(AtomicLong last) {
        long now = System.currentTimeMillis();
        long before = last.get();
        return now - before >= WARN_EVERY_MS && last.compareAndSet(before, now);
    }

    /** The transaction every write runs in, for the tests. */
    TransactionTemplate transactionTemplate() {
        return tx;
    }
}
