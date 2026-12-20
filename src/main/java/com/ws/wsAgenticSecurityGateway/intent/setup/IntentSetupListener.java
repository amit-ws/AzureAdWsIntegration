package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityProfileChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySnapshotChangedEvent;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

import java.time.Instant;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Drafts labels when a server or agent connects or changes (build order step 36): one queue, on the drafter's own
 * thread. Requests that arrive while a run waits are merged, so a burst of changes costs one run per server or agent.
 * It runs when the gateway is ready (every tenant) and whenever what a server or agent declares changes (that one),
 * with intent checks on, watch only or off: drafting changes no label and no decision. It also runs for an agent whose
 * gateway profiles change (its skills hand work to it once it has one) and for a server marked trusted or no longer
 * (build order step 39), after the change is saved. Never throws.
 */
@Slf4j
@Component
public class IntentSetupListener {

    /** One run: a whole tenant (protocol and owner null) or one server or agent of it. */
    record Work(String tenant, String protocol, String owner) {
        static Work all(String tenant) {
            return new Work(tenant, null, null);
        }

        boolean whole() {
            return protocol == null || owner == null;
        }
    }

    private final SetupService setup;
    private final Executor executor;
    private final boolean on;
    private final Set<Work> pending = ConcurrentHashMap.newKeySet();
    private final AtomicBoolean queued = new AtomicBoolean();

    @Autowired
    public IntentSetupListener(SetupService setup, @Qualifier(SetupExecutors.LABEL_DRAFT_EXECUTOR) Executor executor,
                               SetupGate gate) {
        this(setup, executor, gate.isOpen());
    }

    IntentSetupListener(SetupService setup, Executor executor, boolean on) {
        this.setup = setup;
        this.executor = executor;
        this.on = on;
    }

    // After the development setup (@Order(150)) and the automatic version check (@Order(160)).
    @EventListener(ApplicationReadyEvent.class)
    @Order(170)
    public void onReady() {
        if (!on) {
            return;
        }
        List<String> tenants;
        try {
            tenants = setup.tenants();
        } catch (RuntimeException e) {
            log.warn("The label drafter couldn't read which tenants have kept declarations ({}); it runs again when a "
                    + "server or agent changes", e.getClass().getSimpleName());
            return;
        }
        for (String tenant : tenants) {
            request(Work.all(tenant));
        }
    }

    @EventListener(CapabilitySnapshotChangedEvent.class)
    @Order(170)
    public void onChanged(CapabilitySnapshotChangedEvent event) {
        if (on && event != null && event.tenant() != null && !event.tenant().isBlank()) {
            request(new Work(event.tenant(), event.protocol(), event.owner()));
        }
    }

    /** An agent's gateway profiles changed: its skills are drafted again, in every tenant that keeps it. */
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    @Order(170)
    public void onProfileChanged(CapabilityProfileChangedEvent event) {
        if (!on || event == null || event.getAffectedAgentNames() == null
                || event.getAffectedAgentNames().isEmpty()) {
            return;
        }
        List<String> tenants;
        try {
            tenants = setup.tenants();
        } catch (RuntimeException e) {
            log.warn("The label drafter couldn't read which tenants keep agents whose profiles changed ({}); their "
                    + "skills are drafted again with their next change", e.getClass().getSimpleName());
            return;
        }
        for (String tenant : tenants) {
            for (String agent : event.getAffectedAgentNames()) {
                if (agent != null && !agent.isBlank()) {
                    request(new Work(tenant, "A2A", agent));
                }
            }
        }
    }

    /** A server was marked trusted, or no longer: its tools are drafted again. */
    @EventListener(TrustMarks.Changed.class)
    @Order(170)
    public void onMarkChanged(TrustMarks.Changed event) {
        if (on && event != null && event.tenant() != null && event.protocol() != null && event.owner() != null) {
            request(new Work(event.tenant(), event.protocol(), event.owner()));
        }
    }

    /** The local model's suggestions for drafts' blanks (build order step 42); absent in tests. */
    private volatile ModelGapFiller gapFiller;

    @Autowired(required = false)
    void setGapFiller(ModelGapFiller gapFiller) {
        this.gapFiller = gapFiller;
    }

    void request(Work work) {
        pending.add(work);
        schedule();
    }

    private void schedule() {
        if (!queued.compareAndSet(false, true)) {
            return; // a run is waiting or running: it takes this request too
        }
        try {
            executor.execute(this::drain);
        } catch (RejectedExecutionException e) {
            queued.set(false);
            log.warn("The label drafter's queue is full; the waiting requests run with the next change");
        }
    }

    void drain() {
        try {
            Iterator<Work> it = pending.iterator();
            while (it.hasNext()) {
                Work w = it.next();
                it.remove();
                if (!w.whole() && pending.contains(Work.all(w.tenant()))) {
                    continue; // the whole tenant runs anyway
                }
                if (w.whole()) {
                    // this run reads the whole tenant as it is now, so the requests already waiting for its
                    // servers are covered; one that arrives while it runs runs after it
                    pending.removeIf(x -> !x.whole() && x.tenant().equals(w.tenant()));
                }
                run(w);
                it = pending.iterator();
            }
        } finally {
            queued.set(false);
            if (!pending.isEmpty()) {
                schedule();
            }
        }
    }

    private void run(Work w) {
        try {
            SetupService.Result r = setup.reconcile(w.tenant(), w.protocol(), w.owner(), Instant.now());
            if (r.changed()) {
                log.info("Label drafts for tenant '{}'{}: {} drafted for review, {} closed", w.tenant(),
                        w.whole() ? "" : " ('" + w.owner() + "')", r.drafted(), r.closed());
            }
            ModelGapFiller g = gapFiller;
            if (g != null && r.drafted() > 0) {
                g.kick(); // the local model may fill the new drafts' blanks, as evidence only (build order step 42)
            }
            if (r.addressUnknown() > 0) {
                log.info("{} tool(s) or skill(s) of tenant '{}' can't be drafted yet: their server or agent address "
                        + "isn't known until it connects again", r.addressUnknown(), w.tenant());
            }
            if (r.unreadable() > 0) {
                log.warn("{} tool(s) or skill(s) of tenant '{}' couldn't be drafted this run; the next change tries "
                        + "again", r.unreadable(), w.tenant());
            }
        } catch (IllegalStateException e) {
            // the gateway's own words, such as a missing unique key and how to fix it
            log.warn("The label drafter couldn't finish for tenant '{}': {}", w.tenant(), e.getMessage());
        } catch (RuntimeException e) {
            log.warn("The label drafter couldn't finish for tenant '{}' ({}); it runs again when a server or agent "
                    + "changes", w.tenant(), e.getClass().getSimpleName());
        }
    }
}
