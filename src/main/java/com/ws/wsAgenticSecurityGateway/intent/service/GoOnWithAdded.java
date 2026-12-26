package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.UUID;

/**
 * Build order step 115: whether the person can finish an answer with what they added to its request. A step that reads
 * values the request doesn't name waits on the "Add these?" card. Once the person adds one, that step runs, but the
 * answer it was for has already come back without it. So, while the request may still run, they can have the answer
 * finished: a new turn on the same request, in which what they added counts for what it reads, as for any later step of
 * the request. It allows nothing else: every step of that turn is checked like any other.
 *
 * <p>Offered once for what was added: from the last value the person added until a turn goes on with the request.
 * Another value added after that offers it again. Only values the request's record of answers vouches for count, so
 * nothing changed in the tables can offer it. The request's box and the front door ask the same question here, so the
 * box never offers what the door then refuses.
 */
@Slf4j
@Component
public class GoOnWithAdded {

    private final HoldStore holds;
    private final RunStore runs;

    public GoOnWithAdded(HoldStore holds, RunStore runs) {
        this.holds = holds;
        this.runs = runs;
    }

    /**
     * Whether the request's answer can be finished now with what the person added. Never throws: unread is no.
     *
     * @param ownRun the run of the turn that asks to go on with it, or null when no turn asks (the request's box)
     */
    public boolean ready(StoredTask t, UUID ownRun, Instant now) {
        if (t == null || t.envelope() == null || now == null || !TaskStore.ACTIVE.equals(t.status()) || t.superseded()
                || now.getEpochSecond() >= t.envelope().exp()) {
            return false;
        }
        try {
            LocalDateTime added = holds.addLedger(t.id()).lastAdded();
            return added != null && runs.lastGoneOnWith(t.envelope().tenant(), t.id(), ownRun)
                    .filter(at -> !added.isAfter(at)).isEmpty();
        } catch (RuntimeException e) {
            log.warn("Request {}: couldn't tell whether its answer can be finished with what the person added ({})",
                    t.id(), e.getClass().getSimpleName());
            return false;
        }
    }
}
