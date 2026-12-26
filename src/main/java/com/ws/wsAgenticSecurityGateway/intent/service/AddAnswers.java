package com.ws.wsAgenticSecurityGateway.intent.service;

import lombok.extern.slf4j.Slf4j;

import java.time.Instant;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * The person's answers about values to add in one request (build order step 69), for one step's checks. They are read
 * from the database once, the first time a check needs them, and never for a step that reads no value the request
 * doesn't name. A value the person added counts as named for the request's reads; one still waiting, declined or not
 * answered in time doesn't. If they can't be read, no value counts as added and none as asked: the step is offered
 * again, and the hold decided under the request's lock reads them again before anything is stored.
 */
@Slf4j
public final class AddAnswers {

    /** No answers: a request's test run, or checks with no store of answers. */
    public static final AddAnswers NONE = new AddAnswers(v -> null, () -> HoldStore.AddLedger.EMPTY);

    /**
     * Build order step 86: the key of the one row a request's reads about no one value share on its "Add these?" card
     * (top movers, a departures board). No value's key starts with this character: a kind refuses a value with a control
     * character in it, and a value of no kind starts with another one.
     */
    public static final String WIDE = "\u0001wide";

    private final Function<String, String> identity;
    private final Supplier<HoldStore.AddLedger> reader;
    private final Set<String> watchAsked;
    private HoldStore.AddLedger ledger;

    /**
     * @param identity a value's identity in the request, from its key in the door's kind
     * @param reader   reads the request's answers (once)
     */
    AddAnswers(Function<String, String> identity, Supplier<HoldStore.AddLedger> reader) {
        this(identity, reader, Set.of());
    }

    /**
     * @param watchAsked Watch only: the values (by identity) the request's earlier Watch only steps would have asked
     *                   the person to add, counted as asked and still waiting, as On's rows for them would be
     */
    AddAnswers(Function<String, String> identity, Supplier<HoldStore.AddLedger> reader, Set<String> watchAsked) {
        this.identity = identity;
        this.reader = reader;
        this.watchAsked = watchAsked == null ? Set.of() : watchAsked;
    }

    /** Whether the person added this value (by its key in the door's kind) to the request. */
    public boolean added(String valueKey) {
        HoldStore.AddAnswer a = answer(valueKey);
        return a != null && a.added();
    }

    /** Whether the request already asked the person about this value, whatever became of it. */
    public boolean asked(String valueKey) {
        if (answer(valueKey) != null) {
            return true;
        }
        String id = valueKey == null ? null : identity.apply(valueKey);
        return id != null && watchAsked.contains(id);
    }

    /** How many values the request has asked the person to add in all. */
    public int askedCount() {
        HoldStore.AddLedger l = ledger();
        int watched = 0;
        for (String id : watchAsked) {
            if (!l.answers().containsKey(id)) {
                watched++;
            }
        }
        return l.asked() + watched;
    }

    /**
     * Build order step 115: whether the person already said what to add to the request: they answered for at least one
     * of the values it asked about, adding it or not, and none still waits for them. In Watch only nobody is asked, so
     * the values it would have asked about count as waiting.
     */
    public boolean answered(Instant now) {
        boolean any = false;
        for (HoldStore.AddAnswer a : ledger().answers().values()) {
            if (a.added()) {
                any = true;
            } else if (a.waitingAt(now)) {
                return false;
            } else {
                any |= a.declined();
            }
        }
        return any && watchAsked.isEmpty();
    }

    private HoldStore.AddAnswer answer(String valueKey) {
        String id = valueKey == null ? null : identity.apply(valueKey);
        return id == null ? null : ledger().answers().get(id);
    }

    private synchronized HoldStore.AddLedger ledger() {
        if (ledger == null) {
            try {
                ledger = reader.get();
            } catch (RuntimeException e) {
                log.warn("Intent: the person's answers about values to add couldn't be read ({}); none counts as added",
                        e.getClass().getSimpleName());
                ledger = HoldStore.AddLedger.EMPTY;
            }
            if (ledger == null) {
                ledger = HoldStore.AddLedger.EMPTY;
            }
        }
        return ledger;
    }
}
