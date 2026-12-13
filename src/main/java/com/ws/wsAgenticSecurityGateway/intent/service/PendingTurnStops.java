package com.ws.wsAgenticSecurityGateway.intent.service;

import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Stops a person pressed before their turn's request existed (M1). The console's Stop can arrive while the person's
 * words are still being read, so it is kept here, under the person and the turn, and the front door stops the request
 * as soon as it is made or found. In memory: an entry lasts {@link #TTL}, at most {@link #MAX_PER_PERSON} per person
 * and {@link #MAX_TOTAL} in all. Entries are lost on a restart; the console sends its Stop again when the stopped turn
 * ends, which covers that. A pending Stop only ever takes authority away.
 */
@Component
public class PendingTurnStops {

    /** Longer than reading a request can take (its time limit is seconds), short enough to forget stale turns. */
    static final Duration TTL = Duration.ofMinutes(2);
    static final int MAX_PER_PERSON = 20;
    static final int MAX_TOTAL = 50_000;

    /**
     * Whose turn: the tenant, the person and their sign-in provider, the console that sent the turn, and the turn id.
     * The same key the front door reads from the person's token when it makes or reuses the turn's request.
     */
    public record Key(String tenant, String sub, String idp, String azp, String turnId) {
        Person person() {
            return new Person(tenant, sub, idp);
        }
    }

    private record Person(String tenant, String sub, String idp) {
    }

    /** In the order they were added; with one time limit for all, the oldest expire first. */
    private final LinkedHashMap<Key, Instant> pending = new LinkedHashMap<>();
    private final Map<Person, Integer> perPerson = new HashMap<>();

    /**
     * Keeps a Stop for the turn. Returns false, keeping nothing, when the person or the store already holds as many
     * as it may; true when it is kept (or was already).
     */
    public synchronized boolean add(Key key, Instant now) {
        if (key == null) {
            return false;
        }
        purge(now);
        if (pending.containsKey(key)) {
            return true;
        }
        Person who = key.person();
        int mine = perPerson.getOrDefault(who, 0);
        if (mine >= MAX_PER_PERSON || pending.size() >= MAX_TOTAL) {
            return false;
        }
        pending.put(key, now.plus(TTL));
        perPerson.put(who, mine + 1);
        return true;
    }

    /** Takes the turn's Stop, if one is kept and still fresh: true once, then it is gone. */
    public synchronized boolean take(Key key, Instant now) {
        if (key == null || pending.isEmpty()) {
            return false;
        }
        Instant until = pending.get(key);
        if (until == null) {
            return false;
        }
        drop(key);
        return now.isBefore(until);
    }

    /** Forgets the turn's Stop, if one is kept. */
    public synchronized void forget(Key key) {
        if (key != null && pending.containsKey(key)) {
            drop(key);
        }
    }

    synchronized int size() {
        return pending.size();
    }

    private void purge(Instant now) {
        Iterator<Map.Entry<Key, Instant>> it = pending.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<Key, Instant> e = it.next();
            if (now.isBefore(e.getValue())) {
                return; // the rest were added later, so they expire later
            }
            it.remove();
            countDown(e.getKey().person());
        }
    }

    private void drop(Key key) {
        pending.remove(key);
        countDown(key.person());
    }

    private void countDown(Person who) {
        perPerson.computeIfPresent(who, (k, n) -> n <= 1 ? null : n - 1);
    }
}
