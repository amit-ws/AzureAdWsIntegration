package com.ws.wsAgenticSecurityGateway.intent.service;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Where a request's chain of the person's answers about values to add is kept (build order step 70; see
 * {@link GrantChain}): the end on the request's row, a link on each answered value-to-add hold.
 */
public interface GrantRows {

    /** A request's chain end and its value-to-add holds, as they stood at one moment. */
    record Snapshot(GrantChain.End end, List<GrantChain.Row> rows) {
    }

    /** The request's chain end and holds, read together; empty when there is no such request. */
    Optional<Snapshot> read(UUID taskId);

    /**
     * As {@link #read}, with the request's row locked until the caller's transaction ends, so no other answer to the
     * request can move its chain meanwhile, from this gateway or another copy of it.
     */
    Optional<Snapshot> readLocked(UUID taskId);

    /** Writes an answered hold's link, if it has none yet. Returns how many rows changed (0 or 1). */
    int writeLink(UUID holdId, int seq, String answer, LocalDateTime at, String link);

    /** Moves the request's chain end from {@code from} answers to {@code count}. Returns how many rows changed. */
    int moveEnd(UUID taskId, int from, int count, String last, String seal);
}
