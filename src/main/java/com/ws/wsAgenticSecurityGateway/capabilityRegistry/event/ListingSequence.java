package com.ws.wsAgenticSecurityGateway.capabilityRegistry.event;

import java.util.concurrent.atomic.AtomicLong;

/**
 * A process-wide counter stamped on every listing when it completes (and on every removal when it is published), so
 * the writer can keep the newest listing when an older one's commit lands late. It restarts at 1 on every boot and is
 * compared in memory only.
 */
public final class ListingSequence {

    private static final AtomicLong LAST = new AtomicLong();

    private ListingSequence() {
    }

    /** The next value, higher than every value given before in this process. */
    public static long next() {
        return LAST.incrementAndGet();
    }
}
