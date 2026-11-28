package com.ws.wsAgenticSecurityGateway.intent.service;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A per-person limit on new captures (intent-authZ MVP): at most N new captures per person in any rolling minute.
 * The local model serves one request at a time, so without a limit one person sending many new messages quickly
 * could keep it busy and push other people's requests into the fallback.
 *
 * <p>Only allowed attempts count; a refused attempt uses up nothing. In memory, one gateway copy (as the MVP).
 */
final class CaptureRateLimiter {

    private static final long WINDOW_MS = 60_000L;

    private final Map<String, Deque<Long>> starts = new ConcurrentHashMap<>();

    /**
     * True if this person may start another capture now, and records it; false if they're at the limit.
     *
     * @param person      who is asking (tenant + person id)
     * @param perMinute   the limit; zero or less means no limit
     * @param nowMillis   the time of the attempt
     */
    boolean tryAcquire(String person, int perMinute, long nowMillis) {
        if (perMinute <= 0) {
            return true;
        }
        Deque<Long> times = starts.computeIfAbsent(person, k -> new ArrayDeque<>());
        synchronized (times) {
            while (!times.isEmpty() && nowMillis - times.peekFirst() >= WINDOW_MS) {
                times.pollFirst();
            }
            if (times.size() >= perMinute) {
                return false;
            }
            times.addLast(nowMillis);
            return true;
        }
    }
}
