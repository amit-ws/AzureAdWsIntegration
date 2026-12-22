package com.ws.wsAgenticSecurityGateway.sts.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;

/**
 * Build order step 90: the {@code ws_handed} claim, sealed into the token of work handed to another agent. It says
 * which of the request's values the handover's message names, as their places ({@code ids}) in the request's list of
 * values that work may carry, and how long that list is ({@code of}); never the values themselves. The other agent's
 * changes and sends may use only those values, and with none it may only read. Work that agent hands on carries no
 * more than it was given, so each hop is narrowed and none is widened, as a token exchange narrows each hop's scope.
 *
 * <p>One strict definition for both sides, as for {@link ApprovalClaim}: anything that isn't exactly that shape
 * carries no values, so the agent may only read.
 */
public final class HandedClaim {

    /** The claim's name in the token. */
    public static final String NAME = "ws_handed";
    static final String OF = "of";
    static final String IDS = "ids";
    /** The most values a request's list holds; values past it are never handed on. */
    public static final int MOST = 64;

    private HandedClaim() {
    }

    /**
     * Which of the request's values a handover carries: their places in a list of {@code of} values, each once, in
     * order.
     */
    public record Value(int of, List<Integer> ids) {

        /** Nothing carried: the agent may only read. */
        public static final Value READS_ONLY = new Value(0, List.of());

        public Value {
            if (of < 0 || of > MOST) {
                throw new IllegalArgumentException("of must be from 0 to " + MOST);
            }
            TreeSet<Integer> sorted = new TreeSet<>();
            for (Integer id : ids == null ? List.<Integer>of() : ids) {
                if (id == null || id < 0 || id >= of) {
                    throw new IllegalArgumentException("each id must be a place in the list");
                }
                sorted.add(id);
            }
            ids = List.copyOf(sorted);
        }

        /** Whether it carries none of the request's values, so the agent may only read. */
        public boolean readsOnly() {
            return ids.isEmpty();
        }
    }

    /** The claim for what a handover carries, or {@code null} for none. */
    public static Map<String, Object> toClaim(Value v) {
        if (v == null) {
            return null;
        }
        Map<String, Object> claim = new LinkedHashMap<>();
        claim.put(OF, v.of());
        claim.put(IDS, v.ids());
        return Collections.unmodifiableMap(claim);
    }

    /**
     * What a claim value says a handover carries, or empty when it isn't exactly {@code {of, ids}}: a map with those
     * two keys and nothing else, a whole number of values from 0 to {@value #MOST}, and a list of whole numbers, each a
     * place in the list, in increasing order with none twice. Never throws.
     */
    public static Optional<Value> fromClaim(Object claim) {
        if (!(claim instanceof Map<?, ?> map) || map.size() != 2) {
            return Optional.empty();
        }
        if (!(map.get(OF) instanceof Number of) || !(map.get(IDS) instanceof List<?> ids)) {
            return Optional.empty();
        }
        long n = of.longValue();
        if (n < 0 || n > MOST || of.doubleValue() != (double) n || ids.size() > n) {
            return Optional.empty();
        }
        List<Integer> out = new ArrayList<>(ids.size());
        long last = -1;
        for (Object o : ids) {
            if (!(o instanceof Number x)) {
                return Optional.empty();
            }
            long i = x.longValue();
            if (x.doubleValue() != (double) i || i <= last || i >= n) {
                return Optional.empty();
            }
            out.add((int) i);
            last = i;
        }
        return Optional.of(new Value((int) n, out));
    }
}
