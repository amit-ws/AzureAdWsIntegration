package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Build order step 113: which values from the person's earlier messages a change or a send uses, for its card to
 * restate, and the one its card asks them to pick when their words could mean more than one.
 *
 * <p>The question goes by what the person typed: the payment on an order's own record is asked about as that order
 * ("which order do you mean?"), also when another order they named never had its payment looked up. When several values
 * of one type came back through the same typed one, or the step's value belongs to none the person typed (a look-up
 * went on to it from there), the question is about those values themselves.
 *
 * <p>Plain code: no Spring, no state. Holds a request's values: never logged.
 */
final class EarlierUses {

    private EarlierUses() {
    }

    /**
     * What a step uses from earlier messages, for its card.
     *
     * @param use     the values and the pick, or null when the step uses nothing from an earlier message
     * @param settles the key of the step's value the pick settles, or null when the card asks for no pick of one: the
     *                person says themself which they mean, without seeing which the step uses, so nothing else on the
     *                card asks about that value
     */
    record Found(EarlierUse use, String settles) {
        static final Found NONE = new Found(null, null);

        /** Never the value. */
        @Override
        public String toString() {
            return "Found[" + use + "]";
        }
    }

    /**
     * What a step uses from earlier messages.
     *
     * @param spec      the request
     * @param traces    what the step's values trace to
     * @param recipient who the step sends to when that is someone an earlier send went to, else null
     * @param leftOut   the keys of the values this message says not to act on, which nobody can mean
     * @param asksWho   whether the card may ask who the send goes to: not when it has them typed again anyway
     */
    static Found of(TaskSpec spec, ValueTraces traces, String recipient, Set<String> leftOut, DoorKinds kinds,
                    boolean asksWho) {
        Sealed sealed = new Sealed(spec.earlierValues(), kinds);
        Set<EarlierUse.Used> used = new LinkedHashSet<>();
        int who = recipient == null ? -1 : sealed.recipient(kinds.key(DoorKinds.RECIPIENT, recipient));
        if (who >= 0) {
            used.add(new EarlierUse.Used(who, null));
        }
        for (Map.Entry<String, ValueTraces.Trace> e : traces.traced().entrySet()) {
            if (!e.getValue().earlier()) {
                continue;
            }
            int own = sealed.target(e.getKey());
            int its = sealed.typed(e.getValue().of());
            int at = own >= 0 ? own : its >= 0 ? its : sealed.typed(e.getValue().roots());
            if (at >= 0) {
                used.add(new EarlierUse.Used(at, own >= 0 ? null : e.getValue().shown()));
            }
        }
        if (used.isEmpty()) {
            return Found.NONE;
        }
        List<EarlierUse.Used> uses = used.stream().limit(EarlierUse.MOST_USED).toList();
        EarlierUse.Pick pick = asksWho && who >= 0 ? who(sealed, who) : null;
        if (pick != null) {
            return new Found(new EarlierUse(uses, pick), null);
        }
        for (Map.Entry<String, ValueTraces.Trace> e : traces.traced().entrySet()) {
            pick = e.getValue().carried() ? which(sealed, e.getKey(), e.getValue(), leftOut, kinds) : null;
            if (pick != null) {
                return new Found(new EarlierUse(uses, pick), e.getKey());
            }
        }
        return new Found(new EarlierUse(uses, null), null);
    }

    /** Everyone the person's earlier sends went to; null when there was one, which the card only restates. */
    private static EarlierUse.Pick who(Sealed sealed, int held) {
        List<Integer> options = new ArrayList<>();
        for (int i = 0; i < sealed.values().size(); i++) {
            if (sealed.values().get(i).recipient() && sealed.keys().get(i) != null) {
                options.add(i);
            }
        }
        return options.size() < 2 ? null : new EarlierUse.Pick(EarlierValue.RECIPIENT, null, held, most(options, held));
    }

    /**
     * What the person is asked to pick for one of the step's values, one nothing in this message leads to; null when
     * their words could only mean that one.
     */
    private static EarlierUse.Pick which(Sealed sealed, String key, ValueTraces.Trace trace, Set<String> leftOut,
                                         DoorKinds kinds) {
        int own = sealed.target(key);
        boolean typed = own >= 0 && sealed.values().get(own).typed();
        int its = sealed.typed(trace.of());
        boolean byItself = typed || its < 0 || own >= 0 && siblings(sealed, own, kinds) > 1;
        int held = byItself ? own : its;
        if (held < 0) {
            return null; // a look-up of this request went on to it: the card says where it came from
        }
        String of = sealed.keys().get(held);
        List<Integer> options = new ArrayList<>();
        for (int i = 0; i < sealed.values().size(); i++) {
            String k = sealed.keys().get(i);
            if (k == null || sealed.values().get(i).recipient() || !byItself && !sealed.values().get(i).typed()
                    || i != held && leftOut.contains(k) || !kinds.sameType(DoorKinds.TARGET, of, k)) {
                continue;
            }
            options.add(i);
        }
        return options.size() < 2 ? null
                : new EarlierUse.Pick(null, kinds.typeWord(DoorKinds.TARGET, of), held, most(options, held));
    }

    /** How many values of this one's type came back through the same typed value, this one among them. */
    private static int siblings(Sealed sealed, int own, DoorKinds kinds) {
        String through = sealed.throughs().get(own);
        int n = 0;
        for (int i = 0; i < sealed.values().size(); i++) {
            EarlierValue v = sealed.values().get(i);
            if (!v.recipient() && !v.typed() && through != null && through.equals(sealed.throughs().get(i))
                    && kinds.sameType(DoorKinds.TARGET, sealed.keys().get(own), sealed.keys().get(i))) {
                n++;
            }
        }
        return n;
    }

    /** At most a card's worth of options, the held one always among them. */
    private static List<Integer> most(List<Integer> options, int held) {
        if (options.size() <= EarlierUse.MOST_OPTIONS) {
            return options;
        }
        List<Integer> out = new ArrayList<>(options.subList(0, EarlierUse.MOST_OPTIONS));
        if (!out.contains(held)) {
            out.set(EarlierUse.MOST_OPTIONS - 1, held);
        }
        return out;
    }

    /**
     * A request's earlier values in their sealed order, each with its key as the door's kinds read it now, and the key
     * of the typed value it came back through.
     */
    private record Sealed(List<EarlierValue> values, List<String> keys, List<String> throughs) {

        Sealed(List<EarlierValue> values, DoorKinds kinds) {
            this(values, new ArrayList<>(), new ArrayList<>());
            for (EarlierValue v : values) {
                keys.add(kinds.key(v.recipient() ? DoorKinds.RECIPIENT : DoorKinds.TARGET, v.value()));
                throughs.add(v.typed() ? null : kinds.key(DoorKinds.TARGET, v.through()));
            }
        }

        /** The place of what a request was about with this key, or -1. */
        int target(String key) {
            return place(key, false);
        }

        /** The place of who a send went to with this key, or -1. */
        int recipient(String key) {
            return place(key, true);
        }

        private int place(String key, boolean recipient) {
            for (int i = 0; key != null && i < values.size(); i++) {
                if (values.get(i).recipient() == recipient && key.equals(keys.get(i))) {
                    return i;
                }
            }
            return -1;
        }

        /** The place of the first value the person typed whose key is one of these, or -1. */
        int typed(Set<String> roots) {
            for (int i = 0; i < values.size(); i++) {
                if (!values.get(i).recipient() && values.get(i).typed() && keys.get(i) != null
                        && roots.contains(keys.get(i))) {
                    return i;
                }
            }
            return -1;
        }
    }
}
