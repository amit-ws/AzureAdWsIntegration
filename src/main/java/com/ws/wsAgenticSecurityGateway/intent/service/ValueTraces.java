package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.binding.Bindings;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;

import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * Build order step 113: what the values a step acts on trace to. Every value a step uses has to end at something the
 * person typed, its root: the value itself, when this message or an earlier one of the conversation names it, or the
 * typed value whose look-up brought it back. A value that traces to nothing typed isn't the request's.
 *
 * <p>What a step may do with a value depends on where its trace ends. One that ends in this message is the request's
 * own. One that is known only from an earlier message is an <em>earlier</em> value: a read may use it, and a change or
 * a send only where this message leaves open what it is about ("cancel it"), restated on the person's card.
 *
 * <p>Tracing to a typed value isn't belonging to it. "Refund order ORD-55121" covers the payment on that order's own
 * record, never one a look-up went on to from there, such as another order of the same customer: a value belongs to a
 * typed one only when the record the system wrote for it names that one, and no other of its type.
 *
 * <p>Plain code: no Spring, no state. Holds a request's values: never logged.
 *
 * @param called every value the step names for what a request is about, by key with how the door's kind shows it, in
 *               the step's order (null for one that isn't of the kind)
 * @param traced those that trace to something the person typed, by key, in the same order
 */
record ValueTraces(Map<String, String> called, Map<String, Trace> traced) {

    /** A step that names no value. */
    static final ValueTraces NONE = new ValueTraces(Map.of(), Map.of());

    ValueTraces {
        called = Collections.unmodifiableMap(new LinkedHashMap<>(called));
        traced = Collections.unmodifiableMap(new LinkedHashMap<>(traced));
    }

    /**
     * What one value traces to.
     *
     * @param shown   how the door's kind shows it (null when the door has no kind for it)
     * @param roots   the keys of the values the person typed that it traces to: itself, for one they typed
     * @param of      which of those it belongs to: itself, for one they typed
     * @param earlier whether this message doesn't lead to it on its own: the person typed it, or what it came back
     *                through, only in an earlier message, or an earlier answer brought it back
     * @param carried whether none of its roots is named in this message
     * @param bound   whether a read of this request brought it back
     * @param records what the system wrote in each record it came back in, by field: none for one the person typed;
     *                null when they can't be read any more
     */
    record Trace(String shown, Set<String> roots, Set<String> of, boolean earlier, boolean carried, boolean bound,
                 List<Map<String, Object>> records) {
        Trace {
            roots = Collections.unmodifiableSet(new LinkedHashSet<>(roots));
            of = Collections.unmodifiableSet(new LinkedHashSet<>(of));
        }

        /** Never the values. */
        @Override
        public String toString() {
            return "Trace[" + roots.size() + " roots]";
        }
    }

    /**
     * A request's values from earlier messages, by key: the keys of the typed ones each traces to, which of them the
     * person typed, and the id of the request whose answer brought back each of the others.
     */
    record Earlier(Map<String, Set<String>> roots, Set<String> typed, Map<String, String> from) {
        static final Earlier NONE = new Earlier(Map.of(), Set.of(), Map.of());

        /** A value the door's kind no longer reads isn't one, nor is one whose typed value it no longer reads. */
        static Earlier of(TaskSpec spec, DoorKinds kinds) {
            if (spec == null || spec.earlierTargets().isEmpty()) {
                return NONE;
            }
            Map<String, Set<String>> roots = new LinkedHashMap<>();
            Set<String> typed = new LinkedHashSet<>();
            Map<String, String> from = new LinkedHashMap<>();
            for (EarlierValue e : spec.earlierTargets()) {
                String key = kinds.key(DoorKinds.TARGET, e.value());
                String root = e.typed() ? key : kinds.key(DoorKinds.TARGET, e.through());
                if (key == null || root == null) {
                    continue;
                }
                roots.computeIfAbsent(key, k -> new LinkedHashSet<>()).add(root);
                if (e.typed()) {
                    typed.add(key);
                } else {
                    from.putIfAbsent(key, e.request());
                }
            }
            return new Earlier(roots, typed, from);
        }

        /** Never the values. */
        @Override
        public String toString() {
            return "Earlier[" + roots.size() + " values]";
        }
    }

    /**
     * What a step's values trace to. A value this message names is its own root. One a read of this request brought
     * back traces to the values that read came through: the ones this message names, before any from earlier ones. A
     * value that isn't of the door's kind traces to nothing.
     *
     * @param called  the step's values, by key with how the kind shows each
     * @param named   the values the request names, by key (with any the person typed again on an approved card)
     * @param earlier the request's values from earlier messages
     * @param bound   what the reads of this request brought back
     * @param then    what the reads of an earlier request brought back, by its id
     */
    static ValueTraces of(Map<String, String> called, Map<String, String> named, Earlier earlier,
                          Bindings.View bound, DoorKinds kinds, Function<String, Bindings.View> then) {
        Map<String, Trace> out = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : called.entrySet()) {
            String key = e.getKey();
            String shown = e.getValue();
            if (named.containsKey(key)) {
                out.put(key, new Trace(shown, Set.of(key), Set.of(key), false, false, false, List.of()));
                continue;
            }
            if (shown == null) {
                continue;
            }
            Set<String> now = bound.roots(DoorKinds.TARGET, key, named.keySet());
            if (!now.isEmpty()) {
                List<Map<String, Object>> records = bound.records(DoorKinds.TARGET, key);
                out.put(key, new Trace(shown, now, belongsTo(key, now, records, kinds), false, false, true, records));
                continue;
            }
            Set<String> before = bound.roots(DoorKinds.TARGET, key, earlier.typed());
            Set<String> roots = new LinkedHashSet<>(earlier.roots().getOrDefault(key, Set.of()));
            roots.addAll(before);
            if (roots.isEmpty()) {
                continue;
            }
            boolean typed = earlier.typed().contains(key);
            List<Map<String, Object>> records = List.of();
            if (!before.isEmpty()) {
                records = bound.records(DoorKinds.TARGET, key);
            } else if (!typed) {
                Bindings.View its = then.apply(earlier.from().get(key));
                records = its != null && its.bound(DoorKinds.TARGET, key) ? its.records(DoorKinds.TARGET, key) : null;
            }
            Set<String> of = new LinkedHashSet<>(typed ? Set.of(key) : Set.of());
            of.addAll(belongsTo(key, roots, records, kinds));
            out.put(key, new Trace(shown, roots, of, true, Collections.disjoint(roots, named.keySet()),
                    !before.isEmpty(), records));
        }
        return new ValueTraces(called, out);
    }

    /**
     * Which of these typed values one that came back belongs to: those of another type than its own that a record it
     * came back in names, where that record names no other value of the typed one's type. A record that names two
     * orders doesn't say whose payment it holds. Where the door's kind can't tell two values' types apart, neither
     * belongs to the other.
     *
     * @param key     the value's key
     * @param roots   the keys of the typed values it traces to
     * @param records what the system wrote in each record it came back in, by field; null when they can't be read
     */
    static Set<String> belongsTo(String key, Collection<String> roots, List<Map<String, Object>> records,
                                 DoorKinds kinds) {
        Set<String> out = new LinkedHashSet<>();
        for (Map<String, Object> record : records == null || roots.isEmpty() ? List.<Map<String, Object>>of()
                : records) {
            Set<String> names = new HashSet<>();
            for (Object raw : record.values()) {
                String k = raw == null ? null : kinds.key(DoorKinds.TARGET, String.valueOf(raw));
                if (k != null) {
                    names.add(k);
                }
            }
            for (String root : roots) {
                if (names.contains(root) && !kinds.sameType(DoorKinds.TARGET, key, root) && names.stream()
                        .allMatch(n -> n.equals(root) || !kinds.sameType(DoorKinds.TARGET, n, root))) {
                    out.add(root);
                }
            }
        }
        return out;
    }

    /** The step's values that trace to something the person typed, by key with how the kind shows each. */
    Map<String, String> mine() {
        Map<String, String> out = new LinkedHashMap<>();
        traced.forEach((key, t) -> out.put(key, t.shown()));
        return out;
    }

    /** The step's values that trace to nothing the person typed, by key with how the kind shows each. */
    Map<String, String> unnamed() {
        Map<String, String> out = new LinkedHashMap<>(called);
        out.keySet().removeAll(traced.keySet());
        return out;
    }

    /** The step's values that nothing in this message leads to, by key with how the kind shows each. */
    Map<String, String> carried() {
        Map<String, String> out = new LinkedHashMap<>();
        traced.forEach((key, t) -> {
            if (t.carried()) {
                out.put(key, t.shown());
            }
        });
        return out;
    }

    /** The keys of the step's values a read of this request brought back. */
    Set<String> bound() {
        Set<String> out = new LinkedHashSet<>();
        traced.forEach((key, t) -> {
            if (t.bound()) {
                out.add(key);
            }
        });
        return out;
    }

    /** Whether any of the step's values is an earlier one. */
    boolean anyEarlier() {
        return traced.values().stream().anyMatch(Trace::earlier);
    }

    /** The keys of the typed values one of the step's values belongs to; none for one that traces to nothing. */
    Set<String> of(String key) {
        Trace t = traced.get(key);
        return t == null ? Set.of() : t.of();
    }

    /**
     * What the step is about, for a part of the request that says something of it ("don't refund ORD-55121", "if the
     * payment failed"): its values, and the typed ones they stand for (with no shown form).
     */
    Map<String, String> about() {
        Map<String, String> out = new LinkedHashMap<>(called);
        traced.values().forEach(t -> t.roots().forEach(root -> out.putIfAbsent(root, null)));
        return out;
    }

    /**
     * Whether a part of the request holds the step's values (build order step 84): a part naming no value holds any;
     * otherwise each of the step's values is one of the part's, or belongs to one of them. A value nothing in this
     * message leads to goes with a part that names values only beside one of the part's own ("link T-10482 to that
     * order"). A value of the part the door's kind no longer reads matches nothing.
     */
    boolean heldBy(Clause part, DoorKinds kinds) {
        if (part.targets() == null || part.targets().isEmpty()) {
            return true;
        }
        Set<String> keys = new HashSet<>();
        for (TaskTarget t : part.targets()) {
            String key = t != null && t.value() != null ? kinds.key(DoorKinds.TARGET, t.value()) : null;
            if (key != null) {
                keys.add(key);
            }
        }
        boolean own = traced.isEmpty();
        for (Map.Entry<String, Trace> e : traced.entrySet()) {
            if (keys.contains(e.getKey()) || !Collections.disjoint(keys, e.getValue().of())) {
                own = true;
            } else if (!e.getValue().carried()) {
                return false;
            }
        }
        return own;
    }

    /**
     * The step's values that none of these parts covers even on its own, by key with how the kind shows each. When
     * there are none, the step only puts together values that different parts ask for.
     */
    Map<String, String> coveredByNone(List<Clause> parts, DoorKinds kinds) {
        Map<String, String> out = new LinkedHashMap<>();
        traced.forEach((key, t) -> {
            Map<String, String> one = new LinkedHashMap<>();
            one.put(key, t.shown());
            ValueTraces alone = new ValueTraces(one, Map.of(key, t));
            if (parts.stream().noneMatch(p -> alone.heldBy(p, kinds))) {
                out.put(key, t.shown());
            }
        });
        return out;
    }

    /**
     * Whether this message leaves open what a change or a send is about, so a value nothing in it leads to may be what
     * the person means: it says so itself ("cancel it", or no value at all), every name in it could be read, and it
     * names no value of the same type as that one or as what it came back through ("cancel it and BA117" is about
     * BA117, and "it" stays a question). A step with no such value needs nothing left open.
     *
     * @param named the keys of the values this message names
     */
    boolean leftOpen(TaskSpec spec, Set<String> named, DoorKinds kinds) {
        for (Map.Entry<String, Trace> e : traced.entrySet()) {
            if (!e.getValue().carried()) {
                continue;
            }
            if (!spec.leavesOpen()) {
                return false;
            }
            Set<String> types = new LinkedHashSet<>(e.getValue().roots());
            types.add(e.getKey());
            for (String n : named) {
                if (types.stream().anyMatch(v -> kinds.sameType(DoorKinds.TARGET, v, n))) {
                    return false;
                }
            }
        }
        return true;
    }

    /** Never the values. */
    @Override
    public String toString() {
        return "ValueTraces[" + called.size() + " values, " + traced.size() + " traced]";
    }
}
