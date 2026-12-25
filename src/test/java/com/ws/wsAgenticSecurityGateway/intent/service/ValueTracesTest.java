package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.binding.Bindings;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Build order step 113: every value a step uses ends at one the person typed. What this message names counts before
 * what an earlier one did; a value a read went on to belongs to the typed one only when its own record names that one
 * and no other of its type; and an earlier value stands in only where this message leaves open what it is about. The
 * records are a support desk's: orders, payments and customers told apart by how their numbers begin.
 */
class ValueTracesTest {

    private static final DoorKinds SUPPORT = TestKinds.support();
    private static final String FIRST = "6f1c2a8e-3b7d-4c55-9a10-2e4b6d8f0a11";
    private static final String SECOND = "6f1c2a8e-3b7d-4c55-9a10-2e4b6d8f0a12";
    private static final Function<String, Bindings.View> NEVER = id -> {
        throw new AssertionError("no earlier request is looked at");
    };

    private static Map<String, String> values(String... keys) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String k : keys) {
            out.put(k, k);
        }
        return out;
    }

    private static Map<String, Object> record(String... fieldsAndValues) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < fieldsAndValues.length; i += 2) {
            out.put(fieldsAndValues[i], fieldsAndValues[i + 1]);
        }
        return out;
    }

    /** What a request's reads brought back: nothing until a test says so. */
    private static Bindings.View reads() {
        Bindings.View view = mock(Bindings.View.class);
        when(view.roots(anyString(), any(), any())).thenReturn(Set.of());
        when(view.records(anyString(), any())).thenReturn(List.of());
        return view;
    }

    /** One value a read brought back through typed ones, with its records. */
    @SafeVarargs
    private static void brought(Bindings.View view, String key, Set<String> through, Map<String, Object>... records) {
        when(view.bound(DoorKinds.TARGET, key)).thenReturn(true);
        when(view.roots(org.mockito.ArgumentMatchers.eq(DoorKinds.TARGET), org.mockito.ArgumentMatchers.eq(key),
                any())).thenAnswer(inv -> {
                    Set<String> out = new LinkedHashSet<>((Collection<String>) inv.getArgument(2));
                    out.retainAll(through);
                    return out;
                });
        when(view.records(DoorKinds.TARGET, key)).thenReturn(List.of(records));
    }

    private static TaskSpec asked(List<OfferCause> offer, String... targets) {
        List<TaskTarget> named = java.util.Arrays.stream(targets)
                .map(t -> new TaskTarget(t, 0, t.length(), TaskTarget.Provenance.LITERAL)).toList();
        return new TaskSpec(List.of(new Clause(null, Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.PLAIN,
                named, null, null, null, null, List.of(), List.of(), null, null)), List.of(), List.of(), offer,
                (CaptureInfo) null);
    }

    private static EarlierValue typed(String value, String request) {
        return new EarlierValue(value, request, 1_766_300_000L);
    }

    private static EarlierValue back(String value, String request, String through) {
        return new EarlierValue(value, request, 1_766_300_000L, null, through);
    }

    private static ValueTraces.Earlier earlier(EarlierValue... values) {
        return ValueTraces.Earlier.of(asked(List.of(OfferCause.UNNAMED)).withEarlier(List.of(values)), SUPPORT);
    }

    @Test
    @DisplayName("a value this message names is its own root, whatever else is known of it; one that isn't of the "
            + "door's kind, or that nothing leads to, traces to nothing")
    void namedFirst() {
        Bindings.View view = reads();
        brought(view, "ORD-55121", Set.of("C-2003"));
        Map<String, String> called = values("ORD-55121", "PAY-90314");
        called.put("not-of-kind", null);
        ValueTraces t = ValueTraces.of(called, values("ORD-55121"), earlier(typed("ORD-55121", FIRST)), view, SUPPORT,
                NEVER);
        assertThat(t.traced()).containsOnlyKeys("ORD-55121");
        ValueTraces.Trace own = t.traced().get("ORD-55121");
        assertThat(own.roots()).containsExactly("ORD-55121");
        assertThat(own.of()).containsExactly("ORD-55121");
        assertThat(List.of(own.earlier(), own.carried(), own.bound())).containsOnly(false);
        assertThat(t.mine()).containsOnlyKeys("ORD-55121");
        assertThat(t.unnamed()).containsOnlyKeys("PAY-90314", "not-of-kind");
        assertThat(t.anyEarlier()).isFalse();
        assertThat(t.of("PAY-90314")).isEmpty();
        assertThat(t.toString() + own).doesNotContain("ORD-").doesNotContain("PAY-");
        assertThat(ValueTraces.NONE.leftOpen(asked(List.of()), Set.of(), SUPPORT)).isTrue();
    }

    @Test
    @DisplayName("a value a read of this request brought back traces to what this message names before anything an "
            + "earlier one did, and isn't an earlier value; through an earlier order only, it is")
    void broughtBackNow() {
        Bindings.View view = reads();
        brought(view, "PAY-90314", Set.of("ORD-55121", "ORD-55120"), record("order_id", "ORD-55121", "payment_id",
                "PAY-90314"));
        ValueTraces.Trace now = ValueTraces.of(values("PAY-90314"), values("ORD-55121"),
                earlier(typed("ORD-55120", FIRST)), view, SUPPORT, NEVER).traced().get("PAY-90314");
        assertThat(now.roots()).containsExactly("ORD-55121");
        assertThat(now.of()).containsExactly("ORD-55121");
        assertThat(now.earlier()).isFalse();
        assertThat(now.bound()).isTrue();
        assertThat(now.records()).hasSize(1);

        ValueTraces before = ValueTraces.of(values("PAY-90314"), Map.of(), earlier(typed("ORD-55121", FIRST)), view,
                SUPPORT, NEVER);
        ValueTraces.Trace then = before.traced().get("PAY-90314");
        assertThat(then.roots()).containsExactly("ORD-55121");
        assertThat(then.earlier()).isTrue();
        assertThat(then.carried()).isTrue();
        assertThat(then.bound()).isTrue();
        assertThat(before.carried()).containsOnlyKeys("PAY-90314");
        assertThat(before.bound()).containsExactly("PAY-90314");
        assertThat(before.about()).containsOnlyKeys("PAY-90314", "ORD-55121");
        assertThat(before.about().get("ORD-55121")).as("only what it stands for").isNull();
    }

    @Test
    @DisplayName("a value an earlier answer brought back is read with that request's own records, as they are now; when "
            + "that request holds it no longer, its records can't be told and it belongs to nothing")
    void broughtBackEarlier() {
        Bindings.View second = reads();
        brought(second, "PAY-90314", Set.of("ORD-55121"), record("order_id", "ORD-55121", "payment_id", "PAY-90314"));
        Function<String, Bindings.View> then = id -> SECOND.equals(id) ? second : reads();
        ValueTraces.Trace t = ValueTraces.of(values("PAY-90314"), Map.of(), earlier(typed("ORD-55121", SECOND),
                back("PAY-90314", SECOND, "ORD-55121")), reads(), SUPPORT, then).traced().get("PAY-90314");
        assertThat(t.roots()).containsExactly("ORD-55121");
        assertThat(t.of()).containsExactly("ORD-55121");
        assertThat(List.of(t.earlier(), t.carried())).containsOnly(true);
        assertThat(t.bound()).as("not by this request").isFalse();
        assertThat(t.records()).hasSize(1);

        for (Function<String, Bindings.View> gone : List.<Function<String, Bindings.View>>of(id -> null,
                id -> reads())) {
            ValueTraces.Trace lost = ValueTraces.of(values("PAY-90314"), Map.of(), earlier(typed("ORD-55121", SECOND),
                    back("PAY-90314", SECOND, "ORD-55121")), reads(), SUPPORT, gone).traced().get("PAY-90314");
            assertThat(lost.records()).isNull();
            assertThat(lost.of()).isEmpty();
        }
        // this message names the order: the payment is still one from an earlier answer, but nothing is left to ask
        ValueTraces.Trace named = ValueTraces.of(values("PAY-90314"), values("ORD-55121"),
                earlier(back("PAY-90314", SECOND, "ORD-55121")), reads(), SUPPORT, then).traced().get("PAY-90314");
        assertThat(named.earlier()).isTrue();
        assertThat(named.carried()).isFalse();
        assertThat(named.of()).containsExactly("ORD-55121");
    }

    @Test
    @DisplayName("a value belongs to a typed one of another type that its record names alone of its type: never to one "
            + "only its customer links it to, never by a record naming two, never where types can't be told")
    void belongsTo() {
        Map<String, Object> own = record("order_id", "ORD-55121", "customer_id", "C-2003", "total", "42.50");
        assertThat(ValueTraces.belongsTo("PAY-90314", List.of("ORD-55121"), List.of(own), SUPPORT))
                .containsExactly("ORD-55121");
        assertThat(ValueTraces.belongsTo("PAY-90314", List.of("ORD-55121", "C-2003"), List.of(own), SUPPORT))
                .containsExactly("ORD-55121", "C-2003");
        assertThat(ValueTraces.belongsTo("PAY-90316", List.of("ORD-55121"), List.of(record("order_id", "ORD-55123",
                "customer_id", "C-2003")), SUPPORT)).as("the same customer's other order").isEmpty();
        assertThat(ValueTraces.belongsTo("PAY-90314", List.of("ORD-55121"), List.of(record("order_id", "ORD-55121",
                "replaces.order_id", "ORD-55099")), SUPPORT)).as("names two orders").isEmpty();
        assertThat(ValueTraces.belongsTo("ORD-55123", List.of("ORD-55121"), List.of(record("order_id", "ORD-55123",
                "replaces.order_id", "ORD-55121")), SUPPORT)).as("another order is never part of one").isEmpty();
        assertThat(ValueTraces.belongsTo("PAY-90314", List.of("ORD-55121"), List.of(record("total", "42.50"), own),
                SUPPORT)).as("any one of its records").containsExactly("ORD-55121");
        assertThat(ValueTraces.belongsTo("PAY-90314", List.of("ORD-55121"), null, SUPPORT)).isEmpty();
        assertThat(ValueTraces.belongsTo("PAY-90314", List.of(), List.of(own), SUPPORT)).isEmpty();
        Map<String, Object> withNull = record("order_id", "ORD-55121");
        withNull.put("note", null);
        assertThat(ValueTraces.belongsTo("PAY-90314", List.of("ORD-55121"), List.of(withNull), SUPPORT)).hasSize(1);
        assertThat(ValueTraces.belongsTo("MSFT", List.of("AAPL"), List.of(record("symbol", "MSFT", "peer", "AAPL")),
                TestKinds.finance())).as("a kind with no types").isEmpty();
    }

    @Test
    @DisplayName("a part holds its own values and what belongs to them; one nothing in this message leads to goes with a "
            + "part only beside one of its own values; a part naming none holds any")
    void heldBy() {
        Bindings.View view = reads();
        brought(view, "PAY-90314", Set.of("ORD-55121"), record("order_id", "ORD-55121", "payment_id", "PAY-90314"));
        brought(view, "PAY-90316", Set.of("ORD-55121"), record("order_id", "ORD-55123", "payment_id", "PAY-90316"));
        Clause order = asked(List.of(), "ORD-55121").clauses().get(0);
        Clause ticket = asked(List.of(), "T-10482").clauses().get(0);
        Clause any = asked(List.of()).clauses().get(0);
        Map<String, String> named = values("ORD-55121", "T-10482");
        ValueTraces.Earlier before = earlier(typed("ORD-55120", FIRST));

        ValueTraces payment = ValueTraces.of(values("PAY-90314"), named, before, view, SUPPORT, NEVER);
        assertThat(payment.heldBy(order, SUPPORT)).isTrue();
        assertThat(payment.heldBy(ticket, SUPPORT)).isFalse();
        assertThat(payment.heldBy(any, SUPPORT)).isTrue();
        assertThat(payment.coveredByNone(List.of(ticket), SUPPORT)).containsOnlyKeys("PAY-90314");
        assertThat(payment.coveredByNone(List.of(ticket, order), SUPPORT)).isEmpty();
        assertThat(ValueTraces.of(values("PAY-90316"), named, before, view, SUPPORT, NEVER).heldBy(order, SUPPORT))
                .as("another order's payment").isFalse();

        assertThat(ValueTraces.of(values("ORD-55120"), named, before, view, SUPPORT, NEVER).heldBy(ticket, SUPPORT))
                .as("only the earlier one").isFalse();
        assertThat(ValueTraces.of(values("T-10482", "ORD-55120"), named, before, view, SUPPORT, NEVER)
                .heldBy(ticket, SUPPORT)).as("beside the ticket this message names").isTrue();
        assertThat(ValueTraces.of(values("T-10482", "ORD-55121"), named, before, view, SUPPORT, NEVER)
                .heldBy(ticket, SUPPORT)).as("a value another part names").isFalse();
        assertThat(ValueTraces.NONE.heldBy(ticket, SUPPORT)).isTrue();
    }

    @Test
    @DisplayName("an earlier value stands in only where the message leaves it open: it points at something or names "
            + "nothing, every name in it was read, and it names no other value of that type or of the order it is on")
    void leftOpen() {
        Bindings.View second = reads();
        brought(second, "PAY-90314", Set.of("ORD-55121"), record("order_id", "ORD-55121", "payment_id", "PAY-90314"));
        ValueTraces.Earlier before = earlier(typed("ORD-55121", SECOND), back("PAY-90314", SECOND, "ORD-55121"));
        ValueTraces t = ValueTraces.of(values("PAY-90314"), Map.of(), before, reads(), SUPPORT, id -> second);
        for (List<OfferCause> open : List.of(List.of(OfferCause.UNNAMED), List.of(OfferCause.NOTHING_NAMED),
                List.of(OfferCause.NOTHING_NAMED, OfferCause.UNNAMED, OfferCause.COMPARISON))) {
            assertThat(t.leftOpen(asked(open), Set.of(), SUPPORT)).as(open.toString()).isTrue();
        }
        for (List<OfferCause> shut : List.of(List.<OfferCause>of(), List.of(OfferCause.COMPARISON),
                List.of(OfferCause.UNNAMED, OfferCause.DROPPED), List.of(OfferCause.NOTHING_NAMED,
                        OfferCause.NOT_READ))) {
            assertThat(t.leftOpen(asked(shut), Set.of(), SUPPORT)).as(shut.toString()).isFalse();
        }
        TaskSpec open = asked(List.of(OfferCause.UNNAMED));
        assertThat(t.leftOpen(open, Set.of("T-10482"), SUPPORT)).as("a ticket is neither").isTrue();
        assertThat(t.leftOpen(open, Set.of("ORD-55120"), SUPPORT)).as("another order is named").isFalse();
        assertThat(t.leftOpen(open, Set.of("PAY-90311"), SUPPORT)).as("another payment is named").isFalse();
        ValueTraces own = ValueTraces.of(values("ORD-55120"), values("ORD-55120"), before, reads(), SUPPORT, NEVER);
        assertThat(own.leftOpen(asked(List.of()), Set.of("ORD-55120"), SUPPORT)).as("nothing earlier in it").isTrue();
    }

    @Test
    @DisplayName("the earlier values are read as the door's kind reads them now: one it no longer reads is none, and "
            + "neither is one that came through such a value; who a send went to is never what a step is about")
    void earlierAsReadNow() {
        ValueTraces.Earlier e = earlier(typed("ord-55121", FIRST), typed("gone", FIRST), back("PAY-90314", SECOND,
                "ORD-55121"), back("PAY-90399", SECOND, "gone"), back("junk", SECOND, "ORD-55121"),
                new EarlierValue("C-2003", FIRST, 1L, EarlierValue.RECIPIENT, null));
        assertThat(e.roots()).isEqualTo(Map.of("ORD-55121", Set.of("ORD-55121"), "PAY-90314", Set.of("ORD-55121")));
        assertThat(e.typed()).containsExactly("ORD-55121");
        assertThat(e.from()).isEqualTo(Map.of("PAY-90314", SECOND));
        assertThat(e.toString()).doesNotContain("ORD-");
        assertThat(ValueTraces.Earlier.of(null, SUPPORT)).isSameAs(ValueTraces.Earlier.NONE);
        assertThat(ValueTraces.Earlier.of(asked(List.of()), SUPPORT)).isSameAs(ValueTraces.Earlier.NONE);
    }
}
