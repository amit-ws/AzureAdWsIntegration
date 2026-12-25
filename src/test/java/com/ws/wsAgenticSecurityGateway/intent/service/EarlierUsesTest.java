package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 113: what a card says a step uses from earlier messages, and the one question it asks. The question
 * goes by what the person typed ("which order?"), offers every one they could mean, and is asked only when their words
 * could mean more than one.
 */
class EarlierUsesTest {

    private static final DoorKinds SUPPORT = TestKinds.support();
    private static final String REQUEST = "6f1c2a8e-3b7d-4c55-9a10-2e4b6d8f0a11";

    private static EarlierValue typed(String value) {
        return new EarlierValue(value, REQUEST, 1_766_300_000L);
    }

    private static EarlierValue back(String value, String through) {
        return new EarlierValue(value, REQUEST, 1_766_300_000L, null, through);
    }

    private static EarlierValue sent(String to) {
        return new EarlierValue(to, REQUEST, 1_766_300_000L, EarlierValue.RECIPIENT, null);
    }

    private static TaskSpec with(EarlierValue... earlier) {
        return new TaskSpec(List.of(new Clause(null, Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.PLAIN,
                List.of(), null, null, null, null, List.of(), List.of(), null, null)), List.of(), List.of(),
                List.of(OfferCause.UNNAMED), (CaptureInfo) null).withEarlier(List.of(earlier));
    }

    /** A step's one value that nothing in this message leads to: its key, its typed roots, and which it belongs to. */
    private static ValueTraces uses(String key, Set<String> roots, Set<String> of) {
        Map<String, String> called = new LinkedHashMap<>();
        called.put(key, key);
        return new ValueTraces(called, Map.of(key, new ValueTraces.Trace(key, roots, of, true, true, false,
                List.of())));
    }

    private static EarlierUses.Found found(TaskSpec spec, ValueTraces traces) {
        return EarlierUses.of(spec, traces, null, Set.of(), SUPPORT, true);
    }

    private static EarlierUse.Used at(int place) {
        return new EarlierUse.Used(place, null);
    }

    @Test
    @DisplayName("a value the person typed: every other of its type is one they could mean, nothing of another type is")
    void typedValue() {
        TaskSpec spec = with(typed("ORD-55120"), typed("T-10482"), typed("ORD-55121"), back("PAY-90311", "ORD-55120"),
                sent("ann@example.com"));
        EarlierUses.Found f = found(spec, uses("ORD-55121", Set.of("ORD-55121"), Set.of("ORD-55121")));
        assertThat(f.use()).isEqualTo(new EarlierUse(List.of(at(2)), new EarlierUse.Pick(null, "order", 2,
                List.of(0, 2))));
        assertThat(f.settles()).isEqualTo("ORD-55121");
        assertThat(f.toString()).doesNotContain("ORD-");
        EarlierUses.Found only = found(spec, uses("T-10482", Set.of("T-10482"), Set.of("T-10482")));
        assertThat(only.use()).as("the one ticket is only restated").isEqualTo(new EarlierUse(List.of(at(1)), null));
        assertThat(only.settles()).isNull();
    }

    @Test
    @DisplayName("a payment that came back for an order is asked about as that order, among the orders the person typed, "
            + "also one whose payment was never looked up")
    void askedAboutAsItsOrder() {
        TaskSpec spec = with(typed("ORD-55120"), typed("ORD-55121"), typed("ORD-55122"), back("PAY-90314",
                "ORD-55121"));
        EarlierUses.Found f = found(spec, uses("PAY-90314", Set.of("ORD-55121"), Set.of("ORD-55121")));
        assertThat(f.use()).isEqualTo(new EarlierUse(List.of(at(3)), new EarlierUse.Pick(null, "order", 1,
                List.of(0, 1, 2))));
        assertThat(f.settles()).as("what the step itself uses").isEqualTo("PAY-90314");
        // brought back by this request's own look-up, so it has no place of its own
        EarlierUses.Found now = found(with(typed("ORD-55120"), typed("ORD-55121")), uses("PAY-90314",
                Set.of("ORD-55121"), Set.of("ORD-55121")));
        assertThat(now.use()).isEqualTo(new EarlierUse(List.of(new EarlierUse.Used(1, "PAY-90314")),
                new EarlierUse.Pick(null, "order", 1, List.of(0, 1))));
    }

    @Test
    @DisplayName("two payments that came back through one customer are asked about themselves, and so is a value that "
            + "belongs to none the person typed; a value with no place and no owner is only said")
    void askedAboutThemselves() {
        TaskSpec spec = with(typed("C-2001"), back("PAY-90311", "C-2001"), back("PAY-90312", "C-2001"),
                back("ORD-55120", "C-2001"));
        assertThat(found(spec, uses("PAY-90312", Set.of("C-2001"), Set.of("C-2001"))).use().pick())
                .isEqualTo(new EarlierUse.Pick(null, "payment", 2, List.of(1, 2)));
        assertThat(found(spec, uses("PAY-90312", Set.of("C-2001"), Set.of())).use().pick())
                .isEqualTo(new EarlierUse.Pick(null, "payment", 2, List.of(1, 2)));
        assertThat(found(spec, uses("ORD-55120", Set.of("C-2001"), Set.of("C-2001"))).use())
                .as("the customer's one order: the one customer is all they could mean")
                .isEqualTo(new EarlierUse(List.of(at(3)), null));
        EarlierUses.Found farther = found(spec, uses("SUB-7001", Set.of("C-2001"), Set.of()));
        assertThat(farther.use()).isEqualTo(new EarlierUse(List.of(new EarlierUse.Used(0, "SUB-7001")), null));
        assertThat(farther.settles()).isNull();
    }

    @Test
    @DisplayName("one this message says not to act on is never offered; a value this message leads to is said, not asked "
            + "about; a step that uses nothing earlier has nothing to say")
    void neverOffered() {
        TaskSpec spec = with(typed("ORD-55120"), typed("ORD-55121"), typed("ORD-55122"));
        ValueTraces step = uses("ORD-55121", Set.of("ORD-55121"), Set.of("ORD-55121"));
        assertThat(EarlierUses.of(spec, step, null, Set.of("ORD-55120"), SUPPORT, true).use().pick().options())
                .containsExactly(1, 2);
        assertThat(EarlierUses.of(spec, step, null, Set.of("ORD-55120", "ORD-55122"), SUPPORT, true).use().pick())
                .isNull();
        Map<String, String> called = Map.of("PAY-90314", "PAY-90314");
        ValueTraces led = new ValueTraces(called, Map.of("PAY-90314", new ValueTraces.Trace("PAY-90314",
                Set.of("ORD-55121"), Set.of("ORD-55121"), true, false, false, List.of())));
        EarlierUses.Found said = found(with(typed("ORD-55120"), back("PAY-90314", "ORD-55121")), led);
        assertThat(said.use()).isEqualTo(new EarlierUse(List.of(at(1)), null));
        ValueTraces own = new ValueTraces(called, Map.of("PAY-90314", new ValueTraces.Trace("PAY-90314",
                Set.of("PAY-90314"), Set.of("PAY-90314"), false, false, false, List.of())));
        assertThat(found(spec, own)).isSameAs(EarlierUses.Found.NONE);
        assertThat(found(spec, ValueTraces.NONE)).isSameAs(EarlierUses.Found.NONE);
    }

    @Test
    @DisplayName("who a send goes to is asked first, among everyone the earlier sends went to; when it is typed again "
            + "anyway, or there was one, the card asks about what the send is about")
    void whoFirst() {
        DoorKinds finance = TestKinds.finance();
        TaskSpec spec = with(typed("AAPL"), sent("ann@example.com"), typed("MSFT"), sent("bob@example.com"));
        ValueTraces step = uses("MSFT", Set.of("MSFT"), Set.of("MSFT"));
        EarlierUses.Found who = EarlierUses.of(spec, step, "Bob@Example.com", Set.of(), finance, true);
        assertThat(who.use()).isEqualTo(new EarlierUse(List.of(at(3), at(2)), new EarlierUse.Pick(
                EarlierValue.RECIPIENT, null, 3, List.of(1, 3))));
        assertThat(who.settles()).as("the company is still only restated").isNull();
        EarlierUses.Found typedAgain = EarlierUses.of(spec, step, "bob@example.com", Set.of(), finance, false);
        assertThat(typedAgain.use().pick()).isEqualTo(new EarlierUse.Pick(null, "company", 2, List.of(0, 2)));
        TaskSpec one = with(sent("ann@example.com"));
        assertThat(EarlierUses.of(one, ValueTraces.NONE, "ann@example.com", Set.of(), finance, true).use())
                .isEqualTo(new EarlierUse(List.of(at(0)), null));
        assertThat(EarlierUses.of(one, ValueTraces.NONE, "bob@example.com", Set.of(), finance, true))
                .as("no earlier send went there").isSameAs(EarlierUses.Found.NONE);
    }

    @Test
    @DisplayName("past the most a card offers, the one the step uses is still among them; past the most it restates, "
            + "the rest are left out")
    void most() {
        EarlierValue[] orders = IntStream.range(0, 24).mapToObj(i -> typed("ORD-" + (55100 + i)))
                .toArray(EarlierValue[]::new);
        EarlierUse.Pick p = found(with(orders), uses("ORD-55123", Set.of("ORD-55123"), Set.of("ORD-55123"))).use()
                .pick();
        assertThat(p.options()).hasSize(EarlierUse.MOST_OPTIONS).contains(23).doesNotHaveDuplicates();
        assertThat(p.held()).isEqualTo(23);

        Map<String, String> called = new LinkedHashMap<>();
        Map<String, ValueTraces.Trace> traced = new LinkedHashMap<>();
        List<EarlierValue> many = new ArrayList<>(List.of(typed("C-2001")));
        for (int i = 0; i < 40; i++) {
            String key = "SUB-" + (7000 + i);
            called.put(key, key);
            traced.put(key, new ValueTraces.Trace(key, Set.of("C-2001"), Set.of(), true, true, false, List.of()));
        }
        assertThat(found(with(many.toArray(EarlierValue[]::new)), new ValueTraces(called, traced)).use().used())
                .hasSize(EarlierUse.MOST_USED);
    }

    @Test
    @DisplayName("what is sealed says itself what fits: a use has at least one value, a pick two to twenty different "
            + "ones with the step's own among them, and a word for them unless it is who a send goes to")
    void whatFits() {
        List<Runnable> wrong = List.of(() -> new EarlierUse(List.of(), null), () -> new EarlierUse(null, null),
                () -> new EarlierUse(IntStream.range(0, 26).mapToObj(EarlierUsesTest::at).toList(), null),
                () -> at(-1), () -> new EarlierUse.Used(0, " "), () -> new EarlierUse.Used(0, "x".repeat(257)),
                () -> new EarlierUse.Pick(null, "order", 0, List.of(0)),
                () -> new EarlierUse.Pick(null, "order", 2, List.of(0, 1)),
                () -> new EarlierUse.Pick(null, "order", 0, List.of(0, 0)),
                () -> new EarlierUse.Pick(null, "order", 0, List.of(0, -1)),
                () -> new EarlierUse.Pick(null, "order", 0, IntStream.range(0, 21).boxed().toList()),
                () -> new EarlierUse.Pick(null, null, 0, List.of(0, 1)),
                () -> new EarlierUse.Pick(null, " ", 0, List.of(0, 1)),
                () -> new EarlierUse.Pick(EarlierValue.RECIPIENT, "order", 0, List.of(0, 1)),
                () -> new EarlierUse.Pick("target", null, 0, List.of(0, 1)),
                () -> new EarlierUse.Pick(null, "order", 0, null));
        for (int i = 0; i < wrong.size(); i++) {
            Runnable w = wrong.get(i);
            assertThatThrownBy(w::run).as("case " + i).isInstanceOf(IllegalArgumentException.class);
        }
        assertThat(new EarlierUse(List.of(new EarlierUse.Used(0, "PAY-90314")), null).toString())
                .doesNotContain("PAY-90314");
    }
}
