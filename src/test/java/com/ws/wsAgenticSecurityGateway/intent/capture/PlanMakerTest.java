package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.pack.DoorPlans;
import com.ws.wsAgenticSecurityGateway.intent.pack.TestPlans;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 114: when a message needs a plan card, and what the card starts with, with the plans and forms of
 * the two packs the gateway ships.
 */
class PlanMakerTest {

    static final DoorPlans SUPPORT = TestPlans.of(TestKinds.SUPPORT);
    static final DoorPlans FINANCE = TestPlans.of(TestKinds.FINANCE);
    static final DoorKinds RECORDS = TestKinds.support();
    static final CaptureInfo READ_WELL = new CaptureInfo(CaptureMethod.MODEL, null, "m", null, "p", "v");
    static final CaptureInfo NOT_READ = new CaptureInfo(CaptureMethod.FALLBACK, "unsure", null, null, "p", "v");

    // ── Requests, as the reader makes them ─────────────────────────────────────

    static TaskTarget about(String value) {
        return new TaskTarget(value, 0, 1, TaskTarget.Provenance.LITERAL);
    }

    static Clause part(Clause.Effect effect, Clause.Mood mood, String direction, List<String> recipients,
                       String... targets) {
        return new Clause(null, effect, Clause.Polarity.DO, mood, Arrays.stream(targets).map(PlanMakerTest::about)
                .toList(), direction == null ? null : new TaskSlot(direction, 0, 1), null, null, null, List.of(),
                recipients.stream().map(r -> new TaskSlot(r, 0, 1)).toList(), null, null, List.of());
    }

    static Clause read(String... targets) {
        return part(Clause.Effect.READ, Clause.Mood.PLAIN, null, List.of(), targets);
    }

    static Clause change(String direction, String... targets) {
        return part(Clause.Effect.CHANGE, Clause.Mood.PLAIN, direction, List.of(), targets);
    }

    static Clause send(String recipient, String... targets) {
        return part(Clause.Effect.SEND, Clause.Mood.PLAIN, null, recipient == null ? List.of() : List.of(recipient),
                targets);
    }

    static Clause not(Clause c) {
        return new Clause(c.action(), c.effect(), Clause.Polarity.DO_NOT, c.mood(), c.targets(), c.direction(),
                c.amount(), c.quantity(), c.date(), c.newValues(), c.recipients(), c.audience(), c.scope());
    }

    static TaskSpec spec(List<OfferCause> offer, Clause... parts) {
        return new TaskSpec(List.of(parts), List.of(), List.of(), offer, READ_WELL);
    }

    static TaskSpec spec(Clause... parts) {
        return spec(List.of(), parts);
    }

    static TaskSpec notRead() {
        return new TaskSpec(List.of(), List.of(), List.of(), List.of(OfferCause.NOT_READ), NOT_READ);
    }

    private static RequestPlan support(String typed, TaskSpec spec) {
        return PlanMaker.planFor(SUPPORT, typed, spec, RECORDS, 10);
    }

    private static RequestPlan finance(String typed, TaskSpec spec) {
        return PlanMaker.planFor(FINANCE, typed, spec, TestKinds.finance(), 10);
    }

    private static List<String> values(RequestPlan p, int step, int field) {
        return p.steps().get(step).fields().get(field).values();
    }

    // ── A goal the pack has a plan for ─────────────────────────────────────

    @Test
    @DisplayName("A goal with nothing named gets the pack's plan, empty, with its steps in order")
    void goalWithNothing() {
        RequestPlan p = finance("Prepare my board summary", spec(List.of(OfferCause.NOTHING_NAMED), read()));
        assertThat(p.key()).isEqualTo("board-summary");
        assertThat(p.title()).isEqualTo("Board summary");
        assertThat(p.steps()).extracting(RequestPlan.Step::part).containsExactly("read", "send");
        assertThat(p.steps()).extracting(RequestPlan.Step::text).containsExactly("Look up these companies",
                "Email the summary");
        assertThat(p.steps()).extracting(RequestPlan.Step::optional).containsExactly(false, true);
        assertThat(p.steps().get(0).fields()).containsExactly(new RequestPlan.Field("target", "company", true, 10,
                "Companies", null, List.of(), List.of()));
        assertThat(p.steps().get(1).fields()).containsExactly(new RequestPlan.Field("recipient", "email-address", true,
                1, "Send to", null, List.of(), List.of()));
    }

    @Test
    @DisplayName("A goal that already says what its steps can't be done without gets no card")
    void goalFilled() {
        assertThat(finance("Prepare my board summary for AAPL and MSFT", spec(read("AAPL", "MSFT")))).isNull();
        assertThat(finance("Prepare my board summary for AAPL and email it to ana@example.com",
                spec(read("AAPL"), send("ana@example.com")))).isNull();
    }

    @Test
    @DisplayName("A goal that names some of it starts the card with that, for every step it fits")
    void goalStartsWithWhatWasNamed() {
        RequestPlan p = support("Handle the return for order ORD-55121", spec(change(null, "ORD-55121")));
        assertThat(p.key()).isEqualTo("return");
        assertThat(p.steps()).extracting(RequestPlan.Step::part).containsExactly("read", "change", "send");
        assertThat(values(p, 0, 0)).as("what to look up: anything it names").containsExactly("ORD-55121");
        assertThat(p.steps().get(1).fields()).extracting(RequestPlan.Field::label).startsWith("Payment");
        assertThat(values(p, 1, 0)).as("an order isn't a payment").isEmpty();
        assertThat(values(p, 2, 0)).as("nor a ticket").isEmpty();

        RequestPlan more = support("Close out the return on T-10482: refund PAY-90314 as a duplicate and reply",
                spec(change("duplicate", "PAY-90314"), send(null, "T-10482")));
        assertThat(more).as("everything the plan needs is there").isNull();
    }

    @Test
    @DisplayName("A step the message rules out altogether is left out of the plan")
    void goalRuledOutStep() {
        RequestPlan p = support("Handle this return but don't refund anything", spec(List.of(OfferCause.UNNAMED),
                read(), not(change(null))));
        assertThat(p.steps()).extracting(RequestPlan.Step::part).containsExactly("read", "send");
        RequestPlan one = support("Handle this return but don't refund PAY-90314", spec(List.of(OfferCause.UNNAMED),
                read(), not(change(null, "PAY-90314"))));
        assertThat(one.steps()).as("only one payment is ruled out").hasSize(3);
    }

    @Test
    @DisplayName("What the message asks for beside the goal is a step of the card the person may leave out")
    void goalWithMore() {
        RequestPlan p = finance("Prepare my board summary and buy 10 AAPL", spec(List.of(OfferCause.UNNAMED),
                new Clause(null, Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(),
                        new TaskSlot("BUY", 0, 1), null, new TaskSlot("10", 0, 1), null, List.of(), List.of(), null,
                        null)));
        assertThat(p.steps()).extracting(RequestPlan.Step::part).containsExactly("read", "send", "change");
        assertThat(p.steps().get(2).optional()).isTrue();
        assertThat(p.steps().get(2).fields()).extracting(RequestPlan.Field::role).containsExactly("target",
                "direction", "quantity");
        assertThat(values(p, 2, 1)).containsExactly("BUY");
        assertThat(values(p, 2, 2)).containsExactly("10");
    }

    @Test
    @DisplayName("A message that couldn't be read still gets the plan it asks for by name, empty")
    void goalNotRead() {
        RequestPlan p = support("Handle this return", notRead());
        assertThat(p.key()).isEqualTo("return");
        assertThat(p.steps()).allSatisfy(s -> assertThat(s.fields()).allSatisfy(f -> assertThat(f.values())
                .isEmpty()));
    }

    @Test
    @DisplayName("Asking about a goal, or ruling it out, asks for no plan; a condition still does")
    void goalOnlyAsked() {
        TaskSpec open = spec(List.of(OfferCause.UNNAMED), read());
        assertThat(support("Did we handle this return?", open)).isNull();
        assertThat(support("Don't handle this return yet, just look at it", open)).isNull();
        assertThat(support("If it's late, handle this return", open)).isNotNull();
        assertThat(support("Can you handle this return?", open)).as("a polite way to ask").isNotNull();
        assertThat(support("Handle this return", open)).isNotNull();
    }

    // ── Several asks with a gap ─────────────────────────────────────────

    @Test
    @DisplayName("Several asks where the change names nothing get a card made of those asks; each may be left out")
    void partsWithAGap() {
        RequestPlan p = support("Refund the customer and let them know", spec(List.of(OfferCause.NOTHING_NAMED,
                OfferCause.UNNAMED), change(null), send(null)));
        assertThat(p.key()).isNull();
        assertThat(p.title()).isNull();
        assertThat(p.steps()).extracting(RequestPlan.Step::part).containsExactly("change", "send");
        assertThat(p.steps()).allMatch(RequestPlan.Step::optional);
        assertThat(p.steps()).extracting(RequestPlan.Step::text).containsExactly("Refund a payment", "Reply on a "
                + "ticket");
    }

    @Test
    @DisplayName("A change that names only something of another type has a gap; one that names what it needs has none")
    void partsAndTypes() {
        RequestPlan p = support("Refund them on T-10482 and reply", spec(change(null, "T-10482"),
                send(null, "T-10482")));
        assertThat(p.steps()).hasSize(2);
        assertThat(values(p, 0, 0)).isEmpty();
        assertThat(values(p, 1, 0)).as("the reply's ticket").containsExactly("T-10482");
        assertThat(support("Refund PAY-90314 and reply on T-10482", spec(change(null, "PAY-90314"),
                send(null, "T-10482")))).isNull();
    }

    @Test
    @DisplayName("One ask alone gets no card, and neither does a read, a send or a message that couldn't be read")
    void noCard() {
        List<OfferCause> open = List.of(OfferCause.NOTHING_NAMED);
        assertThat(support("Refund the customer", spec(open, change(null)))).as("one change: its own card asks")
                .isNull();
        assertThat(support("Show me the open tickets", spec(open, read()))).isNull();
        assertThat(support("Look up T-10482 and reply", spec(read("T-10482"), send(null)))).isNull();
        assertThat(support("Refund the customer and let them know", notRead())).isNull();
        assertThat(support(null, spec(open, change(null)))).isNull();
        assertThat(PlanMaker.planFor(DoorPlans.NONE, "Refund the customer and let them know", spec(open, change(null),
                send(null)), RECORDS, 10)).as("a door with no forms").isNull();
        assertThat(PlanMaker.planFor(null, "Handle this return", spec(), RECORDS, 10)).isNull();
    }

    @Test
    @DisplayName("When something said earlier could be what is meant, the change's own card asks instead")
    void earlierValues() {
        TaskSpec s = spec(List.of(OfferCause.UNNAMED), change(null), send(null));
        TaskSpec payment = s.withEarlier(List.of(new EarlierValue("PAY-90314", "r1", 5L)));
        TaskSpec ticket = s.withEarlier(List.of(new EarlierValue("T-10482", "r1", 5L)));
        assertThat(support("Refund it and let them know", payment)).isNull();
        assertThat(support("Refund it and let them know", ticket)).as("a ticket can't be refunded").isNotNull();
        TaskSpec dropped = spec(List.of(OfferCause.UNNAMED, OfferCause.DROPPED), change(null), send(null))
                .withEarlier(List.of(new EarlierValue("PAY-90314", "r1", 5L)));
        assertThat(support("Refund Acme and let them know", dropped)).as("it means something else").isNotNull();
    }

    // ── What a card starts with ────────────────────────────────────────

    @Test
    @DisplayName("The message's one money limit starts the amount; several leave it open")
    void amounts() {
        Money most = new Money("USD", 5_000L, Money.Op.LE, 0, 3);
        TaskSpec one = new TaskSpec(List.of(change(null), send(null)), List.of(), List.of(most),
                List.of(OfferCause.UNNAMED), READ_WELL);
        TaskSpec two = new TaskSpec(List.of(change(null), send(null)), List.of(), List.of(most, new Money("USD",
                6_000L, Money.Op.LE, 4, 6)), List.of(OfferCause.UNNAMED), READ_WELL);
        TaskSpec full = new TaskSpec(List.of(change(null), send(null)), List.of(), List.of(new Money(null, null,
                Money.Op.FULL, 0, 2)), List.of(OfferCause.UNNAMED), READ_WELL);
        assertThat(amount(support("x", one))).containsExactly("USD 50.00");
        assertThat(amount(support("x", two))).isEmpty();
        assertThat(amount(support("x", full))).isEmpty();
    }

    private static List<String> amount(RequestPlan p) {
        return p.steps().get(0).fields().stream().filter(f -> f.role().equals(DoorKinds.AMOUNT)).findFirst()
                .orElseThrow().values();
    }

    @Test
    @DisplayName("A field that takes one value stays open when the message names two; a list keeps as many as the door "
            + "allows")
    void oneOrMany() {
        RequestPlan one = support("Handle this return", spec(change("duplicate")));
        assertThat(one.steps().get(1).fields().get(1).role()).isEqualTo("direction");
        assertThat(values(one, 1, 1)).containsExactly("DUPLICATE");
        RequestPlan two = support("Handle this return", spec(change("duplicate", "PAY-90314"), change("fraudulent",
                "PAY-90312")));
        assertThat(values(two, 1, 0)).containsExactly("PAY-90314", "PAY-90312");
        assertThat(values(two, 1, 1)).as("two reasons: the person says which").isEmpty();
        String[] many = java.util.stream.IntStream.range(0, 14).mapToObj(i -> "T-1000" + i).toArray(String[]::new);
        RequestPlan p = support("Handle this return", spec(read(many), change(null)));
        assertThat(values(p, 0, 0)).hasSize(10);
        RequestPlan three = PlanMaker.planFor(SUPPORT, "Handle this return", spec(read(many), change(null)), RECORDS,
                3);
        assertThat(values(three, 0, 0)).as("the door's own limit").hasSize(3);
        assertThat(three.steps().get(0).fields().get(0).most()).isEqualTo(3);
    }
}
