package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.pack.DoorPlans;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.FINANCE;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.NOT_READ;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.READ_WELL;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.RECORDS;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.SUPPORT;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.change;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.not;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.part;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.read;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.send;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.spec;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 115: whether a request already says everything its changes and sends need, by the request forms of
 * the two packs the gateway ships.
 */
class CompleteRequestTest {

    private static final Money EXACT = new Money("USD", 8_400L, Money.Op.EQ, 0, 3);
    private static final Money AT_MOST = new Money("USD", 5_000L, Money.Op.LE, 0, 3);
    private static final Money IN_FULL = new Money(null, null, Money.Op.FULL, 0, 3);

    private static boolean support(TaskSpec spec) {
        return CompleteRequest.saysAll(SUPPORT, spec, RECORDS, false);
    }

    private static boolean finance(TaskSpec spec) {
        return CompleteRequest.saysAll(FINANCE, spec, TestKinds.finance(), false);
    }

    /** A request naming these amounts of money. */
    private static TaskSpec with(List<Money> amounts, Clause... parts) {
        return new TaskSpec(List.of(parts), List.of(), amounts, List.of(), READ_WELL);
    }

    private static Clause order(String side, String shares, String... companies) {
        Clause c = change(side, companies);
        return new Clause(c.action(), c.effect(), c.polarity(), c.mood(), c.targets(), c.direction(), c.amount(),
                shares == null ? null : new TaskSlot(shares, 0, 1), c.date(), c.newValues(), c.recipients(),
                c.audience(), c.scope(), c.conditions());
    }

    @Test
    @DisplayName("A refund says it all with its payment and how much; without the amount, for all of it, or for an "
            + "order or a ticket instead of a payment, something is still to be looked up")
    void refunds() {
        assertThat(support(with(List.of(EXACT), change("DUPLICATE", "PAY-90312")))).isTrue();
        assertThat(support(with(List.of(AT_MOST), change(null, "PAY-90312", "T-10482")))).as("a limit, and no reason: "
                + "only the person can say why").isTrue();
        assertThat(support(spec(change("DUPLICATE", "PAY-90312")))).as("no amount").isFalse();
        assertThat(support(with(List.of(IN_FULL), change(null, "PAY-90312")))).as("in full").isFalse();
        assertThat(support(with(List.of(new Money("USD", null, Money.Op.EQ, 0, 3)), change(null, "PAY-90312"))))
                .as("an amount that can't be kept").isFalse();
        assertThat(support(with(List.of(EXACT), change(null, "ORD-55121")))).as("an order").isFalse();
        assertThat(support(with(List.of(EXACT), change(null, "T-10482")))).as("a ticket").isFalse();
        assertThat(support(with(List.of(EXACT), change(null)))).as("nothing").isFalse();
    }

    @Test
    @DisplayName("Each change must say all of its own, with an amount for each; of several sends one must: the words "
            + "left over beside a send are kept as a part of their own")
    void severalParts() {
        Clause one = change(null, "PAY-90312");
        Clause two = change(null, "PAY-90314");
        assertThat(support(with(List.of(EXACT), one, two))).as("two refunds, one amount").isFalse();
        assertThat(support(with(List.of(EXACT, AT_MOST), one, two))).isTrue();
        assertThat(support(with(List.of(EXACT, AT_MOST), one, change(null, "ORD-55121")))).isFalse();
        assertThat(support(with(List.of(EXACT), one, send(null, "T-10482"), send(null, "PAY-90312")))).isTrue();
        assertThat(support(with(List.of(EXACT), one, send(null, "PAY-90312")))).as("a reply naming no ticket")
                .isFalse();
        assertThat(support(spec(one, send(null, "T-10482")))).as("a refund with no amount").isFalse();
        assertThat(support(spec(read("T-10484"), send(null, "T-10484")))).as("a reply on a ticket").isTrue();
        assertThat(support(spec(send(null)))).isFalse();
        assertThat(support(spec(send("ana@example.com", "T-10484")))).isTrue();
    }

    @Test
    @DisplayName("An order says it all with its company and how many; an email with who it goes to")
    void financeRequests() {
        assertThat(finance(spec(order("BUY", "10", "MSFT")))).isTrue();
        assertThat(finance(spec(order(null, "10", "MSFT")))).as("only the person can say which way").isTrue();
        assertThat(finance(spec(order("BUY", null, "MSFT")))).as("how many").isFalse();
        assertThat(finance(spec(order("BUY", "10")))).as("of what").isFalse();
        assertThat(finance(spec(order("BUY", "ten or so", "MSFT")))).as("not a number of shares").isFalse();
        assertThat(finance(spec(read("TSLA"), send("ana@example.com")))).isTrue();
        assertThat(finance(spec(read("TSLA"), send(null, "TSLA")))).as("to whom").isFalse();
        assertThat(finance(spec(order("BUY", "10", "MSFT"), send(null)))).isFalse();
    }

    @Test
    @DisplayName("A request that only reads never does, nor one that only asks about a change, makes it hang on a "
            + "condition or rules it out")
    void nothingToDo() {
        assertThat(support(spec(read("T-10482")))).isFalse();
        assertThat(support(spec())).isFalse();
        for (Clause.Mood mood : List.of(Clause.Mood.QUESTION, Clause.Mood.CONDITION)) {
            Clause asked = part(Clause.Effect.CHANGE, mood, null, List.of(), "PAY-90312");
            assertThat(support(with(List.of(EXACT), asked))).as("%s", mood).isFalse();
            assertThat(support(with(List.of(EXACT, AT_MOST), change(null, "PAY-90314"), asked))).as("beside a plain "
                    + "one: %s", mood).isFalse();
        }
        assertThat(support(with(List.of(EXACT), change(null, "PAY-90312"), part(Clause.Effect.READ,
                Clause.Mood.QUESTION, null, List.of(), "T-10482")))).as("a question about something else").isTrue();
        assertThat(support(with(List.of(EXACT), not(change(null, "PAY-90312"))))).as("only what not to do").isFalse();
    }

    @Test
    @DisplayName("A message that couldn't be read, or that leaves something open, says less than it all")
    void leftOpen() {
        Clause refund = change(null, "PAY-90312");
        assertThat(support(new TaskSpec(List.of(refund), List.of(), List.of(EXACT), List.of(), NOT_READ))).isFalse();
        for (OfferCause cause : OfferCause.values()) {
            assertThat(support(new TaskSpec(List.of(refund), List.of(), List.of(EXACT), List.of(cause), READ_WELL)))
                    .as("%s", cause).isFalse();
        }
        assertThat(support(null)).isFalse();
        assertThat(support(new TaskSpec(List.of(refund), List.of(), List.of(EXACT), List.of(), null))).isFalse();
    }

    @Test
    @DisplayName("A plan the person filled in and confirmed settles what the message left open, and what may be looked "
            + "up only when one of its steps is to look something up")
    void confirmedPlan() {
        List<OfferCause> open = List.of(OfferCause.UNNAMED);
        TaskSpec said = new TaskSpec(List.of(change(null, "PAY-90312")), List.of(), List.of(EXACT), open, READ_WELL);
        assertThat(CompleteRequest.saysAll(SUPPORT, said, RECORDS, false)).as("not confirmed").isFalse();
        assertThat(CompleteRequest.saysAll(SUPPORT, said, RECORDS, true)).isTrue();
        TaskSpec looks = new TaskSpec(List.of(read("T-10482"), change(null, "PAY-90312")), List.of(), List.of(EXACT),
                open, READ_WELL);
        assertThat(CompleteRequest.saysAll(SUPPORT, looks, RECORDS, true)).as("no plan says what it looks up")
                .isFalse();
        RequestPlan.Step refund = new RequestPlan.Step(RequestPlan.CHANGE, "refund", "Refund", false, List.of());
        RequestPlan.Step look = new RequestPlan.Step(RequestPlan.READ, "records", "Look up", false, List.of());
        assertThat(CompleteRequest.saysAll(SUPPORT, looks.withPlan(new RequestPlan(null, null, List.of(refund))),
                RECORDS, true)).as("the plan has no look-up, the message did").isFalse();
        assertThat(CompleteRequest.saysAll(SUPPORT, looks.withPlan(new RequestPlan(null, null, List.of(look, refund))),
                RECORDS, true)).isTrue();
        TaskSpec missing = new TaskSpec(List.of(change(null, "PAY-90312")), List.of(), List.of(), open, READ_WELL);
        assertThat(CompleteRequest.saysAll(SUPPORT, missing, RECORDS, true)).as("confirmed with no amount").isFalse();
    }

    @Test
    @DisplayName("Without the app's request forms, or its kinds of value, no request says it all")
    void noForms() {
        TaskSpec refund = with(List.of(EXACT), change(null, "PAY-90312"));
        assertThat(CompleteRequest.saysAll(null, refund, RECORDS, false)).isFalse();
        assertThat(CompleteRequest.saysAll(DoorPlans.NONE, refund, RECORDS, false)).isFalse();
        assertThat(CompleteRequest.saysAll(SUPPORT, refund, null, false)).isFalse();
        assertThat(CompleteRequest.saysAll(SUPPORT, refund, DoorKinds.NONE, false)).isFalse();
    }
}
