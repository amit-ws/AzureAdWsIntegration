package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.ExcludedValue;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanAnswer;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.stream.IntStream;

import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.change;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.not;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.notRead;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.read;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.send;
import static com.ws.wsAgenticSecurityGateway.intent.capture.PlanMakerTest.spec;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 114: what the person types on a plan card is read by the rules a message is read by, and the request
 * they confirmed is made from it, with the plans of the two packs the gateway ships.
 */
class PlanReaderTest {

    private static final Instant NOW = Instant.ofEpochSecond(1_800_000_000L);
    private static final Duration CHANGES = Duration.ofMinutes(5);
    private static final Duration READS = Duration.ofMinutes(15);

    /** The return plan: records to look up; a refund's payment, reason and most; a reply's ticket and audience. */
    private static TaskSpec ret(TaskSpec s) {
        RequestPlan p = PlanMaker.planFor(PlanMakerTest.SUPPORT, "Handle this return", s, PlanMakerTest.RECORDS, 10);
        assertThat(p).isNotNull();
        return s.withPlan(p);
    }

    /** The board plan: companies to look up; who the summary goes to. */
    private static TaskSpec board(TaskSpec s) {
        RequestPlan p = PlanMaker.planFor(PlanMakerTest.FINANCE, "Prepare my board summary", s, TestKinds.finance(),
                10);
        assertThat(p).isNotNull();
        return s.withPlan(p);
    }

    private static final TaskSpec OPEN = spec(List.of(OfferCause.UNNAMED), read());

    private static PlanReader.Given given(String... typed) {
        return new PlanReader.Given(true, Arrays.asList(typed));
    }

    private static final PlanReader.Given OUT = new PlanReader.Given(false, List.of());

    private static PlanReader.Reading support(TaskSpec s, PlanReader.Given... given) {
        return PlanReader.read(s, List.of(given), PlanMakerTest.RECORDS, CHANGES, READS, NOW);
    }

    private static PlanReader.Reading finance(TaskSpec s, PlanReader.Given... given) {
        return PlanReader.read(s, List.of(given), TestKinds.finance(), CHANGES, READS, NOW);
    }

    private static List<String> values(PlanReader.Reading r, int step, int field) {
        assertThat(r.problems()).isEmpty();
        return r.answer().steps().get(step).fields().get(field).values();
    }

    private static void problem(PlanReader.Reading r, Integer step, Integer field, String text) {
        assertThat(r.answer()).isNull();
        assertThat(r.problems()).containsExactly(new PlanReader.Problem(step, field, text));
    }

    // ── Reading ───────────────────────────────────────────────────

    @Test
    @DisplayName("Every field reads what the person typed the way a message is read, and the answer keeps it")
    void reads() {
        PlanReader.Reading r = support(ret(OPEN), given("ORD-55121"), given("pay-90314", "duplicate", "$42.50"),
                given("T-10482", "requester"));
        assertThat(r.problems()).isEmpty();
        PlanAnswer a = r.answer();
        assertThat(a.v()).isEqualTo(PlanAnswer.FORMAT);
        assertThat(a.steps()).allMatch(PlanAnswer.Step::kept);
        assertThat(values(r, 0, 0)).containsExactly("ORD-55121");
        assertThat(values(r, 1, 0)).containsExactly("PAY-90314");
        assertThat(values(r, 1, 1)).containsExactly("DUPLICATE");
        assertThat(values(r, 1, 2)).containsExactly("USD 42.50");
        assertThat(a.steps().get(1).fields().get(2).amount()).isEqualTo(new Money("USD", 4_250L, Money.Op.LE, 0, 0));
        assertThat(values(r, 2, 1)).containsExactly("REQUESTER");
        assertThat(a.at()).isEqualTo(NOW.getEpochSecond());
        assertThat(a.until()).as("it changes something").isEqualTo(NOW.getEpochSecond() + 300);
    }

    @Test
    @DisplayName("A plan that only reads lasts as long as a request that only reads")
    void lifetimes() {
        assertThat(finance(board(OPEN), given("AAPL"), OUT).answer().until()).isEqualTo(NOW.getEpochSecond() + 900);
        assertThat(finance(board(OPEN), given("AAPL"), given("me")).answer().until()).as("a send")
                .isEqualTo(NOW.getEpochSecond() + 300);
    }

    @Test
    @DisplayName("A list splits at commas, semicolons, new lines, and at \"and\" or spaces when every piece is a value; "
            + "each value once; approved names read as the value they stand for")
    void lists() {
        for (String typed : List.of("AAPL, MSFT", "AAPL;MSFT", "AAPL\nMSFT", " AAPL , , MSFT ", "AAPL and MSFT",
                "AAPL & MSFT", "AAPL MSFT", "AAPL, MSFT and AAPL", "AAPL, and MSFT", "Apple, Microsoft",
                "Apple and Microsoft")) {
            assertThat(values(finance(board(OPEN), given(typed), OUT), 0, 0)).as(typed).containsExactly("AAPL",
                    "MSFT");
        }
        problem(finance(board(OPEN), given(IntStream.range(0, 11).mapToObj(i -> "AAP" + (char) ('A' + i))
                .reduce((a, b) -> a + ", " + b).orElseThrow()), OUT), 0, 0, "At most 10 here.");
        problem(finance(board(OPEN), given(" , ; "), OUT), 0, 0, "Fill this in.");
    }

    @Test
    @DisplayName("What can't be read is sent back by step and field, in plain words, and confirms nothing")
    void problems() {
        TaskSpec s = ret(OPEN);
        problem(support(s, given("ORD-55121"), given("", "duplicate", ""), OUT), 1, 0, "Fill this in.");
        problem(support(s, given("ORD-55121"), given("ORD-55121", "duplicate", ""), OUT), 1, 0,
                "\u201CORD-55121\u201D is an order. This needs a payment.");
        problem(support(s, given("ORD-55121"), given("the big one", "duplicate", ""), OUT), 1, 0,
                "\u201Cthe big one\u201D can't be read as a support record. Check how it's written.");
        problem(support(s, given("ORD-55121"), given("PAY-90314", "broken", ""), OUT), 1, 1,
                "Choose one of the options.");
        problem(support(s, given("ORD-55121"), given("PAY-90314", "duplicate", "a lot"), OUT), 1, 2,
                "Type an amount, such as USD 42.50.");
        problem(support(s, given("ORD-55121"), given("PAY-90314", "duplicate", ""), given("T-10482", "everyone")), 2,
                1, "Choose one of the options.");
        problem(support(s, given("ORD-55121"), given("PAY-90314", "duplicate", ""), given("T-10482", "")), 2, 1,
                "Fill this in, or leave the step out.");
        problem(support(s, OUT, given("PAY-90314", "duplicate", ""), OUT), 0, null, "This step is part of the plan. "
                + "Choose Not now if you don't want it.");
        String longOne = "x".repeat(60);
        problem(support(s, given(longOne), given("PAY-90314", "duplicate", ""), OUT), 0, 0, "\u201C" + "x".repeat(39)
                + "\u2026\u201D can't be read as a support record. Check how it's written.");
        assertThat(support(s, given("nope"), given("nope", "", "nope"), OUT).problems()).as("all of them at once")
                .hasSize(4);
    }

    @Test
    @DisplayName("An amount reads as people write one, and only a whole amount above zero")
    void amounts() {
        for (String typed : List.of("42.50", "$42.50", "USD 42.50", "42.5 USD", "42.5", "up to $42.50",
                "at most 42.50 USD")) {
            PlanReader.Reading r = support(ret(OPEN), given("ORD-55121"), given("PAY-90314", "duplicate", typed),
                    OUT);
            assertThat(r.problems()).as(typed).isEmpty();
            assertThat(r.answer().steps().get(1).fields().get(2).amount()).as(typed).isEqualTo(new Money("USD",
                    4_250L, Money.Op.LE, 0, 0));
        }
        for (String typed : List.of("0", "-5", "$42.505", "$40 or $50", "$42.50 for the shoes", "in full", "42,50")) {
            assertThat(support(ret(OPEN), given("ORD-55121"), given("PAY-90314", "duplicate", typed), OUT)
                    .problems()).as(typed).containsExactly(new PlanReader.Problem(1, 2,
                    "Type an amount, such as USD 42.50."));
        }
    }

    @Test
    @DisplayName("Who it goes to is an address, kept as typed, or a word for the person themself")
    void recipients() {
        assertThat(values(finance(board(OPEN), given("AAPL"), given("Ana@Example.com")), 1, 0))
                .containsExactly("Ana@Example.com");
        assertThat(values(finance(board(OPEN), given("AAPL"), given("Myself")), 1, 0)).containsExactly("me");
        problem(finance(board(OPEN), given("AAPL"), given("ana@example.com, bo@example")), 1, 0,
                "\u201Cana@example.com, bo@example\u201D can't be read as an email address. Check how it's "
                        + "written.");
    }

    @Test
    @DisplayName("Several values typed into a box for one are told so, when each of them can be read")
    void onlyOne() {
        String one = "Only one fits here.";
        problem(finance(board(OPEN), given("AAPL"), given("ana@example.com, bo@example.com")), 1, 0, one);
        problem(finance(board(OPEN), given("AAPL"), given("me and bo@example.com")), 1, 0, one);
        TaskSpec order = board(spec(List.of(OfferCause.UNNAMED), read(), change("BUY")));
        problem(finance(order, given("AAPL"), OUT, given("AAPL", "buy", "5, 10")), 2, 2, one);
        problem(finance(order, given("AAPL"), OUT, given("AAPL", "buy", "5, ten")), 2, 2, "Type a number, such as 10.");
    }

    @Test
    @DisplayName("A number is a plain number above zero")
    void numbers() {
        TaskSpec asked = spec(List.of(OfferCause.UNNAMED), read(), change("BUY"));
        TaskSpec s = board(asked);
        assertThat(s.plan().steps()).hasSize(3);
        assertThat(values(finance(s, given("AAPL"), OUT, given("AAPL", "buy", "10.0")), 2, 2)).containsExactly("10");
        assertThat(values(finance(s, given("AAPL"), OUT, given("AAPL", "buy", "1,000")), 2, 2))
                .containsExactly("1000");
        for (String typed : List.of("0", "-3", "ten", "10 or 20")) {
            problem(finance(s, given("AAPL"), OUT, given("AAPL", "buy", typed)), 2, 2,
                    "Type a number, such as 10.");
        }
    }

    @Test
    @DisplayName("A step that may be left out is, when it's unticked or left blank; one step has to stay")
    void leftOut() {
        PlanReader.Reading blank = support(ret(OPEN), given("ORD-55121"), given("PAY-90314", "duplicate", ""),
                given(" ", ""));
        assertThat(blank.answer().steps().get(2)).isEqualTo(PlanAnswer.Step.LEFT_OUT);
        TaskSpec parts = spec(List.of(OfferCause.UNNAMED), change(null), send(null));
        TaskSpec s = parts.withPlan(PlanMaker.planFor(PlanMakerTest.SUPPORT, "Refund the customer and let them know",
                parts, PlanMakerTest.RECORDS, 10));
        assertThat(support(s, OUT, given("T-10482", "requester")).answer()).isNotNull();
        problem(support(s, OUT, OUT), null, null, "Fill in at least one step, or choose Not now.");
        problem(support(s, OUT, given("", "")), null, null, "Fill in at least one step, or choose Not now.");
    }

    @Test
    @DisplayName("What the message ruled out can't be filled in: a value it left out, or a step it said not to do")
    void ruledOut() {
        TaskSpec excluded = ret(new TaskSpec(List.of(read()), List.of(new ExcludedValue("target", "T-10484", 0, 1)),
                List.of(), List.of(OfferCause.UNNAMED), PlanMakerTest.READ_WELL));
        problem(support(excluded, given("T-10482, T-10484"), given("PAY-90314", "duplicate", ""), OUT), 0, 0,
                "You left T-10484 out in your message. Take it off here, or send a new message.");
        TaskSpec one = ret(spec(List.of(OfferCause.UNNAMED), read(), not(change(null, "PAY-90312"))));
        problem(support(one, given("ORD-55121"), given("PAY-90312", "duplicate", ""), OUT), 1, 0,
                "Your message says not to do this with PAY-90312. Take it off here, or send a new message.");
        assertThat(support(one, given("ORD-55121"), given("PAY-90314", "duplicate", ""), OUT).problems()).isEmpty();
        TaskSpec way = ret(spec(List.of(OfferCause.UNNAMED), read(), not(change("FRAUDULENT"))));
        assertThat(way.plan().steps()).hasSize(3);
        problem(support(way, given("ORD-55121"), given("PAY-90314", "fraudulent", ""), OUT), 1, null,
                "Your message says not to do this. Send a new message to change that.");
        assertThat(support(way, given("ORD-55121"), given("PAY-90314", "duplicate", ""), OUT).problems()).isEmpty();
    }

    @Test
    @DisplayName("An answer without the plan's shape is refused outright, and so is a field with too much text")
    void shape() {
        TaskSpec s = ret(OPEN);
        assertThatThrownBy(() -> support(s, given("ORD-55121"))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> support(s, given("ORD-55121"), given("PAY-90314"), OUT))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> support(s, given("x".repeat(2_001)), given("PAY-90314", "duplicate", ""), OUT))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> support(OPEN, given("ORD-55121"))).as("a request with no plan")
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(PlanReader.read(s, List.of(given("ORD-55121"), given("PAY-90314", "duplicate", ""), OUT),
                DoorKinds.NONE, CHANGES, READS, NOW).problems()).as("the door's kinds are gone")
                .contains(new PlanReader.Problem(0, 0, "This can't be read right now. Send your message again."));
    }

    // ── The request they confirmed ─────────────────────────────────────────

    @Test
    @DisplayName("The confirmed request is the steps the person kept with what they typed, as if they had written it")
    void confirmed() {
        TaskSpec s = ret(OPEN).withEarlier(List.of(new EarlierValue("T-1", "r1", 5L)));
        PlanAnswer a = support(s, given("ORD-55121, T-10482"), given("PAY-90314", "duplicate", "42.50"), OUT)
                .answer();
        assertThat(PlanReader.fits(s.plan(), a)).isTrue();
        TaskSpec c = PlanReader.confirmed(s, a);
        assertThat(c.mode()).isEqualTo(TaskMode.WRITE);
        assertThat(c.sendAsked()).as("the reply was left out").isFalse();
        assertThat(c.clauses()).hasSize(2);
        Clause look = c.asked(Clause.Effect.READ).get(0);
        assertThat(look.targets()).extracting(TaskTarget::value).containsExactly("ORD-55121", "T-10482");
        Clause refund = c.asked(Clause.Effect.CHANGE).get(0);
        assertThat(refund.targets()).extracting(TaskTarget::value).containsExactly("PAY-90314");
        assertThat(refund.direction().value()).isEqualTo("DUPLICATE");
        assertThat(refund.mood()).isEqualTo(Clause.Mood.PLAIN);
        assertThat(c.ceilings()).containsExactly(new Money("USD", 4_250L, Money.Op.LE, 0, 0));
        assertThat(c.earlierValues()).as("the person has said what they mean").isEmpty();
        assertThat(c.plan()).as("it still says which plan it is").isEqualTo(s.plan());
        assertThat(c.capture()).isEqualTo(s.capture());
    }

    @Test
    @DisplayName("What the message asked beside the plan stays; what it ruled out stays ruled out; its limit stays "
            + "unless the card gives one")
    void confirmedKeepsTheRest() {
        Money most = new Money("USD", 5_000L, Money.Op.LE, 0, 3);
        Clause wide = new Clause(null, Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(), null,
                null, null, null, List.of(), List.of(), null, new TaskSlot("all open tickets", 0, 16));
        TaskSpec parts = new TaskSpec(List.of(wide, change(null), send(null), not(change(null, "PAY-90312"))),
                List.of(new ExcludedValue("target", "T-10484", 0, 1)), List.of(most), List.of(OfferCause.UNNAMED),
                PlanMakerTest.READ_WELL);
        TaskSpec s = parts.withPlan(PlanMaker.planFor(PlanMakerTest.SUPPORT, "x", parts, PlanMakerTest.RECORDS, 10));
        assertThat(s.plan().steps()).hasSize(2);
        TaskSpec c = PlanReader.confirmed(s, support(s, given("PAY-90314", "duplicate", ""), OUT).answer());
        assertThat(c.asked(Clause.Effect.READ)).containsExactly(wide);
        assertThat(c.notToDo()).hasSize(1);
        assertThat(c.excluded()).isEqualTo(parts.excluded());
        assertThat(c.ceilings()).as("no amount on the card: the message's own").containsExactly(most);
        assertThat(c.sendAsked()).isFalse();
        TaskSpec less = PlanReader.confirmed(s, support(s, given("PAY-90314", "duplicate", "$20"), OUT).answer());
        assertThat(less.ceilings()).containsExactly(new Money("USD", 2_000L, Money.Op.LE, 0, 0));
    }

    @Test
    @DisplayName("A limit the message set on how many stays with the plan, unless the person types a number of their "
            + "own")
    void limitStays() {
        TaskSlot ten = new TaskSlot("10", 8, 10);
        TaskSpec asked = spec(List.of(OfferCause.UNNAMED), read(), new Clause(null, Clause.Effect.CHANGE,
                Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(), new TaskSlot("BUY", 0, 3), null, null, null,
                List.of(), List.of(), null, null, List.of(), ten));
        TaskSpec s = board(asked);
        RequestPlan.Field shares = s.plan().steps().get(2).fields().get(2);
        assertThat(shares.values()).as("a limit isn't the number asked for, so it isn't filled in").isEmpty();
        TaskSpec typed = PlanReader.confirmed(s, finance(s, given("AAPL"), OUT, given("AAPL", "buy", "8")).answer());
        assertThat(typed.quantity().value()).isEqualTo("8");
        assertThat(typed.quantityMost()).as("the number they typed is theirs").isNull();
        // A step whose form doesn't ask how many: the message's own limit is still the request's.
        TaskSpec refund = spec(List.of(OfferCause.UNNAMED), read(), new Clause(null, Clause.Effect.CHANGE,
                Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(), null, null, null, null, List.of(), List.of(), null,
                null, List.of(), ten));
        TaskSpec r = ret(refund);
        TaskSpec c = PlanReader.confirmed(r, support(r, given("ORD-55121"), given("PAY-90314", "duplicate", ""), OUT)
                .answer());
        assertThat(c.quantity()).isNull();
        assertThat(c.quantityMost()).isEqualTo(ten);
        assertThat(c.asked(Clause.Effect.READ)).extracting(Clause::quantityMost).containsOnlyNulls();
    }

    @Test
    @DisplayName("A condition the message put on a change stays on it, so its own card still says so")
    void conditionStays() {
        Clause on = new Clause(null, Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.CONDITION, List.of(), null,
                null, null, null, List.of(), List.of(), null, null, List.of(new TaskSlot("if it's late", 0, 12)));
        TaskSpec s = ret(spec(List.of(OfferCause.UNNAMED), on));
        Clause c = PlanReader.confirmed(s, support(s, given("ORD-55121"), given("PAY-90314", "duplicate", ""), OUT)
                .answer()).asked(Clause.Effect.CHANGE).get(0);
        assertThat(c.mood()).isEqualTo(Clause.Mood.CONDITION);
        assertThat(c.conditions()).extracting(TaskSlot::value).containsExactly("if it's late");
    }

    @Test
    @DisplayName("A message that couldn't be read becomes the plan the person confirmed, no longer the safe fallback")
    void confirmedNotRead() {
        TaskSpec s = ret(notRead());
        TaskSpec c = PlanReader.confirmed(s, support(s, given("ORD-55121"), given("PAY-90314", "duplicate", ""), OUT)
                .answer());
        assertThat(c.capture().method()).isEqualTo(CaptureMethod.PLAN);
        assertThat(c.capture().fallbackCause()).isNull();
        assertThat(c.offer()).containsExactly(OfferCause.UNNAMED);
        assertThat(c.targets()).extracting(TaskTarget::value).containsExactly("ORD-55121", "PAY-90314");
    }

    @Test
    @DisplayName("Only a recipient still in the confirmed plan keeps the name it was found by")
    void foundRecipient() {
        TaskSpec base = spec(List.of(OfferCause.UNNAMED), read(), send(null)).withFoundRecipient("the team",
                new TaskSlot("team@example.com", 0, 4));
        TaskSpec s = board(base);
        assertThat(s.plan().steps().get(1).fields().get(0).values()).containsExactly("team@example.com");
        assertThat(PlanReader.confirmed(s, finance(s, given("AAPL"), given("team@example.com")).answer())
                .foundRecipients()).containsExactly("team@example.com");
        assertThat(PlanReader.confirmed(s, finance(s, given("AAPL"), given("ana@example.com")).answer())
                .foundRecipients()).isEmpty();
    }

    @Test
    @DisplayName("An answer that doesn't have its plan's shape fits nothing")
    void fits() {
        TaskSpec s = ret(OPEN);
        PlanAnswer a = support(s, given("ORD-55121"), given("PAY-90314", "duplicate", "5"), OUT).answer();
        RequestPlan p = s.plan();
        assertThat(PlanReader.fits(p, a)).isTrue();
        assertThat(PlanReader.fits(p, null)).isFalse();
        assertThat(PlanReader.fits(null, a)).isFalse();
        assertThat(PlanReader.fits(p, new PlanAnswer(2, a.steps(), a.at(), a.until()))).isFalse();
        assertThat(PlanReader.fits(p, new PlanAnswer(1, a.steps(), a.at(), a.at()))).isFalse();
        assertThat(PlanReader.fits(p, new PlanAnswer(1, a.steps().subList(0, 2), a.at(), a.until()))).isFalse();
        assertThat(PlanReader.fits(p, with(a, 0, PlanAnswer.Step.LEFT_OUT))).as("a step that has to stay").isFalse();
        assertThat(PlanReader.fits(p, with(a, 1, new PlanAnswer.Step(true, List.of())))).isFalse();
        assertThat(PlanReader.fits(p, with(a, 0, new PlanAnswer.Step(true, List.of(new PlanAnswer.Field(List.of(),
                null)))))).as("nothing to look up").isFalse();
        assertThat(PlanReader.fits(p, with(a, 0, new PlanAnswer.Step(true, List.of(new PlanAnswer.Field(List.of("x"),
                new Money("USD", 1L, Money.Op.LE, 0, 0))))))).as("an amount where none belongs").isFalse();
        PlanAnswer.Step r = a.steps().get(1);
        assertThat(PlanReader.fits(p, with(a, 1, new PlanAnswer.Step(true, List.of(r.fields().get(0),
                r.fields().get(1), new PlanAnswer.Field(List.of("USD 5.00"), null)))))).as("an amount with no amount")
                .isFalse();
        assertThat(PlanReader.fits(p, new PlanAnswer(1, List.of(PlanAnswer.Step.LEFT_OUT, PlanAnswer.Step.LEFT_OUT,
                PlanAnswer.Step.LEFT_OUT), a.at(), a.until()))).isFalse();
    }

    private static PlanAnswer with(PlanAnswer a, int at, PlanAnswer.Step step) {
        List<PlanAnswer.Step> steps = new java.util.ArrayList<>(a.steps());
        steps.set(at, step);
        return new PlanAnswer(a.v(), steps, a.at(), a.until());
    }
}
