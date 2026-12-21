package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.ExcludedValue;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The temporary mapper (build order step 64): today's reading of a request becomes the request record's parts, with
 * nothing guessed and every decision the same as before.
 */
class LegacyFormMapperTest {

    private static final CaptureInfo MODEL = new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v");
    private static final TaskTarget AI202 = new TaskTarget("AI 202", 7, 13, TaskTarget.Provenance.LITERAL);
    private static final TaskTarget BA117 = new TaskTarget("BA 117", 18, 24, TaskTarget.Provenance.LITERAL);
    private static final Map<String, String> ACTIONS = Map.of("read", "look-up", "change", "change-seats",
            "send", "send-itinerary");

    private static TaskSpec map(TaskMode mode, List<TaskTarget> targets, TaskSlot direction, TaskSlot quantity,
                                boolean send, TaskSlot to, Set<OfferCause> offer, List<Money> amounts) {
        return LegacyFormMapper.map(new LegacyFormMapper.Reading(mode, targets, direction, quantity, send, to, offer,
                amounts), ACTIONS, MODEL);
    }

    @Test
    @DisplayName("a read is one read part with every value named, through the door's read action, asked outright")
    void read() {
        TaskSpec s = map(TaskMode.READ, List.of(AI202, BA117), null, null, false, null, Set.of(), List.of());
        assertThat(s.clauses()).containsExactly(new Clause("look-up", Clause.Effect.READ, Clause.Polarity.DO,
                Clause.Mood.PLAIN, List.of(AI202, BA117), null, null, null, null, List.of(), List.of(), null, null));
        assertThat(s.excluded()).isEmpty();
        assertThat(s.offer()).isEmpty();
        assertThat(s.mode()).isEqualTo(TaskMode.READ);
        assertThat(s.sendAsked()).isFalse();
        assertThat(s.mayOffer()).isFalse();
        assertThat(s.capture()).isEqualTo(MODEL);
    }

    @Test
    @DisplayName("a change with a send is a change part (which way, how many) and a send part (to whom), each carrying "
            + "every value: today's reader doesn't pair values with parts")
    void changeAndSend() {
        TaskSlot down = new TaskSlot("DOWN", 0, 6);
        TaskSlot two = new TaskSlot("2", 30, 31);
        TaskSlot me = new TaskSlot("me", 40, 42);
        Money cap = new Money("EUR", 30000L, Money.Op.LE, 50, 54);
        TaskSpec s = map(TaskMode.WRITE, List.of(AI202), down, two, true, me, Set.of(), List.of(cap));
        assertThat(s.clauses()).hasSize(2);
        Clause change = s.clauses().get(0);
        assertThat(change.action()).isEqualTo("change-seats");
        assertThat(change.effect()).isEqualTo(Clause.Effect.CHANGE);
        assertThat(change.targets()).containsExactly(AI202);
        assertThat(change.direction()).isEqualTo(down);
        assertThat(change.quantity()).isEqualTo(two);
        assertThat(change.recipients()).isEmpty();
        assertThat(change.amount()).as("amounts aren't paired with a part until the reader reads parts").isNull();
        Clause send = s.clauses().get(1);
        assertThat(send.action()).isEqualTo("send-itinerary");
        assertThat(send.effect()).isEqualTo(Clause.Effect.SEND);
        assertThat(send.targets()).containsExactly(AI202);
        assertThat(send.recipients()).containsExactly(me);
        assertThat(send.direction()).isNull();
        assertThat(send.quantity()).isNull();
        assertThat(s.ceilings()).containsExactly(cap);
        // The views give exactly what the request said before parts existed.
        assertThat(s.mode()).isEqualTo(TaskMode.WRITE);
        assertThat(s.sendAsked()).isTrue();
        assertThat(s.direction()).isEqualTo(down);
        assertThat(s.quantity()).isEqualTo(two);
        assertThat(s.recipient()).isEqualTo(me);
        assertThat(s.targets()).containsExactly(AI202);
    }

    @Test
    @DisplayName("a send with no one named has no recipient; a part with no form in force at the door has no action")
    void sendToNoOne() {
        TaskSpec s = LegacyFormMapper.map(new LegacyFormMapper.Reading(TaskMode.READ, List.of(), null, null, true, null,
                Set.of(OfferCause.NOTHING_NAMED), List.of()), Map.of("read", "look-up"), MODEL);
        assertThat(s.clauses()).extracting(Clause::action).containsExactly("look-up", null);
        assertThat(s.clauses().get(1).recipients()).isEmpty();
        assertThat(s.recipient()).isNull();
        assertThat(s.sendAsked()).isTrue();
        assertThat(LegacyFormMapper.map(new LegacyFormMapper.Reading(TaskMode.READ, List.of(), null, null, false,
                null, Set.of(), List.of()), null, MODEL).clauses().get(0).action()).isNull();
    }

    @Test
    @DisplayName("why it is open is kept by name, each once, in one fixed order, so the same reading gives the same bytes")
    void offerCauses() {
        Set<OfferCause> inOrder = new LinkedHashSet<>(List.of(OfferCause.COMPARISON, OfferCause.UNNAMED,
                OfferCause.DROPPED));
        TaskSpec s = map(TaskMode.READ, List.of(AI202), null, null, false, null, inOrder, List.of());
        assertThat(s.offer()).containsExactly(OfferCause.UNNAMED, OfferCause.DROPPED, OfferCause.COMPARISON);
        assertThat(s.mayOffer()).isTrue();
        assertThat(LegacyFormMapper.causes(EnumSet.allOf(OfferCause.class))).containsExactly(OfferCause.values());
        assertThat(LegacyFormMapper.causes(null)).isEmpty();
    }

    // ── What the person ruled out (build order step 67) ──────────────────────────────────────────────

    private static final TaskTarget LH400 = new TaskTarget("LH 400", 30, 36, TaskTarget.Provenance.LITERAL);
    private static final Map<TaskTarget, String> KEYS = Map.of(AI202, "AI202", BA117, "BA117", LH400, "LH400");

    private static ClauseScanner.Result negation(List<ClauseScanner.NegatedAction> negated,
                                                 List<ClauseScanner.Excluded> excluded, Set<String> negatedOnly,
                                                 Set<String> readNegated, Set<Clause.Effect> only) {
        return new ClauseScanner.Result(negated, excluded, negatedOnly, readNegated, only, List.of(), false);
    }

    private static TaskSpec narrowed(TaskMode mode, List<TaskTarget> targets, boolean send, Set<OfferCause> offer,
                                     ClauseScanner.Result negation) {
        return LegacyFormMapper.map(new LegacyFormMapper.Reading(mode, targets, mode == TaskMode.WRITE
                ? new TaskSlot("UP", 0, 2) : null, null, send, null, offer, List.of()), ACTIONS, MODEL, negation, KEYS);
    }

    @Test
    @DisplayName("Step 67: a value left out leaves every part and is kept as excluded; the reasons to offer stay as read")
    void excludedValue() {
        ClauseScanner.Result n = negation(List.of(), List.of(new ClauseScanner.Excluded("BA117", "BA 117", 18, 24)),
                Set.of(), Set.of(), Set.of());
        TaskSpec s = narrowed(TaskMode.WRITE, List.of(AI202, BA117), true, Set.of(OfferCause.UNNAMED), n);
        assertThat(s.clauses()).filteredOn(Clause::asked).allSatisfy(c -> assertThat(c.targets())
                .containsExactly(AI202));
        assertThat(s.excluded()).containsExactly(new ExcludedValue("target", "BA 117", 18, 24));
        assertThat(s.offer()).containsExactly(OfferCause.UNNAMED);
        assertThat(s.targets()).containsExactly(AI202);
    }

    @Test
    @DisplayName("Step 67: a value named only where a change is ruled out leaves the change and stays readable; a "
            + "change whose every word is ruled out is no longer asked, and is a part asked not to be done")
    void changeRuledOut() {
        ClauseScanner.NegatedAction dont = new ClauseScanner.NegatedAction("change-seats", Clause.Effect.CHANGE,
                new TaskSlot("UP", 6, 10), List.of(BA117));
        TaskSpec s = narrowed(TaskMode.WRITE, List.of(BA117), false, Set.of(), negation(List.of(dont), List.of(),
                Set.of("BA117"), Set.of(), Set.of(Clause.Effect.CHANGE)));
        assertThat(s.mode()).isEqualTo(TaskMode.READ);
        assertThat(s.asked(Clause.Effect.READ)).singleElement()
                .satisfies(c -> assertThat(c.targets()).containsExactly(BA117));
        assertThat(s.notToDo()).containsExactly(new Clause("change-seats", Clause.Effect.CHANGE,
                Clause.Polarity.DO_NOT, Clause.Mood.PLAIN, List.of(BA117), new TaskSlot("UP", 6, 10), null, null,
                null, List.of(), List.of(), null, null));
        assertThat(s.direction()).as("a part asked not to be done goes no way").isNull();
    }

    @Test
    @DisplayName("Step 67: a change still asked keeps the values it names; one named only where it is ruled out is "
            + "only looked up, in a read part of its own")
    void changeKept() {
        ClauseScanner.NegatedAction dont = new ClauseScanner.NegatedAction("change-seats", Clause.Effect.CHANGE,
                null, List.of(BA117));
        TaskSpec s = narrowed(TaskMode.WRITE, List.of(AI202, BA117), false, Set.of(), negation(List.of(dont),
                List.of(), Set.of("BA117"), Set.of(), Set.of()));
        assertThat(s.mode()).isEqualTo(TaskMode.WRITE);
        assertThat(s.asked(Clause.Effect.CHANGE)).singleElement().satisfies(c -> {
            assertThat(c.targets()).containsExactly(AI202);
            assertThat(c.direction()).isEqualTo(new TaskSlot("UP", 0, 2));
        });
        assertThat(s.asked(Clause.Effect.READ)).singleElement()
                .satisfies(c -> assertThat(c.targets()).containsExactly(BA117));
        assertThat(s.notToDo()).hasSize(1);
    }

    @Test
    @DisplayName("Step 67: a send whose every word is ruled out is no longer asked; a read ruled out takes its values "
            + "out of every part")
    void sendAndReadRuledOut() {
        ClauseScanner.NegatedAction noSend = new ClauseScanner.NegatedAction("send-itinerary", Clause.Effect.SEND,
                null, List.of());
        ClauseScanner.NegatedAction noRead = new ClauseScanner.NegatedAction("look-up", Clause.Effect.READ, null,
                List.of(LH400));
        TaskSpec s = narrowed(TaskMode.READ, List.of(AI202, LH400), true, Set.of(), negation(List.of(noSend, noRead),
                List.of(), Set.of("LH400"), Set.of("LH400"), Set.of(Clause.Effect.SEND)));
        assertThat(s.sendAsked()).isFalse();
        assertThat(s.targets()).containsExactly(AI202);
        assertThat(s.notToDo()).extracting(Clause::effect).containsExactly(Clause.Effect.SEND, Clause.Effect.READ);
        assertThat(s.notToDo().get(0).targets()).as("any value").isEmpty();
    }

    @Test
    @DisplayName("Step 67: parts asked not to be done are kept once each; past the record's room they become one per "
            + "effect for every value and every way, wider, never narrower")
    void notToDoRoom() {
        ClauseScanner.NegatedAction a = new ClauseScanner.NegatedAction("change-seats", Clause.Effect.CHANGE, null,
                List.of(AI202));
        assertThat(LegacyFormMapper.notToDo(List.of(a, a), 5)).hasSize(1);
        List<ClauseScanner.NegatedAction> many = new java.util.ArrayList<>();
        for (int i = 0; i < 25; i++) {
            many.add(new ClauseScanner.NegatedAction("change-seats", Clause.Effect.CHANGE, null,
                    List.of(new TaskTarget("AI " + (100 + i), 0, 1, TaskTarget.Provenance.LITERAL))));
        }
        many.add(new ClauseScanner.NegatedAction("send-itinerary", Clause.Effect.SEND, null, List.of(AI202)));
        List<Clause> folded = LegacyFormMapper.notToDo(many, 19);
        assertThat(folded).extracting(Clause::effect).containsExactly(Clause.Effect.CHANGE, Clause.Effect.SEND);
        assertThat(folded).allSatisfy(c -> {
            assertThat(c.targets()).isEmpty();
            assertThat(c.direction()).isNull();
            assertThat(c.asked()).isFalse();
        });
        TaskSpec s = narrowed(TaskMode.READ, List.of(AI202), false, Set.of(), negation(many, List.of(), Set.of(),
                Set.of(), Set.of()));
        assertThat(s.clauses().size()).isLessThanOrEqualTo(LegacyFormMapper.MOST_PARTS);
    }

    @Test
    @DisplayName("Step 67: with nothing ruled out the record is exactly today's")
    void nothingRuledOut() {
        LegacyFormMapper.Reading r = new LegacyFormMapper.Reading(TaskMode.WRITE, List.of(AI202), null, null, true,
                null, Set.of(), List.of());
        assertThat(LegacyFormMapper.map(r, ACTIONS, MODEL, ClauseScanner.Result.NONE, KEYS))
                .isEqualTo(LegacyFormMapper.map(r, ACTIONS, MODEL));
        assertThat(LegacyFormMapper.map(r, ACTIONS, MODEL, null, null)).isEqualTo(LegacyFormMapper.map(r, ACTIONS,
                MODEL));
    }

    @Test
    @DisplayName("a request that couldn't be read has no parts at all and says it wasn't read")
    void notRead() {
        CaptureInfo fallback = new CaptureInfo(CaptureMethod.FALLBACK, "unsure", "m", "h", "p", "v");
        TaskSpec s = LegacyFormMapper.notRead(fallback);
        assertThat(s.clauses()).isEmpty();
        assertThat(s.offer()).containsExactly(OfferCause.NOT_READ);
        assertThat(s.mode()).isEqualTo(TaskMode.READ);
        assertThat(s.sendAsked()).isFalse();
        assertThat(s.targets()).isEmpty();
        assertThat(s.mayOffer()).isTrue();
        assertThat(s.capture()).isEqualTo(fallback);
    }
}
