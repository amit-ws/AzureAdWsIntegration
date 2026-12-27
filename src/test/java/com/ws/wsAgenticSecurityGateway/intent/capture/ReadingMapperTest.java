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

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The temporary mapper (build order step 64): today's reading of a request becomes the request record's parts, with
 * nothing guessed and every decision the same as before; narrowed by what the person ruled out (step 67) and by what
 * they only asked about or asked for only on a condition (step 68).
 */
class ReadingMapperTest {

    private static final CaptureInfo MODEL = new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v");
    private static final TaskTarget AI202 = new TaskTarget("AI 202", 7, 13, TaskTarget.Provenance.LITERAL);
    private static final TaskTarget BA117 = new TaskTarget("BA 117", 18, 24, TaskTarget.Provenance.LITERAL);
    private static final Map<String, String> ACTIONS = Map.of("read", "look-up", "change", "change-seats",
            "send", "send-itinerary");

    private static TaskSpec map(TaskMode mode, List<TaskTarget> targets, TaskSlot direction, TaskSlot quantity,
                                boolean send, TaskSlot to, Set<OfferCause> offer, List<Money> amounts) {
        return ReadingMapper.map(new ReadingMapper.Reading(mode, targets, direction, quantity, send, to, offer,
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
    @DisplayName("the most a change may be for is on its change parts and on one only asked about, beside no exact "
            + "number, and never on a look-up or a send")
    void limitOnHowMany() {
        TaskSlot ten = new TaskSlot("10", 30, 32);
        TaskSpec s = ReadingMapper.map(new ReadingMapper.Reading(TaskMode.WRITE, List.of(AI202), null, null, true,
                new TaskSlot("me", 40, 42), Set.of(), List.of(), List.of(), List.of(), new TaskSlot("all", 50, 53),
                ten), ACTIONS, MODEL);
        assertThat(s.quantityMost()).isEqualTo(ten);
        assertThat(s.quantity()).isNull();
        for (Clause c : s.clauses()) {
            assertThat(c.quantityMost()).as("%s", c.effect()).isEqualTo(
                    c.effect() == Clause.Effect.CHANGE ? ten : null);
        }
        assertThat(s.clauses()).extracting(Clause::effect).contains(Clause.Effect.CHANGE, Clause.Effect.SEND,
                Clause.Effect.READ);
        assertThat(map(TaskMode.WRITE, List.of(AI202), null, new TaskSlot("2", 1, 2), false, null, Set.of(),
                List.of()).quantityMost()).isNull();
    }

    @Test
    @DisplayName("a send with no one named has no recipient; a part with no form in force at the door has no action")
    void sendToNoOne() {
        TaskSpec s = ReadingMapper.map(new ReadingMapper.Reading(TaskMode.READ, List.of(), null, null, true, null,
                Set.of(OfferCause.NOTHING_NAMED), List.of()), Map.of("read", "look-up"), MODEL);
        assertThat(s.clauses()).extracting(Clause::action).containsExactly("look-up", null);
        assertThat(s.clauses().get(1).recipients()).isEmpty();
        assertThat(s.recipient()).isNull();
        assertThat(s.sendAsked()).isTrue();
        assertThat(ReadingMapper.map(new ReadingMapper.Reading(TaskMode.READ, List.of(), null, null, false,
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
        assertThat(ReadingMapper.causes(EnumSet.allOf(OfferCause.class))).containsExactly(OfferCause.values());
        assertThat(ReadingMapper.causes(null)).isEmpty();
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
        return ReadingMapper.map(new ReadingMapper.Reading(mode, targets, mode == TaskMode.WRITE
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
        assertThat(ReadingMapper.notToDo(List.of(a, a), 5)).hasSize(1);
        List<ClauseScanner.NegatedAction> many = new java.util.ArrayList<>();
        for (int i = 0; i < 25; i++) {
            many.add(new ClauseScanner.NegatedAction("change-seats", Clause.Effect.CHANGE, null,
                    List.of(new TaskTarget("AI " + (100 + i), 0, 1, TaskTarget.Provenance.LITERAL))));
        }
        many.add(new ClauseScanner.NegatedAction("send-itinerary", Clause.Effect.SEND, null, List.of(AI202)));
        List<Clause> folded = ReadingMapper.notToDo(many, 19);
        assertThat(folded).extracting(Clause::effect).containsExactly(Clause.Effect.CHANGE, Clause.Effect.SEND);
        assertThat(folded).allSatisfy(c -> {
            assertThat(c.targets()).isEmpty();
            assertThat(c.direction()).isNull();
            assertThat(c.asked()).isFalse();
        });
        TaskSpec s = narrowed(TaskMode.READ, List.of(AI202), false, Set.of(), negation(many, List.of(), Set.of(),
                Set.of(), Set.of()));
        assertThat(s.clauses().size()).isLessThanOrEqualTo(ReadingMapper.MOST_PARTS);
    }

    @Test
    @DisplayName("Step 67: with nothing ruled out the record is exactly today's")
    void nothingRuledOut() {
        ReadingMapper.Reading r = new ReadingMapper.Reading(TaskMode.WRITE, List.of(AI202), null, null, true,
                null, Set.of(), List.of());
        assertThat(ReadingMapper.map(r, ACTIONS, MODEL, ClauseScanner.Result.NONE, KEYS))
                .isEqualTo(ReadingMapper.map(r, ACTIONS, MODEL));
        assertThat(ReadingMapper.map(r, ACTIONS, MODEL, null, null)).isEqualTo(ReadingMapper.map(r, ACTIONS,
                MODEL));
    }

    // ── Questions and conditions (build order step 68) ───────────────────────────────────────────────

    private static final TaskSlot UP = new TaskSlot("UP", 0, 2);
    private static final TaskSlot DROPS = new TaskSlot("if the fare drops", 40, 57);
    private static final TaskSlot LANDS = new TaskSlot("once it lands", 60, 73);

    private static ClauseScanner.Result moods(Map<Clause.Effect, Clause.Mood> moods, Clause.Mood message,
                                              Set<String> questionOnly, ClauseScanner.MoodAction... actions) {
        List<TaskSlot> conditions = new ArrayList<>();
        for (ClauseScanner.MoodAction a : actions) {
            for (TaskSlot c : a.conditions()) {
                if (!conditions.contains(c)) {
                    conditions.add(c);
                }
            }
        }
        return new ClauseScanner.Result(List.of(), List.of(), Set.of(), Set.of(), Set.of(), List.of(), false, moods,
                List.of(actions), message, conditions, questionOnly, List.of());
    }

    private static Clause part(String action, Clause.Effect effect, Clause.Mood mood, List<TaskTarget> targets,
                               TaskSlot way, List<TaskSlot> conditions) {
        return new Clause(action, effect, Clause.Polarity.DO, mood, targets, way, null, null, null, List.of(),
                List.of(), null, null, conditions);
    }

    @Test
    @DisplayName("Step 68: a change only asked about isn't asked: the request reads its values, and the change is kept "
            + "as asked about")
    void changeOnlyAskedAbout() {
        ClauseScanner.MoodAction asked = new ClauseScanner.MoodAction("change-seats", Clause.Effect.CHANGE,
                Clause.Mood.QUESTION, UP, List.of(AI202), List.of());
        TaskSpec s = narrowed(TaskMode.WRITE, List.of(AI202), false, Set.of(), moods(Map.of(Clause.Effect.CHANGE,
                Clause.Mood.QUESTION), Clause.Mood.QUESTION, Set.of("AI202"), asked));
        assertThat(s.clauses()).containsExactly(
                part("look-up", Clause.Effect.READ, Clause.Mood.PLAIN, List.of(AI202), null, List.of()),
                part("change-seats", Clause.Effect.CHANGE, Clause.Mood.QUESTION, List.of(AI202), UP, List.of()));
        assertThat(s.clauses().get(1).asked()).isFalse();
        assertThat(s.clauses().get(1).notPlain()).isTrue();
        assertThat(s.mode()).isEqualTo(TaskMode.READ);
        assertThat(s.direction()).isNull();
        assertThat(s.targets()).containsExactly(AI202);
    }

    @Test
    @DisplayName("Step 68: a change asked for only on a condition is asked, carrying its conditions")
    void changeOnACondition() {
        ClauseScanner.MoodAction onIt = new ClauseScanner.MoodAction("change-seats", Clause.Effect.CHANGE,
                Clause.Mood.CONDITION, UP, List.of(AI202), List.of(DROPS));
        TaskSpec s = narrowed(TaskMode.WRITE, List.of(AI202), false, Set.of(), moods(Map.of(Clause.Effect.CHANGE,
                Clause.Mood.CONDITION), Clause.Mood.CONDITION, Set.of(), onIt));
        assertThat(s.clauses()).containsExactly(part("change-seats", Clause.Effect.CHANGE, Clause.Mood.CONDITION,
                List.of(AI202), UP, List.of(DROPS)));
        assertThat(s.clauses().get(0).asked()).isTrue();
        assertThat(s.clauses().get(0).notPlain()).isTrue();
        assertThat(s.mode()).isEqualTo(TaskMode.WRITE);
        assertThat(s.direction()).isEqualTo(UP);
    }

    @Test
    @DisplayName("Step 68: a change asked outright keeps a part for each action asked on a condition beside it, with "
            + "that action's values, way and conditions")
    void plainChangeWithAConditionBeside() {
        TaskSlot down = new TaskSlot("DOWN", 20, 28);
        ClauseScanner.MoodAction onIt = new ClauseScanner.MoodAction("change-seats", Clause.Effect.CHANGE,
                Clause.Mood.CONDITION, down, List.of(BA117), List.of(DROPS));
        TaskSpec s = narrowed(TaskMode.WRITE, List.of(AI202, BA117), false, Set.of(), moods(
                Map.of(Clause.Effect.CHANGE, Clause.Mood.PLAIN), Clause.Mood.PLAIN, Set.of(), onIt));
        assertThat(s.clauses()).containsExactly(
                part("change-seats", Clause.Effect.CHANGE, Clause.Mood.PLAIN, List.of(AI202, BA117), UP, List.of()),
                part("change-seats", Clause.Effect.CHANGE, Clause.Mood.CONDITION, List.of(BA117), down,
                        List.of(DROPS)));
        assertThat(s.direction()).as("the record's way is still the one asked outright").isEqualTo(UP);
    }

    @Test
    @DisplayName("Step 68: beside a change asked outright, a value named only in a question is read, not changed, and "
            + "the change asked about is kept")
    void plainChangeWithAQuestionBeside() {
        ClauseScanner.MoodAction asked = new ClauseScanner.MoodAction("change-seats", Clause.Effect.CHANGE,
                Clause.Mood.QUESTION, null, List.of(BA117), List.of());
        TaskSpec s = narrowed(TaskMode.WRITE, List.of(AI202, BA117), false, Set.of(), moods(
                Map.of(Clause.Effect.CHANGE, Clause.Mood.PLAIN), Clause.Mood.PLAIN, Set.of("BA117"), asked));
        assertThat(s.clauses()).containsExactly(
                part("change-seats", Clause.Effect.CHANGE, Clause.Mood.PLAIN, List.of(AI202), UP, List.of()),
                part("look-up", Clause.Effect.READ, Clause.Mood.PLAIN, List.of(BA117), null, List.of()),
                part("change-seats", Clause.Effect.CHANGE, Clause.Mood.QUESTION, List.of(BA117), null, List.of()));
        assertThat(s.targets()).containsExactly(AI202, BA117);
    }

    @Test
    @DisplayName("Step 68: a message that only asks, with no action word read, keeps the reader's change as asked "
            + "about, with every value, its way and how many")
    void questionWithNoActionWord() {
        TaskSlot two = new TaskSlot("2", 30, 31);
        TaskSpec s = ReadingMapper.map(new ReadingMapper.Reading(TaskMode.WRITE, List.of(AI202, BA117), UP, two,
                false, null, Set.of(), List.of()), ACTIONS, MODEL, moods(Map.of(), Clause.Mood.QUESTION, Set.of()),
                KEYS);
        assertThat(s.clauses()).containsExactly(
                part("look-up", Clause.Effect.READ, Clause.Mood.PLAIN, List.of(AI202, BA117), null, List.of()),
                new Clause("change-seats", Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.QUESTION,
                        List.of(AI202, BA117), UP, null, two, null, List.of(), List.of(), null, null));
        assertThat(s.mode()).isEqualTo(TaskMode.READ);
        assertThat(s.quantity()).isNull();
    }

    @Test
    @DisplayName("Step 68: a send only asked about is not asked and is kept as asked about; one asked on a condition "
            + "is asked, with its recipient and conditions")
    void sends() {
        TaskSlot me = new TaskSlot("me", 50, 52);
        ClauseScanner.MoodAction asked = new ClauseScanner.MoodAction("send-itinerary", Clause.Effect.SEND,
                Clause.Mood.QUESTION, null, List.of(AI202), List.of());
        TaskSpec q = ReadingMapper.map(new ReadingMapper.Reading(TaskMode.READ, List.of(AI202), null, null,
                true, me, Set.of(), List.of()), ACTIONS, MODEL, moods(Map.of(Clause.Effect.SEND, Clause.Mood.QUESTION),
                Clause.Mood.QUESTION, Set.of(), asked), KEYS);
        assertThat(q.clauses()).containsExactly(
                part("look-up", Clause.Effect.READ, Clause.Mood.PLAIN, List.of(AI202), null, List.of()),
                part("send-itinerary", Clause.Effect.SEND, Clause.Mood.QUESTION, List.of(AI202), null, List.of()));
        assertThat(q.sendAsked()).isFalse();
        assertThat(q.recipient()).isNull();

        TaskSpec none = ReadingMapper.map(new ReadingMapper.Reading(TaskMode.READ, List.of(AI202), null, null,
                true, me, Set.of(), List.of()), ACTIONS, MODEL, moods(Map.of(), Clause.Mood.QUESTION, Set.of()), KEYS);
        assertThat(none.clauses().get(1)).as("no action word read: the reader's send, asked about, to whom it named")
                .isEqualTo(new Clause("send-itinerary", Clause.Effect.SEND, Clause.Polarity.DO, Clause.Mood.QUESTION,
                        List.of(AI202), null, null, null, null, List.of(), List.of(me), null, null));

        ClauseScanner.MoodAction onIt = new ClauseScanner.MoodAction("send-itinerary", Clause.Effect.SEND,
                Clause.Mood.CONDITION, null, List.of(AI202), List.of(LANDS));
        TaskSpec c = ReadingMapper.map(new ReadingMapper.Reading(TaskMode.READ, List.of(AI202), null, null,
                true, me, Set.of(), List.of()), ACTIONS, MODEL, moods(Map.of(Clause.Effect.SEND, Clause.Mood.CONDITION),
                Clause.Mood.CONDITION, Set.of(), onIt), KEYS);
        assertThat(c.clauses().get(1)).isEqualTo(new Clause("send-itinerary", Clause.Effect.SEND, Clause.Polarity.DO,
                Clause.Mood.CONDITION, List.of(AI202), null, null, null, null, List.of(), List.of(me), null, null,
                List.of(LANDS)));
        assertThat(c.sendAsked()).isTrue();
        assertThat(c.recipient()).isEqualTo(me);
    }

    @Test
    @DisplayName("Step 68: a change only asked about while a send is asked on a condition: nothing is changed, the send "
            + "asks")
    void questionAndCondition() {
        ClauseScanner.MoodAction asked = new ClauseScanner.MoodAction("change-seats", Clause.Effect.CHANGE,
                Clause.Mood.QUESTION, UP, List.of(AI202), List.of());
        ClauseScanner.MoodAction onIt = new ClauseScanner.MoodAction("send-itinerary", Clause.Effect.SEND,
                Clause.Mood.CONDITION, null, List.of(AI202), List.of(LANDS));
        TaskSpec s = narrowed(TaskMode.WRITE, List.of(AI202), true, Set.of(), moods(Map.of(Clause.Effect.CHANGE,
                Clause.Mood.QUESTION, Clause.Effect.SEND, Clause.Mood.CONDITION), Clause.Mood.CONDITION, Set.of(),
                asked, onIt));
        assertThat(s.clauses()).extracting(c -> c.effect() + ":" + c.mood() + ":" + c.asked()).containsExactly(
                "READ:PLAIN:true", "SEND:CONDITION:true", "CHANGE:QUESTION:false");
        assertThat(s.mode()).isEqualTo(TaskMode.READ);
        assertThat(s.sendAsked()).isTrue();
        assertThat(s.clauses().get(1).conditions()).containsExactly(LANDS);
    }

    @Test
    @DisplayName("Step 68: with no mood read the record is exactly today's")
    void noMood() {
        TaskSpec before = map(TaskMode.WRITE, List.of(AI202), UP, null, true, null, Set.of(), List.of());
        assertThat(narrowed(TaskMode.WRITE, List.of(AI202), true, Set.of(), moods(Map.of(), Clause.Mood.PLAIN,
                Set.of()))).isEqualTo(before);
        assertThat(narrowed(TaskMode.WRITE, List.of(AI202), true, Set.of(), moods(Map.of(Clause.Effect.CHANGE,
                Clause.Mood.PLAIN, Clause.Effect.SEND, Clause.Mood.PLAIN), Clause.Mood.PLAIN, Set.of()))).isEqualTo(before);
    }

    @Test
    @DisplayName("Step 68: past the record's room, the parts asked about or on a condition become one per effect and "
            + "mood, for any value and way, with the conditions a part keeps: wider, never narrower")
    void tooManyMoodParts() {
        List<Clause> many = new ArrayList<>();
        for (int i = 0; i < 7; i++) {
            many.add(part("change-seats", Clause.Effect.CHANGE, Clause.Mood.CONDITION, List.of(AI202), UP,
                    List.of(new TaskSlot("if " + i, 100 + 10 * i, 104 + 10 * i))));
        }
        many.add(part("change-seats", Clause.Effect.CHANGE, Clause.Mood.QUESTION, List.of(BA117), null, List.of()));
        many.add(part("send-itinerary", Clause.Effect.SEND, Clause.Mood.QUESTION, List.of(BA117), null, List.of()));
        assertThat(ReadingMapper.fit(many, many.size())).isEqualTo(many);
        List<Clause> fitted = ReadingMapper.fit(many, 4);
        assertThat(fitted).extracting(c -> c.effect() + ":" + c.mood()).containsExactly("CHANGE:CONDITION",
                "CHANGE:QUESTION", "SEND:QUESTION");
        assertThat(fitted).allSatisfy(c -> {
            assertThat(c.targets()).isEmpty();
            assertThat(c.direction()).isNull();
        });
        assertThat(fitted.get(0).conditions()).hasSize(Clause.MOST_CONDITIONS).extracting(TaskSlot::value)
                .containsExactly("if 0", "if 1", "if 2", "if 3", "if 4");
        assertThat(ReadingMapper.kept(null)).isEmpty();
        assertThat(ReadingMapper.kept(List.of(DROPS, LANDS))).containsExactly(DROPS, LANDS);

        ClauseScanner.MoodAction[] actions = new ClauseScanner.MoodAction[30];
        for (int i = 0; i < actions.length; i++) {
            actions[i] = new ClauseScanner.MoodAction("change-seats", Clause.Effect.CHANGE, Clause.Mood.QUESTION,
                    new TaskSlot(i % 2 == 0 ? "UP" : "DOWN", i, i + 1), List.of(i % 2 == 0 ? AI202 : BA117), List.of());
        }
        TaskSpec s = narrowed(TaskMode.WRITE, List.of(AI202, BA117), false, Set.of(), moods(Map.of(
                Clause.Effect.CHANGE, Clause.Mood.PLAIN), Clause.Mood.PLAIN, Set.of(), actions));
        assertThat(s.clauses().size()).isLessThanOrEqualTo(ReadingMapper.MOST_PARTS);
        assertThat(s.clauses()).extracting(c -> c.effect() + ":" + c.mood()).containsExactly("CHANGE:PLAIN",
                "CHANGE:QUESTION");
    }

    @Test
    @DisplayName("Step 68: a value left out is in no part, even one only asked about")
    void leftOutAndAskedAbout() {
        ClauseScanner.MoodAction asked = new ClauseScanner.MoodAction("change-seats", Clause.Effect.CHANGE,
                Clause.Mood.QUESTION, null, List.of(AI202), List.of());
        ClauseScanner.Result r = new ClauseScanner.Result(List.of(), List.of(new ClauseScanner.Excluded("BA117",
                "BA 117", 18, 24)), Set.of(), Set.of(), Set.of(), List.of(), false, Map.of(Clause.Effect.CHANGE,
                Clause.Mood.PLAIN), List.of(asked), Clause.Mood.PLAIN, List.of(), Set.of("AI202"), List.of());
        TaskSpec s = narrowed(TaskMode.WRITE, List.of(AI202, BA117), false, Set.of(), r);
        assertThat(s.clauses()).allSatisfy(c -> assertThat(c.targets()).doesNotContain(BA117));
        assertThat(s.excluded()).hasSize(1);
    }

    @Test
    @DisplayName("a request that couldn't be read has no parts at all and says it wasn't read")
    void notRead() {
        CaptureInfo fallback = new CaptureInfo(CaptureMethod.FALLBACK, "unsure", "m", "h", "p", "v");
        TaskSpec s = ReadingMapper.notRead(fallback);
        assertThat(s.clauses()).isEmpty();
        assertThat(s.offer()).containsExactly(OfferCause.NOT_READ);
        assertThat(s.mode()).isEqualTo(TaskMode.READ);
        assertThat(s.sendAsked()).isFalse();
        assertThat(s.targets()).isEmpty();
        assertThat(s.mayOffer()).isTrue();
        assertThat(s.capture()).isEqualTo(fallback);
    }

    // ── Data about no one value (build order step 86) ───────────────────────────────────────────────────

    private static final TaskSlot BOARD = new TaskSlot("departures board", 30, 46);

    private static ReadingMapper.Reading wide(TaskMode mode, List<TaskTarget> targets, TaskSlot scope) {
        return new ReadingMapper.Reading(mode, targets, mode == TaskMode.WRITE ? new TaskSlot("move", 0, 4) : null,
                null, false, null, Set.of(), List.of(), List.of(), List.of(), scope);
    }

    @Test
    @DisplayName("Build order step 86: words asking for data about no one value are what the read part covers; a read "
            + "naming nothing still has its part")
    void scopeOnTheReadPart() {
        TaskSpec named = ReadingMapper.map(wide(TaskMode.READ, List.of(AI202), BOARD), ACTIONS, MODEL);
        assertThat(named.clauses()).singleElement().satisfies(c -> {
            assertThat(c.effect()).isEqualTo(Clause.Effect.READ);
            assertThat(c.targets()).containsExactly(AI202);
            assertThat(c.scope()).isEqualTo(BOARD);
        });
        TaskSpec none = ReadingMapper.map(wide(TaskMode.READ, List.of(), BOARD), ACTIONS, MODEL);
        assertThat(none.clauses()).singleElement().satisfies(c -> {
            assertThat(c.targets()).isEmpty();
            assertThat(c.scope()).isEqualTo(BOARD);
        });
        assertThat(ReadingMapper.map(wide(TaskMode.READ, List.of(AI202), null), ACTIONS, MODEL))
                .as("no words: the reading as before")
                .isEqualTo(ReadingMapper.map(new ReadingMapper.Reading(TaskMode.READ, List.of(AI202), null, null,
                        false, null, Set.of(), List.of()), ACTIONS, MODEL));
    }

    @Test
    @DisplayName("Build order step 86: a change whose words also ask for data about no one value gets a read part "
            + "for it, which reaches no value of the change")
    void changeWithAScope() {
        TaskSpec s = ReadingMapper.map(wide(TaskMode.WRITE, List.of(AI202), BOARD), ACTIONS, MODEL);
        assertThat(s.clauses()).filteredOn(c -> c.effect() == Clause.Effect.READ).singleElement().satisfies(c -> {
            assertThat(c.scope()).isEqualTo(BOARD);
            assertThat(c.polarity()).isEqualTo(Clause.Polarity.DO);
        });
        assertThat(s.clauses()).filteredOn(c -> c.effect() == Clause.Effect.CHANGE).singleElement()
                .satisfies(c -> assertThat(c.scope()).isNull());
    }
}
