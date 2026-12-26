package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 84: how the words tie a value a change sets, or a group a send tells, to the targets it goes with,
 * one sentence at a time, and that nothing is tied when the words can't tell.
 */
class ValuePairsTest {

    private static final List<String> NOT = List.of("not", "no", "instead of");
    private static final List<String> ONLY_LOOKS = List.of("not only", "no problem");

    /** Every target and value in the words, by its text: targets are the flights given, values the rest given. */
    private static List<String> pairs(String words, List<String> flights, List<String> values) {
        return pairs(words, flights, values, true);
    }

    private static List<String> pairs(String words, List<String> flights, List<String> values, boolean oneEach) {
        return pairs(words, flights, values, oneEach, List.of());
    }

    /** Build order step 106: the joining words and fillers a part of a sentence starts after (the grammar's kind). */
    private static final List<String> JOINERS = List.of("and", "or", "&", "then", "also");
    private static final List<String> FILLERS = List.of("the", "a", "please", "to", "about", "on");

    /** The ties, read one part of a sentence at a time, each part starting at one of these action words. */
    private static List<String> pairs(String words, List<String> flights, List<String> values, boolean oneEach,
                                      List<String> actions) {
        List<TaskTarget> targets = new ArrayList<>();
        Map<TaskTarget, String> keys = new HashMap<>();
        for (String f : flights) {
            for (int at = words.indexOf(f); at >= 0; at = words.indexOf(f, at + 1)) {
                TaskTarget t = new TaskTarget(f, at, at + f.length(), TaskTarget.Provenance.LITERAL);
                targets.add(t);
                keys.put(t, f.toUpperCase(Locale.ROOT));
            }
        }
        List<MessageScanner.Place> places = new ArrayList<>();
        for (String v : values) {
            for (int at = words.indexOf(v); at >= 0; at = words.indexOf(v, at + 1)) {
                places.add(new MessageScanner.Place(at, at + v.length(), v.toUpperCase(Locale.ROOT),
                        v.toUpperCase(Locale.ROOT)));
            }
        }
        places.sort(java.util.Comparator.comparingInt(MessageScanner.Place::start));
        List<String> out = new ArrayList<>();
        List<Integer> starts = ValuePairs.clauseStarts(words, actions, List.of(), JOINERS::contains, FILLERS::contains);
        for (ValuePairs.Pair p : ValuePairs.pair(words, targets, keys, places, NOT, ONLY_LOOKS, oneEach, starts)) {
            out.add(String.join(",", p.targets().stream().map(TaskTarget::value).toList()) + "=" + p.value().value()
                    + "@" + p.value().start());
        }
        return out;
    }

    @Test
    @DisplayName("a sentence starting with a target ties each value to the targets since the value before it")
    void targetsFirst() {
        assertThat(pairs("move AI202 and AI305 to B12, BA117 to C4", List.of("AI202", "AI305", "BA117"),
                List.of("B12", "C4"))).containsExactly("AI202,AI305=B12@24", "BA117=C4@38");
    }

    @Test
    @DisplayName("a sentence starting with a value ties it to the targets up to the next value; values joined with "
            + "nothing between them share those")
    void valuesFirst() {
        assertThat(pairs("tell the crew and the passengers of AI202", List.of("AI202"),
                List.of("crew", "passengers"), false)).as("a send may tell several groups about one flight")
                .containsExactly("AI202=CREW@9", "AI202=PASSENGERS@22");
        assertThat(pairs("move AI202 and AI305 to B12 and C4", List.of("AI202", "AI305"), List.of("B12", "C4")))
                .as("a flight goes to one gate, so which goes where can't be told").isEmpty();
        assertThat(pairs("notify AI202 crew and passengers", List.of("AI202"), List.of("crew", "passengers"),
                false)).containsExactly("AI202=CREW@13", "AI202=PASSENGERS@22");
        assertThat(pairs("tell the crew of AI202 and the passengers", List.of("AI202"),
                List.of("crew", "passengers"), false)).containsExactly("AI202=CREW@9", "AI202=PASSENGERS@31");
        assertThat(pairs("reassign gate B12 to AI202, and gate C4", List.of("AI202"), List.of("B12", "C4")))
                .as("one flight, two gates").isEmpty();
        assertThat(pairs("tell the crew of AI202 and the passengers of AI305", List.of("AI202", "AI305"),
                List.of("crew", "passengers"), false)).containsExactly("AI202=CREW@9", "AI305=PASSENGERS@31");
    }

    @Test
    @DisplayName("a sentence that rules a value out ties nothing in it; a phrase that only looks like a negation "
            + "doesn't")
    void negations() {
        assertThat(pairs("move AI202 to B12, not C4", List.of("AI202"), List.of("B12", "C4"))).isEmpty();
        assertThat(pairs("move AI202 to B12 instead of C4", List.of("AI202"), List.of("B12", "C4"))).isEmpty();
        assertThat(pairs("move AI202, no problem, to B12", List.of("AI202"), List.of("B12")))
                .containsExactly("AI202=B12@27");
        assertThat(pairs("move AI202 to B12. Not now for AI305 to C4", List.of("AI202", "AI305"),
                List.of("B12", "C4"))).as("only the sentence that rules something out").containsExactly("AI202=B12@14");
        assertThat(pairs("move AI202 to B12, not AI305", List.of("AI202", "AI305"), List.of("B12"))).isEmpty();
        assertThat(pairs("move AI202 to B12, no wait", List.of("AI202"), List.of("B12"))).isEmpty();
        assertThat(pairs("move AI202 to B12. No wait.", List.of("AI202"), List.of("B12")))
                .as("a sentence of its own with nothing in it").containsExactly("AI202=B12@14");
        assertThat(pairs("move AI202 to B12. Then AI305 to C4", List.of("AI202", "AI305"), List.of("B12", "C4")))
                .containsExactly("AI202=B12@14", "AI305=C4@33");
    }

    @Test
    @DisplayName("a target the words tie to two values is tied to neither; the same tie twice is kept once")
    void conflictsAndRepeats() {
        assertThat(pairs("move AI202 to B12. Then move AI202 to C4.", List.of("AI202"), List.of("B12", "C4")))
                .isEmpty();
        assertThat(pairs("move AI202 and AI305 to B12. Then move AI202 to C4.", List.of("AI202", "AI305"),
                List.of("B12", "C4"))).as("the other target keeps its tie").containsExactly("AI305=B12@24");
        assertThat(pairs("move AI202 to B12. Yes, AI202 to B12.", List.of("AI202"), List.of("B12")))
                .containsExactly("AI202=B12@14");
        assertThat(pairs("tell the crew of AI202. Then tell the passengers of AI202.", List.of("AI202"),
                List.of("crew", "passengers"), false)).containsExactly("AI202=CREW@9", "AI202=PASSENGERS@38");
    }

    @Test
    @DisplayName("a sentence asking for two actions is read one part at a time, each part starting at an action word "
            + "after a comma or a joining word (build order step 106)")
    void eachActionPartTiesItsOwn() {
        String words = "Refund the duplicate charge PAY-90312 of $84 and reply to the customer on T-10482";
        List<String> records = List.of("PAY-90312", "T-10482");
        assertThat(pairs(words, records, List.of("customer"), false, List.of("refund", "reply")))
                .containsExactly("T-10482=CUSTOMER@" + words.indexOf("customer"));
        assertThat(pairs(words, records, List.of("customer"), false))
                .as("read whole, the customer went with the payment")
                .containsExactly("PAY-90312=CUSTOMER@" + words.indexOf("customer"));
        String gates = "move AI202 to B12, then tell the crew of AI305";
        assertThat(pairs(gates, List.of("AI202", "AI305"), List.of("B12"), true, List.of("move", "tell")))
                .containsExactly("AI202=B12@" + gates.indexOf("B12"));
        assertThat(pairs(gates, List.of("AI202", "AI305"), List.of("crew"), false, List.of("move", "tell")))
                .containsExactly("AI305=CREW@" + gates.indexOf("crew"));
    }

    @Test
    @DisplayName("values in a part with no target of their own share the neighbour's: the part before them, else the "
            + "one after them")
    void partWithNoTargetSharesNeighbour() {
        String before = "refund PAY-90312 and reply to the customer";
        assertThat(pairs(before, List.of("PAY-90312"), List.of("customer"), false, List.of("refund", "reply")))
                .containsExactly("PAY-90312=CUSTOMER@" + before.indexOf("customer"));
        String after = "tell the crew and notify the passengers of AI202";
        assertThat(pairs(after, List.of("AI202"), List.of("crew", "passengers"), false, List.of("tell", "notify")))
                .containsExactly("AI202=CREW@" + after.indexOf("crew"),
                        "AI202=PASSENGERS@" + after.indexOf("passengers"));
    }

    @Test
    @DisplayName("only an action word right after a comma or a joining word, past fillers, starts a part; a sentence "
            + "that rules anything out still ties nothing")
    void whereAPartStarts() {
        List<String> actions = List.of("refund", "reply");
        String w = "Refund PAY-1 and please reply to the customer, refund PAY-2 & reply on T-3";
        assertThat(ValuePairs.clauseStarts(w, actions, List.of(), JOINERS::contains, FILLERS::contains))
                .containsExactly(w.indexOf("reply"), w.indexOf("refund PAY-2"), w.lastIndexOf("reply"));
        String noun = "reply to the customer about the refund on T-10482";
        assertThat(ValuePairs.clauseStarts(noun, actions, List.of(), JOINERS::contains, FILLERS::contains))
                .as("the first word, and a noun").isEmpty();
        assertThat(pairs(noun, List.of("T-10482"), List.of("customer"), false, actions))
                .containsExactly("T-10482=CUSTOMER@" + noun.indexOf("customer"));
        assertThat(ValuePairs.clauseStarts(null, actions, List.of(), JOINERS::contains, FILLERS::contains)).isEmpty();
        assertThat(ValuePairs.clauseStarts(w, List.of(), List.of(), JOINERS::contains, FILLERS::contains)).isEmpty();
        // Build order step 115: a phrase with its value inside, as the clause scanner found it, starts a part too, but
        // only after a comma or a joining word, like any action word.
        String split = "Refund PAY-1 and let the customer on T-3 know";
        assertThat(ValuePairs.clauseStarts(split, actions, List.of(split.indexOf("let")), JOINERS::contains,
                FILLERS::contains)).containsExactly(split.indexOf("let"));
        assertThat(ValuePairs.clauseStarts(split, actions, List.of(split.indexOf("the")), JOINERS::contains,
                FILLERS::contains)).as("not after a joining word").isEmpty();
        String ruledOut = "refund PAY-90312 and reply to the customer on T-10482, not the agent";
        assertThat(pairs(ruledOut, List.of("PAY-90312", "T-10482"), List.of("customer", "agent"), false, actions))
                .isEmpty();
    }

    @Test
    @DisplayName("a value with no target beside it in its sentence ties nothing; neither does a request with no "
            + "values, no targets, or more ties than a request keeps")
    void nothingToTie() {
        assertThat(pairs("check AI202. Use gate B12.", List.of("AI202"), List.of("B12"))).isEmpty();
        assertThat(pairs("move AI202", List.of("AI202"), List.of())).isEmpty();
        assertThat(pairs("use gate B12", List.of(), List.of("B12"))).isEmpty();
        assertThat(ValuePairs.pair(null, List.of(), Map.of(), List.of(), NOT, ONLY_LOOKS, true)).isEmpty();
        StringBuilder many = new StringBuilder("move");
        List<String> flights = new ArrayList<>();
        List<String> gates = new ArrayList<>();
        for (int i = 1; i <= ValuePairs.MOST_PAIRS + 1; i++) {
            flights.add("AI" + (100 + i));
            gates.add("G" + (10 + i));
            many.append(i == 1 ? " " : ", ").append("AI").append(100 + i).append(" to G").append(10 + i);
        }
        assertThat(pairs(many.toString(), flights, gates)).isEmpty();
        assertThat(pairs(many.toString().replace(", AI109 to G19", ""), flights, gates))
                .hasSize(ValuePairs.MOST_PAIRS);
    }
}
