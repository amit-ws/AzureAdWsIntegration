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
        for (ValuePairs.Pair p : ValuePairs.pair(words, targets, keys, places, NOT, ONLY_LOOKS, oneEach)) {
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
