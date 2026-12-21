package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A text as people would read it, for an admin editing its wording (build order step 54): every text has a sample,
 * every sample is whole (no value left unfilled), and a request line is shown whole, as every screen shows it.
 */
class WordingSamplesTest {

    private static final List<String> DIRECTIONS = List.of("BUY", "SELL");

    @Test
    @DisplayName("every text has at least one sample, none with a value left unfilled, in any door's words")
    void everyTextWhole() {
        for (Wording w : List.of(Wording.NEUTRAL, FinanceWording.get())) {
            for (WordingKey k : WordingKey.values()) {
                List<WordingSamples.Sample> samples = WordingSamples.of(k, w, DIRECTIONS, 3);
                assertThat(samples).as(k.key()).isNotEmpty();
                for (WordingSamples.Sample s : samples) {
                    assertThat(s.text()).as(k.key()).isNotBlank().doesNotContain("{").doesNotContain("}");
                    assertThat(s.label()).isIn(WordingSamples.READ, WordingSamples.FOR_ONE,
                            WordingSamples.IN_A_SENTENCE);
                }
            }
        }
    }

    @Test
    @DisplayName("a request line's text is shown inside the whole line, with the door's words around it")
    void wholeLines() {
        Wording w = FinanceWording.get().with(WordingKey.LINE_OTHERS,
                new Wording.Text("{named} and up to {limit} more firms", "{named} and one more firm"));
        assertThat(WordingSamples.of(WordingKey.LINE_OTHERS, w, DIRECTIONS, 3)).extracting(WordingSamples.Sample::text)
                .containsExactly("Open research on ABC and up to 3 more firms", "Open research on ABC and one more firm");
        assertThat(WordingSamples.of(WordingKey.LINE_SEND_YOU, FinanceWording.get(), DIRECTIONS, 3))
                .extracting(WordingSamples.Sample::text)
                .containsExactly("Research on ABC, then send the result to the person who asked");
        assertThat(WordingSamples.of(WordingKey.REQUEST_CHANGE, FinanceWording.get(), DIRECTIONS, 3))
                .extracting(WordingSamples.Sample::text).containsExactly("An order");
    }

    @Test
    @DisplayName("a change shows the door's own direction; a door whose pack names none shows the change without one")
    void directions() {
        assertThat(WordingSamples.of(WordingKey.LINE_CHANGE, FinanceWording.get(), DIRECTIONS, 3))
                .extracting(WordingSamples.Sample::text).containsExactly("An order: buy 10 ABC");
        assertThat(WordingSamples.of(WordingKey.LINE_CHANGE, Wording.NEUTRAL, List.of(), 3))
                .extracting(WordingSamples.Sample::text).containsExactly("A change: 10 ABC");
        assertThat(WordingSamples.of(WordingKey.DIRECTION_DIFFERS, Wording.NEUTRAL, List.of(), 3)).singleElement()
                .satisfies(s -> assertThat(s.text()).contains("one direction").contains("another direction"));
    }

    @Test
    @DisplayName("a counted text shows its wording for one; the room is the door's own, else the gateway's")
    void counted() {
        assertThat(WordingSamples.of(WordingKey.OPEN_ROOM, FinanceWording.get(), DIRECTIONS, 3))
                .extracting(WordingSamples.Sample::label).containsExactly(WordingSamples.READ, WordingSamples.FOR_ONE);
        assertThat(WordingSamples.of(WordingKey.LINE_UP_TO, Wording.NEUTRAL, List.of(), 0))
                .extracting(WordingSamples.Sample::text)
                .containsExactly("Open request for information on up to 3 values you add",
                        "Open request for information on up to 1 value you add");
        assertThat(WordingSamples.of(WordingKey.ADD_TO_REQUEST, FinanceWording.get(), DIRECTIONS, 3))
                .extracting(WordingSamples.Sample::text)
                .as("step 69: the values to add, listed as a step's reason lists them, and its wording for one")
                .containsExactly("your request doesn't name the companies ABC, XYZ, so you're asked whether to add them",
                        "your request doesn't name the company ABC, so you're asked whether to add it");
        assertThat(WordingSamples.of(WordingKey.CALLS, FinanceWording.get(), DIRECTIONS, 3))
                .extracting(WordingSamples.Sample::text).startsWith("lookups", "lookup");
    }
}
