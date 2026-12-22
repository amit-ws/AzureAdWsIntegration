package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The words a door's config pack gives the request reader (build order step 79), read from the finance pack the
 * gateway ships: every word whole, in any case; a send word next to a hyphen too; a direction's word between letters
 * only; a phrase that opens a request with no more words between its first and last than the pack allows, and never
 * more than the gateway allows.
 */
class DoorWordsTest {

    private static final DoorWords FINANCE = TestCues.financeWords();

    private static JsonNode json(String s) {
        try {
            return new ObjectMapper().readTree(s);
        } catch (Exception e) {
            throw new IllegalArgumentException(e);
        }
    }

    @Test
    @DisplayName("A send is asked with one of the door's send words, whole, in any case, next to a hyphen too")
    void sendWords() {
        assertThat(FINANCE.asksSend("email me the report")).isTrue();
        assertThat(FINANCE.asksSend("E-MAIL it to me")).isTrue();
        assertThat(FINANCE.asksSend("please re-send the numbers")).isTrue();
        assertThat(FINANCE.asksSend("who is the sender of this?")).as("inside a word").isFalse();
        assertThat(FINANCE.asksSend("what is MSFT at?")).isFalse();
        assertThat(FINANCE.asksSend(null)).isFalse();
        assertThat(DoorWords.NONE.asksSend("email me")).as("a door with no words").isFalse();
    }

    @Test
    @DisplayName("A direction is read from its own words between letters only: a seller, a buyer or a bestselling "
            + "product names no direction")
    void directionWords() {
        assertThat(FINANCE.directions()).containsExactly("BUY", "SELL");
        assertThat(FINANCE.directionsIn("Buy 10 MSFT")).containsExactly("BUY");
        assertThat(FINANCE.directionsIn("SELLING 5 TSLA")).containsExactly("SELL");
        assertThat(FINANCE.directionsIn("buy 10 MSFT if the seller agrees")).containsExactly("BUY");
        assertThat(FINANCE.directionsIn("the buyers of the bestselling upselling phone")).isEmpty();
        assertThat(FINANCE.directionsIn("sell TSLA and buy MSFT")).as("in the pack's order").containsExactly("BUY",
                "SELL");
        assertThat(FINANCE.directionsIn(null)).isEmpty();
        assertThat(DoorWords.NONE.directions()).isEmpty();
        assertThat(DoorWords.NONE.directionsIn("buy 10 MSFT")).isEmpty();
    }

    @Test
    @DisplayName("A request opens with a word the pack lists, whole (not inside a hyphenated word), or with a phrase "
            + "with no more words between its first and last than the pack allows")
    void openWords() {
        assertThat(FINANCE.opens("compare MSFT with its rivals")).isTrue();
        assertThat(FINANCE.opens("how does MSFT stack up")).isTrue();
        assertThat(FINANCE.opens("a peer-reviewed paper on MSFT")).as("inside a hyphenated word").isFalse();
        assertThat(FINANCE.opens("Ford and other car makers")).isTrue();
        assertThat(FINANCE.opens("Ford and other big car makers")).as("two words between, as the pack allows")
                .isTrue();
        assertThat(FINANCE.opens("Ford and other big old car makers")).as("three words between: more than the pack "
                + "allows").isFalse();
        assertThat(FINANCE.opens("the other makers")).isTrue();
        assertThat(FINANCE.opens("what is MSFT at?")).isFalse();
        assertThat(FINANCE.opens(null)).isFalse();
        assertThat(DoorWords.NONE.opens("compare MSFT with its rivals")).isFalse();
    }

    @Test
    @DisplayName("A pack can't allow more words between a phrase's first and last than the gateway does; an incomplete "
            + "phrase opens nothing")
    void openPhraseLimits() {
        DoorWords wide = new DoorWords(List.of(), List.of(json("{\"openPhrases\": [{\"first\": \"other\", "
                + "\"wordsBetweenMost\": 9, \"last\": [\"firms\"]}, {\"first\": \"rival\"}, {\"last\": [\"x\"]}]}")));
        assertThat(DoorWords.BETWEEN_MOST).isEqualTo(3);
        assertThat(wide.opens("other a b c firms")).isTrue();
        assertThat(wide.opens("other a b c d firms")).as("past the gateway's most").isFalse();
        assertThat(wide.opens("a rival bank")).as("a phrase with no last word").isFalse();
        DoorWords none = new DoorWords(List.of(), List.of(json("{\"openPhrases\": [{\"first\": \"other\", "
                + "\"wordsBetweenMost\": -4, \"last\": [\"firms\"]}]}")));
        assertThat(none.opens("other firms")).isTrue();
        assertThat(none.opens("other big firms")).as("no words between").isFalse();
    }

    @Test
    @DisplayName("The door's action words are kept as given; a send word and a direction's word read apart")
    void actionsKept() {
        List<ClauseScanner.ActionWord> words = List.of(
                new ClauseScanner.ActionWord("lift", Clause.Effect.CHANGE, "UP", "move"),
                new ClauseScanner.ActionWord("post", Clause.Effect.SEND, null, "share"));
        DoorWords d = new DoorWords(words, null);
        assertThat(d.actions()).isEqualTo(words);
        assertThat(d.directionsIn("lift it")).containsExactly("UP");
        assertThat(d.directionsIn("post it")).isEmpty();
        assertThat(d.asksSend("post it")).isTrue();
        assertThat(d.asksSend("lift it")).isFalse();
        assertThat(new DoorWords(null, null).actions()).isEmpty();
    }

    /** Where each place these words ask for data about no one value starts and ends (build order step 86). */
    private static List<List<Integer>> wide(DoorWords d, String words, List<int[]> taken) {
        return d.wide(words, taken).stream().map(p -> List.of(p[0], p[1])).toList();
    }

    @Test
    @DisplayName("Build order step 86: the words that ask for data about no one value, whole and in any case, the "
            + "longest at a place, every place in order, none inside a place already taken")
    void wideWords() {
        assertThat(wide(FINANCE, "Top Movers and the Stock Market", List.of()))
                .containsExactly(List.of(4, 10), List.of(19, 31));
        assertThat(wide(FINANCE, "the market-wide view", List.of())).containsExactly(List.of(4, 15));
        assertThat(wide(FINANCE, "indexed funds and a marketplace", List.of())).as("whole words only").isEmpty();
        assertThat(wide(FINANCE, "Apple's market cap", List.of())).as("market alone isn't one of them").isEmpty();
        assertThat(wide(FINANCE, "the sector and its index", List.of(new int[]{4, 10})))
                .as("a place already taken").containsExactly(List.of(19, 24));
        assertThat(wide(FINANCE, null, List.of())).isEmpty();
        assertThat(wide(DoorWords.NONE, "top movers", List.of())).isEmpty();
        DoorWords two = new DoorWords(List.of(), List.of(json("{\"wideWords\": [\"board\"]}"),
                json("{\"wideWords\": [\"departures board\"]}")));
        assertThat(wide(two, "the departures board", List.of())).as("forms' words together, the longest first")
                .containsExactly(List.of(4, 20));
    }
}
