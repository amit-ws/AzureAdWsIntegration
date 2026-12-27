package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The request in one line, worded by the gateway in the words of the door a request came through (build order step
 * 54), from a summary in format 2. The finance demo reading exactly as before is checked against the shared examples
 * in {@link RequestLinesFixtureTest}; a door with no pack of its own reads the gateway's neutral words; a summary kept
 * before step 54 gets no line, and the screens word it as they did before.
 */
class RequestLinesTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static String neutral(String json) throws IOException {
        return RequestLines.of(JSON.readTree(json), Wording.NEUTRAL);
    }

    @Test
    @DisplayName("a summary kept before step 54 gets no line from the gateway: the screens word it as before")
    void formatOneLeftToTheScreens() throws IOException {
        int n = 0;
        for (JsonNode c : JSON.readTree(RequestLinesFixtureTest.fixtureBytes()).get("cases")) {
            assertThat(RequestLines.of(c.get("summary"), FinanceWording.get())).as("the line for '%s'",
                    c.get("name").asText()).isNull();
            n++;
        }
        assertThat(n).isGreaterThanOrEqualTo(20);
    }

    @Test
    @DisplayName("a door with no pack of its own reads the gateway's neutral words, naming no business")
    void neutralWords() throws IOException {
        assertThat(neutral("{\"kind\":\"read\",\"named\":[\"ABC\",\"XYZ\"]}"))
                .isEqualTo("Information on ABC and XYZ");
        assertThat(neutral("{\"kind\":\"read\",\"named\":[]}")).isEqualTo("A request for information");
        assertThat(neutral("{\"kind\":\"read\",\"named\":[],\"moreNamed\":1}"))
                .isEqualTo("Information on 1 value");
        assertThat(neutral("{\"kind\":\"read\",\"named\":[\"ABC\"],\"open\":true,\"openLimit\":3}"))
                .isEqualTo("Open request for information on ABC, plus up to 3 other values you add");
        assertThat(neutral("{\"kind\":\"read\",\"named\":[],\"open\":true,\"openLimit\":1}"))
                .isEqualTo("Open request for information on up to 1 value you add");
        assertThat(neutral("{\"kind\":\"read\",\"named\":[],\"open\":true,\"fallback\":true}"))
                .isEqualTo("Information on a few values you add (the request couldn't be read exactly)");
        assertThat(neutral("{\"kind\":\"change\",\"named\":[\"ABC\"],\"direction\":\"PAY_OUT\","
                + "\"quantity\":\"10\"}")).isEqualTo("A change: pay out 10 ABC");
        assertThat(neutral("{\"kind\":\"change\",\"named\":[\"ABC\"]}")).isEqualTo("A change about ABC");
        assertThat(neutral("{\"kind\":\"change\",\"named\":[]}")).isEqualTo("A change");
        assertThat(neutral("{\"kind\":\"read\",\"named\":[\"ABC\"],\"send\":{\"to\":\"you\"}}"))
                .isEqualTo("Information on ABC, then send the result to the person who asked");
        assertThat(neutral("{\"kind\":\"read\",\"named\":[\"ABC\"],\"send\":{\"to\":\"named\"}}"))
                .isEqualTo("Information on ABC, then send the result to a named recipient");
        assertThat(neutral("{\"kind\":\"read\",\"named\":[\"ABC\"],\"send\":{}}"))
                .isEqualTo("Information on ABC, then send the result (no recipient named)");
        for (WordingKey k : WordingKey.values()) {
            assertThat(k.neutral().toLowerCase()).as("the neutral words of %s", k.key())
                    .doesNotContain("compan", "order", "research", "share", "ticker", "stock");
        }
    }

    @Test
    @DisplayName("a limit on how many reads as one, in the door's own words, beside no exact number")
    void upTo() throws IOException {
        String order = "{\"kind\":\"change\",\"named\":[\"TSLA\"],\"direction\":\"BUY\",\"quantity\":%s,"
                + "\"quantityMost\":%s}";
        JsonNode ten = JSON.readTree(order.formatted("null", "\"10\""));
        assertThat(RequestLines.of(ten, FinanceWording.get())).isEqualTo("An order: buy up to 10 TSLA");
        assertThat(RequestLines.of(ten, Wording.NEUTRAL)).isEqualTo("A change: buy up to 10 TSLA");
        assertThat(neutral(order.formatted("\"8\"", "\"10\""))).as("an exact number says it all")
                .isEqualTo("A change: buy 8 TSLA");
        for (String odd : new String[]{"\"ten\"", "\"0\"", "\"-1\"", "10", "\"<b>1</b>\"", "null"}) {
            assertThat(neutral(order.formatted("null", odd))).as(odd).isEqualTo("A change: buy TSLA");
        }
        assertThat(neutral("{\"kind\":\"read\",\"named\":[\"TSLA\"],\"quantityMost\":\"10\"}"))
                .isEqualTo("Information on TSLA");
    }

    @Test
    @DisplayName("a door's own words are used where it has them, the neutral ones elsewhere")
    void ownWordsWhereGiven() throws IOException {
        Wording w = Wording.NEUTRAL.with(WordingKey.LINE_READ, new Wording.Text("Lookups about {named}", null));
        assertThat(RequestLines.of(JSON.readTree("{\"kind\":\"read\",\"named\":[\"ABC\"]}"), w))
                .isEqualTo("Lookups about ABC");
        assertThat(RequestLines.of(JSON.readTree("{\"kind\":\"change\",\"named\":[\"ABC\"]}"), w))
                .isEqualTo("A change about ABC");
        assertThat(RequestLines.of(JSON.readTree("{\"kind\":\"read\",\"named\":[\"ABC\"]}"),
                FinanceWording.get())).isEqualTo("Research on ABC");
    }

    @Test
    @DisplayName("a value of an unexpected shape is left out, never shown")
    void oddValuesLeftOut() throws IOException {
        assertThat(neutral("{\"kind\":\"change\",\"named\":[\"ABC\",\"<b>x</b>\",7,\"a b\"],"
                + "\"direction\":\"pay out\",\"quantity\":\"ten\",\"moreNamed\":-1,\"send\":\"yes\"}"))
                .isEqualTo("A change about ABC");
        assertThat(neutral("{\"kind\":\"change\",\"named\":[\"ABC\"],\"direction\":\"<i>UP</i>\"}"))
                .isEqualTo("A change about ABC");
        assertThat(neutral("{\"kind\":\"read\",\"named\":[],\"open\":\"yes\",\"openLimit\":\"3\"}"))
                .isEqualTo("A request for information");
        assertThat(neutral("{\"kind\":\"read\",\"named\":[\"ABC\"],\"moreNamed\":2.5}"))
                .isEqualTo("Information on ABC");
        assertThat(neutral("{\"kind\":\"other\",\"named\":[\"ABC\"]}")).isNull();
        assertThat(neutral("{\"named\":[\"ABC\"]}")).isNull();
        assertThat(neutral("[1,2]")).isNull();
        assertThat(RequestLines.of((JsonNode) null, Wording.NEUTRAL)).isNull();
        assertThat(RequestLines.of((Map<String, ?>) null, Wording.NEUTRAL)).isNull();
    }

    @Test
    @DisplayName("at most ten values are named; the rest are counted")
    void tenNamed() {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("kind", "read");
        s.put("named", List.of("A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9", "A10", "A11"));
        s.put("moreNamed", 2);
        assertThat(RequestLines.of(s, Wording.NEUTRAL))
                .isEqualTo("Information on A1, A2, A3, A4, A5, A6, A7, A8, A9, A10 and 2 more");
    }

    @Test
    @DisplayName("a pack's text that uses a value nobody gives falls back to the neutral words, never shows a gap")
    void unfilledTextFallsBack() throws IOException {
        Wording w = Wording.NEUTRAL.with(WordingKey.LINE_READ, new Wording.Text("Research on {what}", null));
        assertThat(RequestLines.of(JSON.readTree("{\"kind\":\"read\",\"named\":[\"ABC\"]}"), w))
                .isEqualTo("Information on ABC");
    }

    @Test
    @DisplayName("a direction reads as the pack's code in lower case; anything else isn't a direction")
    void directions() {
        assertThat(RequestLines.direction("BUY")).isEqualTo("buy");
        assertThat(RequestLines.direction("PAY_OUT")).isEqualTo("pay out");
        assertThat(RequestLines.direction("buy")).isEmpty();
        assertThat(RequestLines.direction("A".repeat(21))).isEmpty();
        assertThat(RequestLines.direction(null)).isEmpty();
    }

    @Test
    @DisplayName("step 114: a request whose plan the person hasn't confirmed reads as that plan, whatever was read of the "
            + "message, and says nothing of safe defaults; a name of another shape is left out")
    void waitsForAPlan() throws IOException {
        String unread = "{\"kind\":\"read\",\"named\":[],\"open\":true,\"fallback\":true,\"openLimit\":3,\"plan\":";
        assertThat(neutral(unread + "\"Handle a return\"}")).isEqualTo("Handle a return, with a plan to confirm first");
        assertThat(neutral("{\"kind\":\"change\",\"named\":[\"ABC\"],\"send\":{\"to\":\"you\"},\"plan\":\"Close out\"}"))
                .isEqualTo("Close out, with a plan to confirm first");
        assertThat(RequestLines.safeDefaults(Map.of("kind", "read", "fallback", true, "openLimit", 3, "plan",
                "Handle a return"), Wording.NEUTRAL)).isNull();
        for (String odd : List.of("\"\"", "\"  \"", "7", "null", "[\"Handle a return\"]", "\"two\\nlines\"",
                "\"" + "x".repeat(81) + "\"")) {
            assertThat(neutral(unread + odd + "}")).as(odd)
                    .isEqualTo("Information on up to 3 values you add (the request couldn't be read exactly)");
        }
    }

    @Test
    @DisplayName("what the safe defaults let a request that couldn't be read do, in the door's words; none otherwise")
    void safeDefaults() {
        Map<String, Object> fell = new java.util.LinkedHashMap<>();
        fell.put("kind", "read");
        fell.put("named", List.of());
        fell.put("fallback", true);
        fell.put("openLimit", 3);
        assertThat(RequestLines.safeDefaults(fell, Wording.NEUTRAL))
                .isEqualTo("safe defaults apply: reads only, up to 3 values you add; no changes or sends.");
        assertThat(RequestLines.safeDefaults(fell, FinanceWording.get()))
                .isEqualTo("safe defaults apply: reads only, up to 3 companies you add; no orders or sends.");
        fell.put("openLimit", 1);
        assertThat(RequestLines.safeDefaults(fell, FinanceWording.get()))
                .isEqualTo("safe defaults apply: reads only, up to 1 company you add; no orders or sends.");
        fell.remove("openLimit");
        assertThat(RequestLines.safeDefaults(fell, FinanceWording.get()))
                .isEqualTo("safe defaults apply: reads only, a few companies you add; no orders or sends.");
        assertThat(RequestLines.safeDefaults(fell, null)).isEqualTo("safe defaults apply: reads only, a few values you "
                + "add; no changes or sends.");
        fell.put("fallback", false);
        assertThat(RequestLines.safeDefaults(fell, FinanceWording.get())).isNull();
        assertThat(RequestLines.safeDefaults(Map.of("kind", "research", "fallback", true), FinanceWording.get()))
                .as("a summary kept before step 54").isNull();
        assertThat(RequestLines.safeDefaults(null, FinanceWording.get())).isNull();
    }
}
