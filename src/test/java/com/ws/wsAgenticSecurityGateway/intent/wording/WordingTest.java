package com.ws.wsAgenticSecurityGateway.intent.wording;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * One door's words (build order step 52): the door's config pack wording in force over the neutral defaults, filled in
 * as plain text, never throwing, and never showing a brace the gateway didn't fill.
 */
class WordingTest {

    private static Wording of(Object... keyText) {
        Map<WordingKey, Wording.Text> texts = new HashMap<>();
        for (int i = 0; i < keyText.length; i += 2) {
            Object t = keyText[i + 1];
            texts.put((WordingKey) keyText[i], t instanceof Wording.Text w ? w : new Wording.Text((String) t, null));
        }
        return Wording.of(texts, "test-pack");
    }

    @Test
    @DisplayName("with nothing of its own, a door reads the neutral defaults, its fills filled in")
    void neutralDefaults() {
        Wording w = Wording.NEUTRAL;
        assertThat(w.pack()).isNull();
        assertThat(w.reason(ReasonCode.ON_TASK).text()).isEqualTo("on task");
        assertThat(w.reason(ReasonCode.DIRECTION_DIFFERS, Map.of("found", "down", "asked", "up")))
                .isEqualTo(new Reason(ReasonCode.DIRECTION_DIFFERS,
                        "the change's direction (down) differs from your request (up)"));
        assertThat(w.reason(ReasonCode.OPEN_ROOM_USED, 3, Map.of("limit", 3)).text())
                .isEqualTo("a request can look up at most 3 values you didn't name, and this step would go past that");
        assertThat(w.reason(ReasonCode.OPEN_ROOM_USED, 1, Map.of("limit", 1)).text())
                .as("its wording for one").isEqualTo("a request can look up at most one of the values you didn't "
                        + "name, and this step would go past that");
        assertThat(w.calls()).isEqualTo("steps");
        assertThat(w.call()).isEqualTo("step");
        assertThat(w.reason(ReasonCode.MORE_CALLS_NEEDED).text()).isEqualTo("this request needs more steps");
        assertThat(w.text(WordingKey.CARD_MORE_CALLS)).isEqualTo("This request needs more steps. Continue?");
        assertThat(w.has(WordingKey.CALLS)).isFalse();
    }

    @Test
    @DisplayName("a pack's text in force rewords its key, its wording for one included; the call nouns follow the door")
    void packWords() {
        Wording w = of(WordingKey.CALLS, new Wording.Text("lookups", "lookup"),
                WordingKey.OPEN_ROOM, new Wording.Text("up to {limit} other companies", "only one other company"),
                WordingKey.CARD_MORE_CALLS, "More {calls}? Continue?");
        assertThat(w.pack()).isEqualTo("test-pack");
        assertThat(w.has(WordingKey.CALLS)).isTrue();
        assertThat(w.calls()).isEqualTo("lookups");
        assertThat(w.call()).isEqualTo("lookup");
        assertThat(w.reason(ReasonCode.OPEN_ROOM_USED, 2, Map.of("limit", 2)))
                .isEqualTo(new Reason(ReasonCode.OPEN_ROOM_USED, "up to 2 other companies"));
        assertThat(w.reason(ReasonCode.OPEN_ROOM_USED, 1, Map.of("limit", 1)).text()).isEqualTo("only one other company");
        assertThat(w.text(WordingKey.CARD_MORE_CALLS)).isEqualTo("More lookups? Continue?");
        assertThat(w.reason(ReasonCode.MORE_CALLS_NEEDED).text()).as("a neutral default, the door's nouns")
                .isEqualTo("this request needs more lookups");
        assertThat(w.reason(ReasonCode.MORE_CALLS_ASKED).text()).isEqualTo("this request needed your OK for more lookups");
        assertThat(w.reason(ReasonCode.TASK_EXPIRED).text()).as("a code no pack words").isEqualTo("the task expired");
    }

    @Test
    @DisplayName("a text with no wording for one uses its own text for one too; a code is never reworded by another key")
    void noWordingForOne() {
        Wording w = of(WordingKey.OPEN_ROOM, "at most {limit} more", WordingKey.CALLS, new Wording.Text("calls", null));
        assertThat(w.reason(ReasonCode.OPEN_ROOM_USED, 1, Map.of("limit", 1)).text()).isEqualTo("at most 1 more");
        assertThat(w.call()).as("no wording for one: the neutral one").isEqualTo("step");
        assertThat(w.reason(ReasonCode.QUANTITY_DIFFERS, Map.of("found", 2, "asked", 1)).text())
                .isEqualTo("the change's quantity (2) differs from your request (1)");
    }

    @Test
    @DisplayName("step 53: any text may name the door it belongs to, by the door's display name; with none, 'the app'")
    void doorName() {
        Wording w = of(WordingKey.CARD_CHANGE_TO_CONFIRM, "Confirm this change in {door}");
        assertThat(w.named("Support desk").text(WordingKey.CARD_CHANGE_TO_CONFIRM))
                .isEqualTo("Confirm this change in Support desk");
        assertThat(w.text(WordingKey.CARD_CHANGE_TO_CONFIRM)).isEqualTo("Confirm this change in the app");
        assertThat(w.named("Support desk").pack()).as("the pack's words kept").isEqualTo("test-pack");
        assertThat(w.named(null).door()).isEqualTo(Wording.NO_DOOR_NAME).isEqualTo("the app");
        assertThat(w.named("   ").door()).isEqualTo("the app");
        assertThat(w.named("x".repeat(81)).door()).as("too long to be a name").isEqualTo("the app");
        assertThat(w.named(" Support desk ").door()).isEqualTo("Support desk");
        assertThat(w.named("{calls} desk").text(WordingKey.CARD_CHANGE_TO_CONFIRM)).as("a name goes in as it is")
                .isEqualTo("Confirm this change in {calls} desk");
        assertThat(Wording.NEUTRAL.named("Support desk").reason(ReasonCode.NO_TASK).text())
                .isEqualTo("this step isn't part of a request from Support desk");
        // A pack may use it in any text but the call nouns themselves.
        assertThat(WordingLint.problems("Confirm this change in {door}",
                WordingKey.CARD_CHANGE_TO_CONFIRM.allowedFills())).isEmpty();
        assertThat(WordingKey.CALLS.allowedFills()).doesNotContain(WordingKey.DOOR);
        for (WordingKey k : WordingKey.values()) {
            if (k != WordingKey.CALLS) {
                assertThat(k.allowedFills()).as(k.key()).contains(WordingKey.DOOR);
            }
        }
    }

    @Test
    @DisplayName("a pack text with a fill nobody gives falls back to the neutral default, so nobody reads a brace")
    void unknownFillFallsBack() {
        Wording w = of(WordingKey.DIRECTION_DIFFERS, "you asked to {verb}, not {found}",
                WordingKey.CARD_CHANGE_TO_CONFIRM, "Confirm the {thing}");
        assertThat(w.reason(ReasonCode.DIRECTION_DIFFERS, Map.of("found", "sell", "asked", "buy")).text())
                .isEqualTo("the change's direction (sell) differs from your request (buy)");
        assertThat(w.text(WordingKey.CARD_CHANGE_TO_CONFIRM)).isEqualTo("Confirm this change");
    }

    @Test
    @DisplayName("values go in as they are: a value that looks like a fill is never filled in again")
    void valuesAsTheyAre() {
        Wording w = of(WordingKey.CALLS, new Wording.Text("lookups", "lookup"));
        assertThat(w.reason(ReasonCode.LOOKUP_NOT_NAMED, Map.of("tried", "{calls}", "named", "$1 \\ X")).text())
                .isEqualTo("the assistant tried to look up {calls}; your request named $1 \\ X");
    }

    @Test
    @DisplayName("blank texts and empty packs are left out; no texts and no pack is the neutral wording itself")
    void blanksLeftOut() {
        Wording w = of(WordingKey.CARD_SEND_TO_CONFIRM, "  ", WordingKey.CALLS, new Wording.Text("tickets", " "));
        assertThat(w.has(WordingKey.CARD_SEND_TO_CONFIRM)).isFalse();
        assertThat(w.text(WordingKey.CARD_SEND_TO_CONFIRM)).isEqualTo("Confirm this send");
        assertThat(w.call()).isEqualTo("step");
        assertThat(w.calls()).isEqualTo("tickets");
        assertThat(Wording.of(null, null)).isSameAs(Wording.NEUTRAL);
        assertThat(Wording.of(Map.of(), null)).isSameAs(Wording.NEUTRAL);
        assertThat(Wording.of(Map.of(), "empty").pack()).isEqualTo("empty");
        Map<WordingKey, Wording.Text> withNulls = new HashMap<>();
        withNulls.put(null, new Wording.Text("x", null));
        withNulls.put(WordingKey.NAMED_NONE, null);
        withNulls.put(WordingKey.REQUEST_READ, new Wording.Text(null, null));
        assertThat(Wording.of(withNulls, "p").text(WordingKey.NAMED_NONE)).isEqualTo("nothing");
    }

    @Test
    @DisplayName("never throws, for any code or key, with or without fills, for the neutral and the finance wording")
    void neverThrows() {
        for (Wording w : new Wording[]{Wording.NEUTRAL, FinanceWording.get()}) {
            for (ReasonCode c : ReasonCode.values()) {
                assertThatCode(() -> {
                    w.reason(c);
                    w.reason(c, null);
                    w.reason(c, 1, Map.of());
                    w.reason(c, 0, Map.of("limit", 0, "found", "", "asked", ""));
                }).as(c.name()).doesNotThrowAnyException();
                assertThat(w.reason(c).code()).isEqualTo(c);
            }
            for (WordingKey k : WordingKey.values()) {
                assertThatCode(() -> w.text(k)).as(k.name()).doesNotThrowAnyException();
                assertThatCode(() -> w.text(k, null)).as(k.name()).doesNotThrowAnyException();
            }
        }
    }

    @Test
    @DisplayName("every code's default is lower-case plain words with the gateway's own fills; the fact codes are the decision's")
    void codesAreSound() {
        for (ReasonCode c : ReasonCode.values()) {
            assertThat(c.text()).as(c.name()).isNotBlank();
            if (c.key() != null) {
                assertThat(c.text()).as(c.name()).isEqualTo(c.key().neutral());
            }
            assertThat(WordingLint.problems(c.text(), null)).as(c.name()).isEmpty();
            assertThat(Character.isLowerCase(c.text().charAt(0)) || c.text().startsWith("{"))
                    .as(c.name() + " starts lower-case or with a fill").isTrue();
        }
        assertThat(ReasonCode.factCodes()).allSatisfy(c -> assertThat(c.group().fact()).isTrue())
                .contains(ReasonCode.ON_TASK, ReasonCode.TASK_CHECK_FAILED, ReasonCode.MORE_CALLS_NEEDED)
                .doesNotContain(ReasonCode.RULE_BLOCKED, ReasonCode.MORE_CALLS_ASKED, ReasonCode.DOOR_AGENT_BLOCKED);
        assertThat(ReasonCode.of("OPEN_ROOM_USED")).contains(ReasonCode.OPEN_ROOM_USED);
        for (Object not : new Object[]{null, "", " ", "open_room_used", "NOPE", 7, ReasonCode.ON_TASK}) {
            assertThat(ReasonCode.of(not)).as(String.valueOf(not)).isEmpty();
        }
    }

    @Test
    @DisplayName("build order step 54: a preview's words are the door's with one text worded otherwise; a counted text "
            + "picks its wording for one by the number")
    void withOneTextOtherwise() {
        Wording finance = FinanceWording.get();
        Wording edited = finance.with(WordingKey.LINE_READ, new Wording.Text("Company research on {named}", "ignored"));
        assertThat(edited.text(WordingKey.LINE_READ, Map.of("named", "ABC"))).isEqualTo("Company research on ABC");
        assertThat(edited.text(WordingKey.LINE_OPEN, Map.of("what", "ABC"))).as("the rest as before")
                .isEqualTo(finance.text(WordingKey.LINE_OPEN, Map.of("what", "ABC")));
        assertThat(finance.text(WordingKey.LINE_READ, Map.of("named", "ABC"))).as("the door's own words untouched")
                .isEqualTo("Research on ABC");
        assertThat(finance.with(WordingKey.LINE_READ, new Wording.Text("  ", null))).isSameAs(finance);
        assertThat(finance.with(null, new Wording.Text("x", null))).isSameAs(finance);

        Wording counted = Wording.NEUTRAL.with(WordingKey.LINE_COUNT, new Wording.Text("{count} items", "one item"));
        assertThat(counted.text(WordingKey.LINE_COUNT, 2, Map.of("count", 2))).isEqualTo("2 items");
        assertThat(counted.text(WordingKey.LINE_COUNT, 1, Map.of("count", 1))).isEqualTo("one item");
        assertThat(Wording.NEUTRAL.text(WordingKey.LINE_COUNT, 1, Map.of("count", 1))).isEqualTo("1 value");
        assertThat(Wording.NEUTRAL.text(WordingKey.LINE_COUNT, 1, Map.of())).as("a value nobody gives")
                .isEqualTo("{count} value");
    }
}
