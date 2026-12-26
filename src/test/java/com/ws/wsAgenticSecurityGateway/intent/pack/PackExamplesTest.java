package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 77: a config pack's example requests, each with how it reads. The pack file checks their shape and
 * that every quote is the request's own words; the validator checks that each reads as the pack's request forms can
 * read it; and they reach the request reader's form with the door's other items in force.
 */
class PackExamplesTest {

    private static final String AT = "Item EXAMPLE sell-shares";

    @Test
    @DisplayName("The finance pack's examples: questions about an order, an order on a condition, comparisons, a send")
    void financeExamples() {
        PackFile p = PackFile.read(PackFileTest.finance());
        assertThat(p.items().stream().filter(i -> i.section() == PackSection.EXAMPLE).map(PackFile.Item::key))
                .contains("good-buy-question", "should-i-question", "past-order-question", "opinion-not-order",
                        "order-on-condition", "sell-shares", "compare-with-peers", "group-of-companies", "two-codes",
                        "show-me-not-send", "email-to-self", "market-as-a-whole");
        PackFile.Item sell = PackFileTest.item(p, PackSection.EXAMPLE, "sell-shares");
        assertThat(sell.body().path("words").asText()).isEqualTo("sell 3 shares of Intel");
        assertThat(sell.body().path("reading").path("mode").asText()).isEqualTo("change");
        assertThat(PackFileTest.item(p, PackSection.KIND, "company").body().path("valueName").asText())
                .isEqualTo("stock ticker symbol");
        assertThat(PackValidatorTest.refusals(PackValidator.check(p.items(), PackValidatorTest.GATEWAY,
                PackValidatorTest::finance))).isEmpty();
    }

    @Test
    @DisplayName("An example's shape: one line of words, a reading with a known mode, and quotes that are its own words")
    void shapeRefused() {
        refused(b -> b.put("words", " sell 3 shares of Intel"),
                AT + ": \"words\" must not start or end with a space.");
        refused(b -> b.put("words", "x".repeat(301)), AT + ": \"words\" must be 1 to 300 characters on one line.");
        refused(b -> b.put("words", "sell 3\nshares of Intel"),
                AT + ": \"words\" must be 1 to 300 characters on one line.");
        refused(b -> b.remove("words"), AT + " needs \"words\".");
        refused(b -> b.remove("reading"), AT + " needs \"reading\": how the request reads.");
        refused(b -> b.put("why", "because"), AT + " has a field this version doesn't know: \"why\".");
        refused(b -> reading(b).put("mode", "write"),
                AT + ": its reading's mode must be one of [change, read, unclear].");
        refused(b -> reading(b).put("tone", "calm"),
                AT + "'s reading has a field this version doesn't know: \"tone\".");
        refused(b -> reading(b).put("send", "yes"), AT + ": \"send\" must be true or false.");
        refused(b -> reading(b).put("unnamed", 1), AT + ": \"unnamed\" must be true or false.");
        refused(b -> reading(b).put("values", "Intel"),
                AT + ": its reading's \"values\" must be a list of up to 12.");
        refused(b -> {
            ArrayNode many = reading(b).putArray("values");
            for (int i = 0; i < 13; i++) {
                many.addObject().put("role", "target").put("quote", "Intel").put("value", "INTC");
            }
        }, AT + ": its reading's \"values\" must be a list of up to 12.");
        refused(b -> values(b).add("Intel"), AT + ": each value of its reading must be an object.");
        refused(b -> value(b, 0).put("role", "Target"), AT + ": each value of its reading needs the part of a request "
                + "it fills (\"role\"), in lower-case letters or dashes.");
        refused(b -> value(b, 0).remove("quote"), AT + " needs \"quote\".");
        refused(b -> value(b, 0).put("note", "x"), AT + "'s value has a field this version doesn't know: \"note\".");
        refused(b -> value(b, 0).put("value", "I".repeat(65)),
                AT + ": \"value\" must be 1 to 64 characters on one line.");
        // A quote is whole words of the request, exactly as written.
        refused(b -> value(b, 0).put("quote", "Int"),
                AT + ": the quote \"Int\" isn't in its words as whole words, exactly as written.");
        refused(b -> value(b, 0).put("quote", "intel"),
                AT + ": the quote \"intel\" isn't in its words as whole words, exactly as written.");
        refused(b -> value(b, 2).put("quote", "3 share"),
                AT + ": the quote \"3 share\" isn't in its words as whole words, exactly as written.");
        // A request whose meaning can't be told names nothing.
        refused(b -> reading(b).put("mode", "unclear"),
                AT + ": a request that can't be told names no values and asks for nothing.");
        refused(b -> {
            reading(b).put("mode", "unclear").remove("values");
            reading(b).put("send", true);
        }, AT + ": a request that can't be told names no values and asks for nothing.");
        assertThat(PackFile.read(PackFileTest.edit(PackFileTest.finance(), r -> {
            ObjectNode b = PackFileTest.body(r, "EXAMPLE", "sell-shares");
            reading(b).put("mode", "unclear").remove("values");
        })).items()).isNotEmpty();
    }

    @Test
    @DisplayName("A pack has at most 16 example requests")
    void atMostSixteen() {
        assertThatThrownBy(() -> PackFile.read(PackFileTest.edit(PackFileTest.finance(), r -> {
            ArrayNode items = (ArrayNode) r.get("items");
            for (int i = 0; i < 5; i++) {
                ObjectNode e = items.addObject();
                e.put("section", "EXAMPLE").put("key", "more-" + i).put("title", "More " + i);
                ObjectNode b = e.putObject("body");
                b.put("words", "what is new on Intel " + i);
                b.putObject("reading").put("mode", "read");
            }
        }))).isInstanceOf(IllegalArgumentException.class).hasMessage("The pack has more than 16 example requests.");
    }

    @Test
    @DisplayName("Quotes are whole words: no letter or digit right next to them, exactly as written")
    void quotedIn() {
        assertThat(PackFile.quotedIn("sell 3 shares of Intel", "Intel")).isTrue();
        assertThat(PackFile.quotedIn("sell 3 shares of Intel", "sell 3")).isTrue();
        assertThat(PackFile.quotedIn("email me the Oracle news", "me")).isTrue();
        assertThat(PackFile.quotedIn("buy 10 if it drops below 150", "10")).isTrue();
        assertThat(PackFile.quotedIn("buy 100 shares", "10")).isFalse();
        assertThat(PackFile.quotedIn("send to ana.lee@example.com.", "ana.lee@example.com")).isTrue();
        assertThat(PackFile.quotedIn("the Intel-made chips", "Intel")).isTrue();
        assertThat(PackFile.quotedIn("Intelligent", "Intel")).isFalse();
        assertThat(PackFile.quotedIn("Is AMD catching up", "amd")).isFalse();
        assertThat(PackFile.quotedIn("Intel and Intel", "Intel")).isTrue();
        assertThat(PackFile.quotedIn("Intelx and Intel", "Intel")).as("a later whole-word match counts").isTrue();
        assertThat(PackFile.quotedIn("words", "")).isFalse();
        assertThat(PackFile.quotedIn(null, "x")).isFalse();
        assertThat(PackFile.quotedIn("x", null)).isFalse();
    }

    @Test
    @DisplayName("The validator refuses an example that can't read as the pack's request forms read it")
    void readingRefused() {
        refusedBy(b -> value(b, 1).put("value", "HOLD"), "\"An order to sell a number of shares\" gives which way it "
                + "goes as \"HOLD\", which isn't one of \"Place an order\"'s ways.");
        refusedBy(b -> value(b, 1).remove("value"), "\"An order to sell a number of shares\" gives which way it goes "
                + "as nothing, which isn't one of \"Place an order\"'s ways.");
        refusedBy(b -> {
            b.put("words", "dump 3 shares of Intel");
            value(b, 1).put("quote", "dump");
        }, "\"An order to sell a number of shares\" quotes \"dump\" for SELL, which isn't one of the words for it.");
        refusedBy(b -> value(b, 0).remove("value"), "\"An order to sell a number of shares\" names \"Intel\" without "
                + "the value the reader writes for it, as \"A company\" needs.");
        refusedBy(b -> value(b, 0).put("value", "intel corp"), "\"An order to sell a number of shares\" gives "
                + "\"intel corp\" for what it's about, which isn't a value of \"A company\".");
        refusedBy(b -> value(b, 2).put("role", "audience"), "\"An order to sell a number of shares\" names \"3\" as "
                + "\"audience\", a part none of the pack's request forms reads.");
        refusedBy(b -> value(b, 2).put("role", "deadline"), "\"An order to sell a number of shares\" names \"3\" as "
                + "\"deadline\", a part none of the pack's request forms reads.");
        assertThat(found(b -> reading(b).put("mode", "read"))).containsExactly(
                "\"An order to sell a number of shares\" names which way it goes (\"sell\"), which only a change has, "
                        + "but it doesn't ask for one.",
                "\"An order to sell a number of shares\" names a quantity (\"3\"), which only a change has, but it "
                        + "doesn't ask for one.");
        refusedBy(b -> {
            b.put("words", "sell 3 shares of Intel and send it to me");
            values(b).addObject().put("role", "recipient").put("quote", "me");
        }, "\"An order to sell a number of shares\" names who it goes to (\"me\"), which only a send has, but it "
                + "doesn't ask for one.");
        // A send's recipient may be the person themself, or an address as written.
        assertThat(found(b -> {
            b.put("words", "sell 3 shares of Intel and send it to ana.lee@example.com");
            values(b).addObject().put("role", "recipient").put("quote", "ana.lee@example.com");
            reading(b).put("send", true);
        })).isEmpty();
        refusedBy(b -> {
            b.put("words", "sell 3 shares of Intel and send it to ana");
            values(b).addObject().put("role", "recipient").put("quote", "ana");
            reading(b).put("send", true);
        }, "\"An order to sell a number of shares\" gives \"ana\" for who it goes to, which isn't a value of \"An "
                + "email address\".");
        refusedBy(b -> value(b, 2).put("quote", "shares").put("role", "quantity"), "\"An order to sell a number of "
                + "shares\" gives \"shares\" for a quantity, which isn't a value of \"A number of shares\".");
    }

    @Test
    @DisplayName("An example asking for a part the pack has no request form for is refused")
    void partsWithoutForms() {
        List<PackFile.Item> noSend = PackValidatorTest.edited(PackFileTest.finance(),
                r -> {
                    ((ArrayNode) r.get("items")).remove(index(r, "PLAN", "board-summary")); // it uses the form
                    ((ArrayNode) r.get("items")).remove(index(r, "FORM", "send"));
                });
        assertThat(examplesRefused(noSend)).contains("\"News sent to the person themself\" asks for something to be "
                + "sent, but the pack has no request form for a send.");
        List<PackFile.Item> noChange = PackValidatorTest.edited(PackFileTest.finance(),
                r -> ((ArrayNode) r.get("items")).remove(index(r, "FORM", "order")));
        assertThat(examplesRefused(noChange)).contains("\"An order to sell a number of shares\" asks for a change, but "
                + "the pack has no request form for a change.");
    }

    @Test
    @DisplayName("What an example says on the pack page")
    void says() {
        assertThat(PackSaysTest.says(PackSaysTest.FINANCE, "EXAMPLE", "sell-shares")).containsExactly(
                "The request: sell 3 shares of Intel",
                "Reads as a request for a change.",
                "Names target: INTC (\"Intel\"); direction: SELL (\"sell\"); quantity: \"3\".",
                "Shown to the request reader with the door's request form.");
        assertThat(PackSaysTest.says(PackSaysTest.FINANCE, "EXAMPLE", "email-to-self")).containsExactly(
                "The request: email me the Oracle news",
                "Reads as a request that only reads.",
                "Names target: ORCL (\"Oracle\"); recipient: \"me\".",
                "Asks for something to be sent.",
                "Shown to the request reader with the door's request form.");
        assertThat(PackSaysTest.says(PackSaysTest.FINANCE, "EXAMPLE", "group-of-companies")).containsExactly(
                "The request: what's moving in chip stocks?",
                "Reads as a request that only reads.",
                "Refers to values it doesn't name.",
                "Shown to the request reader with the door's request form.");
        assertThat(PackSaysTest.says(PackSaysTest.FINANCE, "LIMIT", "read-seconds")).containsExactly(
                "At most 4 seconds.");
        assertThat(PackSaysTest.says(PackSaysTest.FINANCE, "LIMIT", "read-tokens")).containsExactly(
                "At most 256 tokens.");
    }

    @Test
    @DisplayName("The request reader's form is built from a door's kinds, actions, forms, examples and limits, in order")
    void formItems() {
        List<PackStore.FormItem> items = PackStore.formItemsOf(PackFile.read(PackFileTest.finance()));
        assertThat(items).extracting(PackStore.FormItem::section).containsOnly(PackSection.KIND, PackSection.ACTION,
                PackSection.FORM, PackSection.EXAMPLE, PackSection.LIMIT);
        assertThat(items).extracting(PackStore.FormItem::section).isSortedAccordingTo(Enum::compareTo);
        assertThat(items).filteredOn(i -> i.section() == PackSection.EXAMPLE).extracting(PackStore.FormItem::key)
                .isSorted().hasSize(12);
        assertThat(items).filteredOn(i -> i.section() == PackSection.LIMIT).hasSize(8);
        assertThat(PackStore.FORM_SECTIONS).containsExactlyInAnyOrder(PackSection.KIND, PackSection.ACTION,
                PackSection.FORM, PackSection.EXAMPLE, PackSection.LIMIT);
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────────────────────────

    private static ObjectNode reading(ObjectNode body) {
        return (ObjectNode) body.get("reading");
    }

    private static ArrayNode values(ObjectNode body) {
        return (ArrayNode) reading(body).get("values");
    }

    private static ObjectNode value(ObjectNode body, int i) {
        return (ObjectNode) values(body).get(i);
    }

    private static void refused(Consumer<ObjectNode> change, String message) {
        assertThatThrownBy(() -> PackFile.read(PackFileTest.edit(PackFileTest.finance(),
                r -> change.accept(PackFileTest.body(r, "EXAMPLE", "sell-shares")))))
                .isInstanceOf(IllegalArgumentException.class).hasMessage(message);
    }

    private static List<String> found(Consumer<ObjectNode> change) {
        return examplesRefused(PackValidatorTest.edited(PackFileTest.finance(),
                r -> change.accept(PackFileTest.body(r, "EXAMPLE", "sell-shares"))));
    }

    private static void refusedBy(Consumer<ObjectNode> change, String message) {
        assertThat(found(change)).containsExactly(message);
    }

    private static List<String> examplesRefused(List<PackFile.Item> items) {
        return PackValidatorTest.refusals(PackValidator.check(items, PackValidatorTest.GATEWAY,
                        PackValidatorTest::finance)).stream()
                .filter(f -> f.code().equals(PackValidator.EXAMPLE_READING)).map(PackValidator.Finding::text).toList();
    }

    private static int index(ObjectNode root, String section, String key) {
        ArrayNode items = (ArrayNode) root.get("items");
        for (int i = 0; i < items.size(); i++) {
            if (items.get(i).path("section").asText().equals(section) && items.get(i).path("key").asText()
                    .equals(key)) {
                return i;
            }
        }
        throw new AssertionError(section + "/" + key);
    }
}
