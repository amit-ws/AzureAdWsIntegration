package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 45: the shipped config packs are read and checked once, and a broken one never loads. The finance
 * pack carries today's request forms, words, wording, limits and approvals; a made-up support-desk pack (tests only)
 * uses every section; each kind of mistake is refused with its own plain message.
 */
class PackFileTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    static String resource(String path) {
        try (InputStream in = new ClassPathResource(path).getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static String finance() {
        return resource("intent/packs/finance/pack.json");
    }

    static String supportDesk() {
        return resource("intent/testpacks/support-desk/pack.json");
    }

    static String travelDesk() {
        return resource("intent/testpacks/travel-desk/pack.json");
    }

    @Test
    @DisplayName("The finance pack loads: every section it needs, one request form per part, the labels it relies on")
    void financePackLoads() throws Exception {
        PackFile p = PackFile.read(finance());
        assertThat(p.name()).isEqualTo("finance");
        assertThat(p.packVersion()).isEqualTo(14);
        assertThat(p.items().stream().filter(i -> i.section() == PackSection.ALIAS)).as("build order step 78")
                .hasSize(36).allSatisfy(i -> assertThat(i.key()).isEqualTo("company-" + i.body().path("value")
                        .asText().toLowerCase(java.util.Locale.ROOT)));
        assertThat(p.source()).isEqualTo("pack:finance/14");
        Map<PackSection, Integer> counts = new EnumMap<>(PackSection.class);
        p.items().forEach(i -> counts.merge(i.section(), 1, Integer::sum));
        assertThat(counts).containsEntry(PackSection.KIND, 3).containsEntry(PackSection.ACTION, 3)
                .containsEntry(PackSection.FORM, 3).containsEntry(PackSection.WORDING, 47)
                .containsEntry(PackSection.ALIAS, 36)
                .containsEntry(PackSection.LIMIT, 8).containsEntry(PackSection.APPROVAL, 2)
                .containsEntry(PackSection.SUGGESTION, 4).containsEntry(PackSection.EXAMPLE, 12)
                .containsEntry(PackSection.PLAN, 1)
                .doesNotContainKey(PackSection.RELATION);
        assertThat(p.items().stream().filter(i -> i.section() == PackSection.FORM)
                .map(i -> i.body().path("part").asText())).containsExactlyInAnyOrder("read", "change", "send");

        // The pins it relies on are the finance labels' own: an item binds to the tool version the labels are for.
        JsonNode labels = JSON.readTree(resource("intent/packs/finance/labels.json")).path("labels");
        for (PackFile.Item i : p.items()) {
            for (PackFile.Need n : i.needs()) {
                JsonNode match = null;
                for (JsonNode l : labels) {
                    if (l.path("owner").asText().equals(n.owner()) && l.path("key").asText().equals(n.key())) {
                        match = l;
                    }
                }
                assertThat(match).as("a label for %s", n.tool()).isNotNull();
                assertThat(n.pin()).isEqualTo(match.path("pin").asText());
                assertThat(n.pinFormat()).isEqualTo(match.path("pinFormat").asText());
                assertThat(n.protocol()).isEqualTo(match.path("protocol").asText());
            }
        }
        // Research needs no label; an order and a send each need the tool that does them.
        assertThat(item(p, PackSection.FORM, "research").needs()).isEmpty();
        assertThat(item(p, PackSection.FORM, "order").needs()).extracting(PackFile.Need::key)
                .containsExactly("place_order");
        assertThat(item(p, PackSection.FORM, "send").needs()).extracting(PackFile.Need::key)
                .containsExactly("send_report");
        assertThat(item(p, PackSection.APPROVAL, "order").needs()).extracting(PackFile.Need::key)
                .containsExactly("place_order");
    }

    @Test
    @DisplayName("The same file always gives the same fingerprints; a changed body gives another")
    void fingerprintsAreStable() throws Exception {
        PackFile a = PackFile.read(finance());
        PackFile b = PackFile.read(finance());
        assertThat(a.items()).extracting(PackFile.Item::bodyS256)
                .containsExactlyElementsOf(b.items().stream().map(PackFile.Item::bodyS256).toList());
        ObjectNode root = (ObjectNode) JSON.readTree(finance());
        ((ObjectNode) find(root, "LIMIT", "open-room").path("body")).put("value", 4);
        PackFile c = PackFile.read(JSON.writeValueAsString(root));
        assertThat(item(c, PackSection.LIMIT, "open-room").bodyS256())
                .isNotEqualTo(item(a, PackSection.LIMIT, "open-room").bodyS256());
        assertThat(item(c, PackSection.LIMIT, "named-most").bodyS256())
                .isEqualTo(item(a, PackSection.LIMIT, "named-most").bodyS256());
    }

    @Test
    @DisplayName("A made-up support-desk pack (tests only) uses every section, a relation included, but aliases: no "
            + "name of its kinds is read as a value")
    void syntheticPackLoads() {
        PackFile p = PackFile.read(supportDesk());
        assertThat(p.name()).isEqualTo("support-desk");
        assertThat(p.items()).extracting(PackFile.Item::section).contains(java.util.Arrays.stream(PackSection.values())
                .filter(s -> s != PackSection.ALIAS).toArray(PackSection[]::new)).doesNotContain(PackSection.ALIAS);
        assertThat(item(p, PackSection.RELATION, "found-tickets").needs()).extracting(PackFile.Need::key)
                .containsExactly("find_tickets");
    }

    @Test
    @DisplayName("A made-up travel-desk pack (tests only) has a kind of value of every format (build order step 61)")
    void everyFormat() {
        PackFile p = PackFile.read(travelDesk());
        assertThat(p.name()).isEqualTo("travel-desk");
        Set<String> formats = new TreeSet<>();
        p.items().stream().filter(i -> i.section() == PackSection.KIND)
                .forEach(i -> formats.add(i.body().path("format").asText("code")));
        Set<String> every = new TreeSet<>(PackFile.FORMATS);
        every.add("code");
        assertThat(formats).isEqualTo(every);
        assertThat(item(p, PackSection.KIND, "flight").body().path("separators").asText()).isEqualTo(" -");
        assertThat(item(p, PackSection.KIND, "booking").body().path("zeroPadding").asBoolean()).isTrue();
    }

    @Test
    @DisplayName("Only the packs under intent/packs ship (finance, and support since build order step 104); the "
            + "folder must carry the pack's name")
    void shippedPacks() {
        PackFiles shipped = new PackFiles();
        assertThat(shipped.all()).extracting(PackFile::name).containsExactly("finance", "support");
        assertThat(shipped.find("support-desk")).isEmpty();
        assertThat(PackFiles.load("classpath*:intent/testpacks/*/pack.json")).extracting(PackFile::name)
                .containsExactlyInAnyOrder("airline-desk", "support-desk", "travel-desk");
        assertThatThrownBy(() -> PackFiles.load("classpath*:intent/testpacks-misnamed/*/pack.json"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("The shipped config pack in \"helpdesk\" is named \"support-desk\": a pack's folder must "
                        + "carry its name.");
        assertThatThrownBy(() -> new PackFiles(List.of(PackFile.read(supportDesk()), PackFile.read(supportDesk()))))
                .hasMessage("Two shipped config packs are named \"support-desk\".");
    }

    @Test
    @DisplayName("Files that aren't one clean JSON object are refused")
    void notCleanJson() {
        refused("", "The pack file is empty.");
        refused("{\"version\": 1", "The pack file isn't valid JSON (or repeats a key).");
        refused(finance() + " {}", "The pack file isn't valid JSON (or repeats a key).");
        refused("{\"version\": 1, \"version\": 1}", "The pack file isn't valid JSON (or repeats a key).");
        refused("[]", "The pack file isn't a JSON object.");
    }

    @Test
    @DisplayName("The pack's own fields are checked")
    void packFields() {
        refusedEdit(r -> r.put("version", 2), "The pack file's format must be version 1.");
        refusedEdit(r -> r.put("pack", "Finance"), "The pack's name must be 1 to 32 lower-case letters, digits or "
                + "dashes, starting with a letter.");
        refusedEdit(r -> r.put("packVersion", 0), "The pack's version must be a whole number from 1.");
        refusedEdit(r -> r.put("about", "two\nlines"), "The pack needs an \"about\" of 1 to 1000 characters on one "
                + "line.");
        refusedEdit(r -> r.put("extra", true), "The pack file has a field this version doesn't know: \"extra\".");
        refusedEdit(r -> r.putArray("items"), "The pack has no items.");
        refusedEdit(r -> {
            ArrayNode list = (ArrayNode) r.path("items");
            JsonNode first = list.get(0);
            for (int i = 0; i < PackFile.MAX_ITEMS; i++) {
                ObjectNode copy = first.deepCopy();
                copy.put("key", "k" + i);
                list.add(copy);
            }
        }, "The pack has more than 200 items.");
    }

    @Test
    @DisplayName("Each item's own fields are checked, with the item named")
    void itemFields() {
        refusedEdit(r -> item(r, "KIND", "company").put("section", "PLAYBOOK"),
                "Item 1 has no section, or one this version doesn't know.");
        refusedEdit(r -> item(r, "KIND", "company").put("key", "Company"),
                "Item 1 needs a key of 1 to 48 lower-case letters, digits or dashes, starting with a letter.");
        refusedEdit(r -> item(r, "KIND", "company").put("title", ""),
                "Item KIND company needs a title of 1 to 80 characters on one line.");
        refusedEdit(r -> item(r, "KIND", "shares").put("key", "company"), "Item KIND company appears twice.");
        refusedEdit(r -> item(r, "KIND", "company").put("note", "x"),
                "Item 1 has a field this version doesn't know: \"note\".");
        refusedEdit(r -> item(r, "KIND", "company").put("body", "x"),
                "Item KIND company needs a body that is an object.");
        refusedEdit(r -> body(r, "WORDING", "open-room").put("text", "x".repeat(9000)),
                "Item WORDING open-room has a body over 8192 bytes.");
    }

    @Test
    @DisplayName("The labels an item relies on name their tool and its version")
    void needs() {
        refusedEdit(r -> need(r, "FORM", "order").put("pin", "short"), "Item FORM order: a label it needs must "
                + "give the tool version it was written for (pinFormat and pin).");
        refusedEdit(r -> need(r, "FORM", "order").put("protocol", "HTTP"),
                "Item FORM order: a label it needs must be for MCP or A2A.");
        refusedEdit(r -> need(r, "FORM", "order").remove("owner"), "Item FORM order: a label it needs must name its "
                + "server or agent and tool or skill.");
        refusedEdit(r -> ((ArrayNode) item(r, "FORM", "order").path("needs")).add(need(r, "FORM", "order").deepCopy()),
                "Item FORM order names the same label twice.");
        refusedEdit(r -> need(r, "FORM", "order").put("why", "x"),
                "Item FORM order's label has a field this version doesn't know: \"why\".");
    }

    @Test
    @DisplayName("Each section's content is checked")
    void bodies() {
        refusedEdit(r -> body(r, "KIND", "company").put("shape", "[A-Z]+"),
                "Item KIND company: its shape must be a pattern from ^ to $, up to 200 characters.");
        refusedEdit(r -> body(r, "KIND", "company").put("shape", "^([A-Z]$"),
                "Item KIND company: its shape isn't a valid pattern.");
        refusedEdit(r -> body(r, "KIND", "company").put("format", "number"),
                "Item KIND company needs either a shape or a format.");
        refusedEdit(r -> body(r, "KIND", "shares").put("format", "percent"),
                "Item KIND shares: its format must be one of " + PackFile.FORMATS + ".");
        refusedEdit(r -> body(r, "KIND", "shares").put("format", "date"),
                "Item KIND shares: \"digitsBeforePointMost\" belongs to a number, a whole number or an amount of money.");
        // A kind's types (build order step 113).
        refusedEdit(r -> body(r, "KIND", "company").putObject("types"),
                "Item KIND company: \"types\" must name 1 to 20 types, each with how its values begin.");
        refusedEdit(r -> body(r, "KIND", "company").put("types", "order"),
                "Item KIND company: \"types\" must name 1 to 20 types, each with how its values begin.");
        refusedEdit(r -> {
            ObjectNode types = body(r, "KIND", "company").putObject("types");
            for (char c = 'a'; c < 'a' + 21; c++) {
                types.put("type " + c, String.valueOf(Character.toUpperCase(c)));
            }
        }, "Item KIND company: \"types\" must name 1 to 20 types, each with how its values begin.");
        refusedEdit(r -> body(r, "KIND", "company").putObject("types").put("Order", "O"),
                "Item KIND company: a type is named by 1 to 30 small letters, spaces or dashes (\"Order\" isn't).");
        for (String begins : new String[]{"", "o", "O 1", "\u00d6", "X".repeat(21)}) {
            refusedEdit(r -> body(r, "KIND", "company").putObject("types").put("order", begins),
                    "Item KIND company: the type \"order\" needs how its values begin: 1 to 20 characters, written as "
                            + "the kind reads them.");
        }
        refusedEdit(r -> body(r, "KIND", "company").put("separators", "-").putObject("types").put("order", "O-"),
                "Item KIND company: the type \"order\" needs how its values begin: 1 to 20 characters, written as the "
                        + "kind reads them.");
        refusedEdit(r -> body(r, "KIND", "company").putObject("types").put("order", 7),
                "Item KIND company: the type \"order\" needs how its values begin: 1 to 20 characters, written as the "
                        + "kind reads them.");
        refusedEdit(r -> body(r, "KIND", "company").putObject("types").put("order", "O").put("refund", "O"),
                "Item KIND company: two types begin with \"O\".");
        refusedEdit(r -> body(r, "KIND", "shares").putObject("types").put("order", "O"),
                "Item KIND shares: \"types\" belongs to a kind with a shape, not one with a format.");
        // Each format's own fields, and only those (build order step 61).
        refusedEdit(r -> body(r, "KIND", "shares").put("separators", "-"),
                "Item KIND shares: \"separators\" belongs to a kind with a shape, not one with a format.");
        refusedEdit(r -> body(r, "KIND", "shares").put("zeroPadding", true),
                "Item KIND shares: \"zeroPadding\" belongs to a kind with a shape, not one with a format.");
        refusedEdit(r -> body(r, "KIND", "company").put("separators", "-+"),
                "Item KIND company: \"separators\" must be 1 to 5 different characters from space, dash, dot, slash, "
                        + "underscore and colon (\" -./_:\").");
        refusedEdit(r -> body(r, "KIND", "company").put("separators", "--"),
                "Item KIND company: \"separators\" must be 1 to 5 different characters from space, dash, dot, slash, "
                        + "underscore and colon (\" -./_:\").");
        refusedEdit(r -> body(r, "KIND", "shares").put("format", "money"),
                "Item KIND shares is an amount of money, so it needs its \"currency\".");
        refusedEdit(r -> body(r, "KIND", "shares").put("currency", "USD"),
                "Item KIND shares: \"currency\" belongs to an amount of money.");
        refusedEdit(r -> body(r, "KIND", "shares").put("format", "money").put("currency", "usd"),
                "Item KIND shares: its currency must be a three-letter ISO 4217 code in capitals that the gateway "
                        + "knows, with its minor unit (for example USD, EUR or JPY).");
        refusedEdit(r -> body(r, "KIND", "shares").put("format", "money").put("currency", "XXX"),
                "Item KIND shares: its currency must be a three-letter ISO 4217 code in capitals that the gateway "
                        + "knows, with its minor unit (for example USD, EUR or JPY).");
        refusedEdit(r -> body(r, "KIND", "shares").put("format", "choice").remove("digitsBeforePointMost"),
                "Item KIND shares is a choice, so it needs its \"choices\".");
        refusedEdit(r -> body(r, "KIND", "shares").putObject("choices").putArray("ALL"),
                "Item KIND shares: \"choices\" belongs to a choice.");
        refusedEdit(r -> {
            ObjectNode b = body(r, "KIND", "shares").put("format", "choice");
            b.remove("digitsBeforePointMost");
            b.putObject("choices").putArray("ALL").add("every one!");
        }, "Item KIND shares: a choice and its words must be 1 to 40 letters, digits, spaces, dashes or apostrophes, "
                + "starting and ending with a letter or digit (\"every one!\" isn't).");
        refusedEdit(r -> {
            ObjectNode b = body(r, "KIND", "shares").put("format", "choice");
            b.remove("digitsBeforePointMost");
            ObjectNode c = b.putObject("choices");
            c.putArray("ALL").add("every");
            c.putArray("Every");
        }, "Item KIND shares: \"Every\" is listed twice among its choices.");
        refusedEdit(r -> body(r, "KIND", "shares").putArray("selfWords").add("me"),
                "Item KIND shares: \"selfWords\" belongs to an email address.");
        refusedEdit(r -> body(r, "ACTION", "look-up").put("effect", "DELETE"),
                "Item ACTION look-up: its effect must be one of " + PackFile.EFFECTS + ".");
        refusedEdit(r -> body(r, "FORM", "research").put("part", "delete"),
                "Item FORM research: its part must be one of " + PackFile.PARTS + ".");
        refusedEdit(r -> ((ObjectNode) body(r, "FORM", "order").path("slots").get(1)).put("rule", "roughly"),
                "Item FORM order: a slot's rule must be one of " + PackFile.RULES + ".");
        refusedEdit(r -> body(r, "WORDING", "open-room").put("tone", "warm"),
                "Item WORDING open-room has a field this version doesn't know: \"tone\".");
        refusedEdit(r -> body(r, "LIMIT", "open-room").put("value", 0),
                "Item LIMIT open-room: \"value\" must be a whole number from 1 to 1000000.");
        refusedEdit(r -> body(r, "APPROVAL", "order").put("asks", "sometimes"),
                "Item APPROVAL order: \"asks\" must be \"every time\".");
        refusedEdit(r -> body(r, "APPROVAL", "order").remove("action"),
                "Item APPROVAL order needs the action it is for.");
    }

    @Test
    @DisplayName("Items that name other items must name ones in the pack, and fit them")
    void references() {
        refusedEdit(r -> body(r, "FORM", "order").put("action", "trade"),
                "Item FORM order: its action \"trade\" isn't an action of this pack.");
        refusedEdit(r -> body(r, "FORM", "research").put("action", "send"),
                "Item FORM research: a form for the \"read\" part needs an action whose effect is READ.");
        refusedEdit(r -> {
            body(r, "FORM", "send").put("part", "read");
            body(r, "FORM", "send").put("action", "look-up");
        }, "Item FORM send: the pack already has a form for the \"read\" part.");
        refusedEdit(r -> ((ObjectNode) body(r, "FORM", "order").path("slots").get(0)).put("kind", "bond"),
                "Item FORM order: its slot \"target\" names the kind \"bond\", which isn't a kind of this pack.");
        refusedEdit(r -> body(r, "APPROVAL", "send").put("action", "wire"),
                "Item APPROVAL send: its action \"wire\" isn't an action of this pack.");
        String desk = supportDesk();
        assertThatThrownBy(() -> PackFile.read(edit(desk, r -> body(r, "RELATION", "found-tickets")
                .put("returns", "invoice"))))
                .hasMessage("Item RELATION found-tickets: the kind \"invoice\" isn't a kind of this pack.");
    }

    @Test
    @DisplayName("Build order step 75: a suggestion is one line of at most 300 characters with no space around it, "
            + "and an optional note of at most 80; a pack has at most 6")
    void suggestions() {
        PackFile p = PackFile.read(finance());
        assertThat(p.items().stream().filter(i -> i.section() == PackSection.SUGGESTION).map(PackFile.Item::key))
                .containsExactly("research-one", "compare-two", "latest-news", "price-check");
        assertThat(item(p, PackSection.SUGGESTION, "research-one").body().path("text").asText())
                .isEqualTo("Research AAPL: latest price, key financials and recent news");

        refusedEdit(r -> body(r, "SUGGESTION", "latest-news").put("text", " What is new on TSLA?"),
                "Item SUGGESTION latest-news: \"text\" must not start or end with a space.");
        refusedEdit(r -> body(r, "SUGGESTION", "latest-news").put("text", "x".repeat(301)),
                "Item SUGGESTION latest-news: \"text\" must be 1 to 300 characters on one line.");
        refusedEdit(r -> body(r, "SUGGESTION", "latest-news").put("text", "two\nlines"),
                "Item SUGGESTION latest-news: \"text\" must be 1 to 300 characters on one line.");
        refusedEdit(r -> body(r, "SUGGESTION", "latest-news").remove("text"),
                "Item SUGGESTION latest-news needs \"text\".");
        refusedEdit(r -> body(r, "SUGGESTION", "latest-news").put("note", "n".repeat(81)),
                "Item SUGGESTION latest-news: \"note\" must be 1 to 80 characters on one line.");
        assertThatThrownBy(() -> PackFile.read(edit(finance(), r -> body(r, "SUGGESTION", "latest-news")
                .put("icon", "star")))).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("SUGGESTION latest-news");
        assertThat(PackFile.read(edit(finance(), r -> body(r, "SUGGESTION", "latest-news").remove("note"))).items())
                .as("the note is optional").hasSize(p.items().size());
        assertThat(PackFile.read(edit(finance(), r -> body(r, "SUGGESTION", "latest-news").remove("place"))).items())
                .as("the place in the list is optional").hasSize(p.items().size());
        for (Object bad : new Object[]{0, 100, "1", 1.5}) {
            refusedEdit(r -> body(r, "SUGGESTION", "latest-news").set("place",
                    new ObjectMapper().valueToTree(bad)),
                    "Item SUGGESTION latest-news: \"place\" must be a whole number from 1 to 99.");
        }

        refused(edit(finance(), r -> {
            ArrayNode list = (ArrayNode) r.path("items");
            for (int i = 0; i < 3; i++) {
                ObjectNode more = list.addObject();
                more.put("section", "SUGGESTION").put("key", "more-" + i).put("title", "More " + i);
                more.putObject("body").put("text", "What is the latest news on MSFT " + i + "?");
            }
        }), "The pack has more than 6 suggestions.");
    }

    @Test
    @DisplayName("build order step 78: an alias names a kind of the pack, its value and 1 to 12 plain names, each once")
    void aliases() {
        PackFile p = PackFile.read(finance());
        assertThat(item(p, PackSection.ALIAS, "company-googl").body().path("value").asText()).isEqualTo("GOOGL");
        String names = "Item ALIAS company-googl needs 1 to 12 names people use for its value.";
        refusedEdit(r -> body(r, "ALIAS", "company-googl").remove("names"), names);
        refusedEdit(r -> body(r, "ALIAS", "company-googl").putArray("names"), names);
        refusedEdit(r -> body(r, "ALIAS", "company-googl").put("names", "Alphabet"), names);
        refusedEdit(r -> {
            ArrayNode list = body(r, "ALIAS", "company-googl").putArray("names");
            for (int i = 0; i < 13; i++) {
                list.add("Name " + i);
            }
        }, names);
        String shape = "Item ALIAS company-googl: each name is 1 to 60 characters of letters, digits, spaces, dots, "
                + "ampersands, apostrophes or dashes, starting with a letter or digit and ending with one or a dot.";
        for (String bad : new String[]{"<b>Alphabet</b>", " Alphabet", "Alphabet ", "", "a".repeat(61), "Alpha;bet"}) {
            refusedEdit(r -> body(r, "ALIAS", "company-googl").putArray("names").add(bad), shape);
        }
        refusedEdit(r -> body(r, "ALIAS", "company-googl").putArray("names").add(1), shape);
        refusedEdit(r -> body(r, "ALIAS", "company-googl").putArray("names").add("Alphabet").add("ALPHABET  "),
                shape);
        refusedEdit(r -> body(r, "ALIAS", "company-googl").putArray("names").add("Alphabet").add("ALPHABET"),
                "Item ALIAS company-googl lists the name \"ALPHABET\" twice.");
        refusedEdit(r -> body(r, "ALIAS", "company-googl").remove("value"), "Item ALIAS company-googl needs \"value\".");
        refusedEdit(r -> body(r, "ALIAS", "company-googl").remove("kind"), "Item ALIAS company-googl needs \"kind\".");
        assertThatThrownBy(() -> PackFile.read(edit(finance(), r -> body(r, "ALIAS", "company-googl")
                .put("kind", "airline")))).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("ALIAS company-googl").hasMessageContaining("the kind \"airline\" isn't a kind of "
                        + "this pack");
        assertThatThrownBy(() -> PackFile.read(edit(finance(), r -> body(r, "ALIAS", "company-googl")
                .put("ticker", "G")))).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("ALIAS company-googl");
        assertThat(PackFile.read(edit(finance(), r -> body(r, "ALIAS", "company-googl").putArray("names")
                .add("Alphabet Inc.").add("AT&T").add("O'Reilly"))).items()).hasSize(p.items().size());
    }

    // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────

    static PackFile.Item item(PackFile p, PackSection s, String key) {
        return p.items().stream().filter(i -> i.section() == s && i.key().equals(key)).findFirst().orElseThrow();
    }

    private static void refused(String json, String message) {
        assertThatThrownBy(() -> PackFile.read(json)).isInstanceOf(IllegalArgumentException.class)
                .hasMessage(message);
    }

    @Test
    @DisplayName("Build order step 86: a form's words that ask for data about no one value are 1 to 100 words, each "
            + "1 to 40 characters with no spaces around it, none twice")
    void wideWords() throws Exception {
        assertThat(PackFile.read(finance()).items()).filteredOn(i -> "research".equals(i.key())).singleElement()
                .satisfies(i -> assertThat(i.body().path("wideWords")).hasSize(16));
        String at = "Item FORM research: ";
        refusedEdit(r -> wide(r).removeAll(), at + "\"wideWords\" must be a list of 1 to 100 words.");
        refusedEdit(r -> {
            com.fasterxml.jackson.databind.node.ArrayNode a = wide(r);
            for (int i = 0; a.size() <= 100; i++) {
                a.add("word" + i);
            }
        }, at + "\"wideWords\" must be a list of 1 to 100 words.");
        refusedEdit(r -> wide(r).add(" movers"), at + "each word in \"wideWords\" must be 1 to 40 characters with "
                + "no spaces around it.");
        refusedEdit(r -> wide(r).add("x".repeat(41)), at + "each word in \"wideWords\" must be 1 to 40 characters "
                + "with no spaces around it.");
        refusedEdit(r -> wide(r).add("Movers"), at + "\"wideWords\" lists \"Movers\" twice.");
    }

    private static com.fasterxml.jackson.databind.node.ArrayNode wide(ObjectNode root) {
        return (com.fasterxml.jackson.databind.node.ArrayNode) item(root, "FORM", "research").path("body")
                .path("wideWords");
    }

    private static void refusedEdit(Consumer<ObjectNode> change, String message) {
        refused(edit(finance(), change), message);
    }

    static String edit(String json, Consumer<ObjectNode> change) {
        try {
            ObjectNode root = (ObjectNode) JSON.readTree(json);
            change.accept(root);
            return JSON.writeValueAsString(root);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static ObjectNode find(ObjectNode root, String section, String key) {
        for (JsonNode i : root.path("items")) {
            if (i.path("section").asText().equals(section) && i.path("key").asText().equals(key)) {
                return (ObjectNode) i;
            }
        }
        throw new IllegalArgumentException(section + " " + key);
    }

    private static ObjectNode item(ObjectNode root, String section, String key) {
        return find(root, section, key);
    }

    static ObjectNode body(ObjectNode root, String section, String key) {
        return (ObjectNode) find(root, section, key).path("body");
    }

    private static ObjectNode need(ObjectNode root, String section, String key) {
        return (ObjectNode) find(root, section, key).path("needs").get(0);
    }
}
