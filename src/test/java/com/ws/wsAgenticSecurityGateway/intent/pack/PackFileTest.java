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

    @Test
    @DisplayName("The finance pack loads: every section it needs, one request form per part, the labels it relies on")
    void financePackLoads() throws Exception {
        PackFile p = PackFile.read(finance());
        assertThat(p.name()).isEqualTo("finance");
        assertThat(p.packVersion()).isEqualTo(1);
        assertThat(p.source()).isEqualTo("pack:finance/1");
        Map<PackSection, Integer> counts = new EnumMap<>(PackSection.class);
        p.items().forEach(i -> counts.merge(i.section(), 1, Integer::sum));
        assertThat(counts).containsEntry(PackSection.KIND, 3).containsEntry(PackSection.ACTION, 3)
                .containsEntry(PackSection.FORM, 3).containsEntry(PackSection.WORDING, 16)
                .containsEntry(PackSection.LIMIT, 6).containsEntry(PackSection.APPROVAL, 2)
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
    @DisplayName("A made-up support-desk pack (tests only) uses every section, a relation included")
    void syntheticPackLoads() {
        PackFile p = PackFile.read(supportDesk());
        assertThat(p.name()).isEqualTo("support-desk");
        assertThat(p.items()).extracting(PackFile.Item::section).contains(PackSection.values());
        assertThat(item(p, PackSection.RELATION, "found-tickets").needs()).extracting(PackFile.Need::key)
                .containsExactly("find_tickets");
    }

    @Test
    @DisplayName("Only the packs under intent/packs ship; the folder must carry the pack's name")
    void shippedPacks() {
        PackFiles shipped = new PackFiles();
        assertThat(shipped.all()).extracting(PackFile::name).containsExactly("finance");
        assertThat(shipped.find("support-desk")).isEmpty();
        assertThat(PackFiles.load("classpath*:intent/testpacks/*/pack.json")).extracting(PackFile::name)
                .containsExactly("support-desk");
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
        refusedEdit(r -> body(r, "KIND", "shares").put("format", "date"),
                "Item KIND shares: its format must be one of " + PackFile.FORMATS + ".");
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

    // ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────

    static PackFile.Item item(PackFile p, PackSection s, String key) {
        return p.items().stream().filter(i -> i.section() == s && i.key().equals(key)).findFirst().orElseThrow();
    }

    private static void refused(String json, String message) {
        assertThatThrownBy(() -> PackFile.read(json)).isInstanceOf(IllegalArgumentException.class)
                .hasMessage(message);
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
