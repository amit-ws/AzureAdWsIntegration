package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 114: the plans of a config pack. The pack file checks their shape and that every step is one of the
 * pack's request forms; the validator refuses two plans asked for by the same words; the pack page says what each does;
 * and a request asks for a plan with its words, as the person typed them.
 */
class DoorPlansTest {

    private static final String AT = "Item PLAN board-summary";

    static DoorPlans.Plan plan(String key, String... phrases) {
        return new DoorPlans.Plan(key, key, List.of(phrases), List.of(new DoorPlans.Step("read", "look-up", "Look up",
                false, List.of())));
    }

    @Test
    @DisplayName("Words ask for a plan with one of its phrases, whole words in any case and with any spaces or dashes "
            + "between them; the longest phrase wins; anything else asks for none")
    void askedFor() {
        DoorPlans p = new DoorPlans(List.of(plan("review", "yearly review"), plan("notes", "review",
                "yearly review notes")), Map.of());
        assertThat(p.askedFor("Prepare my yearly review").key()).isEqualTo("review");
        assertThat(p.askedFor("prepare MY  Yearly\nReview, please").key()).isEqualTo("review");
        assertThat(p.askedFor("the yearly-review for T-1").key()).isEqualTo("review");
        assertThat(p.askedFor("Write the yearly review notes").key()).as("the longest phrase").isEqualTo("notes");
        assertThat(p.askedFor("review it").key()).isEqualTo("notes");
        assertThat(p.askedFor("yearly reviewers")).as("part of a word").isNull();
        assertThat(p.askedFor("a previewed list")).isNull();
        assertThat(p.askedFor("")).isNull();
        assertThat(p.askedFor(null)).isNull();
        assertThat(DoorPlans.NONE.askedFor("yearly review")).isNull();
    }

    @Test
    @DisplayName("Only a limit may stay open on a card; every other part is needed")
    void required() {
        for (String rule : List.of("is", "exactly", "as typed")) {
            assertThat(new DoorPlans.Field("target", "record", rule, 1, "Record", null, null).required()).as(rule)
                    .isTrue();
        }
        assertThat(new DoorPlans.Field("amount", "money", "at most", 1, "Up to", null, null).required()).isFalse();
    }

    @Test
    @DisplayName("Both shipped packs have a plan, each asked for by its own words and by none of the pack's examples or "
            + "suggestions")
    void shippedPlans() {
        for (String pack : List.of(PackFileTest.finance(), SupportPackTest.json())) {
            PackFile p = PackFile.read(pack);
            List<PackFile.Item> plans = p.items().stream().filter(i -> i.section() == PackSection.PLAN).toList();
            assertThat(plans).hasSize(1);
            DoorPlans d = new DoorPlans(plans.stream().map(i -> {
                List<String> words = new java.util.ArrayList<>();
                i.body().path("words").forEach(w -> words.add(DoorPlans.plain(w.asText())));
                return plan(i.key(), words.toArray(String[]::new));
            }).toList(), Map.of());
            plans.get(0).body().path("words").forEach(w -> assertThat(d.askedFor("Please " + w.asText() + " now."))
                    .as(w.asText()).isNotNull());
            p.items().stream().filter(i -> i.section() == PackSection.EXAMPLE || i.section() == PackSection.SUGGESTION)
                    .forEach(i -> assertThat(d.askedFor(i.body().path("words").asText(i.body().path("text").asText())))
                            .as(i.key()).isNull());
        }
    }

    @Test
    @DisplayName("A plan's shape: its words, and one to three steps, each its own request form of the pack with one "
            + "line of text, at least one of them always done")
    void shape() {
        assertThat(PackFile.read(PackFileTest.finance()).items()).filteredOn(i -> i.section() == PackSection.PLAN)
                .singleElement().satisfies(i -> assertThat(i.needs()).isEmpty());
        refused(b -> b.remove("words"), AT + " needs \"words\".");
        refused(b -> b.putArray("words"), AT + ": \"words\" must be a list of 1 to 100 words.");
        refused(b -> b.put("tone", "calm"), AT + " has a field this version doesn't know: \"tone\".");
        refused(b -> b.remove("steps"), AT + " needs 1 to 3 steps.");
        refused(b -> b.putArray("steps"), AT + " needs 1 to 3 steps.");
        refused(b -> {
            for (int i = 0; i < 2; i++) {
                steps(b).addObject().put("form", "form-" + i).put("text", "More");
            }
        }, AT + " needs 1 to 3 steps.");
        refused(b -> steps(b).add("order"), AT + ": each step must be an object.");
        refused(b -> step(b, 0).put("role", "x"), AT + "'s step has a field this version doesn't know: \"role\".");
        refused(b -> step(b, 0).remove("text"), AT + " needs \"text\".");
        refused(b -> step(b, 0).put("text", "x".repeat(81)), AT + ": \"text\" must be 1 to 80 characters on one "
                + "line.");
        refused(b -> step(b, 0).put("optional", "yes"), AT + ": \"optional\" must be true or false.");
        refused(b -> step(b, 1).put("form", "research"), AT + " uses the request form \"research\" twice.");
        refused(b -> step(b, 0).put("optional", true), AT + " needs at least one step that isn't optional.");
        refused(b -> step(b, 1).put("form", "gone"), AT + ": its step's form \"gone\" isn't a request form of this "
                + "pack.");
    }

    @Test
    @DisplayName("A pack has at most 12 plans, and a part of a request asks only for a type its kind has")
    void limitsAndTypes() {
        String many = PackFileTest.edit(PackFileTest.finance(), r -> {
            ObjectNode first = null;
            for (com.fasterxml.jackson.databind.JsonNode i : r.get("items")) {
                if ("PLAN".equals(i.path("section").asText())) {
                    first = (ObjectNode) i;
                }
            }
            for (int i = 0; i < 12; i++) {
                ObjectNode copy = first.deepCopy();
                copy.put("key", "plan-" + i);
                ((ArrayNode) r.get("items")).add(copy);
            }
        });
        assertThatThrownBy(() -> PackFile.read(many)).hasMessage("The pack has more than 12 plans.");
        String type = PackFileTest.edit(SupportPackTest.json(), r -> {
            for (com.fasterxml.jackson.databind.JsonNode i : r.get("items")) {
                if ("FORM".equals(i.path("section").asText()) && "refund".equals(i.path("key").asText())) {
                    ((ObjectNode) i.path("body").path("slots").get(0)).put("type", "invoice");
                }
            }
        });
        assertThatThrownBy(() -> PackFile.read(type)).hasMessage("Item FORM refund: its slot \"target\" asks for the "
                + "type \"invoice\", which its kind doesn't have.");
    }

    @Test
    @DisplayName("Two plans asked for by the same words are refused, whatever their case, spaces or dashes")
    void sameWordsTwice() {
        List<PackFile.Item> two = PackValidatorTest.edited(PackFileTest.finance(), r -> {
            for (com.fasterxml.jackson.databind.JsonNode i : r.get("items")) {
                if ("PLAN".equals(i.path("section").asText())) {
                    ObjectNode copy = ((ObjectNode) i).deepCopy();
                    copy.put("key", "another").put("title", "Another");
                    ((ObjectNode) copy.get("body")).putArray("words").add("Board-Summary");
                    ((ArrayNode) r.get("items")).add(copy);
                    return;
                }
            }
        });
        List<PackValidator.Finding> found = PackValidatorTest.refusals(PackValidator.check(two,
                PackValidatorTest.GATEWAY, null));
        assertThat(found).singleElement().satisfies(f -> {
            assertThat(f.code()).isEqualTo(PackValidator.WORD_TWICE);
            assertThat(f.items()).containsExactly("PLAN/board-summary", "PLAN/another");
        });
    }

    @Test
    @DisplayName("What the pack page says: the words, the steps in order with their request forms, and what the card "
            + "does")
    void says() {
        PackFile support = PackFile.read(SupportPackTest.json());
        List<String> lines = PackSaysTest.says(support, "PLAN", "return");
        assertThat(lines).hasSize(5);
        assertThat(lines.get(0)).startsWith("Words that ask for it: handle the return, handle this return,");
        assertThat(lines.subList(1, 5)).containsExactly(
                "1. Look up the order, payment or ticket, through the request form \"Support records to read\".",
                "2. Refund the payment, through the request form \"A refund\".",
                "3. Reply on the ticket, through the request form \"A reply on a ticket\"; the person may leave it "
                        + "out.",
                "When a request with these words leaves out something a step needs, nothing runs until the person "
                        + "fills in this plan and confirms it.");
        assertThat(PackSaysTest.says(support, "FORM", "refund")).anySatisfy(l -> assertThat(l).endsWith(
                " A plan's card calls it \"Payment\" and asks for a payment there."));
    }

    // ── Helpers ────────────────────────────────────────────────────────────────────────────────────────────

    private static ArrayNode steps(ObjectNode body) {
        return (ArrayNode) body.get("steps");
    }

    private static ObjectNode step(ObjectNode body, int i) {
        return (ObjectNode) steps(body).get(i);
    }

    private static void refused(Consumer<ObjectNode> change, String message) {
        String json = PackFileTest.edit(PackFileTest.finance(), r -> {
            for (com.fasterxml.jackson.databind.JsonNode i : r.get("items")) {
                if ("PLAN".equals(i.path("section").asText())) {
                    change.accept((ObjectNode) i.get("body"));
                }
            }
        });
        assertThatThrownBy(() -> PackFile.read(json)).isInstanceOf(IllegalArgumentException.class)
                .hasMessage(message);
    }
}
