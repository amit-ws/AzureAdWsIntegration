package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 77: a request form may use only the part of JSON Schema the reader's server turns into a grammar,
 * so the model can't step outside it. Anything else is named as a problem, in plain words.
 */
class GrammarSubsetTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    static JsonNode legacy() {
        try {
            return JSON.readTree(new String(new ClassPathResource("intent/capture-schema-v1.json").getInputStream()
                    .readAllBytes(), StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    @DisplayName("Today's hand-written form uses only what the reader's server enforces")
    void legacyFits() {
        assertThat(GrammarSubset.problems(legacy())).isEmpty();
    }

    @Test
    @DisplayName("A form that isn't one object is refused")
    void notAnObject() {
        assertThat(GrammarSubset.problems(null)).containsExactly("The form must be one object.");
        assertThat(GrammarSubset.problems(JSON.createArrayNode())).containsExactly("The form must be one object.");
        assertThat(GrammarSubset.problems(JSON.createObjectNode().put("type", "string")))
                .containsExactly("The form must be one object.");
    }

    @Test
    @DisplayName("Keywords the server ignores are refused, so a form never looks stricter than it is")
    void ignoredKeywords() {
        assertThat(problems(s -> ((ObjectNode) field(s, "recipient").path("anyOf").get(1).path("properties")
                .path("quote")).put("pattern", "^[a-z]+$"))).containsExactly(
                "The field \"quote\" uses \"pattern\", which the reader's server wouldn't enforce.");
        assertThat(problems(s -> s.put("description", "a form"))).containsExactly(
                "The form uses \"description\", which the reader's server wouldn't enforce.");
        assertThat(problems(s -> field(s, "unnamedTargets").put("default", false))).containsExactly(
                "The field \"unnamedTargets\" uses \"default\", which the reader's server wouldn't enforce.");
        assertThat(problems(s -> ((ObjectNode) s.get("properties")).putObject("count").put("type", "integer")
                .put("x", 1))).contains("The field \"count\" has no type the reader's server enforces.");
    }

    @Test
    @DisplayName("Every object lists all its fields as required and refuses any other")
    void objects() {
        assertThat(problems(s -> s.remove("additionalProperties"))).containsExactly(
                "The form must refuse fields it doesn't list (additionalProperties false).");
        assertThat(problems(s -> s.put("additionalProperties", true))).containsExactly(
                "The form must refuse fields it doesn't list (additionalProperties false).");
        assertThat(problems(s -> ((ArrayNode) s.get("required")).remove(0))).containsExactly(
                "The form doesn't require its field \"mode\": every field must be filled in.");
        assertThat(problems(s -> ((ArrayNode) s.get("required")).add("extra"))).containsExactly(
                "The form requires fields it doesn't have: [extra].");
        assertThat(problems(s -> s.putObject("properties"))).contains("The form has no fields.");
    }

    @Test
    @DisplayName("Every list and every text is bounded, so every answer has an end")
    void bounds() {
        assertThat(problems(s -> field(s, "targets").remove("maxItems"))).containsExactly(
                "The field \"targets\" must say the most items it holds (0 to 100).");
        assertThat(problems(s -> field(s, "targets").put("maxItems", 101))).containsExactly(
                "The field \"targets\" must say the most items it holds (0 to 100).");
        assertThat(problems(s -> field(s, "targets").put("minItems", 11))).containsExactly(
                "The field \"targets\" has a least number of items that doesn't fit its most.");
        assertThat(problems(s -> field(s, "targets").remove("items"))).containsExactly(
                "The field \"targets\" doesn't describe its items.");
        assertThat(problems(s -> targetQuote(s).remove("maxLength"))).containsExactly(
                "The field \"quote\" must say its longest text (1 to 1024 characters).");
        assertThat(problems(s -> targetQuote(s).put("maxLength", 1025))).containsExactly(
                "The field \"quote\" must say its longest text (1 to 1024 characters).");
        assertThat(problems(s -> targetQuote(s).put("minLength", 65))).containsExactly(
                "The field \"quote\" has a shortest text that doesn't fit its longest.");
    }

    @Test
    @DisplayName("A choice lists up to 32 short texts of its own and nothing else")
    void choices() {
        assertThat(problems(s -> field(s, "mode").put("type", "string"))).containsExactly(
                "The field \"mode\" lists its choices and also uses \"type\"; a choice needs nothing else.");
        assertThat(problems(s -> field(s, "mode").putArray("enum"))).containsExactly(
                "The field \"mode\" must list 1 to 32 choices.");
        assertThat(problems(s -> {
            ArrayNode many = field(s, "mode").putArray("enum");
            for (int i = 0; i < 33; i++) {
                many.add("C" + i);
            }
        })).containsExactly("The field \"mode\" must list 1 to 32 choices.");
        assertThat(problems(s -> field(s, "mode").putArray("enum").add("READ").add("READ"))).containsExactly(
                "The field \"mode\" has a choice that isn't a short text of its own.");
        assertThat(problems(s -> field(s, "mode").putArray("enum").add("R".repeat(33)))).containsExactly(
                "The field \"mode\" has a choice that isn't a short text of its own.");
        assertThat(problems(s -> field(s, "mode").putArray("enum").add(1))).containsExactly(
                "The field \"mode\" has a choice that isn't a short text of its own.");
    }

    @Test
    @DisplayName("An optional part is exactly empty (null) or one object")
    void optional() {
        assertThat(problems(s -> ((ArrayNode) field(s, "quantity").get("anyOf")).remove(0))).containsExactly(
                "The field \"quantity\" may only be empty (null) or one object.");
        assertThat(problems(s -> ((ArrayNode) field(s, "quantity").get("anyOf")).addObject().put("type", "string")))
                .containsExactly("The field \"quantity\" may only be empty (null) or one object.");
        assertThat(problems(s -> field(s, "quantity").put("type", "object"))).contains(
                "The field \"quantity\" is optional and also uses \"type\".");
        assertThat(problems(s -> ((ObjectNode) field(s, "quantity").get("anyOf").get(1)).remove(
                "additionalProperties"))).containsExactly(
                "The field \"quantity\" must refuse fields it doesn't list (additionalProperties false).");
    }

    @Test
    @DisplayName("A form is at most 5 levels deep, with at most 32 fields in all")
    void size() {
        assertThat(problems(s -> {
            ObjectNode at = targetQuote(s);
            at.removeAll();
            nest(at, 4);
        })).singleElement().satisfies(p -> assertThat(p).endsWith("is nested deeper than 5 levels."));
        assertThat(problems(s -> {
            ObjectNode props = (ObjectNode) s.get("properties");
            ArrayNode required = (ArrayNode) s.get("required");
            for (int i = 0; i < 20; i++) {
                props.putObject("f" + i).put("type", "boolean");
                required.add("f" + i);
            }
        })).containsExactly("The form has 33 fields; at most 32 are allowed.");
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────────────────────────

    private static java.util.List<String> problems(Consumer<ObjectNode> change) {
        ObjectNode s = legacy().deepCopy();
        change.accept(s);
        return GrammarSubset.problems(s);
    }

    private static ObjectNode field(ObjectNode s, String name) {
        return (ObjectNode) s.get("properties").get(name);
    }

    private static ObjectNode targetQuote(ObjectNode s) {
        return (ObjectNode) field(s, "targets").get("items").get("properties").get("quote");
    }

    /** Makes the node an object nested this many more levels down. */
    private static void nest(ObjectNode at, int levels) {
        at.put("type", "object").put("additionalProperties", false);
        at.putArray("required").add("next");
        ObjectNode next = at.putObject("properties").putObject("next");
        if (levels > 0) {
            nest(next, levels - 1);
        } else {
            next.put("type", "boolean");
        }
    }
}
