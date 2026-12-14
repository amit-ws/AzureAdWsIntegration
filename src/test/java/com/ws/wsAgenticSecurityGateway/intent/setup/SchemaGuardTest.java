package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Which declared output shapes the gateway checks (engine M2, design 5.9 step 5): every refusal reason, the size and
 * depth limits, the five dialects carried with the library, and the places that only look like keywords.
 */
class SchemaGuardTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static JsonNode shape(String json) {
        try {
            return JSON.readTree(json);
        } catch (Exception e) {
            throw new IllegalArgumentException(e);
        }
    }

    private static SchemaGuard.Refusal refusal(String json) {
        return SchemaGuard.refusal(shape(json));
    }

    @Test
    @DisplayName("an ordinary shape is checked")
    void ordinary() {
        assertThat(refusal("""
                {"type":"object","properties":{"text":{"type":"string"},"count":{"type":"integer","minimum":0},
                 "tags":{"type":"array","items":{"type":"string"}},
                 "rows":{"type":"array","items":{"$ref":"#/$defs/row"}}},
                 "required":["text"],"$defs":{"row":{"type":"object","properties":{"id":{"type":"string"}}}}}
                """)).isNull();
    }

    @Test
    @DisplayName("not an object: not checked")
    void notAnObject() {
        assertThat(SchemaGuard.refusal(null)).isEqualTo(SchemaGuard.Refusal.NOT_AN_OBJECT);
        assertThat(refusal("true")).isEqualTo(SchemaGuard.Refusal.NOT_AN_OBJECT);
        assertThat(refusal("[]")).isEqualTo(SchemaGuard.Refusal.NOT_AN_OBJECT);
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://json-schema.org/draft-04/schema#", "http://json-schema.org/draft-06/schema#",
            "http://json-schema.org/draft-07/schema#", "https://json-schema.org/draft-07/schema",
            "https://json-schema.org/draft/2019-09/schema", "https://json-schema.org/draft/2020-12/schema",
            "https://json-schema.org/draft/2020-12/schema#", "http://json-schema.org/draft/2020-12/schema"})
    @DisplayName("the five dialects the library carries are checked, however their address is written")
    void carriedDialects(String dialect) {
        assertThat(refusal("{\"$schema\":\"" + dialect + "\",\"type\":\"object\"}")).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://json-schema.org/draft/2099-01/schema", "https://example.com/my-dialect",
            "json-schema.org/draft-07/schema", "ftp://json-schema.org/draft-07/schema", ""})
    @DisplayName("any other dialect would be fetched from the network: not checked")
    void otherDialects(String dialect) {
        assertThat(refusal("{\"$schema\":\"" + dialect + "\",\"type\":\"object\"}"))
                .isEqualTo(SchemaGuard.Refusal.UNKNOWN_DIALECT);
        assertThat(refusal("{\"$schema\":42}")).isEqualTo(SchemaGuard.Refusal.UNKNOWN_DIALECT);
    }

    @Test
    @DisplayName("a dialect named inside the shape is held to the same rule")
    void nestedDialect() {
        assertThat(refusal("{\"type\":\"object\",\"properties\":{\"a\":{\"$schema\":\"https://example.com/x\"}}}"))
                .isEqualTo(SchemaGuard.Refusal.UNKNOWN_DIALECT);
    }

    @ParameterizedTest
    @ValueSource(strings = {"$ref", "$dynamicRef", "$recursiveRef"})
    @DisplayName("a reference outside the shape is not checked; one inside it is")
    void references(String keyword) {
        assertThat(refusal("{\"type\":\"object\",\"properties\":{\"a\":{\"" + keyword
                + "\":\"https://example.com/other.json\"}}}")).isEqualTo(SchemaGuard.Refusal.OUTSIDE_REFERENCE);
        assertThat(refusal("{\"type\":\"object\",\"properties\":{\"a\":{\"" + keyword + "\":\"other.json#/x\"}}}"))
                .isEqualTo(SchemaGuard.Refusal.OUTSIDE_REFERENCE);
        assertThat(refusal("{\"type\":\"object\",\"properties\":{\"a\":{\"" + keyword + "\":7}}}"))
                .isEqualTo(SchemaGuard.Refusal.OUTSIDE_REFERENCE);
        assertThat(refusal("{\"type\":\"object\",\"$defs\":{\"b\":{\"type\":\"string\"}},\"properties\":{\"a\":{\""
                + keyword + "\":\"#/$defs/b\"}}}")).isNull();
    }

    @Test
    @DisplayName("an address at the top is allowed; an address given to a part of the shape is not")
    void ids() {
        assertThat(refusal("{\"$id\":\"https://example.com/answer\",\"type\":\"object\"}")).isNull();
        assertThat(refusal("{\"type\":\"object\",\"properties\":{\"a\":{\"$id\":\"https://example.com/a\"}}}"))
                .isEqualTo(SchemaGuard.Refusal.NESTED_ID);
        assertThat(refusal("{\"type\":\"object\",\"$defs\":{\"a\":{\"$id\":\"a.json\"}}}"))
                .isEqualTo(SchemaGuard.Refusal.NESTED_ID);
    }

    @Test
    @DisplayName("draft-04 names a part's address 'id'; other dialects don't, so 'id' there is just ignored")
    void draft4Ids() {
        String part = "\"type\":\"object\",\"properties\":{\"a\":{\"id\":\"http://other.example/a\",\"type\":\"string\"}}}";
        assertThat(refusal("{\"$schema\":\"http://json-schema.org/draft-04/schema#\"," + part))
                .isEqualTo(SchemaGuard.Refusal.NESTED_ID);
        assertThat(refusal("{\"$schema\":\"http://json-schema.org/draft-07/schema#\"," + part)).isNull();
        assertThat(refusal("{" + part)).isNull();
    }

    @Test
    @DisplayName("text patterns are not checked, wherever a shape uses them")
    void patterns() {
        assertThat(refusal("{\"type\":\"object\",\"properties\":{\"code\":{\"type\":\"string\",\"pattern\":\"^(a+)+$\"}}}"))
                .isEqualTo(SchemaGuard.Refusal.PATTERN);
        assertThat(refusal("{\"type\":\"object\",\"patternProperties\":{\"^x-\":{\"type\":\"string\"}}}"))
                .isEqualTo(SchemaGuard.Refusal.PATTERN);
        assertThat(refusal("{\"type\":\"object\",\"propertyNames\":{\"pattern\":\"^[a-z]+$\"}}"))
                .isEqualTo(SchemaGuard.Refusal.PATTERN);
        assertThat(refusal("{\"type\":\"array\",\"items\":[{\"type\":\"string\"},{\"pattern\":\"x\"}]}"))
                .isEqualTo(SchemaGuard.Refusal.PATTERN);
        assertThat(refusal("{\"anyOf\":[{\"type\":\"string\"},{\"not\":{\"pattern\":\"x\"}}]}"))
                .isEqualTo(SchemaGuard.Refusal.PATTERN);
        assertThat(refusal("{\"type\":\"object\",\"dependencies\":{\"a\":[\"b\"],\"c\":{\"pattern\":\"x\"}}}"))
                .isEqualTo(SchemaGuard.Refusal.PATTERN);
    }

    @Test
    @DisplayName("a field named like a keyword, and values such as defaults and examples, are not keywords")
    void lookAlikes() {
        assertThat(refusal("""
                {"type":"object","properties":{"pattern":{"type":"string"},"$ref":{"type":"string"},
                 "patternProperties":{"type":"object"},"$id":{"type":"string"}},
                 "default":{"pattern":"^(a+)+$","$ref":"https://example.com/x"},
                 "examples":[{"$schema":"https://example.com/x"}],"const":{"$id":"https://example.com/y"},
                 "enum":[{"pattern":"x"}],"dependencies":{"a":["pattern"]}}
                """)).isNull();
    }

    @Test
    @DisplayName("over 64 KiB in standard form: not checked; at the limit: checked")
    void size() {
        ObjectNode big = JSON.createObjectNode().put("type", "object");
        big.put("description", "x".repeat(SchemaGuard.MAX_BYTES));
        assertThat(SchemaGuard.refusal(big)).isEqualTo(SchemaGuard.Refusal.TOO_LARGE);

        ObjectNode fits = JSON.createObjectNode();
        String frame = "{\"description\":\"\"}";
        fits.put("description", "x".repeat(SchemaGuard.MAX_BYTES - frame.length()));
        assertThat(SchemaGuard.refusal(fits)).isNull();
    }

    @Test
    @DisplayName("nested deeper than 32: not checked; 32 deep: checked")
    void depth() {
        assertThat(SchemaGuard.refusal(nested(SchemaGuard.MAX_DEPTH))).isNull();
        assertThat(SchemaGuard.refusal(nested(SchemaGuard.MAX_DEPTH + 1))).isEqualTo(SchemaGuard.Refusal.TOO_DEEP);
    }

    /** A shape whose JSON nests exactly this many objects. */
    private static ObjectNode nested(int levels) {
        ObjectNode root = JSON.createObjectNode();
        ObjectNode at = root;
        for (int i = 1; i < levels; i++) {
            at = at.putObject("not");
        }
        at.put("type", "string");
        return root;
    }

    @Test
    @DisplayName("a value with no standard form is not checked")
    void noStandardForm() {
        ObjectNode odd = JSON.createObjectNode().put("type", "number");
        odd.put("maximum", Double.NaN);
        assertThat(SchemaGuard.refusal(odd)).isEqualTo(SchemaGuard.Refusal.NO_STANDARD_FORM);
    }

    @Test
    @DisplayName("dialect addresses: scheme and trailing '#' dropped; anything else isn't an address")
    void address() {
        assertThat(SchemaGuard.address("http://json-schema.org/draft-07/schema#"))
                .isEqualTo("json-schema.org/draft-07/schema");
        assertThat(SchemaGuard.address("https://json-schema.org/draft/2020-12/schema"))
                .isEqualTo("json-schema.org/draft/2020-12/schema");
        assertThat(SchemaGuard.address("urn:example")).isNull();
        assertThat(SchemaGuard.carried("urn:example")).isFalse();
        assertThat(SchemaGuard.DIALECTS).hasSize(5);
    }
}
