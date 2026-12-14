package com.ws.wsAgenticSecurityGateway.intent.setup;

import io.modelcontextprotocol.spec.DefaultJsonSchemaValidator;
import io.modelcontextprotocol.spec.JsonSchemaValidator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The library's output-shape check with compiled shapes kept by fingerprint (engine M2, design 5.9): two different
 * shapes never share a compiled form, the cache stays within its bound, and the library's answers read as the checker
 * expects them to.
 */
class PinScopedSchemaValidatorTest {

    /** Requires one text field, named as given; "Aa" and "BB" have the same Java hash code. */
    private static Map<String, Object> requiring(String field) {
        return Map.of("type", "object", "properties", Map.of(field, Map.of("type", "string")),
                "required", List.of(field));
    }

    private static final Map<String, Object> ECHO = Map.of("type", "object",
            "properties", Map.of("echo", Map.of("type", "string")), "required", List.of("echo"));

    @Test
    @DisplayName("two different shapes with the same hash code each get their own compiled form")
    void sameHashCodeNeverShared() {
        Map<String, Object> aa = requiring("Aa");
        Map<String, Object> bb = requiring("BB");
        assertThat(aa.hashCode()).isEqualTo(bb.hashCode());
        assertThat(aa).isNotEqualTo(bb);

        PinScopedSchemaValidator v = new PinScopedSchemaValidator();
        assertThat(v.check(aa, Map.of("Aa", "x")).valid()).isTrue();
        assertThat(v.check(bb, Map.of("BB", "x")).valid()).isTrue();
        assertThat(v.check(bb, Map.of("Aa", "x")).valid()).isFalse();
        assertThat(v.getCacheSize()).isEqualTo(2);
        assertThat(PinScopedSchemaValidator.digest(aa)).isNotEqualTo(PinScopedSchemaValidator.digest(bb));
    }

    @Test
    @DisplayName("why: the library's own key would check the second shape with the first one's compiled form")
    void libraryKeyWouldShare() {
        DefaultJsonSchemaValidator plain = new DefaultJsonSchemaValidator();
        assertThat(plain.validate(requiring("Aa"), Map.of("Aa", "x")).valid()).isTrue();
        assertThat(plain.validate(requiring("BB"), Map.of("BB", "x")).valid()).isFalse();
        assertThat(plain.getCacheSize()).isEqualTo(1);
    }

    @Test
    @DisplayName("the same shape written in another key order is one entry")
    void sameShapeOneEntry() {
        PinScopedSchemaValidator v = new PinScopedSchemaValidator();
        java.util.LinkedHashMap<String, Object> reordered = new java.util.LinkedHashMap<>();
        reordered.put("required", List.of("echo"));
        reordered.put("properties", Map.of("echo", Map.of("type", "string")));
        reordered.put("type", "object");
        v.check(ECHO, Map.of("echo", "x"));
        v.check(reordered, Map.of("echo", "x"));
        assertThat(v.getCacheSize()).isEqualTo(1);
    }

    @Test
    @DisplayName("at most 256 compiled shapes are kept; the next one starts the cache again")
    void cacheBound() {
        PinScopedSchemaValidator v = new PinScopedSchemaValidator();
        for (int i = 0; i < PinScopedSchemaValidator.CACHE_MOST; i++) {
            v.check(requiring("f" + i), Map.of("f" + i, "x"));
        }
        assertThat(v.getCacheSize()).isEqualTo(PinScopedSchemaValidator.CACHE_MOST);
        v.check(requiring("one-more"), Map.of("one-more", "x"));
        assertThat(v.getCacheSize()).isEqualTo(1);
    }

    @Test
    @DisplayName("the library's answers: a match, a mismatch that starts with its fixed words, and stricter top level")
    void libraryAnswers() {
        PinScopedSchemaValidator v = new PinScopedSchemaValidator();
        assertThat(v.check(ECHO, Map.of("echo", "hello")).valid()).isTrue();

        JsonSchemaValidator.ValidationResponse wrong = v.check(ECHO, Map.of("echo", 5));
        assertThat(wrong.valid()).isFalse();
        assertThat(wrong.errorMessage()).startsWith(PinScopedSchemaValidator.NOT_MATCHING);

        JsonSchemaValidator.ValidationResponse missing = v.check(ECHO, Map.of());
        assertThat(missing.valid()).isFalse();
        assertThat(missing.errorMessage()).startsWith(PinScopedSchemaValidator.NOT_MATCHING);

        // the library adds additionalProperties:false at the top when a shape leaves it out (record-only, noted)
        JsonSchemaValidator.ValidationResponse extra = v.check(ECHO, Map.of("echo", "hello", "more", 1));
        assertThat(extra.valid()).isFalse();
        assertThat(extra.errorMessage()).startsWith(PinScopedSchemaValidator.NOT_MATCHING);
    }

    @Test
    @DisplayName("a shape the library can't use is not reported as a mismatch")
    void unusableShape() {
        PinScopedSchemaValidator v = new PinScopedSchemaValidator();
        Map<String, Object> broken = Map.of("type", "object",
                "properties", Map.of("echo", Map.of("$ref", "#/$defs/missing")));
        JsonSchemaValidator.ValidationResponse r = v.check(broken, Map.of("echo", "x"));
        assertThat(r.valid()).isFalse();
        assertThat(r.errorMessage()).doesNotStartWith(PinScopedSchemaValidator.NOT_MATCHING);
    }
}
