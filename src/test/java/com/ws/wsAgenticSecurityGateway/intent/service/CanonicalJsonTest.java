package com.ws.wsAgenticSecurityGateway.intent.service;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The canonical form and fingerprint used for tasks (intent-authZ MVP, piece 3) and, later, for call arguments.
 * Same content must always give the same bytes, whatever order it was built in, and the fingerprint is the design's
 * format: unpadded base64url SHA-256 (43 characters).
 */
class CanonicalJsonTest {

    private static String text(Object value) {
        return new String(CanonicalJson.bytes(value), StandardCharsets.UTF_8);
    }

    @Test
    @DisplayName("keys are sorted at every level, with no whitespace; lists keep their order")
    void sortedCompact() {
        Map<String, Object> inner = new LinkedHashMap<>();
        inner.put("d", 2);
        inner.put("c", 3);
        Map<String, Object> outer = new LinkedHashMap<>();
        outer.put("b", List.of("z", "y"));
        outer.put("a", inner);
        assertThat(text(outer)).isEqualTo("{\"a\":{\"c\":3,\"d\":2},\"b\":[\"z\",\"y\"]}");
    }

    @Test
    @DisplayName("the same content built in a different order gives identical bytes")
    void orderIndependent() {
        Map<String, Object> one = new LinkedHashMap<>();
        one.put("x", 1);
        one.put("y", Map.of("q", true, "p", "v"));
        Map<String, Object> two = new LinkedHashMap<>();
        two.put("y", Map.of("p", "v", "q", true));
        two.put("x", 1);
        assertThat(CanonicalJson.bytes(one)).isEqualTo(CanonicalJson.bytes(two));
    }

    @Test
    @DisplayName("records are written with sorted keys too, and null values are kept, not dropped")
    void recordsSortedNullsKept() {
        record Sample(String zeta, Integer alpha, List<String> mid) {
        }
        assertThat(text(new Sample("z", null, new ArrayList<>(Arrays.asList("m", null)))))
                .isEqualTo("{\"alpha\":null,\"mid\":[\"m\",null],\"zeta\":\"z\"}");
    }

    @Test
    @DisplayName("fingerprint: unpadded base64url SHA-256, known values")
    void fingerprintKnownValues() {
        assertThat(CanonicalJson.s256("")).isEqualTo("47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU");
        assertThat(CanonicalJson.s256("abc")).isEqualTo("ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
        assertThat(CanonicalJson.s256("abc".getBytes(StandardCharsets.UTF_8)))
                .isEqualTo(CanonicalJson.s256("abc"));
    }

    @Test
    @DisplayName("fingerprint is always 43 URL-safe characters, and text is hashed as UTF-8")
    void fingerprintShape() {
        String fp = CanonicalJson.s256("ünïcödé words — 10 shares");
        assertThat(fp).hasSize(43).matches("[A-Za-z0-9_-]{43}");
        assertThat(fp).isEqualTo(CanonicalJson.s256("ünïcödé words — 10 shares".getBytes(StandardCharsets.UTF_8)));
    }
}
