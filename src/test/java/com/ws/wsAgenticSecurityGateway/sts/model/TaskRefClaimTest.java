package com.ws.wsAgenticSecurityGateway.sts.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The {@code task_ref} claim (intent-authZ MVP, piece 6): exactly {@code {id, s256}}, written and read by one strict
 * definition, so the token's writer and the gateway's reader can't drift apart.
 */
class TaskRefClaimTest {

    private static final UUID ID = UUID.fromString("3f2a8c1e-5b7d-4e9f-a1c3-0d2e4f6a8b9c");
    private static final String S256 = "Abc_-0123456789abcdefghijklmnopqrstuvwxyzAB"; // 43 base64url characters

    @Test
    @DisplayName("writes exactly {id, s256}, in that order, and the result can't be changed")
    void writesExactShape() {
        Map<String, Object> claim = TaskRefClaim.toClaim(ID, S256);
        assertThat(S256).hasSize(43);
        assertThat(claim).containsExactly(Map.entry("id", ID.toString()), Map.entry("s256", S256));
        assertThatThrownBy(() -> claim.put("x", "y")).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    @DisplayName("refuses to write a broken reference: no id, or a fingerprint that isn't 43 base64url characters")
    void refusesBrokenReference() {
        assertThat(TaskRefClaim.toClaim(null, S256)).isNull();
        assertThat(TaskRefClaim.toClaim(ID, null)).isNull();
        assertThat(TaskRefClaim.toClaim(ID, S256.substring(1))).isNull();
        assertThat(TaskRefClaim.toClaim(ID, S256 + "A")).isNull();
        for (String bad : List.of("=", "+", "/", " ")) {
            assertThat(TaskRefClaim.toClaim(ID, S256.substring(1) + bad)).as("with '%s'", bad).isNull();
        }
    }

    @Test
    @DisplayName("reads back what it wrote, and the plain map a decoded token gives")
    void roundTrips() {
        assertThat(TaskRefClaim.fromClaim(TaskRefClaim.toClaim(ID, S256)))
                .contains(new TaskRefClaim.Value(ID, S256));
        Map<String, Object> plain = new HashMap<>();
        plain.put("s256", S256);
        plain.put("id", ID.toString());
        assertThat(TaskRefClaim.fromClaim(plain)).contains(new TaskRefClaim.Value(ID, S256));
    }

    @Test
    @DisplayName("anything that isn't exactly {id, s256} reads as no reference, and reading never throws")
    void strictRead() {
        String id = ID.toString();
        Map<String, Object> extraKey = new HashMap<>(Map.of("id", id, "s256", S256));
        extraKey.put("words", "x");
        Map<String, Object> nullId = new HashMap<>();
        nullId.put("id", null);
        nullId.put("s256", S256);
        List<Object> bad = new ArrayList<>(Arrays.asList(
                null,
                "task",
                List.of(id, S256),
                Map.of(),
                extraKey,
                Map.of("id", id),
                Map.of("s256", S256),
                nullId,
                Map.of("id", ID, "s256", S256),                       // a UUID object
                Map.of("id", 42, "s256", S256),                       // a number
                Map.of("id", id, "s256", 42),
                Map.of("id", id.toUpperCase(), "s256", S256),         // not the canonical (lower-case) form
                Map.of("id", "1-1-1-1-1", "s256", S256),              // accepted by UUID.fromString, not canonical
                Map.of("id", id.substring(1), "s256", S256),          // 35 characters
                Map.of("id", id + "0", "s256", S256),                 // 37 characters
                Map.of("id", "{" + id.substring(2) + "}", "s256", S256),
                Map.of("id", "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz", "s256", S256),
                Map.of("id", id, "s256", S256.substring(1)),
                Map.of("id", id, "s256", S256 + "A"),
                Map.of("id", id, "s256", S256.substring(1) + "=")));
        for (Object b : bad) {
            assertThat(TaskRefClaim.fromClaim(b)).as("reading %s", b).isEqualTo(Optional.empty());
        }
    }
}
