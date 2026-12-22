package com.ws.wsAgenticSecurityGateway.sts.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Build order step 90: what work handed to another agent carries of the request's values, as its token holds it. */
class HandedClaimTest {

    @Test
    @DisplayName("a value is its list's length and the places it carries, sorted and each once; it reads back the same")
    void roundTrip() {
        HandedClaim.Value v = new HandedClaim.Value(3, List.of(2, 0, 2));
        assertThat(v.ids()).containsExactly(0, 2);
        assertThat(v.readsOnly()).isFalse();
        Map<String, Object> claim = HandedClaim.toClaim(v);
        assertThat(claim).isEqualTo(Map.of("of", 3, "ids", List.of(0, 2)));
        assertThat(HandedClaim.fromClaim(claim)).contains(v);
        // as a token's JSON reads back: whole numbers as longs
        assertThat(HandedClaim.fromClaim(Map.of("of", 3L, "ids", List.of(0L, 2L)))).contains(v);
        assertThat(HandedClaim.fromClaim(Map.of("of", 0L, "ids", List.of()))).contains(HandedClaim.Value.READS_ONLY);
        assertThat(HandedClaim.toClaim(null)).isNull();
    }

    @Test
    @DisplayName("carrying none of the request's values means reads only, whatever the list's length")
    void readsOnly() {
        assertThat(HandedClaim.Value.READS_ONLY.readsOnly()).isTrue();
        assertThat(new HandedClaim.Value(5, List.of()).readsOnly()).isTrue();
        assertThat(new HandedClaim.Value(5, null).ids()).isEmpty();
    }

    @Test
    @DisplayName("a value can only name places in its list, and a list holds at most 64")
    void valueChecked() {
        assertThatThrownBy(() -> new HandedClaim.Value(2, List.of(2))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new HandedClaim.Value(2, List.of(-1))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new HandedClaim.Value(-1, List.of())).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new HandedClaim.Value(65, List.of())).isInstanceOf(IllegalArgumentException.class);
        java.util.List<Integer> withNull = new java.util.ArrayList<>();
        withNull.add(null);
        assertThatThrownBy(() -> new HandedClaim.Value(2, withNull)).isInstanceOf(IllegalArgumentException.class);
        assertThat(new HandedClaim.Value(64, List.of(63)).ids()).containsExactly(63);
    }

    @Test
    @DisplayName("anything but exactly {of, ids}, whole numbers in order inside the list, reads as nothing, never throws")
    void strict() {
        Map<String, Object> extra = new HashMap<>(Map.of("of", 2, "ids", List.of(0)));
        extra.put("more", 1);
        List<Object> bad = List.of(
                "x", List.of(), Map.of(), Map.of("of", 2), extra,
                Map.of("of", "2", "ids", List.of()), Map.of("of", 2, "ids", "0"),
                Map.of("of", 1.5, "ids", List.of()), Map.of("of", -1, "ids", List.of()),
                Map.of("of", 65, "ids", List.of()), Map.of("of", Double.NaN, "ids", List.of()),
                Map.of("of", Double.POSITIVE_INFINITY, "ids", List.of()),
                Map.of("of", 3, "ids", List.of(1, 0)), Map.of("of", 3, "ids", List.of(0, 0)),
                Map.of("of", 2, "ids", List.of(2)), Map.of("of", 2, "ids", List.of(-1)),
                Map.of("of", 2, "ids", List.of(0.5)), Map.of("of", 2, "ids", List.of("0")),
                Map.of("of", 1, "ids", List.of(0, 0, 0)), Map.of("of", Long.MAX_VALUE, "ids", List.of()));
        for (Object b : bad) {
            assertThat(HandedClaim.fromClaim(b)).as(String.valueOf(b)).isEmpty();
        }
        assertThat(HandedClaim.fromClaim(null)).isEmpty();
    }
}
