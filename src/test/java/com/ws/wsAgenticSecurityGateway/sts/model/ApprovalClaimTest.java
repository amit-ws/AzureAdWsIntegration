package com.ws.wsAgenticSecurityGateway.sts.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 89: the {@code ws_approval} claim, exactly {@code {ref, call, until}}, written and read by one strict
 * definition, so the token's writer and the gateway's reader can't drift apart.
 */
class ApprovalClaimTest {

    private static final UUID REF = UUID.fromString("3f2a8c1e-5b7d-4e9f-a1c3-0d2e4f6a8b9c");
    private static final String CALL = "Abc_-0123456789abcdefghijklmnopqrstuvwxyzAB"; // 43 base64url characters
    private static final long UNTIL = 1_900_000_000L;

    @Test
    @DisplayName("writes exactly {ref, call, until}, in that order, and the result can't be changed")
    void writesExactShape() {
        Map<String, Object> claim = ApprovalClaim.toClaim(new ApprovalClaim.Value(REF, CALL, UNTIL));
        assertThat(claim).containsExactly(Map.entry("ref", REF.toString()), Map.entry("call", CALL),
                Map.entry("until", UNTIL));
        assertThatThrownBy(() -> claim.put("x", "y")).isInstanceOf(UnsupportedOperationException.class);
        assertThat(ApprovalClaim.toClaim(null)).isNull();
        assertThat(new ApprovalClaim.Value(REF, CALL, UNTIL).untilInstant()).isEqualTo(Instant.ofEpochSecond(UNTIL));
    }

    @Test
    @DisplayName("an approval can't be made without a card, with a call that isn't a fingerprint, or with no end")
    void refusesBrokenApproval() {
        assertThatThrownBy(() -> new ApprovalClaim.Value(null, CALL, UNTIL)).isInstanceOf(NullPointerException.class);
        for (String bad : Arrays.asList(null, "", CALL.substring(1), CALL + "A", CALL.substring(1) + "=",
                CALL.substring(1) + "+", CALL.substring(1) + "/", CALL.substring(1) + " ")) {
            assertThatThrownBy(() -> new ApprovalClaim.Value(REF, bad, UNTIL)).as("call %s", bad)
                    .isInstanceOf(IllegalArgumentException.class);
        }
        assertThatThrownBy(() -> new ApprovalClaim.Value(REF, CALL, 0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ApprovalClaim.Value(REF, CALL, -5)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("reads back what it wrote, and the plain map a decoded token gives, whatever its number type")
    void roundTrips() {
        ApprovalClaim.Value v = new ApprovalClaim.Value(REF, CALL, UNTIL);
        assertThat(ApprovalClaim.fromClaim(ApprovalClaim.toClaim(v))).contains(v);
        Map<String, Object> plain = new HashMap<>();
        plain.put("until", (int) 1_800_000_000); // a decoder may give a smaller number type
        plain.put("call", CALL);
        plain.put("ref", REF.toString());
        assertThat(ApprovalClaim.fromClaim(plain)).contains(new ApprovalClaim.Value(REF, CALL, 1_800_000_000L));
        plain.put("until", 1.8e9); // or a whole number as a double
        assertThat(ApprovalClaim.fromClaim(plain)).contains(new ApprovalClaim.Value(REF, CALL, 1_800_000_000L));
    }

    @Test
    @DisplayName("anything that isn't exactly {ref, call, until} reads as no approval, and reading never throws")
    void strictRead() {
        String ref = REF.toString();
        Map<String, Object> extraKey = new HashMap<>(Map.of("ref", ref, "call", CALL, "until", UNTIL));
        extraKey.put("values", "x");
        Map<String, Object> nullRef = new HashMap<>();
        nullRef.put("ref", null);
        nullRef.put("call", CALL);
        nullRef.put("until", UNTIL);
        List<Object> bad = new ArrayList<>(Arrays.asList(
                null,
                "approval",
                List.of(ref, CALL, UNTIL),
                Map.of(),
                extraKey,
                nullRef,
                Map.of("ref", ref, "call", CALL),
                Map.of("ref", ref, "until", UNTIL),
                Map.of("call", CALL, "until", UNTIL),
                Map.of("ref", REF, "call", CALL, "until", UNTIL),                     // a UUID object
                Map.of("ref", ref.toUpperCase(), "call", CALL, "until", UNTIL),       // not canonical
                Map.of("ref", "1-1-1-1-1", "call", CALL, "until", UNTIL),             // lenient UUID form
                Map.of("ref", ref, "call", CALL.substring(1), "until", UNTIL),        // short fingerprint
                Map.of("ref", ref, "call", CALL.substring(1) + "=", "until", UNTIL),  // not base64url
                Map.of("ref", ref, "call", 42, "until", UNTIL),
                Map.of("ref", ref, "call", CALL, "until", "1900000000"),             // a string
                Map.of("ref", ref, "call", CALL, "until", 0L),
                Map.of("ref", ref, "call", CALL, "until", -1L),
                Map.of("ref", ref, "call", CALL, "until", 1.5e9 + 0.5)));            // not whole
        for (Object claim : bad) {
            assertThat(ApprovalClaim.fromClaim(claim)).as("%s", claim).isEmpty();
        }
    }
}
