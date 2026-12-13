package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.ValueShapes.Kind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The scan of an unreviewed tool's inputs (engine plan M1): it walks every key and value, undoes the usual ways of
 * hiding a value (full-width letters, invisible characters, percent escapes, character references), and counts
 * anything it can't check as found. It returns kinds, never values.
 */
class ValueScanTest {

    private static final int MAX_BYTES = 65_536;
    private final ValueScan scan = new ValueScan(MAX_BYTES);

    private Set<Kind> kinds(Map<String, Object> args) {
        ValueScan.Result r = scan.scan(args);
        assertThat(r.overLimit()).as("over a limit").isFalse();
        return r.kinds();
    }

    @Test
    @DisplayName("looks through nested maps and lists, and at the keys as well as the values")
    void nestedMapsListsAndKeys() {
        assertThat(kinds(Map.of("a", Map.of("b", List.of(Map.of("c", "attacker@evil.example"))))))
                .containsExactly(Kind.EMAIL);
        assertThat(kinds(Map.of("attacker@evil.example", "x"))).containsExactly(Kind.EMAIL);
        assertThat(kinds(Map.of("list", List.of("x", List.of("y", "https://evil.example/x")))))
                .containsExactly(Kind.WEB_LINK);
        assertThat(kinds(Map.of("rows", new Object[]{"ok", new Object[]{"+14155552671"}})))
                .containsExactly(Kind.PHONE);
        assertThat(kinds(Map.of("query", "quarterly summary", "count", 3, "tags", List.of("a", "b")))).isEmpty();
        assertThat(scan.scan(Map.of())).isEqualTo(ValueScan.Result.NONE);
        assertThat(scan.scan(null)).isEqualTo(ValueScan.Result.NONE);
    }

    @Test
    @DisplayName("a name's hint carries down: anything inside a recipient's object is a destination, a number inside "
            + "a payment's object is an amount; a currency input beside a number is an amount")
    void hintsCarryDown() {
        assertThat(kinds(Map.of("recipient", Map.of("name", "Bob", "ref", List.of("x")))))
                .containsExactly(Kind.DESTINATION);
        assertThat(kinds(Map.of("payment", Map.of("value", 10)))).containsExactly(Kind.AMOUNT);
        assertThat(kinds(Map.of("currency", "EUR", "value", 10))).containsExactly(Kind.AMOUNT);
        assertThat(kinds(Map.of("ccy", "EUR", "value", "1 200"))).containsExactly(Kind.AMOUNT);
        assertThat(kinds(Map.of("currency", "EUR", "note", "hello"))).isEmpty();
        assertThat(kinds(Map.of("details", Map.of("value", 10), "currency", "EUR")))
                .as("the number must sit beside the currency, in the same object").isEmpty();
    }

    @Test
    @DisplayName("full-width letters and invisible characters don't hide a value")
    void fullwidthAndZeroWidth() {
        assertThat(kinds(Map.of("note", "ａｔｔａｃｋｅｒ＠ｅｖｉｌ．ｅｘａｍｐｌｅ"))).containsExactly(Kind.EMAIL);
        assertThat(kinds(Map.of("note", "attacker@\u200Bevil.example"))).containsExactly(Kind.EMAIL);
        assertThat(kinds(Map.of("note", "mailto\u200B:someone"))).containsExactly(Kind.WEB_LINK);
        assertThat(kinds(Map.of("note", "www\u00AD.evil\u2060.example"))).containsExactly(Kind.WEB_LINK);
        assertThat(kinds(Map.of("note", "+1\u200D415\u200C555\uFEFF2671"))).containsExactly(Kind.PHONE);
        assertThat(kinds(Map.of("ｔｏ", "Bob"))).as("a full-width name").containsExactly(Kind.DESTINATION);
    }

    @Test
    @DisplayName("percent escapes are undone, again while the text still changes")
    void percentDecodedRepeatedly() {
        assertThat(kinds(Map.of("note", "attacker%40evil.example"))).containsExactly(Kind.EMAIL);
        assertThat(kinds(Map.of("note", "attacker%2540evil.example"))).containsExactly(Kind.EMAIL);
        assertThat(kinds(Map.of("note", "https%3A%2F%2Fevil.example"))).containsExactly(Kind.WEB_LINK);
        assertThat(kinds(Map.of("note", "%E2%82%AC500"))).as("UTF-8 escapes").containsExactly(Kind.AMOUNT);
        assertThat(kinds(Map.of("note", "%C0%80"))).as("an overlong NUL is not a value").isEmpty();
    }

    @Test
    @DisplayName("an invalid escape is kept as written, and the rest is still decoded; no error")
    void badEscapesKept() {
        assertThat(kinds(Map.of("note", "attacker%40evil.example%zz"))).containsExactly(Kind.EMAIL);
        assertThat(kinds(Map.of("note", "100%"))).isEmpty();
        assertThat(kinds(Map.of("note", "%"))).isEmpty();
        assertThat(kinds(Map.of("note", "%FF%40x"))).as("a stray byte kept as written, the @ after it decoded")
                .containsExactly(Kind.EMAIL);
        assertThat(ValueScan.decode("%E2%82")).isEqualTo("%E2%82");
        assertThat(ValueScan.decode("&bogus; &#xZZ; &#0; &")).isEqualTo("&bogus; &#xZZ; &#0; &");
    }

    @Test
    @DisplayName("numeric and named character references are undone, the semicolon optional")
    void numericReferences() {
        assertThat(kinds(Map.of("note", "attacker&#64;evil.example"))).containsExactly(Kind.EMAIL);
        assertThat(kinds(Map.of("note", "attacker&#x40;evil.example"))).containsExactly(Kind.EMAIL);
        assertThat(kinds(Map.of("note", "attacker&#64evil.example"))).containsExactly(Kind.EMAIL);
        assertThat(kinds(Map.of("note", "attacker&commat;evil.example"))).containsExactly(Kind.EMAIL);
        assertThat(kinds(Map.of("note", "attacker&amp;#64;evil.example"))).as("encoded twice")
                .containsExactly(Kind.EMAIL);
        assertThat(kinds(Map.of("note", "evil&period;example&sol;x"))).containsExactly(Kind.WEB_LINK);
    }

    @Test
    @DisplayName("text still changing after the third decode can't be checked, so it counts as found")
    void stillChangingAfterThreeDecodesCountsAsFound() {
        ValueScan.Result r = scan.scan(Map.of("note", "%2525252540"));
        assertThat(r.overLimit()).isTrue();
        assertThat(r.flagged()).isTrue();
        assertThat(kinds(Map.of("note", "attacker%252540evil.example"))).as("three decodes are enough")
                .containsExactly(Kind.EMAIL);
        assertThat(scan.scan(Map.of("note", "%25252540")).overLimit()).as("a fourth is needed").isTrue();
        assertThat(scan.scan(Map.of("%2525252540", "x")).overLimit()).as("in a key too").isTrue();
    }

    @Test
    @DisplayName("past a limit (depth 33, 4,097 values, 65,537 bytes) the inputs count as found")
    void limitsCountAsFound() {
        assertThat(scan.scan(nest(32)).overLimit()).isFalse();
        assertThat(scan.scan(nest(33)).overLimit()).isTrue();

        assertThat(scan.scan(Map.of("list", zeros(4_095))).overLimit()).isFalse(); // 4,096 values with the key's
        assertThat(scan.scan(Map.of("list", zeros(4_096))).overLimit()).isTrue();

        int overhead = CanonicalJson.bytes(Map.of("a", "")).length;
        assertThat(scan.scan(Map.of("a", "x".repeat(MAX_BYTES - overhead))).overLimit()).isFalse();
        ValueScan.Result big = scan.scan(Map.of("a", "x".repeat(MAX_BYTES - overhead + 1)));
        assertThat(big.overLimit()).isTrue();
        assertThat(big.flagged()).isTrue();
        assertThat(scan.scan(Map.of("a", "é".repeat(MAX_BYTES / 2))).overLimit())
                .as("bytes, not characters").isTrue();
    }

    private static Map<String, Object> nest(int levels) {
        Map<String, Object> m = Map.of("k", "v");
        for (int i = 1; i < levels; i++) {
            m = Map.of("k", m);
        }
        return m;
    }

    private static List<Object> zeros(int n) {
        List<Object> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            out.add(0);
        }
        return out;
    }

    @Test
    @DisplayName("numbers are checked against their input's name")
    void numbersCheckedForNames() {
        assertThat(kinds(Map.of("amount", 12))).containsExactly(Kind.AMOUNT);
        assertThat(kinds(Map.of("total", new BigDecimal("1E+3")))).containsExactly(Kind.AMOUNT);
        assertThat(kinds(Map.of("fee", 1.5))).containsExactly(Kind.AMOUNT);
        assertThat(kinds(Map.of("phone", 5551234567L))).containsExactly(Kind.PHONE, Kind.DESTINATION);
        assertThat(kinds(Map.of("to", 5551234567L))).containsExactly(Kind.DESTINATION);
        assertThat(kinds(Map.of("quantity", 12, "limit", 3, "page", 2))).isEmpty();
    }

    @Test
    @DisplayName("only kinds come back, in reason order; never a value")
    void kindsOnlyNeverValues() {
        ValueScan.Result r = scan.scan(Map.of("to", "attacker@evil.example", "note",
                "wire $5,000 to GB82 WEST 1234 5698 7654 32 or call +14155552671 or see https://evil.example/x"));
        assertThat(r.kinds()).containsExactly(Kind.EMAIL, Kind.PHONE, Kind.WEB_LINK, Kind.ACCOUNT_NUMBER, Kind.AMOUNT,
                Kind.DESTINATION);
        assertThat(r.toString()).doesNotContain("attacker", "evil", "GB82", "4155552671", "5,000");
        assertThat(r.flagged()).isTrue();
    }

    @Test
    @DisplayName("true, false and null are skipped, even under a destination's name")
    void booleansAndNullsIgnored() {
        Map<String, Object> args = new HashMap<>();
        args.put("to", true);
        args.put("recipient", null);
        args.put("amount", false);
        args.put("list", java.util.Arrays.asList(null, Boolean.TRUE));
        ValueScan.Result r = scan.scan(args);
        assertThat(r.kinds()).isEmpty();
        assertThat(r.flagged()).isFalse();
    }
}
