package com.ws.wsAgenticSecurityGateway.intent.pack;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 46: the checker of a kind's shape. It reads only a safe set of patterns (anchored, bounded, no
 * look-around or back-references), matches exactly as the gateway's own pattern engine does on that set, and finds
 * the shortest text two shapes can both read, which is how kinds that can't be told apart are refused.
 */
class ShapeAutomatonTest {

    static final String COMPANY = "^[A-Z][A-Z0-9]{0,9}([.-][A-Z0-9]{1,4}){0,2}$";
    static final String TICKET = "^T-[0-9]{4,8}$";

    static final List<String> SHAPES = List.of(
            COMPANY,
            TICKET,
            PackCatalog.formatShape("number", 9),
            PackCatalog.formatShape("email", null),
            "^(AB|CD){1,3}X?$",
            "^[^a-z ]{2,4}$",
            "^\\d{3}-\\w{2}\\s?[a-c]$",
            "^[A-F0-9]{8}(-[A-F0-9]{4}){3}-[A-F0-9]{12}$",
            "^(ORD|INV)-[0-9]{2,6}\\.[A-Z]?$");

    static final List<String> SAMPLES = List.of("", "A", "a", "AB", "ab", "BRK", "BRK.B", "BRK-B.X", "brk.b",
            "TOOLONGNAME1", "T-1234", "T-123", "t-1234", "T-123456789", "12", "12.5", "1.", ".5", "123456789",
            "1234567890", "a@b.co", "first.last+tag@mail.example.org", "@b.co", "a@b", "ABCD", "CDCDX", "ABABABX",
            "x y", "AB C", "123-ab c", "123-a_ b", "123-ab d", "12345678-ABCD-ABCD-ABCD-1234567890AB", "ORD-12.",
            "INV-123456.Z", "ORD-1.", "ÄB", "A\tB");

    @Test
    @DisplayName("Matches exactly as the gateway's own pattern engine does, on every shape and sample")
    void matchesLikeThePatternEngine() {
        for (String shape : SHAPES) {
            ShapeAutomaton a = ShapeAutomaton.of(shape, false);
            Pattern p = Pattern.compile(shape);
            for (String sample : SAMPLES) {
                assertThat(a.matches(sample)).as(shape + " on \"" + sample + "\"")
                        .isEqualTo(p.matcher(sample).matches());
            }
        }
    }

    @Test
    @DisplayName("Read in capitals, a value matches when its capitals do")
    void capitals() {
        for (String shape : List.of(COMPANY, TICKET, "^t-[0-9]{4}$", "^[a-zA-Z]{2}[0-9]$", "^[^A-Z]{2}$")) {
            ShapeAutomaton a = ShapeAutomaton.of(shape, true);
            Pattern p = Pattern.compile(shape);
            for (String sample : List.of("T-1234", "t-1234", "brk.b", "BRK.B", "Ab1", "ab1", "12", "a1", "ÄB")) {
                assertThat(a.matches(sample)).as(shape + " on \"" + sample + "\" in capitals")
                        .isEqualTo(p.matcher(sample.toUpperCase(Locale.ROOT)).matches());
            }
        }
    }

    @Test
    @DisplayName("Each pattern outside the safe set is refused with its own message")
    void unsafeShapes() {
        Map<String, String> refused = new LinkedHashMap<>();
        refused.put("T-[0-9]$", "must start with ^ and end with $");
        refused.put("^T\\$", "must start with ^ and end with $");
        refused.put("^é$", "may use only plain letters, digits, spaces and punctuation");
        refused.put("^(?=T)T$", "looks ahead or behind, names a group or sets flags");
        refused.put("^(?<n>T)$", "looks ahead or behind, names a group or sets flags");
        refused.put("^(?i)t$", "looks ahead or behind, names a group or sets flags");
        refused.put("^T+?$", "uses a lazy or possessive repeat");
        refused.put("^T{1,3}+$", "uses a lazy or possessive repeat");
        refused.put("^T{2}{3}$", "repeats a repeat");
        refused.put("^T{3,2}$", "has a repeat whose most is below its least");
        refused.put("^T{101}$", "repeats more than 100 times");
        refused.put("^\\bT$", "uses a word or text boundary");
        refused.put("^(T)\\1$", "uses a back-reference");
        refused.put("^\\p{L}$", "uses a Unicode class");
        refused.put("^\\QT\\E$", "quotes text with \\Q and \\E");
        refused.put("^\\x41$", "uses the special code \\x");
        refused.put("^[a-z&&[^x]]$", "joins classes with \"&&\"");
        refused.put("^[z-a]$", "has a range that runs backwards");
        refused.put("^(T|U)+$", "repeats a group without end, which can make reading a value very slow; repeat one "
                + "character or class instead");
        refused.put("^T^U$", "has an anchor inside it; only its start and end may have one");
        refused.put("^*T$", "has a repeat with nothing before it to repeat");
        refused.put("^(T$", "has a \"(\" with no \")\"");
        refused.put("^T)$", "has a \")\" with no \"(\"");
        refused.put("^[T$", "has a \"[\" with no \"]\"");
        refused.put("^T*$", "can match an empty value");
        refused.put("^([A-Z]{1,100}){1,30}$", "is too large to check; keep it shorter");
        refused.forEach((shape, why) -> assertThatThrownBy(() -> ShapeAutomaton.of(shape, false)).as(shape)
                .isInstanceOf(ShapeAutomaton.Unsafe.class).hasMessage(why));
    }

    @Test
    @DisplayName("An endless repeat of one character or class is safe, and matches as the pattern engine does")
    void endlessRepeatOfOneClass() {
        ShapeAutomaton a = ShapeAutomaton.of("^[A-Z]+-[0-9]*$", false);
        assertThat(a.matches("ABC-")).isTrue();
        assertThat(a.matches("A-123")).isTrue();
        assertThat(a.matches("-1")).isFalse();
    }

    @Test
    @DisplayName("Two shapes overlap when some text matches both; the example is the shortest such text")
    void overlap() {
        ShapeAutomaton.Overlap o = ShapeAutomaton.overlap(ShapeAutomaton.of(TICKET, true),
                ShapeAutomaton.of("^[A-Z]-[0-9]{4}$", false));
        assertThat(o.overlaps()).isTrue();
        assertThat(o.gaveUp()).isFalse();
        assertThat(o.example()).isEqualTo("T-0000");

        ShapeAutomaton.Overlap shortest = ShapeAutomaton.overlap(ShapeAutomaton.of("^A{1,5}$", false),
                ShapeAutomaton.of("^A{3,9}$", false));
        assertThat(shortest.example()).isEqualTo("AAA");

        ShapeAutomaton.Overlap codes = ShapeAutomaton.overlap(ShapeAutomaton.of("^[A-Z]{2}[0-9]{2}$", false),
                ShapeAutomaton.of("^[A-Z0-9]{4}$", false));
        assertThat(codes.example()).hasSize(4).matches("[A-Z]{2}[0-9]{2}");

        // The finance pack's kinds can always be told apart.
        ShapeAutomaton company = ShapeAutomaton.of(COMPANY, true);
        ShapeAutomaton shares = ShapeAutomaton.ofTrusted(PackCatalog.formatShape("number", 9));
        ShapeAutomaton email = ShapeAutomaton.ofTrusted(PackCatalog.formatShape("email", null));
        assertThat(ShapeAutomaton.overlap(company, shares).overlaps()).isFalse();
        assertThat(ShapeAutomaton.overlap(company, email).overlaps()).isFalse();
        assertThat(ShapeAutomaton.overlap(shares, email).overlaps()).isFalse();
        assertThat(ShapeAutomaton.overlap(company, shares).example()).isNull();
    }

    @Test
    @DisplayName("The gateway's own formats fit inside the size the checker reads")
    void ownFormatsFit() {
        assertThat(ShapeAutomaton.ofTrusted(PackCatalog.formatShape("email", null)).size())
                .isLessThan(ShapeAutomaton.MAX_STATES);
        assertThat(ShapeAutomaton.ofTrusted(PackCatalog.formatShape("number", 30)).size())
                .isLessThan(ShapeAutomaton.MAX_STATES / 10);
        assertThat(PackCatalog.formatShape("date", null)).isNull();
    }
}
