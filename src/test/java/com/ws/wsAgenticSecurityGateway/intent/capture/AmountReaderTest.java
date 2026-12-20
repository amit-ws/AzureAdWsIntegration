package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The amount reader (build order step 64): code reads the amounts of money a person's words name, in the currency's
 * smallest unit, at most or exactly, and keeps nothing it can't tell for sure.
 */
class AmountReaderTest {

    private static AmountReader.Found read(String words) {
        return AmountReader.read(words, null, "USD", List.of());
    }

    private static Money only(AmountReader.Found f) {
        assertThat(f.amounts()).hasSize(1);
        return f.amounts().get(0);
    }

    @Nested
    @DisplayName("what an amount is")
    class Shapes {

        @Test
        @DisplayName("a sign before the number: '€300' is EUR 300.00, in cents, pointing at the sign and number")
        void signBefore() {
            String words = "rebook AI 202 for €300 please";
            Money m = only(read(words));
            assertThat(m).isEqualTo(new Money("EUR", 30000L, Money.Op.EQ, 18, 22));
            assertThat(words.substring(m.start(), m.end())).isEqualTo("€300");
        }

        @Test
        @DisplayName("a code before or after the number, with or without a space: 'EUR 40', '40 EUR', '40EUR'")
        void codes() {
            assertThat(only(read("a fare of EUR 40")).minor()).isEqualTo(4000L);
            assertThat(only(read("a fare of 40 EUR")).currency()).isEqualTo("EUR");
            assertThat(only(read("a fare of 40EUR")).minor()).isEqualTo(4000L);
            assertThat(only(read("a fare of GBP 12.5")).minor()).isEqualTo(1250L);
        }

        @Test
        @DisplayName("a currency word after the number: '40 euros', '15 rupees' (as the door's or base currency)")
        void words() {
            assertThat(only(read("a fare of 40 euros"))).extracting(Money::currency, Money::minor)
                    .containsExactly("EUR", 4000L);
            assertThat(AmountReader.read("15 rupees", "INR", null, List.of()).amounts().get(0).currency())
                    .isEqualTo("INR");
        }

        @Test
        @DisplayName("group commas in threes, or twos then three: '$1,250.50' and '₹1,00,000'")
        void grouped() {
            assertThat(only(read("pay $1,250.50")).minor()).isEqualTo(125050L);
            assertThat(only(read("pay ₹1,00,000")).minor()).isEqualTo(10_000_000L);
        }

        @Test
        @DisplayName("punctuation after the number is the sentence's: '$900, then' and 'EUR 5,000.' are whole amounts")
        void sentencePunctuation() {
            String words = "With at most $900, rebook AI 202";
            Money m = only(read(words));
            assertThat(m).isEqualTo(new Money("USD", 90000L, Money.Op.LE, 13, 17));
            assertThat(words.substring(m.start(), m.end())).isEqualTo("$900");
            assertThat(only(read("a budget of EUR 5,000. Then rebook")).minor()).isEqualTo(500000L);
            assertThat(only(read("pay $1,250.50, then rebook")).minor()).isEqualTo(125050L);
            assertThat(read("pay $1,5 now").drops()).containsExactly("amount: not a plain number");
        }

        @Test
        @DisplayName("a currency with no minor unit keeps whole units: '¥5000' at a JPY door is JPY 5000")
        void noMinorUnit() {
            Money m = AmountReader.read("a fare of ¥5000", "JPY", "USD", List.of()).amounts().get(0);
            assertThat(m).extracting(Money::currency, Money::minor).containsExactly("JPY", 5000L);
            assertThat(m.shown()).isEqualTo("JPY 5000");
        }

        @Test
        @DisplayName("several amounts are each kept, in the order the words name them")
        void several() {
            AmountReader.Found f = read("between $10 and $20.75");
            assertThat(f.amounts()).extracting(Money::minor).containsExactly(1000L, 2075L);
            assertThat(f.drops()).isEmpty();
        }

        @Test
        @DisplayName("a longer sign is read whole: 'US$5' is one USD amount, not '$5' again")
        void longestSign() {
            AmountReader.Found f = AmountReader.read("pay US$5 now", "CAD", "CAD", List.of());
            assertThat(f.amounts()).hasSize(1);
            assertThat(f.amounts().get(0).currency()).isEqualTo("USD");
            assertThat(f.amounts().get(0).start()).isEqualTo(4);
        }
    }

    @Nested
    @DisplayName("at most or exactly")
    class Limits {

        @Test
        @DisplayName("a limit word before or after makes it at most: 'up to', 'no more than', 'under', 'max', 'or less'")
        void atMost() {
            for (String words : List.of("up to $50", "no more than $50", "under 50 dollars", "a budget of $50",
                    "$50 max", "$50 at most", "50 USD or less", "$50 tops", "at most: $50")) {
                assertThat(only(read(words)).op()).as(words).isEqualTo(Money.Op.LE);
            }
        }

        @Test
        @DisplayName("an at-most amount's place takes in its own limit word, before or after it; an exact one's doesn't")
        void placeWithLimit() {
            String before = "Buy 2 MSFT at most $900";
            Money m = only(read(before));
            assertThat(AmountReader.placeWithLimit(before, m)).containsExactly(11, 23);
            String after = "Buy 2 MSFT, 900 dollars max";
            Money n = only(read(after));
            assertThat(after.substring(n.start(), n.end())).isEqualTo("900 dollars");
            assertThat(AmountReader.placeWithLimit(after, n)).containsExactly(12, 27);
            String exact = "Buy 2 MSFT for $900";
            Money e = only(read(exact));
            assertThat(AmountReader.placeWithLimit(exact, e)).containsExactly(e.start(), e.end());
        }

        @Test
        @DisplayName("without one it is exactly that amount; a limit word farther away doesn't count")
        void exactly() {
            assertThat(only(read("pay $50")).op()).isEqualTo(Money.Op.EQ);
            assertThat(only(read("under the new plan, the fare of the second trip from the city is $50")).op())
                    .isEqualTo(Money.Op.EQ);
            assertThat(only(read("undertake a $50 change")).op()).isEqualTo(Money.Op.EQ);
        }
    }

    @Nested
    @DisplayName("what isn't kept")
    class NotKept {

        @Test
        @DisplayName("a sign several currencies share is read as the door's currency, else the base one, else not at all")
        void sharedSign() {
            assertThat(AmountReader.read("$40", "CAD", "USD", List.of()).amounts().get(0).currency())
                    .isEqualTo("CAD");
            assertThat(AmountReader.read("$40", "EUR", "USD", List.of()).amounts().get(0).currency())
                    .isEqualTo("USD");
            AmountReader.Found none = AmountReader.read("$40", "EUR", null, List.of());
            assertThat(none.amounts()).isEmpty();
            assertThat(none.drops()).containsExactly("amount: its currency isn't clear");
            AmountReader.Found yen = AmountReader.read("¥40", null, "USD", List.of());
            assertThat(yen.amounts()).isEmpty();
            assertThat(yen.drops()).containsExactly("amount: its currency isn't clear");
        }

        @Test
        @DisplayName("more decimals than the currency has, or too many digits, are noted and not kept")
        void tooPrecise() {
            assertThat(read("pay 40.123 EUR").drops()).containsExactly("amount: more decimals than its currency has");
            assertThat(AmountReader.read("¥50.5", "JPY", null, List.of()).drops())
                    .containsExactly("amount: more decimals than its currency has");
            assertThat(read("pay $123456789012345678").drops()).containsExactly("amount: too large");
            // At most 17 digits in the currency's smallest unit: 17 is kept, 18 isn't, though 18 would still fit.
            assertThat(read("pay $123456789012345").amounts()).extracting(Money::minor)
                    .containsExactly(12345678901234500L);
            assertThat(read("pay $1234567890123456").drops()).containsExactly("amount: too large");
            assertThat(read("pay $1,0000").drops()).containsExactly("amount: not a plain number");
        }

        @Test
        @DisplayName("capital words that are also currency codes aren't currencies next to a number: 'TOP 10', 'ALL 3'")
        void wordCodes() {
            for (String words : List.of("the TOP 10 fares", "ALL 3 flights", "TRY 5 options", "show 3 ALL")) {
                assertThat(read(words).amounts()).as(words).isEmpty();
            }
            assertThat(only(read("₺5")).currency()).isEqualTo("TRY");
        }

        @Test
        @DisplayName("a number that is part of another value or word isn't an amount: 'AI 202', 'BKG1234', '5%', 'x$5'")
        void notMoney() {
            for (String words : List.of("flight AI 202", "booking BKG1234", "5% off", "seat 12", "x$5", "3.5.1 EUR",
                    "EUR 40abc")) {
                assertThat(read(words).amounts()).as(words).isEmpty();
            }
        }

        @Test
        @DisplayName("an amount inside a place that belongs to another value isn't read")
        void skipped() {
            String words = "send it to EUR 40";
            assertThat(AmountReader.read(words, null, "USD", List.of(new int[]{11, 17})).amounts()).isEmpty();
            assertThat(AmountReader.read(words, null, "USD", List.of(new int[]{0, 4})).amounts()).hasSize(1);
        }

        @Test
        @DisplayName("past the most one request keeps, the rest are noted, not kept")
        void most() {
            StringBuilder words = new StringBuilder();
            for (int i = 1; i <= AmountReader.MOST + 3; i++) {
                words.append("$").append(i).append(' ');
            }
            AmountReader.Found f = read(words.toString());
            assertThat(f.amounts()).hasSize(AmountReader.MOST);
            assertThat(f.drops()).containsExactly("amount: more than " + AmountReader.MOST + " amounts in the message");
        }

        @Test
        @DisplayName("no words, no amounts")
        void empty() {
            assertThat(read("").amounts()).isEmpty();
            assertThat(AmountReader.read(null, null, null, null).amounts()).isEmpty();
        }
    }

    @Test
    @DisplayName("a family resolves to its only member, then the door's, then the base currency")
    void resolve() {
        assertThat(AmountReader.resolve(Set.of("EUR"), "USD", "USD")).isEqualTo("EUR");
        assertThat(AmountReader.resolve(Set.of("USD", "CAD"), "CAD", "USD")).isEqualTo("CAD");
        assertThat(AmountReader.resolve(Set.of("USD", "CAD"), "EUR", "USD")).isEqualTo("USD");
        assertThat(AmountReader.resolve(Set.of("USD", "CAD"), "EUR", "GBP")).isNull();
    }
}
