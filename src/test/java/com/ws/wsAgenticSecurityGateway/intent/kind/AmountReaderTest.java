package com.ws.wsAgenticSecurityGateway.intent.kind;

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

    @Nested
    @DisplayName("step 66: an amount's size in words, and a number that goes on past what was read")
    class Sizes {

        @Test
        @DisplayName("a size word right after the number is part of the amount, read exactly, in any case, before or "
                + "after the currency; several multiply")
        void sizeWords() {
            assertThat(only(read("at most $12 thousand")).minor()).isEqualTo(1_200_000L);
            assertThat(only(read("up to $1.5 million")).minor()).isEqualTo(150_000_000L);
            assertThat(only(read("pay $12k")).minor()).isEqualTo(1_200_000L);
            assertThat(only(read("pay $12 K")).minor()).isEqualTo(1_200_000L);
            assertThat(only(read("pay USD 2 Billion")).minor()).isEqualTo(200_000_000_000L);
            assertThat(only(read("pay 2.5 mn USD")).minor()).isEqualTo(250_000_000L);
            assertThat(only(read("pay 12 thousand dollars")).minor()).isEqualTo(1_200_000L);
            assertThat(only(read("pay ₹2 lakh")).minor()).isEqualTo(20_000_000L);
            assertThat(only(read("pay ₹3 crore")).minor()).isEqualTo(3_000_000_000L);
            assertThat(only(read("pay $12 hundred thousand")).minor()).isEqualTo(120_000_000L);
            assertThat(only(read("pay €1.234 thousand")).minor()).as("exact once sized").isEqualTo(123_400L);
            Money sized = only(read("up to $1.5 million, thanks"));
            assertThat(sized.op()).isEqualTo(Money.Op.LE);
            assertThat("up to $1.5 million, thanks".substring(sized.start(), sized.end())).isEqualTo("$1.5 million");
            assertThat(only(read("pay $12 kg")).minor()).as("not a size word: the number alone").isEqualTo(1_200L);
            assertThat(read("pay $12kg").amounts()).as("a number run into a word isn't read").isEmpty();
        }

        @Test
        @DisplayName("a short form with more than one meaning isn't kept, and is noted")
        void unclearShortForms() {
            for (String words : List.of("pay $12 M", "pay $1.5M", "pay USD 12 MM", "pay 5 L INR", "pay $3 B",
                    "pay ₹2 cr")) {
                AmountReader.Found f = read(words);
                assertThat(f.amounts()).as(words).isEmpty();
                assertThat(f.drops()).as(words)
                        .containsExactly("amount: its size is written in a short form with more than one meaning");
                assertThat(f.places()).as(words).hasSize(1);
            }
            assertThat(only(read("pay $12 more")).minor()).as("a word that starts like one").isEqualTo(1_200L);
            assertThat(only(read("pay $12 to them")).minor()).isEqualTo(1_200L);
        }

        @Test
        @DisplayName("a number that goes on past what was read (digits grouped by a space, a number word, an "
                + "apostrophe) isn't kept")
        void goesOn() {
            for (String words : List.of("pay €12 000", "pay €12\u202F000", "pay 12 000 €", "pay $1, 500",
                    "pay 1, 500 USD", "pay $12 thousand five hundred", "pay $12 one hundred",
                    "pay twelve thousand 500 euros", "pay 2,450 000 €", "pay €1 000 000",
                    // grouped by an apostrophe or another mark, a range, a sign of its own: never its first digits
                    "pay CHF 1'200", "pay €1\u2019200", "pay EUR 1\u2019200", "pay 1'200 €", "pay 1\u2019200 EUR",
                    "pay €450-900", "pay €450 \u2013 900", "pay 400-450 EUR", "pay 400 - 450 EUR", "pay EUR -450",
                    "pay $-450", "pay -450 EUR", "pay EUR \u2212450", "pay 400 \u2013 450 EUR", "pay 400 ~ 450 EUR",
                    "pay 400 \u2014 450 \u20AC")) {
                AmountReader.Found f = read(words);
                assertThat(f.amounts()).as(words).isEmpty();
                assertThat(f.drops()).as(words).containsExactly("amount: not a plain number");
            }
            assertThat(read("fare €450-€900").amounts()).as("two amounts").hasSize(2);
            assertThat(only(read("fee-450 EUR")).minor()).as("a word before the dash").isEqualTo(45_000L);
            assertThat(only(read("fare €450, 2 nights")).minor()).isEqualTo(45_000L);
            assertThat(only(read("fare €450/night")).minor()).isEqualTo(45_000L);
            assertThat(only(read("fare $450 one way")).minor()).as("'one' alone is read on").isEqualTo(45_000L);
            assertThat(only(read("fare $450 10:30 flight")).minor()).as("not a group of three").isEqualTo(45_000L);
            assertThat(read("Room 12, 450 €").amounts()).as("could be 12,450: not read").isEmpty();
            assertThat(only(read("Room 12: 450 €")).minor()).isEqualTo(45_000L);
        }

        @Test
        @DisplayName("build order step 115: the digits that end another value right before an amount are that value's, "
                + "never the start of the amount's number; digits that could start it still leave it unread")
        void anotherValueBefore() {
            for (String words : List.of("Refund PAY-90315, 120 euros, they cancelled", "Refund PAY-90315 120 euros",
                    "Refund PAY-90315, 120 EUR", "Refund PAY-90315 120 €", "Refund PAY-90315 \u2013 120 euros",
                    "Refund INV2026, 120 euros", "Refund ref:90315, 120 euros", "Pay order#4471, 120 euros")) {
                Money m = only(read(words));
                assertThat(m.minor()).as(words).isEqualTo(12_000L);
                assertThat(m.currency()).as(words).isEqualTo("EUR");
            }
            // Two or three digits could start a number in groups, so only a value known to be one counts.
            for (String words : List.of("Refund T-12, 500 euros", "Refund T-12 500 euros", "Room 12, 450 €",
                    "Refund 90315, 120 euros", "pay EUR12000 500 €", "pay EUR 12 500 €", "Refund PAY-90315 000 €",
                    "Refund 2026-12-27, 120 euros", "Refund " + "A".repeat(80) + "90315, 120 euros",
                    "Refund PAY-90315, twelve thousand 500 euros")) {
                assertThat(read(words).amounts()).as(words).isEmpty();
                assertThat(read(words).drops()).as(words).containsOnly("amount: not a plain number");
            }
        }

        @Test
        @DisplayName("build order step 115: a value the caller names counts however few its digits are when it has "
                + "letters, and one of digits alone only when it is longer than a group of a number")
        void namedValueBefore() {
            for (String[] c : new String[][]{{"Refund T-12, 500 euros", "T-12"}, {"Refund T-12 500 euros", "T-12"},
                    {"Refund 90315, 500 euros", "90315"}, {"Rebook BA 117, 500 euros", "BA 117"}}) {
                AmountReader.Found f = AmountReader.read(c[0], null, "USD", List.of(place(c[0], c[1])));
                assertThat(f.amounts()).as(c[0]).singleElement().satisfies(m ->
                        assertThat(m.minor()).isEqualTo(50_000L));
            }
            for (String[] c : new String[][]{{"Room 12, 450 €", "12"}, {"Room 312 450 €", "312"},
                    {"Refund T-12 000 €", "T-12"}, {"Refund T-12 or 13 500 €", "T-12"}}) {
                assertThat(AmountReader.read(c[0], null, "USD", List.of(place(c[0], c[1]))).amounts()).as(c[0])
                        .isEmpty();
            }
        }

        @Test
        @DisplayName("build order step 115: a place only named as a value still has the amounts inside it read; a place "
                + "to skip hasn't")
        void valueNeverHidesAnAmount() {
            String words = "note $900 now";
            List<int[]> all = List.of(place(words, "note $900"));
            assertThat(AmountReader.read(words, null, "USD", List.of(), all).amounts()).hasSize(1);
            assertThat(AmountReader.read(words, null, "USD", all).amounts()).isEmpty();
        }

        private static int[] place(String words, String value) {
            int at = words.indexOf(value);
            return new int[]{at, at + value.length()};
        }

        @Test
        @DisplayName("more decimals than the currency has is never read, not even trailing zeros")
        void trailingZeros() {
            assertThat(read("pay €1.200").amounts()).isEmpty();
            assertThat(read("pay €1.200").drops()).containsExactly("amount: more decimals than its currency has");
            assertThat(read("pay ¥1.0").amounts()).isEmpty();
            assertThat(only(read("pay €1.20")).minor()).isEqualTo(120L);
            assertThat(AmountReader.plainAmount("1.200", "EUR")).isNull();
            assertThat(AmountReader.plainAmount("1.20", "EUR").minor()).isEqualTo(120L);
        }

        @Test
        @DisplayName("a whole value that is a size word, as an input next to a number may hold")
        void sizeWord() {
            for (String w : List.of("thousand", " Thousands ", "k", "K", "million", "mn", "bn", "lakh", "crores", "mm",
                    "cr")) {
                assertThat(AmountReader.sizeWord(w)).as(w).isTrue();
            }
            for (String w : List.of("m", "b", "t", "l", "kg", "thousand dollars", "", "size")) {
                assertThat(AmountReader.sizeWord(w)).as(w).isFalse();
            }
            assertThat(AmountReader.sizeWord(null)).isFalse();
        }
    }

    @Test
    @DisplayName("step 66: a plain number is read in whole units of a currency, in its smallest unit; anything else, "
            + "or a currency that isn't one, is not read")
    void plainAmount() {
        assertThat(AmountReader.plainAmount("450", "EUR")).isEqualTo(new Money("EUR", 45_000L, Money.Op.EQ, 0, 3));
        assertThat(AmountReader.plainAmount(" 1,500.5 ", "USD").minor()).isEqualTo(150_050L);
        assertThat(AmountReader.plainAmount("900", "JPY").minor()).as("no smaller unit").isEqualTo(900L);
        assertThat(AmountReader.plainAmount("12.345", "USD")).as("more decimals than the currency has").isNull();
        assertThat(AmountReader.plainAmount("-450", "USD")).isNull();
        assertThat(AmountReader.plainAmount("4.5e2", "USD")).isNull();
        assertThat(AmountReader.plainAmount("nine", "USD")).isNull();
        assertThat(AmountReader.plainAmount("450", "ZZZ")).isNull();
        assertThat(AmountReader.plainAmount("450", null)).isNull();
        assertThat(AmountReader.plainAmount(null, "USD")).isNull();
        assertThat(AmountReader.plainAmount("9".repeat(Money.MINOR_DIGITS_MOST), "USD")).as("too large").isNull();
    }

    @Test
    @DisplayName("step 66: every place that looked like an amount is noted, kept or not, so a caller can tell what "
            + "the reader saw")
    void places() {
        String words = "fares $12, $3.999 and US$ 5";
        AmountReader.Found f = read(words);
        assertThat(f.places()).extracting(p -> words.substring(p[0], p[1])).contains("$12", "$3.999");
        assertThat(f.amounts()).extracting(Money::minor).contains(1_200L);
        assertThat(f.drops()).isNotEmpty();
        assertThat(read("no money here").places()).isEmpty();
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
