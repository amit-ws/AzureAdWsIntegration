package com.ws.wsAgenticSecurityGateway.intent.kind;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackKinds;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Random;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 61, kinds of value: each format reads the values people and tools write, compares them the way the
 * business writes them, and gives a value that isn't one of the kind no key, so it matches nothing. The kinds come
 * from the travel desk test pack (a kind of every format) and the finance pack the gateway ships; a few more are
 * written here for the currencies and time zones the packs don't use. Seeded property checks run each kind over random
 * text.
 */
class ValueKindTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final ZoneId UTC = ZoneOffset.UTC;
    private static final ZoneId KOLKATA = ZoneId.of("Asia/Kolkata");
    private static final ZoneId NEW_YORK = ZoneId.of("America/New_York");

    static ValueKind travel(String key) {
        return TestKinds.kind(TestKinds.TRAVEL_DESK, key);
    }

    static ValueKind finance(String key) {
        return TestKinds.kind(TestKinds.FINANCE, key);
    }

    static ValueKind support(String key) {
        return TestKinds.kind(TestKinds.SUPPORT, key);
    }

    static ValueKind kind(String body) {
        try {
            return PackKinds.kind("k", "A kind", JSON.readTree(body));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static String key(ValueKind k, String raw) {
        return k.read(raw, UTC).map(ValueKind.Read::key).orElse(null);
    }

    static String shown(ValueKind k, String raw) {
        return k.read(raw, UTC).map(ValueKind.Read::shown).orElse(null);
    }

    @Nested
    @DisplayName("Codes")
    class Codes {

        @Test
        @DisplayName("A flight with separators: spaces and dashes between its characters are left out, any case")
        void separators() {
            ValueKind flight = travel("flight");
            for (String v : List.of("AI202", "AI 202", "AI-202", "ai202", "ai-202", "A I 2 0 2", "AI - 202",
                    " AI202 ")) {
                assertThat(key(flight, v)).as(v).isEqualTo("AI202");
            }
            assertThat(shown(flight, "ai-202")).isEqualTo("AI-202");
            assertThat(flight.same("AI 202", "AI-202", UTC)).isTrue();
            assertThat(flight.same("AI202", "AI203", UTC)).isFalse();
            for (String v : List.of("-AI202", "AI202-", "AI_202", "AI.202", "AI20202", "A1202", "AI", "202", "")) {
                assertThat(flight.read(v, UTC)).as(v).isEmpty();
            }
        }

        @Test
        @DisplayName("A booking reference with zero padding: zeros at the start of its number don't count")
        void zeroPadding() {
            ValueKind booking = travel("booking");
            assertThat(key(booking, "BKG0042")).isEqualTo("BKG42");
            assertThat(key(booking, "bkg042")).isEqualTo("BKG42");
            assertThat(key(booking, "BKG00000042")).isEqualTo("BKG42");
            assertThat(booking.same("BKG0042", "BKG042", UTC)).isTrue();
            assertThat(booking.same("BKG0042", "BKG0420", UTC)).isFalse();
            assertThat(key(booking, "BKG000")).isEqualTo("BKG0");
            assertThat(booking.read("BKG42", UTC)).as("two digits don't fit its shape").isEmpty();
            assertThat(booking.read("BKG 0042", UTC)).as("no separators").isEmpty();
            assertThat(ValueKind.dropLeadingZeros("A007B0C00")).isEqualTo("A7B0C0");
        }

        @Test
        @DisplayName("A company: read in capitals when compared, read as written from the request reader")
        void nameMayBeRead() {
            ValueKind company = finance("company");
            assertThat(key(company, "msft")).isEqualTo("MSFT");
            assertThat(company.readAsWritten("msft", UTC)).isEmpty();
            assertThat(company.readAsWritten("MSFT", UTC)).map(ValueKind.Read::key).contains("MSFT");
            assertThat(company.readAsWritten("7203.t", UTC)).isEmpty();
            assertThat(company.same("7203.t", "7203.T", UTC)).isTrue();
            assertThat(company.same("BRK.B", "BRK-B", UTC)).as("no separators: a dot and a dash differ").isFalse();
            ValueKind ticket = TestKinds.kind(TestKinds.SUPPORT_DESK, "ticket");
            assertThat(ticket.readAsWritten("t-0042", UTC)).as("a ticket's names aren't read as codes")
                    .map(ValueKind.Read::key).contains("T-0042");
        }

        @Test
        @DisplayName("A code is read only in plain letters: other alphabets aren't put in capitals")
        void plainLettersOnly() {
            ValueKind flight = travel("flight");
            assertThat(flight.read("АI202", UTC)).as("a Cyrillic A").isEmpty();
            assertThat(flight.read("ＡＩ２０２", UTC)).as("full-width").isEmpty();
            assertThat(flight.read("AI2\t02", UTC)).as("a control character").isEmpty();
        }
    }

    @Nested
    @DisplayName("Numbers and amounts")
    class Numbers {

        @Test
        @DisplayName("A number compares by its value, with no sign, exponent or separators")
        void number() {
            ValueKind shares = finance("shares");
            for (String v : List.of("10", "10.0", "10.00", "010", " 10 ")) {
                assertThat(key(shares, v)).as(v).isEqualTo("10");
            }
            assertThat(key(shares, "10.50")).isEqualTo("10.5");
            assertThat(key(shares, "0.0")).isEqualTo("0");
            assertThat(key(shares, "123456789")).isEqualTo("123456789");
            for (String v : List.of("1234567890", "1e3", "-1", "+1", "1,000", "1 000", ".5", "5.", "ten", "1.2.3")) {
                assertThat(shares.read(v, UTC)).as(v).isEmpty();
            }
        }

        @Test
        @DisplayName("A whole number compares by its value; a point makes it something else")
        void integer() {
            ValueKind seats = travel("seats");
            assertThat(key(seats, "07")).isEqualTo("7");
            assertThat(seats.same("7", "07", UTC)).isTrue();
            assertThat(seats.read("007", UTC)).as("its digits count, leading zeros too").isEmpty();
            assertThat(seats.read("100", UTC)).as("at most two digits").isEmpty();
            assertThat(seats.read("7.0", UTC)).isEmpty();
        }

        @Test
        @DisplayName("An amount compares in its currency's smallest unit; the code may come before or after it")
        void money() {
            ValueKind fare = travel("fare");
            for (String v : List.of("EUR 10.5", "EUR 10.50", "eur10.50", "10.50 EUR", "10.5eur", "10.50")) {
                assertThat(key(fare, v)).as(v).isEqualTo("EUR 1050");
            }
            assertThat(shown(fare, "10.5 eur")).isEqualTo("EUR 10.50");
            assertThat(key(fare, "EUR 7")).isEqualTo("EUR 700");
            for (String v : List.of("10.505", "USD 10", "EUR", "EUR  10", "EUR -5", "1234567", "€10", "10,50")) {
                assertThat(fare.read(v, UTC)).as(v).isEmpty();
            }
            ValueKind yen = kind("{\"format\": \"money\", \"currency\": \"JPY\"}");
            assertThat(key(yen, "JPY 1000")).isEqualTo("JPY 1000");
            assertThat(yen.read("JPY 10.5", UTC)).as("no minor unit").isEmpty();
            ValueKind dinar = kind("{\"format\": \"money\", \"currency\": \"BHD\"}");
            assertThat(key(dinar, "BHD 1.5")).isEqualTo("BHD 1500");
            assertThat(shown(dinar, "1.5 BHD")).isEqualTo("BHD 1.500");
            assertThat(dinar.same("BHD 1.5", "1.500 bhd", UTC)).isTrue();
        }

        @Test
        @DisplayName("A currency the gateway doesn't know, or no currency, is no kind at all")
        void unknownCurrency() {
            assertThatThrownBy(() -> kind("{\"format\": \"money\", \"currency\": \"XXX\"}"))
                    .isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> kind("{\"format\": \"money\"}")).isInstanceOf(IllegalArgumentException.class);
            assertThat(ValueKind.knownCurrency("EUR")).isTrue();
            assertThat(ValueKind.knownCurrency("eur")).isFalse();
        }
    }

    @Nested
    @DisplayName("Email addresses and choices")
    class Words {

        @Test
        @DisplayName("An email address compares in any case; a look-alike character makes another address")
        void email() {
            ValueKind email = travel("traveller-email");
            assertThat(email.same("Person@Example.com", "person@example.COM", UTC)).isTrue();
            assertThat(email.read("Mе@example.com", UTC)).as("a Cyrillic e").isEmpty();
            for (String v : List.of("a@b", "a b@example.com", "@example.com", "a@", "a@@example.com")) {
                assertThat(email.read(v, UTC)).as(v).isEmpty();
            }
            assertThat(email.isSelf(" Me ")).isTrue();
            assertThat(email.isSelf("myself")).isTrue();
            assertThat(email.isSelf("I")).isFalse();
            assertThat(email.read("me", UTC)).as("a self word isn't an address").isEmpty();
        }

        @Test
        @DisplayName("A choice matches its name or one of its words, in any case, and reads as its name")
        void choice() {
            ValueKind cabin = travel("cabin");
            assertThat(key(cabin, "coach")).isEqualTo("ECONOMY");
            assertThat(key(cabin, "Economy")).isEqualTo("ECONOMY");
            assertThat(key(cabin, "PREMIUM ECONOMY")).isEqualTo("PREMIUM");
            assertThat(key(cabin, "first class")).isEqualTo("FIRST");
            assertThat(cabin.same("coach", "economy", UTC)).isTrue();
            assertThat(cabin.same("coach", "business", UTC)).isFalse();
            assertThat(cabin.read("first  class", UTC)).isEmpty();
            assertThat(cabin.read("luxury", UTC)).isEmpty();
        }
    }

    @Nested
    @DisplayName("Dates and times")
    class Times {

        @Test
        @DisplayName("A date: a real date as people write it, or a tool's date and time in the door's time zone")
        void date() {
            ValueKind date = travel("travel-date");
            assertThat(key(date, "2026-12-24")).isEqualTo("2026-12-24");
            for (String v : List.of("2026-02-30", "24/12/2026", "2026-1-5", "20261224", "Christmas")) {
                assertThat(date.read(v, UTC)).as(v).isEmpty();
            }
            assertThat(date.read("2026-12-24T23:30:00Z", KOLKATA)).map(ValueKind.Read::key).contains("2026-12-25");
            assertThat(date.read("2026-12-24T23:30:00Z", UTC)).map(ValueKind.Read::key).contains("2026-12-24");
            assertThat(date.read("2026-12-24T23:30", KOLKATA)).as("no offset: its own date")
                    .map(ValueKind.Read::key).contains("2026-12-24");
            assertThat(date.same("2026-12-25", "2026-12-24T20:00:00-05:00", KOLKATA)).isTrue();
        }

        @Test
        @DisplayName("A time of day, in the door's time zone")
        void time() {
            ValueKind time = travel("departure-time");
            assertThat(time.same("18:30", "18:30:00", UTC)).isTrue();
            assertThat(time.same("18:30", "18:31", UTC)).isFalse();
            for (String v : List.of("24:00", "7:30", "18.30", "6pm", "18:60")) {
                assertThat(time.read(v, UTC)).as(v).isEmpty();
            }
            assertThat(time.read("2026-12-24T13:00:00Z", KOLKATA)).map(ValueKind.Read::key).contains("18:30");
        }

        @Test
        @DisplayName("A date and time: the same moment matches, wherever it was written; a skipped or doubled time "
                + "matches nothing")
        void dateTime() {
            ValueKind at = travel("departs-at");
            assertThat(at.same("2026-12-24 18:30", "2026-12-24T13:00Z", KOLKATA)).isTrue();
            assertThat(at.same("2026-12-24 18:30", "2026-12-24T18:30+05:30", KOLKATA)).isTrue();
            assertThat(at.same("2026-12-24 18:30", "2026-12-24T13:00Z", UTC)).isFalse();
            assertThat(at.read("2026-12-24 18:30", KOLKATA)).map(ValueKind.Read::shown)
                    .contains("2026-12-24 18:30 Asia/Kolkata");
            assertThat(at.read("2026-03-08 02:30", NEW_YORK)).as("the clocks skip it").isEmpty();
            assertThat(at.read("2026-11-01 01:30", NEW_YORK)).as("the clocks pass it twice").isEmpty();
            assertThat(at.read("2026-11-01T01:30-04:00", NEW_YORK)).as("with its offset it is one moment")
                    .isPresent();
            assertThat(at.read("2026-03-08 02:30", UTC)).isPresent();
            assertThat(at.read("2026-12-24", UTC)).as("a date alone").isEmpty();
        }
    }

    @Nested
    @DisplayName("The types a kind tells its values apart by (build order step 113)")
    class Types {

        @Test
        @DisplayName("A value's type is told by how it begins; one that fits none, and any value of a kind without "
                + "types, has none")
        void typeOf() {
            ValueKind record = TestKinds.kind(TestKinds.SUPPORT, "record");
            assertThat(record.types()).containsOnlyKeys("ticket", "order", "payment", "subscription", "customer");
            assertThat(record.typeOf(key(record, "ord-55121"))).contains("order");
            assertThat(record.typeOf("PAY-90314")).contains("payment");
            assertThat(record.typeOf("C-2001")).contains("customer");
            assertThat(record.typeOf("T-10482")).contains("ticket");
            assertThat(record.typeOf("X-1")).isEmpty();
            assertThat(record.typeOf("")).isEmpty();
            assertThat(record.typeOf(null)).isEmpty();
            assertThat(finance("company").types()).isEmpty();
            assertThat(finance("company").typeOf("AAPL")).isEmpty();
            assertThatThrownBy(() -> record.types().put("refund", "R-")).isInstanceOf(
                    UnsupportedOperationException.class);
        }

        @Test
        @DisplayName("When two beginnings fit, the longer one tells the type, whichever order the pack lists them in")
        void longestBeginning() {
            for (String types : List.of("{\"case\": \"C\", \"case file\": \"CF\"}",
                    "{\"case file\": \"CF\", \"case\": \"C\"}")) {
                ValueKind k = kind("{\"shape\": \"^CF?[0-9]{4}$\", \"types\": " + types + "}");
                assertThat(k.typeOf("CF1234")).contains("case file");
                assertThat(k.typeOf("C1234")).contains("case");
            }
        }
    }

    @Nested
    @DisplayName("What it says and how strong it is")
    class Plain {

        @Test
        @DisplayName("Each kind says how its values compare, and whether they stand out in any text")
        void compares() {
            assertThat(travel("flight").compares()).containsExactly(
                    "A code: it must fit the pattern ^[A-Z]{2}[0-9]{1,4}$ once spaces and dashes are taken out.",
                    "Capitals and small letters count as the same.",
                    "Spaces and dashes between its characters are left out, so \"AB 12\" and \"AB-12\" are the same "
                            + "when both fit.");
            assertThat(travel("flight").strength()).isEqualTo(ValueKind.Strength.STRONG);
            assertThat(travel("flight").strengthText())
                    .isEqualTo("Can be told apart in any text: every value has digits and letters or signs.");
            assertThat(travel("booking").strengthText())
                    .isEqualTo("Can be told apart in any text: every value has digits and letters or signs.");
            assertThat(kind("{\"shape\": \"^INV[A-Z0-9]{2,6}$\"}").strengthText()).as("some values have no digit")
                    .isEqualTo("Can be told apart in any text: every value starts with \"INV\".");
            assertThat(kind("{\"shape\": \"^[A-Z]{2,8}$\"}").strength()).as("could be an ordinary word")
                    .isEqualTo(ValueKind.Strength.WEAK);
            assertThat(travel("traveller-email").strengthText())
                    .isEqualTo("Can be told apart in any text: its pattern is fixed.");
            assertThat(travel("traveller-email").compares()).last().isEqualTo("Words that mean the person themself: "
                    + "me, myself.");
            for (String weak : List.of("fare", "seats", "bag-weight", "cabin")) {
                assertThat(travel(weak).strength()).as(weak).isEqualTo(ValueKind.Strength.WEAK);
                assertThat(travel(weak).strengthText()).isEqualTo("Could be an ordinary word or number, so it is "
                        + "compared only where a tool names it.");
            }
            assertThat(finance("company").strength()).isEqualTo(ValueKind.Strength.WEAK);
            assertThat(travel("fare").compares()).containsExactly("An amount in Euro (EUR), compared in its smallest "
                    + "unit: at most 2 digits after the point, so EUR 10.5 and EUR 10.50 are the same. The code may "
                    + "come before or after the amount.");
            assertThat(travel("cabin").compares()).containsExactly("One of: ECONOMY (also coach); PREMIUM (also "
                    + "premium economy); BUSINESS; FIRST (also first class). Capitals and small letters count as the "
                    + "same.");
            for (ValueKind k : TestKinds.travelDesk().byKey().values()) {
                assertThat(k.compares()).as(k.key()).isNotEmpty().allSatisfy(line ->
                        assertThat(line).doesNotContain("—").doesNotContain("null"));
            }
        }
    }

    @Nested
    @DisplayName("Property checks over random text (seeded)")
    class Properties {

        private static final String ALPHABET = "AIBKGMSFTaibkgmsft0123456789 -._:/@+,€eurEURZTаé";

        private static String random(Random r, int most) {
            int n = r.nextInt(most + 1);
            StringBuilder sb = new StringBuilder(n);
            for (int i = 0; i < n; i++) {
                sb.append(ALPHABET.charAt(r.nextInt(ALPHABET.length())));
            }
            return sb.toString();
        }

        /** Values each kind reads, varied around ones people write, plus random text that mostly isn't. */
        private static List<String> samples(ValueKind k, Random r) {
            List<String> base = switch (k.key()) {
                case "flight" -> List.of("AI202", "ai 202", "BA-7", "LH 4011");
                case "booking" -> List.of("BKG0042", "bkg00000001", "BKG123");
                case "fare" -> List.of("EUR 10.5", "99", "120.00 eur", "eur0.01");
                case "seats" -> List.of("1", "09", "42");
                case "bag-weight" -> List.of("23", "23.0", "7.25", "100");
                case "travel-date" -> List.of("2026-12-24", "2026-12-24T23:30:00Z", "2027-02-28");
                case "departure-time" -> List.of("18:30", "06:05:09", "2026-12-24T13:00:00+01:00");
                case "departs-at" -> List.of("2026-12-24 18:30", "2026-12-24T13:00Z", "2026-07-01T09:15:30+02:00");
                case "cabin" -> List.of("coach", "BUSINESS", "First Class");
                case "traveller-email" -> List.of("a.b@example.com", "Person@Example.COM");
                default -> List.of("MSFT", "7203.T", "10", "me@example.com");
            };
            List<String> out = new ArrayList<>(base);
            for (int i = 0; i < 300; i++) {
                String b = base.get(r.nextInt(base.size()));
                out.add(switch (r.nextInt(4)) {
                    case 0 -> b.toLowerCase(java.util.Locale.ROOT);
                    case 1 -> b.toUpperCase(java.util.Locale.ROOT);
                    case 2 -> " " + b + " ";
                    default -> random(r, 14);
                });
            }
            return out;
        }

        @Test
        @DisplayName("A value read again from how it is shown reads the same; equal keys are what makes values the "
                + "same; a value that isn't one of the kind matches nothing, not even itself")
        void readsAgainAndMatchesByKeyOnly() {
            Random r = new Random(61);
            List<ValueKind> kinds = new ArrayList<>(TestKinds.travelDesk().byKey().values());
            kinds.addAll(TestKinds.finance().byKey().values());
            for (ZoneId zone : List.of(UTC, KOLKATA, NEW_YORK)) {
                for (ValueKind k : kinds) {
                    List<String> values = samples(k, r);
                    int read = 0;
                    for (int i = 0; i < values.size(); i++) {
                        String v = values.get(i);
                        Optional<ValueKind.Read> once = k.read(v, zone);
                        String w = values.get(r.nextInt(values.size()));
                        Optional<ValueKind.Read> other = k.read(w, zone);
                        assertThat(k.same(v, w, zone)).as(k.key() + ": " + v + " / " + w).isEqualTo(
                                once.isPresent() && other.isPresent() && once.get().key().equals(other.get().key()));
                        assertThat(k.same(v, w, zone)).isEqualTo(k.same(w, v, zone));
                        if (once.isEmpty()) {
                            assertThat(k.same(v, v, zone)).as(k.key() + ": " + v).isFalse();
                            continue;
                        }
                        read++;
                        String again = k.format() == ValueKind.Format.DATE_TIME ? once.get().key()
                                : once.get().shown();
                        assertThat(k.read(again, zone)).as(k.key() + ": " + v + " read again as " + again)
                                .map(ValueKind.Read::key).contains(once.get().key());
                        assertThat(k.readAsWritten(v, zone)).as("the reader never reads more than the kind")
                                .satisfiesAnyOf(x -> assertThat(x).isEmpty(),
                                        x -> assertThat(x.get().key()).isEqualTo(once.get().key()));
                    }
                    assertThat(read).as(k.key() + " read some values").isPositive();
                }
            }
        }

        @Test
        @DisplayName("Case, a flight's separators and a booking's zero padding never change a key")
        void invariants() {
            Random r = new Random(6161);
            ValueKind flight = travel("flight");
            ValueKind booking = travel("booking");
            for (int i = 0; i < 2000; i++) {
                String code = "" + (char) ('A' + r.nextInt(26)) + (char) ('A' + r.nextInt(26))
                        + (1 + r.nextInt(9999));
                String key = key(flight, code);
                assertThat(key).as(code).isEqualTo(code);
                StringBuilder spaced = new StringBuilder().append(code.charAt(0));
                for (int j = 1; j < code.length(); j++) {
                    spaced.append(r.nextBoolean() ? "" : r.nextBoolean() ? " " : "-").append(code.charAt(j));
                }
                assertThat(key(flight, spaced.toString().toLowerCase(java.util.Locale.ROOT))).as(spaced.toString())
                        .isEqualTo(key);

                int n = r.nextInt(100000);
                String digits = Integer.toString(n);
                String padded = "0".repeat(Math.max(0, 3 - digits.length()) + r.nextInt(3)) + digits;
                if (padded.length() < 3 || padded.length() > 8) {
                    continue;
                }
                assertThat(key(booking, "bkg" + padded)).as(padded).isEqualTo("BKG" + n);
            }
        }
    }

    @Nested
    @DisplayName("What a kind's own words say, and whether words write a code (build order step 113)")
    class OwnWords {

        @Test
        @DisplayName("Its own words are its title's, its plural's, what it calls a value and its types', one by one, "
                + "with an \"s\" and without; a title that doesn't name one value gives none")
        void nouns() {
            assertThat(support("record").nouns()).contains("ticket", "tickets", "order", "orders", "payment",
                    "subscription", "customer", "customers", "record", "records", "support", "number")
                    .doesNotContain("a", "of", "or", "T-", "ord");
            assertThat(finance("company").nouns()).contains("company", "companies", "stock", "stocks", "ticker",
                    "symbol").doesNotContain("order");
            assertThat(finance("shares").nouns()).contains("share", "shares").doesNotContain("of");
            assertThat(support("reply-audience").nouns()).as("'Who a reply on a ticket goes to' names no one value")
                    .isEmpty();
            assertThatThrownBy(() -> support("record").nouns().add("refund")).isInstanceOf(
                    UnsupportedOperationException.class);
        }

        @Test
        @DisplayName("Words write a code with any separators, in any letter case, or by its number alone; never by "
                + "part of a number, a longer one, or another code's number")
        void writes() {
            ValueKind record = support("record");
            for (String words : List.of("ORD-55120", "refund ord-55120, please", "ORD 55120", "ord55120", "ORD_55120.",
                    "order 55120", "order #55120", "55120", "(55120)", "order:55120")) {
                assertThat(record.writes(words, "ORD-55120")).as(words).isTrue();
            }
            for (String words : new String[]{null, "", "that order", "order 5512", "order 551201", "155120",
                    "PAY-55120", "ORD-551201", "XORD-55120", "ORD-5512 0x", "order 055120"}) {
                assertThat(record.writes(words, "ORD-55120")).as(String.valueOf(words)).isFalse();
            }
            assertThat(record.writes("ORD-55120", null)).isFalse();
            assertThat(record.writes("ORD-55120", "--")).isFalse();
            assertThat(travel("flight").writes("move flight 202", "AI 202")).isTrue();
            assertThat(travel("flight").writes("move AI2020", "AI 202")).isFalse();
            // A booking's zeros don't count, so the message may write them or not.
            for (String words : List.of("BKG-0045", "bkg45", "booking 0045", "booking 45")) {
                assertThat(travel("booking").writes(words, "BKG045")).as(words).isTrue();
            }
            assertThat(travel("booking").writes("BKG450", "BKG045")).isFalse();
            // A code with no number is written by its letters.
            assertThat(finance("company").writes("buy aapl", "AAPL")).isTrue();
            assertThat(finance("company").writes("buy Apple", "AAPL")).isFalse();
            assertThat(travel("travel-date").writes("next Friday", "2026-12-25")).as("not a code").isTrue();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "\u0000", "a\nb"})
    @DisplayName("Empty values and control characters are no value of any kind")
    void nothing(String v) {
        for (ValueKind k : TestKinds.travelDesk().byKey().values()) {
            assertThat(k.read(v, UTC)).as(k.key()).isEmpty();
            assertThat(k.same(v, v, UTC)).isFalse();
        }
        assertThat(travel("flight").read("A".repeat(ValueKind.MAX_VALUE + 1), UTC)).isEmpty();
        assertThat(travel("flight").read(null, UTC)).isEmpty();
    }
}
