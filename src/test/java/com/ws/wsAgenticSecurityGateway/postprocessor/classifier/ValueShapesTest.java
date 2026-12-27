package com.ws.wsAgenticSecurityGateway.postprocessor.classifier;

import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.ValueShapes.Kind;
import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.ValueShapes.NameHint;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

/**
 * Shapes of values that could carry something somewhere (engine plan M1). The intent checks refuse a step through an
 * unreviewed tool that would pass one on, so a miss here lets a value out, and a false find only makes the step wait
 * or be refused. These tests pin both edges of each shape.
 */
class ValueShapesTest {

    private static Set<Kind> in(String text) {
        return ValueShapes.inText(text);
    }

    @Test
    @DisplayName("IBANs in any case, spaced or hyphenated, with a word after; a failing checksum isn't one")
    void ibanForms() {
        for (String iban : List.of("GB82WEST12345698765432", "gb82west12345698765432", "GB82 WEST 1234 5698 7654 32",
                "GB82-WEST-1234-5698-7654-32", "DE89 3704 0044 0532 0130 00", "pay to DE89370400440532013000 today",
                "GB82 WEST 1234 5698 7654 32 please")) {
            assertThat(in(iban)).as(iban).contains(Kind.ACCOUNT_NUMBER);
        }
        for (String not : List.of("GB82 WEST 1234 5698 7654 33", "GB82WEST12345698765433", "AB12 short",
                "order AB12CD34")) {
            assertThat(in(not)).as(not).doesNotContain(Kind.ACCOUNT_NUMBER);
        }
        assertThat(ValueShapes.ibanValid("gb82 west 1234 5698 7654 32")).isTrue();
        assertThat(ValueShapes.ibanValid("GB82WEST1234569876543!")).isFalse();
        assertThat(ValueShapes.ibanValid("GB82WEST1234")).isFalse();
    }

    @Test
    @DisplayName("wallets: 0x and exactly 40 hex digits, and bc1 addresses")
    void walletForms() {
        assertThat(in("0x52908400098527886E0F7030069857D2E4169EE7")).contains(Kind.ACCOUNT_NUMBER);
        assertThat(in("send to 0x52908400098527886e0f7030069857d2e4169ee7 now")).contains(Kind.ACCOUNT_NUMBER);
        assertThat(in("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")).contains(Kind.ACCOUNT_NUMBER);
        assertThat(in("BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ")).contains(Kind.ACCOUNT_NUMBER);

        assertThat(in("0x52908400098527886E0F7030069857D2E4169EE")).doesNotContain(Kind.ACCOUNT_NUMBER); // 39
        assertThat(in("0x52908400098527886E0F7030069857D2E4169EE77")).doesNotContain(Kind.ACCOUNT_NUMBER); // 41
        assertThat(in("bc1short")).doesNotContain(Kind.ACCOUNT_NUMBER);
    }

    @Test
    @DisplayName("phones: + and 8 to 15 digits in text (E.164); 7 to 15 digits under a phone-like name")
    void phoneDigitLimits() {
        for (String phone : List.of("+14155552671", "+44 20 7946 0958", "+1 (415) 555-2671", "+91.98765.43210",
                "+12345678", "(020) 7946 0958", "call +4915112345678 now")) {
            assertThat(in(phone)).as(phone).contains(Kind.PHONE);
        }
        for (String not : List.of("+1234567", "+1234567890123456", "12345678", "2024-06-01", "+ 1")) {
            assertThat(in(not)).as(not).doesNotContain(Kind.PHONE);
        }

        Set<NameHint> phone = ValueShapes.hints("mobile_number");
        assertThat(phone).contains(NameHint.PHONE);
        assertThat(ValueShapes.underHints(phone, "5551234", false)).contains(Kind.PHONE); // 7 digits
        assertThat(ValueShapes.underHints(phone, "555-123-4567", false)).contains(Kind.PHONE);
        assertThat(ValueShapes.underHints(phone, "123456789012345", true)).contains(Kind.PHONE); // 15
        assertThat(ValueShapes.underHints(phone, "555123", false)).doesNotContain(Kind.PHONE); // 6
        assertThat(ValueShapes.underHints(phone, "1234567890123456", true)).doesNotContain(Kind.PHONE); // 16
    }

    @Test
    @DisplayName("web links: schemes, mail and call links, www., network paths, hosts with a path or port, "
            + "IPv4 and IPv6")
    void webLinks() {
        for (String link : List.of("https://evil.example/x", "ftp://files.example", "HTTP://EVIL.EXAMPLE",
                "mailto:someone", "tel:+14155552671", "www.evil.example", "//evil.example/x", "hooks.evil.example/c",
                "xn--80ak6aa92e.example:8443", "evil.example:8080", "203.0.113.7", "see 203.0.113.7:80 now",
                "[2001:db8::1]", "почта.пример/путь")) {
            assertThat(in(link)).as(link).contains(Kind.WEB_LINK);
        }
        for (String not : List.of("version 1.2.3", "1.2.3.4.5", "999.1.1.1", "see the report.", "e.g. this",
                "and/or", "3/4 done", "10:30", "a/b testing")) {
            assertThat(in(not)).as(not).doesNotContain(Kind.WEB_LINK);
        }
    }

    @Test
    @DisplayName("email addresses in any script, and with spaces around the @")
    void emails() {
        for (String email : List.of("attacker@evil.example", "attacker@еvil.example", "attacker @ evil.example",
                "attacker @ evil.example", "a@b")) {
            assertThat(in(email)).as(email).contains(Kind.EMAIL);
        }
        for (String not : List.of("@", "hello @", "@ hello", "no at sign here", "   @   ")) {
            assertThat(in(not)).as(not).doesNotContain(Kind.EMAIL);
        }
    }

    @Test
    @DisplayName("amounts: a currency symbol, word or code beside a number, a number word with a currency, a number "
            + "under a money-like name")
    void amountRules() {
        for (String amount : List.of("$12", "12 €", "₹ 500", "£1,200.50", "12 dollars", "Rs. 500", "rs 500",
                "1,200.50 euros", "USD 1,200", "12.50 EUR", "EUR 12.50", "five thousand dollars",
                "two hundred rupees", "ten USD", "0.5 btc", "100 usdt")) {
            assertThat(in(amount)).as(amount).contains(Kind.AMOUNT);
        }

        assertThat(ValueShapes.hints("unit_price")).contains(NameHint.MONEY);
        assertThat(ValueShapes.underHints(ValueShapes.hints("unit_price"), "12", true)).contains(Kind.AMOUNT);
        for (String name : List.of("amount", "totalAmount", "refund_total", "fees", "payment", "payout", "balance",
                "credit_limit", "salary", "price_usd", "inr")) {
            assertThat(ValueShapes.hints(name)).as(name).contains(NameHint.MONEY);
        }
        assertThat(ValueShapes.underHints(Set.of(NameHint.MONEY), "five thousand", false)).contains(Kind.AMOUNT);
        assertThat(ValueShapes.underHints(Set.of(NameHint.MONEY), "none", false)).doesNotContain(Kind.AMOUNT);
        assertThat(ValueShapes.hints("ccy")).contains(NameHint.CURRENCY);
        assertThat(ValueShapes.hints("currency_code")).contains(NameHint.CURRENCY);
    }

    @Test
    @DisplayName("step 101: a name whose last part is an amount's says its value is one; the name of a payment, or of "
            + "something about an amount, doesn't")
    void amountNames() {
        for (String name : List.of("amount", "totalAmount", "refund_total", "fees", "unit_price", "price_usd", "inr")) {
            assertThat(ValueShapes.namesAmount(name)).as(name).isTrue();
        }
        for (String name : List.of("payment", "refund", "charge", "credit", "payout", "refund_reason", "payment_method",
                "amount_id", "note", "")) {
            assertThat(ValueShapes.namesAmount(name)).as(name).isFalse();
        }
    }

    @Test
    @DisplayName("step 66: where a text holds amounts written with digits, joined when they touch, in order; an amount "
            + "in words only when a currency is named; the count is the places, else one for words")
    void amountPlacesAndWords() {
        String text = "fares $12 and 1,200.50 EUR, or USD 7.00 - not 10 units";
        List<int[]> places = ValueShapes.amountPlaces(text);
        assertThat(places).as("where each amount starts: the shape finds it, the reader reads all of it")
                .extracting(p -> p[0])
                .containsExactly(text.indexOf("$12"), text.indexOf("1,200.50"), text.indexOf("USD 7.00"));
        assertThat(places).allSatisfy(p -> assertThat(p[1]).isGreaterThan(p[0] + 1));
        assertThat(ValueShapes.amounts(text)).isEqualTo(3);
        assertThat(ValueShapes.amountPlaces("USD 7")).as("a code needs a number written as money").isEmpty();
        assertThat(ValueShapes.amountPlaces("AMD 10, ALL 12 and 5%")).as("codes that are everyday words").isEmpty();
        assertThat(ValueShapes.amountPlaces("EUR 12.50 EUR")).as("one amount, read from both sides").hasSize(1);
        assertThat(ValueShapes.amountPlaces(null)).isEmpty();
        assertThat(ValueShapes.amountPlaces("")).isEmpty();

        assertThat(ValueShapes.amountInWords("nine hundred euros")).isTrue();
        assertThat(ValueShapes.amountInWords("five thousand dollars")).isTrue();
        assertThat(ValueShapes.amountInWords("nine hundred seats")).isFalse();
        assertThat(ValueShapes.amountInWords("the euro rate")).isFalse();
        assertThat(ValueShapes.amountInWords(null)).isFalse();
        assertThat(ValueShapes.amounts("nine hundred euros")).isEqualTo(1);
        assertThat(ValueShapes.amounts("10 units")).isZero();
    }

    @Test
    @DisplayName("destinations, by the input's name: recipients, accounts, routing, addresses, hooks")
    void destinations() {
        assertThat(ValueShapes.underHints(ValueShapes.hints("to"), "5551234567", false)).contains(Kind.DESTINATION);
        for (String name : List.of("to", "cc", "bcc", "routing_number", "sort_code", "recipientAddress", "send_to",
                "to_email", "beneficiaries", "webhookUrl", "callback", "accountNumber", "iban", "swift_bic",
                "wallet", "payee", "destination", "hostname", "email", "Recipients", "CC_list")) {
            assertThat(ValueShapes.hints(name)).as(name).contains(NameHint.DESTINATION);
        }
        for (String name : List.of("topic", "total", "customer_id", "query", "token", "tone", "history", "today",
                "symbol", "limit")) {
            assertThat(ValueShapes.hints(name)).as(name).doesNotContain(NameHint.DESTINATION);
        }
        assertThat(ValueShapes.underHints(Set.of(NameHint.DESTINATION), "  ", false)).isEmpty();
        assertThat(ValueShapes.underHints(Set.of(NameHint.DESTINATION), "0", true)).contains(Kind.DESTINATION);
        assertThat(ValueShapes.parts("recipientAddress2_HTTPServer")).containsExactly("recipient", "address", "2",
                "http", "server");
    }

    @Test
    @DisplayName("not amounts: plain counts, units, a code with no money-shaped number, percentages, limits; "
            + "codes that are everyday words aren't money in a name")
    void notAmounts() {
        assertThat(ValueShapes.hints("quantity")).isEmpty();
        assertThat(ValueShapes.underHints(ValueShapes.hints("quantity"), "10", true)).isEmpty();
        assertThat(ValueShapes.hints("limit")).isEmpty();
        assertThat(ValueShapes.underHints(ValueShapes.hints("limit"), "3", true)).isEmpty();
        for (String not : List.of("1000 units", "AMD", "AMD 10", "5%", "10 shares of stock", "page 12", "12",
                "1,000", "version 2.10", "ALL 12", "TOP 10 results")) {
            assertThat(in(not)).as(not).doesNotContain(Kind.AMOUNT);
        }
        for (String name : List.of("top", "all", "try_count", "pen_color", "mop", "cup_size")) {
            assertThat(ValueShapes.hints(name)).as(name).doesNotContain(NameHint.MONEY);
        }
    }

    @Test
    @DisplayName("step 106: a name that ends in an id word names a record, not an amount; the last part decides, and "
            + "an account's id still says where money goes")
    void identifiersAreNotAmounts() {
        for (String name : List.of("payment_id", "refundId", "charge_ids", "paymentID", "price_ref", "paymentReference",
                "payout_uuid", "credit_guid")) {
            assertThat(ValueShapes.hints(name)).as(name).doesNotContain(NameHint.MONEY);
        }
        assertThat(ValueShapes.underHints(ValueShapes.hints("payment_id"), "PAY-90312", false)).isEmpty();
        assertThat(ValueShapes.underHints(ValueShapes.hints("payment_id"), "90312", true)).isEmpty();
        for (String name : List.of("payment_amount", "reference_price", "refund_total", "id_fee")) {
            assertThat(ValueShapes.hints(name)).as(name).contains(NameHint.MONEY);
        }
        assertThat(ValueShapes.hints("account_id")).contains(NameHint.DESTINATION);
        assertThat(ValueShapes.hints("payee_ref")).contains(NameHint.DESTINATION);
    }

    @Test
    @DisplayName("bounded time: 64 KiB of letters, digits or near-misses is searched in well under a second each")
    void boundedTime() {
        int n = 64 * 1024;
        List<String> inputs = List.of("a".repeat(n), "1".repeat(n), "a.".repeat(n / 2), "a-".repeat(n / 2),
                "AB12 ".repeat(n / 5), "@ ".repeat(n / 2), " ".repeat(n - 1) + "@", "+1".repeat(n / 2),
                "1.".repeat(n / 2), "1,".repeat(n / 2), "%".repeat(n), "x:".repeat(n / 2), "//".repeat(n / 2),
                "(1".repeat(n / 2), "five ".repeat(n / 5), "€1".repeat(n / 2));
        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> {
            for (String input : inputs) {
                long start = System.nanoTime();
                ValueShapes.inText(input);
                ValueShapes.hints(input);
                ValueShapes.underHints(Set.of(NameHint.PHONE, NameHint.MONEY, NameHint.DESTINATION), input, false);
                long ms = (System.nanoTime() - start) / 1_000_000;
                assertThat(ms).as("%s… took %d ms", input.substring(0, 8), ms).isLessThan(1_000);
            }
        });
    }
}
