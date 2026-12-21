package com.ws.wsAgenticSecurityGateway.intent.kind;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 78: a door's aliases, the names people use for a value and the one value each means, as an admin
 * approved them. A name becomes a value only through these.
 */
class ValueAliasesTest {

    private static ValueAliases.Alias alias(String kind, String value, String... names) {
        return new ValueAliases.Alias(kind, value, List.of(names));
    }

    private static final ValueAliases FINANCE = ValueAliases.of(List.of(
            alias("company", "GOOGL", "Alphabet", "Google", "Alphabet Inc."),
            alias("company", "KO", "Coca-Cola", "Coke"),
            alias("ticket", "T-0001", "the login ticket")));

    @Test
    @DisplayName("a name is found as people write it: any case, any run of spaces, signs around it, curly apostrophes")
    void namesCompareAsWritten() {
        assertThat(FINANCE.valueOf("company", "Alphabet")).contains("GOOGL");
        assertThat(FINANCE.valueOf("company", "  ALPHABET ")).contains("GOOGL");
        assertThat(FINANCE.valueOf("company", "alphabet   inc")).contains("GOOGL");
        assertThat(FINANCE.valueOf("company", "\"Alphabet Inc.\"")).contains("GOOGL");
        assertThat(FINANCE.valueOf("company", "coca-cola")).contains("KO");
        assertThat(FINANCE.valueOf("company", "Coca Cola")).as("a dash is not a space").isEmpty();
        assertThat(ValueAliases.name("Alphabet’s")).isEqualTo("alphabet's");
    }

    @Test
    @DisplayName("a name typed with a trailing 's is looked up without it; another ending is not cut")
    void possessive() {
        assertThat(FINANCE.valueOf("company", "Alphabet's")).contains("GOOGL");
        assertThat(FINANCE.valueOf("company", "Google’s")).contains("GOOGL");
        assertThat(FINANCE.valueOf("company", "Googles")).isEmpty();
        assertThat(FINANCE.valueOf("company", "Cokes")).isEmpty();
    }

    @Test
    @DisplayName("each value is one of its own names, so it is found in any case")
    void valueIsItsOwnName() {
        assertThat(FINANCE.valueOf("company", "googl")).contains("GOOGL");
        assertThat(FINANCE.valueOf("company", "ko")).contains("KO");
        assertThat(FINANCE.count("company")).as("names and values, each once").isEqualTo(7);
    }

    @Test
    @DisplayName("a name answers only for the kind its alias is for, and a name nobody listed gives nothing")
    void perKind() {
        assertThat(FINANCE.valueOf("ticket", "Alphabet")).isEmpty();
        assertThat(FINANCE.valueOf("ticket", "The Login Ticket")).contains("T-0001");
        assertThat(FINANCE.valueOf("company", "the login ticket")).isEmpty();
        assertThat(FINANCE.valueOf("company", "Cerebras")).isEmpty();
        assertThat(FINANCE.valueOf("company", "")).isEmpty();
        assertThat(FINANCE.valueOf("company", null)).isEmpty();
        assertThat(FINANCE.valueOf(null, "Alphabet")).isEmpty();
        assertThat(ValueAliases.NONE.valueOf("company", "Alphabet")).isEmpty();
    }

    @Test
    @DisplayName("a name two aliases give different values means neither, whatever comes after; the same value twice is fine")
    void clashMeansNeither() {
        ValueAliases a = ValueAliases.of(List.of(
                alias("company", "DAL", "Delta"),
                alias("company", "DLTA", "Delta"),
                alias("company", "DLTX", "Delta"),
                alias("company", "GOOGL", "Google"),
                alias("company", "GOOGL", "google")));
        assertThat(a.valueOf("company", "Delta")).isEmpty();
        assertThat(a.valueOf("company", "DAL")).as("the values themselves still answer").contains("DAL");
        assertThat(a.valueOf("company", "dlta")).contains("DLTA");
        assertThat(a.valueOf("company", "Google")).contains("GOOGL");
        // a value that is another alias's name clashes too
        ValueAliases b = ValueAliases.of(List.of(alias("company", "META", "Facebook"), alias("company", "FB", "Meta")));
        assertThat(b.valueOf("company", "meta")).as("META's own name and FB's name").isEmpty();
    }

    @Test
    @DisplayName("an alias's body reads as its kind, value and names, or as nothing when it isn't one")
    void fromBody() throws Exception {
        ObjectMapper m = new ObjectMapper();
        assertThat(ValueAliases.Alias.of(m.readTree("{\"kind\":\"company\",\"value\":\"V\",\"names\":[\"Visa\"]}")))
                .contains(alias("company", "V", "Visa"));
        assertThat(ValueAliases.Alias.of(m.readTree("{\"kind\":\"company\",\"value\":\"V\"}"))).isEmpty();
        assertThat(ValueAliases.Alias.of(m.readTree("{\"kind\":1,\"value\":\"V\",\"names\":[]}"))).isEmpty();
        assertThat(ValueAliases.Alias.of(null)).isEqualTo(Optional.empty());
    }

    @Test
    @DisplayName("a name is letters or digits first and last, with spaces, dots, ampersands, apostrophes or dashes between")
    void nameShape() {
        for (String ok : List.of("Visa", "Coca-Cola", "AT&T", "Alphabet Inc.", "O'Reilly", "3M", "V")) {
            assertThat(ValueAliases.NAME.matcher(ok).matches()).as(ok).isTrue();
        }
        for (String bad : List.of("", " Visa", "Visa ", "<b>Visa</b>", "Visa\nInc", "-Visa", "a".repeat(61),
                "Visa; drop", "\"Visa\"")) {
            assertThat(ValueAliases.NAME.matcher(bad).matches()).as(bad).isFalse();
        }
        assertThat(ValueAliases.NAME.matcher("a".repeat(60)).matches()).isTrue();
    }

    @Test
    @DisplayName("a door keeps an alias only for a kind of it whose names may be read as values, giving a value written "
            + "as the kind writes it")
    void keptOnlyWhenUsable() throws Exception {
        java.util.Map<String, ValueKind> byKey = TestKinds.finance().byKey();
        com.fasterxml.jackson.databind.ObjectMapper m = new com.fasterxml.jackson.databind.ObjectMapper();
        List<com.fasterxml.jackson.databind.JsonNode> bodies = List.of(
                m.readTree("{\"kind\":\"company\",\"value\":\"GOOGL\",\"names\":[\"Alphabet\"]}"),
                m.readTree("{\"kind\":\"shares\",\"value\":\"10\",\"names\":[\"ten\"]}"),
                m.readTree("{\"kind\":\"company\",\"value\":\"googl\",\"names\":[\"Google\"]}"),
                m.readTree("{\"kind\":\"airline\",\"value\":\"AI\",\"names\":[\"Air India\"]}"),
                m.readTree("{\"kind\":\"company\",\"names\":[\"Nothing\"]}"));
        ValueAliases a = com.ws.wsAgenticSecurityGateway.intent.pack.PackKinds.aliases(byKey, bodies);
        assertThat(a.kinds()).containsExactly("company");
        assertThat(a.valueOf("company", "alphabet")).contains("GOOGL");
        assertThat(a.valueOf("company", "Google")).as("its value isn't written as the kind writes it").isEmpty();
        assertThat(a.valueOf("shares", "ten")).as("names of shares are never read as values").isEmpty();
        assertThat(a.valueOf("airline", "Air India")).as("not a kind of the door").isEmpty();
        assertThat(a.valueOf("company", "Nothing")).isEmpty();
        assertThat(com.ws.wsAgenticSecurityGateway.intent.pack.PackKinds.aliases(java.util.Map.of(), bodies).kinds())
                .isEmpty();
    }
}
