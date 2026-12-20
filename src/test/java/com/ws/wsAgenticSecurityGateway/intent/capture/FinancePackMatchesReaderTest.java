package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 45: the finance config pack carries exactly what the gateway reads requests with today. Until the
 * engine plan moves each part onto the pack (kinds and limits in M8, the request form in M12), the gateway keeps using
 * its built-in values, so the two must never drift apart: a change to either fails here.
 */
class FinancePackMatchesReaderTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    static JsonNode item(String section, String key) throws IOException {
        try (InputStream in = new ClassPathResource("intent/packs/finance/pack.json").getInputStream()) {
            for (JsonNode i : JSON.readTree(in).path("items")) {
                if (i.path("section").asText().equals(section) && i.path("key").asText().equals(key)) {
                    return i.path("body");
                }
            }
        }
        throw new IllegalArgumentException(section + " " + key);
    }

    static Set<String> words(JsonNode list) {
        Set<String> out = new HashSet<>();
        list.forEach(n -> out.add(n.asText()));
        return out;
    }

    /** The one company shape the gateway had built in before kinds came from the config pack (step 61). */
    private static final Pattern BUILT_IN_BEFORE = Pattern.compile("^[A-Z][A-Z0-9]{0,9}([.-][A-Z0-9]{1,4}){0,2}$");

    @Test
    @DisplayName("Its kinds: the company shape, the number of shares, the person's own words for themself")
    void kinds() throws IOException {
        assertThat(item("KIND", "company").path("capitals").asBoolean()).isTrue();
        assertThat(item("KIND", "company").path("nameMayBeRead").asBoolean())
                .as("a company's name may be written for its code, so the reader keeps only codes in capitals")
                .isTrue();
        assertThat(item("KIND", "shares").path("digitsBeforePointMost").asInt()).isEqualTo(9);
        assertThat(words(item("KIND", "email-address").path("selfWords"))).containsExactlyInAnyOrder("me", "myself");
    }

    @Test
    @DisplayName("Version 5's company kind takes every code the old built-in shape took, and exchange codes that "
            + "start with digits")
    void companyCodes() {
        ValueKind company = TestKinds.kind(TestKinds.FINANCE, "company");
        for (String code : List.of("MSFT", "A", "BRK.B", "BRK-B", "RDS-A", "ABCDEFGHIJ", "X1.Y2-Z3", "VOD.L",
                "SHOP.TO", "7203.T", "0700.HK", "500325.BSE", "005930.KS", "1.T")) {
            assertThat(company.readAsWritten(code, ZoneOffset.UTC)).as(code).isPresent();
        }
        for (String code : List.of("MSFT", "BRK.B", "RDS-A", "ABCDEFGHIJ", "X1.Y2-Z3")) {
            assertThat(BUILT_IN_BEFORE.matcher(code).matches()).as("taken before: " + code).isTrue();
        }
        for (String notCode : List.of("Microsoft", "msft", "ABCDEFGHIJK", "-MSFT", "MSFT.", "1234567.T", "7203",
                "7203.TOKYO", "7203.t", "BRK.B.C.D", "")) {
            assertThat(company.readAsWritten(notCode, ZoneOffset.UTC)).as(notCode).isEmpty();
        }
        assertThat(company.read("msft", ZoneOffset.UTC)).as("a step's value is read in capitals")
                .map(ValueKind.Read::key).contains("MSFT");
        assertThat(company.same("7203.t", "7203.T", ZoneOffset.UTC)).isTrue();
    }

    @Test
    @DisplayName("Its buy and sell words are the reader's")
    void directions() throws IOException {
        JsonNode d = item("ACTION", "order").path("directions");
        assertThat(words(d.path("BUY"))).isEqualTo(CaptureValidator.BUY_CUES);
        assertThat(words(d.path("SELL"))).isEqualTo(CaptureValidator.SELL_CUES);
    }

    @Test
    @DisplayName("Its send words are exactly the ones the reader counts as asking for a send")
    void sendWords() throws IOException {
        Set<String> pack = words(item("ACTION", "send").path("words"));
        assertThat(pack).hasSize(20).allSatisfy(w -> assertThat(CaptureValidator.SEND_WORD.matcher(w).matches())
                .as(w).isTrue());
        // Every word the reader's pattern takes: each alternative with each of its endings.
        Set<String> reader = new HashSet<>();
        for (String stem : List.of("email", "e-mail", "mail")) {
            for (String end : List.of("", "s", "ed", "ing")) {
                reader.add(stem + end);
            }
        }
        reader.addAll(List.of("send", "sends", "sending", "sent", "forward", "forwards", "forwarded", "forwarding"));
        reader.forEach(w -> assertThat(CaptureValidator.SEND_WORD.matcher(w).matches()).as(w).isTrue());
        assertThat(pack).isEqualTo(reader);
        for (String not : List.of("sender", "mailbox", "forwarder", "sendings", "emailer")) {
            assertThat(CaptureValidator.SEND_WORD.matcher(not).matches()).as(not).isFalse();
        }
        for (String phrase : words(item("ACTION", "send").path("notWords"))) {
            assertThat(CaptureValidator.SEND_WORD.matcher(phrase).find()).as(phrase).isFalse();
        }
    }

    @Test
    @DisplayName("Its words that open a request are exactly the reader's comparison words")
    void openWords() throws IOException {
        JsonNode form = item("FORM", "research");
        Set<String> open = words(form.path("openWords"));
        open.forEach(w -> assertThat(CaptureValidator.COMPARISON_WORD.matcher(w).matches()).as(w).isTrue());
        Set<String> reader = new HashSet<>(List.of("versus", "vs", "compare", "compares", "compared", "comparing",
                "comparison", "comparisons", "rival", "rivals", "competitor", "competitors", "competition", "peer",
                "peers", "stack up", "stacks up", "stacked up", "stacking up"));
        assertThat(open).isEqualTo(reader);
        assertThat(form.path("openPhrases")).hasSize(1);
        JsonNode phrase = form.path("openPhrases").get(0);
        assertThat(phrase.path("first").asText()).isEqualTo("other");
        assertThat(phrase.path("wordsBetweenMost").asInt()).isEqualTo(2);
        for (String last : words(phrase.path("last"))) {
            assertThat(CaptureValidator.COMPARISON_WORD.matcher("other " + last).matches()).as(last).isTrue();
            assertThat(CaptureValidator.COMPARISON_WORD.matcher("other big red " + last).matches()).as(last).isTrue();
            assertThat(CaptureValidator.COMPARISON_WORD.matcher("other big red old " + last).matches()).as(last)
                    .isFalse();
        }
        assertThat(words(phrase.path("last"))).containsExactlyInAnyOrder("makers", "manufacturers", "companies",
                "firms", "stocks", "players", "brands", "names");
        // And nothing else opens a request: the pattern's own alternatives, counted.
        Matcher m = Pattern.compile("\\(\\?:(.*)\\)\\(\\?!").matcher(CaptureValidator.COMPARISON_WORD.pattern());
        assertThat(m.find()).isTrue();
    }

    @Test
    @DisplayName("Its limits and waits are the gateway's own defaults, in the code and in the settings file")
    void limits() throws IOException {
        IntentProperties p = new IntentProperties();
        assertThat(item("LIMIT", "named-most").path("value").asInt()).isEqualTo(p.getCapture().getMaxTargets());
        assertThat(item("LIMIT", "open-room").path("value").asInt()).isEqualTo(p.getOpenTargetLimit());
        assertThat(item("LIMIT", "calls-per-value").path("value").asInt()).isEqualTo(p.getPerTargetCalls());
        assertThat(item("LIMIT", "calls-per-request").path("value").asInt()).isEqualTo(p.getMaxCalls());
        assertThat(minutes(item("LIMIT", "read-request-lifetime"))).isEqualTo(p.getReadTaskTtl());
        assertThat(minutes(item("LIMIT", "change-request-lifetime"))).isEqualTo(p.getWriteTaskTtl());
        assertThat(Duration.ofMinutes(item("APPROVAL", "order").path("waitMinutes").asInt()))
                .isEqualTo(p.getApprovalTtl());
        assertThat(Duration.ofMinutes(item("APPROVAL", "send").path("waitMinutes").asInt()))
                .isEqualTo(p.getApprovalTtl());

        String yml = Files.readString(Path.of("src/main/resources/application.yml"), StandardCharsets.UTF_8);
        assertThat(setting(yml, "open-target-limit")).isEqualTo(String.valueOf(p.getOpenTargetLimit()));
        assertThat(setting(yml, "per-target-calls")).isEqualTo(String.valueOf(p.getPerTargetCalls()));
        assertThat(setting(yml, "max-calls")).isEqualTo(String.valueOf(p.getMaxCalls()));
        assertThat(setting(yml, "approval-ttl")).isEqualTo(p.getApprovalTtl().toMinutes() + "m");
    }

    private static Duration minutes(JsonNode limit) {
        assertThat(limit.path("unit").asText()).isEqualTo("minutes");
        return Duration.ofMinutes(limit.path("value").asInt());
    }

    /** A setting's default in the settings file: the value after the colon in {@code key: ${VAR:value}}. */
    private static String setting(String yml, String key) {
        Matcher m = Pattern.compile("(?m)^\\s+" + Pattern.quote(key) + ":\\s*\\$\\{[A-Z_]+:([^}]*)}").matcher(yml);
        List<String> found = new ArrayList<>();
        while (m.find()) {
            found.add(m.group(1));
        }
        assertThat(found).as(key).hasSize(1);
        return found.get(0);
    }
}
