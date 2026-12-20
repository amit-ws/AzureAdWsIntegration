package com.ws.wsAgenticSecurityGateway.intent.wording;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackFile;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackFiles;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackSection;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What people read never shows the gateway's own details (build order step 52): not in a neutral default, not in a
 * shipped config pack, not in the test packs the validator's tests read.
 */
class WordingLintTest {

    @Test
    @DisplayName("each kind of internal detail is found, in plain words for the admin")
    void findsEachKind() {
        Map<String, String> cases = Map.of(
                "ref 3f2b8c1e-9a4d-4c2b-8e7f-1a2b3c4d5e6f", "an internal id",
                "token 0123456789abcdef0123", "an internal id",
                "blocked by intent-off-task", "a rule id",
                "intentOffTask was true", "a fact name",
                "code OPEN_ROOM_USED", "a code name",
                "see docs/features/plan.md", "a file path",
                "see pack.json", "a file path",
                "in ~/config", "a file path");
        cases.forEach((text, problem) -> assertThat(WordingLint.problems(text, null)).as(text).containsExactly(problem));
        assertThat(WordingLint.problems("rule intent-off-task with intentReasonCode ON_TASK", null))
                .containsExactly("a rule id", "a fact name", "a code name");
    }

    @Test
    @DisplayName("plain words pass, numbers, short codes people know and the gateway's own fills included")
    void plainWordsPass() {
        for (String plain : List.of("Confirm this order", "a request can look up at most {limit} companies",
                "your request named TSLA", "the change's quantity (10) differs from your request (5)",
                "This request needs more {calls}. Continue?", "an order for 2024", "deadbeef", "in/out", "A_b",
                "", "Orders over $5,000 need your OK")) {
            assertThat(WordingLint.problems(plain, Set.of("limit", "calls"))).as(plain).isEmpty();
        }
        assertThat(WordingLint.problems(null, Set.of())).isEmpty();
    }

    @Test
    @DisplayName("a fill the gateway doesn't give is named; fills are checked only when the caller asks")
    void fills() {
        assertThat(WordingLint.problems("you asked to {verb}, not {found} {x}", Set.of("found")))
                .containsExactly("a placeholder the gateway doesn't fill in ({verb}, {x})");
        assertThat(WordingLint.problems("you asked to {verb}", null)).isEmpty();
        assertThat(WordingLint.problems("{}", Set.of())).containsExactly("a placeholder the gateway doesn't fill in ({})");
    }

    @Test
    @DisplayName("every neutral default is clean, with the fills the gateway gives it")
    void neutralDefaultsClean() {
        for (WordingKey k : WordingKey.values()) {
            assertThat(WordingLint.problems(k.neutral(), k.allowedFills())).as(k.key()).isEmpty();
            assertThat(WordingLint.problems(k.neutralOne(), k.allowedFills())).as(k.key() + " for one").isEmpty();
        }
        for (ReasonCode c : ReasonCode.values()) {
            assertThat(WordingLint.problems(c.text(), null)).as(c.name()).isEmpty();
        }
    }

    @Test
    @DisplayName("every wording text of every shipped pack, and of the support desk test pack, is clean with its fills")
    void packsClean() throws IOException {
        List<PackFile> packs = new ArrayList<>(new PackFiles().all());
        assertThat(packs).extracting(PackFile::name).contains("finance");
        try (InputStream in = getClass().getResourceAsStream("/intent/testpacks/support-desk/pack.json")) {
            assertThat(in).isNotNull();
            packs.add(PackFile.read(new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)));
        }
        int checked = 0;
        for (PackFile p : packs) {
            for (PackFile.Item i : p.items()) {
                if (i.section() != PackSection.WORDING) {
                    continue;
                }
                WordingKey key = WordingKey.of(i.key()).orElseThrow();
                for (String field : new String[]{"text", "textOne"}) {
                    JsonNode t = i.body().get(field);
                    if (t != null && !t.isNull()) {
                        assertThat(WordingLint.problems(t.asText(), key.allowedFills()))
                                .as(p.name() + "/" + i.key() + "/" + field).isEmpty();
                        checked++;
                    }
                }
            }
        }
        assertThat(checked).as("texts checked").isGreaterThanOrEqualTo(WordingKey.values().length);
    }
}
