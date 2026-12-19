package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** Build order step 20: the intent values an admin may use in a policy, all of them and only real ones. */
class IntentValueCatalogTest {

    private static final Set<String> KINDS = Set.of("yes/no", "number", "text");

    @Test
    @DisplayName("lists every value the gateway works out, once each, and nothing else")
    void coversEveryValue() {
        List<String> names = IntentValueCatalog.entries().stream().map(IntentValueCatalog.Entry::name).toList();
        assertThat(names).doesNotHaveDuplicates().containsExactlyInAnyOrderElementsOf(IntentFacts.names());
    }

    @Test
    @DisplayName("each value has a kind, a plain meaning and, where it has fixed words, the gateway's own words")
    void eachValueIsDescribed() {
        for (IntentValueCatalog.Entry e : IntentValueCatalog.entries()) {
            assertThat(KINDS).as(e.name()).contains(e.kind());
            assertThat(e.meaning()).as(e.name()).isNotBlank().doesNotContain("—").endsWith(".");
            assertThat(e.toMap()).containsEntry("writeAs", "context." + e.name());
            if (e.kind().equals("yes/no")) {
                assertThat(e.words()).as(e.name()).containsExactly("true", "false");
            }
        }
        assertThat(entry(IntentFacts.TASK_STATUS).words()).containsAll(
                Arrays.stream(TaskCheck.Result.values()).map(Enum::name).toList()).contains(IntentFacts.Values.STATUS_ERROR);
        assertThat(entry(IntentFacts.EFFECT).words()).containsAll(
                Arrays.stream(ToolEffect.values()).map(Enum::name).toList()).contains(IntentFacts.Values.UNKNOWN);
        assertThat(entry(IntentFacts.REASON).words()).isEmpty();
        assertThat(IntentValueCatalog.HOW_TO).contains("context.").doesNotContain("—");
    }

    private static IntentValueCatalog.Entry entry(String name) {
        return IntentValueCatalog.entries().stream().filter(e -> e.name().equals(name)).findFirst().orElseThrow();
    }
}
