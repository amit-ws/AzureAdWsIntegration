package com.ws.wsAgenticSecurityGateway.intent.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Old rule ids keep reading (build order step 53): a record keeps the id its step was decided by, so every id a rule was
 * ever released under resolves to that rule, through an alias once the rule is renamed.
 */
class IntentRulesAliasTest {

    private static List<String> released() throws IOException {
        try (InputStream in = IntentRulesAliasTest.class.getResourceAsStream("/intent/guard/released-rule-ids.txt")) {
            assertThat(in).as("the list of released rule ids").isNotNull();
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).lines().map(String::strip)
                    .filter(l -> !l.isEmpty() && !l.startsWith("#")).toList();
        }
    }

    @Test
    @DisplayName("every released id still names a rule, and every rule's id is on the released list")
    void releasedIdsResolve() throws IOException {
        List<String> released = released();
        assertThat(released).doesNotHaveDuplicates();
        for (String id : released) {
            assertThat(IntentRules.find(id)).as(id + ": a renamed rule needs an alias in IntentRules.ALIASES")
                    .isPresent();
            assertThat(IntentRules.current(id)).as(id).isIn(IntentRules.ids());
        }
        assertThat(released).as("a new rule's id is added to released-rule-ids.txt when it ships")
                .containsAll(IntentRules.ids());
    }

    @Test
    @DisplayName("an alias leads from an id that is no longer a rule's to one that is; ids now are their own")
    void aliasesLeadToRulesNow() {
        for (Map.Entry<String, String> a : IntentRules.ALIASES.entrySet()) {
            assertThat(IntentRules.ids()).as(a.getKey() + " is a rule's id now, so it can't also be an alias")
                    .doesNotContain(a.getKey());
            assertThat(IntentRules.ids()).as(a.getKey() + " leads to a rule").contains(a.getValue());
            assertThat(IntentRules.isIntentRule(a.getKey())).as(a.getKey()).isTrue();
        }
        for (String id : IntentRules.ids()) {
            assertThat(IntentRules.current(id)).isEqualTo(id);
            assertThat(IntentRules.find(id).orElseThrow().id()).isEqualTo(id);
        }
        assertThat(IntentRules.current(null)).isNull();
        assertThat(IntentRules.current("p-finance-7")).as("an administrator's policy is its own").isEqualTo("p-finance-7");
        assertThat(IntentRules.find("intent-made-up")).isEmpty();
        assertThat(IntentRules.find(null)).isEmpty();
    }
}
