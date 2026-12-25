package com.ws.wsAgenticSecurityGateway.intent.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What each of the gateway's own rules says beyond its decision (build order step 79), which the holds read from the
 * rules instead of keeping their own lists: which facts refuse for good, the gate, each ask rule's card and its place.
 */
class IntentRulesSettingsTest {

    private static Map<String, Object> facts(Object... pairs) {
        Map<String, Object> f = new HashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            f.put((String) pairs[i], pairs[i + 1]);
        }
        return f;
    }

    @Nested
    @DisplayName("refusing for good")
    class Refusing {

        @Test
        @DisplayName("each blocking rule's fact alone refuses, by that rule, with the code it always had")
        void eachBlockingRule() {
            List<IntentRules.Rule> blocking = IntentRules.ALL.stream()
                    .filter(r -> r.kind() == IntentRules.Kind.DENY).toList();
            assertThat(blocking).extracting(IntentRules.Rule::blockCode).containsExactly("WORDS_WRONG_PLACE",
                    "SEND_NOT_ASKED", "OFF_TASK", "LOOP", "HANDOVER", "UNLABELLED_VALUE", "INPUT_NOT_ALLOWED",
                    "OVER_LIMIT");
            for (IntentRules.Rule r : blocking) {
                assertThat(IntentRules.refusing(facts(r.fact(), true))).contains(r);
                assertThat(IntentRules.refusing(facts(r.fact(), false))).isEmpty();
                assertThat(IntentRules.refusing(facts(r.fact(), "true"))).as("only a real true").isEmpty();
            }
        }

        @Test
        @DisplayName("with several, the first in the rules' order; asks and the gate never refuse")
        void order() {
            assertThat(IntentRules.refusing(facts(IntentFacts.HANDOVER, true, IntentFacts.OFF_TASK, true,
                    IntentFacts.UNLABELLED_VALUE, true))).map(IntentRules.Rule::id).contains(IntentRules.OFF_TASK);
            assertThat(IntentRules.refusing(facts(IntentFacts.UNLABELLED_VALUE, true, IntentFacts.WORDS_WRONG_PLACE,
                    true))).map(IntentRules.Rule::id).contains(IntentRules.WORDS_WRONG_PLACE);
            Map<String, Object> asks = new HashMap<>();
            IntentRules.ALL.stream().filter(r -> r.kind() != IntentRules.Kind.DENY).forEach(r -> asks.put(r.fact(),
                    true));
            assertThat(IntentRules.refusing(asks)).isEmpty();
            assertThat(IntentRules.refusing(null)).isEmpty();
        }

        @Test
        @DisplayName("the gate is shut unless the request checked out")
        void gate() {
            assertThat(IntentRules.gateShut(facts(IntentFacts.TASK_VALID, true))).isFalse();
            assertThat(IntentRules.gateShut(facts(IntentFacts.TASK_VALID, false))).isTrue();
            assertThat(IntentRules.gateShut(facts())).isTrue();
            assertThat(IntentRules.gateShut(null)).isTrue();
        }
    }

    @Nested
    @DisplayName("the cards")
    class Cards {

        @Test
        @DisplayName("each ask rule's fact alone asks with that rule's card; the call budget adds no card")
        void eachAskRule() {
            assertThat(IntentRules.cards(facts(IntentFacts.UNLABELLED, true), false))
                    .containsExactly(HoldCard.UNLABELLED);
            assertThat(IntentRules.cards(facts(IntentFacts.QUESTION_OR_CONDITION, true), false))
                    .containsExactly(HoldCard.QUESTION);
            assertThat(IntentRules.cards(facts(IntentFacts.CHANGE_IN_READ_ONLY, true), false))
                    .containsExactly(HoldCard.CHANGE_IN_RESEARCH);
            assertThat(IntentRules.cards(facts(IntentFacts.CHANGE_NOT_CONFIRMED, true), false))
                    .containsExactly(HoldCard.CHANGE_NOT_CONFIRMED);
            assertThat(IntentRules.cards(facts(IntentFacts.ANY_SEND, true), false)).containsExactly(HoldCard.SEND);
            assertThat(IntentRules.cards(facts(IntentFacts.ADD_OFFERED, true), false)).containsExactly(HoldCard.ADD);
            assertThat(IntentRules.cards(facts(IntentFacts.BUDGET_REACHED, true), false)).isEmpty();
            for (IntentRules.Rule r : IntentRules.ALL) {
                if (r.card() != null) {
                    assertThat(IntentRules.cards(facts(r.fact(), true), false)).as(r.id())
                            .containsExactly(r.card().card());
                }
            }
        }

        @Test
        @DisplayName("a changed tool and a condition pick the other card")
        void otherCards() {
            assertThat(IntentRules.cards(facts(IntentFacts.UNLABELLED, true, IntentFacts.TOOL_CHANGED, true), false))
                    .containsExactly(HoldCard.CHANGED_TOOL);
            assertThat(IntentRules.cards(facts(IntentFacts.UNLABELLED, true, IntentFacts.TOOL_CHANGED, false), false))
                    .containsExactly(HoldCard.UNLABELLED);
            assertThat(IntentRules.cards(facts(IntentFacts.QUESTION_OR_CONDITION, true, IntentFacts.STEP_MOOD,
                    Clause.Mood.CONDITION.name()), false)).containsExactly(HoldCard.CONDITION);
            assertThat(IntentRules.cards(facts(IntentFacts.QUESTION_OR_CONDITION, true, IntentFacts.STEP_MOOD,
                    Clause.Mood.QUESTION.name()), false)).containsExactly(HoldCard.QUESTION);
            assertThat(IntentRules.cards(facts(IntentFacts.TOOL_CHANGED, true), false)).as("a changed tool alone")
                    .isEmpty();
        }

        @Test
        @DisplayName("in card order, with the policy card after every exact reason and before values to add")
        void order() {
            Map<String, Object> all = facts(IntentFacts.ADD_OFFERED, true, IntentFacts.ANY_SEND, true,
                    IntentFacts.CHANGE_NOT_CONFIRMED, true, IntentFacts.CHANGE_IN_READ_ONLY, true,
                    IntentFacts.QUESTION_OR_CONDITION, true, IntentFacts.UNLABELLED, true,
                    IntentFacts.BUDGET_REACHED, true);
            assertThat(IntentRules.cards(all, true)).containsExactly(HoldCard.UNLABELLED, HoldCard.QUESTION,
                    HoldCard.CHANGE_IN_RESEARCH, HoldCard.CHANGE_NOT_CONFIRMED, HoldCard.SEND, HoldCard.POLICY,
                    HoldCard.ADD);
            assertThat(IntentRules.cards(all, false)).containsExactly(HoldCard.UNLABELLED, HoldCard.QUESTION,
                    HoldCard.CHANGE_IN_RESEARCH, HoldCard.CHANGE_NOT_CONFIRMED, HoldCard.SEND, HoldCard.ADD);
            assertThat(IntentRules.cards(facts(IntentFacts.ADD_OFFERED, true), true))
                    .containsExactly(HoldCard.POLICY, HoldCard.ADD);
            assertThat(IntentRules.cards(facts(IntentFacts.ANY_SEND, true), true))
                    .containsExactly(HoldCard.SEND, HoldCard.POLICY);
            assertThat(IntentRules.cards(facts(), true)).containsExactly(HoldCard.POLICY);
            assertThat(IntentRules.cards(null, true)).containsExactly(HoldCard.POLICY);
            assertThat(IntentRules.cards(null, false)).isEmpty();
        }

        @Test
        @DisplayName("build order step 113: what the request itself asked of a step, strongest first, for a card another "
                + "reason leads")
        void onlyAsked() {
            assertThat(IntentRules.onlyAsked()).containsExactly(HoldCard.CONDITION, HoldCard.QUESTION,
                    HoldCard.CHANGE_IN_RESEARCH);
        }
    }
}
