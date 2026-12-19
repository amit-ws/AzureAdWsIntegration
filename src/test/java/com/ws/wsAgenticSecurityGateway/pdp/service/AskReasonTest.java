package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Build order step 20: an ask policy's reason for the person, read, checked and handed to the card. */
class AskReasonTest {

    private static final String HEAD = "forbid(principal, action == Action::\"toolCall\", resource == Tool::\"broker_place_order\");";

    private static String ask(String reason) {
        return "@id(\"orders-need-ok\")\n@outcome(\"approval\")\n@reason(\"" + reason + "\")\n" + HEAD;
    }

    private static List<String> problems(String text) {
        return PolicyReadCheck.check(text, PolicyReadCheck.Names.BUILT_IN).stream().map(PolicyReadCheck.Problem::message).toList();
    }

    @Nested
    @DisplayName("the read check")
    class ReadCheck {

        @Test
        @DisplayName("an ask policy with a plain reason reads as written; dates and hyphenated words are plain")
        void plainReasons() {
            assertThat(problems(ask("Orders need your OK while we review trading limits."))).isEmpty();
            assertThat(problems(ask("Until 2026-12-31, orders over 10 shares need your up-to-date OK!"))).isEmpty();
        }

        @Test
        @DisplayName("a reason only on a policy that asks: refused on a permit and on a plain forbid")
        void onlyOnAsk() {
            assertThat(problems("@id(\"x-one\")\n@reason(\"Orders need your OK.\")\n" + HEAD)).contains(PolicyReadCheck.R27);
            assertThat(problems("@id(\"x-two\")\n@reason(\"Orders need your OK.\")\npermit(principal, action, resource);"))
                    .contains(PolicyReadCheck.R27);
        }

        @Test
        @DisplayName("one reason, not blank, at most 200 characters")
        void shape() {
            assertThat(problems("@id(\"orders-need-ok\")\n@outcome(\"approval\")\n@reason(\"One.\")\n@reason(\"Two.\")\n" + HEAD))
                    .contains(PolicyReadCheck.R28);
            assertThat(problems(ask("   "))).contains(PolicyReadCheck.R29);
            assertThat(problems(ask("a".repeat(201)))).contains(PolicyReadCheck.r30(201));
            assertThat(problems(ask("a".repeat(200)))).isEmpty();
        }

        @Test
        @DisplayName("ids, rule names and policy text are refused, quoting the admin's own word")
        void notPlainWords() {
            assertThat(problems(ask("Needed by 3f2b9c1e-1111-4a2b-9c3d-4e5f6a7b8c9d."))).anyMatch(m -> m.contains("3f2b9c1e-1111"));
            assertThat(problems(ask("Asked by broker_place_order rules."))).contains(PolicyReadCheck.r31("broker_place_order"));
            assertThat(problems(ask("Because intentOffTask is set."))).contains(PolicyReadCheck.r31("intentOffTask"));
            assertThat(problems(ask("Because rootType says so."))).contains(PolicyReadCheck.r31("rootType"));
            assertThat(problems(ask("Set by p11-advisor-sample-data."))).contains(PolicyReadCheck.r31("p11-advisor-sample-data"));
            assertThat(problems(ask("See context.hour first."))).contains(PolicyReadCheck.r31("context.hour"));
            assertThat(problems(ask("Read Agent::advisor first."))).contains(PolicyReadCheck.r31("::"));
            assertThat(problems(ask("Rule { one."))).contains(PolicyReadCheck.r31("{"));
            assertThat(problems(ask("Mail @ops for this."))).contains(PolicyReadCheck.r31("@"));
            assertThat(problems(ask("Ref deadbeef1234cafe."))).contains(PolicyReadCheck.r31("deadbeef1234cafe"));
            assertThat(problems(ask("Asked by orders-need-ok."))).contains(PolicyReadCheck.r31("orders-need-ok"));
            assertThat(problems(ask("Asked by intent-off-task."))).contains(PolicyReadCheck.r31("intent-off-task"));
            assertThat(problems(ask("Unless approvalStatus changes."))).contains(PolicyReadCheck.r31("approvalStatus"));
            assertThat(problems(ask("Our INTENTS and intentions matter; the hour is late."))).isEmpty();
        }

        @Test
        @DisplayName("the words permit and forbid can't be in a reason: the engine reads the effect from the first one")
        void effectWords() {
            assertThat(problems(ask("We permit this only with your OK."))).contains(PolicyReadCheck.R2);
        }
    }

    @Nested
    @DisplayName("the engine")
    class Engine {

        private final CedarPolicyEngine engine = new CedarPolicyEngine();

        private GatewayPolicyEntity policy(String name, String text) {
            return GatewayPolicyEntity.builder().policyName(name).cedarPolicyId(name).policyText(text).enabled(true)
                    .priority(100).build();
        }

        @Test
        @DisplayName("reads an ask policy and its reason; any other policy has neither")
        void reads() {
            assertThat(CedarPolicyEngine.asksThePerson(ask("Orders need your OK."))).isTrue();
            assertThat(CedarPolicyEngine.personReason(ask("Orders need your OK."))).isEqualTo("Orders need your OK.");
            assertThat(CedarPolicyEngine.asksThePerson(HEAD)).isFalse();
            assertThat(CedarPolicyEngine.personReason("@reason(\"Orders need your OK.\")\n" + HEAD)).isNull();
            assertThat(CedarPolicyEngine.asksThePerson("permit(principal, action, resource);")).isFalse();
        }

        @Test
        @DisplayName("the reason of the asking policy, by its id; the decision is unchanged by the reason")
        void reasonFor() {
            engine.reloadPolicies(List.of(policy("allow-all", "permit(principal, action, resource);"),
                    policy("orders-need-ok", ask("Orders need your OK while we review trading limits.")),
                    policy("no-reason", "@id(\"no-reason\")\n@outcome(\"approval\")\n" + HEAD),
                    // Saved past the check (an older row, or written straight to the table): never shown to the person.
                    policy("id-like", "@id(\"id-like\")\n@outcome(\"approval\")\n@reason(\"Asked by p11-advisor-orders.\")\n" + HEAD)));
            PolicyEvaluationRequest req = PolicyEvaluationRequest.builder().agentName("advisor")
                    .action("toolCall").resourceName("broker_place_order").resourceType("TOOL").build();
            req.setActChain(List.of(Map.of("type", "human", "id", "sarah", "verified", true),
                    Map.of("type", "agent", "id", "advisor", "verified", true)));
            req.setCustomAttributes(new HashMap<>());
            PolicyEvaluationResult r = engine.evaluate(req);
            assertThat(r.isApprovalRequired()).isTrue();
            assertThat(r.getMatchedPolicies()).contains("orders-need-ok", "no-reason");
            assertThat(engine.reasonFor(null, "orders-need-ok")).contains("Orders need your OK while we review trading limits.");
            assertThat(engine.reasonFor(null, "no-reason")).isEmpty();
            assertThat(engine.reasonFor(null, "id-like")).isEmpty();
            assertThat(engine.reasonFor(null, "allow-all")).isEmpty();
            assertThat(engine.reasonFor(null, "missing")).isEmpty();
            assertThat(engine.reasonFor(null, null)).isEmpty();
        }
    }
}
