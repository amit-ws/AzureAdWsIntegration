package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyReadCheck.Names;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyReadCheck.Problem;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The save check for policies (engine plan M1, item 7): every policy the gateway runs today reads as written, and each
 * form the engine would skip or read another way is refused with its own message and the part it is about.
 */
class PolicyReadCheckTest {

    private static final Names INTENT = new Names(IntentFacts.names(), Set.of());
    private static final String HEAD = "permit(principal, action, resource)";

    private static List<Problem> check(String text) {
        return PolicyReadCheck.check(text, INTENT);
    }

    private static Problem only(String text) {
        List<Problem> problems = check(text);
        assertThat(problems).as(text).hasSize(1);
        return problems.get(0);
    }

    // ── Texts the gateway runs today ───────────────────────────────────────────────────────────────────────────

    /** The two seeded guardrails, as PolicyService seeds them. */
    static final List<String> GUARDRAILS = List.of(
            "forbid(principal, action, resource) when { context.rootVerified == false };",
            "forbid(principal, action, resource) when { context.actorVerified == false };");

    /** The demo's staging permits and its finance permits (CedarPolicyEngineStagingRulesTest keeps the originals). */
    static final List<String> DEMO = List.of(
            "@id(\"p11-advisor-sample-data\") permit(principal == Agent::\"advisor\", action == Action::\"toolCall\", "
                    + "resource == Tool::\"broker_market_data\") when { context.rootType == \"human\" "
                    + "&& context.rootVerified == true };",
            "@id(\"p11-news-to-broker-send\") permit(principal == Agent::\"news\", action == Action::\"toolCall\", "
                    + "resource == Tool::\"broker_send_report\") when { context.rootType == \"human\" "
                    + "&& context.rootVerified == true };",
            "@id(\"demo-advisor-to-broker\") permit(principal == Agent::\"advisor\", action == Action::\"toolCall\", "
                    + "resource in [Tool::\"broker_place_order\", Tool::\"broker_send_report\"]) when { "
                    + "context.rootType == \"human\" && context.rootVerified == true };",
            "@id(\"fin-advisor-to-av\")\npermit(principal == Agent::\"advisor\", action == Action::\"toolCall\", "
                    + "resource in [Tool::\"alphavantage_GLOBAL_QUOTE\", Tool::\"alphavantage_COMPANY_OVERVIEW\"]);",
            "@id(\"fin-advisor-to-specialists\")\npermit(principal == Agent::\"advisor\", action == "
                    + "Action::\"skillInvocation\", resource in [Skill::\"market-data.quote\", "
                    + "Skill::\"fundamentals.earnings\", Skill::\"news.sentiment\"]);",
            "permit(principal, action, resource);");

    /** Every other accepted form, once. */
    static final List<String> FORMS = List.of(
            "// a comment\n@name(\"office hours\") @id(\"hours\")\npermit(principal is Agent, action in "
                    + "[Action::\"promptGet\", Action::\"resourceRead\"], resource is Prompt) "
                    + "when { (context.hour >= 9) && context.hour < 17 && context.dayOfWeek != \"SUNDAY\" };",
            "@id(\"no-night\") @outcome(\"approval\") forbid(principal, action == Action::\"TOOLCALL\", resource) "
                    + "unless { context.businessHours == true }",
            "forbid(principal, action, resource == Skill::\"a.b\") unless { principal in AgentGroup::\"ops\" } "
                    + "when { resource in Server::\"files\" && principal == Agent::\"x\" && "
                    + "resource == Tool::\"t\" && context.actChainDepth <= 2 && context.minute > -1 };",
            "permit(principal, action, resource) when { principal.roles.contains(\"admin\") && "
                    + "resource.name like \"read_*\" && context.argumentsFlat.contains(\"id=7\") && "
                    + "context.year == 2026 && context.rootId != \"x\" && context.intentSendNotAsked == false };");

    @Test
    @DisplayName("the guardrails, the intent rules, the demo's permits and the open permit read as written")
    void todaysTextsPass() {
        List<String> texts = new ArrayList<>(GUARDRAILS);
        IntentRules.ALL.forEach(r -> texts.add(r.text()));
        texts.addAll(DEMO);
        for (String text : texts) {
            assertThat(check(text)).as(text).isEmpty();
        }
    }

    @Test
    @DisplayName("every accepted form reads the same in the strict reading and the engine's")
    void engineReadingEqualsStrictReading() {
        for (String text : FORMS) {
            assertThat(check(text)).as(text).isEmpty();
            assertThat(CedarPolicyEngine.readForCheck(text)).as(text).isNotNull();
        }
    }

    @Test
    @DisplayName("the gateway's own names: only the built-in names without the intent values")
    void builtInNamesOnly() {
        assertThat(PolicyReadCheck.check("permit(principal, action, resource) when { context.rootType == \"human\" };",
                Names.BUILT_IN)).isEmpty();
        Problem p = PolicyReadCheck.check(
                "permit(principal, action, resource) when { context.intentSendNotAsked == false };",
                Names.BUILT_IN).get(0);
        assertThat(p.part()).isEqualTo("context.intentSendNotAsked");
        assertThat(p.message()).startsWith("The gateway has no value called \"context.intentSendNotAsked\"");
    }

    @Nested
    @DisplayName("refused, with its message and part")
    class Refused {

        @Test
        void moreThanOnePolicy() {
            Problem p = only(HEAD + "; forbid(principal, action, resource);");
            assertThat(p.message()).isEqualTo(PolicyReadCheck.R1);
            assertThat(p.part()).isEqualTo("forbid(principal, action, resource);");
        }

        @Test
        void effectWordBeforeThePolicy() {
            Problem p = only("@id(\"permit-all\") forbid(principal, action, resource);");
            assertThat(p.message()).isEqualTo(PolicyReadCheck.R2);
            assertThat(p.part()).isEqualTo("@id(\"permit-all\")");
            assertThat(only("@name(\"Forbid nights\") permit(principal, action, resource);").message())
                    .isEqualTo(PolicyReadCheck.R2);
        }

        @Test
        void approvalOnlyOnAForbid() {
            assertThat(only("@outcome(\"approval\") " + HEAD + ";").message()).isEqualTo(PolicyReadCheck.R3);
            assertThat(only("@outcome(\"deny\") forbid(principal, action, resource);").message())
                    .isEqualTo(PolicyReadCheck.R4);
        }

        @Test
        void oneIdAndOneMark() {
            assertThat(only("@id(\"a\") @id(\"b\") " + HEAD + ";").message()).isEqualTo(PolicyReadCheck.R5);
            assertThat(only("@outcome(\"approval\") @outcome(\"approval\") forbid(principal, action, resource);")
                    .message()).isEqualTo(PolicyReadCheck.R5);
        }

        @Test
        void headInItsPlaces() {
            assertThat(only("permit(action, principal, resource);").message()).isEqualTo(PolicyReadCheck.R6);
            assertThat(only("permit(principal, action);").message()).isEqualTo(PolicyReadCheck.R6);
            assertThat(only("permit(principal, action, resource, context);").message()).isEqualTo(PolicyReadCheck.R6);
        }

        @Test
        void onlyAgents() {
            Problem p = only("permit(principal == User::\"bob\", action, resource);");
            assertThat(p.message()).isEqualTo(PolicyReadCheck.R7);
            assertThat(p.part()).isEqualTo("principal == User::\"bob\"");
            assertThat(only("permit(principal is User, action, resource);").message()).isEqualTo(PolicyReadCheck.R7);
        }

        @Test
        void groupsAndServersNotInTheHead() {
            assertThat(only("permit(principal in AgentGroup::\"ops\", action, resource);").message())
                    .isEqualTo(PolicyReadCheck.R8);
            assertThat(only("permit(principal, action, resource in Server::\"files\");").message())
                    .isEqualTo(PolicyReadCheck.R8);
            assertThat(only("permit(principal, action, resource == Server::\"files\");").message())
                    .isEqualTo(PolicyReadCheck.R8);
        }

        @Test
        void unknownAction() {
            Problem p = only("permit(principal, action == Action::\"delete\", resource);");
            assertThat(p.part()).isEqualTo("delete");
            assertThat(p.message()).isEqualTo("\"delete\" isn't an action the gateway checks. Use toolCall, "
                    + "skillInvocation, promptGet or resourceRead.");
        }

        @Test
        void unknownResourceKind() {
            Problem p = only("permit(principal, action, resource is Tools);");
            assertThat(p.message()).isEqualTo("A resource can be a Tool, Skill, Prompt or Resource, not \"Tools\".");
            assertThat(only("permit(principal, action, resource == tool::\"x\");").message())
                    .isEqualTo("A resource can be a Tool, Skill, Prompt or Resource, not \"tool\".");
        }

        @Test
        void badLists() {
            assertThat(only("permit(principal, action, resource in []);").message()).isEqualTo(PolicyReadCheck.R11);
            assertThat(only("permit(principal, action, resource in [Tool::\"a\", Skill::\"b\"]);").message())
                    .isEqualTo(PolicyReadCheck.R11);
            assertThat(only("permit(principal, action, resource in [Tool::\"a\",]);").message())
                    .isEqualTo(PolicyReadCheck.R11);
            assertThat(only("permit(principal, action in [Action::\"toolCall\" Action::\"promptGet\"], resource);")
                    .message()).isEqualTo(PolicyReadCheck.R11);
        }

        @Test
        void oneWhenAndOneUnless() {
            assertThat(only(HEAD + " when { context.hour >= 9 } when { context.hour <= 17 };").message())
                    .isEqualTo(PolicyReadCheck.R12);
            assertThat(only("forbid(principal, action, resource) unless { context.hour >= 9 } "
                    + "unless { context.hour <= 17 };").message()).isEqualTo(PolicyReadCheck.R12);
        }

        @Test
        void unlessHoldsOneCondition() {
            assertThat(only("forbid(principal, action, resource) unless { context.hour >= 9 && context.hour <= 17 };")
                    .message()).isEqualTo(PolicyReadCheck.R13);
        }

        @Test
        void emptyBlock() {
            assertThat(only(HEAD + " when { };").message()).isEqualTo(PolicyReadCheck.R14);
        }

        @Test
        void noOrAndNoNot() {
            Problem or = only(HEAD + " when { context.hour >= 9 || context.hour <= 17 };");
            assertThat(or.message()).isEqualTo(PolicyReadCheck.R15);
            Problem not = only(HEAD + " when { !(context.rootVerified == false) };");
            assertThat(not.message()).isEqualTo(PolicyReadCheck.R16);
            assertThat(check(HEAD + " when { context.rootId == \"a||b!\" };")).isEmpty();
        }

        @Test
        void unreadablePartQuoted() {
            Problem p = only(HEAD + " when { context.hour >= 9 garbage };");
            assertThat(p.part()).isEqualTo("garbage");
            assertThat(p.message()).isEqualTo("This part can't be read: \"garbage\". The gateway would skip it, so "
                    + "the policy wouldn't work as written.");
            assertThat(only(HEAD + " when { context.rootType == human };").part())
                    .isEqualTo("context.rootType == human");
            assertThat(only(HEAD + " when { context.hour >= 9 && };").part()).isEqualTo("&&");
            assertThat(only("Here is your policy: " + HEAD + ";").message()).startsWith("This part can't be read");
            assertThat(only(HEAD + " when { context.rootType ==\"human\" } extra;").part()).isEqualTo("extra;");
        }

        @Test
        void spacesWhereTheEngineNeedsThem() {
            assertThat(only(HEAD + " when { context.rootType like\"h*\" };").message())
                    .startsWith("This part can't be read");
            assertThat(only("permit(principal == Agent :: \"a\", action, resource);").message())
                    .startsWith("This part can't be read");
            assertThat(only("permit(principal, action in[Action::\"toolCall\"], resource);").message())
                    .startsWith("This part can't be read");
        }

        @Test
        void wholeNumbersThatFit() {
            assertThat(only(HEAD + " when { context.hour >= 09 };").message()).isEqualTo(PolicyReadCheck.R18);
            assertThat(only(HEAD + " when { context.hour > 99999999999999999999 };").part())
                    .isEqualTo("99999999999999999999");
            assertThat(only(HEAD + " when { context.hour == -0 };").message()).isEqualTo(PolicyReadCheck.R18);
            assertThat(only(HEAD + " when { context.hour > \"9\" };").message())
                    .isEqualTo("Write numbers without quotes: 9, not \"9\".");
            assertThat(only(HEAD + " when { context.hour > \"nine\" };").message()).isEqualTo(PolicyReadCheck.R18);
            assertThat(only(HEAD + " when { context.hour > \"09\" };").message()).isEqualTo(PolicyReadCheck.R18);
            assertThat(only(HEAD + " when { context.hour > \"-0\" };").message()).isEqualTo(PolicyReadCheck.R18);
            assertThat(check(HEAD + " when { context.year > 9223372036854775807 };")).isEmpty();
        }

        @Test
        void emptyQuotes() {
            assertThat(only(HEAD + " when { context.rootType == \"\" };").message()).isEqualTo(PolicyReadCheck.R19);
        }

        @Test
        void bannedCharactersInValues() {
            for (String value : List.of("a//b", "a&&b", "a}b", "a\\b")) {
                Problem p = check(HEAD + " when { context.argumentsFlat like \"" + value + "\" };").get(0);
                assertThat(p.part()).as(value).isEqualTo(value);
                assertThat(p.message()).as(value)
                        .isEqualTo("A quoted value can't contain //, &&, } or \\: \"" + value + "\".");
            }
        }

        @Test
        void lowerCaseWords() {
            assertThat(only("Permit(principal, action, resource);").message()).isEqualTo("Write \"Permit\" in lower case.");
            assertThat(only(HEAD + " When { context.hour >= 9 };").message()).isEqualTo("Write \"When\" in lower case.");
            assertThat(only(HEAD + " when { Context.hour >= 9 };").message())
                    .isEqualTo("Write \"Context\" in lower case.");
            assertThat(only(HEAD + " when { context.rootVerified == TRUE };").message())
                    .isEqualTo("Write \"TRUE\" in lower case.");
        }

        @Test
        void unknownValueWithItsSuggestion() {
            Problem p = only(HEAD + " when { context.intentSendNotAskd == true };");
            assertThat(p.part()).isEqualTo("context.intentSendNotAskd");
            assertThat(p.message()).isEqualTo("The gateway has no value called \"context.intentSendNotAskd\", so no "
                    + "step has it and this condition could never be checked. Did you mean \"context.intentSendNotAsked\"?");
            assertThat(only(HEAD + " when { context.RootType == \"human\" };").message())
                    .endsWith("Did you mean \"context.rootType\"?");
        }

        @Test
        void unknownValueWithoutASuggestion() {
            assertThat(only(HEAD + " when { context.riskScore > 50 };").message())
                    .isEqualTo("The gateway has no value called \"context.riskScore\", so no step has it and this "
                            + "condition could never be checked. To use a value of your own, add it as a custom "
                            + "attribute first.");
        }

        @Test
        void wrongPrefixPointsToTheRightOne() {
            Problem p = only(HEAD + " when { principal.rootType == \"human\" };");
            assertThat(p.message()).isEqualTo("The gateway has no agent detail called \"principal.rootType\", so no "
                    + "step has it and this condition could never be checked. Agent details are name, version, approvalStatus, "
                    + "sessionId, roles, realmRoles, clientRoles and groups. Did you mean \"context.rootType\"?");
            assertThat(only(HEAD + " when { resource.nam == \"x\" };").message())
                    .isEqualTo("The gateway has no resource detail called \"resource.nam\", so no step has it and "
                            + "this condition could never be checked. Resource details are name, serverName, "
                            + "originalName and type. "
                            + "Did you mean \"resource.name\"?");
        }

        @Test
        void likeOnAListDetailRefused() {
            for (String list : List.of("roles", "realmRoles", "clientRoles", "groups")) {
                Problem p = only(HEAD + " when { principal." + list + " like \"*admin*\" };");
                assertThat(p.part()).isEqualTo("principal." + list);
                assertThat(p.message()).isEqualTo("\"principal." + list + "\" is a list, so \"like\" can't be used on "
                        + "it. Use principal." + list + ".contains(\"value\") to check for one item.");
            }
            assertThat(check(HEAD + " when { principal.name like \"adv*\" };")).isEmpty();
        }

        @Test
        void switchedOffAttributeRefused() {
            Names names = new Names(Set.of("riskScore"), Set.of("region"));
            assertThat(PolicyReadCheck.check(HEAD + " when { context.riskScore > 50 };", names)).isEmpty();
            Problem p = PolicyReadCheck.check(HEAD + " when { context.region == \"eu\" };", names).get(0);
            assertThat(p.message()).isEqualTo("The custom attribute \"region\" is switched off, so no step gets its "
                    + "value and this condition could never be checked. Switch it on first.");
        }

        @Test
        void everyNameProblemListed() {
            List<Problem> problems = check(HEAD + " when { context.a == 1 && principal.b == 2 && resource.c == 3 };");
            assertThat(problems).extracting(Problem::part)
                    .containsExactly("context.a", "principal.b", "resource.c");
        }

        @Test
        void engineReadingDiffersRefused() {
            // The engine finds "resource is Skill" inside the agent's quoted name and reads a resource kind from it.
            Problem p = only("permit(principal == Agent::\"resource is Skill\", action, resource);");
            assertThat(p.message()).startsWith("This part can't be read: \"principal == Agent::\"resource is Skill\", "
                    + "action, resource\".").doesNotContain("\\");
        }

        @Test
        void longPartsCut() {
            String name = "x".repeat(120);
            Problem p = only(HEAD + " when { context.rootType == \"human\" " + name + " };");
            assertThat(p.part()).hasSize(83).endsWith("...");
        }

        @Test
        void emptyText() {
            assertThat(only("  ").message()).isEqualTo(PolicyReadCheck.EMPTY);
        }
    }

    @Test
    @DisplayName("the note on test answers names intent values only as whole names")
    void namesAnyOf() {
        assertThat(PolicyReadCheck.namesAnyOf(HEAD + " when { context.intentSendNotAsked == false };",
                IntentFacts.names())).isTrue();
        assertThat(PolicyReadCheck.namesAnyOf(HEAD + " when { context.rootType == \"human\" };",
                IntentFacts.names())).isFalse();
        assertThat(PolicyReadCheck.namesAnyOf("// context.intentSendNotAsked\n" + HEAD + ";",
                IntentFacts.names())).isFalse();
    }
}
