package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentValueNames;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyDto;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyReadCheck.Names;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyReadCheck.Problem;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Policy values checked when saved (engine plan step 47, M6): a policy names only values the gateway can give a step,
 * and compares each one the way its kind allows, so no condition is written that could never be checked or could
 * never be true. The built-in values come from the policy schema; the request values and custom values bring their
 * own kinds.
 */
class PolicyKindCheckTest {

    private static final String HEAD = "permit(principal, action, resource)";

    /** The request values as the gateway gives them, and three custom values: a number, a yes/no and a text. */
    private static final Names NAMES = names();

    private static Names names() {
        Set<String> context = new HashSet<>(IntentFacts.names());
        context.addAll(Set.of("riskScore", "vip", "region"));
        Map<String, PolicyValueType> types = new HashMap<>(new IntentValueNames().types());
        types.put("riskScore", PolicyValueType.NUMBER);
        types.put("vip", PolicyValueType.YES_NO);
        types.put("region", PolicyValueType.TEXT);
        return new Names(context, Set.of(), types);
    }

    private static List<Problem> check(String condition) {
        return PolicyReadCheck.check(HEAD + " when { " + condition + " };", NAMES);
    }

    private static String refused(String condition) {
        List<Problem> problems = check(condition);
        assertThat(problems).as(condition).hasSize(1);
        assertThat(problems.get(0).part()).as(condition).isEqualTo(condition);
        return problems.get(0).message();
    }

    private static void fine(String... conditions) {
        for (String c : conditions) {
            assertThat(check(c)).as(c).isEmpty();
        }
    }

    @Test
    @DisplayName("a yes/no value is compared with == or != and true or false, without quotes")
    void yesNo() {
        fine("context.businessHours == true", "context.rootVerified != false", "context.intentOffTask == true",
                "context.vip == false");
        assertThat(refused("context.businessHours == \"true\"")).isEqualTo("\"context.businessHours\" is a yes/no "
                + "value. Compare it with == or != and true or false, without quotes.");
        assertThat(refused("context.intentOffTask > 0")).startsWith("\"context.intentOffTask\" is a yes/no value.");
        assertThat(refused("context.vip == 1")).startsWith("\"context.vip\" is a yes/no value.");
    }

    @Test
    @DisplayName("a number is compared with a number, and never with one outside its range")
    void numbers() {
        fine("context.hour >= 9", "context.hour < 18", "context.minute == 0", "context.intentStepsUsed > 20",
                "context.riskScore > 50", "context.year == 2026", "context.actChainDepth <= 3",
                "context.hour <= 23", "context.hour > 0");
        assertThat(refused("context.hour == \"9\"")).isEqualTo("\"context.hour\" is a number. Compare it with a "
                + "number without quotes, using ==, !=, >, >=, < or <=.");
        assertThat(refused("context.hour == true")).startsWith("\"context.hour\" is a number.");
        assertThat(refused("context.riskScore like \"5*\"")).startsWith("\"context.riskScore\" is a number.");
        assertThat(refused("context.hour > 23")).isEqualTo("\"context.hour\" runs from 0 to 23, so this condition "
                + "would always count as false.");
        assertThat(refused("context.hour == 24")).startsWith("\"context.hour\" runs from 0 to 23");
        assertThat(refused("context.hour < 0")).startsWith("\"context.hour\" runs from 0 to 23");
        assertThat(refused("context.minute >= 60")).startsWith("\"context.minute\" runs from 0 to 59");
        assertThat(refused("context.hour > 9223372036854775807")).startsWith("\"context.hour\" runs from 0 to 23");
        assertThat(refused("context.intentStepsUsed < 0")).isEqualTo("\"context.intentStepsUsed\" is always 0 or "
                + "more, so this condition would always count as false.");
        assertThat(refused("context.actChainDepth < 1")).startsWith("\"context.actChainDepth\" is always 1 or more");
    }

    @Test
    @DisplayName("a value with fixed words is compared with one of them, and a near miss gets a suggestion")
    void words() {
        fine("context.dayOfWeek == \"MONDAY\"", "context.dayOfWeek like \"SAT*\"", "context.rootType == \"human\"",
                "context.intentEffect == \"READ\"", "context.intentEffect != \"SEND\"",
                "context.month.contains(\"JUN\")");
        assertThat(refused("context.dayOfWeek == \"monday\"")).isEqualTo("\"context.dayOfWeek\" is never \"monday\": "
                + "it is one of MONDAY, TUESDAY, WEDNESDAY, THURSDAY, FRIDAY, SATURDAY, SUNDAY. So this condition "
                + "would always count as false. Did you mean \"MONDAY\"?");
        assertThat(refused("context.dayOfWeek != \"monday\"")).contains("So this condition would always count as "
                + "true.");
        assertThat(refused("context.rootType == \"humna\"")).endsWith("Did you mean \"human\"?");
        assertThat(refused("context.intentEffect == \"DELETE_ALL\"")).doesNotContain("Did you mean");
        assertThat(refused("context.dayOfWeek > 3")).isEqualTo("\"context.dayOfWeek\" is one of these words: MONDAY, "
                + "TUESDAY, WEDNESDAY, THURSDAY, FRIDAY, SATURDAY, SUNDAY. Compare it with == or != and one of them in "
                + "quotes, like context.dayOfWeek == \"MONDAY\".");
        assertThat(refused("context.dayOfWeek == 3")).startsWith("\"context.dayOfWeek\" is one of these words");
        assertThat(refused("context.dayOfWeek like \"X*\"")).isEqualTo("\"context.dayOfWeek\" is one of MONDAY, "
                + "TUESDAY, WEDNESDAY, THURSDAY, FRIDAY, SATURDAY, SUNDAY, and \"X*\" fits none of them, so this "
                + "condition would always count as false.");
        assertThat(refused("context.month.contains(\"XYZ\")")).contains("fits none of them");
    }

    @Test
    @DisplayName("text is quoted; a list is checked for one item with .contains")
    void textAndLists() {
        fine("context.sourceIp == \"10.0.0.5\"", "context.sourceIp like \"10.*\"", "context.argumentsFlat.contains(\"x\")",
                "context.region == \"eu\"", "principal.name == \"advisor\"", "resource.serverName like \"alpha*\"",
                "principal.groups.contains(\"ops\")");
        assertThat(refused("context.sourceIp == 10")).isEqualTo("\"context.sourceIp\" is text. Put the value in "
                + "quotes and compare it with ==, !=, like or .contains.");
        assertThat(refused("context.region > 3")).startsWith("\"context.region\" is text.");
        assertThat(refused("principal.version == true")).startsWith("\"principal.version\" is text.");
        assertThat(refused("principal.roles == \"admin\"")).isEqualTo("\"principal.roles\" is a list, so it can't "
                + "be compared with == or !=. Use principal.roles.contains(\"value\") to check for one item.");
    }

    @Test
    @DisplayName("a value refused on its own is reported once, not again for its kind")
    void oneProblemPerValue() {
        assertThat(check("context.hour == -0")).extracting(Problem::message).containsExactly(PolicyReadCheck.R18);
        assertThat(check("context.rootType == \"\"")).extracting(Problem::message).containsExactly(PolicyReadCheck.R19);
        assertThat(check("context.hour > 99999999999999999999")).extracting(Problem::message)
                .containsExactly(PolicyReadCheck.R18);
    }

    @Test
    @DisplayName("every policy the gateway runs today, and its own rules, pass the kind check")
    void todaysPoliciesPass() {
        for (String text : PolicyReadCheckTest.GUARDRAILS) {
            assertThat(PolicyReadCheck.check(text, NAMES)).as(text).isEmpty();
        }
        for (String text : PolicyReadCheckTest.DEMO) {
            assertThat(PolicyReadCheck.check(text, NAMES)).as(text).isEmpty();
        }
        for (IntentRules.Rule r : IntentRules.ALL) {
            assertThat(PolicyReadCheck.check(r.text(), NAMES)).as(r.id()).isEmpty();
        }
    }

    @Test
    @DisplayName("a value without a kind (an older source) is read by name only")
    void noKindNoCheck() {
        Names untyped = new Names(Set.of("legacy"), Set.of());
        assertThat(PolicyReadCheck.check(HEAD + " when { context.legacy == true };", untyped)).isEmpty();
        assertThat(PolicyReadCheck.check(HEAD + " when { context.legacy > 3 };", untyped)).isEmpty();
    }

    // ── At save ─────────────────────────────────────────────────────────────────────────────────────────────

    private final GatewayPolicyRepository repository = mock(GatewayPolicyRepository.class);
    private final CedarPolicyEngine engine = new CedarPolicyEngine();

    private PolicyService service() {
        PolicyService service = new PolicyService(repository, engine, mock(GatewayAuditService.class), false);
        service.setSystemRules(new IntentRuleSet(engine));
        service.setPolicyValueNames(List.of(new IntentValueNames()));
        when(repository.save(any(GatewayPolicyEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        when(repository.findByPolicyNameAndWsTenantName(anyString(), anyString())).thenReturn(Optional.empty());
        when(repository.findByCedarPolicyIdAndWsTenantName(anyString(), anyString())).thenReturn(Optional.empty());
        TenantContext.set("kind.tenant");
        return service;
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    private static PolicyDto dto(String name, String text) {
        PolicyDto dto = new PolicyDto();
        dto.setPolicyName(name);
        dto.setPolicyText(text);
        return dto;
    }

    @Test
    @DisplayName("a policy naming an unknown value is refused at save with a plain reason, and nothing is stored")
    void unknownValueRefusedAtSave() {
        PolicyService service = service();
        PolicyService.PolicyCreationResult r = service.createPolicy(dto("unknown-value",
                "forbid(principal, action, resource) when { context.intentOfTask == true };"));
        assertThat(r.success()).isFalse();
        assertThat(r.error()).isEqualTo("The gateway has no value called \"context.intentOfTask\", so no step has it "
                + "and this condition could never be checked. Did you mean \"context.intentOffTask\"?");
        verify(repository, never()).save(any(GatewayPolicyEntity.class));
    }

    @Test
    @DisplayName("a policy comparing a request value the wrong way is refused at save; a right one is saved")
    void wrongKindRefusedAtSave() {
        PolicyService service = service();
        PolicyService.PolicyCreationResult wrong = service.createPolicy(dto("wrong-kind",
                "forbid(principal, action, resource) when { context.intentStepsUsed > \"20\" };"));
        assertThat(wrong.success()).isFalse();
        assertThat(wrong.error()).isEqualTo("Write numbers without quotes: 20, not \"20\".");
        PolicyService.PolicyCreationResult words = service.createPolicy(dto("wrong-word",
                "forbid(principal, action, resource) when { context.intentEffect == \"read\" };"));
        assertThat(words.success()).isFalse();
        assertThat(words.error()).endsWith("Did you mean \"READ\"?");
        verify(repository, never()).save(any(GatewayPolicyEntity.class));

        PolicyService.PolicyCreationResult right = service.createPolicy(dto("long-request",
                "forbid(principal, action, resource) when { context.intentStepsUsed > 20 };"));
        assertThat(right.success()).as(right.error()).isTrue();
    }

    @Test
    @DisplayName("the lint still warns about a forbid-with-unless")
    void lintStillWorks() {
        assertThat(engine.getSemanticWarnings("forbid(principal, action, resource) unless { context.hour >= 9 };"))
                .startsWith("This is a forbid-with-unless policy.");
        assertThat(engine.getSemanticWarnings("permit(principal, action, resource) when { context.hour >= 9 };"))
                .isNull();
    }
}
