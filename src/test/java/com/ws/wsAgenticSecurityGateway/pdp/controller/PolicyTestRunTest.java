package com.ws.wsAgenticSecurityGateway.pdp.controller;

import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentValueNames;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.CustomAttributeService;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyActivityService;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyLlmService;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyService;
import com.ws.wsAgenticSecurityGateway.pdp.service.SampleRequestValues;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Test runs show the intent rules (engine plan step 47, M6). With a person's request, a test step is decided as a step
 * in On: the request is read as its app reads a person's message, and the answer lists every intent rule with its
 * title, what it does and how it answered, what the request was read as, and each policy that couldn't be checked.
 * Without one, the run decides as Off does and says how to see the rules. The check says when it can't try a policy.
 */
class PolicyTestRunTest {

    private static final String TENANT = "amitdev.local";
    private static final String PERMIT_QUOTE = "@id(\"fin-advisor-to-av\")\npermit(principal == Agent::\"advisor\", "
            + "action == Action::\"toolCall\", resource == Tool::\"alphavantage_GLOBAL_QUOTE\");";
    private static final String LONG_REQUEST = "@id(\"long-request\")\nforbid(principal, action, resource) "
            + "when { context.intentStepsUsed > 20 };";
    private static final Map<String, Object> SUMMARY = Map.of("kind", "research", "companies", List.of("MSFT"));

    private final GatewayPolicyRepository repository = mock(GatewayPolicyRepository.class);
    private final CedarPolicyEngine engine = new CedarPolicyEngine();
    private final CustomAttributeService attributes = mock(CustomAttributeService.class);
    private final AtomicReference<PolicyEvaluationRequest> sampled = new AtomicReference<>();
    private final AtomicReference<String> sampledDoor = new AtomicReference<>();
    private Map<String, Object> sampleValues;
    private PolicyService service;
    private PolicyController controller;

    @BeforeEach
    void setUp() {
        GatewayPolicyEntity quote = row("fin-advisor-to-av", PERMIT_QUOTE);
        GatewayPolicyEntity longRequest = row("long-request", LONG_REQUEST);
        service = new PolicyService(repository, engine, mock(GatewayAuditService.class), true);
        IntentRuleSet rules = new IntentRuleSet(engine);
        service.setSystemRules(rules);
        service.setPolicyValueNames(List.of(new IntentValueNames()));
        service.setCustomAttributeService(attributes);
        when(attributes.resolveAttributes(anyString(), anyMap(), anyMap(), any())).thenReturn(Map.of());
        when(attributes.namesForTenant(anyString())).thenReturn(new com.ws.wsAgenticSecurityGateway.pdp.service
                .PolicyReadCheck.Names(java.util.Set.of("region"), java.util.Set.of()));
        when(repository.findDistinctWsTenantName()).thenReturn(List.of(TENANT));
        when(repository.findByPolicyNameAndWsTenantName(anyString(), anyString()))
                .thenReturn(Optional.of(new GatewayPolicyEntity()));
        when(repository.findByEnabledTrueOrderByPriorityAsc()).thenReturn(List.of(quote, longRequest));
        when(repository.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(anyString()))
                .thenReturn(List.of(quote, longRequest));
        when(repository.findAllByWsTenantName(TENANT)).thenReturn(List.of(quote, longRequest));
        when(repository.findByWsTenantNameAndPrincipalKindIn(eq(TENANT), any())).thenReturn(List.of());
        service.onStartup();
        controller = new PolicyController(service, mock(PolicyLlmService.class), engine,
                mock(GatewayAuditService.class), mock(AgentRegistryService.class),
                mock(CapabilityRegistryService.class), mock(PolicyActivityService.class));
        sampleValues = passing();
        controller.setSampleRequestValues((tenant, words, door, step) -> {
            sampled.set(step);
            sampledDoor.set(door);
            return new SampleRequestValues.Sample(sampleValues, SUMMARY, "Watch only", false,
                    "This app's intent checks are on Watch only.");
        });
        TenantContext.set(TENANT);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    private static GatewayPolicyEntity row(String name, String text) {
        return GatewayPolicyEntity.builder().id(UUID.randomUUID()).wsTenantName(TENANT).policyName(name)
                .cedarPolicyId(name).policyText(text).effect(PolicyService.effectOf(text)).enabled(true).priority(100)
                .source("MANUAL").build();
    }

    /** Every value a valid request gives a step, every rule passing, the step the request's 25th. */
    private static Map<String, Object> passing() {
        Map<String, Object> facts = new HashMap<>();
        for (IntentRules.Rule r : IntentRules.ALL) {
            facts.put(r.fact(), r.kind() == IntentRules.Kind.GATE);
        }
        facts.put(IntentFacts.ON, true);
        facts.put(IntentFacts.STEPS_USED, 25L);
        return facts;
    }

    private Map<String, Object> run(Map<String, Object> body) {
        ResponseEntity<Map<String, Object>> r = controller.testPolicy(body);
        assertThat(r.getStatusCode().is2xxSuccessful()).as(String.valueOf(r.getBody())).isTrue();
        return r.getBody();
    }

    private static Map<String, Object> quoteStep(Object... more) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("agentName", "advisor");
        body.put("action", "toolCall");
        body.put("resourceType", "Tool");
        body.put("resourceName", "alphavantage_GLOBAL_QUOTE");
        for (int i = 0; i + 1 < more.length; i += 2) {
            body.put((String) more[i], more[i + 1]);
        }
        return body;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> body, String key) {
        return (List<Map<String, Object>>) body.get(key);
    }

    private static Map<String, Object> rule(Map<String, Object> body, String id) {
        return list(body, "intentRules").stream().filter(m -> id.equals(m.get("id"))).findFirst().orElseThrow();
    }

    @Test
    @DisplayName("without a person's request: decided as Off decides, no intent rules, and a note on how to see them")
    void withoutRequest() {
        Map<String, Object> r = run(quoteStep());
        assertThat(r.get("decision")).isEqualTo("ALLOW");
        assertThat(r.get("matchedPolicies")).isEqualTo(java.util.Set.of("fin-advisor-to-av"));
        assertThat(r.get("note")).isEqualTo("Add a person's request to a test run to see the intent rules.");
        assertThat(r).doesNotContainKeys("intentRules", "requestSummary", "requestValues", "appState");
        assertThat(list(r, "couldNotCheck")).as("the policy reading request values isn't part of it").isEmpty();
        assertThat(sampled.get()).as("no request was read").isNull();
    }

    @Test
    @DisplayName("with a person's request: every intent rule with its title and answer, and what the request read as")
    void withRequest() {
        Map<String, Object> r = run(quoteStep("personRequest", "  How is Microsoft doing?  ", "door", "agent-console",
                "arguments", Map.of("symbol", "MSFT")));
        assertThat(r.get("decision")).as("the stored policy on the request's step count decides").isEqualTo("DENY");
        assertThat(r.get("matchedPolicies")).isEqualTo(java.util.Set.of("long-request"));
        assertThat(list(r, "intentRules")).hasSize(IntentRules.ALL.size());
        assertThat(list(r, "intentRules")).extracting(m -> m.get("answer")).containsOnly("Doesn't apply");
        Map<String, Object> offTask = rule(r, IntentRules.OFF_TASK);
        IntentRules.Rule offTaskRule = IntentRules.find(IntentRules.OFF_TASK).orElseThrow();
        assertThat(offTask.get("title")).isEqualTo(offTaskRule.title() != null ? offTaskRule.title() : offTaskRule.id());
        assertThat(offTask.get("does")).isEqualTo("Blocks");
        assertThat(rule(r, IntentRules.ANY_SEND).get("does")).isEqualTo("Asks the person");
        assertThat(r.get("requestSummary")).isEqualTo(SUMMARY);
        assertThat(r.get("appState")).isEqualTo("Watch only");
        assertThat(r.get("intentApplies")).isEqualTo(false);
        assertThat(r.get("note")).isEqualTo("This app's intent checks are on Watch only.");
        assertThat(list(r, "requestValues")).anySatisfy(v -> {
            assertThat(v.get("writeAs")).isEqualTo("context.intentStepsUsed");
            assertThat(v.get("value")).isEqualTo(25L);
        });
        @SuppressWarnings("unchecked")
        Map<String, Object> evaluated = (Map<String, Object>) r.get("evaluatedRequest");
        assertThat(evaluated).containsEntry("door", "agent-console").containsEntry("withPersonRequest", true);

        PolicyEvaluationRequest step = sampled.get();
        assertThat(step.getResourceName()).isEqualTo("alphavantage_GLOBAL_QUOTE");
        assertThat(step.getArguments()).isEqualTo(Map.of("symbol", "MSFT"));
        assertThat(step.getActChain()).hasSize(2);
        assertThat(sampledDoor.get()).isEqualTo("agent-console");
    }

    @Test
    @DisplayName("an intent rule that holds decides, and its answer says so")
    void ruleApplies() {
        sampleValues.put(IntentFacts.STEPS_USED, 3L);
        sampleValues.put(IntentFacts.OFF_TASK, true);
        Map<String, Object> r = run(quoteStep("personRequest", "How is Microsoft doing?"));
        assertThat(r.get("decision")).isEqualTo("DENY");
        assertThat(r.get("matchedPolicies")).isEqualTo(java.util.Set.of(IntentRules.OFF_TASK));
        assertThat(rule(r, IntentRules.OFF_TASK).get("answer")).isEqualTo("Applies");
        assertThat(rule(r, IntentRules.LOOP).get("answer")).isEqualTo("Doesn't apply");
    }

    @Test
    @DisplayName("an intent value the request didn't give fails closed, and a custom value can't stand in for it")
    void missingValueFailsClosed() {
        sampleValues.put(IntentFacts.STEPS_USED, 3L);
        sampleValues.remove(IntentFacts.LOOP);
        when(attributes.resolveAttributes(anyString(), anyMap(), anyMap(), any()))
                .thenReturn(Map.of(IntentFacts.LOOP, false, "region", "eu"));
        Map<String, Object> r = run(quoteStep("personRequest", "How is Microsoft doing?"));
        assertThat(r.get("decision")).isEqualTo("DENY");
        assertThat(r.get("matchedPolicies")).isEqualTo(java.util.Set.of());
        assertThat((String) r.get("reason")).startsWith("Policy '" + IntentRules.LOOP + "' couldn't be checked");
        assertThat(rule(r, IntentRules.LOOP).get("answer")).isEqualTo("Couldn't be checked");
        assertThat(list(r, "couldNotCheck")).as("the gateway's own rules are listed with their answers").isEmpty();
    }

    @Test
    @DisplayName("a draft reading a value the step doesn't have is listed as couldn't be checked, in plain words")
    void draftCouldNotCheck() {
        Map<String, Object> r = run(quoteStep("draftPolicyText",
                "forbid(principal, action, resource) when { context.region == \"us\" };"));
        assertThat(r.get("decision")).isEqualTo("DENY");
        assertThat(list(r, "couldNotCheck")).containsExactly(Map.of("policy", "this policy", "value",
                "context.region", "why", "It reads context.region, which this test step has no value for. To have the "
                        + "policy skip steps without it, start its condition with \"context has region &&\"."));

        when(attributes.resolveAttributes(anyString(), anyMap(), anyMap(), any())).thenReturn(Map.of("region", "eu"));
        Map<String, Object> eu = run(quoteStep("draftPolicyText",
                "forbid(principal, action, resource) when { context.region == \"us\" };", "headers",
                Map.of("X-Region", "eu")));
        assertThat(eu.get("decision")).isEqualTo("ALLOW");
        assertThat(list(eu, "couldNotCheck")).isEmpty();
    }

    @Test
    @DisplayName("a draft reading request values, tested without a request, is left out with a note")
    void draftLeftOut() {
        Map<String, Object> r = run(quoteStep("draftPolicyText",
                "forbid(principal, action, resource) when { context.intentOffTask == true };"));
        assertThat(r.get("decision")).isEqualTo("ALLOW");
        assertThat(r.get("valuesNote")).isEqualTo(PolicyController.VALUES_NOTE);
        assertThat(PolicyController.VALUES_NOTE).isEqualTo("This policy uses values the gateway works out from the "
                + "person's request, so it decides only while intent checks are on; in Watch only, it is recorded but "
                + "doesn't decide. To see it decide, add a person's request to a test run.");

        sampleValues.put(IntentFacts.OFF_TASK, true);
        sampleValues.put(IntentFacts.STEPS_USED, 3L);
        Map<String, Object> with = run(quoteStep("personRequest", "How is Microsoft doing?", "draftPolicyText",
                "@id(\"my-off-task\") forbid(principal, action, resource) when { context.intentOffTask == true };"));
        assertThat(with.get("matchedPolicies")).as("the draft goes first, so its own effect shows")
                .isEqualTo(java.util.Set.of("my-off-task"));
        assertThat(rule(with, IntentRules.OFF_TASK).get("answer")).isEqualTo("Applies");
        assertThat(with).doesNotContainKey("valuesNote");
    }

    @Test
    @DisplayName("bad test inputs are refused in plain words")
    void badInputs() {
        ResponseEntity<Map<String, Object>> tooLong = controller.testPolicy(quoteStep("personRequest",
                "x".repeat(PolicyController.MAX_SAMPLE_REQUEST + 1)));
        assertThat(tooLong.getStatusCode().value()).isEqualTo(400);
        assertThat(tooLong.getBody().get("error")).isEqualTo("Keep the person's request to 2000 characters; this one "
                + "has 2001.");
        ResponseEntity<Map<String, Object>> notInputs = controller.testPolicy(quoteStep("arguments", "symbol=MSFT"));
        assertThat(notInputs.getStatusCode().value()).isEqualTo(400);
        assertThat(notInputs.getBody().get("error")).isEqualTo("The step's inputs must be written as names and "
                + "values, like {\"name\": \"value\"}.");
        ResponseEntity<Map<String, Object>> notHeaders = controller.testPolicy(quoteStep("headers", List.of("x")));
        assertThat(notHeaders.getStatusCode().value()).isEqualTo(400);
        assertThat(notHeaders.getBody().get("error")).isEqualTo("The headers must be written as names and values, "
                + "like {\"X-Region\": \"eu\"}.");
        assertThat(sampled.get()).isNull();
    }

    @Test
    @DisplayName("a request that couldn't be worked out shows no rules, and says so")
    void sampleWithoutValues() {
        controller.setSampleRequestValues((tenant, words, door, step) -> new SampleRequestValues.Sample(Map.of(),
                Map.of(), "On", true, "The person's request couldn't be worked out for this test run, so the intent "
                + "rules aren't shown."));
        Map<String, Object> r = run(quoteStep("personRequest", "How is Microsoft doing?"));
        assertThat(r.get("decision")).isEqualTo("ALLOW");
        assertThat(r).doesNotContainKey("intentRules");
        assertThat((String) r.get("note")).startsWith("The person's request couldn't be worked out");

        controller.setSampleRequestValues(null);
        Map<String, Object> none = run(quoteStep("personRequest", "How is Microsoft doing?"));
        assertThat(none.get("note")).as("a request given but not read is never told to add one")
                .isEqualTo(PolicyController.REQUEST_NOT_READ_NOTE);
    }

    @Test
    @DisplayName("the check says when it can't try a policy, and the list marks policies that decide only with intent")
    void checkAndList() {
        Map<String, Object> request = controller.checkPolicy(Map.of("policyText",
                "forbid(principal == Agent::\"advisor\", action, resource) when { context.intentOffTask == true };"))
                .getBody();
        assertThat(request.get("untested")).isEqualTo(true);
        assertThat(request.get("untestedNote")).isEqualTo(PolicyController.UNTESTED_REQUEST_NOTE);

        Map<String, Object> custom = controller.checkPolicy(Map.of("policyText",
                "forbid(principal == Agent::\"advisor\", action, resource) when { context.region == \"us\" };"))
                .getBody();
        assertThat(custom.get("untested")).isEqualTo(true);
        assertThat(custom.get("untestedNote")).isEqualTo("This check couldn't try it: it reads context.region, which "
                + "the check has no value for. Run a test giving that value to see it decide. To have the policy skip "
                + "steps without it, start its condition with \"context has region &&\".");

        Map<String, Object> plain = controller.checkPolicy(Map.of("policyText", PERMIT_QUOTE)).getBody();
        assertThat(plain).doesNotContainKeys("untested", "untestedNote");

        List<Map<String, Object>> rows = controller.listPolicies(null).getBody();
        assertThat(rows).extracting(m -> m.get("policyName") + "=" + m.get("withIntentOnly"))
                .containsExactly("fin-advisor-to-av=false", "long-request=true");
    }
}
