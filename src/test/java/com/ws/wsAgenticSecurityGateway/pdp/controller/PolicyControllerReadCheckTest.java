package com.ws.wsAgenticSecurityGateway.pdp.controller;

import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyChatRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyDto;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyActivityService;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyLlmService;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The policy routes with the save check (engine plan M1, item 7): refusals answer 400 with the first message and
 * every problem; the switch answers 200, 404 or 400; checks and dry runs name the problems and add the note on
 * request values; a failing draft gets no decision; rows carry their problems; and the assistant's policy is saved
 * exactly as the admin saw it.
 */
class PolicyControllerReadCheckTest {

    private static final String TENANT = "amitdev.local";
    private static final String GOOD = "@id(\"advisor-quote\")\npermit(principal == Agent::\"advisor\", "
            + "action == Action::\"toolCall\", resource == Tool::\"alphavantage_GLOBAL_QUOTE\");";
    private static final String BAD = "permit(principal, action, resource) when { context.hourr > 9 };";
    private static final String NAMES_INTENT = "forbid(principal, action, resource) when { context.intentSendNotAsked "
            + "== true };";

    private final GatewayPolicyRepository repository = mock(GatewayPolicyRepository.class);
    private final CedarPolicyEngine engine = new CedarPolicyEngine();
    private final PolicyLlmService llm = mock(PolicyLlmService.class);
    private PolicyController controller;
    private GatewayPolicyEntity good;
    private GatewayPolicyEntity bad;

    @BeforeEach
    void setUp() {
        good = row("advisor-quote", GOOD, true);
        bad = row("hour-typo", BAD, false);
        PolicyService service = new PolicyService(repository, engine, mock(GatewayAuditService.class), false);
        service.setSystemRules(new IntentRuleSet(engine));
        service.setPolicyValueNames(List.of(IntentFacts::names));
        List<GatewayPolicyEntity> all = List.of(good, bad);
        when(repository.findDistinctWsTenantName()).thenReturn(List.of(TENANT));
        when(repository.findAll()).thenReturn(all);
        when(repository.findAllByWsTenantName(TENANT)).thenReturn(all);
        when(repository.findByEnabledTrueOrderByPriorityAsc()).thenReturn(List.of(good));
        when(repository.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(anyString())).thenReturn(List.of(good));
        when(repository.findByIdAndWsTenantName(any(), anyString())).thenReturn(Optional.empty());
        when(repository.findByIdAndWsTenantName(good.getId(), TENANT)).thenReturn(Optional.of(good));
        when(repository.findByIdAndWsTenantName(bad.getId(), TENANT)).thenReturn(Optional.of(bad));
        when(repository.findByPolicyNameAndWsTenantName(anyString(), anyString())).thenReturn(Optional.empty());
        when(repository.findByCedarPolicyIdAndWsTenantName(anyString(), anyString())).thenReturn(Optional.empty());
        when(repository.save(any(GatewayPolicyEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        service.onStartup();
        controller = new PolicyController(service, llm, engine, mock(GatewayAuditService.class),
                mock(AgentRegistryService.class), mock(CapabilityRegistryService.class),
                mock(PolicyActivityService.class));
        TenantContext.set(TENANT);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    private static GatewayPolicyEntity row(String name, String text, boolean enabled) {
        return GatewayPolicyEntity.builder().id(UUID.randomUUID()).wsTenantName(TENANT).policyName(name)
                .cedarPolicyId(name).policyText(text).effect("PERMIT").enabled(enabled).priority(100).source("MANUAL")
                .build();
    }

    private static final String TYPO = "The gateway has no value called \"context.hourr\", so no step has it and this "
            + "condition could never be checked. Did you mean \"context.hour\"?";

    @SuppressWarnings("unchecked")
    private static void refusedWithTypo(ResponseEntity<Map<String, Object>> r, String error) {
        assertThat(r.getStatusCode().value()).isEqualTo(400);
        assertThat(r.getBody()).containsEntry("error", error);
        assertThat((List<Map<String, String>>) r.getBody().get("problems"))
                .containsExactly(Map.of("part", "context.hourr", "message", TYPO));
    }

    @Test
    @DisplayName("a policy added with a sign-in names who signed in as its author, never the name in the body")
    void authorIsWhoSignedIn() {
        PolicyDto dto = new PolicyDto();
        dto.setPolicyName("author-rule");
        dto.setPolicyText(good.getPolicyText());
        dto.setCreatedBy("a-name-the-caller-typed");
        org.springframework.mock.web.MockHttpServletRequest signedIn =
                new org.springframework.mock.web.MockHttpServletRequest("POST", "/api/admin/policies");
        signedIn.setAttribute(com.ws.wsAgenticSecurityGateway.security.admin.AdminActor.ATTR,
                new com.ws.wsAgenticSecurityGateway.security.admin.AdminActor("svc-1", "service-account-ws-demo-tools",
                        TENANT, "ws-demo-tools", true));
        assertThat(controller.createPolicy(dto, signedIn).getBody()).containsEntry("createdBy", "ws-demo-tools (machine)");

        PolicyDto unsigned = new PolicyDto();
        unsigned.setPolicyName("author-rule-2");
        unsigned.setPolicyText(good.getPolicyText());
        unsigned.setCreatedBy("dashboard-user");
        assertThat(controller.createPolicy(unsigned, new org.springframework.mock.web.MockHttpServletRequest()).getBody())
                .containsEntry("createdBy", "dashboard-user");
    }

    @Test
    @DisplayName("POST and PUT refuse a failing text with 400, the first message and every problem")
    void saves() {
        PolicyDto dto = new PolicyDto();
        dto.setPolicyName("hour-rule");
        dto.setPolicyText(BAD);
        refusedWithTypo(controller.createPolicy(dto, null), TYPO);
        refusedWithTypo(controller.updatePolicy(good.getId(), dto), TYPO);
    }

    @Test
    @DisplayName("the switch: 400 for switching on a failing policy, 200 otherwise, 404 when not found")
    void toggle() {
        refusedWithTypo(controller.togglePolicy(bad.getId()),
                "This policy has parts the gateway can't read, so it can't be switched on until they're fixed. " + TYPO);
        assertThat(controller.togglePolicy(good.getId()).getStatusCode().value()).isEqualTo(200);
        assertThat(controller.togglePolicy(UUID.randomUUID()).getStatusCode().value()).isEqualTo(404);
    }

    @Test
    @DisplayName("validate and check name the problems, and note request values on a text that uses them")
    void validateAndCheck() {
        Map<String, Object> v = controller.validatePolicy(Map.of("policyText", BAD)).getBody();
        assertThat(v).containsEntry("valid", false).containsEntry("error", TYPO).containsKey("problems");
        Map<String, Object> ok = controller.validatePolicy(Map.of("policyText", NAMES_INTENT)).getBody();
        assertThat(ok).containsEntry("valid", true).containsKey("valuesNote").doesNotContainKey("problems");
        assertThat(controller.validatePolicy(Map.of("policyText", GOOD)).getBody()).doesNotContainKey("valuesNote");

        Map<String, Object> c = controller.checkPolicy(Map.of("policyText", BAD)).getBody();
        assertThat(c).containsEntry("valid", false).containsEntry("error", TYPO).containsKey("problems")
                .doesNotContainKey("decision");
        Map<String, Object> cok = controller.checkPolicy(Map.of("policyText", NAMES_INTENT)).getBody();
        assertThat(cok).containsEntry("valid", true).containsEntry("effect", "FORBID")
                .containsEntry("valuesNote", PolicyController.VALUES_NOTE).containsKey("decision");
    }

    @Test
    @DisplayName("a dry run of a failing draft gets 400 and no decision; a passing one is decided as before")
    void dryRun() {
        Map<String, Object> body = new HashMap<>();
        body.put("draftPolicyText", BAD);
        ResponseEntity<Map<String, Object>> refused = controller.testPolicy(body);
        refusedWithTypo(refused, TYPO);
        assertThat(refused.getBody()).doesNotContainKey("decision");

        body.put("draftPolicyText", NAMES_INTENT);
        Map<String, Object> ok = controller.testPolicy(body).getBody();
        assertThat(ok).containsKey("decision").containsEntry("valuesNote", PolicyController.VALUES_NOTE);
    }

    @Test
    @DisplayName("rows carry their problems and the note; a passing row carries neither")
    @SuppressWarnings("unchecked")
    void rows() {
        List<Map<String, Object>> list = controller.listPolicies(null).getBody();
        Map<String, Object> flagged = list.stream().filter(m -> "hour-typo".equals(m.get("policyName"))).findFirst()
                .orElseThrow();
        assertThat((List<Map<String, String>>) flagged.get("problems")).hasSize(1);
        assertThat(flagged).containsEntry("note", PolicyService.NOTE_OFF);
        Map<String, Object> fine = list.stream().filter(m -> "advisor-quote".equals(m.get("policyName"))).findFirst()
                .orElseThrow();
        assertThat(fine).doesNotContainKeys("problems", "note");
        assertThat(controller.getPolicy(bad.getId()).getBody()).containsKey("problems");
    }

    @Test
    @DisplayName("the assistant's policy is saved as the admin saw it, after the same check, with nothing generated")
    void chatSave() {
        PolicyChatRequest seen = PolicyChatRequest.builder().prompt("quotes only").policyText(GOOD)
                .policyName("advisor-quote-2").description("Quotes for the agent").build();
        Map<String, Object> saved = controller.chatAndSavePolicy(seen).getBody();
        assertThat(saved).containsEntry("saved", true);
        @SuppressWarnings("unchecked")
        Map<String, Object> policy = (Map<String, Object>) saved.get("policy");
        assertThat(policy).containsEntry("policyText", GOOD).containsEntry("policyName", "advisor-quote-2");

        PolicyChatRequest failing = PolicyChatRequest.builder().prompt("x").policyText(BAD).policyName("n").build();
        Map<String, Object> refused = controller.chatAndSavePolicy(failing).getBody();
        assertThat(refused).containsEntry("saved", false).containsEntry("validationError", TYPO)
                .containsEntry("generatedPolicy", BAD).containsKey("problems");

        assertThat(controller.chatAndSavePolicy(PolicyChatRequest.builder().prompt("x").build())
                .getStatusCode().value()).isEqualTo(400);
        verify(llm, never()).generatePolicy(any(PolicyChatRequest.class));
    }
}
