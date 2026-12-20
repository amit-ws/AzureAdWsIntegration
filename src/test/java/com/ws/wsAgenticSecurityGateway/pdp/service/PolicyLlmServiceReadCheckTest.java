package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.HumanUserService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.NhiService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyChatResponse;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * The policy assistant goes through the same check as every save (engine plan M1, D27): one policy per answer, every
 * problem listed, the effect read from the text, and instructions that teach only what the gateway reads.
 */
class PolicyLlmServiceReadCheckTest {

    private final ObjectMapper json = new ObjectMapper();
    private final PolicyService policies = new PolicyService(mock(GatewayPolicyRepository.class),
            new CedarPolicyEngine(), mock(GatewayAuditService.class), false);
    private final PolicyLlmService assistant;

    PolicyLlmServiceReadCheckTest() {
        policies.setPolicyValueNames(List.of(new com.ws.wsAgenticSecurityGateway.intent.service.IntentValueNames()));
        assistant = new PolicyLlmService(json, mock(AgentRegistryService.class), mock(CapabilityRegistryService.class),
                policies, new CedarPolicyEngine(), mock(CustomAttributeService.class), mock(GatewayAuditService.class),
                mock(HumanUserService.class), mock(NhiService.class));
    }

    private PolicyChatResponse answer(String text) throws Exception {
        String body = json.writeValueAsString(Map.of("content", List.of(Map.of("type", "text", "text", text))));
        return assistant.parseAnthropicResponse(body, "the admin's words");
    }

    private static String reply(String effectLine, String... blocks) {
        StringBuilder sb = new StringBuilder("POLICY_NAME: night-block\nDESCRIPTION: d\n" + effectLine
                + "\nEXPLANATION: e\n\n");
        for (String b : blocks) {
            sb.append("```cedar\n").append(b).append("\n```\n\n");
        }
        return sb.toString();
    }

    @Test
    @DisplayName("a readable policy passes, with its effect read from the text")
    void readable() throws Exception {
        PolicyChatResponse r = answer(reply("EFFECT: PERMIT",
                "@id(\"night-block\")\nforbid(principal, action, resource) unless { context.businessHours == true };"));
        assertThat(r.getValidationError()).isNull();
        assertThat(r.getValidationProblems()).isEmpty();
        assertThat(r.getEffect()).isEqualTo("FORBID");
        assertThat(r.isConversationComplete()).isTrue();
    }

    @Test
    @DisplayName("a policy with problems lists them all; the first is the error")
    void problems() throws Exception {
        PolicyChatResponse r = answer(reply("EFFECT: FORBID",
                "forbid(principal, action, resource) when { context.hourr > 9 && principal.roles like \"*admin*\" };"));
        assertThat(r.getValidationProblems()).extracting(PolicyReadCheck.Problem::part)
                .containsExactly("context.hourr", "principal.roles");
        assertThat(r.getValidationError()).isEqualTo(r.getValidationProblems().get(0).message());
    }

    @Test
    @DisplayName("two policies in one answer are refused, and both are shown")
    void onePolicyPerAnswer() throws Exception {
        String allow = "@id(\"a\")\npermit(principal, action, resource);";
        String block = "@id(\"b\")\nforbid(principal, action, resource == Tool::\"x\");";
        PolicyChatResponse r = answer(reply("EFFECT: PERMIT", allow, block));
        assertThat(r.getValidationError()).isEqualTo(PolicyLlmService.MORE_THAN_ONE);
        assertThat(r.getPolicyText()).contains(allow).contains(block);
        assertThat(r.getValidationProblems()).hasSize(1);
    }

    @Test
    @DisplayName("an answer with no policy is a follow-up question")
    void question() throws Exception {
        PolicyChatResponse r = answer("Which agent should this apply to?");
        assertThat(r.isConversationComplete()).isFalse();
        assertThat(r.getFollowUpQuestion()).isEqualTo("Which agent should this apply to?");
    }

    @Test
    @DisplayName("every fenced block is found, an unclosed last one runs to the end, empty ones are dropped")
    void blocks() {
        assertThat(PolicyLlmService.codeBlocks("a\n```cedar\nX\n```\nb\n```\nY\n```")).containsExactly("X", "Y");
        assertThat(PolicyLlmService.codeBlocks("```cedar\nX\n```\n```\n\n```\n```cedar\nZ")).containsExactly("X", "Z");
        assertThat(PolicyLlmService.codeBlocks("no code here")).isEmpty();
    }

    @Test
    @DisplayName("the instructions teach skills, every detail and lineage value but actorVerified, and the limits")
    void instructions() {
        String prompt = assistant.buildStaticSchema();
        assertThat(prompt).contains("skillInvocation", "resource is Skill", "Custom attributes are read as context.<name>.",
                "Never use `||`, `!`, a second `when`, or more than one condition in `unless`.",
                "Write exactly one policy per answer");
        for (String detail : CedarPolicyEngine.AGENT_DETAILS) {
            assertThat(prompt).contains(detail);
        }
        for (String value : List.of("actChainDepth", "rootType", "rootId", "rootVerified", "actorType", "actorId")) {
            assertThat(prompt).contains(value);
        }
        assertThat(prompt).doesNotContain("actorVerified");
    }

    @Test
    @DisplayName("every complete example in the instructions passes the save check")
    void examplesPass() {
        List<String> examples = PolicyLlmService.codeBlocks(assistant.buildStaticSchema()).stream()
                .filter(b -> b.startsWith("@id(") && !b.contains("<")).toList(); // not the placeholder template
        assertThat(examples).hasSizeGreaterThanOrEqualTo(3);
        for (String example : examples) {
            assertThat(PolicyReadCheck.check(example, PolicyReadCheck.Names.BUILT_IN)).as(example).isEmpty();
        }
    }

    @Test
    @DisplayName("build order step 20: the instructions list every intent value and show how a policy asks the person")
    void knowsIntentValuesAndAsk() {
        String schema = assistant.buildStaticSchema();
        for (String name : com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts.names()) {
            assertThat(schema).as(name).contains("`context." + name + "`");
        }
        assertThat(schema).doesNotContain("%INTENT_VALUES%").contains("@outcome(\"approval\")").contains("@reason(\"");
        List<String> asks = PolicyLlmService.codeBlocks(schema).stream()
                .filter(b -> b.contains("@outcome(\"approval\")") && b.contains("@reason(")).toList();
        assertThat(asks).isNotEmpty();
        for (String ask : asks) {
            assertThat(CedarPolicyEngine.asksThePerson(ask)).isTrue();
            assertThat(CedarPolicyEngine.personReason(ask)).isNotBlank();
        }
    }
}
