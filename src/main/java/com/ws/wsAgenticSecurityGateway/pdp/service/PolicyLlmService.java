package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentSessionEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayNhiEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.HumanUserService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.NhiService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyChatRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyChatResponse;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayCustomAttributeEntity;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

@Service
@Slf4j
public class PolicyLlmService {

    private static final String ANTHROPIC_API_URL = "https://api.anthropic.com/v1/messages";
    private static final String MODEL = "claude-haiku-4-5";
    private static final int MAX_TOKENS = 2048;
    private static final long METADATA_CACHE_TTL_MS = 60_000;

    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private final AgentRegistryService agentRegistryService;
    private final CapabilityRegistryService capabilityRegistryService;
    private final PolicyService policyService;
    private final CedarPolicyEngine cedarEngine;
    private final CustomAttributeService customAttributeService;
    private final GatewayAuditService auditService;
    private final HumanUserService humanUserService;
    private final NhiService nhiService;

    @Value("${ws.gateway.pdp.anthropic-api-key:}")
    private String anthropicApiKey;

    private final Map<String, CachedValue> metadataCache = new ConcurrentHashMap<>();

    /** A1: the assistant's answer held more than one policy. */
    static final String MORE_THAN_ONE = "The assistant wrote more than one policy. Ask it for one policy at a time.";

    private record CachedValue(String data, long timestamp) {
        boolean isExpired() {
            return System.currentTimeMillis() - timestamp > METADATA_CACHE_TTL_MS;
        }
    }

    public PolicyLlmService(ObjectMapper objectMapper,
                             AgentRegistryService agentRegistryService,
                             CapabilityRegistryService capabilityRegistryService,
                             PolicyService policyService,
                             CedarPolicyEngine cedarEngine,
                             CustomAttributeService customAttributeService,
                             GatewayAuditService auditService,
                             HumanUserService humanUserService,
                             NhiService nhiService) {
        this.objectMapper = objectMapper;
        this.agentRegistryService = agentRegistryService;
        this.capabilityRegistryService = capabilityRegistryService;
        this.policyService = policyService;
        this.cedarEngine = cedarEngine;
        this.customAttributeService = customAttributeService;
        this.auditService = auditService;
        this.humanUserService = humanUserService;
        this.nhiService = nhiService;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
    }

    public boolean isLlmAvailable() {
        return anthropicApiKey != null && !anthropicApiKey.isBlank();
    }

    public PolicyChatResponse generatePolicy(PolicyChatRequest request) {
        String effectivePrompt = request.getEffectivePrompt();
        if (effectivePrompt == null || effectivePrompt.isBlank()) {
            return PolicyChatResponse.error("Prompt cannot be empty");
        }

        int messageCount = request.isMultiTurn() ? request.getMessages().size() : 1;
        auditService.auditPdpLlmChatRequested(effectivePrompt, messageCount);

        if (!isLlmAvailable()) {
 log.warn("LLM not configured — cannot generate policy");
            PolicyChatResponse errorResponse = PolicyChatResponse.error(
                    "LLM policy generation is not configured. Set the Anthropic API key "
                    + "in application.yml (ws.gateway.pdp.anthropic-api-key) to enable "
                    + "AI-powered policy creation.");
            auditService.auditPdpLlmChatCompleted(effectivePrompt, errorResponse.getError(), 0, false);
            return errorResponse;
        }

        long start = System.currentTimeMillis();
        try {
 log.info("Calling Anthropic API for policy generation: {}", effectivePrompt);
            PolicyChatResponse response = callAnthropicApi(request);
            long durationMs = System.currentTimeMillis() - start;
            String responseText = response.getPolicyText() != null
                    ? response.getPolicyText()
                    : response.getFollowUpQuestion();
 log.info("Anthropic API completed in {}ms — conversationComplete={}, hasPolicy={}, hasFollowUp={}",
                    durationMs, response.isConversationComplete(),
                    response.getPolicyText() != null, response.getFollowUpQuestion() != null);
            auditService.auditPdpLlmChatCompleted(effectivePrompt, responseText, durationMs, response.isSuccess());
            return response;
        } catch (Exception e) {
            long durationMs = System.currentTimeMillis() - start;
 log.error("Anthropic API call failed: {}", e.getMessage(), e);
            auditService.auditPdpLlmChatCompleted(effectivePrompt, e.getMessage(), durationMs, false);
            return PolicyChatResponse.error(
                    "LLM API call failed: " + e.getMessage()
                    + ". Please try again or check the API key configuration.");
        }
    }

    public PolicyChatResponse generatePolicy(String prompt) {
        PolicyChatRequest request = PolicyChatRequest.builder().prompt(prompt).build();
        return generatePolicy(request);
    }

    private PolicyChatResponse callAnthropicApi(PolicyChatRequest chatRequest) throws Exception {
        String systemPrompt = buildSystemPrompt();

        List<Map<String, String>> messages;
        if (chatRequest.isMultiTurn()) {
            messages = chatRequest.getMessages().stream()
                    .map(m -> Map.of("role", m.getRole(), "content", m.getContent()))
                    .collect(Collectors.toList());
        } else {
            messages = List.of(Map.of("role", "user", "content", chatRequest.getPrompt()));
        }

        Map<String, Object> requestBody = Map.of(
                "model", MODEL,
                "max_tokens", MAX_TOKENS,
                "system", systemPrompt,
                "messages", messages
        );

        String jsonBody = objectMapper.writeValueAsString(requestBody);

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(ANTHROPIC_API_URL))
                .header("Content-Type", "application/json")
                .header("x-api-key", anthropicApiKey)
                .header("anthropic-version", "2023-06-01")
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody))
                .timeout(Duration.ofSeconds(30))
                .build();

        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

        if (response.statusCode() != 200) {
 log.error("Anthropic API returned {}: {}", response.statusCode(), response.body());
            return PolicyChatResponse.error("Anthropic API error: HTTP " + response.statusCode());
        }

        return parseAnthropicResponse(response.body(), chatRequest.getEffectivePrompt());
    }

    PolicyChatResponse parseAnthropicResponse(String responseBody, String originalPrompt) {
        try {
            JsonNode root = objectMapper.readTree(responseBody);
            JsonNode content = root.path("content");
            if (content.isArray() && !content.isEmpty()) {
                String text = content.get(0).path("text").asText("");

                List<String> blocks = codeBlocks(text);
                String policyText = blocks.isEmpty() ? null : blocks.get(0);
                if (policyText == null || policyText.isBlank()) {
                    return PolicyChatResponse.builder()
                            .success(true)
                            .conversationComplete(false)
                            .followUpQuestion(text.trim())
                            .source("LLM_GENERATED")
                            .build();
                }

                String policyName = extractField(text, "POLICY_NAME:");
                String description = extractField(text, "DESCRIPTION:");
                String explanation = extractField(text, "EXPLANATION:");

                // The same check as every save (D27): one policy per answer, read exactly as written.
                List<PolicyReadCheck.Problem> problems;
                if (blocks.size() > 1) {
                    policyText = String.join("\n\n", blocks);
                    problems = List.of(new PolicyReadCheck.Problem(PolicyReadCheck.cut(blocks.get(1)), MORE_THAN_ONE));
                } else {
                    problems = policyService.readCheck(policyText,
                            com.ws.wsAgenticSecurityGateway.common.context.TenantContext.get());
                }
                String validationError = problems.isEmpty() ? null : PolicyReadCheck.firstMessage(problems);
                if (validationError != null) {
                    log.warn("The policy assistant wrote a policy the gateway can't read as written: {}", validationError);
                }

                String semanticWarning = cedarEngine.getSemanticWarnings(policyText);
                if (semanticWarning != null) {
 log.warn("LLM generated Cedar with semantic warning: {}", semanticWarning);
                }

                return PolicyChatResponse.builder()
                        .success(true)
                        .policyText(policyText)
                        .suggestedName(policyName != null ? policyName : generatePolicyName(originalPrompt))
                        .description(description != null ? description : originalPrompt)
                        .effect(PolicyService.effectOf(policyText))
                        .explanation(explanation)
                        .source("LLM_GENERATED")
                        .conversationComplete(true)
                        .validationError(validationError)
                        .validationProblems(problems)
                        .semanticWarning(semanticWarning)
                        .build();
            }

            return PolicyChatResponse.error("Empty response from Anthropic API");

        } catch (Exception e) {
 log.error("Failed to parse Anthropic response: {}", e.getMessage());
            return PolicyChatResponse.error("Failed to parse LLM response: " + e.getMessage());
        }
    }

    private String buildSystemPrompt() {
        return buildStaticSchema() + "\n\n" + buildLiveMetadataSection();
    }

    /**
     * The intent values a policy may use (build order step 20), from the same list the Policies page shows: each name
     * as a policy writes it, its kind and its meaning. A policy on them decides only while intent checks are on, and a
     * comparison must suit the value's kind (engine plan M6).
     */
    String intentValuesSection() {
        StringBuilder b = new StringBuilder("Intent values are worked out from the person's request for each step. "
                + "A policy that uses them decides only while intent checks are on. Compare each one the way its kind "
                + "allows: a yes/no value with == true or == false, a number with a number, a value with fixed words with "
                + "one of those words in quotes. Use them in when/unless blocks:\n");
        for (PolicyValueNames.Info e : policyService.requestValues()) {
            b.append("- `context.").append(e.name()).append("` (").append(e.kind()).append(")");
            if (!e.words().isEmpty() && !"yes/no".equals(e.kind())) {
                b.append(", one of ").append(String.join(", ", e.words()));
            }
            b.append(": ").append(e.meaning()).append("\n");
        }
        return b.toString();
    }

    String buildStaticSchema() {
        return """
                You are a policy generation assistant for the WS Agentic Security Gateway.
                You generate Cedar authorization policies based on natural-language admin descriptions.

                ## Engine Schema (STRICT — only generate syntax listed here)

                ### Policy Structure
                ```
                @id("<policy-id>")
                <effect>(
                    <principal_constraint>,
                    <action_constraint>,
                    <resource_constraint>
                )
                [when { <conditions> }]
                [unless { <conditions> }]
                ;
                ```

                ### Effects
                - `permit` — allow access (REQUIRED to grant access — without a matching permit, default-deny blocks the request)
                - `forbid` — deny access (overrides permit — use to carve out exceptions from a broader permit)
                - `forbid` marked `@outcome("approval")` — ask the person to approve instead of blocking. It asks only when a permit also allows the step; with no permit the step is blocked. Add `@reason("...")` with the plain words the person reads on the approval card: up to 200 characters, never ids, rule names, policy text or the words permit and forbid.

                ### Principal Constraints (pick one)
                - `principal` — any principal (no constraint)
                - `principal is Agent` — any agent (type constraint)
                - `principal == Agent::"<name>"` — specific agent (entity equality)

                ### Action Constraints (pick one)
                - `action` — any action (no constraint)
                - `action == Action::"<action>"` — specific action
                - `action in [Action::"<a>", Action::"<b>"]` — action set

                Valid actions: `toolCall`, `skillInvocation`, `promptGet`, `resourceRead`

                ### Resource Constraints (pick one)
                - `resource` — any resource (no constraint)
                - `resource is Tool` / `resource is Skill` / `resource is Prompt` / `resource is Resource` — type constraint
                - `resource == Tool::"<name>"` — specific tool (entity equality)
                - `resource == Skill::"<name>"` — specific skill (an agent's skill, called with `skillInvocation`)
                - `resource == Prompt::"<name>"` — specific prompt
                - `resource == Resource::"<name>"` — specific resource
                - `resource in [Tool::"<a>", Tool::"<b>"]` — a list of one kind

                ### Hierarchy (in when/unless blocks)
                - `principal in AgentGroup::"APPROVED"` — agent approval group
                - `principal in AgentGroup::"PENDING"`
                - `principal in AgentGroup::"BLOCKED"`
                - `resource in Server::"<server_name>"` — resource belongs to server

                ### Attribute Sources
                Three attribute maps are available. Use only the names listed here.

                | Source | Syntax | Built-in attributes |
                |--------|--------|---------------------|
                | `principal` | `principal.X` | name, version, approvalStatus, sessionId, roles, realmRoles, clientRoles, groups |
                | `resource` | `resource.X` | name, serverName, originalName, type |
                | `context` | `context.X` | hour (0-23), minute (0-59), dayOfWeek (MONDAY..SUNDAY), month (JANUARY..DECEMBER), year, businessHours (bool), sourceIp, serverName, resourceName, correlationId, argumentsFlat, actChainDepth (number of delegation steps), rootType ("human" or "nhi"), rootId, rootVerified (bool), actorType, actorId |

                Custom attributes are read as context.<name>.

                %INTENT_VALUES%

                `principal.roles`, `realmRoles`, `clientRoles` and `groups` are lists: `.contains("x")` checks for one exact item, and `like` can't be used on them.

                ### Operators (use in when/unless blocks)
                | Operator | Syntax | Example |
                |----------|--------|---------|
                | EQ | `source.attr == value` | `context.hour == 9`, `principal.version == "2.0"` |
                | NEQ | `source.attr != value` | `context.dayOfWeek != "SATURDAY"` |
                | GT | `source.attr > N` | `context.hour > 17` |
                | LT | `source.attr < N` | `context.hour < 8` |
                | GTE | `source.attr >= N` | `context.hour >= 8` |
                | LTE | `source.attr <= N` | `context.hour <= 22` |
                | LIKE | `source.attr like "pattern"` | `context.argumentsFlat like "*production*"` |
                | CONTAINS | `source.attr.contains("val")` | `context.argumentsFlat.contains("secret")` |
                | HAS | `source has attr` | `context has region`, `principal has version` |

                Value types: `"string"` (quoted, never empty), `123` / `-5` (whole numbers, no quotes, no leading zeros), `true`/`false` (boolean, no quotes)
                A value some steps don't have (an agent's version, the session, the source address, a custom attribute read from a header): a policy that reads it refuses a step without it whenever that could change the decision. To skip such steps instead, test for the value first: `context has region && context.region == "us"`.
                Wildcard: `*` matches any sequence of characters in `like` patterns.

                ### Combining Conditions
                Use `&&` to combine multiple conditions in when/unless blocks.
                All conditions must be true (AND semantics).

                ```cedar
                when {
                    principal in AgentGroup::"APPROVED" &&
                    resource in Server::"github" &&
                    context.businessHours == true &&
                    context.argumentsFlat like "*safe*"
                }
                ```

                ## Response Format

                When you have enough information to generate a policy, respond with:

                POLICY_NAME: <short-kebab-case-name>
                DESCRIPTION: <one-sentence description>
                EFFECT: <PERMIT or FORBID>
                EXPLANATION: <brief explanation of what this policy does>

                ```cedar
                <the cedar policy code>
                ```

                When you need more information, ask a clear follow-up question WITHOUT any Cedar code block.

                ## Rules
                1. Every policy MUST have an @id annotation matching the POLICY_NAME. The name and @id never contain the words permit or forbid.
                2. ONLY use syntax listed in the Engine Schema above — do NOT invent new operators or constructs
                3. **DEFAULT-DENY**: If no `permit` policy matches a request, it is DENIED. To ALLOW something, you MUST write a `permit` policy. A `forbid-unless` does NOT grant access — it only exempts from denial.
                4. `forbid` always overrides `permit` (explicit deny wins)
                5. Use `when` for positive conditions and `unless` for exceptions within a single policy
                6. Keep policies focused — one concern per policy
                7. Use exact entity names from the Live System Metadata section below when available
                8. If the admin's request is ambiguous, ask a follow-up question instead of guessing
                9. Always validate that referenced agents, servers, and tools exist in the live metadata
                10. **CRITICAL — NEVER use `forbid-unless` as the sole policy to grant access.** The `unless` clause only exempts a request from being forbidden — it does NOT create a permit. In a default-deny system, an exempted request with no matching permit is still DENIED.
                11. When the admin says "only allow X" or "restrict to X", always use a `permit` for X. Do NOT write `forbid everything unless X`. Default-deny already blocks everything else.
                12. Write exactly one policy per answer, in one cedar code block. When a request needs two policies, write the block first and say in the EXPLANATION which policy to ask for next.
                13. Never use `||`, `!`, a second `when`, or more than one condition in `unless`. Quoted values never contain `//`, `&&`, `}` or a backslash.

                ## Pattern Catalog (use these — do NOT invent alternatives)

                ### "Ask the person before a tool is used" (the person approves it on a card)
                ```cedar
                @id("new-issues-need-ok")
                @outcome("approval")
                @reason("New issues need your OK while we tidy the backlog.")
                forbid(
                    principal,
                    action == Action::"toolCall",
                    resource == Tool::"github_create_issue"
                );
                ```

                ### "Only allow specific tools for an agent"
                Admin: "Restrict claude-ai to only use Github_get_me"
                CORRECT — use permit:
                ```cedar
                @id("claude-get-me-only")
                permit(
                    principal == Agent::"claude-ai",
                    action == Action::"toolCall",
                    resource == Tool::"Github_get_me"
                );
                ```
                Why: `permit` grants access. Default-deny blocks all other tools automatically.

                WRONG — do NOT use forbid-unless:
                ```cedar
                forbid(principal == Agent::"claude-ai", action == Action::"toolCall", resource is Tool)
                unless { resource == Tool::"Github_get_me" };
                ```
                Why wrong: The `unless` exempts Github_get_me from the forbid, but no `permit` exists, so default-deny still blocks it.

                ### "Allow everything except specific tools"
                Admin: "Allow agent data-bot all tools except Github_delete_file"
                CORRECT — this needs two policies, one per answer, the block first:
                ```cedar
                @id("data-bot-block-delete")
                forbid(
                    principal == Agent::"data-bot",
                    action == Action::"toolCall",
                    resource == Tool::"Github_delete_file"
                );
                ```
                EXPLANATION: this blocks Github_delete_file for data-bot. Ask next for the policy that allows data-bot's other tools (a `permit` with `resource is Tool`). Until that one is saved, the block is in place and nothing more is allowed.

                ### "Business hours only"
                Admin: "Only allow tool calls during business hours"
                CORRECT — permit with when:
                ```cedar
                @id("business-hours-only")
                permit(
                    principal is Agent,
                    action == Action::"toolCall",
                    resource is Tool
                )
                when {
                    context.businessHours == true
                };
                ```
                """.replace("%INTENT_VALUES%", intentValuesSection().strip());
    }

    private String buildLiveMetadataSection() {
        String cacheKey = "liveMetadata:" + com.ws.wsAgenticSecurityGateway.common.context.TenantContext.get();
        CachedValue cached = metadataCache.get(cacheKey);
        if (cached != null && !cached.isExpired()) {
            return cached.data();
        }

        StringBuilder sb = new StringBuilder();
        sb.append("## Live System Metadata (current state of the gateway)\n\n");

        try {
            List<GatewayAgentEntity> agents = agentRegistryService.getAllAgents();
            sb.append("### Registered Agents\n");
            if (agents == null || agents.isEmpty()) {
                sb.append("No agents registered yet.\n\n");
            } else {
                sb.append("| Agent Name | Version | Auth Client ID | Token Type | Approval | Status | Sessions | Requests | First Seen | Last Seen |\n");
                sb.append("|------------|---------|---------------|------------|----------|--------|----------|----------|------------|----------|\n");
                for (GatewayAgentEntity agent : agents) {
                    sb.append("| `").append(agent.getAgentName()).append("` | ")
                            .append(agent.getAgentVersion() != null ? agent.getAgentVersion() : "-").append(" | ")
                            .append(agent.getAuthClientId() != null ? agent.getAuthClientId() : "-").append(" | ")
                            .append(agent.getTokenType() != null ? agent.getTokenType() : "-").append(" | ")
                            .append(agent.getApprovalStatus()).append(" | ")
                            .append(agent.getStatus()).append(" | ")
                            .append(agent.getTotalSessions() != null ? agent.getTotalSessions() : 0).append(" | ")
                            .append(agent.getTotalRequests() != null ? agent.getTotalRequests() : 0).append(" | ")
                            .append(agent.getFirstSeenAt() != null ? agent.getFirstSeenAt().toLocalDate() : "-").append(" | ")
                            .append(agent.getLastSeenAt() != null ? agent.getLastSeenAt().toLocalDate() : "-").append(" |\n");
                }
                sb.append("\n");
            }
        } catch (Exception e) {
            sb.append("### Registered Agents\nUnable to fetch agent data.\n\n");
 log.debug("Could not fetch agents for LLM metadata: {}", e.getMessage());
        }

        try {
            appendHumanUserMetadata(sb);
        } catch (Exception e) {
            sb.append("### Human Users\nUnable to fetch human user data.\n\n");
 log.debug("Could not fetch human users for LLM metadata: {}", e.getMessage());
        }

        try {
            appendNhiMetadata(sb);
        } catch (Exception e) {
            sb.append("### Non-Human Identities\nUnable to fetch NHI data.\n\n");
            log.debug("Could not fetch NHIs for LLM metadata: {}", e.getMessage());
        }

        try {
            Set<String> servers = capabilityRegistryService.getRegisteredServerNames();
            sb.append("### Connected Servers\n");
            if (servers == null || servers.isEmpty()) {
                sb.append("No servers connected yet.\n\n");
            } else {
                for (String server : servers) {
                    sb.append("- `").append(server).append("`\n");
                }
                sb.append("\n");

                sb.append("### Available Tools\n");
                List<CapabilityDescriptor> tools = capabilityRegistryService.getToolDescriptors();
                if (tools != null && !tools.isEmpty()) {
                    sb.append("| Tool (public name) | Server | Original Name |\n");
                    sb.append("|--------------------|--------|---------------|\n");
                    for (CapabilityDescriptor tool : tools) {
                        sb.append("| `").append(tool.getPublicName()).append("` | ")
                                .append(tool.getServerConfigName()).append(" | ")
                                .append(tool.getOriginalName()).append(" |\n");
                    }
                } else {
                    sb.append("No tools registered.\n");
                }
                sb.append("\n");

                List<CapabilityDescriptor> prompts = capabilityRegistryService.getPromptDescriptors();
                if (prompts != null && !prompts.isEmpty()) {
                    sb.append("### Available Prompts\n");
                    for (CapabilityDescriptor p : prompts) {
                        sb.append("- `").append(p.getPublicName()).append("` (server: ").append(p.getServerConfigName()).append(")\n");
                    }
                    sb.append("\n");
                }

                List<CapabilityDescriptor> resources = capabilityRegistryService.getResourceDescriptors();
                if (resources != null && !resources.isEmpty()) {
                    sb.append("### Available Resources\n");
                    for (CapabilityDescriptor r : resources) {
                        sb.append("- `").append(r.getPublicName()).append("` (server: ").append(r.getServerConfigName()).append(")\n");
                    }
                    sb.append("\n");
                }
            }
        } catch (Exception e) {
            sb.append("### Connected Servers\nUnable to fetch server data.\n\n");
 log.debug("Could not fetch capabilities for LLM metadata: {}", e.getMessage());
        }

        try {
            List<GatewayPolicyEntity> policies = policyService.getAllPolicies();
            sb.append("### Existing Policies (").append(policies.size()).append(" total)\n");
            if (!policies.isEmpty()) {
                sb.append("| Policy Name | Effect | Enabled | Source |\n");
                sb.append("|-------------|--------|---------|--------|\n");
                for (GatewayPolicyEntity p : policies) {
                    sb.append("| ").append(p.getPolicyName()).append(" | ")
                            .append(p.getEffect()).append(" | ")
                            .append(p.getEnabled() ? "Yes" : "No").append(" | ")
                            .append(p.getSource()).append(" |\n");
                }
            }
            sb.append("\n");
        } catch (Exception e) {
            sb.append("### Existing Policies\nUnable to fetch policy data.\n\n");
 log.debug("Could not fetch policies for LLM metadata: {}", e.getMessage());
        }

        try {
            List<GatewayCustomAttributeEntity> customAttrs = customAttributeService.getEnabledAttributes();
            if (customAttrs != null && !customAttrs.isEmpty()) {
                sb.append("### Custom Attributes (admin-registered, available as context.<name>)\n");
                sb.append("| Attribute Name | Data Type | Value Source | Source Key | Default |\n");
                sb.append("|----------------|-----------|-------------|------------|--------|\n");
                for (GatewayCustomAttributeEntity attr : customAttrs) {
                    sb.append("| `").append(attr.getAttributeName()).append("` | ")
                            .append(attr.getDataType()).append(" | ")
                            .append(attr.getValueSource()).append(" | ")
                            .append(attr.getSourceKey() != null ? attr.getSourceKey() : "-").append(" | ")
                            .append(attr.getDefaultValue() != null ? attr.getDefaultValue() : "-").append(" |\n");
                }
                sb.append("\nUse these in policies as `context.").append(customAttrs.get(0).getAttributeName())
                        .append("` with the appropriate operator for their data type.\n\n");
            }
        } catch (Exception e) {
 log.debug("Could not fetch custom attributes for LLM metadata: {}", e.getMessage());
        }

        String metadata = sb.toString();
        metadataCache.put(cacheKey, new CachedValue(metadata, System.currentTimeMillis()));
        return metadata;
    }

    private void appendHumanUserMetadata(StringBuilder sb) {
        List<GatewayHumanUserEntity> allHumans = humanUserService.findAll();
        if (allHumans == null || allHumans.isEmpty()) {
            sb.append("### Human Users\nNo human users discovered yet.\n\n");
            return;
        }

        long activeToday = humanUserService.countActiveHumansSince(
                java.time.LocalDateTime.now().toLocalDate().atStartOfDay());
        long blockedCount = humanUserService.countBlocked();
        sb.append("### Human Users Overview\n");
        sb.append("**Total:** ").append(allHumans.size())
                .append(" | **Active today:** ").append(activeToday)
                .append(" | **Blocked:** ").append(blockedCount).append("\n\n");

        List<GatewayHumanUserEntity> activeHumans = allHumans.stream()
                .filter(h -> "ACTIVE".equals(h.getStatus()))
                .limit(50)
                .toList();

        if (!activeHumans.isEmpty()) {
            sb.append("### Active Human Users\n");
            sb.append("| Username | Full Name | Email | Verified | IdP Issuer | Realm Roles | Client Roles | Custom Claims | Requests | Sessions | First Seen | Last Seen |\n");
            sb.append("|----------|-----------|-------|----------|-----------|-------------|-------------|---------------|----------|----------|------------|----------|\n");
            for (GatewayHumanUserEntity h : activeHumans) {
                String realmRoles = formatRoles(h.getRealmRoles());
                String clientRoles = formatRoles(h.getClientRoles());
                String customClaims = h.getCustomClaims() != null && !h.getCustomClaims().isEmpty()
                        ? h.getCustomClaims().entrySet().stream()
                        .map(e -> e.getKey() + "=" + e.getValue())
                        .collect(Collectors.joining(", "))
                        : "-";
                String issuerHost = extractHost(h.getIdpIssuer());

                sb.append("| `").append(h.getPreferredUsername() != null ? h.getPreferredUsername() : "-").append("` | ")
                        .append(h.getFullName() != null ? h.getFullName() : "-").append(" | ")
                        .append(h.getEmail() != null ? h.getEmail() : "-").append(" | ")
                        .append(h.getEmailVerified() != null && h.getEmailVerified() ? "Yes" : "No").append(" | ")
                        .append(issuerHost).append(" | ")
                        .append(realmRoles).append(" | ")
                        .append(clientRoles).append(" | ")
                        .append(customClaims).append(" | ")
                        .append(h.getTotalRequests() != null ? h.getTotalRequests() : 0).append(" | ")
                        .append(h.getTotalSessions() != null ? h.getTotalSessions() : 0).append(" | ")
                        .append(h.getFirstSeenAt() != null ? h.getFirstSeenAt().toLocalDate() : "-").append(" | ")
                        .append(h.getLastSeenAt() != null ? h.getLastSeenAt().toLocalDate() : "-").append(" |\n");
            }
            sb.append("\n");
        }

        List<GatewayHumanUserEntity> blockedHumans = allHumans.stream()
                .filter(h -> "BLOCKED".equals(h.getStatus()))
                .toList();

        if (!blockedHumans.isEmpty()) {
            sb.append("### Blocked Human Users\n");
            sb.append("| Username | Email | Blocked At | Reason |\n");
            sb.append("|----------|-------|-----------|--------|\n");
            for (GatewayHumanUserEntity h : blockedHumans) {
                sb.append("| `").append(h.getPreferredUsername() != null ? h.getPreferredUsername() : "-").append("` | ")
                        .append(h.getEmail() != null ? h.getEmail() : "-").append(" | ")
                        .append(h.getBlockedAt() != null ? h.getBlockedAt().toString() : "-").append(" | ")
                        .append(h.getBlockedReason() != null ? h.getBlockedReason() : "-").append(" |\n");
            }
            sb.append("\n");
        }

        sb.append("### Human-Agent Relationships\n");
        sb.append("Shows which humans delegate to which AI agents.\n\n");
        sb.append("| Human User | Agent | Token Type | Sessions | Last Session |\n");
        sb.append("|-----------|-------|-----------|----------|-------------|\n");
        int relationshipCount = 0;
        for (GatewayHumanUserEntity h : activeHumans) {
            if (relationshipCount >= 30) break;
            try {
                List<GatewayAgentSessionEntity> sessions = humanUserService.getHumanSessionsWithAgent(h.getId());
                if (sessions == null || sessions.isEmpty()) continue;

                Map<String, List<GatewayAgentSessionEntity>> byAgent = sessions.stream()
                        .collect(Collectors.groupingBy(s -> s.getAgent().getAgentName()));

                for (Map.Entry<String, List<GatewayAgentSessionEntity>> entry : byAgent.entrySet()) {
                    if (relationshipCount >= 30) break;
                    List<GatewayAgentSessionEntity> agentSessions = entry.getValue();
                    GatewayAgentSessionEntity latest = agentSessions.get(0);
                    sb.append("| `").append(h.getPreferredUsername() != null ? h.getPreferredUsername() : "-").append("` | ")
                            .append(entry.getKey()).append(" | ")
                            .append(latest.getTokenType() != null ? latest.getTokenType() : "-").append(" | ")
                            .append(agentSessions.size()).append(" | ")
                            .append(latest.getConnectedAt() != null ? latest.getConnectedAt().toLocalDate() : "-").append(" |\n");
                    relationshipCount++;
                }
            } catch (Exception e) {
                log.debug("Could not fetch sessions for human {}: {}", h.getId(), e.getMessage());
            }
        }
        if (relationshipCount == 0) {
            sb.append("| - | No human-agent sessions recorded yet | - | - | - |\n");
        }
        sb.append("\nHuman users authenticate via OAuth2/OIDC and interact through AI agents. Use agent-level policies to control access. Consider human roles when writing policies.\n\n");
    }

    private void appendNhiMetadata(StringBuilder sb) {
        List<GatewayNhiEntity> allNhis = nhiService.findAll();
        if (allNhis == null || allNhis.isEmpty()) {
            sb.append("### Non-Human Identities (NHIs)\nNo NHIs discovered yet.\n\n");
            return;
        }

        long activeToday = nhiService.countActiveSince(
                java.time.LocalDateTime.now().toLocalDate().atStartOfDay());
        long blockedCount = nhiService.countBlocked();
        sb.append("### Non-Human Identities Overview\n");
        sb.append("NHIs are service accounts, CI bots, and automated systems that authenticate via Client Credentials flow.\n\n");
        sb.append("**Total:** ").append(allNhis.size())
                .append(" | **Active today:** ").append(activeToday)
                .append(" | **Blocked:** ").append(blockedCount).append("\n\n");

        List<GatewayNhiEntity> activeNhis = allNhis.stream()
                .filter(n -> "ACTIVE".equals(n.getStatus()))
                .limit(50)
                .toList();

        if (!activeNhis.isEmpty()) {
            sb.append("### Active NHIs\n");
            sb.append("| Service Name | Client ID | IdP Issuer | Realm Roles | Client Roles | Custom Claims | Requests | Sessions | First Seen | Last Seen |\n");
            sb.append("|-------------|-----------|-----------|-------------|-------------|---------------|----------|----------|------------|----------|\n");
            for (GatewayNhiEntity n : activeNhis) {
                String realmRoles = formatRoles(n.getRealmRoles());
                String clientRoles = formatRoles(n.getClientRoles());
                String customClaims = n.getCustomClaims() != null && !n.getCustomClaims().isEmpty()
                        ? n.getCustomClaims().entrySet().stream()
                        .map(e -> e.getKey() + "=" + e.getValue())
                        .collect(Collectors.joining(", "))
                        : "-";

                sb.append("| `").append(n.getServiceName() != null ? n.getServiceName() : "-").append("` | ")
                        .append(n.getClientId() != null ? n.getClientId() : "-").append(" | ")
                        .append(extractHost(n.getIdpIssuer())).append(" | ")
                        .append(realmRoles).append(" | ")
                        .append(clientRoles).append(" | ")
                        .append(customClaims).append(" | ")
                        .append(n.getTotalRequests() != null ? n.getTotalRequests() : 0).append(" | ")
                        .append(n.getTotalSessions() != null ? n.getTotalSessions() : 0).append(" | ")
                        .append(n.getFirstSeenAt() != null ? n.getFirstSeenAt().toLocalDate() : "-").append(" | ")
                        .append(n.getLastSeenAt() != null ? n.getLastSeenAt().toLocalDate() : "-").append(" |\n");
            }
            sb.append("\n");
        }

        List<GatewayNhiEntity> blockedNhis = allNhis.stream()
                .filter(n -> "BLOCKED".equals(n.getStatus()))
                .toList();
        if (!blockedNhis.isEmpty()) {
            sb.append("### Blocked NHIs\n");
            sb.append("| Service Name | Client ID | Blocked At | Reason |\n");
            sb.append("|-------------|-----------|-----------|--------|\n");
            for (GatewayNhiEntity n : blockedNhis) {
                sb.append("| `").append(n.getServiceName() != null ? n.getServiceName() : "-").append("` | ")
                        .append(n.getClientId() != null ? n.getClientId() : "-").append(" | ")
                        .append(n.getBlockedAt() != null ? n.getBlockedAt().toString() : "-").append(" | ")
                        .append(n.getBlockedReason() != null ? n.getBlockedReason() : "-").append(" |\n");
            }
            sb.append("\n");
        }
        sb.append("NHIs authenticate via OAuth2 Client Credentials flow. They interact with MCP servers through agents, similar to human users but without human involvement.\n\n");
    }

    private String formatRoles(List<String> roles) {
        if (roles == null || roles.isEmpty()) return "-";
        return roles.stream()
                .filter(r -> !r.startsWith("default-roles-"))
                .collect(Collectors.joining(", "));
    }

    private String extractHost(String uri) {
        if (uri == null || uri.isBlank()) return "-";
        try {
            return java.net.URI.create(uri).getHost();
        } catch (Exception e) {
            return uri.length() > 40 ? uri.substring(0, 40) + "..." : uri;
        }
    }

    /**
     * Every fenced block in the answer, in place: an answer must hold one policy (A1), so a second block is never
     * dropped unseen. An unclosed last block runs to the end of the answer.
     */
    static List<String> codeBlocks(String text) {
        List<String> blocks = new ArrayList<>();
        int from = 0;
        while (true) {
            int start = text.indexOf("```", from);
            if (start == -1) {
                return blocks;
            }
            int bodyStart = text.indexOf('\n', start);
            if (bodyStart == -1) {
                return blocks;
            }
            bodyStart++;
            int end = text.indexOf("```", bodyStart);
            String body = (end == -1 ? text.substring(bodyStart) : text.substring(bodyStart, end)).trim();
            if (!body.isEmpty()) {
                blocks.add(body);
            }
            if (end == -1) {
                return blocks;
            }
            from = end + 3;
        }
    }

    private String extractField(String text, String label) {
        int idx = text.indexOf(label);
        if (idx == -1) return null;
        int start = idx + label.length();
        int end = text.indexOf('\n', start);
        if (end == -1) return text.substring(start).trim();
        return text.substring(start, end).trim();
    }

    private String generatePolicyName(String prompt) {
        String base = prompt.length() > 50 ? prompt.substring(0, 50) : prompt;
        if (base == null) return "unnamed";
        return base.toLowerCase()
                .replaceAll("[^a-z0-9]+", "-")
                .replaceAll("^-|-$", "");
    }
}
