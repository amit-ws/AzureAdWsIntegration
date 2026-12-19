package com.ws.wsAgenticSecurityGateway.protocol.a2a.web;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor.CapabilityType;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aAgentIngestionService;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.AgentCardFetcher;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.AgentCardStates;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.CardSignature;
import com.ws.wsAgenticSecurityGateway.intent.setup.CapabilityChecks;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.controller.ServerConfigController;
import lombok.extern.slf4j.Slf4j;
import org.a2aproject.sdk.jsonrpc.common.json.JsonUtil;
import org.a2aproject.sdk.spec.AgentCard;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Admin API for the downstream A2A agents the gateway fronts: ingest an agent by URL (fetch its Agent Card,
 * register its skills), list agents, read one agent's detail (card + skills) or health, list all registered
 * skills, and remove an agent. Mirrors the MCP server-config admin API's shape and, like it, sits behind the
 * permissive admin plane (tenant via the {@code X-WS-Tenant} header).
 */
@RestController
@RequestMapping("/api/admin/a2a")
@Slf4j
public class A2aAdminController {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final A2aAgentIngestionService ingestionService;
    private final CapabilityRegistryService registryService;
    private final AgentRegistryService agentRegistryService;
    private final CapabilityChecks checks;

    public A2aAdminController(A2aAgentIngestionService ingestionService,
                             CapabilityRegistryService registryService,
                             AgentRegistryService agentRegistryService,
                             CapabilityChecks checks) {
        this.ingestionService = ingestionService;
        this.registryService = registryService;
        this.agentRegistryService = agentRegistryService;
        this.checks = checks;
    }

    /** Ingest (or refresh) a downstream agent. Body: {@code {name, baseUrl}}. */
    @PostMapping("/agents")
    public ResponseEntity<Map<String, Object>> ingest(@RequestBody Map<String, Object> body) {
        String name = str(body.get("name"));
        String baseUrl = str(body.get("baseUrl"));
        if (name == null || baseUrl == null) {
            return ResponseEntity.badRequest().body(Map.of("error", "name and baseUrl are required"));
        }
        log.info("POST /api/admin/a2a/agents (name={}, baseUrl={})", name, baseUrl);
        try {
            A2aAgentIngestionService.IngestResult result = ingestionService.ingest(name, baseUrl);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ingested", true);
            out.put("agentName", result.agentName());
            out.put("cardName", result.cardName());
            out.put("skillsRegistered", result.skillsRegistered());
            out.put("cardRead", result.cardRead());
            out.put("problem", result.problem());
            out.put("signature", signatureView(result.signature()));
            return ResponseEntity.ok(out);
        } catch (Exception e) {
            log.warn("A2A ingest failed for '{}' at {}: {}", name, baseUrl, e.getMessage());
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * Register one or many downstream agents from Agent Card JSON supplied directly (no fetch) — the body is either
     * a single Agent Card object or an array of them, the shape agents publish at {@code /.well-known/agent-card.json}.
     * Each card's own {@code url} is its endpoint. Returns a per-card result so a partial bulk failure is legible.
     * A card over 256 KiB (measured on its own) gets its own refusal and the others go on. What each card declares
     * is fingerprinted as posted, before defaults are filled in; a card in which some object names a member twice is
     * registered but not fingerprinted.
     */
    @PostMapping("/agents/import")
    public ResponseEntity<Map<String, Object>> importCards(@RequestBody String body) {
        List<JsonNode> nodes = new ArrayList<>();
        try {
            JsonNode root = MAPPER.readTree(body == null ? "" : body);
            if (root.isArray()) root.forEach(nodes::add);
            else if (!root.isMissingNode() && !root.isNull()) nodes.add(root);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(Map.of("error", "Body is not valid JSON."));
        }
        log.info("POST /api/admin/a2a/agents/import ({} card(s))", nodes.size());
        List<Boolean> repeated = namesRepeated(body);

        List<Map<String, Object>> results = new ArrayList<>();
        int registered = 0;
        for (int i = 0; i < nodes.size(); i++) {
            JsonNode node = nodes.get(i);
            Map<String, Object> r = new LinkedHashMap<>();
            try {
                if (node == null || !node.isObject()) {
                    throw new IllegalArgumentException("each entry must be an Agent Card object");
                }
                ObjectNode c = (ObjectNode) node;
                if (c.toString().getBytes(StandardCharsets.UTF_8).length > AgentCardFetcher.MOST_BYTES) {
                    throw new IllegalArgumentException(AgentCardFetcher.TOO_LARGE);
                }
                String name = c.path("name").asText("").trim();
                String url = c.path("url").asText("").trim();
                if (name.isEmpty() || url.isEmpty()) {
                    throw new IllegalArgumentException("an Agent Card must have a 'name' and a 'url'");
                }
                ObjectNode asPosted = c.deepCopy();   // what the admin posted, before any default
                fillSpecDefaults(c);   // supply the A2A-spec fields the SDK requires, so a minimal card is accepted
                AgentCard card = JsonUtil.fromJson(c.toString(), AgentCard.class);
                A2aAgentIngestionService.IngestResult res = ingestionService.ingestFromCard(name, url, card,
                        new A2aAgentIngestionService.PostedCard(asPosted, i < repeated.size() && repeated.get(i)));
                r.put("agent", res.agentName());
                r.put("cardName", res.cardName());
                r.put("skillsRegistered", res.skillsRegistered());
                r.put("registered", true);
                r.put("signature", signatureView(res.signature()));
                if (res.problem() != null) {
                    r.put("problem", res.problem());
                }
                registered++;
            } catch (IllegalArgumentException e) {
                r.put("registered", false);
                r.put("error", e.getMessage());
            } catch (Exception e) {
                log.warn("A2A import: a card was rejected — {}", e.getMessage());
                r.put("registered", false);
                r.put("error", "could not register this card (ensure name, url, and each skill's id are present)");
            }
            results.add(r);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", nodes.size());
        out.put("registered", registered);
        out.put("results", results);
        return ResponseEntity.ok(out);
    }

    /**
     * For each entry of a posted body (the one object, or each element of an array), whether some object within it
     * names a member twice. The tree the body was read into keeps only the last of such members, so this walks the
     * body's own tokens.
     */
    static List<Boolean> namesRepeated(String body) {
        List<Boolean> out = new ArrayList<>();
        if (body == null || body.isBlank()) {
            return out;
        }
        try (JsonParser p = MAPPER.getFactory().createParser(body)) {
            JsonToken first = p.nextToken();
            if (first == JsonToken.START_ARRAY) {
                for (JsonToken t = p.nextToken(); t != null && t != JsonToken.END_ARRAY; t = p.nextToken()) {
                    out.add(repeats(p, t));
                }
            } else if (first != null) {
                out.add(repeats(p, first));
            }
        } catch (IOException e) {
            log.debug("A2A import: the body's names couldn't be walked: {}", e.getMessage());
        }
        return out;
    }

    /** Walks one value from its first token to its end; true when some object within it names a member twice. */
    private static boolean repeats(JsonParser p, JsonToken start) throws IOException {
        if (start != JsonToken.START_OBJECT && start != JsonToken.START_ARRAY) {
            return false;
        }
        boolean repeated = false;
        Deque<Set<String>> open = new ArrayDeque<>();
        for (JsonToken t = start; t != null; t = p.nextToken()) {
            if (t == JsonToken.START_OBJECT || t == JsonToken.START_ARRAY) {
                open.push(new HashSet<>());
            } else if (t == JsonToken.END_OBJECT || t == JsonToken.END_ARRAY) {
                open.pop();
                if (open.isEmpty()) {
                    break;
                }
            } else if (t == JsonToken.FIELD_NAME && !open.peek().add(p.currentName())) {
                repeated = true;
            }
        }
        return repeated;
    }

    /**
     * Supply the A2A-spec fields the SDK's {@code AgentCard} requires but a hand-written minimal card may omit
     * (capabilities, default I/O modes, version, transport, and {@code supportedInterfaces}) — so an admin can paste
     * just {@code name}, {@code url}, and {@code skills}. Anything already present is left untouched.
     */
    private static void fillSpecDefaults(ObjectNode c) {
        if (c.path("preferredTransport").asText("").isBlank()) c.put("preferredTransport", "JSONRPC");
        if (c.path("version").asText("").isBlank()) c.put("version", "1.0.0");
        if (!c.path("capabilities").isObject()) {
            c.set("capabilities", c.objectNode()
                    .put("streaming", false).put("pushNotifications", false).put("extendedAgentCard", false));
        }
        if (!c.path("defaultInputModes").isArray() || c.path("defaultInputModes").isEmpty()) {
            c.set("defaultInputModes", c.arrayNode().add("text/plain"));
        }
        if (!c.path("defaultOutputModes").isArray() || c.path("defaultOutputModes").isEmpty()) {
            c.set("defaultOutputModes", c.arrayNode().add("text/plain"));
        }
        if (!c.path("skills").isArray()) c.set("skills", c.arrayNode());
        if (!c.path("supportedInterfaces").isArray() || c.path("supportedInterfaces").isEmpty()) {
            c.set("supportedInterfaces", c.arrayNode().add(c.objectNode()
                    .put("protocolBinding", c.path("preferredTransport").asText("JSONRPC"))
                    .put("url", c.path("url").asText(""))
                    .put("protocolVersion", "1.0")));
        }
    }

    /** The registered downstream agents for the tenant, each with its skill count. */
    @GetMapping("/agents")
    public ResponseEntity<List<Map<String, Object>>> list() {
        List<Map<String, Object>> out = agentRegistryService.getA2aAgents().stream()
                .map(a -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("name", a.getAgentName());
                    m.put("baseUrl", a.getA2aBaseUrl());
                    m.put("createdAt", a.getFirstSeenAt());
                    m.put("skillCount", skillsOf(a.getAgentName()).size());
                    m.put("cardState", ingestionService.cardState(a.getAgentName())
                            .map(st -> st.state().name()).orElse(null));
                    return m;
                })
                .toList();
        return ResponseEntity.ok(out);
    }

    /**
     * One agent's detail: its persisted config, live card name/reachability, and its registered skills. When the card
     * can't be read, {@code cardProblem} says why in plain words (fetched with the same limits as every other read).
     */
    @GetMapping("/agents/{name}")
    public ResponseEntity<Map<String, Object>> detail(@PathVariable String name) {
        log.info("GET /api/admin/a2a/agents/{}", name);
        Optional<GatewayAgentEntity> agent = agentRegistryService.getA2aAgent(name);
        if (agent.isEmpty()) {
            return ResponseEntity.notFound().build();
        }
        GatewayAgentEntity a = agent.get();
        A2aAgentIngestionService.CardRead read = ingestionService.readCard(a.getA2aBaseUrl());
        Optional<AgentCard> card = read.card();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("name", a.getAgentName());
        out.put("baseUrl", a.getA2aBaseUrl());
        out.put("createdAt", a.getFirstSeenAt());
        out.put("tenant", a.getWsTenantName());
        out.put("cardName", card.map(AgentCard::name).orElse(null));
        out.put("reachable", card.isPresent());
        out.put("cardProblem", read.problem());
        out.put("skills", skillsOf(name).stream().map(A2aAdminController::skillView).toList());
        out.put("card", cardStateView(ingestionService.cardState(name).orElse(null)));
        out.put("checks", ServerConfigController.checkView(checks.agentChecks(a.getWsTenantName(), name)));
        return ResponseEntity.ok(out);
    }

    /**
     * Check again (engine plan Step 40): reads the agent's card now and takes what it says. Anything changed goes back
     * to review; a card whose signature is bad has its skills blocked; one that can't be read keeps its skills from
     * the last good read and is tried again by itself. Says what came of it and when the next read is.
     */
    @PostMapping("/agents/{name}/check")
    public ResponseEntity<Map<String, Object>> checkAgain(@PathVariable String name) {
        log.info("POST /api/admin/a2a/agents/{}/check", name);
        return checks.checkAgent(name)
                .map(r -> {
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("read", r.read());
                    out.put("problem", r.problem());
                    out.put("card", cardStateView(ingestionService.cardState(name).orElse(null)));
                    out.put("checks", ServerConfigController.checkView(r.checks()));
                    return ResponseEntity.ok(out);
                })
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    /** How a card's signature was found, for the dashboard; null when the card wasn't checked. */
    static Map<String, Object> signatureView(CardSignature s) {
        if (s == null) {
            return null;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("status", s.status().name());
        m.put("reason", s.reason());
        m.put("keyId", s.kid());
        m.put("algorithm", s.alg());
        m.put("signedBy", s.signedBy());
        return m;
    }

    /** Where an agent's card stands in this gateway: read, waiting for a read that works, or blocked. */
    static Map<String, Object> cardStateView(AgentCardStates.CardState st) {
        if (st == null) {
            return null;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("state", st.state().name());
        m.put("signature", signatureView(st.signature()));
        m.put("skills", st.skills());
        m.put("lastReadAt", st.lastReadAt() == null ? null : st.lastReadAt().toString());
        m.put("lastTriedAt", st.lastTriedAt() == null ? null : st.lastTriedAt().toString());
        m.put("problem", st.problem());
        m.put("failures", st.failures());
        m.put("nextTryAt", st.nextTryAt() == null ? null : st.nextTryAt().toString());
        return m;
    }

    /** Reachability check: can the agent's card be fetched right now? If not, {@code cardProblem} says why. */
    @GetMapping("/agents/{name}/health")
    public ResponseEntity<Map<String, Object>> health(@PathVariable String name) {
        Optional<GatewayAgentEntity> agent = agentRegistryService.getA2aAgent(name);
        if (agent.isEmpty()) {
            return ResponseEntity.notFound().build();
        }
        A2aAgentIngestionService.CardRead read = ingestionService.readCard(agent.get().getA2aBaseUrl());
        Optional<AgentCard> card = read.card();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("reachable", card.isPresent());
        out.put("cardName", card.map(AgentCard::name).orElse(null));
        out.put("cardProblem", read.problem());
        return ResponseEntity.ok(out);
    }

    /** All registered SKILL capabilities for the tenant's agents. */
    @GetMapping("/skills")
    public ResponseEntity<List<Map<String, Object>>> skills() {
        Set<String> tenantAgents = agentRegistryService.getA2aAgents().stream()
                .map(GatewayAgentEntity::getAgentName)
                .collect(Collectors.toSet());
        List<Map<String, Object>> out = registryService.getByType(CapabilityType.SKILL).stream()
                .filter(d -> tenantAgents.contains(d.getServerConfigName()))
                .map(A2aAdminController::skillView)
                .toList();
        return ResponseEntity.ok(out);
    }

    /** Remove a downstream agent (drops its skills, endpoint, and persisted config). */
    @DeleteMapping("/agents/{name}")
    public ResponseEntity<Map<String, Object>> remove(@PathVariable String name) {
        log.info("DELETE /api/admin/a2a/agents/{}", name);
        ingestionService.remove(name);
        return ResponseEntity.ok(Map.of("removed", true, "agentName", name));
    }

    /** The SKILL capabilities registered for one agent (serverConfigName == agent name). */
    private List<CapabilityDescriptor> skillsOf(String agentName) {
        return registryService.getCapabilitiesByServer(agentName).stream()
                .filter(d -> d.getType() == CapabilityType.SKILL)
                .toList();
    }

    /** A skill capability as a dashboard-friendly map. */
    private static Map<String, Object> skillView(CapabilityDescriptor d) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("publicName", d.getPublicName());      // "<agent>.<skill>"
        m.put("skillId", d.getOriginalName());        // the raw skill id
        m.put("agent", d.getServerConfigName());
        m.put("description", d.getDescription());
        m.put("protocol", d.getProtocol());           // "A2A"
        return m;
    }

    private static String str(Object value) {
        return value != null && !String.valueOf(value).isBlank() ? String.valueOf(value) : null;
    }
}
