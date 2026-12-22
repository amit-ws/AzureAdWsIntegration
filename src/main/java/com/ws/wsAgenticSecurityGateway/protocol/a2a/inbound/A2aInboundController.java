package com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.orchestration.HopOrchestrator;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorChecks;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorRefusalSteps;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.wire.A2aRoleWire;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.workload.WorkloadIdentity;
import com.ws.wsAgenticSecurityGateway.security.workload.WorkloadIdentitySource;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.a2aproject.sdk.jsonrpc.common.json.JsonUtil;
import org.a2aproject.sdk.spec.MessageSendParams;
import org.a2aproject.sdk.spec.Task;
import org.slf4j.MDC;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * The A2A inbound boundary — the agent→agent analogue of the MCP inbound facade. Serves the gateway's Agent
 * Card for discovery and handles the A2A {@code message/send} JSON-RPC call: it maps the message to a neutral
 * {@code Hop(SKILL)} and runs it through the same governance spine ({@link HopOrchestrator} — identity, OBO
 * mint, act_chain, PDP, audit, revocation), then maps the neutral {@link CapabilityResult} back into an A2A
 * {@link Task}.
 *
 * <p>The A2A wire types come from the SDK spec (JSON round-tripped via the SDK's Gson-backed {@link JsonUtil},
 * so the wire is spec-correct); the JSON-RPC envelope is handled with the gateway's Jackson mapper. The SDK's
 * server reference implementations are Quarkus/CDI-coupled, so this thin Spring MVC binding is the deliberate,
 * framework-appropriate integration point.
 */
@RestController
@Slf4j
public class A2aInboundController {

    private static final String METHOD_MESSAGE_SEND = "message/send";
    /** Build order step 87: an agent reads its waiting handover. */
    private static final String METHOD_TASKS_GET = "tasks/get";
    /** Build order step 106: a signed-in caller reads its own card (A2A's authenticated extended card). */
    static final String METHOD_EXTENDED_CARD = "agent/getAuthenticatedExtendedCard";
    /** The A2A error for a task the caller can't see: none, or not theirs. */
    static final int TASK_NOT_FOUND = -32001;

    private final HopOrchestrator hopOrchestrator;
    private final A2aAgentCardService agentCardService;
    private final WorkloadIdentitySource workloadIdentitySource;
    private final TenantResolver tenantResolver;
    private final AgentAssertionVerifier assertionVerifier;
    private final ObjectMapper objectMapper;
    private final GatewayAuditService auditService;
    private final ClientAddress clientAddress;
    private final DoorChecks doorChecks;
    private final DoorRefusalSteps doorSteps;
    /** Build order step 87: waiting handovers, for the agent that asked to read them. */
    private volatile HoldService holds;

    /** Optional, so the tests that build this door without the intent services still work. */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setHoldService(HoldService holds) {
        this.holds = holds;
    }

    public A2aInboundController(HopOrchestrator hopOrchestrator,
                               A2aAgentCardService agentCardService,
                               WorkloadIdentitySource workloadIdentitySource,
                               TenantResolver tenantResolver,
                               AgentAssertionVerifier assertionVerifier,
                               ObjectMapper objectMapper,
                               GatewayAuditService auditService,
                               ClientAddress clientAddress,
                               DoorChecks doorChecks,
                               DoorRefusalSteps doorSteps) {
        this.hopOrchestrator = hopOrchestrator;
        this.agentCardService = agentCardService;
        this.workloadIdentitySource = workloadIdentitySource;
        this.tenantResolver = tenantResolver;
        this.assertionVerifier = assertionVerifier;
        this.objectMapper = objectMapper;
        this.auditService = auditService;
        this.clientAddress = clientAddress;
        this.doorChecks = doorChecks;
        this.doorSteps = doorSteps;
    }

    /** Agent discovery (public, served at the spec's well-known root): the gateway's self-describing Agent Card. */
    @GetMapping(value = "/.well-known/agent-card.json", produces = MediaType.APPLICATION_JSON_VALUE)
    public String agentCard() throws Exception {
        // Build order step 106: the card says a signed-in caller can read its own, in this door's A2A 0.3 words too
        // (the library writes only the 1.0 flag, capabilities.extendedAgentCard).
        ObjectNode card = (ObjectNode) objectMapper.readTree(JsonUtil.toJson(agentCardService.buildCard()));
        card.put("supportsAuthenticatedExtendedCard", true);
        return objectMapper.writeValueAsString(card);
    }

    /**
     * The A2A JSON-RPC data-plane endpoint (authenticated — registered as a protected prefix by
     * {@code A2aTransportConfig}). {@code message/send} is governed as a SKILL hop; besides it, an agent reads its
     * waiting handover ({@code tasks/get}, build order step 87) and a caller its own card with the skills it may use
     * ({@code agent/getAuthenticatedExtendedCard}, build order step 106). Any other method is not found.
     */
    @PostMapping(value = "/a2a", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    public String handle(@RequestBody String body, HttpServletRequest request) throws Exception {
        // One tenant rule (M0b, step 4): the tenant comes from the verified sign-in (a gateway token's signing
        // tenant, or the one tenant the identity provider's issuer is linked to), and a tenant header may only
        // agree. It's carried on the request thread, so the spine's tenant-partitioned PDP and the STS OBO mint
        // (which skips minting when no tenant is resolved) see it: the session-less A2A plane has no per-session
        // cache to read it from. A request whose tenant can't be decided is refused below, after the sender gate.
        TenantResolver.Decision tenantDecision = tenantResolver.decide(request);
        TenantContext.set(tenantDecision.refused() ? null : tenantDecision.tenant());
        try {
            JsonNode envelope = objectMapper.readTree(body);
            JsonNode idNode = envelope.get("id");
            String method = envelope.path("method").asText("");

            // Sender-constraint honor gate — symmetric with the MCP leg. An inbound OBO that carries a `cnf`
            // is bound to ONE agent (its recipient); the presenter must prove that same identity with its own
            // X-Agent-Assertion, or the hop is refused. Fail-safe: an OBO with no cnf (human root) is unaffected.
            AgentAssertionVerifier.VerifiedAgent presenter = assertionVerifier.verify(request);
            String presenterId = presenter != null ? presenter.workloadId() : null;
            String boundWorkloadId = oboCnfWorkloadId(request);
            if (boundWorkloadId != null && !boundWorkloadId.equals(presenterId)) {
                log.warn("A2A rejected — sender-constraint: OBO bound to '{}' but presenter proved '{}'",
                        boundWorkloadId, presenterId);
                // Recorded like the same refusal on the other doors, so it shows in the audit trail.
                try {
                    auditService.auditAgentConnectionRejected(null, idNode != null ? idNode.asText() : null,
                            presenterId, null, method, "A2A",
                            "Sender-constraint violation: token bound to '" + boundWorkloadId
                                    + "', presenter proved '" + (presenterId != null ? presenterId : "none") + "'",
                            GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION,
                            GatewayOAuth2Filter.senderOf(request, clientAddress.of(request), tenantDecision.tenant()));
                } catch (RuntimeException e) {
                    log.warn("A2A: couldn't record the refusal ({})", e.getClass().getSimpleName());
                }
                return jsonRpcError(idNode, GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION.getCode(),
                        "This delegation token is bound to agent '" + boundWorkloadId
                                + "'. It must be presented with that agent's own credential (X-Agent-Assertion).");
            }
            if (tenantDecision.refused()) {
                log.warn("A2A rejected — tenant: {} (sign-in tenant={})", tenantDecision.why(),
                        tenantDecision.tenant());
                try {
                    auditService.auditTenantRefused(null, idNode != null ? idNode.asText() : null, presenterId,
                            method, "A2A", tenantDecision.code(), tenantDecision.why(), tenantDecision.tenant(),
                            clientAddress.of(request));
                } catch (RuntimeException e) {
                    log.warn("A2A: couldn't record the refusal ({})", e.getClass().getSimpleName());
                }
                return jsonRpcError(idNode, tenantDecision.code().getCode(), tenantDecision.message());
            }
            // The same checks as the tool door (build order step 48, NIST SP 800-207: every request, at every door):
            // a pass an administrator revoked, a person who is blocked or waiting for approval, and a service
            // identity in either state are refused here, with records, before any agent is reached.
            String refused = whoIsAsking(request, idNode, presenterId, tenantDecision.tenant(),
                    METHOD_MESSAGE_SEND.equals(method) ? handoverSkill(envelope) : null);
            if (refused != null) {
                return refused;
            }
            if (presenterId != null) {
                // Build order step 87: the calling agent's own verified identity, for a handover that waits.
                request.setAttribute(A2aRequestContextFactory.PRESENTER_ATTR, presenterId);
            }
            if (METHOD_TASKS_GET.equals(method)) {
                return taskGet(envelope, idNode, presenterId, tenantDecision.tenant());
            }
            if (METHOD_EXTENDED_CARD.equals(method)) {
                return callerCard(request, idNode, presenterId, tenantDecision.tenant());
            }
            if (presenter != null) {
                // The delegated OBO carries no roles/groups; the calling agent's OWN verified assertion supplies
                // them so role/group policies evaluate the caller. Set before the RequestContext is built below.
                request.setAttribute(GatewayOAuth2Filter.ATTR_ALL_ROLES, presenter.roles());
                request.setAttribute(GatewayOAuth2Filter.ATTR_REALM_ROLES, presenter.roles());
                request.setAttribute(GatewayOAuth2Filter.ATTR_GROUPS, presenter.groups());
            }

            if (!METHOD_MESSAGE_SEND.equals(method)) {
                log.warn("A2A: unsupported method '{}'", method);
                return jsonRpcError(idNode, -32601, "Method not found: " + method);
            }

            MessageSendParams params;
            try {
                JsonNode paramsNode = envelope.get("params");
                if (paramsNode != null) {
                    A2aRoleWire.toSdk(paramsNode); // spec role (user/agent) from the peer → SDK enum names for parsing
                }
                params = JsonUtil.fromJson(paramsNode != null ? paramsNode.toString() : "{}", MessageSendParams.class);
            } catch (Exception e) {
                log.warn("A2A: invalid message/send params: {}", e.getMessage());
                return jsonRpcError(idNode, -32602, "Invalid params: " + e.getMessage());
            }

            String skillName = A2aMessageMapper.resolveSkillName(params);
            if (skillName == null) {
                skillName = agentCardService.singleSkillOrNull();
            }
            if (skillName == null) {
                return jsonRpcError(idNode, -32602,
                        "No target skill: name it in message.metadata.skillId (the gateway fronts multiple skills)");
            }

            Map<String, Object> arguments = A2aMessageMapper.toArguments(params);
            // Establish the calling agent's identity through the pluggable seam (JWT today, SPIFFE later).
            WorkloadIdentity identity = workloadIdentitySource.resolve(request);
            RequestContext ctx = A2aRequestContextFactory.from(request, clientAddress, params.message(), identity,
                    A2aMessageMapper.turnWords(params), A2aMessageMapper.turnId(params),
                    A2aMessageMapper.finishesTurn(params), A2aMessageMapper.conversationId(params),
                    A2aMessageMapper.messageAt(params), A2aMessageMapper.utteranceMarks(params));
            Hop hop = new Hop(CapabilityType.SKILL, skillName, arguments, null, ctx);

            CapabilityResult result = hopOrchestrator.handle(hop);
            Task task = A2aMessageMapper.toTask(params, result);
            return jsonRpcResult(idNode, JsonUtil.toJson(task));
        } finally {
            TenantContext.clear();
        }
    }

    /**
     * The door's checks on who is asking: the pass, the person it acts for, the service identity it comes from. Returns
     * the JSON-RPC refusal to answer with, or {@code null} to go on. The refusal records carry the sender, the trace
     * the request belongs to (its pass's, else the one the caller named) and its run, when its pass names one.
     */
    private String whoIsAsking(HttpServletRequest request, JsonNode idNode, String presenterId, String tenant,
                               Handover handover) {
        if (doorChecks == null) {
            return null;
        }
        Map<?, ?> claims = request.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS) instanceof Map<?, ?> m
                ? m : Map.of();
        String subject = text(request.getAttribute(GatewayOAuth2Filter.ATTR_SUBJECT));
        String clientId = text(request.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID));
        String agent = presenterId != null ? presenterId : clientId;
        String requestId = idNode != null ? idNode.asText() : null;
        GatewayAuditService.AuditIdentityContext sender =
                GatewayOAuth2Filter.senderOf(request, clientAddress.of(request), tenant);
        String outerTrace = MDC.get("traceId");
        String trace = text(claims.get("trace_id"));
        if (trace == null) {
            trace = text(request.getHeader("X-Trace-Id"));
        }
        if (trace != null) {
            MDC.put("traceId", trace);
        }
        try {
            doorChecks.requirePass(text(request.getAttribute(GatewayOAuth2Filter.ATTR_JTI)), DoorChecks.AGENT,
                    requestId, agent, sender);
            doorChecks.requireActivePerson(subject, personName(request, claims), DoorChecks.AGENT, requestId, agent,
                    sender);
            doorChecks.requireActiveServiceIdentity(subject, clientId, DoorChecks.AGENT, requestId, agent, sender);
            return null;
        } catch (AgentRegistryService.AgentBlockedException e) {
            if (handover != null && doorSteps != null) {
                // A handover inside the person's request: their screens show it as not run, and why (Step 48). A
                // message naming no skill is for the one skill the gateway offers, as below.
                String skill = handover.skill() != null ? handover.skill() : agentCardService.singleSkillOrNull();
                doorSteps.refused(claims, text(request.getAttribute(GatewayOAuth2Filter.ATTR_ISSUER)), tenant,
                        CapabilityType.SKILL, skill, e.code());
            }
            return jsonRpcError(idNode, e.code().getCode(), e.getMessage());
        } finally {
            if (outerTrace != null) {
                MDC.put("traceId", outerTrace);
            } else {
                MDC.remove("traceId");
            }
        }
    }

    /**
     * Build order step 87: an agent reads its waiting handover, on its own credential: the task it was given when the
     * work waited for the person, only to the agent that handed it over, in the same tenant. Any other task is not
     * found, whoever asks.
     */
    private String taskGet(JsonNode envelope, JsonNode idNode, String presenterId, String tenant) throws Exception {
        String id = envelope.path("params").path("id").asText("");
        UUID holdId = null;
        try {
            holdId = id.length() == 36 ? UUID.fromString(id) : null;
        } catch (IllegalArgumentException e) {
            holdId = null;
        }
        HoldService h = holds;
        Optional<StoredHold> found = h == null || holdId == null || presenterId == null || tenant == null
                ? Optional.empty() : h.handoverFor(holdId, tenant, presenterId);
        if (found.isEmpty()) {
            log.info("A2A tasks/get: no task of the caller's under the id asked for");
            return jsonRpcError(idNode, TASK_NOT_FOUND, "Task not found");
        }
        Task task = A2aMessageMapper.handoverTask(found.get(), java.time.Instant.now());
        // A task read answers with the task itself (A2A's GetTask returns a Task), not the {"task": ...} wrapper a sent
        // message's answer uses.
        JsonNode written = objectMapper.readTree(JsonUtil.toJson(task));
        JsonNode inner = written.has("task") ? written.get("task") : written;
        return jsonRpcResult(idNode, objectMapper.writeValueAsString(inner));
    }

    /**
     * Build order step 106: the card a signed-in caller reads, with only the skills its capability profile lets it use
     * ({@link A2aAgentCardService#cardFor}), read after the door's checks on who is asking, as a call is. The caller is
     * the agent that proved itself, else the one the sign-in's client id names. One an administrator deprovisioned or
     * blocked is refused, in the door's words, and recorded as a refused connection is.
     */
    private String callerCard(HttpServletRequest request, JsonNode idNode, String presenterId, String tenant)
            throws Exception {
        String caller = presenterId != null ? presenterId
                : text(request.getAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID));
        A2aAgentCardService.CallerCard shown = agentCardService.cardFor(caller, tenant);
        if (shown.refusalCode() != null) {
            log.warn("A2A card refused: {}", shown.recordReason());
            try {
                auditService.auditAgentConnectionRejected(null, idNode != null ? idNode.asText() : null, caller, null,
                        METHOD_EXTENDED_CARD, "A2A", shown.recordReason(), shown.refusalCode(),
                        GatewayOAuth2Filter.senderOf(request, clientAddress.of(request), tenant));
            } catch (RuntimeException e) {
                log.warn("A2A: couldn't record the refusal ({})", e.getClass().getSimpleName());
            }
            return jsonRpcError(idNode, shown.refusalCode().getCode(), shown.refusal());
        }
        log.info("A2A card for '{}': {} skill(s){}", caller, shown.card().skills().size(),
                shown.emptyBecause() != null ? " (" + shown.emptyBecause() + ")" : "");
        return jsonRpcResult(idNode, JsonUtil.toJson(shown.card()));
    }

    /** A handover the door was asked for: the skill it names, or null when it names none. */
    private record Handover(String skill) {
    }

    /** The skill a handover names, where the message names it (as A2aMessageMapper reads it), else none. */
    private static Handover handoverSkill(JsonNode envelope) {
        JsonNode params = envelope != null ? envelope.path("params") : null;
        String skill = params != null ? text(params.path("message").path("metadata").path(A2aMessageMapper.SKILL_ID_KEY)
                .textValue()) : null;
        if (skill == null && params != null) {
            skill = text(params.path("metadata").path(A2aMessageMapper.SKILL_ID_KEY).textValue());
        }
        return new Handover(skill);
    }

    /** The person's name for the record: the sign-in's, else the one the pass's chain carries for its person. */
    private static String personName(HttpServletRequest request, Map<?, ?> claims) {
        String name = text(request.getAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME));
        if (name != null) {
            return name;
        }
        try {
            Principal root = ActChain.fromClaim(claims.get("act_chain")).root();
            return root != null ? text(root.username()) : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String text(Object value) {
        return value instanceof String s && !s.isBlank() ? s : null;
    }

    /** The workload id a presented OBO is sender-bound to (its {@code cnf.workload_id}), or null if none. */
    @SuppressWarnings("unchecked")
    private String oboCnfWorkloadId(HttpServletRequest req) {
        Object raw = req.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS);
        if (raw instanceof Map<?, ?> claims) {
            Object cnf = claims.get("cnf");
            if (cnf instanceof Map<?, ?> c) {
                Object wid = c.get("workload_id");
                if (wid instanceof String s && !s.isBlank()) {
                    return s;
                }
            }
        }
        return null;
    }

    private String jsonRpcResult(JsonNode id, String resultJson) throws Exception {
        ObjectNode env = objectMapper.createObjectNode();
        env.put("jsonrpc", "2.0");
        env.set("id", id != null ? id : objectMapper.nullNode());
        JsonNode resultTree = objectMapper.readTree(resultJson);
        A2aRoleWire.toSpec(resultTree); // SDK enum names → spec role (user/agent) for the peer
        env.set("result", resultTree);
        return objectMapper.writeValueAsString(env);
    }

    private String jsonRpcError(JsonNode id, int code, String message) {
        ObjectNode env = objectMapper.createObjectNode();
        env.put("jsonrpc", "2.0");
        env.set("id", id != null ? id : objectMapper.nullNode());
        ObjectNode error = env.putObject("error");
        error.put("code", code);
        error.put("message", message);
        try {
            return objectMapper.writeValueAsString(env);
        } catch (Exception e) {
            // Envelope is a plain ObjectNode we just built — serialization cannot realistically fail.
            return "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}";
        }
    }
}
