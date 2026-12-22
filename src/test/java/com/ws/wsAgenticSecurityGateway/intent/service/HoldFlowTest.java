package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldRequest;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentHoldRepository;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The hold service against the real hold store (intent-authZ MVP, piece 8): every field the service builds passes the
 * store's checks, and what piece 9 will read back (the sealed hold, the exact arguments, the decided policy request)
 * is exactly what was decided. The repository is a map-backed mock with the table's unique keys.
 */
class HoldFlowTest {

    private static final String TENANT = "amitdev.local";
    private static final String SUB = "person-sub";
    private static final String IDP = "http://localhost:8180/realms/ws-gateway";
    private static final String S256 = CanonicalJson.s256("the task's canonical bytes");
    private static final String ORDER = "broker_place_order";

    private final Map<UUID, IntentHoldEntity> rows = new LinkedHashMap<>();
    private HoldStore store;
    private HoldService service;
    private UUID taskId;
    private TaskState state;
    private TaskEnvelope envelope;

    @BeforeEach
    void setUp() {
        IntentHoldRepository repository = mock(IntentHoldRepository.class);
        when(repository.save(any())).thenAnswer(inv -> {
            IntentHoldEntity e = inv.getArgument(0);
            boolean clash = rows.values().stream().anyMatch(r -> !r.getId().equals(e.getId())
                    && r.getTaskId().equals(e.getTaskId())
                    && ((e.getCallMac() != null && e.getCallMac().equals(r.getCallMac()))
                    || (e.getBudgetSlot() != null && e.getBudgetSlot().equals(r.getBudgetSlot()))));
            if (clash) {
                throw new DataIntegrityViolationException("duplicate key");
            }
            rows.put(e.getId(), e);
            return e;
        });
        when(repository.findById(any())).thenAnswer(inv -> Optional.ofNullable(rows.get((UUID) inv.getArgument(0))));
        when(repository.findByTaskIdAndCallMac(any(), any())).thenAnswer(inv -> rows.values().stream()
                .filter(r -> r.getTaskId().equals(inv.getArgument(0)) && inv.getArgument(1).equals(r.getCallMac()))
                .findFirst());
        when(repository.findByTaskIdAndBudgetSlot(any(), any())).thenAnswer(inv -> rows.values().stream()
                .filter(r -> r.getTaskId().equals(inv.getArgument(0)) && inv.getArgument(1).equals(r.getBudgetSlot()))
                .findFirst());
        when(repository.countByTaskIdAndKindAndStatusAndExpiresAtAfter(any(), any(), any(), any())).thenAnswer(inv ->
                rows.values().stream().filter(r -> r.getTaskId().equals(inv.getArgument(0))
                        && r.getKind().equals(inv.getArgument(1)) && r.getStatus().equals(inv.getArgument(2))
                        && r.getExpiresAt().isAfter(inv.getArgument(3, LocalDateTime.class))).count());
        when(repository.countByTaskIdAndKind(any(), any())).thenAnswer(inv -> rows.values().stream()
                .filter(r -> r.getTaskId().equals(inv.getArgument(0)) && r.getKind().equals(inv.getArgument(1)))
                .count());

        IntentProperties props = new IntentProperties();
        SecretCryptoService crypto = TestCrypto.crypto();
        HoldKeys keys = TestHoldKeys.of(crypto, TENANT);
        store = new HoldStore(repository, crypto, keys, props, TestHoldKeys.chains(rows, crypto, keys));
        TaskStateRegistry registry = new TaskStateRegistry(props);
        ToolLabelCatalog labels = TestLabels.fake()
                .put("broker", "place_order", new ToolLabel(CapabilityType.TOOL, ORDER,
                        ToolEffect.WRITE, "symbol", false, "side", "quantity", null, false, "n"))
                .catalog();
        service = new HoldService(props, store, keys, registry, labels, mock(GatewayAuditService.class));
        service.setKinds(TestKinds.financeEverywhere());

        taskId = UUID.randomUUID();
        long exp = Instant.now().getEpochSecond() + 900;
        state = registry.register(taskId, Instant.ofEpochSecond(exp));
        envelope = new TaskEnvelope(1, taskId.toString(), TENANT,
                new TaskEnvelope.Owner(SUB, IDP, "agent-console", "person@example.com"), "turn", "w",
                TaskFixtures.spec(TaskMode.READ, false, List.of(), null, null, false, null,
                        new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v")), exp - 900, exp);
    }

    private Hop hop(CapabilityType type, String name, Map<String, Object> args) {
        Hop h = new Hop(type, name, args, null, RequestContext.empty());
        h.resolve("broker", "place_order");
        h.setTraceId("trace-1");
        h.setTaskRef(new TaskRef(taskId, S256));
        h.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, Map.of(), false, false, name,
                envelope));
        return h;
    }

    private static Map<String, Object> facts(UUID taskId, String... trueFacts) {
        Map<String, Object> f = new HashMap<>();
        f.put(IntentFacts.ON, true);
        f.put(IntentFacts.TASK_VALID, true);
        f.put(IntentFacts.TASK_ID, taskId.toString());
        f.put(IntentFacts.EFFECT, "WRITE");
        f.put(IntentFacts.REASON, "an order in a research request");
        f.put(IntentFacts.STEPS_USED, 4L);
        for (String t : trueFacts) {
            f.put(t, true);
        }
        return f;
    }

    private HoldRequest request(Hop hop, PolicyEvaluationRequest pdp, String... askedBy) {
        ActChain chain = new ActChain(List.of(Principal.human(SUB, "person", IDP, true),
                Principal.agent("id-advisor", "advisor", "KEYCLOAK", true)));
        return new HoldRequest(hop, chain, TENANT, "MCP", UUID.randomUUID(), "session-1", "corr-1", "advisor", pdp,
                PolicyEvaluationResult.requireApproval(Set.of(askedBy), 1L), 3, false, null);
    }

    @Test
    @DisplayName("a held order verifies, and gives back exactly the arguments and the policy request it was decided with")
    void orderRoundTrip() throws Exception {
        Map<String, Object> args = new HashMap<>(Map.of("symbol", "TSLA", "side", "BUY", "quantity", 7));
        Hop h = hop(CapabilityType.TOOL, ORDER, args);
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceType("Tool").resourceName(ORDER).serverName("broker").arguments(args)
                .customAttributes(facts(taskId, IntentFacts.CHANGE_IN_READ_ONLY)).build();

        HoldOutcome o = service.hold(request(h, pdp, "intent-order-in-research", "admin-orders"));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);

        HoldCheck check = store.verify(o.holdId());
        assertThat(check.result()).isEqualTo(HoldCheck.Result.VALID);
        HoldEnvelope env = check.hold().envelope();
        assertThat(env.tenant()).isEqualTo(TENANT);
        assertThat(env.task()).isEqualTo(new HoldEnvelope.Task(taskId.toString(), S256));
        assertThat(env.owner()).isEqualTo(new HoldEnvelope.Owner(SUB, IDP));
        assertThat(env.kind()).isEqualTo(HoldKind.CALL.name());
        assertThat(env.card()).isEqualTo(HoldCard.CHANGE_IN_RESEARCH.name());
        assertThat(env.asks()).containsExactly("CHANGE_IN_RESEARCH", "POLICY");
        assertThat(env.askedBy()).containsExactly("admin-orders", "intent-order-in-research");
        assertThat(env.capability()).isEqualTo(new HoldEnvelope.Capability("TOOL", ORDER, "broker", "place_order",
                "MCP"));
        assertThat(env.actor().key()).isEqualTo(IntentFactsService.actorKey(request(h, pdp, "x").chain()));
        assertThat(env.actor().ownCredentials()).as("a step on the agent's own sign-in is never held (build order "
                + "step 91)").isFalse();
        assertThat(env.retypeArg()).isEqualTo("quantity");
        assertThat(env.flags().effect()).isEqualTo("WRITE");

        assertThat(store.argsJson(check)).contains("{\"quantity\":7,\"side\":\"BUY\",\"symbol\":\"TSLA\"}");
        String decided = store.policyRequestJson(check).orElseThrow();
        PolicyEvaluationRequest back = new ObjectMapper().readValue(decided, PolicyEvaluationRequest.class);
        assertThat(CanonicalJson.bytes(back)).isEqualTo(CanonicalJson.bytes(pdp));
        assertThat(back.getCustomAttributes()).containsEntry(IntentFacts.TASK_VALID, true);

        IntentHoldEntity row = rows.get(o.holdId());
        // The record keeps only digests of the call, never its values (a digest may spell anything, so not those).
        assertThat(TaskFixtures.readableValues(row.getHoldJson())).isNotEmpty()
                .noneMatch(v -> v.contains("TSLA") || v.contains("BUY"));
        assertThat(row.getAskPolicies()).isEqualTo("admin-orders,intent-order-in-research");

        assertThat(service.hold(request(hop(CapabilityType.TOOL, ORDER, Map.of("symbol", "tsla", "side", "buy",
                "quantity", 7.0)), pdp, "admin-orders")).result()).isEqualTo(HoldOutcome.Result.SAME);
        assertThat(rows).hasSize(1);
    }

    @Test
    @DisplayName("the 'continue?' question for an agent-to-agent step verifies too, with no call and no arguments")
    void questionRoundTrip() {
        Hop skill = new Hop(CapabilityType.SKILL, "news.sentiment", Map.of("input", "x"), null, RequestContext.empty());
        skill.resolve("news", "sentiment");
        skill.setTaskRef(new TaskRef(taskId, S256));
        skill.setIntentReservation(new IntentReservation(taskId, state, "k", true, Map.of(), false, false,
                "news.sentiment", envelope));
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder()
                .customAttributes(facts(taskId, IntentFacts.BUDGET_REACHED)).build();
        HoldOutcome o = service.hold(request(skill, pdp, IntentRules.CALL_BUDGET));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.BUDGET_ASKED);
        HoldCheck check = store.verify(o.holdId());
        assertThat(check.result()).isEqualTo(HoldCheck.Result.VALID);
        assertThat(check.hold().envelope().call()).isNull();
        assertThat(store.argsJson(check)).isEmpty();
        assertThat(rows.get(o.holdId()).getBudgetSlot()).isEqualTo(1);
    }

    @Test
    @DisplayName("an allowed call already held in the real store is refused with the same reference")
    void priorHoldWithRealStore() {
        Map<String, Object> args = Map.of("symbol", "TSLA", "side", "BUY", "quantity", 7);
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder()
                .customAttributes(facts(taskId, IntentFacts.CHANGE_IN_READ_ONLY)).build();
        UUID id = service.hold(request(hop(CapabilityType.TOOL, ORDER, args), pdp, "admin-orders")).holdId();
        HoldRequest allowed = new HoldRequest(hop(CapabilityType.TOOL, ORDER, args), null, TENANT, "MCP", null,
                "session-1", "corr-2", "advisor", PolicyEvaluationRequest.builder().customAttributes(facts(taskId))
                .build(), PolicyEvaluationResult.allow(Set.of("permit"), 1L), 4, false, null);
        assertThat(service.priorHold(allowed)).hasValueSatisfying(o -> {
            assertThat(o.result()).isEqualTo(HoldOutcome.Result.SAME);
            assertThat(o.holdId()).isEqualTo(id);
        });
    }
}
